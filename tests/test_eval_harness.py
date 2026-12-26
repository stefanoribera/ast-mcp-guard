"""Tests for Pass@1/Pass@5/Pass^5 metrics, 30-case eval runner, PG18 schema/loader, and Docker."""

import json
import re
import secrets
from collections import Counter
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import httpx2
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ast_mcp_guard.engine import (
    EngineErrorCode,
    GroundedNumericVerifier,
    NumericVerificationError,
    PolicyStore,
    PolicyStoreError,
)
from ast_mcp_guard.evals import (
    CaseTrialOutcome,
    EvalMetricsCalculator,
    FailureBucket,
)
from ast_mcp_guard.evals.runner import (
    EvalRunner,
    EvalRunnerError,
    LiveEvalClient,
    LiveLLMConfig,
)
from ast_mcp_guard.evals.runner import main as eval_cli_main
from ast_mcp_guard.mcp import MCPConfigError, MCPServerConfig, create_app


def test_pass_at_k_and_pass_hat_k_exact_decimal_math() -> None:
    """Verify exact combinatoric Decimal math for Pass@1, Pass@5, and Pass^5."""
    expected_n5 = {
        0: (Decimal("0.0000"), Decimal("0.0000"), Decimal("0.0000")),
        1: (Decimal("0.2000"), Decimal("1.0000"), Decimal("0.0000")),
        2: (Decimal("0.4000"), Decimal("1.0000"), Decimal("0.0000")),
        3: (Decimal("0.6000"), Decimal("1.0000"), Decimal("0.0000")),
        4: (Decimal("0.8000"), Decimal("1.0000"), Decimal("0.0000")),
        5: (Decimal("1.0000"), Decimal("1.0000"), Decimal("1.0000")),
    }
    for num_correct, (want_p1, want_p5, want_ph5) in expected_n5.items():
        assert EvalMetricsCalculator.pass_at_k(5, num_correct, 1) == want_p1
        assert EvalMetricsCalculator.pass_at_k(5, num_correct, 5) == want_p5
        assert EvalMetricsCalculator.pass_hat_k(5, num_correct, 5) == want_ph5

    # n=10, c=4, k=5 -> 1 - C(6,5)/C(10,5) = 1 - 6/252 = 0.9762
    assert EvalMetricsCalculator.pass_at_k(10, 4, 5) == Decimal("0.9762")
    # n=10, c=7, k=5 -> C(7,5)/C(10,5) = 21/252 = 0.0833
    assert EvalMetricsCalculator.pass_hat_k(10, 7, 5) == Decimal("0.0833")

    for bad_args, err_pattern in (
        ((True, 1, 1), "non-boolean integer"),
        ((5, False, 1), "non-boolean integer"),
        ((0, 0, 1), "num_samples"),
        ((5, 6, 1), "num_correct"),
        ((5, -1, 1), "num_correct"),
        ((5, 3, 0), "k must satisfy"),
        ((5, 3, 6), "k must satisfy"),
    ):
        with pytest.raises(ValueError, match=err_pattern):
            EvalMetricsCalculator.pass_at_k(*bad_args)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match=err_pattern):
            EvalMetricsCalculator.pass_hat_k(*bad_args)  # type: ignore[arg-type]


def test_summarize_suite_and_markdown_report_rendering() -> None:
    """Verify failure-bucket aggregation and Markdown report output for mixed trials."""
    trials: list[CaseTrialOutcome] = []
    titles = {
        "C1": "Case One",
        "C2": "Case Two",
    }
    # C1: 5/5 pass; C2: 3/5 pass -> Pass@1=0.8000, Pass@5=1.0000, Pass^5=0.5000
    for idx in range(1, 6):
        trials.append(
            CaseTrialOutcome(
                case_id="C1",
                bucket=FailureBucket.SLA_TIER_BOUNDARY_DECIMAL,
                run_index=idx,
                passed=True,
                detail="ok",
            )
        )
        trials.append(
            CaseTrialOutcome(
                case_id="C2",
                bucket=FailureBucket.GROUNDED_NUMERIC_SCALAR_DRIFT,
                run_index=idx,
                passed=idx <= 3,
                detail="ok" if idx <= 3 else "drifted scalar",
            )
        )

    summary = EvalMetricsCalculator.summarize_suite(
        mode="replay",
        runs_per_case=5,
        case_titles=titles,
        trials=trials,
    )
    assert summary.total_cases == 2
    assert summary.passed_all_runs_cases == 1
    assert summary.failed_cases == 1
    assert summary.failed_runs == 2
    assert summary.pass_at_1 == Decimal("0.8000")
    assert summary.pass_at_5 == Decimal("1.0000")
    assert summary.pass_hat_5 == Decimal("0.5000")

    report = EvalMetricsCalculator.render_markdown_report(summary)
    assert "## Failure Bucket Breakdown" in report
    assert "## Failure Details" in report
    assert "run 4: drifted scalar" in report
    assert "run 5: drifted scalar" in report


def test_grounded_numeric_verifier_narrative_grounding() -> None:
    """Verify narrative scalar extraction, identifier immunity, and drift rejection."""
    verifier = GroundedNumericVerifier()
    extracted = verifier.verify_narrative_grounding(
        "Policy finops_sla_v1 trace-01 approved $200.00 credit on $2,000.00 invoice (99.80%).",
        ["200.00", "2000.00", "99.80"],
    )
    assert extracted == (Decimal("200.00"), Decimal("2000.00"), Decimal("99.80"))

    with pytest.raises(NumericVerificationError) as drift_exc:
        verifier.verify_narrative_grounding(
            "Approved $250.00 credit on $2,000.00 invoice.",
            ["200.00", "2000.00"],
        )
    assert drift_exc.value.code == EngineErrorCode.NUMERIC_CLAIM_MISMATCH

    with pytest.raises(NumericVerificationError) as type_exc:
        verifier.verify_narrative_grounding(
            123,  # type: ignore[arg-type]
            ["123"],
        )
    assert type_exc.value.code == EngineErrorCode.NUMERIC_INVALID_DECIMAL


def test_eval_suite_replay_mode_30_cases_pass_hat_5(tmp_path: Path) -> None:
    """Run all 30 adversarial cases across 5 deterministic runs in --mode replay."""
    runner = EvalRunner()
    assert len(runner.suite.cases) == 30
    bucket_counts = Counter(case.bucket for case in runner.suite.cases)
    for bucket in FailureBucket:
        assert bucket_counts[bucket] == 6

    summary = runner.run(mode="replay", runs=5)
    assert summary.total_cases == 30
    assert summary.total_runs == 150
    assert summary.passed_all_runs_cases == 30
    assert summary.failed_cases == 0
    assert summary.failed_runs == 0
    assert summary.pass_at_1 == Decimal("1.0000")
    assert summary.pass_at_5 == Decimal("1.0000")
    assert summary.pass_hat_5 == Decimal("1.0000")

    report_path = tmp_path / "REPORT.md"
    exit_code = eval_cli_main(["--mode", "replay", "--runs", "5", "--output", str(report_path)])
    assert exit_code == 0
    report_text = report_path.read_text(encoding="utf-8")
    assert "Suite Pass@1:** `1.0000`" in report_text
    assert "Suite Pass@5:** `1.0000`" in report_text
    assert "Suite Pass^5:** `1.0000`" in report_text


def test_eval_live_mode_fail_fast_and_mocked_transport() -> None:
    """Verify --mode live fails fast without env vars and works via httpx2.MockTransport."""
    with pytest.raises(EvalRunnerError):
        LiveLLMConfig.from_env({})

    with pytest.raises(EvalRunnerError):
        LiveLLMConfig.from_env(
            {
                "AST_MCP_GUARD_EVAL_API_KEY": "placeholder-key",
                "AST_MCP_GUARD_EVAL_BASE_URL": "ftp://invalid.example.com",
                "AST_MCP_GUARD_EVAL_MODEL": "test-model",
            }
        )

    call_count = 0

    def _mock_handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal call_count
        call_count += 1
        body = json.loads(request.content.decode("utf-8"))
        user_msg = body["messages"][1]["content"]
        if "Allowed numeric values:" in user_msg:
            nums_part = user_msg.split("Allowed numeric values:", 1)[1].strip().rstrip(".")
            return httpx2.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": f"Verified FinOps summary with values {nums_part}."
                            }
                        }
                    ]
                },
            )
        return httpx2.Response(
            200,
            json={"choices": [{"message": {"content": "Acknowledged deterministic guard check."}}]},
        )

    cfg = LiveLLMConfig.from_env(
        {
            "AST_MCP_GUARD_EVAL_API_KEY": "placeholder-eval-key",
            "AST_MCP_GUARD_EVAL_BASE_URL": "https://mock-llm.example.invalid/v1",
            "AST_MCP_GUARD_EVAL_MODEL": "finops-eval-mock",
        }
    )
    live_client = LiveEvalClient(cfg, transport=httpx2.MockTransport(_mock_handler))
    runner = EvalRunner(live_client=live_client)
    summary = runner.run(mode="live", runs=5)
    assert call_count == 150
    assert summary.mode == "live"
    assert summary.failed_cases == 0
    assert summary.pass_hat_5 == Decimal("1.0000")


def test_sql_schema_and_seed_dml_invariants() -> None:
    """Verify PostgreSQL 18 3NF DDL, zero CASCADE, GIN index, triggers, and JSON parity."""
    sql_path = Path("db/01_policy_schema.sql")
    sql_text = sql_path.read_text(encoding="utf-8")

    assert "cascade" not in sql_text.lower()
    for table_name in (
        "policy_scopes",
        "policy_rules",
        "policy_rule_parameters",
        "execution_audit_log",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {table_name}" in sql_text

    assert "ON DELETE RESTRICT" in sql_text
    assert "ON UPDATE RESTRICT" in sql_text
    assert "USING GIN (condition_ast jsonb_path_ops)" in sql_text
    assert "DEFAULT uuidv7()" in sql_text
    assert "BEFORE UPDATE OR DELETE ON execution_audit_log" in sql_text
    assert "BEFORE TRUNCATE ON execution_audit_log" in sql_text
    assert "decision_code TEXT NOT NULL" in sql_text

    policy_json = json.loads(Path("policies/finops_sla_v1.json").read_text(encoding="utf-8"))
    for guard in policy_json["guard_rules"]:
        assert f"'{guard['rule_id']}'" in sql_text
        assert f"'{guard['reason']}'" in sql_text
    for tier in policy_json["sla_credit_tiers"]:
        assert f"'{tier['tier_id']}'" in sql_text
        assert f"'{tier['credit_rate_pct']}'" in sql_text
    for escalation in policy_json["escalation_rules"]:
        assert f"'{escalation['rule_id']}'" in sql_text
        assert f"'{escalation['reason']}'" in sql_text


class _FakeCursor:
    def __init__(self, row: object, *, raise_exc: Exception | None = None) -> None:
        self._row = row
        self._raise_exc = raise_exc
        self.executed_sql: str | None = None
        self.executed_params: object = None

    def __enter__(self) -> _FakeCursor:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def execute(self, sql: str, params: object = None) -> None:
        self.executed_sql = sql
        self.executed_params = params
        if self._raise_exc is not None:
            raise self._raise_exc

    def fetchone(self) -> object:
        return self._row


class _FakeConnection:
    def __init__(self, row: object, *, raise_exc: Exception | None = None) -> None:
        self.cursor_obj = _FakeCursor(row, raise_exc=raise_exc)

    def __enter__(self) -> _FakeConnection:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def cursor(self) -> _FakeCursor:
        return self.cursor_obj


def test_postgres_single_cte_policy_loader_and_zero_db_fallback() -> None:
    """Verify single-CTE PG18 loader, fail-closed errors, and zero-DB JSON fallback."""
    cte_sql = PolicyStore.POSTGRES_LOAD_POLICY_CTE_SQL
    assert cte_sql.startswith("WITH ")
    assert cte_sql.count("WITH ") == 1
    assert "jsonb_object_agg" in cte_sql
    assert "%(policy_id)s" in cte_sql

    raw_policy_json = Path("policies/finops_sla_v1.json").read_text(encoding="utf-8")
    fake_conn = _FakeConnection((raw_policy_json,))
    pg_store = PolicyStore.from_postgres_connection(fake_conn, policy_id="finops_sla_v1")  # type: ignore[arg-type]
    assert fake_conn.cursor_obj.executed_params == {"policy_id": "finops_sla_v1"}

    file_store = PolicyStore.from_env_or_file(env={})
    assert pg_store.get_policy("finops_sla_v1") == file_store.get_policy("finops_sla_v1")

    mapping_conn = _FakeConnection({"policy_json": json.loads(raw_policy_json)})
    mapped_store = PolicyStore.from_postgres_connection(mapping_conn)  # type: ignore[arg-type]
    assert mapped_store.get_policy("finops_sla_v1").version == "1.1.0"

    # Missing policy row -> POLICY_NOT_FOUND
    with pytest.raises(PolicyStoreError) as not_found_exc:
        PolicyStore.from_postgres_connection(_FakeConnection(None))  # type: ignore[arg-type]
    assert not_found_exc.value.code == EngineErrorCode.POLICY_NOT_FOUND

    # Raw float in DB payload -> NUMERIC_FLOAT_FORBIDDEN
    float_payload = raw_policy_json.replace('"500.00"', "500.5", 1)
    with pytest.raises(PolicyStoreError) as float_exc:
        PolicyStore.from_postgres_connection(_FakeConnection((float_payload,)))  # type: ignore[arg-type]
    assert float_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    # psycopg.Error -> POLICY_LOAD_ERROR
    with pytest.raises(PolicyStoreError) as pg_err_exc:
        PolicyStore.from_postgres_connection(
            _FakeConnection(None, raise_exc=psycopg.OperationalError("db down"))  # type: ignore[arg-type]
        )
    assert pg_err_exc.value.code == EngineErrorCode.POLICY_LOAD_ERROR

    # Invalid DSN URI -> fail closed
    with pytest.raises(PolicyStoreError) as dsn_exc:
        PolicyStore.from_postgres("mysql://invalid/db")
    assert dsn_exc.value.code == EngineErrorCode.POLICY_LOAD_ERROR

    with pytest.raises(PolicyStoreError):
        PolicyStore.from_env_or_file(env={"AST_MCP_GUARD_POSTGRES_DSN": "   "})

    # Valid DSN via mocked psycopg.connect
    with patch("ast_mcp_guard.engine.policy_store.psycopg.connect", return_value=fake_conn):
        env_pg_store = PolicyStore.from_env_or_file(
            env={"AST_MCP_GUARD_POSTGRES_DSN": "postgresql://user:pass@localhost:5432/guard"}
        )
        assert env_pg_store.get_policy("finops_sla_v1").policy_id == "finops_sla_v1"

    # MCPServerConfig optional postgres_dsn wiring into create_app
    oauth_public_pem = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    oauth_env = {
        "AST_MCP_GUARD_OAUTH_ISSUER": "https://idp.example.test",
        "AST_MCP_GUARD_RESOURCE_URL": "http://localhost:8000/mcp",
        "AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM": oauth_public_pem,
    }
    with pytest.raises(MCPConfigError):
        MCPServerConfig.from_env(
            {
                **oauth_env,
                "AST_MCP_GUARD_HMAC_SECRET": secrets.token_hex(32),
                "AST_MCP_GUARD_POSTGRES_DSN": "sqlite:///local.db",
            }
        )
    with patch("ast_mcp_guard.engine.policy_store.psycopg.connect", return_value=fake_conn):
        mcp_cfg = MCPServerConfig.from_env(
            {
                **oauth_env,
                "AST_MCP_GUARD_HMAC_SECRET": secrets.token_hex(32),
                "AST_MCP_GUARD_AUDIT_HMAC_KEY": secrets.token_hex(32),
                "AST_MCP_GUARD_POSTGRES_DSN": "postgresql://user:pass@localhost:5432/guard",
            }
        )
        app = create_app(mcp_cfg)
        assert app.state.guard.config.postgres_dsn is not None


def test_container_and_env_example_purity() -> None:
    """Verify Dockerfile, compose.yml, and .env.example security and pinning invariants."""
    dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
    assert "ghcr.io/astral-sh/uv:0.13.5" in dockerfile
    assert "uv sync --locked --no-dev --no-editable" in dockerfile
    assert "--uid 10001" in dockerfile
    assert "/usr/sbin/nologin" in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert "FROM python:3.14-slim-bookworm AS runtime" in dockerfile
    assert "COPY fixtures ./fixtures" in dockerfile
    assert "AST_MCP_GUARD_FACTS_PATH" in dockerfile

    compose = Path("compose.yml").read_text(encoding="utf-8")
    assert "postgres:18-alpine" in compose
    assert "00_roles.sql" in compose
    assert "01_policy_schema.sql" in compose
    assert "02_facts_schema.sql" in compose
    assert "03_ledger_schema.sql" in compose
    assert "04_approvals_schema.sql" in compose
    assert "05_app_role_password.sh" in compose
    assert "postgresql://ast_guard_app:${POSTGRES_APP_PASSWORD:?" in compose
    assert "- pgdata:/var/lib/postgresql\n" in compose
    assert "cap_drop:" in compose
    assert "- ALL" in compose
    assert 'user: "10001:10001"' in compose
    assert "pg_isready" in compose
    assert "condition: service_healthy" in compose
    assert "${AST_MCP_GUARD_AUDIT_HMAC_KEY:?" in compose
    assert "AST_MCP_GUARD_OAUTH_ISSUER" in compose
    assert "AST_MCP_GUARD_RESOURCE_URL" in compose
    assert "AST_MCP_GUARD_APPROVAL_UI_BASE_URL" in compose
    assert "AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM" in compose
    assert "AST_MCP_GUARD_FACTS_PATH" in compose

    env_example = Path(".env.example").read_text(encoding="utf-8")
    assert "AST_MCP_GUARD_HMAC_SECRET=" in env_example
    assert "AST_MCP_GUARD_AUDIT_HMAC_KEY=" in env_example
    assert "POSTGRES_USER=ast_guard_migrator" in env_example
    assert "POSTGRES_APP_PASSWORD=replace-with-" in env_example
    assert "AST_MCP_GUARD_POSTGRES_DSN" not in env_example
    assert "AST_MCP_GUARD_OAUTH_ISSUER=" in env_example
    assert "AST_MCP_GUARD_RESOURCE_URL=" in env_example
    assert "AST_MCP_GUARD_APPROVAL_UI_BASE_URL=" in env_example
    assert "AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM=" in env_example
    assert "AST_MCP_GUARD_FACTS_PATH=" in env_example
    assert "replace-with-" in env_example
    assert re.search(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", env_example) is None
