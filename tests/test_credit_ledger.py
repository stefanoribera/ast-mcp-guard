"""Tests for CreditLedger unit, race, PG transaction, fail-closed HTTP, and schema invariants."""

import json
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from mcp.shared.inbound import encode_header_value
from pydantic import SecretStr

from ast_mcp_guard.engine import (
    CreditLedgerError,
    EngineErrorCode,
    PolicyDecisionOutcome,
    PolicyEvaluationDecision,
)
from ast_mcp_guard.facts import JsonFixtureFactsProvider
from ast_mcp_guard.ledger import (
    AuditLogEntry,
    DuplicateSettlementError,
    InMemoryCreditLedger,
    PostgresCreditLedger,
    SettlementResult,
)
from ast_mcp_guard.mcp import MCPServerConfig, create_app


def _mint_test_jwt(
    signing_key: Ed25519PrivateKey,
    *,
    subject: str = "agent-ledger-test",
    tenant_id: str = "tenant-ledger-a",
) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": "https://idp.example.test",
            "aud": "http://localhost:8000/mcp",
            "sub": subject,
            "client_id": f"client-{subject}",
            "tenant_id": tenant_id,
            "scope": "sla:evaluate",
            "iat": now,
            "exp": now + 300,
            "jti": secrets.token_hex(8),
        },
        signing_key,
        algorithm="EdDSA",
    )


def _ledger_facts_provider(period: str) -> JsonFixtureFactsProvider:
    closed_iso = (
        (datetime.now(UTC) - timedelta(days=2))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    payload = {
        "accounts": [
            {
                "account_id": "acct_LEDGER01",
                "tenant_id": "tenant-ledger-a",
                "status": "active",
                "service_tier": "enterprise_standard",
            }
        ],
        "incidents": [
            {
                "incident_id": "inc_LEDGER01",
                "account_id": "acct_LEDGER01",
                "verified": True,
                "cause": "provider_network_failure",
                "closed_at": closed_iso,
                "billing_period": period,
                "total_minutes": 43200,
                "downtime_minutes": 216,
            }
        ],
        "invoices": [
            {
                "account_id": "acct_LEDGER01",
                "billing_period": period,
                "amount_usd": "4000.00",
            }
        ],
    }
    return JsonFixtureFactsProvider.from_json(json.dumps(payload))


def _mcp_call_headers(bearer: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {bearer}",
        "Origin": "http://localhost:8000",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
        "Mcp-Name": encode_header_value("evaluate_sla_credit"),
    }


def _mcp_call_body(trace_id: str, period: str) -> dict[str, object]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "evaluate_sla_credit",
            "arguments": {
                "trace_id": trace_id,
                "account_id": "acct_LEDGER01",
                "incident_id": "inc_LEDGER01",
                "billing_period": period,
            },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        },
    }


def test_in_memory_credit_ledger_totals_isolation_audit_and_validation() -> None:
    """Verify InMemoryCreditLedger sums, isolates periods, logs audits, and fails closed."""
    fixed_now = datetime(2026, 12, 17, 15, 0, tzinfo=UTC)
    ledger = InMemoryCreditLedger(now_fn=lambda: fixed_now)

    assert ledger.settled_total("acct_ALPHA0001", "2026-12") == Decimal("0.00")
    assert ledger.is_settled("acct_ALPHA0001", "inc_ALPHA0001", "2026-12") is False

    s1 = ledger.settle(
        account_id="acct_ALPHA0001",
        incident_id="inc_ALPHA0001",
        billing_period="2026-12",
        net_credit_usd=Decimal("125.50"),
        trace_id="trace-1",
        principal_subject="agent-1",
    )
    assert UUID(s1.settlement_id).version == 7
    assert s1.settled_at == fixed_now
    assert ledger.is_settled("acct_ALPHA0001", "inc_ALPHA0001", "2026-12") is True

    s2 = ledger.settle(
        account_id="acct_ALPHA0001",
        incident_id="inc_ALPHA0002",
        billing_period="2026-12",
        net_credit_usd=Decimal("74.50"),
        trace_id="trace-2",
        principal_subject="agent-2",
        approval_id="apr-001",
    )
    assert s2.approval_id == "apr-001"
    assert ledger.settled_total("acct_ALPHA0001", "2026-12") == Decimal("200.00")
    assert ledger.settled_total("acct_ALPHA0001", "2026-11") == Decimal("0.00")
    assert ledger.settled_total("acct_BETA00001", "2026-12") == Decimal("0.00")

    audit_rows = ledger.audit_rows()
    assert len(audit_rows) == 2
    assert audit_rows[0].decision_code == "ledger_settlement"
    assert audit_rows[0].matched_rule_id is None
    assert audit_rows[1].approval_verified is True

    with pytest.raises(DuplicateSettlementError):
        ledger.settle(
            account_id="acct_ALPHA0001",
            incident_id="inc_ALPHA0001",
            billing_period="2026-12",
            net_credit_usd=Decimal("10.00"),
            trace_id="trace-dup",
            principal_subject="agent-3",
        )
    assert len(ledger.audit_rows()) == 2

    # Validation rejections (float, bool, negative, overflow, JSON float inside context).
    with pytest.raises(CreditLedgerError) as float_exc:
        ledger.settle(
            account_id="acct_ALPHA0001",
            incident_id="inc_ALPHA0003",
            billing_period="2026-12",
            net_credit_usd=10.5,  # type: ignore[arg-type]
            trace_id="trace-float",
            principal_subject="agent-1",
        )
    assert float_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    for bad_net in (True, Decimal("-1.00"), Decimal("10000000000.00")):
        with pytest.raises(CreditLedgerError):
            ledger.settle(
                account_id="acct_ALPHA0001",
                incident_id="inc_ALPHA0003",
                billing_period="2026-12",
                net_credit_usd=bad_net,  # type: ignore[arg-type]
                trace_id="trace-bad",
                principal_subject="agent-1",
            )

    with pytest.raises(CreditLedgerError) as json_float_exc:
        ledger.settle(
            account_id="acct_ALPHA0001",
            incident_id="inc_ALPHA0003",
            billing_period="2026-12",
            net_credit_usd=Decimal("10.00"),
            trace_id="trace-json-float",
            principal_subject="agent-1",
            audit_entry=AuditLogEntry(
                scope_id="finops_sla_v1",
                decision_code="enterprise_standard_99_00_to_99_95",
                outcome="allow",
                gross_credit_usd=Decimal("10.00"),
                net_credit_usd=Decimal("10.00"),
                evaluation_context={"observed_uptime_pct": 99.5},
                decision_payload={"executed": True},
            ),
        )
    assert json_float_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN


def test_in_memory_credit_ledger_concurrent_race_allows_single_settlement() -> None:
    """Verify 16 concurrent threads racing to settle the same incident yield exactly 1 winner."""
    ledger = InMemoryCreditLedger()
    workers = 16
    barrier = threading.Barrier(workers)

    def _attempt(index: int) -> str:
        barrier.wait(timeout=5)
        try:
            ledger.settle(
                account_id="acct_ALPHA0001",
                incident_id="inc_RACE00001",
                billing_period="2026-12",
                net_credit_usd=Decimal("400.00"),
                trace_id=f"trace-race-{index}",
                principal_subject=f"agent-{index}",
            )
        except DuplicateSettlementError:
            return "duplicate"
        return "settled"

    with ThreadPoolExecutor(max_workers=workers) as pool:
        outcomes = list(pool.map(_attempt, range(workers)))

    assert outcomes.count("settled") == 1
    assert outcomes.count("duplicate") == workers - 1
    assert ledger.settled_total("acct_ALPHA0001", "2026-12") == Decimal("400.00")
    assert len(ledger.audit_rows()) == 1


class _FakeTransaction:
    def __init__(self, conn: _FakeLedgerConnection) -> None:
        self._conn = conn

    def __enter__(self) -> _FakeTransaction:
        self._conn.tx_started += 1
        return self

    def __exit__(self, exc_type: object, _exc: object, _tb: object) -> None:
        if exc_type is None:
            self._conn.tx_committed += 1
        else:
            self._conn.tx_rolled_back += 1


class _FakeLedgerCursor:
    def __init__(self, conn: _FakeLedgerConnection) -> None:
        self._conn = conn
        self.rowcount: int = 1
        self._current_row: object = None

    def __enter__(self) -> _FakeLedgerCursor:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def execute(self, sql: str, params: object = None) -> None:
        step = len(self._conn.executed)
        self._conn.executed.append((sql, params))
        if step < len(self._conn.step_errors) and self._conn.step_errors[step] is not None:
            err = self._conn.step_errors[step]
            assert err is not None
            raise err
        if step < len(self._conn.step_rowcounts):
            self.rowcount = self._conn.step_rowcounts[step]
        else:
            self.rowcount = 1
        if step < len(self._conn.step_rows):
            self._current_row = self._conn.step_rows[step]
        else:
            self._current_row = None

    def fetchone(self) -> object:
        return self._current_row


class _FakeLedgerConnection:
    def __init__(
        self,
        *,
        step_rows: list[object] | None = None,
        step_errors: list[Exception | None] | None = None,
        step_rowcounts: list[int] | None = None,
    ) -> None:
        self.step_rows = step_rows if step_rows is not None else []
        self.step_errors = step_errors if step_errors is not None else []
        self.step_rowcounts = step_rowcounts if step_rowcounts is not None else []
        self.executed: list[tuple[str, object]] = []
        self.tx_started = 0
        self.tx_committed = 0
        self.tx_rolled_back = 0

    def __enter__(self) -> _FakeLedgerConnection:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction(self)

    def cursor(self) -> _FakeLedgerCursor:
        return _FakeLedgerCursor(self)


def test_postgres_credit_ledger_sql_transactions_rollback_and_errors() -> None:
    """Verify PostgresCreditLedger INSERT ON CONFLICT RETURNING + single-tx audit log."""
    insert_sql = PostgresCreditLedger.INSERT_SETTLEMENT_SQL
    assert "INSERT INTO sla_credit_ledger" in insert_sql
    assert "ON CONFLICT (account_id, incident_id, billing_period) DO NOTHING" in insert_sql
    assert "RETURNING" in insert_sql
    assert "INSERT INTO execution_audit_log" in PostgresCreditLedger.INSERT_AUDIT_LOG_SQL
    assert "decision_code" in PostgresCreditLedger.INSERT_AUDIT_LOG_SQL

    with pytest.raises(CreditLedgerError) as dsn_exc:
        PostgresCreditLedger("sqlite:///local.db")
    assert dsn_exc.value.code == EngineErrorCode.LEDGER_LOAD_ERROR

    with pytest.raises(CreditLedgerError):
        PostgresCreditLedger(
            "postgresql://ast_guard_app:pw@localhost:5432/guard", connect_timeout=0
        )

    settled_at = datetime(2026, 12, 17, 16, 0, tzinfo=UTC)
    settlement_uuid = "019b1234-5678-7abc-8def-0123456789ab"
    success_conn = _FakeLedgerConnection(
        step_rows=[
            (
                settlement_uuid,
                "acct_ALPHA0001",
                "inc_ALPHA0001",
                "2026-12",
                Decimal("400.00"),
                "trace-pg-1",
                "agent-1",
                None,
                settled_at,
            ),
            None,
        ]
    )
    audit_entry = AuditLogEntry(
        scope_id="finops_sla_v1",
        matched_rule_id="enterprise_standard_99_00_to_99_95",
        decision_code="enterprise_standard_99_00_to_99_95",
        outcome="allow",
        gross_credit_usd=Decimal("400.00"),
        net_credit_usd=Decimal("400.00"),
        evaluation_context={"observed_uptime_pct": Decimal("99.5000")},
        decision_payload={"executed": True, "net_credit_usd": Decimal("400.00")},
    )
    result = PostgresCreditLedger.settle_from_connection(
        success_conn,  # type: ignore[arg-type]
        account_id="acct_ALPHA0001",
        incident_id="inc_ALPHA0001",
        billing_period="2026-12",
        net_credit_usd=Decimal("400.00"),
        trace_id="trace-pg-1",
        principal_subject="agent-1",
        audit_entry=audit_entry,
    )
    assert result.settlement_id == settlement_uuid
    assert result.settled_at == settled_at
    assert success_conn.tx_started == 1
    assert success_conn.tx_committed == 1
    assert success_conn.tx_rolled_back == 0
    assert len(success_conn.executed) == 2

    # Conflict (ON CONFLICT DO NOTHING -> fetchone() is None) rolls back and skips audit insert.
    conflict_conn = _FakeLedgerConnection(step_rows=[None])
    with pytest.raises(DuplicateSettlementError):
        PostgresCreditLedger.settle_from_connection(
            conflict_conn,  # type: ignore[arg-type]
            account_id="acct_ALPHA0001",
            incident_id="inc_ALPHA0001",
            billing_period="2026-12",
            net_credit_usd=Decimal("400.00"),
            trace_id="trace-pg-dup",
            principal_subject="agent-1",
        )
    assert conflict_conn.tx_started == 1
    assert conflict_conn.tx_rolled_back == 1
    assert conflict_conn.tx_committed == 0
    assert len(conflict_conn.executed) == 1

    # Audit insert failure rolls back the entire transaction including settlement.
    audit_fail_conn = _FakeLedgerConnection(
        step_rows=[
            {
                "settlement_id": settlement_uuid,
                "account_id": "acct_ALPHA0001",
                "incident_id": "inc_ALPHA0001",
                "billing_period": "2026-12",
                "net_credit_usd": Decimal("400.00"),
                "trace_id": "trace-pg-fail",
                "principal_subject": "agent-1",
                "approval_id": None,
                "settled_at": settled_at,
            }
        ],
        step_errors=[None, psycopg.IntegrityError("audit FK failure")],
    )
    with pytest.raises(CreditLedgerError) as settle_err:
        PostgresCreditLedger.settle_from_connection(
            audit_fail_conn,  # type: ignore[arg-type]
            account_id="acct_ALPHA0001",
            incident_id="inc_ALPHA0001",
            billing_period="2026-12",
            net_credit_usd=Decimal("400.00"),
            trace_id="trace-pg-fail",
            principal_subject="agent-1",
        )
    assert settle_err.value.code == EngineErrorCode.LEDGER_SETTLEMENT_ERROR
    assert audit_fail_conn.tx_rolled_back == 1
    assert audit_fail_conn.tx_committed == 0

    # Unexpected audit rowcount rolls back transaction.
    bad_rowcount_conn = _FakeLedgerConnection(
        step_rows=[
            (
                settlement_uuid,
                "acct_ALPHA0001",
                "inc_ALPHA0001",
                "2026-12",
                Decimal("400.00"),
                "trace-pg-rc",
                "agent-1",
                None,
                settled_at,
            ),
            None,
        ],
        step_rowcounts=[1, 0],
    )
    with pytest.raises(CreditLedgerError):
        PostgresCreditLedger.settle_from_connection(
            bad_rowcount_conn,  # type: ignore[arg-type]
            account_id="acct_ALPHA0001",
            incident_id="inc_ALPHA0001",
            billing_period="2026-12",
            net_credit_usd=Decimal("400.00"),
            trace_id="trace-pg-rc",
            principal_subject="agent-1",
        )
    assert bad_rowcount_conn.tx_rolled_back == 1

    # Read methods (tuple, mapping, float rejection, and psycopg.connect delegation).
    assert (
        PostgresCreditLedger.is_settled_from_connection(
            _FakeLedgerConnection(step_rows=[(1,)]),  # type: ignore[arg-type]
            "acct_ALPHA0001",
            "inc_ALPHA0001",
            "2026-12",
        )
        is True
    )
    assert (
        PostgresCreditLedger.is_settled_from_connection(
            _FakeLedgerConnection(step_rows=[None]),  # type: ignore[arg-type]
            "acct_ALPHA0001",
            "inc_ALPHA0001",
            "2026-12",
        )
        is False
    )
    assert PostgresCreditLedger.settled_total_from_connection(
        _FakeLedgerConnection(step_rows=[{"total_usd": Decimal("350.00")}]),  # type: ignore[arg-type]
        "acct_ALPHA0001",
        "2026-12",
    ) == Decimal("350.00")

    with pytest.raises(CreditLedgerError) as float_read_exc:
        PostgresCreditLedger.settled_total_from_connection(
            _FakeLedgerConnection(step_rows=[(350.5,)]),  # type: ignore[arg-type]
            "acct_ALPHA0001",
            "2026-12",
        )
    assert float_read_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    pg_ledger = PostgresCreditLedger("postgresql://ast_guard_app:pw@localhost:5432/guard")
    with patch(
        "ast_mcp_guard.ledger.postgres_ledger.psycopg.connect",
        return_value=_FakeLedgerConnection(step_rows=[(Decimal("100.00"),)]),
    ):
        assert pg_ledger.settled_total("acct_ALPHA0001", "2026-12") == Decimal("100.00")


class _FailingSettleLedger:
    def is_settled(self, account_id: str, incident_id: str, billing_period: str) -> bool:
        _ = (account_id, incident_id, billing_period)
        return False

    def settled_total(self, account_id: str, billing_period: str) -> Decimal:
        _ = (account_id, billing_period)
        return Decimal("0.00")

    def settle(self, **_kwargs: object) -> SettlementResult:
        raise CreditLedgerError(
            EngineErrorCode.LEDGER_SETTLEMENT_ERROR,
            "Simulated ledger failure",
        )


class _RacingDuplicateLedger:
    def is_settled(self, account_id: str, incident_id: str, billing_period: str) -> bool:
        _ = (account_id, incident_id, billing_period)
        return False

    def settled_total(self, account_id: str, billing_period: str) -> Decimal:
        _ = (account_id, billing_period)
        return Decimal("0.00")

    def settle(
        self,
        *,
        account_id: str,
        incident_id: str,
        billing_period: str,
        **_kwargs: object,
    ) -> SettlementResult:
        raise DuplicateSettlementError(account_id, incident_id, billing_period)


def test_mcp_server_never_returns_executed_true_when_settle_fails_or_races() -> None:
    """Verify GuardMCPServer fails closed on ledger errors and maps settle races to deny."""
    signing_key = Ed25519PrivateKey.generate()
    public_pem = (
        signing_key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    cfg = MCPServerConfig(
        hmac_secret=SecretStr(secrets.token_hex(32)),
        oauth_issuer="https://idp.example.test",
        resource_server_url="http://localhost:8000/mcp",
        oauth_public_key_pem=public_pem,
    )
    period = (datetime.now(UTC) - timedelta(days=2)).strftime("%Y-%m")
    facts = _ledger_facts_provider(period)
    bearer = _mint_test_jwt(signing_key)

    fail_app = create_app(cfg, facts_provider=facts, credit_ledger=_FailingSettleLedger())
    with TestClient(fail_app, base_url="http://localhost:8000") as client:
        resp = client.post(
            "/mcp", headers=_mcp_call_headers(bearer), json=_mcp_call_body("t1", period)
        )
    assert resp.status_code == 200
    fail_result = resp.json()["result"]
    assert fail_result["isError"] is True
    assert fail_result["structuredContent"]["error_code"] == "LEDGER_SETTLEMENT_ERROR"
    assert fail_result["structuredContent"].get("executed") is not True

    race_app = create_app(cfg, facts_provider=facts, credit_ledger=_RacingDuplicateLedger())
    with TestClient(race_app, base_url="http://localhost:8000") as client:
        race_resp = client.post(
            "/mcp",
            headers=_mcp_call_headers(bearer),
            json=_mcp_call_body("t2", period),
        )
    assert race_resp.status_code == 200
    race_sc = race_resp.json()["result"]["structuredContent"]
    assert race_sc["executed"] is False
    assert race_sc["outcome"] == "deny"
    assert race_sc["matched_rule_id"] == "duplicate_claim"
    assert race_sc["reason"] == "SLA credit already settled for this incident and billing period."


def test_server_audit_rule_resolution_separates_fk_rule_id_from_decision_code() -> None:
    """Synthetic rule IDs must go into decision_code with matched_rule_id=None for FK safety."""
    signing_key = Ed25519PrivateKey.generate()
    public_pem = (
        signing_key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    cfg = MCPServerConfig(
        hmac_secret=SecretStr(secrets.token_hex(32)),
        oauth_issuer="https://idp.example.test",
        resource_server_url="http://localhost:8000/mcp",
        oauth_public_key_pem=public_pem,
    )
    app = create_app(cfg)
    guard = app.state.guard

    tier_decision = PolicyEvaluationDecision(
        policy_id="finops_sla_v1",
        policy_version="1.0.0",
        outcome=PolicyDecisionOutcome.ALLOW,
        reason="ok",
        matched_rule_id=None,
        matched_tier_id="enterprise_standard_99_00_to_99_95",
        net_credit_usd=Decimal("400.00"),
    )
    assert guard._resolve_audit_rule_and_code(tier_decision) == (
        "enterprise_standard_99_00_to_99_95",
        "enterprise_standard_99_00_to_99_95",
    )

    synthetic_decision = PolicyEvaluationDecision(
        policy_id="finops_sla_v1",
        policy_version="1.0.0",
        outcome=PolicyDecisionOutcome.APPROVAL_REQUIRED,
        reason="threshold",
        matched_rule_id="human_approval_threshold",
        matched_tier_id="enterprise_standard_99_00_to_99_95",
        net_credit_usd=Decimal("600.00"),
    )
    assert guard._resolve_audit_rule_and_code(synthetic_decision) == (
        "enterprise_standard_99_00_to_99_95",
        "human_approval_threshold",
    )

    synthetic_only = PolicyEvaluationDecision(
        policy_id="finops_sla_v1",
        policy_version="1.0.0",
        outcome=PolicyDecisionOutcome.DENY,
        reason="unsupported",
        matched_rule_id="unsupported_service_tier",
    )
    assert guard._resolve_audit_rule_and_code(synthetic_only) == (
        None,
        "unsupported_service_tier",
    )


def test_db_00_roles_and_03_ledger_schema_invariants() -> None:
    """Verify db/00_roles.sql and db/03_ledger_schema.sql least-privilege and 3NF invariants."""
    roles_sql = Path("db/00_roles.sql").read_text(encoding="utf-8")
    assert "cascade" not in roles_sql.lower()
    assert "password" not in roles_sql.lower()
    assert "CREATE ROLE ast_guard_app" in roles_sql
    assert "NOSUPERUSER" in roles_sql
    assert "NOINHERIT" in roles_sql
    assert "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC" in roles_sql
    assert "ast_guard_app must never own schema tables" in roles_sql
    assert (
        "GRANT SELECT ON policy_scopes, policy_rules, policy_rule_parameters TO ast_guard_app"
        in roles_sql
    )
    assert "GRANT SELECT ON accounts, incidents, invoices TO ast_guard_app" in roles_sql
    assert "GRANT INSERT ON execution_audit_log TO ast_guard_app" in roles_sql
    assert "GRANT SELECT, INSERT ON sla_credit_ledger TO ast_guard_app" in roles_sql

    ledger_sql = Path("db/03_ledger_schema.sql").read_text(encoding="utf-8")
    assert "cascade" not in ledger_sql.lower()
    assert "CREATE TABLE IF NOT EXISTS sla_credit_ledger" in ledger_sql
    assert "DEFAULT uuidv7()" in ledger_sql
    assert "UNIQUE (account_id, incident_id, billing_period)" in ledger_sql
    assert "NUMERIC(12, 2) NOT NULL CHECK (net_credit_usd >= 0)" in ledger_sql
    assert "ON DELETE RESTRICT" in ledger_sql
    assert "ON UPDATE RESTRICT" in ledger_sql
    assert "BEFORE UPDATE OR DELETE ON sla_credit_ledger" in ledger_sql
    assert "BEFORE TRUNCATE ON sla_credit_ledger" in ledger_sql
    assert "ADD COLUMN IF NOT EXISTS decision_code TEXT NOT NULL" in ledger_sql
