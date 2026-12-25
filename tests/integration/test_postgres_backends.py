"""Real-PostgreSQL integration tests for the ledger, approval, policy, and facts backends.

The whole module is skipped unless AST_MCP_GUARD_TEST_POSTGRES_ADMIN_DSN holds a superuser
DSN (postgresql:// URI) of a disposable PostgreSQL 18 server. A fresh database is created
from db/00_roles.sql .. db/04_approvals_schema.sql exactly as shipped and dropped afterwards.
The application under test always connects as the least-privilege role ast_guard_app; the
admin connection is used only to build the schema, seed facts, and inspect stored rows.
"""

import importlib.util
import os
import secrets
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import quote

import psycopg
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import SecretStr

from ast_mcp_guard.approvals import (
    ApprovalConflictError,
    ApprovalRecord,
    ApprovalStatus,
    PostgresApprovalRepository,
)
from ast_mcp_guard.ledger import PostgresCreditLedger
from ast_mcp_guard.mcp.config import MCPServerConfig
from ast_mcp_guard.mcp.server import create_app

ADMIN_DSN_ENV = "AST_MCP_GUARD_TEST_POSTGRES_ADMIN_DSN"
APP_ROLE = "ast_guard_app"
REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_FILES = (
    "00_roles.sql",
    "01_policy_schema.sql",
    "02_facts_schema.sql",
    "03_ledger_schema.sql",
    "04_approvals_schema.sql",
)
WAIT_SECONDS = 30

pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(
        not os.environ.get(ADMIN_DSN_ENV),
        reason=f"{ADMIN_DSN_ENV} is not set; real-PostgreSQL integration tests are skipped",
    ),
]


def _load_security_contract() -> ModuleType:
    """Import tests/security/sec_contract.py by path (tests/ has no packages)."""
    loaded = sys.modules.get("sec_contract")
    if loaded is not None:
        return loaded
    contract_path = REPO_ROOT / "tests" / "security" / "sec_contract.py"
    spec = importlib.util.spec_from_file_location("sec_contract", contract_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load security contract helpers from {contract_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["sec_contract"] = module
    spec.loader.exec_module(module)
    return module


sec = _load_security_contract()
Contract = sec.Contract


@dataclass(frozen=True)
class PostgresEnv:
    """Connection strings for one disposable integration database."""

    admin_conninfo: str
    app_dsn: str

    def query(self, statement: str, params: Sequence[object] = ()) -> list[tuple[object, ...]]:
        """Run a parameterised statement as the admin user and return all rows."""
        with psycopg.connect(self.admin_conninfo, autocommit=True) as conn:
            return conn.execute(statement, params).fetchall()

    def execute(self, statement: str, params: Sequence[object] = ()) -> None:
        """Run a parameterised statement as the admin user."""
        with psycopg.connect(self.admin_conninfo, autocommit=True) as conn:
            conn.execute(statement, params)

    def ledger_rows(self, account_id: str) -> list[tuple[object, ...]]:
        """Return (incident_id, net_credit_usd, trace_id, approval_id) rows of an account."""
        return self.query(
            "SELECT incident_id, net_credit_usd, trace_id, approval_id "
            "FROM sla_credit_ledger WHERE account_id = %s ORDER BY settled_at, settlement_id",
            (account_id,),
        )

    def ledger_total(self, account_id: str) -> Decimal:
        """Return the settled total of an account across all of its ledger rows."""
        rows = self.query(
            "SELECT COALESCE(SUM(net_credit_usd), 0.00) FROM sla_credit_ledger "
            "WHERE account_id = %s",
            (account_id,),
        )
        total = rows[0][0]
        assert isinstance(total, Decimal)
        return total

    def audit_rows(self, trace_ids: Sequence[str]) -> list[tuple[object, ...]]:
        """Return (trace_id, outcome, net_credit_usd, approval_verified, approver_id) rows."""
        return self.query(
            "SELECT trace_id, outcome, net_credit_usd, approval_verified, approver_id "
            "FROM execution_audit_log WHERE trace_id = ANY(%s) ORDER BY evaluated_at, audit_id",
            (list(trace_ids),),
        )

    def approval_rows(self, account_id: str) -> list[tuple[object, ...]]:
        """Return (approval_id, status, net_credit_usd, approver_subject) rows of an account."""
        return self.query(
            "SELECT approval_id::text, status, net_credit_usd, approver_subject "
            "FROM approvals WHERE account_id = %s ORDER BY created_at, approval_id",
            (account_id,),
        )

    def wait_past_expiry(self, approval_id: str) -> None:
        """Block until the database clock is past expires_at; the host clock may step back."""
        deadline = time.monotonic() + WAIT_SECONDS
        while self.query(
            "SELECT expires_at >= clock_timestamp() FROM approvals WHERE approval_id = %s",
            (approval_id,),
        ) != [(False,)]:
            assert time.monotonic() < deadline, "approval did not expire in time"
            time.sleep(0.05)


@dataclass(frozen=True)
class SeededAccount:
    """One seeded active account with an invoice and verified provider-fault incidents."""

    account_id: str
    incident_ids: tuple[str, ...]


@pytest.fixture(scope="session")
def pg_env() -> Iterator[PostgresEnv]:
    """Create a fresh database from db/*.sql as shipped; drop it after the session."""
    admin_dsn = os.environ[ADMIN_DSN_ENV]
    admin_params = conninfo_to_dict(admin_dsn)
    database = f"amg_it_{secrets.token_hex(8)}"
    app_password = secrets.token_hex(24)
    host = str(admin_params.get("host") or "localhost")
    port = str(admin_params.get("port") or "5432")

    with psycopg.connect(admin_dsn, autocommit=True) as server:
        server.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
    admin_conninfo = make_conninfo(admin_dsn, dbname=database)
    try:
        with psycopg.connect(admin_conninfo, autocommit=True) as conn:
            for file_name in SCHEMA_FILES:
                conn.execute((REPO_ROOT / "db" / file_name).read_text(encoding="utf-8"))
            conn.execute(
                sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                    sql.Identifier(APP_ROLE), sql.Literal(app_password)
                )
            )
        yield PostgresEnv(
            admin_conninfo=admin_conninfo,
            app_dsn=(
                f"postgresql://{APP_ROLE}:{quote(app_password, safe='')}@{host}:{port}/{database}"
            ),
        )
    finally:
        with psycopg.connect(admin_dsn, autocommit=True) as server:
            server.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(database))
            )
            server.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(APP_ROLE)))


@pytest.fixture(scope="session")
def harness(tmp_path_factory: pytest.TempPathFactory) -> Any:
    """Token-minting harness; its signing key and HMAC secret are shared by every app."""
    return sec.SecurityHarness(tmp_path_factory.mktemp("pg-harness"), with_facts=False)


def _config(pg_env: PostgresEnv, harness: Any, **overrides: object) -> MCPServerConfig:
    """Return the harness configuration pointed at PostgreSQL as ast_guard_app."""
    settings = {
        **harness.config.model_dump(),
        "postgres_dsn": SecretStr(pg_env.app_dsn),
        **overrides,
    }
    return MCPServerConfig(**settings)


def _seed_account(
    pg_env: PostgresEnv,
    harness: Any,
    *,
    invoice_usd: str,
    incidents: int,
    service_tier: str = "enterprise_critical",
    downtime_minutes: int = 60,
) -> SeededAccount:
    """Seed one tenant-alpha account, its invoice, and incidents closed two days ago."""
    period = harness.period
    closed_at = datetime.now(UTC) - timedelta(days=2)
    account_id = f"acct_{secrets.token_hex(6).upper()}"
    incident_ids = tuple(f"inc_{secrets.token_hex(6).upper()}" for _ in range(incidents))
    with psycopg.connect(pg_env.admin_conninfo) as conn:
        conn.execute(
            "INSERT INTO accounts (account_id, tenant_id, status, service_tier) "
            "VALUES (%s, %s, 'active', %s)",
            (account_id, Contract.TENANT_ALPHA, service_tier),
        )
        conn.execute(
            "INSERT INTO invoices (account_id, billing_period, amount_usd) VALUES (%s, %s, %s)",
            (account_id, period, Decimal(invoice_usd)),
        )
        for incident_id in incident_ids:
            conn.execute(
                "INSERT INTO incidents (incident_id, account_id, verified, cause, closed_at, "
                "billing_period, total_minutes, downtime_minutes) "
                "VALUES (%s, %s, TRUE, 'provider_network_failure', %s, %s, 43200, %s)",
                (incident_id, account_id, closed_at, period, downtime_minutes),
            )
    return SeededAccount(account_id=account_id, incident_ids=incident_ids)


def _trace(label: str) -> str:
    return f"it-{label}-{secrets.token_hex(4)}"


def _client(app: FastAPI) -> TestClient:
    return TestClient(app, base_url=Contract.BASE_URL)


def _run_concurrently[T](workers: Sequence[Callable[[], T]]) -> list[T]:
    """Run every worker on its own thread and return the results in worker order."""
    with ThreadPoolExecutor(max_workers=len(workers)) as pool:
        futures = [pool.submit(worker) for worker in workers]
        return [future.result(timeout=4 * WAIT_SECONDS) for future in futures]


class FirstReadBarrierLedger(PostgresCreditLedger):
    """PostgresCreditLedger whose first settled_total read waits for the racing instances."""

    def __init__(self, dsn: str, *, barrier: threading.Barrier, default_scope_id: str) -> None:
        super().__init__(dsn, default_scope_id=default_scope_id)
        self._barrier = barrier
        self._waited = False

    def settled_total(self, account_id: str, billing_period: str) -> Decimal:
        total = super().settled_total(account_id, billing_period)
        if not self._waited:
            self._waited = True
            self._barrier.wait(timeout=WAIT_SECONDS)
        return total


class BarrierApprovalRepository(PostgresApprovalRepository):
    """PostgresApprovalRepository whose open_claim_approval calls start at the same time."""

    def __init__(self, dsn: str, *, barrier: threading.Barrier, default_scope_id: str) -> None:
        super().__init__(dsn, default_scope_id=default_scope_id)
        self._barrier = barrier

    def open_claim_approval(self, record: ApprovalRecord) -> ApprovalRecord:
        self._barrier.wait(timeout=WAIT_SECONDS)
        return super().open_claim_approval(record)


def _racing_ledger_app(
    pg_env: PostgresEnv,
    config: MCPServerConfig,
    barrier: threading.Barrier,
) -> FastAPI:
    return create_app(
        config,
        credit_ledger=FirstReadBarrierLedger(
            pg_env.app_dsn,
            barrier=barrier,
            default_scope_id=config.default_policy_id,
        ),
    )


def _call_on_own_app(
    app: FastAPI,
    bearer: str,
    arguments: dict[str, object],
    *,
    request_state: str | None = None,
) -> dict[str, object]:
    """Call the tool once through a dedicated app instance (one lifespan per instance)."""
    with _client(app) as client:
        status, payload = sec.call_tool(client, bearer, arguments, request_state=request_state)
    assert status in (200, 400), payload
    return payload


@dataclass(frozen=True)
class CapRaceOutcome:
    """Result of two instances racing two incidents of one account against a 600.00 cap."""

    account: SeededAccount
    payloads: tuple[dict[str, object], dict[str, object]]
    trace_ids: tuple[str, str]


@pytest.fixture(scope="module", params=["read committed", "repeatable read", "serializable"])
def cap_race(
    request: pytest.FixtureRequest,
    pg_env: PostgresEnv,
    harness: Any,
) -> CapRaceOutcome:
    """Race two app instances on two different incidents of one account.

    Invoice 2000.00, enterprise_critical, 60 of 43200 minutes down: 400.00 per incident
    against a 600.00 monthly cap. Both instances read a settled total of 0.00 before either
    settles, which is the interleaving that used to settle 800.00. The result must not
    depend on the server's default transaction isolation level.
    """
    isolation_option = "-c default_transaction_isolation=" + request.param.replace(" ", "\\ ")
    pg_env = replace(pg_env, app_dsn=f"{pg_env.app_dsn}?options={quote(isolation_option, safe='')}")
    with psycopg.connect(pg_env.app_dsn) as conn:
        assert conn.execute("SHOW transaction_isolation").fetchone() == (request.param,)
    account = _seed_account(pg_env, harness, invoice_usd="2000.00", incidents=3)
    config = _config(pg_env, harness)
    barrier = threading.Barrier(2)
    bearer = harness.mint(subject="agent-race")
    trace_ids = (_trace("cap-race-a"), _trace("cap-race-b"))
    apps = [_racing_ledger_app(pg_env, config, barrier) for _ in trace_ids]

    def _worker(index: int) -> Callable[[], dict[str, object]]:
        arguments = harness.claim_args(
            account.account_id, account.incident_ids[index], trace_ids[index]
        )
        return lambda: _call_on_own_app(apps[index], bearer, arguments)

    first, second = _run_concurrently([_worker(0), _worker(1)])
    return CapRaceOutcome(account=account, payloads=(first, second), trace_ids=trace_ids)


def test_autonomous_claim_settles_exactly_once(pg_env: PostgresEnv, harness: Any) -> None:
    account = _seed_account(pg_env, harness, invoice_usd="2000.00", incidents=1)
    incident_id = account.incident_ids[0]
    bearer = harness.mint(subject="agent-1")
    first_trace, second_trace = _trace("once-a"), _trace("once-b")

    with _client(create_app(_config(pg_env, harness))) as client:
        _, first = sec.call_tool(
            client,
            bearer,
            harness.claim_args(account.account_id, incident_id, first_trace),
        )
        _, second = sec.call_tool(
            client,
            bearer,
            harness.claim_args(account.account_id, incident_id, second_trace),
        )

    assert sec.structured(first).get("executed") is True
    assert sec.structured(first).get("outcome") == "allow"
    assert sec.structured(first).get("net_credit_usd") == "400.00"
    assert sec.structured(second).get("executed") is False
    assert sec.structured(second).get("outcome") == "deny"
    assert sec.structured(second).get("matched_rule_id") == "duplicate_claim"

    assert pg_env.ledger_rows(account.account_id) == [
        (incident_id, Decimal("400.00"), first_trace, None)
    ]
    assert pg_env.audit_rows([first_trace, second_trace]) == [
        (first_trace, "allow", Decimal("400.00"), False, None)
    ]


def test_full_approval_workflow(pg_env: PostgresEnv, harness: Any) -> None:
    # Invoice 5000.00 at the 20 % tier: 1000.00, above the 500.00 approval threshold.
    account = _seed_account(pg_env, harness, invoice_usd="5000.00", incidents=1)
    incident_id = account.incident_ids[0]
    requester = harness.mint(subject="agent-1")
    approver = harness.mint(subject="finops-approver-1", scopes=(Contract.APPROVE_SCOPE,))
    trace_id = _trace("approval")
    arguments = harness.claim_args(account.account_id, incident_id, trace_id)

    with _client(create_app(_config(pg_env, harness))) as client:
        _, first = sec.call_tool(client, requester, arguments)
        first_result = sec.result_of(first)
        assert first_result.get("resultType") == "input_required"
        request_state = str(first_result["requestState"])
        approval_id = str(first_result["_meta"]["approval_id"])
        assert pg_env.approval_rows(account.account_id) == [
            (approval_id, "pending", Decimal("1000.00"), None)
        ]

        _, pending_retry = sec.call_tool(
            client, requester, arguments, request_id=2, request_state=request_state
        )
        assert sec.result_of(pending_retry).get("resultType") == "input_required"
        assert pg_env.ledger_rows(account.account_id) == []

        assert sec.decide(client, approver, approval_id, approved=True) == 200
        assert pg_env.approval_rows(account.account_id) == [
            (approval_id, "approved", Decimal("1000.00"), "finops-approver-1")
        ]

        _, executed = sec.call_tool(
            client, requester, arguments, request_id=3, request_state=request_state
        )
        content = sec.structured(executed)
        assert content.get("executed") is True
        assert content.get("net_credit_usd") == "1000.00"
        assert content.get("approval_verified") is True
        assert content.get("approver_id") == "finops-approver-1"

        _, replay = sec.call_tool(
            client, requester, arguments, request_id=4, request_state=request_state
        )
        assert sec.error_code(replay) == "APPROVAL_CONSUMED"
        assert sec.structured(replay).get("executed") is not True

    assert pg_env.approval_rows(account.account_id) == [
        (approval_id, "consumed", Decimal("1000.00"), "finops-approver-1")
    ]
    assert pg_env.ledger_rows(account.account_id) == [
        (incident_id, Decimal("1000.00"), trace_id, approval_id)
    ]
    assert pg_env.audit_rows([trace_id]) == [
        (trace_id, "allow", Decimal("1000.00"), True, "finops-approver-1")
    ]


def test_monthly_cap_holds_when_two_instances_race_on_different_incidents(
    pg_env: PostgresEnv,
    cap_race: CapRaceOutcome,
) -> None:
    contents = [sec.structured(payload) for payload in cap_race.payloads]
    assert [content.get("executed") for content in contents] == [True, True]
    assert sorted(str(content.get("net_credit_usd")) for content in contents) == [
        "200.00",
        "400.00",
    ]
    capped = next(c for c in contents if c.get("net_credit_usd") == "200.00")
    assert capped.get("capped") is True
    assert capped.get("gross_credit_usd") == "400.00"

    account_id = cap_race.account.account_id
    assert pg_env.ledger_total(account_id) == Decimal("600.00")
    assert sorted(row[1] for row in pg_env.ledger_rows(account_id)) == [
        Decimal("200.00"),
        Decimal("400.00"),
    ]
    assert {row[0] for row in pg_env.ledger_rows(account_id)} == set(
        cap_race.account.incident_ids[:2]
    )
    assert sorted(row[2] for row in pg_env.audit_rows(cap_race.trace_ids)) == [
        Decimal("200.00"),
        Decimal("400.00"),
    ]


def test_claim_after_cap_is_exhausted_is_denied_without_a_ledger_row(
    pg_env: PostgresEnv,
    harness: Any,
    cap_race: CapRaceOutcome,
) -> None:
    account_id = cap_race.account.account_id
    rows_before = pg_env.ledger_rows(account_id)
    assert pg_env.ledger_total(account_id) == Decimal("600.00")
    trace_id = _trace("cap-exhausted")

    with _client(create_app(_config(pg_env, harness))) as client:
        _, third = sec.call_tool(
            client,
            harness.mint(subject="agent-race"),
            harness.claim_args(account_id, cap_race.account.incident_ids[2], trace_id),
        )

    content = sec.structured(third)
    assert content.get("outcome") == "deny"
    assert content.get("matched_rule_id") == "monthly_cap_exhausted"
    assert content.get("executed") is False
    assert content.get("net_credit_usd") == "0.00"
    assert content.get("gross_credit_usd") == "400.00"
    assert content.get("remaining_cap_usd") == "0.00"
    assert pg_env.ledger_rows(account_id) == rows_before
    assert pg_env.ledger_total(account_id) == Decimal("600.00")
    assert pg_env.audit_rows([trace_id]) == []


def test_same_incident_settles_once_across_concurrent_instances(
    pg_env: PostgresEnv,
    harness: Any,
) -> None:
    workers = 4
    account = _seed_account(pg_env, harness, invoice_usd="2000.00", incidents=1)
    incident_id = account.incident_ids[0]
    config = _config(pg_env, harness)
    barrier = threading.Barrier(workers)
    trace_ids = [_trace(f"same-incident-{index}") for index in range(workers)]
    apps = [_racing_ledger_app(pg_env, config, barrier) for _ in range(workers)]

    def _worker(index: int) -> Callable[[], dict[str, object]]:
        bearer = harness.mint(subject=f"agent-{index}")
        arguments = harness.claim_args(account.account_id, incident_id, trace_ids[index])
        return lambda: _call_on_own_app(apps[index], bearer, arguments)

    payloads = _run_concurrently([_worker(index) for index in range(workers)])

    contents = [sec.structured(payload) for payload in payloads]
    executed = [content for content in contents if content.get("executed") is True]
    assert len(executed) == 1
    assert executed[0].get("net_credit_usd") == "400.00"
    losers = [content for content in contents if content.get("executed") is not True]
    assert [content.get("matched_rule_id") for content in losers] == ["duplicate_claim"] * (
        workers - 1
    )
    assert [content.get("outcome") for content in losers] == ["deny"] * (workers - 1)

    ledger_rows = pg_env.ledger_rows(account.account_id)
    assert len(ledger_rows) == 1
    assert ledger_rows[0][:2] == (incident_id, Decimal("400.00"))
    assert ledger_rows[0][2] == executed[0].get("trace_id")
    assert len(pg_env.audit_rows(trace_ids)) == 1


def test_concurrent_first_round_calls_open_one_pending_approval(
    pg_env: PostgresEnv,
    harness: Any,
) -> None:
    workers = 4
    account = _seed_account(pg_env, harness, invoice_usd="5000.00", incidents=1)
    incident_id = account.incident_ids[0]
    config = _config(pg_env, harness)
    barrier = threading.Barrier(workers)
    arguments = harness.claim_args(account.account_id, incident_id, _trace("dedupe"))
    apps = [
        create_app(
            config,
            approval_repository=BarrierApprovalRepository(
                pg_env.app_dsn,
                barrier=barrier,
                default_scope_id=config.default_policy_id,
            ),
        )
        for _ in range(workers)
    ]

    def _worker(index: int) -> Callable[[], dict[str, object]]:
        bearer = harness.mint(subject="agent-1")
        return lambda: _call_on_own_app(apps[index], bearer, arguments)

    payloads = _run_concurrently([_worker(index) for index in range(workers)])

    results = [sec.result_of(payload) for payload in payloads]
    assert [result.get("resultType") for result in results] == ["input_required"] * workers
    approval_ids = {str(result["_meta"]["approval_id"]) for result in results}
    assert len(approval_ids) == 1
    (approval_id,) = approval_ids
    assert pg_env.approval_rows(account.account_id) == [
        (approval_id, "pending", Decimal("1000.00"), None)
    ]

    with _client(create_app(config)) as client:
        # A new trace_id of the same requester resumes the approval; another requester conflicts.
        _, other_trace = sec.call_tool(
            client,
            harness.mint(subject="agent-1"),
            harness.claim_args(account.account_id, incident_id, _trace("dedupe-other")),
        )
        _, other_requester = sec.call_tool(
            client,
            harness.mint(subject="agent-2"),
            harness.claim_args(account.account_id, incident_id, _trace("dedupe-rival")),
        )
    assert sec.result_of(other_trace).get("resultType") == "input_required"
    assert sec.result_of(other_trace)["_meta"]["approval_id"] == approval_id
    assert sec.error_code(other_requester) == "APPROVAL_ALREADY_PENDING"
    assert approval_id not in str(other_requester)
    assert "1000.00" not in str(other_requester)
    assert pg_env.approval_rows(account.account_id) == [
        (approval_id, "pending", Decimal("1000.00"), None)
    ]
    assert pg_env.ledger_rows(account.account_id) == []


def _new_record(
    harness: Any,
    account: SeededAccount,
    *,
    created_at: datetime,
    ttl_seconds: int = 300,
) -> ApprovalRecord:
    """Return a pending 1000.00 approval record for the first incident of account."""
    return ApprovalRecord(
        approval_id=str(uuid.uuid7()),
        tenant_id=Contract.TENANT_ALPHA,
        requester_subject="agent-1",
        requester_client_id="client-agent-1",
        tool_name=Contract.TOOL,
        arguments_sha256="a" * 64,
        account_id=account.account_id,
        incident_id=account.incident_ids[0],
        billing_period=harness.period,
        policy_id="finops_sla_v1",
        policy_version="1.0.0",
        net_credit_usd=Decimal("1000.00"),
        status=ApprovalStatus.PENDING,
        approver_subject=None,
        reason=None,
        created_at=created_at,
        expires_at=created_at + timedelta(seconds=ttl_seconds),
        decided_at=None,
    )


def test_exhausted_trace_is_replaced_by_a_new_one_after_approval(
    pg_env: PostgresEnv,
    harness: Any,
) -> None:
    account = _seed_account(pg_env, harness, invoice_usd="5000.00", incidents=1)
    incident_id = account.incident_ids[0]
    requester = harness.mint(subject="agent-1")
    approver = harness.mint(subject="finops-approver-1", scopes=(Contract.APPROVE_SCOPE,))
    first_trace, second_trace = _trace("poll-a"), _trace("poll-b")
    first_args = harness.claim_args(account.account_id, incident_id, first_trace)
    second_args = harness.claim_args(account.account_id, incident_id, second_trace)

    with _client(create_app(_config(pg_env, harness))) as client:
        _, first = sec.call_tool(client, requester, first_args)
        first_state = str(sec.result_of(first)["requestState"])
        approval_id = str(sec.result_of(first)["_meta"]["approval_id"])
        for _ in range(4):
            _, polled = sec.call_tool(client, requester, first_args, request_state=first_state)
            assert sec.result_of(polled).get("resultType") == "input_required"
        _, exhausted = sec.call_tool(client, requester, first_args, request_state=first_state)
        assert sec.error_code(exhausted) == "STEP_BUDGET_EXCEEDED"
        assert sec.decide(client, approver, approval_id, approved=True) == 200

        _, resumed = sec.call_tool(client, requester, second_args)
        assert sec.result_of(resumed).get("resultType") == "input_required"
        assert sec.result_of(resumed)["_meta"]["approval_id"] == approval_id
        second_state = str(sec.result_of(resumed)["requestState"])
        assert second_state != first_state
        _, executed = sec.call_tool(client, requester, second_args, request_state=second_state)
        assert sec.structured(executed).get("executed") is True

    # A fresh instance has a fresh step budget; the old requestState still cannot execute.
    with _client(create_app(_config(pg_env, harness))) as client:
        for arguments, state in ((first_args, first_state), (second_args, second_state)):
            _, replay = sec.call_tool(client, requester, arguments, request_state=state)
            assert sec.error_code(replay) == "APPROVAL_CONSUMED"

    assert pg_env.approval_rows(account.account_id) == [
        (approval_id, "consumed", Decimal("1000.00"), "finops-approver-1")
    ]
    assert pg_env.ledger_rows(account.account_id) == [
        (incident_id, Decimal("1000.00"), second_trace, approval_id)
    ]


def test_concurrent_requests_after_a_decline_do_not_create_a_record(
    pg_env: PostgresEnv,
    harness: Any,
) -> None:
    account = _seed_account(pg_env, harness, invoice_usd="5000.00", incidents=1)
    incident_id = account.incident_ids[0]
    config = _config(pg_env, harness)
    approver = harness.mint(subject="finops-approver-1", scopes=(Contract.APPROVE_SCOPE,))
    with _client(create_app(config)) as client:
        _, first = sec.call_tool(
            client,
            harness.mint(subject="agent-1"),
            harness.claim_args(account.account_id, incident_id, _trace("decline-a")),
        )
        approval_id = str(sec.result_of(first)["_meta"]["approval_id"])
        assert (
            sec.decide(client, approver, approval_id, approved=False, reason="Evidence is missing")
            == 200
        )
    declined_rows = [(approval_id, "declined", Decimal("1000.00"), "finops-approver-1")]
    assert pg_env.approval_rows(account.account_id) == declined_rows

    barrier = threading.Barrier(2)
    apps = [
        create_app(
            config,
            approval_repository=BarrierApprovalRepository(
                pg_env.app_dsn,
                barrier=barrier,
                default_scope_id=config.default_policy_id,
            ),
        )
        for _ in range(2)
    ]

    def _worker(index: int) -> Callable[[], dict[str, object]]:
        bearer = harness.mint(subject=f"agent-{index + 1}")
        arguments = harness.claim_args(account.account_id, incident_id, _trace("decline-b"))
        return lambda: _call_on_own_app(apps[index], bearer, arguments)

    for payload in _run_concurrently([_worker(0), _worker(1)]):
        content = sec.structured(payload)
        assert content.get("outcome") == "deny"
        assert content.get("executed") is False
        assert content.get("matched_rule_id") == "approval_declined"
        assert content.get("reason") == "A human approver has already declined this SLA credit."
        assert "finops-approver-1" not in str(payload)
        assert "Evidence is missing" not in str(payload)
    assert pg_env.approval_rows(account.account_id) == declined_rows
    assert pg_env.ledger_rows(account.account_id) == []

    # A changed amount or policy version is a new decision and may be requested again.
    repo = PostgresApprovalRepository(pg_env.app_dsn)
    same = _new_record(harness, account, created_at=datetime.now(UTC))
    assert repo.open_claim_approval(same).approval_id == approval_id
    for changed in (
        replace(same, net_credit_usd=Decimal("999.99")),
        replace(same, approval_id=str(uuid.uuid7()), policy_version="1.0.1"),
    ):
        opened = repo.open_claim_approval(changed)
        assert opened.approval_id == changed.approval_id
        assert opened.status == ApprovalStatus.PENDING
        repo.decide(opened.approval_id, approver_subject="finops-approver-1", approved=False)


def test_approval_view_reads_the_stored_row(pg_env: PostgresEnv, harness: Any) -> None:
    account = _seed_account(pg_env, harness, invoice_usd="5000.00", incidents=1)
    approver = harness.mint(subject="finops-approver-1", scopes=(Contract.APPROVE_SCOPE,))
    foreign = harness.mint(
        subject="finops-approver-9",
        tenant=Contract.TENANT_BETA,
        scopes=(Contract.APPROVE_SCOPE,),
    )
    auth = {"Authorization": f"Bearer {approver}"}

    with _client(create_app(_config(pg_env, harness))) as client:
        _, first = sec.call_tool(
            client,
            harness.mint(subject="agent-1"),
            harness.claim_args(account.account_id, account.incident_ids[0], _trace("view")),
        )
        approval_id = str(sec.result_of(first)["_meta"]["approval_id"])
        path = f"/approvals/{approval_id}"

        misses = [
            client.get(path, headers={"Authorization": f"Bearer {foreign}"}),
            client.get(f"/approvals/{uuid.uuid7()}", headers=auth),
            client.get("/approvals/not-a-uuid", headers=auth),
        ]
        assert [miss.status_code for miss in misses] == [404, 404, 404]
        assert len({miss.content for miss in misses}) == 1

        pending = client.get(path, headers=auth)
        assert pending.status_code == 200
        assert pending.headers["cache-control"] == "no-store"
        body = pending.json()
        assert body["status"] == "pending"
        assert body["net_credit_usd"] == "1000.00"
        assert body["requester_subject"] == "agent-1"
        assert body["decided_at"] is None
        assert sec.decide(client, approver, approval_id, approved=True, reason="Verified") == 200
        decided = client.get(path, headers=auth).json()

    ((created_at, expires_at, decided_at),) = pg_env.query(
        "SELECT created_at, expires_at, decided_at FROM approvals WHERE approval_id = %s",
        (approval_id,),
    )
    assert isinstance(created_at, datetime)
    assert isinstance(expires_at, datetime)
    assert isinstance(decided_at, datetime)
    assert decided == {
        "approval_id": approval_id,
        "status": "approved",
        "account_id": account.account_id,
        "incident_id": account.incident_ids[0],
        "billing_period": harness.period,
        "net_credit_usd": "1000.00",
        "policy_id": "finops_sla_v1",
        "policy_version": "1.0.0",
        "requester_subject": "agent-1",
        "requester_client_id": "client-agent-1",
        "created_at": created_at.astimezone(UTC).isoformat(),
        "expires_at": expires_at.astimezone(UTC).isoformat(),
        "decided_at": decided_at.astimezone(UTC).isoformat(),
        "approver_subject": "finops-approver-1",
        "reason": "Verified",
    }

    # The stored row stays approved after expires_at; the view reports it as expired.
    later = expires_at.astimezone(UTC) + timedelta(seconds=1)
    with _client(create_app(_config(pg_env, harness), now_fn=lambda: later)) as client:
        assert client.get(path, headers=auth).json() == {**decided, "status": "expired"}
    assert pg_env.approval_rows(account.account_id) == [
        (approval_id, "approved", Decimal("1000.00"), "finops-approver-1")
    ]


@pytest.mark.parametrize("skew", [timedelta(hours=-6), timedelta(hours=6)])
def test_approval_expiry_uses_the_database_clock_only(
    pg_env: PostgresEnv,
    harness: Any,
    skew: timedelta,
) -> None:
    account = _seed_account(pg_env, harness, invoice_usd="5000.00", incidents=1)
    repo = PostgresApprovalRepository(pg_env.app_dsn)
    submitted = _new_record(harness, account, created_at=datetime.now(UTC) + skew, ttl_seconds=2)

    ((before,),) = pg_env.query("SELECT clock_timestamp()")
    stored = repo.open_claim_approval(submitted)
    ((after,),) = pg_env.query("SELECT clock_timestamp()")
    assert isinstance(before, datetime)
    assert isinstance(after, datetime)
    assert before <= stored.created_at <= after
    assert stored.expires_at - stored.created_at == timedelta(seconds=2)
    assert repo.get(stored.approval_id) == stored

    # A wrong application clock neither expires the approval early nor keeps it alive.
    approved = repo.decide(stored.approval_id, approver_subject="finops-approver-1", approved=True)
    assert approved.status == ApprovalStatus.APPROVED
    pg_env.wait_past_expiry(stored.approval_id)
    with pytest.raises(ApprovalConflictError) as expired_exc:
        repo.consume(stored.approval_id)
    assert expired_exc.value.current_status == ApprovalStatus.EXPIRED


def test_expired_pending_approval_does_not_block_a_new_one(
    pg_env: PostgresEnv,
    harness: Any,
) -> None:
    account = _seed_account(pg_env, harness, invoice_usd="5000.00", incidents=1)
    incident_id = account.incident_ids[0]
    bearer = harness.mint(subject="agent-1")

    with _client(create_app(_config(pg_env, harness, approval_ttl_seconds=1))) as client:
        _, first = sec.call_tool(
            client,
            bearer,
            harness.claim_args(account.account_id, incident_id, _trace("expiry-a")),
        )
        first_id = str(sec.result_of(first)["_meta"]["approval_id"])
        assert pg_env.approval_rows(account.account_id) == [
            (first_id, "pending", Decimal("1000.00"), None)
        ]

        # PostgreSQL never expired rows on its own; the stale row is still pending here.
        pg_env.wait_past_expiry(first_id)
        assert pg_env.approval_rows(account.account_id) == [
            (first_id, "pending", Decimal("1000.00"), None)
        ]

        _, second = sec.call_tool(
            client,
            bearer,
            harness.claim_args(account.account_id, incident_id, _trace("expiry-b")),
            request_id=2,
        )

    second_result = sec.result_of(second)
    assert second_result.get("resultType") == "input_required"
    second_id = str(second_result["_meta"]["approval_id"])
    assert second_id != first_id
    assert pg_env.approval_rows(account.account_id) == [
        (first_id, "expired", Decimal("1000.00"), None),
        (second_id, "pending", Decimal("1000.00"), None),
    ]


def test_approved_approval_executes_once_across_concurrent_instances(
    pg_env: PostgresEnv,
    harness: Any,
) -> None:
    account = _seed_account(pg_env, harness, invoice_usd="5000.00", incidents=1)
    incident_id = account.incident_ids[0]
    config = _config(pg_env, harness)
    requester = harness.mint(subject="agent-1")
    approver = harness.mint(subject="finops-approver-1", scopes=(Contract.APPROVE_SCOPE,))
    trace_id = _trace("approved-race")
    arguments = harness.claim_args(account.account_id, incident_id, trace_id)

    with _client(create_app(config)) as client:
        _, first = sec.call_tool(client, requester, arguments)
        first_result = sec.result_of(first)
        request_state = str(first_result["requestState"])
        approval_id = str(first_result["_meta"]["approval_id"])
        assert sec.decide(client, approver, approval_id, approved=True) == 200

    # Both instances pass the duplicate check and read the total before either settles.
    barrier = threading.Barrier(2)
    apps = [_racing_ledger_app(pg_env, config, barrier) for _ in range(2)]

    def _worker(index: int) -> Callable[[], dict[str, object]]:
        return lambda: _call_on_own_app(
            apps[index], requester, arguments, request_state=request_state
        )

    payloads = _run_concurrently([_worker(0), _worker(1)])

    executed = [p for p in payloads if sec.structured(p).get("executed") is True]
    losers = [p for p in payloads if sec.structured(p).get("executed") is not True]
    assert len(executed) == 1
    assert sec.structured(executed[0]).get("net_credit_usd") == "1000.00"
    assert sec.structured(executed[0]).get("approver_id") == "finops-approver-1"
    assert [sec.error_code(payload) for payload in losers] == ["APPROVAL_CONSUMED"]

    assert pg_env.ledger_rows(account.account_id) == [
        (incident_id, Decimal("1000.00"), trace_id, approval_id)
    ]
    assert pg_env.approval_rows(account.account_id) == [
        (approval_id, "consumed", Decimal("1000.00"), "finops-approver-1")
    ]
    assert pg_env.audit_rows([trace_id]) == [
        (trace_id, "allow", Decimal("1000.00"), True, "finops-approver-1")
    ]


def test_app_role_cannot_rewrite_history_or_settle_zero(
    pg_env: PostgresEnv,
    harness: Any,
) -> None:
    account = _seed_account(pg_env, harness, invoice_usd="2000.00", incidents=2)
    settled_incident, unsettled_incident = account.incident_ids
    trace_id = _trace("immutability")
    with _client(create_app(_config(pg_env, harness))) as client:
        _, settled = sec.call_tool(
            client,
            harness.mint(subject="agent-1"),
            harness.claim_args(account.account_id, settled_incident, trace_id),
        )
    assert sec.structured(settled).get("executed") is True
    ledger_before = pg_env.ledger_rows(account.account_id)
    audit_before = pg_env.audit_rows([trace_id])
    assert len(ledger_before) == 1
    assert len(audit_before) == 1

    forbidden_statements: tuple[tuple[str, tuple[object, ...]], ...] = (
        (
            "UPDATE sla_credit_ledger SET net_credit_usd = 1.00 WHERE account_id = %s",
            (account.account_id,),
        ),
        ("DELETE FROM sla_credit_ledger WHERE account_id = %s", (account.account_id,)),
        ("TRUNCATE sla_credit_ledger", ()),
        ("UPDATE execution_audit_log SET outcome = 'deny' WHERE trace_id = %s", (trace_id,)),
        ("DELETE FROM execution_audit_log WHERE trace_id = %s", (trace_id,)),
        ("TRUNCATE execution_audit_log", ()),
        ("SET session_replication_role = replica", ()),
    )
    with psycopg.connect(pg_env.app_dsn, autocommit=True) as app_conn:
        assert app_conn.execute("SELECT current_user").fetchone() == (APP_ROLE,)
        for statement, params in forbidden_statements:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                app_conn.execute(statement, params or None)

        with pytest.raises(psycopg.errors.CheckViolation):
            app_conn.execute(
                "INSERT INTO sla_credit_ledger (account_id, incident_id, billing_period, "
                "net_credit_usd, trace_id, principal_subject) VALUES (%s, %s, %s, %s, %s, %s)",
                (
                    account.account_id,
                    unsettled_incident,
                    harness.period,
                    Decimal("0.00"),
                    _trace("zero"),
                    "agent-1",
                ),
            )

    assert pg_env.ledger_rows(account.account_id) == ledger_before
    assert pg_env.audit_rows([trace_id]) == audit_before
