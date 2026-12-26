"""Tests for ApprovalRepository, PostgreSQL 18 approval schema, and audit finding C1."""

import asyncio
import json
import secrets
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from mcp.shared.inbound import encode_header_value
from pydantic import SecretStr

from ast_mcp_guard.approvals import (
    ApprovalConflictError,
    ApprovalDecisionRequest,
    ApprovalRecord,
    ApprovalStatus,
    ApprovalValidator,
    InMemoryApprovalRepository,
    PostgresApprovalRepository,
)
from ast_mcp_guard.engine import ApprovalRepositoryError, CreditLedgerError, EngineErrorCode
from ast_mcp_guard.facts import JsonFixtureFactsProvider
from ast_mcp_guard.ledger import (
    AuditLogEntry,
    DuplicateSettlementError,
    InMemoryCreditLedger,
    PostgresCreditLedger,
    SettlementResult,
    StaleSettledTotalError,
)
from ast_mcp_guard.mcp import ApprovalGate, MCPConfigError, MCPServerConfig, create_app
from ast_mcp_guard.mcp.approval_routes import ApprovalRoutes


def _make_keypair() -> tuple[Ed25519PrivateKey, str]:
    signing_key = Ed25519PrivateKey.generate()
    public_pem = (
        signing_key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    return signing_key, public_pem


def _mint_jwt(
    signing_key: Ed25519PrivateKey,
    *,
    subject: str = "agent-workflow",
    tenant_id: str = "tenant-alpha",
    scopes: tuple[str, ...] = ("sla:evaluate",),
    client_id: str | None = None,
) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": "https://idp.example.test",
            "aud": "http://localhost:8000/mcp",
            "sub": subject,
            "client_id": client_id if client_id is not None else f"client-{subject}",
            "tenant_id": tenant_id,
            "scope": " ".join(scopes),
            "iat": now,
            "exp": now + 300,
            "jti": secrets.token_hex(8),
        },
        signing_key,
        algorithm="EdDSA",
    )


def _make_facts(period: str) -> JsonFixtureFactsProvider:
    closed_iso = (
        (datetime.now(UTC) - timedelta(days=2))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    payload = {
        "accounts": [
            {
                "account_id": "acct_WORK0001",
                "tenant_id": "tenant-alpha",
                "status": "active",
                "service_tier": "enterprise_standard",
            },
            {
                "account_id": "acct_WORK0002",
                "tenant_id": "tenant-alpha",
                "status": "active",
                "service_tier": "enterprise_standard",
            },
        ],
        "incidents": [
            {
                "incident_id": "inc_WORK0001",
                "account_id": "acct_WORK0001",
                "verified": True,
                "cause": "provider_network_failure",
                "closed_at": closed_iso,
                "billing_period": period,
                "total_minutes": 43200,
                "downtime_minutes": 216,
            },
            {
                "incident_id": "inc_WORK0002",
                "account_id": "acct_WORK0002",
                "verified": True,
                "cause": "provider_network_failure",
                "closed_at": closed_iso,
                "billing_period": period,
                "total_minutes": 43200,
                "downtime_minutes": 216,
            },
        ],
        "invoices": [
            {
                "account_id": "acct_WORK0001",
                "billing_period": period,
                "amount_usd": "10000.00",
            },
            {
                "account_id": "acct_WORK0002",
                "billing_period": period,
                "amount_usd": "10000.00",
            },
        ],
    }
    return JsonFixtureFactsProvider.from_json(json.dumps(payload))


def _sample_record(
    *,
    approval_id: str | None = None,
    now_utc: datetime | None = None,
    ttl_seconds: int = 300,
) -> ApprovalRecord:
    base_now = now_utc if now_utc is not None else datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
    args = {
        "trace_id": "trace-approval-unit",
        "account_id": "acct_WORK0001",
        "incident_id": "inc_WORK0001",
        "billing_period": "2026-12",
    }
    return ApprovalRecord(
        approval_id=approval_id if approval_id is not None else str(uuid.uuid7()),
        tenant_id="tenant-alpha",
        requester_subject="agent-1",
        requester_client_id="client-agent-1",
        tool_name="evaluate_sla_credit",
        arguments_sha256=ApprovalValidator.compute_arguments_digest(args),
        account_id="acct_WORK0001",
        incident_id="inc_WORK0001",
        billing_period="2026-12",
        policy_id="finops_sla_v1",
        policy_version="1.0.0",
        net_credit_usd=Decimal("1000.00"),
        status=ApprovalStatus.PENDING,
        approver_subject=None,
        reason=None,
        created_at=base_now,
        expires_at=base_now + timedelta(seconds=ttl_seconds),
        decided_at=None,
    )


def _mcp_headers(bearer: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {bearer}",
        "Origin": "http://localhost:8000",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
        "Mcp-Name": encode_header_value("evaluate_sla_credit"),
    }


def _call_body(
    arguments: dict[str, object],
    *,
    req_id: int = 1,
    request_state: str | None = None,
    input_responses: dict[str, object] | None = None,
) -> dict[str, object]:
    params: dict[str, object] = {
        "name": "evaluate_sla_credit",
        "arguments": arguments,
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        },
    }
    if request_state is not None:
        params["requestState"] = request_state
    if input_responses is not None:
        params["inputResponses"] = input_responses
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": params,
    }


def test_in_memory_approval_repo_lifecycle_concurrency_and_rollback() -> None:
    """Verify lifecycle transitions, single-use race safety, and atomic rollback on settle err."""
    now = [datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)]
    repo = InMemoryApprovalRepository(now_fn=lambda: now[0])
    ledger = InMemoryCreditLedger(now_fn=lambda: now[0])

    record = repo.create(_sample_record(now_utc=now[0]))
    assert repo.get(record.approval_id) == record
    assert repo.get("not-a-uuid") is None

    # Duplicate create and self-approval fail closed.
    with pytest.raises(ApprovalConflictError):
        repo.create(record)
    with pytest.raises(ApprovalConflictError):
        repo.decide(record.approval_id, ledger=ledger, approver_subject="agent-1", approved=True)

    # Approve once, reject second decision.
    approved = repo.decide(
        record.approval_id,
        ledger=ledger,
        approver_subject="finops-approver-1",
        approved=True,
        reason="Verified SLA breach",
    )
    assert approved.status == ApprovalStatus.APPROVED
    with pytest.raises(ApprovalConflictError) as twice_exc:
        repo.decide(
            record.approval_id, ledger=ledger, approver_subject="finops-approver-2", approved=False
        )
    assert twice_exc.value.current_status == ApprovalStatus.APPROVED

    # Concurrent consume_and_settle: exactly 1 of 10 threads succeeds.
    def _attempt_consume(_idx: int) -> str:
        try:
            _consumed, _settlement = repo.consume_and_settle(
                record.approval_id,
                ledger=ledger,
                account_id=record.account_id,
                incident_id=record.incident_id,
                billing_period=record.billing_period,
                net_credit_usd=record.net_credit_usd,
                expected_settled_total_usd=Decimal("0.00"),
                trace_id="trace-race",
                tenant_id="tenant-alpha",
                principal_subject=record.requester_subject,
            )
            return "ok"
        except ApprovalConflictError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=10) as pool:
        outcomes = list(pool.map(_attempt_consume, range(10)))
    assert outcomes.count("ok") == 1
    assert outcomes.count("conflict") == 9
    final_record = repo.get(record.approval_id)
    assert final_record is not None
    assert final_record.status == ApprovalStatus.CONSUMED

    # Rollback: if ledger.settle raises DuplicateSettlementError, approval remains APPROVED.
    rec_dup = repo.create(_sample_record(now_utc=now[0]))
    repo.decide(
        rec_dup.approval_id, ledger=ledger, approver_subject="finops-approver-1", approved=True
    )
    with pytest.raises(DuplicateSettlementError):
        repo.consume_and_settle(
            rec_dup.approval_id,
            ledger=ledger,
            account_id=record.account_id,
            incident_id=record.incident_id,
            billing_period=record.billing_period,
            net_credit_usd=Decimal("1000.00"),
            expected_settled_total_usd=Decimal("1000.00"),
            trace_id="trace-dup-rollback",
            tenant_id="tenant-alpha",
            principal_subject="agent-1",
        )
    after_rollback = repo.get(rec_dup.approval_id)
    assert after_rollback is not None
    assert after_rollback.status == ApprovalStatus.APPROVED

    # Low-level create cannot add a second live approval for the claim of rec_dup.
    with pytest.raises(ApprovalConflictError) as live_exc:
        repo.create(_sample_record(now_utc=now[0], ttl_seconds=60))
    assert live_exc.value.current_status == ApprovalStatus.APPROVED

    # Expiry check on pending and approved records.
    rec_exp = repo.create(
        replace(_sample_record(now_utc=now[0], ttl_seconds=60), incident_id="inc_WORK0002")
    )
    now[0] = now[0] + timedelta(seconds=61)
    with pytest.raises(ApprovalConflictError) as exp_exc:
        repo.decide(
            rec_exp.approval_id, ledger=ledger, approver_subject="finops-approver-1", approved=True
        )
    assert exp_exc.value.current_status == ApprovalStatus.EXPIRED


def test_in_memory_open_claim_approval_idempotent_conflict_and_expiry_reopen() -> None:
    """Verify one live approval per claim: idempotent return, conflict, expiry then reopen."""
    now = [datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)]
    repo = InMemoryApprovalRepository(now_fn=lambda: now[0])
    ledger = InMemoryCreditLedger(now_fn=lambda: now[0])

    first = repo.open_claim_approval(_sample_record(now_utc=now[0]))
    assert first.status == ApprovalStatus.PENDING

    # An identical re-request returns the existing record and stores nothing new.
    again = _sample_record(now_utc=now[0] + timedelta(seconds=5))
    assert again.approval_id != first.approval_id
    assert repo.open_claim_approval(again) == first
    assert repo.get(again.approval_id) is None

    # Every binding field must match; any difference is a conflict that stores nothing.
    differing_fields: dict[str, object] = {
        "tenant_id": "tenant-beta",
        "requester_subject": "agent-2",
        "requester_client_id": "client-agent-2",
        "tool_name": "another_tool",
        "arguments_sha256": "0" * 64,
        "policy_id": "finops_sla_v2",
        "policy_version": "1.0.1",
        "net_credit_usd": Decimal("999.99"),
    }
    for field_name, value in differing_fields.items():
        candidate = replace(_sample_record(now_utc=now[0]), **{field_name: value})
        assert ApprovalValidator.is_same_claim_request(first, candidate) is False, field_name
        with pytest.raises(ApprovalConflictError) as conflict_exc:
            repo.open_claim_approval(candidate)
        assert conflict_exc.value.approval_id == candidate.approval_id
        assert first.approval_id not in str(conflict_exc.value)
        assert conflict_exc.value.current_status == ApprovalStatus.PENDING
        assert repo.get(candidate.approval_id) is None

    # A different claim is unaffected.
    other_claim = repo.open_claim_approval(
        replace(_sample_record(now_utc=now[0]), incident_id="inc_WORK0002")
    )
    assert other_claim.approval_id != first.approval_id

    # An approved approval is still live: identical re-request returns it, others conflict.
    approved = repo.decide(
        first.approval_id, ledger=ledger, approver_subject="finops-approver-1", approved=True
    )
    assert repo.open_claim_approval(_sample_record(now_utc=now[0])) == approved
    with pytest.raises(ApprovalConflictError) as approved_conflict_exc:
        repo.open_claim_approval(
            replace(_sample_record(now_utc=now[0]), requester_subject="agent-2")
        )
    assert approved_conflict_exc.value.current_status == ApprovalStatus.APPROVED

    # Once expires_at has passed, the old approval is expired and a new one can be opened.
    now[0] = now[0] + timedelta(seconds=301)
    reopened_record = replace(_sample_record(now_utc=now[0]), requester_subject="agent-2")
    reopened = repo.open_claim_approval(reopened_record)
    assert reopened.approval_id == reopened_record.approval_id
    assert reopened.status == ApprovalStatus.PENDING
    expired = repo.get(first.approval_id)
    assert expired is not None
    assert expired.status == ApprovalStatus.EXPIRED
    assert expired.approver_subject == "finops-approver-1"

    # A decline is final for the same decision, whoever asks and whatever the arguments say.
    declined = repo.decide(
        reopened.approval_id, ledger=ledger, approver_subject="finops-approver-1", approved=False
    )
    now[0] = now[0] + timedelta(days=30)
    for repeated in (
        _sample_record(now_utc=now[0]),
        replace(_sample_record(now_utc=now[0]), arguments_sha256="0" * 64),
        replace(_sample_record(now_utc=now[0]), requester_subject="agent-3"),
    ):
        assert repo.open_claim_approval(repeated) == declined
        assert repo.get(repeated.approval_id) is None

    # The decline covers neither another claim nor a decision that has changed since.
    assert (
        repo.open_claim_approval(
            replace(_sample_record(now_utc=now[0]), incident_id="inc_WORK0004")
        ).status
        == ApprovalStatus.PENDING
    )
    changed_decisions: dict[str, object] = {
        "policy_id": "finops_sla_v2",
        "policy_version": "1.0.1",
        "net_credit_usd": Decimal("999.99"),
    }
    for field_name, value in changed_decisions.items():
        changed = replace(_sample_record(now_utc=now[0]), **{field_name: value})
        assert repo.open_claim_approval(changed) == changed, field_name
        assert repo.get(declined.approval_id) == declined
        # Declining the changed decision frees the claim for the next one.
        repo.decide(
            changed.approval_id, ledger=ledger, approver_subject="finops-approver-1", approved=False
        )

    # Reusing a stored approval ID for another claim fails closed.
    with pytest.raises(ApprovalConflictError):
        repo.open_claim_approval(
            replace(
                _sample_record(approval_id=first.approval_id, now_utc=now[0]),
                incident_id="inc_WORK0003",
            )
        )


def test_in_memory_consume_and_settle_keeps_approval_approved_on_stale_total() -> None:
    """Verify a stale settled total consumes nothing and a correct total then succeeds."""
    now = [datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)]
    repo = InMemoryApprovalRepository(now_fn=lambda: now[0])
    ledger = InMemoryCreditLedger(now_fn=lambda: now[0])
    record = repo.open_claim_approval(_sample_record(now_utc=now[0]))
    repo.decide(
        record.approval_id, ledger=ledger, approver_subject="finops-approver-1", approved=True
    )
    ledger.settle(
        account_id=record.account_id,
        incident_id="inc_WORK0009",
        billing_period=record.billing_period,
        net_credit_usd=Decimal("500.00"),
        expected_settled_total_usd=Decimal("0.00"),
        trace_id="trace-rival",
        tenant_id="tenant-alpha",
        principal_subject="agent-rival",
    )

    with pytest.raises(StaleSettledTotalError):
        repo.consume_and_settle(
            record.approval_id,
            ledger=ledger,
            account_id=record.account_id,
            incident_id=record.incident_id,
            billing_period=record.billing_period,
            net_credit_usd=record.net_credit_usd,
            expected_settled_total_usd=Decimal("0.00"),
            trace_id="trace-stale-approval",
            tenant_id="tenant-alpha",
            principal_subject=record.requester_subject,
        )
    after_stale = repo.get(record.approval_id)
    assert after_stale is not None
    assert after_stale.status == ApprovalStatus.APPROVED
    assert ledger.is_settled(record.account_id, record.incident_id, record.billing_period) is False
    assert ledger.settled_total(record.account_id, record.billing_period) == Decimal("500.00")

    consumed, settlement = repo.consume_and_settle(
        record.approval_id,
        ledger=ledger,
        account_id=record.account_id,
        incident_id=record.incident_id,
        billing_period=record.billing_period,
        net_credit_usd=record.net_credit_usd,
        expected_settled_total_usd=Decimal("500.00"),
        trace_id="trace-fresh-approval",
        tenant_id="tenant-alpha",
        principal_subject=record.requester_subject,
    )
    assert consumed.status == ApprovalStatus.CONSUMED
    assert settlement.approval_id == record.approval_id
    assert ledger.settled_total(record.account_id, record.billing_period) == Decimal("1500.00")


def test_approval_validation_and_gate_constraints() -> None:
    """Verify ApprovalDecisionRequest, ApprovalValidator, and ApprovalGate fail closed."""
    with pytest.raises(ValueError, match="control characters"):
        ApprovalDecisionRequest.model_validate({"approved": True, "reason": "bad\x00note"})
    with pytest.raises(ValueError, match="encodable as UTF-8"):
        ApprovalDecisionRequest.model_validate({"approved": False, "reason": "bad\ud800note"})

    req = ApprovalDecisionRequest.model_validate({"approved": False, "reason": "   "})
    assert req.reason is None

    with pytest.raises(ApprovalRepositoryError) as sha_exc:
        ApprovalValidator.require_sha256_hex("not-hex", "arguments_sha256")
    assert sha_exc.value.code == EngineErrorCode.APPROVAL_VALIDATION_ERROR

    with pytest.raises(ApprovalRepositoryError) as usd_exc:
        ApprovalValidator.validate_usd_amount(100.5, "net_credit_usd")
    assert usd_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    with pytest.raises(MCPConfigError):
        ApprovalGate(threshold_usd=Decimal("-1.00"), approval_ui_base_url="http://localhost:8000")
    with pytest.raises(MCPConfigError):
        ApprovalGate(threshold_usd=Decimal("500.00"), approval_ui_base_url="ftp://invalid")


class _FakeApprovalCursor:
    def __init__(self, rows: list[object], *, raise_exc: Exception | None = None) -> None:
        self._rows = list(rows)
        self._raise_exc = raise_exc
        self.calls: list[tuple[str, object]] = []
        self.rowcount = 1

    def __enter__(self) -> _FakeApprovalCursor:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def execute(self, sql: str, params: object = None) -> None:
        self.calls.append((sql, params))
        if self._raise_exc is not None:
            raise self._raise_exc

    def fetchone(self) -> object:
        if not self._rows:
            return None
        return self._rows.pop(0)


class _FakeTransaction:
    def __init__(self, conn: _FakeApprovalConnection) -> None:
        self._conn = conn

    def __enter__(self) -> _FakeTransaction:
        self._conn.tx_depth += 1
        self._conn.tx_started += 1
        return self

    def __exit__(self, exc_type: object, _exc: object, _tb: object) -> None:
        self._conn.tx_depth -= 1
        if exc_type is None:
            self._conn.tx_committed += 1
        else:
            self._conn.tx_rolled_back += 1


class _FakeApprovalConnection:
    def __init__(self, rows: list[object], *, raise_exc: Exception | None = None) -> None:
        self.cursor_obj = _FakeApprovalCursor(rows, raise_exc=raise_exc)
        self.tx_depth = 0
        self.tx_started = 0
        self.tx_committed = 0
        self.tx_rolled_back = 0

    def __enter__(self) -> _FakeApprovalConnection:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def cursor(self) -> _FakeApprovalCursor:
        return self.cursor_obj

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction(self)


def _row_dict_from_record(rec: ApprovalRecord) -> dict[str, object]:
    return {
        "approval_id": rec.approval_id,
        "tenant_id": rec.tenant_id,
        "requester_subject": rec.requester_subject,
        "requester_client_id": rec.requester_client_id,
        "tool_name": rec.tool_name,
        "arguments_sha256": rec.arguments_sha256,
        "account_id": rec.account_id,
        "incident_id": rec.incident_id,
        "billing_period": rec.billing_period,
        "policy_id": rec.policy_id,
        "policy_version": rec.policy_version,
        "net_credit_usd": rec.net_credit_usd,
        "status": str(rec.status),
        "approver_subject": rec.approver_subject,
        "reason": rec.reason,
        "created_at": rec.created_at,
        "expires_at": rec.expires_at,
        "decided_at": rec.decided_at,
    }


def test_postgres_approval_repository_unit_and_single_transaction_settle() -> None:
    """Verify PostgresApprovalRepository queries, conflict mapping, and single-tx settle."""
    with pytest.raises(ApprovalRepositoryError) as dsn_exc:
        PostgresApprovalRepository("sqlite:///approvals.db")
    assert dsn_exc.value.code == EngineErrorCode.APPROVAL_LOAD_ERROR

    now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
    pending = _sample_record(now_utc=now)
    approved = replace(
        pending,
        status=ApprovalStatus.APPROVED,
        approver_subject="finops-approver-1",
        reason="Approved",
        decided_at=now + timedelta(seconds=10),
    )
    consumed = replace(approved, status=ApprovalStatus.CONSUMED)

    pg_ledger = PostgresCreditLedger(
        "postgresql://ast_guard_app:pass@localhost:5432/guard",
        audit_hmac_key=SecretStr(secrets.token_hex(32)),
    )

    # create + get + decide via fake connections
    create_conn = _FakeApprovalConnection([_row_dict_from_record(pending)])
    created = PostgresApprovalRepository.create_from_connection(create_conn, pending)  # type: ignore[arg-type]
    assert created == pending

    get_conn = _FakeApprovalConnection([_row_dict_from_record(approved)])
    loaded = PostgresApprovalRepository.get_from_connection(get_conn, pending.approval_id)  # type: ignore[arg-type]
    assert loaded == approved
    assert PostgresApprovalRepository.get_from_connection(get_conn, "not-a-uuid") is None  # type: ignore[arg-type]

    chain_head = {"evaluated_at": now, "chain_seq": 4, "row_hash": b"\x04" * 32}
    decide_conn = _FakeApprovalConnection([_row_dict_from_record(approved), chain_head])
    decided = PostgresApprovalRepository.decide_from_connection(
        decide_conn,  # type: ignore[arg-type]
        pending.approval_id,
        ledger=pg_ledger,
        approver_subject="finops-approver-1",
        approved=True,
        reason="Approved",
    )
    assert decided.status == ApprovalStatus.APPROVED
    # One transaction (the audit row in a nested one), with the chain lock taken last.
    assert (decide_conn.tx_started, decide_conn.tx_committed) == (2, 2)
    assert [sql for sql, _params in decide_conn.cursor_obj.calls] == [
        PostgresApprovalRepository.DECIDE_APPROVAL_SQL,
        PostgresCreditLedger.LOCK_AUDIT_CHAIN_SQL,
        PostgresCreditLedger.SELECT_AUDIT_HEAD_SQL,
        PostgresCreditLedger.INSERT_AUDIT_LOG_SQL,
    ]
    decision_row = decide_conn.cursor_obj.calls[-1][1]
    assert isinstance(decision_row, dict)
    assert decision_row["chain_seq"] == 5
    assert decision_row["trace_id"] == f"approval:{pending.approval_id}"
    assert decision_row["gross_credit_usd"] is None

    # Without an audit row there is no decision.
    unaudited_conn = _FakeApprovalConnection([_row_dict_from_record(approved)])
    with pytest.raises(CreditLedgerError):
        PostgresApprovalRepository.decide_from_connection(
            unaudited_conn,  # type: ignore[arg-type]
            pending.approval_id,
            ledger=pg_ledger,
            approver_subject="finops-approver-1",
            approved=True,
        )
    assert (unaudited_conn.tx_committed, unaudited_conn.tx_rolled_back) == (0, 2)

    # Conflict mapping when UPDATE returns no row
    conflict_conn = _FakeApprovalConnection(
        [
            None,
            {
                "status": "consumed",
                "requester_subject": "agent-1",
                "expires_at": now + timedelta(minutes=5),
                "now_ts": now,
            },
        ]
    )
    with pytest.raises(ApprovalConflictError) as conflict_exc:
        PostgresApprovalRepository.consume_from_connection(conflict_conn, pending.approval_id)  # type: ignore[arg-type]
    assert conflict_exc.value.current_status == ApprovalStatus.CONSUMED

    # Single-transaction consume_and_settle with PostgresCreditLedger
    settlement_row = {
        "settlement_id": str(uuid.uuid7()),
        "account_id": pending.account_id,
        "incident_id": pending.incident_id,
        "billing_period": pending.billing_period,
        "net_credit_usd": pending.net_credit_usd,
        "trace_id": "trace-pg-approval",
        "principal_subject": pending.requester_subject,
        "approval_id": pending.approval_id,
        "settled_at": now + timedelta(seconds=15),
    }
    tx_conn = _FakeApprovalConnection(
        [
            _row_dict_from_record(consumed),
            None,
            {"total_usd": Decimal("0.00")},
            settlement_row,
            chain_head,
        ]
    )
    audit_entry = AuditLogEntry(
        trace_id="trace-pg-approval",
        tenant_id="tenant-alpha",
        principal_subject=pending.requester_subject,
        account_id=pending.account_id,
        incident_id=pending.incident_id,
        billing_period=pending.billing_period,
        scope_id="finops_sla_v1",
        decision_code="human_approval_threshold",
        outcome="allow",
        gross_credit_usd=Decimal("1000.00"),
        net_credit_usd=Decimal("1000.00"),
        requires_human_approval=True,
        approval_verified=True,
        approver_id="finops-approver-1",
        evaluation_context={"account_id": pending.account_id},
        decision_payload={"executed": True},
    )
    res_rec, res_settlement = PostgresApprovalRepository.consume_and_settle_from_connection(
        tx_conn,  # type: ignore[arg-type]
        pending.approval_id,
        ledger=pg_ledger,
        account_id=pending.account_id,
        incident_id=pending.incident_id,
        billing_period=pending.billing_period,
        net_credit_usd=Decimal("1000.00"),
        expected_settled_total_usd=Decimal("0.00"),
        trace_id="trace-pg-approval",
        tenant_id="tenant-alpha",
        principal_subject=pending.requester_subject,
        audit_entry=audit_entry,
    )
    assert res_rec.status == ApprovalStatus.CONSUMED
    assert res_settlement.approval_id == pending.approval_id
    assert tx_conn.tx_started == 2
    assert tx_conn.tx_committed == 2
    assert tx_conn.tx_rolled_back == 0
    # The shared transaction takes the account/period advisory lock before settling.
    assert PostgresCreditLedger.LOCK_ACCOUNT_PERIOD_SQL in [
        sql for sql, _params in tx_conn.cursor_obj.calls
    ]

    # Duplicate settlement rolls back outer Postgres consume transaction
    for dup_rows in (
        [_row_dict_from_record(consumed), (1,)],
        [_row_dict_from_record(consumed), None, {"total_usd": Decimal("0.00")}, None],
    ):
        dup_conn = _FakeApprovalConnection(dup_rows)
        with pytest.raises(DuplicateSettlementError):
            PostgresApprovalRepository.consume_and_settle_from_connection(
                dup_conn,  # type: ignore[arg-type]
                pending.approval_id,
                ledger=pg_ledger,
                account_id=pending.account_id,
                incident_id=pending.incident_id,
                billing_period=pending.billing_period,
                net_credit_usd=Decimal("1000.00"),
                expected_settled_total_usd=Decimal("0.00"),
                trace_id="trace-pg-dup",
                tenant_id="tenant-alpha",
                principal_subject=pending.requester_subject,
            )
        assert dup_conn.tx_rolled_back == 2
        assert dup_conn.tx_committed == 0

    # psycopg.Error maps fail-closed to ApprovalRepositoryError
    err_conn = _FakeApprovalConnection([], raise_exc=psycopg.OperationalError("db down"))
    with pytest.raises(ApprovalRepositoryError) as err_exc:
        PostgresApprovalRepository.get_from_connection(err_conn, pending.approval_id)  # type: ignore[arg-type]
    assert err_exc.value.code == EngineErrorCode.APPROVAL_LOAD_ERROR

    pg_repo = PostgresApprovalRepository("postgresql://ast_guard_app:pass@localhost:5432/guard")
    with patch(
        "ast_mcp_guard.approvals.postgres_repo.psycopg.connect",
        return_value=_FakeApprovalConnection([_row_dict_from_record(pending)]),
    ):
        assert pg_repo.get(pending.approval_id) == pending


def test_postgres_open_claim_approval_and_stale_settle_via_fake_connections() -> None:
    """Verify PostgresApprovalRepository claim locking, dedup, conflicts, and stale rollback."""
    now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
    pending = _sample_record(now_utc=now)
    claim_params = {
        "account_id": pending.account_id,
        "incident_id": pending.incident_id,
        "billing_period": pending.billing_period,
    }

    # No live or declined approval: lock, expire, two lookups, insert, all in one transaction.
    open_conn = _FakeApprovalConnection([None, None, _row_dict_from_record(pending)])
    opened = PostgresApprovalRepository.open_claim_approval_from_connection(open_conn, pending)  # type: ignore[arg-type]
    assert opened == pending
    assert [sql for sql, _params in open_conn.cursor_obj.calls] == [
        PostgresApprovalRepository.LOCK_CLAIM_SQL,
        PostgresApprovalRepository.EXPIRE_CLAIM_APPROVALS_SQL,
        PostgresApprovalRepository.SELECT_LIVE_CLAIM_APPROVAL_SQL,
        PostgresApprovalRepository.SELECT_DECLINED_DECISION_SQL,
        PostgresApprovalRepository.INSERT_APPROVAL_SQL,
    ]
    assert open_conn.cursor_obj.calls[0][1] == {
        "lock_key": PostgresApprovalRepository.claim_lock_key(
            pending.account_id, pending.incident_id, pending.billing_period
        )
    }
    assert open_conn.cursor_obj.calls[1][1] == claim_params
    assert open_conn.cursor_obj.calls[2][1] == claim_params
    assert open_conn.cursor_obj.calls[3][1] == {
        **claim_params,
        "policy_id": pending.policy_id,
        "policy_version": pending.policy_version,
        "net_credit_usd": pending.net_credit_usd,
    }

    # The application sends only the TTL; the database clock stamps both timestamps.
    insert_params = open_conn.cursor_obj.calls[4][1]
    assert isinstance(insert_params, dict)
    assert insert_params["ttl"] == timedelta(seconds=300)
    assert {"created_at", "expires_at"}.isdisjoint(insert_params)
    assert "CURRENT_TIMESTAMP + %(ttl)s" in PostgresApprovalRepository.INSERT_APPROVAL_SQL
    assert (open_conn.tx_started, open_conn.tx_committed, open_conn.tx_rolled_back) == (1, 1, 0)
    assert "status IN ('pending', 'approved')" in (
        PostgresApprovalRepository.EXPIRE_CLAIM_APPROVALS_SQL
    )
    assert "expires_at <= CURRENT_TIMESTAMP" in (
        PostgresApprovalRepository.EXPIRE_CLAIM_APPROVALS_SQL
    )
    assert "pg_advisory_xact_lock" in PostgresApprovalRepository.LOCK_CLAIM_SQL

    # Identical live approval (pending or approved): returned as stored, nothing inserted.
    existing = replace(pending, approval_id=str(uuid.uuid7()))
    existing_approved = replace(
        existing,
        status=ApprovalStatus.APPROVED,
        approver_subject="finops-approver-1",
        decided_at=now + timedelta(seconds=10),
    )
    for live in (existing, existing_approved):
        same_conn = _FakeApprovalConnection([_row_dict_from_record(live)])
        assert (
            PostgresApprovalRepository.open_claim_approval_from_connection(same_conn, pending)  # type: ignore[arg-type]
            == live
        )
        assert PostgresApprovalRepository.INSERT_APPROVAL_SQL not in [
            sql for sql, _params in same_conn.cursor_obj.calls
        ]
        assert same_conn.tx_committed == 1

    # A declined approval of the same decision is returned as stored, nothing inserted.
    declined = replace(
        existing,
        requester_subject="agent-other",
        status=ApprovalStatus.DECLINED,
        approver_subject="finops-approver-1",
        reason="Insufficient evidence",
        decided_at=now + timedelta(seconds=10),
    )
    declined_conn = _FakeApprovalConnection([None, _row_dict_from_record(declined)])
    assert (
        PostgresApprovalRepository.open_claim_approval_from_connection(declined_conn, pending)  # type: ignore[arg-type]
        == declined
    )
    assert PostgresApprovalRepository.INSERT_APPROVAL_SQL not in [
        sql for sql, _params in declined_conn.cursor_obj.calls
    ]
    assert (declined_conn.tx_committed, declined_conn.tx_rolled_back) == (1, 0)

    # Differing live approval: conflict that carries only the new record's ID, rolled back.
    differing = replace(pending, arguments_sha256="1" * 64)
    conflict_conn = _FakeApprovalConnection([_row_dict_from_record(existing)])
    with pytest.raises(ApprovalConflictError) as conflict_exc:
        PostgresApprovalRepository.open_claim_approval_from_connection(conflict_conn, differing)  # type: ignore[arg-type]
    assert conflict_exc.value.approval_id == differing.approval_id
    assert existing.approval_id not in str(conflict_exc.value)
    assert conflict_exc.value.current_status == ApprovalStatus.PENDING
    assert (conflict_conn.tx_committed, conflict_conn.tx_rolled_back) == (0, 1)

    # The partial unique index is the backstop for low-level create.
    unique_conn = _FakeApprovalConnection(
        [], raise_exc=psycopg.errors.UniqueViolation("uq_approvals_live_claim")
    )
    with pytest.raises(ApprovalConflictError) as unique_exc:
        PostgresApprovalRepository.create_from_connection(unique_conn, pending)  # type: ignore[arg-type]
    assert unique_exc.value.approval_id == pending.approval_id

    # Other database errors fail closed.
    down_conn = _FakeApprovalConnection([], raise_exc=psycopg.OperationalError("db down"))
    with pytest.raises(ApprovalRepositoryError) as down_exc:
        PostgresApprovalRepository.open_claim_approval_from_connection(down_conn, pending)  # type: ignore[arg-type]
    assert down_exc.value.code == EngineErrorCode.APPROVAL_STORE_ERROR
    assert down_conn.tx_rolled_back == 1

    pg_repo = PostgresApprovalRepository("postgresql://ast_guard_app:pass@localhost:5432/guard")
    with patch(
        "ast_mcp_guard.approvals.postgres_repo.psycopg.connect",
        return_value=_FakeApprovalConnection([_row_dict_from_record(existing)]),
    ):
        assert pg_repo.open_claim_approval(pending) == existing

    # Stale settled total: the consume UPDATE and the settlement roll back together.
    consumed = replace(existing_approved, status=ApprovalStatus.CONSUMED)
    pg_ledger = PostgresCreditLedger(
        "postgresql://ast_guard_app:pass@localhost:5432/guard",
        audit_hmac_key=SecretStr(secrets.token_hex(32)),
    )
    stale_conn = _FakeApprovalConnection(
        [_row_dict_from_record(consumed), None, {"total_usd": Decimal("400.00")}]
    )
    with pytest.raises(StaleSettledTotalError):
        PostgresApprovalRepository.consume_and_settle_from_connection(
            stale_conn,  # type: ignore[arg-type]
            consumed.approval_id,
            ledger=pg_ledger,
            account_id=consumed.account_id,
            incident_id=consumed.incident_id,
            billing_period=consumed.billing_period,
            net_credit_usd=Decimal("1000.00"),
            expected_settled_total_usd=Decimal("0.00"),
            trace_id="trace-pg-stale",
            tenant_id="tenant-alpha",
            principal_subject=consumed.requester_subject,
        )
    assert (stale_conn.tx_started, stale_conn.tx_committed, stale_conn.tx_rolled_back) == (2, 0, 2)
    assert PostgresCreditLedger.INSERT_SETTLEMENT_SQL not in [
        sql for sql, _params in stale_conn.cursor_obj.calls
    ]

    # A non-PostgreSQL ledger receives the same expected total and rolls back the same way.
    memory_ledger = InMemoryCreditLedger()
    memory_ledger.settle(
        account_id=consumed.account_id,
        incident_id="inc_WORK0009",
        billing_period=consumed.billing_period,
        net_credit_usd=Decimal("400.00"),
        expected_settled_total_usd=Decimal("0.00"),
        trace_id="trace-rival",
        tenant_id="tenant-alpha",
        principal_subject="agent-rival",
    )
    mixed_stale_conn = _FakeApprovalConnection([_row_dict_from_record(consumed)])
    with pytest.raises(StaleSettledTotalError):
        PostgresApprovalRepository.consume_and_settle_from_connection(
            mixed_stale_conn,  # type: ignore[arg-type]
            consumed.approval_id,
            ledger=memory_ledger,
            account_id=consumed.account_id,
            incident_id=consumed.incident_id,
            billing_period=consumed.billing_period,
            net_credit_usd=Decimal("1000.00"),
            expected_settled_total_usd=Decimal("0.00"),
            trace_id="trace-mixed-stale",
            tenant_id="tenant-alpha",
            principal_subject=consumed.requester_subject,
        )
    assert (mixed_stale_conn.tx_committed, mixed_stale_conn.tx_rolled_back) == (0, 1)

    mixed_ok_conn = _FakeApprovalConnection([_row_dict_from_record(consumed)])
    _mixed_record, mixed_settlement = PostgresApprovalRepository.consume_and_settle_from_connection(
        mixed_ok_conn,  # type: ignore[arg-type]
        consumed.approval_id,
        ledger=memory_ledger,
        account_id=consumed.account_id,
        incident_id=consumed.incident_id,
        billing_period=consumed.billing_period,
        net_credit_usd=Decimal("1000.00"),
        expected_settled_total_usd=Decimal("400.00"),
        trace_id="trace-mixed-ok",
        tenant_id="tenant-alpha",
        principal_subject=consumed.requester_subject,
    )
    assert mixed_settlement.net_credit_usd == Decimal("1000.00")
    assert (mixed_ok_conn.tx_committed, mixed_ok_conn.tx_rolled_back) == (1, 0)


def test_approvals_sql_schema_and_roles_invariants() -> None:
    """Verify db/04_approvals_schema.sql and db/00_roles.sql enforce 3NF and least privilege."""
    sql_text = Path("db/04_approvals_schema.sql").read_text(encoding="utf-8")
    roles_text = Path("db/00_roles.sql").read_text(encoding="utf-8")

    assert "cascade" not in sql_text.lower()
    assert "CREATE TABLE IF NOT EXISTS approvals" in sql_text
    assert "approval_id UUID PRIMARY KEY DEFAULT uuidv7()" in sql_text
    assert "ON DELETE RESTRICT" in sql_text
    assert "ON UPDATE RESTRICT" in sql_text
    assert "approver_subject <> requester_subject" in sql_text
    assert "BEFORE UPDATE OR DELETE ON approvals" in sql_text
    assert "BEFORE TRUNCATE ON approvals" in sql_text
    assert (
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_approvals_live_claim\n"
        "    ON approvals (account_id, incident_id, billing_period)\n"
        "    WHERE status IN ('pending', 'approved');"
    ) in sql_text
    assert "GRANT SELECT, INSERT, UPDATE (status, approver_subject, reason, decided_at)" in sql_text
    assert "ON approvals TO ast_guard_app" in sql_text
    assert "to_regclass('public.approvals')" in roles_text
    assert (
        "GRANT SELECT, INSERT, UPDATE (status, approver_subject, reason, decided_at)" in roles_text
    )


def test_c1_fail_closed_security_matrix() -> None:
    """Verify all 8 attack vectors of audit finding C1 fail closed over the full HTTP stack."""
    signing_key, public_pem = _make_keypair()
    now = [datetime.now(UTC)]
    period = (now[0] - timedelta(days=2)).strftime("%Y-%m")
    cfg = MCPServerConfig(
        hmac_secret=SecretStr(secrets.token_hex(32)),
        oauth_issuer="https://idp.example.test",
        resource_server_url="http://localhost:8000/mcp",
        oauth_public_key_pem=public_pem,
        approval_ttl_seconds=120,
    )
    app = create_app(
        cfg,
        facts_provider=_make_facts(period),
        now_fn=lambda: now[0],
    )

    requester_both_scopes = _mint_jwt(
        signing_key,
        subject="agent-dual-scope",
        tenant_id="tenant-alpha",
        scopes=("sla:evaluate", "sla:approve"),
    )
    cross_tenant_approver = _mint_jwt(
        signing_key,
        subject="approver-beta",
        tenant_id="tenant-beta",
        scopes=("sla:approve",),
    )
    valid_approver = _mint_jwt(
        signing_key,
        subject="approver-alpha",
        tenant_id="tenant-alpha",
        scopes=("sla:approve",),
    )
    other_requester = _mint_jwt(
        signing_key,
        subject="agent-other",
        tenant_id="tenant-alpha",
        scopes=("sla:evaluate",),
    )

    args_1 = {
        "trace_id": "trace-c1-matrix-1",
        "account_id": "acct_WORK0001",
        "incident_id": "inc_WORK0001",
        "billing_period": period,
    }
    args_2 = {
        "trace_id": "trace-c1-matrix-2",
        "account_id": "acct_WORK0002",
        "incident_id": "inc_WORK0002",
        "billing_period": period,
    }

    with TestClient(app, base_url="http://localhost:8000") as client:
        r1 = client.post(
            "/mcp", headers=_mcp_headers(requester_both_scopes), json=_call_body(args_1)
        )
        assert r1.status_code == 200
        res1 = r1.json()["result"]
        state1 = res1["requestState"]
        approval_id1 = res1["_meta"]["approval_id"]

        # 1. Self-approval via inputResponses fails to execute.
        forged_retry = client.post(
            "/mcp",
            headers=_mcp_headers(requester_both_scopes),
            json=_call_body(
                args_1,
                req_id=2,
                request_state=state1,
                input_responses={
                    "finops_human_approval": {
                        "action": "accept",
                        "content": {"approved": True, "approver_id": "fake-cfo"},
                    }
                },
            ),
        )
        assert forged_retry.status_code == 200
        assert forged_retry.json()["result"]["resultType"] == "input_required"

        # 2. Requester token that also has sla:approve gets 403 (separation of duties).
        self_decide = client.post(
            f"/approvals/{approval_id1}/decision",
            headers={"Authorization": f"Bearer {requester_both_scopes}"},
            json={"approved": True},
        )
        assert self_decide.status_code == 403

        # 3. Cross-tenant approver gets 403.
        cross_decide = client.post(
            f"/approvals/{approval_id1}/decision",
            headers={"Authorization": f"Bearer {cross_tenant_approver}"},
            json={"approved": True},
        )
        assert cross_decide.status_code == 403

        # Legitimate approval succeeds once, then deciding twice gets 409.
        ok_decide = client.post(
            f"/approvals/{approval_id1}/decision",
            headers={"Authorization": f"Bearer {valid_approver}"},
            json={"approved": True},
        )
        assert ok_decide.status_code == 200

        # 7. Deciding twice returns 409.
        twice_decide = client.post(
            f"/approvals/{approval_id1}/decision",
            headers={"Authorization": f"Bearer {valid_approver}"},
            json={"approved": False},
        )
        assert twice_decide.status_code == 409

        # 5. Foreign principal or tampered requestState -> -32602.
        foreign_retry = client.post(
            "/mcp",
            headers=_mcp_headers(other_requester),
            json=_call_body(args_1, req_id=3, request_state=state1),
        )
        assert foreign_retry.status_code == 400
        assert foreign_retry.json()["error"]["code"] == -32602

        tampered_retry = client.post(
            "/mcp",
            headers=_mcp_headers(requester_both_scopes),
            json=_call_body(args_1, req_id=4, request_state=f"{state1}x"),
        )
        assert tampered_retry.status_code == 400
        assert tampered_retry.json()["error"]["code"] == -32602

        # 6. Arguments changed between rounds -> -32602.
        changed_args_retry = client.post(
            "/mcp",
            headers=_mcp_headers(requester_both_scopes),
            json=_call_body(
                {**args_1, "claimed_credit_usd": "1000.00"}, req_id=5, request_state=state1
            ),
        )
        assert changed_args_retry.status_code == 400
        assert changed_args_retry.json()["error"]["code"] == -32602

        # Legitimate execution succeeds once.
        exec_resp = client.post(
            "/mcp",
            headers=_mcp_headers(requester_both_scopes),
            json=_call_body(args_1, req_id=6, request_state=state1),
        )
        assert exec_resp.status_code == 200
        assert exec_resp.json()["result"]["structuredContent"]["executed"] is True

        # 4. Replaying the approved request fails with APPROVAL_CONSUMED.
        replay_resp = client.post(
            "/mcp",
            headers=_mcp_headers(requester_both_scopes),
            json=_call_body(args_1, req_id=7, request_state=state1),
        )
        assert replay_resp.status_code == 400
        assert replay_resp.json()["error"]["code"] == -32602
        assert replay_resp.json()["error"]["data"]["code"] == "APPROVAL_CONSUMED"

        # 8. Approving or retrying after expiry fails closed (409 and APPROVAL_EXPIRED).
        r2 = client.post(
            "/mcp", headers=_mcp_headers(requester_both_scopes), json=_call_body(args_2)
        )
        assert r2.status_code == 200
        res2 = r2.json()["result"]
        state2 = res2["requestState"]
        approval_id2 = res2["_meta"]["approval_id"]

        now[0] = now[0] + timedelta(seconds=121)
        expired_decide = client.post(
            f"/approvals/{approval_id2}/decision",
            headers={"Authorization": f"Bearer {valid_approver}"},
            json={"approved": True},
        )
        assert expired_decide.status_code == 409

        expired_retry = client.post(
            "/mcp",
            headers=_mcp_headers(requester_both_scopes),
            json=_call_body(args_2, req_id=8, request_state=state2),
        )
        assert expired_retry.status_code == 400
        assert expired_retry.json()["error"]["code"] == -32602
        assert expired_retry.json()["error"]["data"]["code"] == "APPROVAL_EXPIRED"


def test_first_round_approval_requests_are_deduplicated_per_claim() -> None:
    """Verify one live approval per claim over HTTP: idempotent, conflict, expiry reopen."""
    signing_key, public_pem = _make_keypair()
    now = [datetime.now(UTC)]
    period = (now[0] - timedelta(days=2)).strftime("%Y-%m")
    cfg = MCPServerConfig(
        hmac_secret=SecretStr(secrets.token_hex(32)),
        oauth_issuer="https://idp.example.test",
        resource_server_url="http://localhost:8000/mcp",
        oauth_public_key_pem=public_pem,
        approval_ttl_seconds=120,
    )
    repo = InMemoryApprovalRepository(now_fn=lambda: now[0])
    app = create_app(
        cfg,
        facts_provider=_make_facts(period),
        approval_repository=repo,
        now_fn=lambda: now[0],
    )
    requester = _mint_jwt(signing_key, subject="agent-requester")
    other_requester = _mint_jwt(signing_key, subject="agent-other")
    approver = _mint_jwt(signing_key, subject="approver-alpha", scopes=("sla:approve",))
    args = {
        "trace_id": "trace-dedupe-1",
        "account_id": "acct_WORK0001",
        "incident_id": "inc_WORK0001",
        "billing_period": period,
    }

    with TestClient(app, base_url="http://localhost:8000") as client:
        first = client.post("/mcp", headers=_mcp_headers(requester), json=_call_body(args))
        assert first.status_code == 200
        assert first.json()["result"]["resultType"] == "input_required"
        approval_id = first.json()["result"]["_meta"]["approval_id"]

        # Identical re-request: same approval, no new record.
        same = client.post("/mcp", headers=_mcp_headers(requester), json=_call_body(args, req_id=2))
        assert same.status_code == 200
        assert same.json()["result"]["resultType"] == "input_required"
        assert same.json()["result"]["_meta"]["approval_id"] == approval_id
        assert same.json()["result"]["requestState"].startswith("v1.")

        # Fresh trace_ids of the same requester resume the same approval.
        for index in range(5):
            resumed = client.post(
                "/mcp",
                headers=_mcp_headers(requester),
                json=_call_body({**args, "trace_id": f"trace-dedupe-flood-{index}"}, req_id=3),
            )
            assert resumed.status_code == 200
            assert resumed.json()["result"]["resultType"] == "input_required"
            assert resumed.json()["result"]["_meta"]["approval_id"] == approval_id

        # Another requester, client, or claimed amount cannot queue a further approval.
        same_subject_other_client = _mint_jwt(
            signing_key, subject="agent-requester", client_id="client-second"
        )
        conflicting_calls = [
            (other_requester, args),
            (other_requester, {**args, "trace_id": "trace-dedupe-other"}),
            (same_subject_other_client, args),
            (requester, {**args, "claimed_credit_usd": "1000.00"}),
        ]
        for index, (bearer, call_args) in enumerate(conflicting_calls):
            conflict = client.post(
                "/mcp", headers=_mcp_headers(bearer), json=_call_body(call_args, req_id=10 + index)
            )
            assert conflict.status_code == 400
            error = conflict.json()["error"]
            assert error["code"] == -32602
            assert error["message"] == "An approval for this claim is already in progress"
            assert error["data"] == {"code": "APPROVAL_ALREADY_PENDING"}
            # The error reveals nothing about the other approval.
            assert approval_id not in conflict.text
            assert "agent-requester" not in conflict.text
            assert "1000.00" not in conflict.text

        assert list(repo._records) == [approval_id]
        stored = repo.get(approval_id)
        assert stored is not None
        assert stored.status == ApprovalStatus.PENDING

        # An approved approval is still the single live one for the claim.
        decided = client.post(
            f"/approvals/{approval_id}/decision",
            headers={"Authorization": f"Bearer {approver}"},
            json={"approved": True},
        )
        assert decided.status_code == 200
        same_after_approval = client.post(
            "/mcp", headers=_mcp_headers(requester), json=_call_body(args, req_id=20)
        )
        assert same_after_approval.json()["result"]["_meta"]["approval_id"] == approval_id
        new_trace_after_approval = client.post(
            "/mcp",
            headers=_mcp_headers(requester),
            json=_call_body({**args, "trace_id": "trace-dedupe-2"}, req_id=21),
        )
        assert new_trace_after_approval.json()["result"]["_meta"]["approval_id"] == approval_id
        blocked_after_approval = client.post(
            "/mcp",
            headers=_mcp_headers(other_requester),
            json=_call_body({**args, "trace_id": "trace-dedupe-2"}, req_id=22),
        )
        assert blocked_after_approval.json()["error"]["data"]["code"] == "APPROVAL_ALREADY_PENDING"
        assert list(repo._records) == [approval_id]

        # After expiry the old approval is expired and no longer blocks the claim.
        now[0] = now[0] + timedelta(seconds=121)
        reopened = client.post(
            "/mcp",
            headers=_mcp_headers(other_requester),
            json=_call_body({**args, "trace_id": "trace-dedupe-3"}, req_id=30),
        )
        assert reopened.status_code == 200
        assert reopened.json()["result"]["resultType"] == "input_required"
        new_approval_id = reopened.json()["result"]["_meta"]["approval_id"]
        assert new_approval_id != approval_id

    expired = repo.get(approval_id)
    assert expired is not None
    assert expired.status == ApprovalStatus.EXPIRED
    reopened_record = repo.get(new_approval_id)
    assert reopened_record is not None
    assert reopened_record.status == ApprovalStatus.PENDING
    assert reopened_record.requester_subject == "agent-other"
    assert list(repo._records) == [approval_id, new_approval_id]


class _ApprovalScenario:
    """App with an in-memory repository and an adjustable clock, plus minted identities."""

    def __init__(self, *, require_origin: bool = False) -> None:
        self.signing_key, public_pem = _make_keypair()
        self.now = datetime.now(UTC)
        self.period = (self.now - timedelta(days=2)).strftime("%Y-%m")
        self.repo = InMemoryApprovalRepository(now_fn=lambda: self.now)
        self.ledger = InMemoryCreditLedger(now_fn=lambda: self.now)
        self.app = create_app(
            MCPServerConfig(
                hmac_secret=SecretStr(secrets.token_hex(32)),
                oauth_issuer="https://idp.example.test",
                resource_server_url="http://localhost:8000/mcp",
                oauth_public_key_pem=public_pem,
                approval_ttl_seconds=120,
                require_origin=require_origin,
            ),
            facts_provider=_make_facts(self.period),
            approval_repository=self.repo,
            credit_ledger=self.ledger,
            now_fn=lambda: self.now,
        )
        self.requester = _mint_jwt(self.signing_key, subject="agent-requester")
        self.approver = _mint_jwt(
            self.signing_key, subject="approver-alpha", scopes=("sla:approve",)
        )

    def client(self) -> TestClient:
        return TestClient(self.app, base_url="http://localhost:8000")

    def call(
        self,
        client: TestClient,
        trace_id: str,
        *,
        bearer: str | None = None,
        request_state: str | None = None,
    ) -> dict[str, object]:
        resp = client.post(
            "/mcp",
            headers=_mcp_headers(bearer if bearer is not None else self.requester),
            json=_call_body(
                {
                    "trace_id": trace_id,
                    "account_id": "acct_WORK0001",
                    "incident_id": "inc_WORK0001",
                    "billing_period": self.period,
                },
                request_state=request_state,
            ),
        )
        assert resp.status_code in (200, 400), resp.text
        return resp.json()

    def open_approval(self, client: TestClient, trace_id: str) -> tuple[str, str]:
        """Start the claim and return (approval_id, sealed requestState)."""
        result = self.call(client, trace_id)["result"]
        assert isinstance(result, dict)
        assert result["resultType"] == "input_required"
        return result["_meta"]["approval_id"], result["requestState"]

    def decide(
        self, client: TestClient, approval_id: str, *, approved: bool, reason: str | None = None
    ) -> None:
        resp = client.post(
            f"/approvals/{approval_id}/decision",
            headers={"Authorization": f"Bearer {self.approver}"},
            json={"approved": approved, "reason": reason},
        )
        assert resp.status_code == 200


def test_poll_until_exhausted_then_new_trace_collects_the_approved_credit() -> None:
    """Verify an approval outlives the step budget of the trace that requested it."""
    scenario = _ApprovalScenario()
    with scenario.client() as client:
        approval_id, first_state = scenario.open_approval(client, "trace-poll-1")
        for _ in range(4):
            polled = scenario.call(client, "trace-poll-1", request_state=first_state)
            assert polled["result"]["resultType"] == "input_required"  # type: ignore[index]
        exhausted = scenario.call(client, "trace-poll-1", request_state=first_state)
        assert exhausted["error"]["data"]["code"] == "STEP_BUDGET_EXCEEDED"  # type: ignore[index]

        # A second trace opened while pending keeps an old state with budget left.
        second_id, second_state = scenario.open_approval(client, "trace-poll-2")
        scenario.decide(client, approval_id, approved=True, reason="Verified outage")
        third_id, third_state = scenario.open_approval(client, "trace-poll-3")
        assert second_id == third_id == approval_id
        assert len({first_state, second_state, third_state}) == 3
        assert list(scenario.repo._records) == [approval_id]

        # The SDK boundary still binds every requestState to its own trace_id.
        crossed = scenario.call(client, "trace-poll-3", request_state=second_state)
        assert crossed["error"]["data"] == {"reason": "invalid_request_state"}  # type: ignore[index]

        executed = scenario.call(client, "trace-poll-3", request_state=third_state)
        content = executed["result"]["structuredContent"]  # type: ignore[index]
        assert content["executed"] is True
        assert content["net_credit_usd"] == "1000.00"
        assert content["trace_id"] == "trace-poll-3"

        for trace_id, state in (("trace-poll-2", second_state), ("trace-poll-3", third_state)):
            replay = scenario.call(client, trace_id, request_state=state)
            assert replay["error"]["data"]["code"] == "APPROVAL_CONSUMED"  # type: ignore[index]
        restarted = scenario.call(client, "trace-poll-4")
        restarted_content = restarted["result"]["structuredContent"]  # type: ignore[index]
        assert restarted_content["matched_rule_id"] == "duplicate_claim"
        assert restarted_content["executed"] is False

    assert list(scenario.repo._records) == [approval_id]
    assert scenario.ledger.settled_total("acct_WORK0001", scenario.period) == Decimal("1000.00")


def test_declined_claim_stays_declined_for_every_later_first_round_call() -> None:
    """Verify a decline is final over HTTP and later callers learn nothing about the approver."""
    scenario = _ApprovalScenario()
    other_agent = _mint_jwt(scenario.signing_key, subject="agent-other")
    with scenario.client() as client:
        approval_id, state = scenario.open_approval(client, "trace-decline-1")
        scenario.decide(client, approval_id, approved=False, reason="Evidence is missing")
        scenario.now += timedelta(seconds=121)

        for bearer, trace_id in (
            (scenario.requester, "trace-decline-1"),
            (scenario.requester, "trace-decline-2"),
            (other_agent, "trace-decline-3"),
        ):
            again = scenario.call(client, trace_id, bearer=bearer)
            result = again["result"]
            assert isinstance(result, dict)
            assert result["resultType"] == "complete"
            assert result["isError"] is False
            content = result["structuredContent"]
            assert content["outcome"] == "deny"
            assert content["executed"] is False
            assert content["matched_rule_id"] == "approval_declined"
            assert content["reason"] == "A human approver has already declined this SLA credit."
            assert content["approval_verified"] is False
            assert "approver_id" not in content
            assert "approver-alpha" not in json.dumps(again)
            assert "Evidence is missing" not in json.dumps(again)
            assert approval_id not in json.dumps(again)

        # The original requester still gets the full decision through its own requestState.
        retried = scenario.call(client, "trace-decline-1", request_state=state)
        retried_content = retried["result"]["structuredContent"]  # type: ignore[index]
        assert retried_content["outcome"] == "deny"
        assert retried_content["reason"] == "Evidence is missing"
        assert retried_content["approver_id"] == "approver-alpha"

    assert list(scenario.repo._records) == [approval_id]
    assert not scenario.ledger.is_settled("acct_WORK0001", "inc_WORK0001", scenario.period)


def test_approver_can_view_the_approval_behind_the_elicitation_url() -> None:
    """Verify GET /approvals/{id}: exact body, expiry display, no-store, authn, scope, 404s."""
    scenario = _ApprovalScenario()
    with scenario.client() as client:
        first_round = scenario.call(client, "trace-view-1")["result"]
        assert isinstance(first_round, dict)
        approval_id = first_round["_meta"]["approval_id"]
        url = first_round["inputRequests"]["finops_human_approval"]["params"]["url"]
        assert url == f"http://localhost:8000/approvals/{approval_id}"
        auth = {"Authorization": f"Bearer {scenario.approver}"}

        viewed = client.get(url, headers=auth)
        assert viewed.status_code == 200
        assert viewed.headers["cache-control"] == "no-store"
        created_at = scenario.now
        pending_body = {
            "approval_id": approval_id,
            "status": "pending",
            "account_id": "acct_WORK0001",
            "incident_id": "inc_WORK0001",
            "billing_period": scenario.period,
            "net_credit_usd": "1000.00",
            "policy_id": "finops_sla_v1",
            "policy_version": "1.1.0",
            "requester_subject": "agent-requester",
            "requester_client_id": "client-agent-requester",
            "created_at": created_at.isoformat(),
            "expires_at": (created_at + timedelta(seconds=120)).isoformat(),
            "decided_at": None,
            "approver_subject": None,
            "reason": None,
        }
        assert viewed.json() == pending_body
        assert created_at.isoformat().endswith("+00:00")

        # Authentication and scope: same answers as the decision endpoint.
        for bad_headers in (
            {},
            {"Authorization": "Bearer not-a-jwt"},
            {"Authorization": "Basic x"},
        ):
            unauthenticated = client.get(url, headers=bad_headers)
            assert unauthenticated.status_code == 401
            assert unauthenticated.headers["www-authenticate"] == 'Bearer error="invalid_token"'
        no_scope = client.get(url, headers={"Authorization": f"Bearer {scenario.requester}"})
        assert no_scope.status_code == 403

        # Foreign, unknown, and malformed identifiers are indistinguishable.
        foreign = _mint_jwt(
            scenario.signing_key,
            subject="approver-beta",
            tenant_id="tenant-beta",
            scopes=("sla:approve",),
        )
        misses = [
            client.get(url, headers={"Authorization": f"Bearer {foreign}"}),
            client.get(f"/approvals/{uuid.uuid7()}", headers=auth),
            client.get("/approvals/not-a-uuid", headers=auth),
        ]
        assert [miss.status_code for miss in misses] == [404, 404, 404]
        assert {miss.content for miss in misses} == {b'{"detail":"Approval not found"}'}
        assert len({tuple(sorted(miss.headers.items())) for miss in misses}) == 1

        # Decided, then past expires_at: an approved record is shown as expired.
        scenario.now += timedelta(seconds=60)
        scenario.decide(client, approval_id, approved=True, reason="Verified outage")
        approved_body = {
            **pending_body,
            "status": "approved",
            "decided_at": scenario.now.isoformat(),
            "approver_subject": "approver-alpha",
            "reason": "Verified outage",
        }
        assert client.get(url, headers=auth).json() == approved_body
        scenario.now = created_at + timedelta(seconds=120)
        assert client.get(url, headers=auth).json() == {**approved_body, "status": "expired"}
        stored = scenario.repo.get(approval_id)
        assert stored is not None
        assert stored.status == ApprovalStatus.APPROVED

    # Pending past expires_at is shown as expired; a decline never expires.
    declined_scenario = _ApprovalScenario()
    with declined_scenario.client() as client:
        auth = {"Authorization": f"Bearer {declined_scenario.approver}"}
        approval_id, _state = declined_scenario.open_approval(client, "trace-view-2")
        opened_at = declined_scenario.now
        declined_scenario.now = opened_at + timedelta(seconds=120)
        assert client.get(f"/approvals/{approval_id}", headers=auth).json()["status"] == "expired"
        declined_scenario.now = opened_at
        declined_scenario.decide(client, approval_id, approved=False)
        declined_scenario.now = opened_at + timedelta(seconds=500)
        assert client.get(f"/approvals/{approval_id}", headers=auth).json()["status"] == "declined"


def test_approvals_routes_enforce_host_and_origin_allowlists_before_authentication() -> None:
    """Verify Host 421 and Origin 403 on both routes, ahead of 401, with Origin optional."""
    scenario = _ApprovalScenario(require_origin=True)
    with scenario.client() as client:
        approval_id = str(uuid.uuid7())
        routes = (
            ("GET", f"/approvals/{approval_id}"),
            ("POST", f"/approvals/{approval_id}/decision"),
        )
        auth = {"Authorization": f"Bearer {scenario.approver}"}
        for method, path in routes:
            for headers in ({}, auth):
                bad_host = client.request(
                    method, path, headers={**headers, "Host": "evil.example.com"}
                )
                assert bad_host.status_code == 421
                for origin in ("https://evil.example.com", "null"):
                    bad_origin = client.request(method, path, headers={**headers, "Origin": origin})
                    assert bad_origin.status_code == 403
                    assert bad_origin.text == "Invalid Origin header"
            body = {"approved": True} if method == "POST" else None
            for origin_headers in ({}, {"Origin": "http://localhost:3000"}):
                assert client.request(method, path, headers=origin_headers).status_code == 401
                admitted = client.request(
                    method, path, headers={**auth, **origin_headers}, json=body
                )
                assert admitted.status_code == 404


def test_decision_body_is_capped_after_authentication() -> None:
    """Verify 413 for declared and received oversize, at the exact cap, after authn and scope."""
    scenario = _ApprovalScenario()
    cap = ApprovalRoutes.MAX_DECISION_BODY_BYTES
    assert cap == 4096
    with scenario.client() as client:
        approval_id, _state = scenario.open_approval(client, "trace-body-1")
        path = f"/approvals/{approval_id}/decision"
        auth = {"Authorization": f"Bearer {scenario.approver}"}
        payload = b'{"approved": true}'

        oversized = payload.ljust(cap + 1)
        declared = client.post(path, headers=auth, content=oversized)
        assert declared.request.headers["content-length"] == str(cap + 1)
        assert declared.status_code == 413
        chunked = client.post(
            path, headers=auth, content=(oversized[i : i + 512] for i in range(0, cap + 1, 512))
        )
        assert "content-length" not in chunked.request.headers
        assert chunked.status_code == 413

        # Authentication and scope come first.
        assert client.post(path, content=oversized).status_code == 401
        no_scope = {"Authorization": f"Bearer {scenario.requester}"}
        assert client.post(path, headers=no_scope, content=oversized).status_code == 403

        stored = scenario.repo.get(approval_id)
        assert stored is not None
        assert stored.status == ApprovalStatus.PENDING
        assert client.post(path, headers=auth, content=b"[" * cap).status_code == 422
        assert client.post(path, headers=auth, content=payload.ljust(cap)).status_code == 200


@pytest.mark.parametrize(
    ("content_length", "authenticated", "expected_status", "expected_reads"),
    [
        (None, True, 413, 5),
        (b"18", True, 413, 5),
        (b"4097", True, 413, 0),
        (b"invalid", True, 413, 0),
        (None, False, 401, 0),
    ],
)
def test_decision_body_reading_stops_at_the_cap(
    content_length: bytes | None,
    authenticated: bool,
    expected_status: int,
    expected_reads: int,
) -> None:
    """Verify an endless body is abandoned at the cap and never read when refused earlier."""
    scenario = _ApprovalScenario()
    path = f"/approvals/{uuid.uuid7()}/decision"
    headers = [(b"host", b"localhost:8000")]
    if authenticated:
        headers.append((b"authorization", f"Bearer {scenario.approver}".encode("ascii")))
    if content_length is not None:
        headers.append((b"content-length", content_length))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "root_path": "",
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("localhost", 8000),
    }
    reads = 0
    statuses: list[int] = []

    async def _receive() -> dict[str, object]:
        nonlocal reads
        reads += 1
        return {"type": "http.request", "body": b" " * 1024, "more_body": True}

    async def _send(message: dict[str, object]) -> None:
        if message["type"] == "http.response.start":
            statuses.append(int(str(message["status"])))

    asyncio.run(scenario.app(scope, _receive, _send))  # type: ignore[arg-type]
    assert statuses == [expected_status]
    assert reads == expected_reads


class _RivalSettlesFirstLedger(InMemoryCreditLedger):
    """Ledger in which another instance settles a rival incident just before our first settle."""

    def __init__(self, rival_net_credit_usd: Decimal) -> None:
        super().__init__()
        self._rival_net_credit_usd = rival_net_credit_usd
        self.settle_calls = 0

    def settle(self, **kwargs: object) -> SettlementResult:
        self.settle_calls += 1
        if self.settle_calls == 1:
            account_id = str(kwargs["account_id"])
            billing_period = str(kwargs["billing_period"])
            super().settle(
                account_id=account_id,
                incident_id="inc_RIVAL0001",
                billing_period=billing_period,
                net_credit_usd=self._rival_net_credit_usd,
                expected_settled_total_usd=self.settled_total(account_id, billing_period),
                trace_id="trace-rival",
                tenant_id="tenant-alpha",
                principal_subject="agent-rival",
            )
        return super().settle(**kwargs)  # type: ignore[arg-type]


class _AlwaysStaleLedger(InMemoryCreditLedger):
    """Ledger whose settled total always moves between evaluation and settlement."""

    def __init__(self) -> None:
        super().__init__()
        self.settle_calls = 0

    def settle(self, **kwargs: object) -> SettlementResult:
        self.settle_calls += 1
        expected = kwargs["expected_settled_total_usd"]
        assert isinstance(expected, Decimal)
        raise StaleSettledTotalError(
            str(kwargs["account_id"]),
            str(kwargs["billing_period"]),
            expected,
            expected + Decimal("0.01"),
        )


def _retry_approved_claim(
    ledger: InMemoryCreditLedger,
) -> tuple[dict[str, object], ApprovalRecord, str]:
    """Run round 1, approve out of band, retry once; return (retry JSON, record, period)."""
    signing_key, public_pem = _make_keypair()
    period = (datetime.now(UTC) - timedelta(days=2)).strftime("%Y-%m")
    cfg = MCPServerConfig(
        hmac_secret=SecretStr(secrets.token_hex(32)),
        oauth_issuer="https://idp.example.test",
        resource_server_url="http://localhost:8000/mcp",
        oauth_public_key_pem=public_pem,
    )
    repo = InMemoryApprovalRepository()
    app = create_app(
        cfg,
        facts_provider=_make_facts(period),
        credit_ledger=ledger,
        approval_repository=repo,
    )
    requester = _mint_jwt(signing_key, subject="agent-requester")
    approver = _mint_jwt(signing_key, subject="approver-alpha", scopes=("sla:approve",))
    args = {
        "trace_id": "trace-approved-stale",
        "account_id": "acct_WORK0001",
        "incident_id": "inc_WORK0001",
        "billing_period": period,
    }
    with TestClient(app, base_url="http://localhost:8000") as client:
        first = client.post("/mcp", headers=_mcp_headers(requester), json=_call_body(args))
        result = first.json()["result"]
        approval_id = result["_meta"]["approval_id"]
        decided = client.post(
            f"/approvals/{approval_id}/decision",
            headers={"Authorization": f"Bearer {approver}"},
            json={"approved": True},
        )
        assert decided.status_code == 200
        retry = client.post(
            "/mcp",
            headers=_mcp_headers(requester),
            json=_call_body(args, req_id=2, request_state=result["requestState"]),
        )
    record = repo.get(approval_id)
    assert record is not None
    return retry.json(), record, period


def test_approved_retry_re_evaluates_on_stale_total_and_fails_closed() -> None:
    """Verify the approval-retry path retries on a stale total and never over-settles."""
    # Invoice 10000.00: 1000.00 credit, cap 2500.00. A rival 500.00 settlement leaves the
    # approved amount unchanged, so the second attempt settles against the fresh total.
    unchanged_ledger = _RivalSettlesFirstLedger(Decimal("500.00"))
    payload, record, period = _retry_approved_claim(unchanged_ledger)
    content = payload["result"]["structuredContent"]  # type: ignore[index]
    assert content["executed"] is True
    assert content["net_credit_usd"] == "1000.00"
    assert content["approval_verified"] is True
    assert unchanged_ledger.settle_calls == 2
    assert record.status == ApprovalStatus.CONSUMED
    assert unchanged_ledger.settled_total("acct_WORK0001", period) == Decimal("1500.00")

    # A rival 2000.00 settlement leaves only 500.00, which no longer matches the approval.
    changed_ledger = _RivalSettlesFirstLedger(Decimal("2000.00"))
    payload, record, period = _retry_approved_claim(changed_ledger)
    assert payload["error"]["code"] == -32602  # type: ignore[index]
    assert payload["error"]["data"] == {"code": "APPROVAL_INVALID"}  # type: ignore[index]
    assert changed_ledger.settle_calls == 1
    assert record.status == ApprovalStatus.APPROVED
    assert changed_ledger.is_settled("acct_WORK0001", "inc_WORK0001", period) is False
    assert changed_ledger.settled_total("acct_WORK0001", period) == Decimal("2000.00")

    # A total that never stabilizes fails closed after three attempts; nothing is consumed.
    stale_ledger = _AlwaysStaleLedger()
    payload, record, period = _retry_approved_claim(stale_ledger)
    result = payload["result"]
    assert result["isError"] is True  # type: ignore[index]
    assert result["structuredContent"]["error_code"] == "LEDGER_SETTLEMENT_ERROR"  # type: ignore[index]
    assert result["structuredContent"].get("executed") is not True  # type: ignore[index]
    assert stale_ledger.settle_calls == 3
    assert record.status == ApprovalStatus.APPROVED
    assert stale_ledger.is_settled("acct_WORK0001", "inc_WORK0001", period) is False
    # The pause and the approver's decision are recorded; the failed attempts are not.
    assert [row.outcome for row in stale_ledger.audit_rows()] == ["approval_required", "approved"]
