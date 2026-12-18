"""Tests for ApprovalRepository, PostgreSQL 18 approval schema, and Carbon C1 security checks."""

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
from ast_mcp_guard.engine import ApprovalRepositoryError, EngineErrorCode
from ast_mcp_guard.facts import JsonFixtureFactsProvider
from ast_mcp_guard.ledger import (
    AuditLogEntry,
    DuplicateSettlementError,
    InMemoryCreditLedger,
    PostgresCreditLedger,
)
from ast_mcp_guard.mcp import ApprovalGate, MCPConfigError, MCPServerConfig, create_app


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
        repo.decide(record.approval_id, approver_subject="agent-1", approved=True)

    # Approve once, reject second decision.
    approved = repo.decide(
        record.approval_id,
        approver_subject="finops-approver-1",
        approved=True,
        reason="Verified SLA breach",
    )
    assert approved.status == ApprovalStatus.APPROVED
    with pytest.raises(ApprovalConflictError) as twice_exc:
        repo.decide(record.approval_id, approver_subject="finops-approver-2", approved=False)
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
                trace_id="trace-race",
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
    repo.decide(rec_dup.approval_id, approver_subject="finops-approver-1", approved=True)
    with pytest.raises(DuplicateSettlementError):
        repo.consume_and_settle(
            rec_dup.approval_id,
            ledger=ledger,
            account_id=record.account_id,
            incident_id=record.incident_id,
            billing_period=record.billing_period,
            net_credit_usd=Decimal("1000.00"),
            trace_id="trace-dup-rollback",
            principal_subject="agent-1",
        )
    after_rollback = repo.get(rec_dup.approval_id)
    assert after_rollback is not None
    assert after_rollback.status == ApprovalStatus.APPROVED

    # Expiry check on pending and approved records.
    rec_exp = repo.create(_sample_record(now_utc=now[0], ttl_seconds=60))
    now[0] = now[0] + timedelta(seconds=61)
    with pytest.raises(ApprovalConflictError) as exp_exc:
        repo.decide(rec_exp.approval_id, approver_subject="finops-approver-1", approved=True)
    assert exp_exc.value.current_status == ApprovalStatus.EXPIRED


def test_approval_validation_and_gate_constraints() -> None:
    """Verify ApprovalDecisionRequest, ApprovalValidator, and ApprovalGate fail closed."""
    with pytest.raises(ValueError, match="control characters"):
        ApprovalDecisionRequest.model_validate({"approved": True, "reason": "bad\x00note"})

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

    # create + get + decide via fake connections
    create_conn = _FakeApprovalConnection([_row_dict_from_record(pending)])
    created = PostgresApprovalRepository.create_from_connection(create_conn, pending)  # type: ignore[arg-type]
    assert created == pending

    get_conn = _FakeApprovalConnection([_row_dict_from_record(approved)])
    loaded = PostgresApprovalRepository.get_from_connection(get_conn, pending.approval_id)  # type: ignore[arg-type]
    assert loaded == approved
    assert PostgresApprovalRepository.get_from_connection(get_conn, "not-a-uuid") is None  # type: ignore[arg-type]

    decide_conn = _FakeApprovalConnection([_row_dict_from_record(approved)])
    decided = PostgresApprovalRepository.decide_from_connection(
        decide_conn,  # type: ignore[arg-type]
        pending.approval_id,
        approver_subject="finops-approver-1",
        approved=True,
        reason="Approved",
    )
    assert decided.status == ApprovalStatus.APPROVED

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
    tx_conn = _FakeApprovalConnection([_row_dict_from_record(consumed), settlement_row])
    pg_ledger = PostgresCreditLedger("postgresql://ast_guard_app:pass@localhost:5432/guard")
    audit_entry = AuditLogEntry(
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
        trace_id="trace-pg-approval",
        principal_subject=pending.requester_subject,
        audit_entry=audit_entry,
    )
    assert res_rec.status == ApprovalStatus.CONSUMED
    assert res_settlement.approval_id == pending.approval_id
    assert tx_conn.tx_started == 2
    assert tx_conn.tx_committed == 2
    assert tx_conn.tx_rolled_back == 0

    # Duplicate settlement rolls back outer Postgres consume transaction
    dup_conn = _FakeApprovalConnection([_row_dict_from_record(consumed), None])
    with pytest.raises(DuplicateSettlementError):
        PostgresApprovalRepository.consume_and_settle_from_connection(
            dup_conn,  # type: ignore[arg-type]
            pending.approval_id,
            ledger=pg_ledger,
            account_id=pending.account_id,
            incident_id=pending.incident_id,
            billing_period=pending.billing_period,
            net_credit_usd=Decimal("1000.00"),
            trace_id="trace-pg-dup",
            principal_subject=pending.requester_subject,
        )
    assert dup_conn.tx_rolled_back == 2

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
    assert "GRANT SELECT, INSERT, UPDATE (status, approver_subject, reason, decided_at)" in sql_text
    assert "ON approvals TO ast_guard_app" in sql_text
    assert "to_regclass('public.approvals')" in roles_text
    assert (
        "GRANT SELECT, INSERT, UPDATE (status, approver_subject, reason, decided_at)" in roles_text
    )


def test_carbon_c1_fail_closed_security_matrix() -> None:
    """Verify all 8 Carbon C1 attack vectors fail closed over the full HTTP stack."""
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
