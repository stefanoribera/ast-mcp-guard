"""Tests for the audit log: one row per decision, none for refused requests, fail closed."""

import inspect
import json
import secrets
import time
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from pydantic import SecretStr

from ast_mcp_guard.approvals import (
    ApprovalRepository,
    ApprovalStatus,
    InMemoryApprovalRepository,
    PostgresApprovalRepository,
)
from ast_mcp_guard.engine import CreditLedgerError, EngineErrorCode
from ast_mcp_guard.facts import JsonFixtureFactsProvider
from ast_mcp_guard.ledger import (
    AuditLogEntry,
    InMemoryCreditLedger,
    LedgerValidator,
    RecordedAuditRow,
)
from ast_mcp_guard.ledger.ports import NormalizedAuditData
from ast_mcp_guard.mcp import MCPServerConfig, create_app

TENANT = "tenant-audit"
BASE_URL = "http://localhost:8000"


def _facts(period: str) -> JsonFixtureFactsProvider:
    """Return one account per situation; the default incident is 99.50 % uptime (10 % tier)."""
    recent = datetime.now(UTC) - timedelta(days=2)
    accounts: list[dict[str, object]] = []
    incidents: list[dict[str, object]] = []
    invoices: list[dict[str, object]] = []

    def add(
        name: str,
        *,
        status: str = "active",
        tier: str = "enterprise_standard",
        invoice: str = "4000.00",
        incident_ids: tuple[str, ...] = ("",),
        **incident: object,
    ) -> None:
        account_id = f"acct_AUDIT{name}"
        accounts.append(
            {
                "account_id": account_id,
                "tenant_id": TENANT,
                "status": status,
                "service_tier": tier,
            }
        )
        invoices.append({"account_id": account_id, "billing_period": period, "amount_usd": invoice})
        for suffix in incident_ids:
            incidents.append(
                {
                    "incident_id": f"inc_AUDIT{name}{suffix}",
                    "account_id": account_id,
                    "verified": True,
                    "cause": "provider_network_failure",
                    "closed_at": recent.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "billing_period": period,
                    "total_minutes": 43200,
                    "downtime_minutes": 216,
                    **incident,
                }
            )

    add("ALLOW")
    add("UNVERIFIED", verified=False)
    add("CAUSE", cause="scheduled_maintenance")
    add("SUSPENDED", status="suspended")
    add("LATE", closed_at=(recent - timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    add("TRIAL", tier="free_trial")
    add("LEGACY", tier="legacy_gold")
    add("ZERO", invoice="0.00")
    add("UPTIME", downtime_minutes=0)
    # 98.84 % uptime: 25 % of 1000.00 at once, which is the whole monthly cap.
    add("CAPPED", invoice="1000.00", downtime_minutes=500, incident_ids=("A", "B"))
    add("LARGE", invoice="10000.00")
    return JsonFixtureFactsProvider.from_json(
        json.dumps({"accounts": accounts, "incidents": incidents, "invoices": invoices})
    )


class _SwitchableLedger(InMemoryCreditLedger):
    """In-memory ledger whose audit writes can be made to fail."""

    audit_fails = False

    def _append_audit_locked(self, data: NormalizedAuditData, now_utc: datetime) -> None:
        if self.audit_fails:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_SETTLEMENT_ERROR,
                "Simulated audit failure",
            )
        super()._append_audit_locked(data, now_utc)


@dataclass(frozen=True)
class _Reply:
    """Decoded JSON-RPC response of one tool call."""

    payload: dict[str, dict[str, object]]

    @property
    def result(self) -> dict[str, object]:
        return self.payload.get("result", {})

    @property
    def content(self) -> dict[str, object]:
        content = self.result.get("structuredContent")
        return content if isinstance(content, dict) else {}

    @property
    def error_code(self) -> object:
        data = self.payload.get("error", {}).get("data")
        return data.get("code") if isinstance(data, dict) else None


class _Scenario:
    """The app over in-memory stores, with an agent, a second agent, and an approver."""

    def __init__(self, **config: object) -> None:
        self._key = Ed25519PrivateKey.generate()
        self.period = (datetime.now(UTC) - timedelta(days=2)).strftime("%Y-%m")
        self.ledger = _SwitchableLedger()
        self.approvals = InMemoryApprovalRepository()
        app = create_app(
            MCPServerConfig(
                hmac_secret=SecretStr(secrets.token_hex(32)),
                oauth_issuer="https://idp.example.test",
                resource_server_url=f"{BASE_URL}/mcp",
                oauth_public_key_pem=self._key.public_key()
                .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
                .decode("ascii"),
                **config,  # type: ignore[arg-type]
            ),
            facts_provider=_facts(self.period),
            credit_ledger=self.ledger,
            approval_repository=self.approvals,
        )
        self.client = TestClient(app, base_url=BASE_URL)

    def __enter__(self) -> _Scenario:
        self.client.__enter__()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.client.__exit__(*exc_info)  # type: ignore[arg-type]

    def _auth(self, subject: str, scope: str) -> dict[str, str]:
        now = int(time.time())
        claims = {
            "iss": "https://idp.example.test",
            "aud": f"{BASE_URL}/mcp",
            "sub": subject,
            "client_id": f"client-{subject}",
            "tenant_id": TENANT,
            "scope": scope,
            "iat": now,
            "exp": now + 300,
        }
        return {"Authorization": f"Bearer {jwt.encode(claims, self._key, algorithm='EdDSA')}"}

    def call(
        self,
        name: str,
        trace_id: str,
        *,
        incident: str | None = None,
        subject: str = "agent-1",
        request_state: object = None,
        **arguments: object,
    ) -> _Reply:
        params: dict[str, object] = {
            "name": "evaluate_sla_credit",
            "arguments": {
                "trace_id": trace_id,
                "account_id": f"acct_AUDIT{name}",
                "incident_id": f"inc_AUDIT{incident or name}",
                "billing_period": self.period,
                **arguments,
            },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        }
        if request_state is not None:
            params["requestState"] = request_state
        response = self.client.post(
            "/mcp",
            headers={
                **self._auth(subject, "sla:evaluate"),
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": "tools/call",
                "Mcp-Name": "evaluate_sla_credit",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params},
        )
        return _Reply(response.json())

    def decide(
        self,
        approval_id: str,
        *,
        approved: bool,
        reason: str | None = None,
        subject: str = "approver-1",
        scope: str = "sla:approve",
    ) -> tuple[int, dict[str, object]]:
        response = self.client.post(
            f"/approvals/{approval_id}/decision",
            headers=self._auth(subject, scope),
            json={"approved": approved, "reason": reason},
        )
        return response.status_code, response.json()

    def pause(self, trace_id: str) -> tuple[str, object]:
        """Start the claim that needs approval; return (approval_id, requestState)."""
        result = self.call("LARGE", trace_id).result
        assert result["resultType"] == "input_required"
        meta = result["_meta"]
        assert isinstance(meta, dict)
        return str(meta["approval_id"]), result["requestState"]


def _claim(row: RecordedAuditRow) -> tuple[str, ...]:
    return (row.tenant_id, row.account_id, row.incident_id, row.billing_period)


def _decision(row: RecordedAuditRow) -> tuple[str, str, str, str | None]:
    return (row.principal_subject, row.outcome, row.decision_code, row.approver_id)


@pytest.mark.parametrize(
    ("name", "outcome", "decision_code", "matched_rule_id", "gross"),
    [
        (
            "ALLOW",
            "allow",
            "enterprise_standard_99_00_to_99_95",
            "enterprise_standard_99_00_to_99_95",
            "400.00",
        ),
        (
            "UNVERIFIED",
            "deny",
            "deny_unverified_incident",
            "deny_unverified_incident",
            "0.00",
        ),
        (
            "CAUSE",
            "deny",
            "deny_non_eligible_outage_cause",
            "deny_non_eligible_outage_cause",
            "0.00",
        ),
        ("SUSPENDED", "deny", "deny_inactive_account", "deny_inactive_account", "0.00"),
        ("LATE", "deny", "deny_expired_claim_window", "deny_expired_claim_window", "0.00"),
        ("TRIAL", "deny", "deny_free_trial_tier", "deny_free_trial_tier", "0.00"),
        ("LEGACY", "deny", "unsupported_service_tier", None, "0.00"),
        ("ZERO", "deny", "zero_credit_amount", "enterprise_standard_99_00_to_99_95", "0.00"),
        ("UPTIME", "no_sla_breach", "no_sla_breach", None, "0.00"),
    ],
)
def test_every_direct_decision_writes_exactly_one_row(
    name: str,
    outcome: str,
    decision_code: str,
    matched_rule_id: str | None,
    gross: str,
) -> None:
    with _Scenario() as scenario:
        reply = scenario.call(name, "audit-direct")
    assert reply.content["outcome"] == outcome

    (row,) = scenario.ledger.audit_rows()
    assert _claim(row) == (TENANT, f"acct_AUDIT{name}", f"inc_AUDIT{name}", scenario.period)
    assert _decision(row) == ("agent-1", outcome, decision_code, None)
    assert row.trace_id == "audit-direct"
    assert row.scope_id == "finops_sla_v1"
    assert row.matched_rule_id == matched_rule_id
    assert row.gross_credit_usd == Decimal(gross)
    assert str(row.net_credit_usd) == reply.content["net_credit_usd"]
    assert row.requires_human_approval is False
    # What is logged is what the caller was told, together with the facts behind it.
    assert json.loads(row.decision_payload_json) == reply.content
    context = json.loads(row.evaluation_context_json)
    assert context["prior_credits_applied_usd"] == "0.00"
    assert {"outage_cause", "account_status", "service_tier", "monthly_invoice_usd"} <= set(context)


def test_exhausted_cap_and_duplicate_claim_write_one_row_each() -> None:
    with _Scenario() as scenario:
        scenario.call("CAPPED", "audit-cap-1", incident="CAPPEDA")
        capped = scenario.call("CAPPED", "audit-cap-2", incident="CAPPEDB")
        duplicate = scenario.call("CAPPED", "audit-cap-3", incident="CAPPEDA", subject="agent-2")
    assert capped.content["matched_rule_id"] == "monthly_cap_exhausted"
    assert duplicate.content["matched_rule_id"] == "duplicate_claim"

    settled_row, capped_row, duplicate_row = scenario.ledger.audit_rows()
    assert settled_row.outcome == "allow"
    assert _decision(capped_row) == ("agent-1", "deny", "monthly_cap_exhausted", None)
    assert capped_row.incident_id == "inc_AUDITCAPPEDB"
    assert capped_row.gross_credit_usd == Decimal("250.00")
    assert _decision(duplicate_row) == ("agent-2", "deny", "duplicate_claim", None)
    assert duplicate_row.incident_id == "inc_AUDITCAPPEDA"
    assert duplicate_row.matched_rule_id is None
    assert json.loads(duplicate_row.decision_payload_json) == duplicate.content


def test_approved_claim_writes_a_row_for_each_pause_the_decision_and_the_settlement() -> None:
    rule = "require_human_approval_above_500_usd"
    with _Scenario() as scenario:
        approval_id, state = scenario.pause("audit-approve")
        still_pending = scenario.call("LARGE", "audit-approve", request_state=state)
        assert still_pending.result["resultType"] == "input_required"
        assert scenario.decide(approval_id, approved=True, reason="Verified outage")[0] == 200
        settled = scenario.call("LARGE", "audit-approve", request_state=state)
    assert settled.content["executed"] is True
    assert "approval_id" not in settled.content

    rows = scenario.ledger.audit_rows()
    assert [_decision(row) for row in rows] == [
        ("agent-1", "approval_required", rule, None),
        ("agent-1", "approval_required", rule, None),
        ("approver-1", "approved", "approver_decision", "approver-1"),
        ("agent-1", "allow", rule, "approver-1"),
    ]
    assert {_claim(row) for row in rows} == {
        (TENANT, "acct_AUDITLARGE", "inc_AUDITLARGE", scenario.period)
    }
    assert {row.net_credit_usd for row in rows} == {Decimal("1000.00")}
    assert [row.gross_credit_usd is None for row in rows] == [False, False, True, False]
    payloads = [json.loads(row.decision_payload_json) for row in rows]
    # Every row of the workflow can be joined on the approval id.
    assert {payload["approval_id"] for payload in payloads} == {approval_id}
    assert [payload.get("executed") for payload in payloads] == [False, False, None, True]
    assert payloads[2]["reason"] == "Verified outage"
    assert rows[2].trace_id == f"approval:{approval_id}"
    assert json.loads(rows[2].evaluation_context_json)["requester_subject"] == "agent-1"


def test_declined_claim_writes_a_row_for_the_decision_and_for_every_later_denial() -> None:
    with _Scenario() as scenario:
        approval_id, state = scenario.pause("audit-decline")
        assert scenario.decide(approval_id, approved=False)[0] == 200
        own_retry = scenario.call("LARGE", "audit-decline", request_state=state)
        other_agent = scenario.call("LARGE", "audit-decline-2", subject="agent-2")
    assert own_retry.content["outcome"] == "deny"
    assert other_agent.content["matched_rule_id"] == "approval_declined"

    rows = scenario.ledger.audit_rows()
    assert [_decision(row) for row in rows[1:]] == [
        ("approver-1", "declined", "approver_decision", "approver-1"),
        ("agent-1", "deny", "require_human_approval_above_500_usd", "approver-1"),
        ("agent-2", "deny", "approval_declined", None),
    ]
    assert json.loads(rows[1].decision_payload_json)["reason"] is None
    assert [row.approval_verified for row in rows] == [False, True, True, False]


def test_a_lower_configured_threshold_is_logged_as_approval_required() -> None:
    """The policy alone would allow 400.00; the pause must not be recorded as an allow."""
    with _Scenario(approval_threshold_usd=Decimal("100.00")) as scenario:
        paused = scenario.call("ALLOW", "audit-threshold")
    assert paused.result["resultType"] == "input_required"
    (row,) = scenario.ledger.audit_rows()
    assert row.outcome == "approval_required"
    assert row.requires_human_approval is True


def test_refused_requests_write_no_row() -> None:
    with _Scenario() as scenario:
        unknown = scenario.call("MISSING", "audit-refused-1")
        assert unknown.error_code == "FACTS_NOT_FOUND"
        extra_argument = scenario.call("ALLOW", "audit-refused-2", monthly_invoice_usd="9.00")
        assert extra_argument.error_code == "ARGUMENTS_INVALID"
        wrong_amount = scenario.call("ALLOW", "audit-refused-3", claimed_credit_usd="401.00")
        assert wrong_amount.content["error_code"] == "NUMERIC_CLAIM_MISMATCH"
        for _ in range(5):
            scenario.call("MISSING", "audit-refused-4")
        assert scenario.call("ALLOW", "audit-refused-4").error_code == "STEP_BUDGET_EXCEEDED"
        assert scenario.ledger.audit_rows() == ()

        approval_id, state = scenario.pause("audit-refused-5")
        rival = scenario.call("LARGE", "audit-refused-6", subject="agent-2")
        assert rival.error_code == "APPROVAL_ALREADY_PENDING"
        tampered = scenario.call("LARGE", "audit-refused-5", request_state=f"{state}x")
        assert "error" in tampered.payload
        assert scenario.decide(approval_id, approved=True, scope="sla:evaluate")[0] == 403
        assert scenario.decide(approval_id, approved=True, subject="agent-1")[0] == 403
        assert len(scenario.ledger.audit_rows()) == 1

        assert scenario.decide(approval_id, approved=True)[0] == 200
        assert scenario.decide(approval_id, approved=False)[0] == 409
        scenario.call("LARGE", "audit-refused-5", request_state=state)
        replayed = scenario.call("LARGE", "audit-refused-5", request_state=state)
        assert replayed.error_code == "APPROVAL_CONSUMED"
    assert [row.outcome for row in scenario.ledger.audit_rows()] == [
        "approval_required",
        "approved",
        "allow",
    ]


@pytest.mark.parametrize("name", ["ALLOW", "SUSPENDED", "UPTIME", "LARGE"])
def test_no_result_is_returned_when_its_audit_row_cannot_be_written(name: str) -> None:
    with _Scenario() as scenario:
        scenario.ledger.audit_fails = True
        failed = scenario.call(name, "audit-fails")
        assert failed.result["isError"] is True
        assert set(failed.content) == {"error_code", "message", "details"}
        assert failed.content["error_code"] == "LEDGER_SETTLEMENT_ERROR"
        assert "requestState" not in failed.result
        assert not scenario.ledger.is_settled(
            f"acct_AUDIT{name}", f"inc_AUDIT{name}", scenario.period
        )
        assert scenario.ledger.audit_rows() == ()

        scenario.ledger.audit_fails = False
        scenario.call(name, "audit-recovers")
    assert len(scenario.ledger.audit_rows()) == 1


@pytest.mark.parametrize("approved", [True, False])
def test_decision_without_an_audit_row_is_not_stored(approved: bool) -> None:
    with _Scenario() as scenario:
        approval_id, _state = scenario.pause("audit-decision-fails")
        scenario.ledger.audit_fails = True
        assert scenario.decide(approval_id, approved=approved) == (
            503,
            {"detail": "Approval decision could not be recorded"},
        )
        stored = scenario.approvals.get(approval_id)
        assert stored is not None
        assert stored.status == ApprovalStatus.PENDING
        assert stored.approver_subject is None

        scenario.ledger.audit_fails = False
        assert scenario.decide(approval_id, approved=approved)[0] == 200
    assert len(scenario.ledger.audit_rows()) == 2


def test_decide_requires_a_ledger_on_every_repository() -> None:
    for entry_point in (
        ApprovalRepository.decide,
        InMemoryApprovalRepository.decide,
        PostgresApprovalRepository.decide,
        PostgresApprovalRepository.decide_from_connection,
    ):
        parameter = inspect.signature(entry_point).parameters["ledger"]
        assert parameter.default is inspect.Parameter.empty, entry_point.__qualname__


def test_audit_entry_validation_and_binding_to_the_settlement() -> None:
    entry = AuditLogEntry(
        trace_id="trace-1",
        tenant_id=TENANT,
        principal_subject="agent-1",
        account_id="acct_AUDITALLOW",
        incident_id="inc_AUDITALLOW",
        billing_period="2026-12",
        scope_id="finops_sla_v1",
        decision_code="approver_decision",
        outcome="allow",
        gross_credit_usd=Decimal("400.00"),
        net_credit_usd=Decimal("400.00"),
        evaluation_context={},
        decision_payload={},
    )
    for name in ("tenant_id", "principal_subject", "account_id", "incident_id", "billing_period"):
        with pytest.raises(TypeError, match=name):
            AuditLogEntry(
                **{
                    field: getattr(entry, field)
                    for field in AuditLogEntry.__dataclass_fields__
                    if field != name
                }
            )
        with pytest.raises(CreditLedgerError):
            LedgerValidator.normalize_audit_entry(replace(entry, **{name: " "}))

    # Only approver decisions may lack a gross amount.
    for outcome in ("approved", "declined"):
        decision = replace(entry, outcome=outcome, gross_credit_usd=None)
        assert LedgerValidator.normalize_audit_entry(decision).gross_credit_usd is None
    for outcome in ("allow", "deny", "approval_required", "no_sla_breach"):
        with pytest.raises(CreditLedgerError):
            LedgerValidator.normalize_audit_entry(
                replace(entry, outcome=outcome, gross_credit_usd=None)
            )
    for invalid in (
        replace(entry, outcome="maybe"),
        replace(entry, approval_verified="yes"),  # type: ignore[arg-type]
        {"outcome": "allow"},
    ):
        with pytest.raises(CreditLedgerError):
            LedgerValidator.normalize_audit_entry(invalid)  # type: ignore[arg-type]

    # PostgreSQL stores -0.00 as 0.00, so the hash must not see the sign.
    unsigned = LedgerValidator.normalize_audit_entry(
        replace(entry, net_credit_usd=Decimal("-0.00"))
    )
    assert str(unsigned.net_credit_usd) == "0.00"

    # An entry that describes another claim, caller, amount, or outcome cannot be settled.
    ledger = InMemoryCreditLedger()

    def settle(audit_entry: AuditLogEntry) -> None:
        ledger.settle(
            account_id="acct_AUDITALLOW",
            incident_id="inc_AUDITALLOW",
            billing_period="2026-12",
            net_credit_usd=Decimal("400.00"),
            expected_settled_total_usd=Decimal("0.00"),
            trace_id="trace-1",
            tenant_id=TENANT,
            principal_subject="agent-1",
            audit_entry=audit_entry,
        )

    for changed in (
        {"trace_id": "trace-2"},
        {"tenant_id": "tenant-other"},
        {"principal_subject": "agent-2"},
        {"account_id": "acct_AUDITOTHER"},
        {"incident_id": "inc_AUDITOTHER"},
        {"billing_period": "2026-11"},
        {"outcome": "deny"},
        {"net_credit_usd": Decimal("399.99")},
    ):
        with pytest.raises(CreditLedgerError):
            settle(replace(entry, **changed))  # type: ignore[arg-type]
    assert ledger.audit_rows() == ()
    settle(entry)
    assert len(ledger.audit_rows()) == 1
