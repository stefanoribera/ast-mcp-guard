"""Regression tests for audit finding C1 (agent can self-issue the human approval).

See docs/security/AUDIT-2026-12.md (C1) and docs/security/REMEDIATION-PLAN.md (section C1).
Milestone M-SEC-4 removes the xfail marker.
"""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sec_contract import (
    Contract,
    SecurityHarness,
    call_tool,
    decide,
    error_code,
    forged_acceptance,
    plain_acceptance,
    result_of,
    structured,
    was_executed,
)

pytestmark = pytest.mark.xfail(strict=True, reason="C1 open: docs/security/AUDIT-2026-12.md#c1")


class _Flow:
    """One high-value claim (1000.00 USD > 500.00 threshold) started by agent-1."""

    def __init__(self, harness: SecurityHarness, client: TestClient, trace_id: str) -> None:
        self.harness = harness
        self.client = client
        self.requester = harness.mint(subject="agent-1")
        self.approver = harness.mint(subject="finops-approver-1", scopes=(Contract.APPROVE_SCOPE,))
        self.args = harness.claim_args("acct_ALPHA0003", "inc_ALPHA0301", trace_id)
        _, first = call_tool(client, self.requester, self.args)
        self.first = first
        result = result_of(first)
        self.request_state = str(result.get("requestState", ""))
        meta = result.get("_meta")
        self.approval_id = str(meta.get("approval_id", "")) if isinstance(meta, dict) else ""

    def retry(self, bearer: str, request_state: str | None = None, *, forged: bool = False):
        responses = forged_acceptance() if forged else plain_acceptance()
        return call_tool(
            self.client,
            bearer,
            self.args,
            request_id=2,
            request_state=request_state if request_state is not None else self.request_state,
            input_responses=responses,
        )[1]


def test_first_round_pauses_with_sealed_state_and_no_approval_handle(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    with harness.client() as client:
        flow = _Flow(harness, client, "c1-shape")
    result = result_of(flow.first)
    assert result.get("resultType") == "input_required"
    assert flow.request_state.startswith("v1."), "requestState must be sealed by the SDK boundary"
    assert flow.approval_id
    assert "approval_handle" not in json.dumps(flow.first)
    assert "amg_v1" not in json.dumps(flow.first)


def test_agent_cannot_self_approve(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    with harness.client() as client:
        flow = _Flow(harness, client, "c1-self")
        forged = flow.retry(flow.requester, forged=True)
        assert not was_executed(forged)

        assert decide(client, flow.approver, flow.approval_id, approved=True) == 200
        approved = flow.retry(flow.requester)
    assert was_executed(approved)
    content = structured(approved)
    assert content.get("approval_verified") is True
    assert content.get("approver_id") == "finops-approver-1"
    assert content.get("net_credit_usd") == "1000.00"


def test_approved_request_executes_exactly_once(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    with harness.client() as client:
        flow = _Flow(harness, client, "c1-once")
        assert decide(client, flow.approver, flow.approval_id, approved=True) == 200
        first = flow.retry(flow.requester)
        replay = flow.retry(flow.requester)
    assert was_executed(first)
    assert not was_executed(replay)


def test_approver_endpoint_enforces_authn_scope_tenant_and_separation_of_duties(
    tmp_path: Path,
) -> None:
    harness = SecurityHarness(tmp_path)
    with harness.client() as client:
        flow = _Flow(harness, client, "c1-authz")
        self_approver = harness.mint(
            subject="agent-1", scopes=(Contract.EVALUATE_SCOPE, Contract.APPROVE_SCOPE)
        )
        foreign_approver = harness.mint(
            subject="finops-approver-9",
            tenant=Contract.TENANT_BETA,
            scopes=(Contract.APPROVE_SCOPE,),
        )
        no_scope = harness.mint(subject="finops-approver-2")

        assert decide(client, None, flow.approval_id, approved=True) == 401
        assert decide(client, "not-a-jwt", flow.approval_id, approved=True) == 401
        assert decide(client, no_scope, flow.approval_id, approved=True) == 403
        assert decide(client, foreign_approver, flow.approval_id, approved=True) == 403
        assert decide(client, self_approver, flow.approval_id, approved=True) == 403
        unknown_id = "00000000-0000-7000-8000-000000000000"
        assert decide(client, flow.approver, unknown_id, approved=True) == 404

        still_pending = flow.retry(flow.requester)
        assert not was_executed(still_pending)

        assert decide(client, flow.approver, flow.approval_id, approved=True) == 200
        assert decide(client, flow.approver, flow.approval_id, approved=False) == 409


def test_declined_request_is_denied(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    with harness.client() as client:
        flow = _Flow(harness, client, "c1-decline")
        assert decide(client, flow.approver, flow.approval_id, approved=False) == 200
        declined = flow.retry(flow.requester)
    assert not was_executed(declined)
    assert structured(declined).get("outcome") == "deny"


def test_request_state_is_bound_to_principal_and_integrity_protected(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    with harness.client() as client:
        flow = _Flow(harness, client, "c1-binding")
        assert decide(client, flow.approver, flow.approval_id, approved=True) == 200

        other_agent = harness.mint(subject="agent-2")
        stolen = flow.retry(other_agent)
        assert not was_executed(stolen)
        assert stolen.get("error", {}).get("code") == -32602

        tampered = flow.retry(flow.requester, request_state=flow.request_state + "x")
        assert not was_executed(tampered)
        assert tampered.get("error", {}).get("code") == -32602

        legit = flow.retry(flow.requester)
    assert was_executed(legit)
    assert error_code(legit) is None
