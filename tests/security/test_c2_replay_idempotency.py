"""Regression tests for audit finding C2 (replay, double settlement, client-controlled cap).

See docs/security/AUDIT-2026-12.md (C2) and docs/security/REMEDIATION-PLAN.md (section C2).
Milestone M-SEC-3 removes the xfail marker. Approval single-use is covered in
test_c1_approval_workflow.py.
"""

from pathlib import Path

import pytest
from sec_contract import SecurityHarness, call_tool, structured, was_executed

pytestmark = pytest.mark.xfail(strict=True, reason="C2 open: docs/security/AUDIT-2026-12.md#c2")


def test_same_incident_cannot_be_settled_twice(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    bearer = harness.mint(subject="agent-1")
    with harness.client() as client:
        _, first = call_tool(
            client, bearer, harness.claim_args("acct_ALPHA0001", "inc_ALPHA0001", "c2-a")
        )
        _, second = call_tool(
            client, bearer, harness.claim_args("acct_ALPHA0001", "inc_ALPHA0001", "c2-b")
        )
    assert was_executed(first)
    assert structured(first).get("net_credit_usd") == "400.00"
    assert not was_executed(second)
    assert structured(second).get("outcome") == "deny"
    assert structured(second).get("matched_rule_id") == "duplicate_claim"


def test_a_different_agent_cannot_resettle_the_same_incident(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    with harness.client() as client:
        _, first = call_tool(
            client,
            harness.mint(subject="agent-1"),
            harness.claim_args("acct_ALPHA0001", "inc_ALPHA0002", "c2-agent-1"),
        )
        _, second = call_tool(
            client,
            harness.mint(subject="agent-2"),
            harness.claim_args("acct_ALPHA0001", "inc_ALPHA0002", "c2-agent-2"),
        )
    assert was_executed(first)
    assert not was_executed(second)
    assert structured(second).get("matched_rule_id") == "duplicate_claim"


def test_monthly_cap_is_enforced_from_the_ledger(tmp_path: Path) -> None:
    # Invoice 4000.00, 10 % tier -> 400.00 gross per incident, cap 25 % -> 1000.00.
    harness = SecurityHarness(tmp_path)
    bearer = harness.mint(subject="agent-1")
    with harness.client() as client:
        results = [
            call_tool(
                client,
                bearer,
                harness.claim_args("acct_ALPHA0001", incident_id, f"c2-cap-{index}"),
            )[1]
            for index, incident_id in enumerate(("inc_ALPHA0001", "inc_ALPHA0002", "inc_ALPHA0003"))
        ]
    assert [structured(item).get("net_credit_usd") for item in results] == [
        "400.00",
        "400.00",
        "200.00",
    ]
    assert structured(results[2]).get("capped") is True
    assert all(was_executed(item) for item in results)
