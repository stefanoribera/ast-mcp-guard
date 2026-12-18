"""Regression tests for audit finding C3 (financial facts supplied by the untrusted agent).

See docs/security/AUDIT-2026-12.md (C3) and docs/security/REMEDIATION-PLAN.md (section C3).
Milestone M-SEC-2 removes the xfail marker.
"""

from pathlib import Path

import pytest
from sec_contract import (
    Contract,
    SecurityHarness,
    call_tool,
    error_code,
    list_tools,
    structured,
    was_executed,
)

pytestmark = pytest.mark.xfail(strict=True, reason="C3 open: docs/security/AUDIT-2026-12.md#c3")


def test_identifier_only_claim_is_evaluated_from_facts(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    bearer = harness.mint(subject="agent-1")
    with harness.client() as client:
        _, payload = call_tool(
            client, bearer, harness.claim_args("acct_ALPHA0001", "inc_ALPHA0001", "c3-ok")
        )
    content = structured(payload)
    assert content.get("outcome") == "allow"
    assert content.get("net_credit_usd") == "400.00"
    assert content.get("observed_uptime_pct") == "99.5000"
    assert was_executed(payload)


def test_client_supplied_financial_facts_are_rejected(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    bearer = harness.mint(subject="agent-1")
    smuggled = {
        **harness.claim_args("acct_ALPHA0001", "inc_ALPHA0001", "c3-smuggle"),
        "monthly_invoice_usd": "999999.00",
        "observed_uptime_pct": "0",
        "prior_credits_applied_usd": "0",
        "account_status": "active",
    }
    with harness.client() as client:
        _, payload = call_tool(client, bearer, smuggled)
    assert error_code(payload) == "ARGUMENTS_INVALID"
    assert not was_executed(payload)


def test_policy_inputs_come_from_system_of_record(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    bearer = harness.mint(subject="agent-1")
    with harness.client() as client:
        _, suspended = call_tool(
            client, bearer, harness.claim_args("acct_ALPHA0002", "inc_ALPHA0201", "c3-susp")
        )
        _, maintenance = call_tool(
            client, bearer, harness.claim_args("acct_ALPHA0001", "inc_MAINT0001", "c3-maint")
        )
    assert structured(suspended).get("matched_rule_id") == "deny_inactive_account"
    assert not was_executed(suspended)
    # H1 may rename the exclusion rule to an allowlist rule; either id proves the fact was used.
    assert structured(maintenance).get("matched_rule_id") in {
        "deny_excluded_outage_cause",
        "deny_non_eligible_outage_cause",
    }
    assert not was_executed(maintenance)


def test_foreign_tenant_and_unknown_account_are_indistinguishable(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    alpha = harness.mint(subject="agent-1", tenant=Contract.TENANT_ALPHA)
    beta = harness.mint(subject="agent-9", tenant=Contract.TENANT_BETA)
    with harness.client() as client:
        _, foreign = call_tool(
            client, alpha, harness.claim_args("acct_BETA00001", "inc_BETA00001", "c3-foreign")
        )
        _, unknown = call_tool(
            client, alpha, harness.claim_args("acct_NOPE00001", "inc_NOPE00001", "c3-unknown")
        )
        _, own = call_tool(
            client, beta, harness.claim_args("acct_BETA00001", "inc_BETA00001", "c3-own")
        )
    assert error_code(foreign) == "FACTS_NOT_FOUND"
    assert error_code(unknown) == "FACTS_NOT_FOUND"
    assert foreign["error"] == unknown["error"], "no existence oracle across tenants"
    assert not was_executed(foreign)
    assert was_executed(own)


def test_incident_must_belong_to_the_claimed_account(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    bearer = harness.mint(subject="agent-1")
    with harness.client() as client:
        _, payload = call_tool(
            client, bearer, harness.claim_args("acct_ALPHA0001", "inc_ALPHA0301", "c3-mixed")
        )
    assert error_code(payload) == "FACTS_NOT_FOUND"
    assert not was_executed(payload)


def test_published_input_schema_is_closed_and_identifier_only(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path)
    with harness.client() as client:
        _, payload, _ = list_tools(client, harness.mint(subject="agent-1"))
    tools = {tool["name"]: tool for tool in payload["result"]["tools"]}
    schema = tools[Contract.TOOL]["inputSchema"]
    assert schema.get("additionalProperties") is False
    assert {"trace_id", "account_id", "incident_id", "billing_period"} <= set(schema["required"])
    forbidden = {
        "monthly_invoice_usd",
        "observed_uptime_pct",
        "prior_credits_applied_usd",
        "incident_verified",
        "account_status",
        "outage_cause",
        "claim_age_days",
        "service_tier",
        "total_minutes",
        "downtime_minutes",
        "policy_id",
    }
    assert forbidden.isdisjoint(schema["properties"])
