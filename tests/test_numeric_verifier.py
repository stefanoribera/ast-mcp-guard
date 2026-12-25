"""Unit tests for deterministic Decimal SLA arithmetic and claim verification."""

from decimal import Decimal

import pytest

from ast_mcp_guard.engine.errors import EngineErrorCode, NumericVerificationError
from ast_mcp_guard.engine.numeric_verifier import (
    NumericVerifier,
    SLACreditInput,
    SLACreditResult,
)


def test_parse_strict_decimal_valid_and_rejected() -> None:
    """Verify strict Decimal parsing accepts finite non-bool values and rejects floats/NaNs."""
    assert NumericVerifier.parse_strict_decimal(Decimal("123.45"), "amount") == Decimal("123.45")
    assert NumericVerifier.parse_strict_decimal(500, "amount") == Decimal("500")
    assert NumericVerifier.parse_strict_decimal("99.95", "uptime") == Decimal("99.95")

    with pytest.raises(NumericVerificationError) as float_exc:
        NumericVerifier.parse_strict_decimal(12.34, "amount")
    assert float_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    for bad in [True, False, None, [1], "", "   ", "NaN", "sNaN", "Infinity", "-Infinity", "abc"]:
        with pytest.raises(NumericVerificationError) as inv_exc:
            NumericVerifier.parse_strict_decimal(bad, "field")
        assert inv_exc.value.code == EngineErrorCode.NUMERIC_INVALID_DECIMAL

    with pytest.raises(NumericVerificationError) as non_finite_dec:
        NumericVerifier.parse_strict_decimal(Decimal("NaN"), "amount")
    assert non_finite_dec.value.code == EngineErrorCode.NUMERIC_INVALID_DECIMAL


def test_quantize_round_half_up() -> None:
    """Verify ROUND_HALF_UP quantization for USD and percentage precision."""
    assert NumericVerifier.quantize_usd(Decimal("10.005")) == Decimal("10.01")
    assert NumericVerifier.quantize_usd(Decimal("10.004")) == Decimal("10.00")
    assert NumericVerifier.quantize_pct(Decimal("99.94995")) == Decimal("99.9500")
    assert NumericVerifier.quantize_pct(Decimal("99.94994")) == Decimal("99.9499")


def test_compute_uptime_pct() -> None:
    """Verify exact Decimal uptime calculation and boundary error handling."""
    verifier = NumericVerifier()
    assert verifier.compute_uptime_pct(43200, 45) == Decimal("99.8958")
    assert verifier.compute_uptime_pct(43200, 0) == Decimal("100.0000")
    assert verifier.compute_uptime_pct(100, 100) == Decimal("0.0000")

    with pytest.raises(NumericVerificationError) as div_zero_exc:
        verifier.compute_uptime_pct(total_minutes=0, downtime_minutes=0)
    assert div_zero_exc.value.code == EngineErrorCode.NUMERIC_DIVISION_BY_ZERO

    for total, down in [(-1, 0), (100, -1), (100, 101)]:
        with pytest.raises(NumericVerificationError) as range_exc:
            verifier.compute_uptime_pct(total_minutes=total, downtime_minutes=down)
        assert range_exc.value.code == EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE

    with pytest.raises(NumericVerificationError) as float_exc:
        verifier.compute_uptime_pct(total_minutes=100.0, downtime_minutes=1)  # type: ignore[arg-type]
    assert float_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN


def test_compute_sla_credit_breach_and_non_breach() -> None:
    """Verify SLA credit computation for non-breach, standard breach, and $500 boundary."""
    verifier = NumericVerifier()

    no_breach = verifier.compute_sla_credit(
        SLACreditInput(
            monthly_invoice_usd=Decimal("2000.00"),
            observed_uptime_pct=Decimal("99.9500"),
            committed_sla_pct=Decimal("99.9500"),
            tier_credit_rate_pct=Decimal("10.00"),
            max_monthly_cap_pct=Decimal("25.00"),
        )
    )
    assert isinstance(no_breach, SLACreditResult)
    assert no_breach.sla_breached is False
    assert no_breach.net_credit_usd == Decimal("0.00")
    assert no_breach.requires_human_approval is False

    under_500 = verifier.compute_sla_credit(
        SLACreditInput(
            monthly_invoice_usd=Decimal("2000.00"),
            observed_uptime_pct=Decimal("99.8000"),
            committed_sla_pct=Decimal("99.9500"),
            tier_credit_rate_pct=Decimal("10.00"),
            max_monthly_cap_pct=Decimal("25.00"),
        )
    )
    assert under_500.sla_breached is True
    assert under_500.gross_credit_usd == Decimal("200.00")
    assert under_500.net_credit_usd == Decimal("200.00")
    assert under_500.requires_human_approval is False

    exact_500 = verifier.compute_sla_credit(
        SLACreditInput(
            monthly_invoice_usd=Decimal("5000.00"),
            observed_uptime_pct=Decimal("99.8000"),
            committed_sla_pct=Decimal("99.9500"),
            tier_credit_rate_pct=Decimal("10.00"),
            max_monthly_cap_pct=Decimal("25.00"),
        )
    )
    assert exact_500.net_credit_usd == Decimal("500.00")
    assert exact_500.requires_human_approval is False

    over_500 = verifier.compute_sla_credit(
        SLACreditInput(
            monthly_invoice_usd=Decimal("5000.10"),
            observed_uptime_pct=Decimal("99.8000"),
            committed_sla_pct=Decimal("99.9500"),
            tier_credit_rate_pct=Decimal("10.00"),
            max_monthly_cap_pct=Decimal("25.00"),
        )
    )
    assert over_500.net_credit_usd == Decimal("500.01")
    assert over_500.requires_human_approval is True


def test_compute_sla_credit_cap_clamping_and_range_validation() -> None:
    """Verify monthly cap clamping with prior credits and fail-closed range checks."""
    verifier = NumericVerifier()

    clamped = verifier.compute_sla_credit(
        SLACreditInput(
            monthly_invoice_usd=Decimal("1000.00"),
            observed_uptime_pct=Decimal("98.5000"),
            committed_sla_pct=Decimal("99.9500"),
            tier_credit_rate_pct=Decimal("25.00"),
            max_monthly_cap_pct=Decimal("25.00"),
            prior_credits_applied_usd=Decimal("200.00"),
        )
    )
    assert clamped.gross_credit_usd == Decimal("250.00")
    assert clamped.remaining_cap_usd == Decimal("50.00")
    assert clamped.net_credit_usd == Decimal("50.00")
    assert clamped.capped is True

    exhausted = verifier.compute_sla_credit(
        SLACreditInput(
            monthly_invoice_usd=Decimal("1000.00"),
            observed_uptime_pct=Decimal("98.5000"),
            committed_sla_pct=Decimal("99.9500"),
            tier_credit_rate_pct=Decimal("25.00"),
            max_monthly_cap_pct=Decimal("25.00"),
            prior_credits_applied_usd=Decimal("300.00"),
        )
    )
    assert exhausted.remaining_cap_usd == Decimal("0.00")
    assert exhausted.net_credit_usd == Decimal("0.00")
    assert exhausted.capped is True

    invalid_inputs = [
        SLACreditInput(
            monthly_invoice_usd=Decimal("-1.00"),
            observed_uptime_pct=Decimal("99.00"),
            committed_sla_pct=Decimal("99.95"),
            tier_credit_rate_pct=Decimal("10.00"),
            max_monthly_cap_pct=Decimal("25.00"),
        ),
        SLACreditInput(
            monthly_invoice_usd=Decimal("1000.00"),
            observed_uptime_pct=Decimal("100.01"),
            committed_sla_pct=Decimal("99.95"),
            tier_credit_rate_pct=Decimal("10.00"),
            max_monthly_cap_pct=Decimal("25.00"),
        ),
        SLACreditInput(
            monthly_invoice_usd=Decimal("1000.00"),
            observed_uptime_pct=Decimal("99.00"),
            committed_sla_pct=Decimal("0.00"),
            tier_credit_rate_pct=Decimal("10.00"),
            max_monthly_cap_pct=Decimal("25.00"),
        ),
        SLACreditInput(
            monthly_invoice_usd=Decimal("1000.00"),
            observed_uptime_pct=Decimal("99.00"),
            committed_sla_pct=Decimal("99.95"),
            tier_credit_rate_pct=Decimal("101.00"),
            max_monthly_cap_pct=Decimal("25.00"),
        ),
        SLACreditInput(
            monthly_invoice_usd=Decimal("1000.00"),
            observed_uptime_pct=Decimal("99.00"),
            committed_sla_pct=Decimal("99.95"),
            tier_credit_rate_pct=Decimal("10.00"),
            max_monthly_cap_pct=Decimal("-5.00"),
        ),
        SLACreditInput(
            monthly_invoice_usd=Decimal("1000.00"),
            observed_uptime_pct=Decimal("99.00"),
            committed_sla_pct=Decimal("99.95"),
            tier_credit_rate_pct=Decimal("10.00"),
            max_monthly_cap_pct=Decimal("25.00"),
            prior_credits_applied_usd=Decimal("-0.01"),
        ),
        SLACreditInput(
            monthly_invoice_usd=Decimal("1000.00"),
            observed_uptime_pct=Decimal("99.00"),
            committed_sla_pct=Decimal("99.95"),
            tier_credit_rate_pct=Decimal("10.00"),
            max_monthly_cap_pct=Decimal("25.00"),
            approval_threshold_usd=Decimal("-1.00"),
        ),
    ]
    for bad_input in invalid_inputs:
        with pytest.raises(NumericVerificationError) as exc_info:
            verifier.compute_sla_credit(bad_input)
        assert exc_info.value.code == EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE


def test_verify_claimed_amount() -> None:
    """Verify agent-claimed USD amount verification and mismatch reporting."""
    verifier = NumericVerifier()
    assert verifier.verify_claimed_amount("200.00", Decimal("200.00")) == Decimal("200.00")
    assert verifier.verify_claimed_amount(
        Decimal("200.01"),
        Decimal("200.00"),
        tolerance_usd=Decimal("0.01"),
    ) == Decimal("200.01")

    with pytest.raises(NumericVerificationError) as mismatch_exc:
        verifier.verify_claimed_amount("250.00", Decimal("200.00"))
    assert mismatch_exc.value.code == EngineErrorCode.NUMERIC_CLAIM_MISMATCH
    assert mismatch_exc.value.details["delta_usd"] == "50.00"

    with pytest.raises(NumericVerificationError) as neg_tol_exc:
        verifier.verify_claimed_amount("200.00", Decimal("200.00"), tolerance_usd=Decimal("-0.01"))
    assert neg_tol_exc.value.code == EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE

    with pytest.raises(NumericVerificationError) as float_tol_exc:
        verifier.verify_claimed_amount(
            "200.00",
            Decimal("200.00"),
            tolerance_usd=0.01,  # type: ignore[arg-type]
        )
    assert float_tol_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN


def test_policy_store_end_to_end_finops_sla_v1() -> None:
    """Verify PolicyStore end-to-end SLA credit calculation, escalation, and claim mismatch."""
    from pathlib import Path

    from ast_mcp_guard.engine.policy_store import PolicyDecisionOutcome, PolicyStore

    policy_path = Path(__file__).resolve().parents[1] / "policies" / "finops_sla_v1.json"
    store = PolicyStore.from_file(policy_path)

    allow_decision = store.evaluate_claim(
        "finops_sla_v1",
        {
            "incident_verified": True,
            "outage_cause": "provider_region_outage",
            "account_status": "active",
            "claim_age_days": 5,
            "service_tier": "enterprise_critical",
            "observed_uptime_pct": Decimal("99.95"),
            "monthly_invoice_usd": Decimal("2000.00"),
        },
        claimed_credit_usd="200.00",
    )
    assert allow_decision.outcome == PolicyDecisionOutcome.ALLOW
    assert allow_decision.matched_tier_id == "enterprise_critical_99_90_to_99_99"
    assert allow_decision.net_credit_usd == Decimal("200.00")
    assert allow_decision.requires_human_approval is False

    approval_decision = store.evaluate_claim(
        "finops_sla_v1",
        {
            "incident_verified": True,
            "outage_cause": "provider_region_outage",
            "account_status": "active",
            "claim_age_days": 5,
            "service_tier": "enterprise_critical",
            "observed_uptime_pct": Decimal("98.50"),
            "monthly_invoice_usd": Decimal("3000.00"),
        },
        claimed_credit_usd=Decimal("900.00"),
    )
    assert approval_decision.outcome == PolicyDecisionOutcome.APPROVAL_REQUIRED
    assert approval_decision.matched_tier_id == "enterprise_critical_below_99_00"
    assert approval_decision.net_credit_usd == Decimal("900.00")
    assert approval_decision.requires_human_approval is True
    assert approval_decision.matched_rule_id == "require_human_approval_above_500_usd"

    no_breach_decision = store.evaluate_claim(
        "finops_sla_v1",
        {
            "incident_verified": True,
            "outage_cause": "provider_region_outage",
            "account_status": "active",
            "claim_age_days": 2,
            "service_tier": "enterprise_standard",
            "observed_uptime_pct": Decimal("99.98"),
            "monthly_invoice_usd": Decimal("5000.00"),
        },
        claimed_credit_usd="0.00",
    )
    assert no_breach_decision.outcome == PolicyDecisionOutcome.NO_SLA_BREACH
    assert no_breach_decision.net_credit_usd == Decimal("0.00")

    unknown_tier_decision = store.evaluate_claim(
        "finops_sla_v1",
        {
            "incident_verified": True,
            "outage_cause": "provider_region_outage",
            "account_status": "active",
            "claim_age_days": 2,
            "service_tier": "legacy_unsupported",
            "observed_uptime_pct": Decimal("95.00"),
            "monthly_invoice_usd": Decimal("1000.00"),
        },
    )
    assert unknown_tier_decision.outcome == PolicyDecisionOutcome.DENY
    assert unknown_tier_decision.matched_rule_id == "unsupported_service_tier"

    with pytest.raises(NumericVerificationError) as mismatch_exc:
        store.evaluate_claim(
            "finops_sla_v1",
            {
                "incident_verified": True,
                "outage_cause": "provider_region_outage",
                "account_status": "active",
                "claim_age_days": 5,
                "service_tier": "business",
                "observed_uptime_pct": Decimal("99.80"),
                "monthly_invoice_usd": Decimal("1000.00"),
            },
            claimed_credit_usd="250.00",
        )
    assert mismatch_exc.value.code == EngineErrorCode.NUMERIC_CLAIM_MISMATCH


def test_policy_store_denies_zero_net_credit_with_computed_numeric_fields() -> None:
    """Verify an exhausted cap or a zero credit is a DENY carrying the computed amounts."""
    from pathlib import Path

    from ast_mcp_guard.engine.policy_store import PolicyDecisionOutcome, PolicyStore

    policy_path = Path(__file__).resolve().parents[1] / "policies" / "finops_sla_v1.json"
    store = PolicyStore.from_file(policy_path)
    # enterprise_critical, 99.95 % uptime: 10 % of the invoice, capped at 30 % per month.
    base_context: dict[str, object] = {
        "incident_verified": True,
        "outage_cause": "provider_region_outage",
        "account_status": "active",
        "claim_age_days": 5,
        "service_tier": "enterprise_critical",
        "observed_uptime_pct": Decimal("99.95"),
        "monthly_invoice_usd": Decimal("2000.00"),
    }

    for prior_credits in (Decimal("600.00"), Decimal("750.00")):
        exhausted = store.evaluate_claim(
            "finops_sla_v1",
            {**base_context, "prior_credits_applied_usd": prior_credits},
            claimed_credit_usd="0.00",
        )
        assert exhausted.outcome == PolicyDecisionOutcome.DENY
        assert exhausted.matched_rule_id == "monthly_cap_exhausted"
        assert exhausted.reason == (
            "Monthly SLA credit cap for this billing period is already exhausted."
        )
        assert exhausted.matched_tier_id == "enterprise_critical_99_90_to_99_99"
        assert exhausted.sla_breached is True
        assert exhausted.gross_credit_usd == Decimal("200.00")
        assert exhausted.net_credit_usd == Decimal("0.00")
        assert exhausted.max_monthly_cap_usd == Decimal("600.00")
        assert exhausted.remaining_cap_usd == Decimal("0.00")
        assert exhausted.capped is True
        assert exhausted.requires_human_approval is False

    # One cent of remaining cap is still a (capped) allow, not a denial.
    last_cent = store.evaluate_claim(
        "finops_sla_v1",
        {**base_context, "prior_credits_applied_usd": Decimal("599.99")},
    )
    assert last_cent.outcome == PolicyDecisionOutcome.ALLOW
    assert last_cent.net_credit_usd == Decimal("0.01")
    assert last_cent.capped is True

    # A zero gross credit is denied with its own synthetic rule ID.
    zero_gross = store.evaluate_claim(
        "finops_sla_v1",
        {**base_context, "monthly_invoice_usd": Decimal("0.00")},
    )
    assert zero_gross.outcome == PolicyDecisionOutcome.DENY
    assert zero_gross.matched_rule_id == "zero_credit_amount"
    assert zero_gross.reason == "Computed SLA credit is zero."
    assert zero_gross.matched_tier_id == "enterprise_critical_99_90_to_99_99"
    assert zero_gross.sla_breached is True
    assert zero_gross.gross_credit_usd == Decimal("0.00")
    assert zero_gross.net_credit_usd == Decimal("0.00")
    assert zero_gross.capped is False

    # The claimed amount is still verified before the denial is returned.
    with pytest.raises(NumericVerificationError) as mismatch_exc:
        store.evaluate_claim(
            "finops_sla_v1",
            {**base_context, "prior_credits_applied_usd": Decimal("600.00")},
            claimed_credit_usd="200.00",
        )
    assert mismatch_exc.value.code == EngineErrorCode.NUMERIC_CLAIM_MISMATCH
