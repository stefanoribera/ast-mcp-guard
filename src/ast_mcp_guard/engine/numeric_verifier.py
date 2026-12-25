"""Deterministic Decimal arithmetic and SLA credit verification engine."""

import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import (
    ROUND_HALF_UP,
    Context,
    Decimal,
    DecimalException,
    DivisionByZero,
    InvalidOperation,
    Overflow,
    localcontext,
)
from typing import ClassVar

from ast_mcp_guard.engine.errors import EngineErrorCode, NumericVerificationError


@dataclass(frozen=True, slots=True)
class SLACreditInput:
    """Validated inputs required to compute an Enterprise Cloud FinOps SLA credit."""

    monthly_invoice_usd: Decimal
    observed_uptime_pct: Decimal
    committed_sla_pct: Decimal
    tier_credit_rate_pct: Decimal
    max_monthly_cap_pct: Decimal
    prior_credits_applied_usd: Decimal = Decimal("0.00")
    approval_threshold_usd: Decimal = Decimal("500.00")


@dataclass(frozen=True, slots=True)
class SLACreditResult:
    """Deterministic SLA credit computation output with cap and escalation metadata."""

    sla_breached: bool
    gross_credit_usd: Decimal
    max_monthly_cap_usd: Decimal
    remaining_cap_usd: Decimal
    net_credit_usd: Decimal
    capped: bool
    requires_human_approval: bool


class NumericVerifier:
    """Deterministic ROUND_HALF_UP Decimal engine that forbids floating-point math."""

    USD_QUANT: Decimal = Decimal("0.01")
    PCT_QUANT: Decimal = Decimal("0.0001")
    HUNDRED: Decimal = Decimal("100")
    ZERO_USD: Decimal = Decimal("0.00")
    DEFAULT_APPROVAL_THRESHOLD_USD: Decimal = Decimal("500.00")
    STRICT_DECIMAL_RE: ClassVar[re.Pattern[str]] = re.compile(
        r"-?(?:0|[1-9]\d{0,14})(?:\.\d{1,6})?",
        re.ASCII,
    )
    MAGNITUDE_LIMIT: ClassVar[int] = 10**15
    ARITHMETIC_CONTEXT: ClassVar[Context] = Context(
        prec=34,
        rounding=ROUND_HALF_UP,
        Emin=-99,
        Emax=99,
        traps=[InvalidOperation, Overflow, DivisionByZero],
    )

    @classmethod
    @contextmanager
    def bounded_arithmetic(cls) -> Iterator[None]:
        """Run Decimal arithmetic in a copy of ARITHMETIC_CONTEXT, failing closed on traps."""
        try:
            with localcontext(cls.ARITHMETIC_CONTEXT):
                yield
        except DecimalException as exc:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                "Decimal arithmetic exceeded the supported range or precision",
                {"error_type": type(exc).__name__},
            ) from exc

    @classmethod
    def parse_strict_decimal(cls, value: object, field_name: str) -> Decimal:
        """Parse Decimal, non-bool int, or canonical numeric str below 10**15 in magnitude.

        Strings must match STRICT_DECIMAL_RE exactly; floats and non-finite values are rejected.
        """
        if isinstance(value, float):
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN,
                f"Floating-point value forbidden for '{field_name}'",
                {"field": field_name},
            )
        if isinstance(value, bool):
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                f"Boolean value cannot be parsed as Decimal for '{field_name}'",
                {"field": field_name},
            )
        if isinstance(value, str):
            if cls.STRICT_DECIMAL_RE.fullmatch(value) is None:
                raise NumericVerificationError(
                    EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                    f"Invalid Decimal string for '{field_name}'",
                    {"field": field_name},
                )
            return Decimal(value)
        if isinstance(value, Decimal):
            dec = value
        elif isinstance(value, int):
            dec = Decimal(value)
        else:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                f"Unsupported type for Decimal field '{field_name}': {type(value).__name__}",
                {"field": field_name, "actual_type": type(value).__name__},
            )

        if not dec.is_finite():
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                f"Non-finite Decimal value forbidden for '{field_name}'",
                {"field": field_name},
            )
        if dec.copy_abs() >= cls.MAGNITUDE_LIMIT:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                f"Decimal magnitude out of supported range for '{field_name}'",
                {"field": field_name},
            )
        return dec

    @classmethod
    def quantize_usd(cls, amount: Decimal) -> Decimal:
        """Quantize a USD Decimal to 2 decimal places using ROUND_HALF_UP."""
        return amount.quantize(cls.USD_QUANT, rounding=ROUND_HALF_UP)

    @classmethod
    def quantize_pct(cls, pct: Decimal) -> Decimal:
        """Quantize a percentage Decimal to 4 decimal places using ROUND_HALF_UP."""
        return pct.quantize(cls.PCT_QUANT, rounding=ROUND_HALF_UP)

    def compute_uptime_pct(
        self,
        total_minutes: Decimal | int | str,
        downtime_minutes: Decimal | int | str,
    ) -> Decimal:
        """Compute exact monthly uptime percentage using ROUND_HALF_UP."""
        total = self.parse_strict_decimal(total_minutes, "total_minutes")
        downtime = self.parse_strict_decimal(downtime_minutes, "downtime_minutes")

        if total < Decimal(0):
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "total_minutes must be non-negative",
                {"total_minutes": str(total)},
            )
        if total == Decimal(0):
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_DIVISION_BY_ZERO,
                "total_minutes must be greater than zero",
            )
        if downtime < Decimal(0) or downtime > total:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "downtime_minutes must be between 0 and total_minutes",
                {"downtime_minutes": str(downtime), "total_minutes": str(total)},
            )

        with self.bounded_arithmetic():
            uptime_ratio = (total - downtime) / total
            return self.quantize_pct(uptime_ratio * self.HUNDRED)

    def compute_sla_credit(self, credit_input: SLACreditInput) -> SLACreditResult:
        """Compute deterministic SLA credit, monthly cap clamping, and approval flag."""
        invoice = self.parse_strict_decimal(
            credit_input.monthly_invoice_usd,
            "monthly_invoice_usd",
        )
        observed = self.parse_strict_decimal(
            credit_input.observed_uptime_pct,
            "observed_uptime_pct",
        )
        committed = self.parse_strict_decimal(
            credit_input.committed_sla_pct,
            "committed_sla_pct",
        )
        rate = self.parse_strict_decimal(
            credit_input.tier_credit_rate_pct,
            "tier_credit_rate_pct",
        )
        cap_pct = self.parse_strict_decimal(
            credit_input.max_monthly_cap_pct,
            "max_monthly_cap_pct",
        )
        prior_credits = self.parse_strict_decimal(
            credit_input.prior_credits_applied_usd,
            "prior_credits_applied_usd",
        )
        approval_threshold = self.parse_strict_decimal(
            credit_input.approval_threshold_usd,
            "approval_threshold_usd",
        )

        self._validate_credit_ranges(
            invoice=invoice,
            observed=observed,
            committed=committed,
            rate=rate,
            cap_pct=cap_pct,
            prior_credits=prior_credits,
            approval_threshold=approval_threshold,
        )

        with self.bounded_arithmetic():
            max_monthly_cap_usd = self.quantize_usd(invoice * (cap_pct / self.HUNDRED))
            remaining_cap_usd = max(
                self.ZERO_USD,
                self.quantize_usd(max_monthly_cap_usd - prior_credits),
            )
            gross_credit_usd = self.quantize_usd(invoice * (rate / self.HUNDRED))
            approval_threshold_usd = self.quantize_usd(approval_threshold)

        if observed >= committed:
            return SLACreditResult(
                sla_breached=False,
                gross_credit_usd=self.ZERO_USD,
                max_monthly_cap_usd=max_monthly_cap_usd,
                remaining_cap_usd=remaining_cap_usd,
                net_credit_usd=self.ZERO_USD,
                capped=False,
                requires_human_approval=False,
            )

        capped = gross_credit_usd > remaining_cap_usd
        net_credit_usd = remaining_cap_usd if capped else gross_credit_usd
        requires_human_approval = net_credit_usd > approval_threshold_usd

        return SLACreditResult(
            sla_breached=True,
            gross_credit_usd=gross_credit_usd,
            max_monthly_cap_usd=max_monthly_cap_usd,
            remaining_cap_usd=remaining_cap_usd,
            net_credit_usd=net_credit_usd,
            capped=capped,
            requires_human_approval=requires_human_approval,
        )

    def verify_claimed_amount(
        self,
        claimed_usd: Decimal | int | str,
        authoritative_usd: Decimal,
        tolerance_usd: Decimal | int | str = Decimal("0.00"),
    ) -> Decimal:
        """Verify an agent-proposed USD credit against the authoritative Decimal result."""
        claimed = self.quantize_usd(self.parse_strict_decimal(claimed_usd, "claimed_usd"))
        authoritative = self.quantize_usd(
            self.parse_strict_decimal(authoritative_usd, "authoritative_usd")
        )
        tolerance = self.quantize_usd(self.parse_strict_decimal(tolerance_usd, "tolerance_usd"))

        if tolerance < self.ZERO_USD:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "tolerance_usd must be non-negative",
                {"tolerance_usd": str(tolerance)},
            )

        delta = abs(claimed - authoritative)
        if delta > tolerance:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_CLAIM_MISMATCH,
                "Claimed USD amount does not match authoritative calculation",
                {
                    "claimed_usd": str(claimed),
                    "authoritative_usd": str(authoritative),
                    "delta_usd": str(delta),
                    "tolerance_usd": str(tolerance),
                },
            )
        return claimed

    def _validate_credit_ranges(
        self,
        *,
        invoice: Decimal,
        observed: Decimal,
        committed: Decimal,
        rate: Decimal,
        cap_pct: Decimal,
        prior_credits: Decimal,
        approval_threshold: Decimal,
    ) -> None:
        if invoice < self.ZERO_USD:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "monthly_invoice_usd must be non-negative",
            )
        if observed < Decimal(0) or observed > self.HUNDRED:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "observed_uptime_pct must be between 0 and 100",
            )
        if committed <= Decimal(0) or committed > self.HUNDRED:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "committed_sla_pct must be in (0, 100]",
            )
        if rate < Decimal(0) or rate > self.HUNDRED:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "tier_credit_rate_pct must be between 0 and 100",
            )
        if cap_pct < Decimal(0) or cap_pct > self.HUNDRED:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "max_monthly_cap_pct must be between 0 and 100",
            )
        if prior_credits < self.ZERO_USD:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "prior_credits_applied_usd must be non-negative",
            )
        if approval_threshold < self.ZERO_USD:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "approval_threshold_usd must be non-negative",
            )


class GroundedNumericVerifier(NumericVerifier):
    """Grounded deterministic Decimal verifier for FinOps SLA claims."""

    _NARRATIVE_SCALAR_PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        r"(?:(?<=^)|(?<=[\s$+(]))-?\d{1,3}(?:,\d{3})*(?:\.\d+)?(?=$|[\s%.,;:!?)])"
        r"|(?:(?<=^)|(?<=[\s$+(]))-?\d+(?:\.\d+)?(?=$|[\s%.,;:!?)])"
    )

    def verify_narrative_grounding(
        self,
        narrative: str,
        grounded_values: Sequence[Decimal | int | str],
        *,
        tolerance_usd: Decimal | int | str = Decimal("0.00"),
    ) -> tuple[Decimal, ...]:
        """Verify every numeric scalar in an LLM narrative matches an authoritative Decimal."""
        if not isinstance(narrative, str):
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                "narrative must be a string",
                {"actual_type": type(narrative).__name__},
            )

        tolerance = self.parse_strict_decimal(tolerance_usd, "tolerance_usd")
        if tolerance < self.ZERO_USD:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_NEGATIVE_OR_OUT_OF_RANGE,
                "tolerance_usd must be non-negative",
                {"tolerance_usd": str(tolerance)},
            )

        grounded_decimals = tuple(
            self.parse_strict_decimal(val, f"grounded_values[{idx}]")
            for idx, val in enumerate(grounded_values)
        )

        extracted: list[Decimal] = []
        for match in self._NARRATIVE_SCALAR_PATTERN.finditer(narrative):
            cleaned_token = match.group(0).replace(",", "")
            scalar = self.parse_strict_decimal(cleaned_token, "narrative_scalar")
            if not any(abs(scalar - ref) <= tolerance for ref in grounded_decimals):
                raise NumericVerificationError(
                    EngineErrorCode.NUMERIC_CLAIM_MISMATCH,
                    "Narrative contains ungrounded or drifted numeric scalar",
                    {
                        "narrative_scalar": str(scalar),
                        "grounded_values": [str(ref) for ref in grounded_decimals],
                        "tolerance_usd": str(tolerance),
                    },
                )
            extracted.append(scalar)
        return tuple(extracted)
