"""Ports, models, and strict validation helpers for atomic SLA credit settlement."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import ClassVar, Protocol

from ast_mcp_guard.engine.errors import (
    CreditLedgerError,
    EngineErrorCode,
    NumericVerificationError,
)
from ast_mcp_guard.engine.numeric_verifier import GroundedNumericVerifier


class DuplicateSettlementError(Exception):
    """Raised when (account_id, incident_id, billing_period) is already settled."""

    def __init__(self, account_id: str, incident_id: str, billing_period: str) -> None:
        """Initialize DuplicateSettlementError with the conflicting claim identifiers."""
        self.account_id = account_id
        self.incident_id = incident_id
        self.billing_period = billing_period
        super().__init__(
            f"SLA credit already settled for ({account_id}, {incident_id}, {billing_period})"
        )


class StaleSettledTotalError(Exception):
    """Raised when the settled total a decision was computed against is no longer current."""

    def __init__(
        self,
        account_id: str,
        billing_period: str,
        expected_settled_total_usd: Decimal,
        actual_settled_total_usd: Decimal,
    ) -> None:
        """Initialize StaleSettledTotalError with the expected and observed monthly totals."""
        self.code = EngineErrorCode.LEDGER_STALE_TOTAL
        self.account_id = account_id
        self.billing_period = billing_period
        self.expected_settled_total_usd = expected_settled_total_usd
        self.actual_settled_total_usd = actual_settled_total_usd
        super().__init__(
            f"[{self.code}] Settled total for ({account_id}, {billing_period}) changed from "
            f"{expected_settled_total_usd} to {actual_settled_total_usd} USD since evaluation"
        )


@dataclass(frozen=True, slots=True)
class AuditLogEntry:
    """Validated audit payload persisted atomically alongside a ledger settlement."""

    scope_id: str
    decision_code: str
    outcome: str
    gross_credit_usd: Decimal
    net_credit_usd: Decimal
    evaluation_context: Mapping[str, object]
    decision_payload: Mapping[str, object]
    matched_rule_id: str | None = None
    requires_human_approval: bool = False
    approval_verified: bool = False
    approver_id: str | None = None


@dataclass(frozen=True, slots=True)
class RecordedAuditRow:
    """Persisted immutable execution_audit_log record."""

    audit_id: str
    trace_id: str
    scope_id: str
    matched_rule_id: str | None
    decision_code: str
    outcome: str
    gross_credit_usd: Decimal
    net_credit_usd: Decimal
    requires_human_approval: bool
    approval_verified: bool
    approver_id: str | None
    evaluation_context_json: str
    decision_payload_json: str
    evaluated_at: datetime


@dataclass(frozen=True, slots=True)
class NormalizedAuditData:
    """Validated and serialized audit fields ready for transactional persistence."""

    scope_id: str
    matched_rule_id: str | None
    decision_code: str
    outcome: str
    gross_credit_usd: Decimal
    net_credit_usd: Decimal
    requires_human_approval: bool
    approval_verified: bool
    approver_id: str | None
    evaluation_context_json: str
    decision_payload_json: str


@dataclass(frozen=True, slots=True)
class SettlementResult:
    """Authoritative record of a completed atomic SLA credit settlement."""

    settlement_id: str
    account_id: str
    incident_id: str
    billing_period: str
    net_credit_usd: Decimal
    trace_id: str
    principal_subject: str
    approval_id: str | None
    settled_at: datetime


class CreditLedger(Protocol):
    """Atomic settlement ledger and cumulative monthly credit read port."""

    def is_settled(self, account_id: str, incident_id: str, billing_period: str) -> bool:
        """Return True if (account_id, incident_id, billing_period) has already settled."""
        ...

    def settled_total(self, account_id: str, billing_period: str) -> Decimal:
        """Return cumulative settled SLA credits in USD for (account_id, billing_period)."""
        ...

    def settle(
        self,
        *,
        account_id: str,
        incident_id: str,
        billing_period: str,
        net_credit_usd: Decimal,
        expected_settled_total_usd: Decimal,
        trace_id: str,
        principal_subject: str,
        approval_id: str | None = None,
        audit_entry: AuditLogEntry | None = None,
    ) -> SettlementResult:
        """Atomically persist settlement + audit row for a strictly positive credit.

        Raises DuplicateSettlementError if the claim is already settled; otherwise raises
        StaleSettledTotalError, writing nothing, if the current settled total for
        (account_id, billing_period) differs from expected_settled_total_usd.
        """
        ...


class LedgerValidator:
    """Fail-closed validation and float-free JSON serialization for CreditLedger."""

    ZERO_USD: ClassVar[Decimal] = Decimal("0.00")
    MAX_NUMERIC_12_2_USD: ClassVar[Decimal] = Decimal("9999999999.99")
    VALID_OUTCOMES: ClassVar[frozenset[str]] = frozenset(
        {"allow", "deny", "approval_required", "no_sla_breach"}
    )

    @staticmethod
    def require_non_empty_str(value: object, field_name: str) -> str:
        """Validate that value is a non-empty string after stripping."""
        if not isinstance(value, str) or not value.strip():
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                f"Ledger field '{field_name}' must be a non-empty string",
                {"field": field_name},
            )
        return value.strip()

    @classmethod
    def validate_optional_str(cls, value: object, field_name: str) -> str | None:
        """Validate an optional non-empty string field."""
        if value is None:
            return None
        return cls.require_non_empty_str(value, field_name)

    @classmethod
    def validate_usd_amount(cls, value: object, field_name: str) -> Decimal:
        """Parse and quantize a USD amount within [0.00, 9999999999.99] without floats."""
        try:
            parsed = GroundedNumericVerifier.parse_strict_decimal(value, field_name)
        except NumericVerificationError as exc:
            raise CreditLedgerError(exc.code, exc.message, exc.details) from exc
        quantized = GroundedNumericVerifier.quantize_usd(parsed)
        if quantized < cls.ZERO_USD or quantized > cls.MAX_NUMERIC_12_2_USD:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                f"Ledger USD field '{field_name}' out of NUMERIC(12, 2) range",
                {"field": field_name, "value": str(quantized)},
            )
        return quantized

    @classmethod
    def validate_settlement_amount(cls, value: object, field_name: str) -> Decimal:
        """Parse and quantize a strictly positive settlement USD amount without floats."""
        quantized = cls.validate_usd_amount(value, field_name)
        if quantized <= cls.ZERO_USD:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                f"Ledger settlement field '{field_name}' must be strictly positive",
                {"field": field_name, "value": str(quantized)},
            )
        return quantized

    @classmethod
    def _normalize_json_value(cls, value: object, path: str) -> object:
        if isinstance(value, float):
            raise CreditLedgerError(
                EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN,
                f"Floating-point value forbidden in audit JSON at '{path}'",
                {"path": path},
            )
        if value is None or isinstance(value, bool | int | str):
            return value
        if isinstance(value, Decimal):
            if not value.is_finite():
                raise CreditLedgerError(
                    EngineErrorCode.LEDGER_VALIDATION_ERROR,
                    f"Non-finite Decimal forbidden in audit JSON at '{path}'",
                    {"path": path},
                )
            return str(value)
        if isinstance(value, Mapping):
            normalized: dict[str, object] = {}
            for key, item in value.items():
                if not isinstance(key, str) or not key:
                    raise CreditLedgerError(
                        EngineErrorCode.LEDGER_VALIDATION_ERROR,
                        f"Audit JSON object keys must be non-empty strings at '{path}'",
                        {"path": path},
                    )
                normalized[key] = cls._normalize_json_value(item, f"{path}.{key}")
            return normalized
        if isinstance(value, list | tuple):
            return [
                cls._normalize_json_value(item, f"{path}[{idx}]") for idx, item in enumerate(value)
            ]
        raise CreditLedgerError(
            EngineErrorCode.LEDGER_VALIDATION_ERROR,
            f"Unsupported type in audit JSON at '{path}': {type(value).__name__}",
            {"path": path, "actual_type": type(value).__name__},
        )

    @classmethod
    def serialize_json_object(cls, mapping: object, field_name: str) -> str:
        """Serialize a mapping to strict canonical JSON, rejecting floats and non-mappings."""
        if not isinstance(mapping, Mapping):
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                f"Audit field '{field_name}' must be a JSON object mapping",
                {"field": field_name},
            )
        normalized = cls._normalize_json_value(mapping, field_name)
        try:
            return json.dumps(normalized, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                f"Failed to serialize audit JSON object '{field_name}'",
                {"field": field_name},
            ) from exc

    @classmethod
    def normalize_audit_entry(
        cls,
        audit_entry: AuditLogEntry | None,
        *,
        default_scope_id: str,
        account_id: str,
        incident_id: str,
        billing_period: str,
        quantized_net_usd: Decimal,
        trace_id: str,
        principal_subject: str,
        approval_id: str | None,
    ) -> NormalizedAuditData:
        """Validate or synthesize a complete NormalizedAuditData for settlement persistence."""
        scope_default = cls.require_non_empty_str(default_scope_id, "default_scope_id")
        if audit_entry is None:
            resolved_entry = AuditLogEntry(
                scope_id=scope_default,
                matched_rule_id=None,
                decision_code="ledger_settlement",
                outcome="allow",
                gross_credit_usd=quantized_net_usd,
                net_credit_usd=quantized_net_usd,
                requires_human_approval=approval_id is not None,
                approval_verified=approval_id is not None,
                approver_id=None,
                evaluation_context={
                    "account_id": account_id,
                    "incident_id": incident_id,
                    "billing_period": billing_period,
                    "principal_subject": principal_subject,
                },
                decision_payload={
                    "trace_id": trace_id,
                    "outcome": "allow",
                    "executed": True,
                    "net_credit_usd": str(quantized_net_usd),
                    "decision_code": "ledger_settlement",
                },
            )
        else:
            if not isinstance(audit_entry, AuditLogEntry):
                raise CreditLedgerError(
                    EngineErrorCode.LEDGER_VALIDATION_ERROR,
                    "audit_entry must be an AuditLogEntry instance or None",
                )
            resolved_entry = audit_entry

        scope_id = cls.require_non_empty_str(resolved_entry.scope_id, "audit_entry.scope_id")
        matched_rule_id = cls.validate_optional_str(
            resolved_entry.matched_rule_id,
            "audit_entry.matched_rule_id",
        )
        decision_code = cls.require_non_empty_str(
            resolved_entry.decision_code,
            "audit_entry.decision_code",
        )
        outcome = cls.require_non_empty_str(resolved_entry.outcome, "audit_entry.outcome")
        if outcome not in cls.VALID_OUTCOMES:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                f"Invalid audit outcome: {outcome!r}",
                {"outcome": outcome},
            )
        if not isinstance(resolved_entry.requires_human_approval, bool):
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                "audit_entry.requires_human_approval must be a boolean",
            )
        if not isinstance(resolved_entry.approval_verified, bool):
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                "audit_entry.approval_verified must be a boolean",
            )
        gross_usd = cls.validate_usd_amount(
            resolved_entry.gross_credit_usd,
            "audit_entry.gross_credit_usd",
        )
        net_usd = cls.validate_usd_amount(
            resolved_entry.net_credit_usd,
            "audit_entry.net_credit_usd",
        )
        if net_usd != quantized_net_usd:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                "audit_entry.net_credit_usd must equal settled net_credit_usd",
                {"audit_net_usd": str(net_usd), "settled_net_usd": str(quantized_net_usd)},
            )
        approver_id = cls.validate_optional_str(
            resolved_entry.approver_id,
            "audit_entry.approver_id",
        )
        evaluation_context_json = cls.serialize_json_object(
            resolved_entry.evaluation_context,
            "audit_entry.evaluation_context",
        )
        decision_payload_json = cls.serialize_json_object(
            resolved_entry.decision_payload,
            "audit_entry.decision_payload",
        )
        return NormalizedAuditData(
            scope_id=scope_id,
            matched_rule_id=matched_rule_id,
            decision_code=decision_code,
            outcome=outcome,
            gross_credit_usd=gross_usd,
            net_credit_usd=net_usd,
            requires_human_approval=resolved_entry.requires_human_approval,
            approval_verified=resolved_entry.approval_verified,
            approver_id=approver_id,
            evaluation_context_json=evaluation_context_json,
            decision_payload_json=decision_payload_json,
        )
