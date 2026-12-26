"""Domain models, state machine errors, and fail-closed validators for human approvals."""

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from typing import ClassVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, field_validator

from ast_mcp_guard.engine.errors import (
    ApprovalRepositoryError,
    EngineErrorCode,
    NumericVerificationError,
)
from ast_mcp_guard.engine.numeric_verifier import GroundedNumericVerifier
from ast_mcp_guard.ledger.ports import AuditLogEntry


class ApprovalStatus(StrEnum):
    """Lifecycle states for an out-of-band human approval record."""

    PENDING = "pending"
    APPROVED = "approved"
    DECLINED = "declined"
    CONSUMED = "consumed"
    EXPIRED = "expired"


class ApprovalConflictError(Exception):
    """Raised when an approval transition violates lifecycle or single-use invariants."""

    def __init__(
        self,
        approval_id: str,
        reason: str,
        *,
        current_status: ApprovalStatus | None = None,
    ) -> None:
        """Initialize ApprovalConflictError with approval ID, reason, and observed status."""
        self.approval_id = approval_id
        self.reason = reason
        self.current_status = current_status
        super().__init__(f"[{approval_id}] {reason}")


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    """Authoritative server-side record for a pending or decided human approval."""

    approval_id: str
    tenant_id: str
    requester_subject: str
    requester_client_id: str
    tool_name: str
    arguments_sha256: str
    account_id: str
    incident_id: str
    billing_period: str
    policy_id: str
    policy_version: str
    net_credit_usd: Decimal
    status: ApprovalStatus
    approver_subject: str | None
    reason: str | None
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None


class ApprovalDecisionRequest(BaseModel):
    """Strict JSON payload accepted by POST /approvals/{approval_id}/decision."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    MAX_REASON_LENGTH: ClassVar[int] = 1000

    approved: bool
    reason: str | None = None

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
            raise ValueError("reason must not contain control characters")
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError("reason must be encodable as UTF-8")
        stripped = value.strip()
        if not stripped:
            return None
        if len(stripped) > cls.MAX_REASON_LENGTH:
            raise ValueError(f"reason must be at most {cls.MAX_REASON_LENGTH} characters")
        return stripped


class ApprovalValidator:
    """Fail-closed validation and argument-digest helpers for ApprovalRepository."""

    SHA256_HEX_RE: ClassVar[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
    DECISION_CODE: ClassVar[str] = "approver_decision"
    LIVE_STATUSES: ClassVar[frozenset[ApprovalStatus]] = frozenset(
        {ApprovalStatus.PENDING, ApprovalStatus.APPROVED}
    )
    ZERO_USD: ClassVar[Decimal] = Decimal("0.00")
    MAX_NUMERIC_12_2_USD: ClassVar[Decimal] = Decimal("9999999999.99")

    @classmethod
    def compute_arguments_digest(cls, arguments: Mapping[str, object]) -> str:
        """Compute canonical SHA-256 hex digest binding tool arguments to an approval."""
        canonical = json.dumps(
            arguments,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def decision_audit_entry(cls, decided: ApprovalRecord) -> AuditLogEntry:
        """Return the audit entry of the approver decision that decided has just received."""
        approver = cls.require_non_empty_str(decided.approver_subject, "approver_subject")
        decided_at = cls.require_utc_datetime(decided.decided_at, "decided_at")
        return AuditLogEntry(
            trace_id=f"approval:{decided.approval_id}",
            tenant_id=decided.tenant_id,
            principal_subject=approver,
            account_id=decided.account_id,
            incident_id=decided.incident_id,
            billing_period=decided.billing_period,
            scope_id=decided.policy_id,
            decision_code=cls.DECISION_CODE,
            outcome=str(decided.status),
            gross_credit_usd=None,
            net_credit_usd=decided.net_credit_usd,
            requires_human_approval=True,
            approval_verified=True,
            approver_id=approver,
            evaluation_context={
                "requester_subject": decided.requester_subject,
                "requester_client_id": decided.requester_client_id,
                "tool_name": decided.tool_name,
                "arguments_sha256": decided.arguments_sha256,
                "created_at": decided.created_at.isoformat(),
                "expires_at": decided.expires_at.isoformat(),
            },
            decision_payload={
                "approval_id": decided.approval_id,
                "outcome": str(decided.status),
                "reason": decided.reason,
                "policy_id": decided.policy_id,
                "policy_version": decided.policy_version,
                "net_credit_usd": str(decided.net_credit_usd),
                "decided_at": decided_at.isoformat(),
            },
        )

    @staticmethod
    def is_same_claim_request(existing: ApprovalRecord, candidate: ApprovalRecord) -> bool:
        """Return True if candidate re-requests exactly the approval that existing records."""
        return (
            existing.tenant_id == candidate.tenant_id
            and existing.requester_subject == candidate.requester_subject
            and existing.requester_client_id == candidate.requester_client_id
            and existing.tool_name == candidate.tool_name
            and existing.arguments_sha256 == candidate.arguments_sha256
            and existing.policy_id == candidate.policy_id
            and existing.policy_version == candidate.policy_version
            and existing.net_credit_usd == candidate.net_credit_usd
        )

    @staticmethod
    def is_declined_decision(existing: ApprovalRecord, candidate: ApprovalRecord) -> bool:
        """Return True if existing already declined the decision that candidate asks for."""
        return (
            existing.status == ApprovalStatus.DECLINED
            and existing.account_id == candidate.account_id
            and existing.incident_id == candidate.incident_id
            and existing.billing_period == candidate.billing_period
            and existing.policy_id == candidate.policy_id
            and existing.policy_version == candidate.policy_version
            and existing.net_credit_usd == candidate.net_credit_usd
        )

    @staticmethod
    def require_uuid_str(value: object, field_name: str) -> str:
        """Validate that value is a valid UUID string (or UUID) and return canonical form."""
        if isinstance(value, UUID):
            return str(value)
        if not isinstance(value, str) or not value.strip():
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                f"Approval field '{field_name}' must be a valid UUID string",
                {"field": field_name},
            )
        try:
            return str(UUID(value.strip()))
        except ValueError as exc:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                f"Approval field '{field_name}' is not a valid UUID",
                {"field": field_name},
            ) from exc

    @staticmethod
    def require_non_empty_str(value: object, field_name: str) -> str:
        """Validate that value is a non-empty string after stripping."""
        if not isinstance(value, str) or not value.strip():
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                f"Approval field '{field_name}' must be a non-empty string",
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
    def require_sha256_hex(cls, value: object, field_name: str) -> str:
        """Validate a lowercase 64-character SHA-256 hex digest."""
        text = cls.require_non_empty_str(value, field_name)
        if not cls.SHA256_HEX_RE.fullmatch(text):
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                f"Approval field '{field_name}' must be a 64-char lowercase hex SHA-256 digest",
                {"field": field_name},
            )
        return text

    @classmethod
    def validate_usd_amount(cls, value: object, field_name: str) -> Decimal:
        """Parse and quantize a USD amount within [0.00, 9999999999.99] without floats."""
        try:
            parsed = GroundedNumericVerifier.parse_strict_decimal(value, field_name)
        except NumericVerificationError as exc:
            raise ApprovalRepositoryError(exc.code, exc.message, exc.details) from exc
        quantized = GroundedNumericVerifier.quantize_usd(parsed)
        if quantized < cls.ZERO_USD or quantized > cls.MAX_NUMERIC_12_2_USD:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                f"Approval USD field '{field_name}' out of NUMERIC(12, 2) range",
                {"field": field_name, "value": str(quantized)},
            )
        return quantized

    @staticmethod
    def require_utc_datetime(value: object, field_name: str) -> datetime:
        """Validate a timezone-aware datetime (or ISO-8601 string) and normalize to UTC."""
        if isinstance(value, datetime):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ApprovalRepositoryError(
                    EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                    f"Approval timestamp '{field_name}' must be timezone-aware",
                    {"field": field_name},
                )
            return value.astimezone(UTC)
        if isinstance(value, str):
            iso_val = f"{value[:-1]}+00:00" if value.endswith("Z") else value
            try:
                parsed = datetime.fromisoformat(iso_val)
            except ValueError as exc:
                raise ApprovalRepositoryError(
                    EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                    f"Approval timestamp '{field_name}' is invalid ISO-8601",
                    {"field": field_name},
                ) from exc
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise ApprovalRepositoryError(
                    EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                    f"Approval timestamp '{field_name}' must include timezone offset",
                    {"field": field_name},
                )
            return parsed.astimezone(UTC)
        raise ApprovalRepositoryError(
            EngineErrorCode.APPROVAL_VALIDATION_ERROR,
            f"Approval timestamp '{field_name}' must be a datetime or ISO-8601 string",
            {"field": field_name},
        )

    @classmethod
    def validate_new_record(cls, record: ApprovalRecord) -> ApprovalRecord:
        """Validate a new pending ApprovalRecord before persisting."""
        if not isinstance(record, ApprovalRecord):
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                "record must be an ApprovalRecord instance",
            )
        approval_id = cls.require_uuid_str(record.approval_id, "approval_id")
        tenant_id = cls.require_non_empty_str(record.tenant_id, "tenant_id")
        requester_subject = cls.require_non_empty_str(
            record.requester_subject,
            "requester_subject",
        )
        requester_client_id = cls.require_non_empty_str(
            record.requester_client_id,
            "requester_client_id",
        )
        tool_name = cls.require_non_empty_str(record.tool_name, "tool_name")
        arguments_sha256 = cls.require_sha256_hex(record.arguments_sha256, "arguments_sha256")
        account_id = cls.require_non_empty_str(record.account_id, "account_id")
        incident_id = cls.require_non_empty_str(record.incident_id, "incident_id")
        billing_period = cls.require_non_empty_str(record.billing_period, "billing_period")
        policy_id = cls.require_non_empty_str(record.policy_id, "policy_id")
        policy_version = cls.require_non_empty_str(record.policy_version, "policy_version")
        net_credit_usd = cls.validate_usd_amount(record.net_credit_usd, "net_credit_usd")
        created_at = cls.require_utc_datetime(record.created_at, "created_at")
        expires_at = cls.require_utc_datetime(record.expires_at, "expires_at")
        if expires_at <= created_at:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                "expires_at must be strictly after created_at",
            )
        if record.status != ApprovalStatus.PENDING:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                "New approval record must start in pending status",
            )
        if record.approver_subject is not None or record.decided_at is not None:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                "New pending approval record must not carry approver_subject or decided_at",
            )
        reason = cls.validate_optional_str(record.reason, "reason")
        return ApprovalRecord(
            approval_id=approval_id,
            tenant_id=tenant_id,
            requester_subject=requester_subject,
            requester_client_id=requester_client_id,
            tool_name=tool_name,
            arguments_sha256=arguments_sha256,
            account_id=account_id,
            incident_id=incident_id,
            billing_period=billing_period,
            policy_id=policy_id,
            policy_version=policy_version,
            net_credit_usd=net_credit_usd,
            status=ApprovalStatus.PENDING,
            approver_subject=None,
            reason=reason,
            created_at=created_at,
            expires_at=expires_at,
            decided_at=None,
        )
