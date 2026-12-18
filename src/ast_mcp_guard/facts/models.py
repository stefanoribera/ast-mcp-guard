"""Strict Pydantic models and enums for SLA claim arguments and system-of-record facts."""

from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ast_mcp_guard.engine.numeric_verifier import NumericVerifier


class OutageCause(StrEnum):
    """Canonical cloud incident outage causes enforced by policy rules."""

    PROVIDER_INFRASTRUCTURE_FAILURE = "provider_infrastructure_failure"
    PROVIDER_NETWORK_FAILURE = "provider_network_failure"
    PROVIDER_CONTROL_PLANE_FAILURE = "provider_control_plane_failure"
    CUSTOMER_MISCONFIGURATION = "customer_misconfiguration"
    SCHEDULED_MAINTENANCE = "scheduled_maintenance"
    FORCE_MAJEURE = "force_majeure"
    BETA_PREVIEW_SERVICE = "beta_preview_service"


class AccountStatus(StrEnum):
    """Authoritative billing standing of a cloud customer account."""

    ACTIVE = "active"
    SUSPENDED = "suspended"
    CLOSED = "closed"


class EvaluateSlaCreditArgs(BaseModel):
    """Identifier-only client arguments accepted by evaluate_sla_credit."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    trace_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    account_id: str = Field(pattern=r"^acct_[A-Za-z0-9]{8,32}$")
    incident_id: str = Field(pattern=r"^inc_[A-Za-z0-9]{8,32}$")
    billing_period: str = Field(pattern=r"^\d{4}-(0[1-9]|1[0-2])$")
    claimed_credit_usd: str | None = Field(default=None, pattern=r"^\d{1,12}\.\d{2}$")


class AccountFacts(BaseModel):
    """System-of-record account standing, tenant ownership, and service tier."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    account_id: str = Field(pattern=r"^acct_[A-Za-z0-9]{8,32}$")
    tenant_id: str = Field(min_length=1)
    status: AccountStatus
    service_tier: str = Field(min_length=1)

    @field_validator("status", mode="before")
    @classmethod
    def _validate_status(cls, value: object) -> AccountStatus:
        if isinstance(value, AccountStatus):
            return value
        if isinstance(value, str):
            return AccountStatus(value)
        raise ValueError("status must be a valid AccountStatus string")

    @field_validator("tenant_id")
    @classmethod
    def _validate_tenant_id(cls, value: str) -> str:
        if not value.strip() or value != value.strip():
            raise ValueError("tenant_id must be non-empty without leading or trailing whitespace")
        return value

    @field_validator("service_tier")
    @classmethod
    def _validate_service_tier(cls, value: str) -> str:
        if not value.strip() or value != value.strip():
            raise ValueError(
                "service_tier must be non-empty without leading or trailing whitespace"
            )
        return value


class IncidentFacts(BaseModel):
    """System-of-record incident verification, outage cause, and minute telemetry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: str = Field(pattern=r"^inc_[A-Za-z0-9]{8,32}$")
    account_id: str = Field(pattern=r"^acct_[A-Za-z0-9]{8,32}$")
    verified: bool
    cause: OutageCause
    closed_at: datetime
    billing_period: str = Field(pattern=r"^\d{4}-(0[1-9]|1[0-2])$")
    total_minutes: int
    downtime_minutes: int

    @field_validator("verified", mode="before")
    @classmethod
    def _validate_verified(cls, value: object) -> bool:
        if not isinstance(value, bool):
            raise ValueError("verified must be a strict boolean")
        return value

    @field_validator("closed_at", mode="before")
    @classmethod
    def _validate_closed_at(cls, value: object) -> datetime:
        if not isinstance(value, datetime):
            raise ValueError("closed_at must be a timezone-aware datetime")
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("closed_at must be timezone-aware")
        return value.astimezone(UTC)

    @field_validator("total_minutes", mode="before")
    @classmethod
    def _validate_total_minutes(cls, value: object) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("total_minutes must be a strict integer")
        if value <= 0:
            raise ValueError("total_minutes must be greater than zero")
        return value

    @field_validator("downtime_minutes", mode="before")
    @classmethod
    def _validate_downtime_minutes(cls, value: object) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("downtime_minutes must be a strict integer")
        if value < 0:
            raise ValueError("downtime_minutes must be non-negative")
        return value

    @model_validator(mode="after")
    def _validate_downtime_bound(self) -> IncidentFacts:
        if self.downtime_minutes > self.total_minutes:
            raise ValueError("downtime_minutes must not exceed total_minutes")
        return self


class InvoiceFacts(BaseModel):
    """System-of-record monthly invoice record for an account and billing period."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    account_id: str = Field(pattern=r"^acct_[A-Za-z0-9]{8,32}$")
    billing_period: str = Field(pattern=r"^\d{4}-(0[1-9]|1[0-2])$")
    amount_usd: Decimal

    @field_validator("amount_usd", mode="before")
    @classmethod
    def _validate_amount_usd(cls, value: object) -> Decimal:
        parsed = NumericVerifier.parse_strict_decimal(value, "amount_usd")
        if parsed < NumericVerifier.ZERO_USD:
            raise ValueError("amount_usd must be non-negative")
        quantized = NumericVerifier.quantize_usd(parsed)
        if quantized != parsed:
            raise ValueError("amount_usd must have at most two decimal places")
        return quantized
