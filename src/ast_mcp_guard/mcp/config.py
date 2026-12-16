"""Fail-fast configuration and structured error hierarchy for the MCP 2026-07-28 server."""

import os
from collections.abc import Mapping
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from typing import ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

from ast_mcp_guard.engine.errors import NumericVerificationError
from ast_mcp_guard.engine.numeric_verifier import GroundedNumericVerifier


class MCPGuardErrorCode(StrEnum):
    """Canonical machine-readable error codes emitted by the MCP guard layer."""

    CONFIG_MISSING_ENV = "CONFIG_MISSING_ENV"
    CONFIG_INVALID_VALUE = "CONFIG_INVALID_VALUE"
    ORIGIN_FORBIDDEN = "ORIGIN_FORBIDDEN"
    PROTOCOL_VERSION_UNSUPPORTED = "PROTOCOL_VERSION_UNSUPPORTED"
    HEADER_MISMATCH = "HEADER_MISMATCH"
    SESSION_HEADER_FORBIDDEN = "SESSION_HEADER_FORBIDDEN"
    STEP_BUDGET_EXCEEDED = "STEP_BUDGET_EXCEEDED"
    INVALID_TRACE_ID = "INVALID_TRACE_ID"
    APPROVAL_HANDLE_INVALID = "APPROVAL_HANDLE_INVALID"
    APPROVAL_HANDLE_EXPIRED = "APPROVAL_HANDLE_EXPIRED"
    APPROVAL_RESPONSE_INVALID = "APPROVAL_RESPONSE_INVALID"


class MCPGuardError(Exception):
    """Base fail-closed exception for the MCP protocol firewall and guard layer."""

    def __init__(
        self,
        code: MCPGuardErrorCode,
        message: str,
        details: Mapping[str, object] | None = None,
    ) -> None:
        """Initialize the error with a structured code, message, and optional details."""
        self.code = code
        self.message = message
        self.details: dict[str, object] = dict(details) if details is not None else {}
        super().__init__(f"[{code}] {message}")


class MCPConfigError(MCPGuardError):
    """Raised when MCP server configuration is invalid or cannot be parsed."""


class MCPConfigMissingSecretError(MCPConfigError, KeyError):
    """Raised fail-fast when the required HMAC signing secret is absent."""


class MCPServerConfig(BaseModel):
    """Immutable configuration for the stateless MCP 2026-07-28 Streamable HTTP server."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    SUPPORTED_PROTOCOL_VERSION: ClassVar[str] = "2026-07-28"
    ENV_HMAC_SIGNING_VAR: ClassVar[str] = "AST_MCP_GUARD_HMAC_SECRET"
    ENV_ALLOWED_ORIGINS: ClassVar[str] = "AST_MCP_GUARD_ALLOWED_ORIGINS"
    ENV_POLICY_PATH: ClassVar[str] = "AST_MCP_GUARD_POLICY_PATH"
    ENV_POSTGRES_DSN_VAR: ClassVar[str] = "AST_MCP_GUARD_POSTGRES_DSN"
    ENV_APPROVAL_TTL_SECONDS: ClassVar[str] = "AST_MCP_GUARD_APPROVAL_TTL_SECONDS"
    ENV_MAX_STEPS_PER_TRACE: ClassVar[str] = "AST_MCP_GUARD_MAX_STEPS_PER_TRACE"
    ENV_TOOLS_LIST_TTL_MS: ClassVar[str] = "AST_MCP_GUARD_TOOLS_LIST_TTL_MS"
    ENV_TOOLS_LIST_CACHE_SCOPE: ClassVar[str] = "AST_MCP_GUARD_TOOLS_LIST_CACHE_SCOPE"
    MIN_HMAC_SECRET_BYTES: ClassVar[int] = 32
    DEFAULT_ALLOWED_ORIGINS: ClassVar[tuple[str, ...]] = (
        "http://127.0.0.1",
        "http://127.0.0.1:*",
        "http://localhost",
        "http://localhost:*",
        "http://[::1]",
        "http://[::1]:*",
    )
    DEFAULT_POLICY_PATH: ClassVar[Path] = Path("policies/finops_sla_v1.json")
    DEFAULT_APPROVAL_THRESHOLD_USD: ClassVar[Decimal] = Decimal("500.00")
    DEFAULT_APPROVAL_TTL_SECONDS: ClassVar[int] = 300
    DEFAULT_MAX_STEPS_PER_TRACE: ClassVar[int] = 5
    DEFAULT_TOOLS_LIST_TTL_MS: ClassVar[int] = 300_000
    DEFAULT_TOOLS_LIST_CACHE_SCOPE: ClassVar[Literal["public", "private"]] = "public"
    DEFAULT_MAX_REQUEST_BODY_BYTES: ClassVar[int] = 1_048_576

    server_name: str = Field(default="ast-mcp-guard", min_length=1)
    server_version: str = Field(default="0.1.0", min_length=1)
    hmac_secret: SecretStr
    allowed_origins: tuple[str, ...] = DEFAULT_ALLOWED_ORIGINS
    require_origin: bool = False
    policy_path: Path = DEFAULT_POLICY_PATH
    postgres_dsn: SecretStr | None = None
    default_policy_id: str = Field(default="finops_sla_v1", min_length=1)
    approval_threshold_usd: Decimal = DEFAULT_APPROVAL_THRESHOLD_USD
    approval_ttl_seconds: int = Field(default=DEFAULT_APPROVAL_TTL_SECONDS, ge=1, le=86_400)
    max_steps_per_trace: int = Field(default=DEFAULT_MAX_STEPS_PER_TRACE, ge=1, le=100)
    tools_list_ttl_ms: int = Field(default=DEFAULT_TOOLS_LIST_TTL_MS, ge=0)
    tools_list_cache_scope: Literal["public", "private"] = DEFAULT_TOOLS_LIST_CACHE_SCOPE
    max_request_body_bytes: int = Field(default=DEFAULT_MAX_REQUEST_BODY_BYTES, ge=1024)

    @field_validator("hmac_secret")
    @classmethod
    def _validate_hmac_secret(cls, value: SecretStr) -> SecretStr:
        raw_secret = value.get_secret_value()
        if not raw_secret.strip():
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "HMAC secret must not be empty or whitespace-only",
            )
        encoded_len = len(raw_secret.encode("utf-8"))
        if encoded_len < cls.MIN_HMAC_SECRET_BYTES:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                (
                    f"HMAC secret must be at least {cls.MIN_HMAC_SECRET_BYTES} UTF-8 bytes; "
                    f"got {encoded_len}"
                ),
                {"min_bytes": cls.MIN_HMAC_SECRET_BYTES, "actual_bytes": encoded_len},
            )
        return value

    @field_validator("allowed_origins")
    @classmethod
    def _validate_allowed_origins(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "allowed_origins must contain at least one explicit origin",
            )
        normalized: list[str] = []
        for entry in value:
            stripped = entry.strip()
            if not stripped:
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    "allowed_origins entries must be non-empty",
                )
            lower = stripped.lower()
            if lower in ("*", "null"):
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    f"Wildcard or null origin is forbidden in allowlist: {stripped!r}",
                )
            if not lower.startswith(("http://", "https://")):
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    f"Allowed origin must use http:// or https:// scheme: {stripped!r}",
                )
            normalized.append(stripped)
        return tuple(normalized)

    @field_validator("postgres_dsn")
    @classmethod
    def _validate_postgres_dsn(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        stripped = value.get_secret_value().strip()
        if not stripped or not stripped.startswith(("postgresql://", "postgres://")):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "postgres_dsn must be a non-empty postgresql:// or postgres:// URI",
            )
        return value

    @field_validator("approval_threshold_usd", mode="before")
    @classmethod
    def _validate_approval_threshold(cls, value: object) -> Decimal:
        try:
            parsed = GroundedNumericVerifier.parse_strict_decimal(
                value,
                "approval_threshold_usd",
            )
        except NumericVerificationError as exc:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                exc.message,
                exc.details,
            ) from exc
        if parsed < Decimal("0.00"):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "approval_threshold_usd must be non-negative",
            )
        return GroundedNumericVerifier.quantize_usd(parsed)

    @classmethod
    def _parse_int_env(cls, source: Mapping[str, str], key: str, default: int) -> int:
        if key not in source:
            return default
        raw = source[key].strip()
        if not raw:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"Environment variable {key} must not be empty",
                {"env_var": key},
            )
        try:
            return int(raw)
        except ValueError as exc:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"Environment variable {key} must be an integer",
                {"env_var": key},
            ) from exc

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> MCPServerConfig:
        """Load server configuration from environment variables with fail-fast secret checks."""
        source = os.environ if env is None else env
        try:
            secret_raw = source[cls.ENV_HMAC_SIGNING_VAR]
        except KeyError as exc:
            raise MCPConfigMissingSecretError(
                MCPGuardErrorCode.CONFIG_MISSING_ENV,
                f"Required environment variable {cls.ENV_HMAC_SIGNING_VAR} is not set",
                {"env_var": cls.ENV_HMAC_SIGNING_VAR},
            ) from exc

        allowed_origins = cls.DEFAULT_ALLOWED_ORIGINS
        if cls.ENV_ALLOWED_ORIGINS in source:
            raw_origins = source[cls.ENV_ALLOWED_ORIGINS]
            allowed_origins = tuple(
                part.strip() for part in raw_origins.split(",") if part.strip()
            )
            if not allowed_origins:
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    f"Environment variable {cls.ENV_ALLOWED_ORIGINS} must list at least one origin",
                    {"env_var": cls.ENV_ALLOWED_ORIGINS},
                )

        policy_path = cls.DEFAULT_POLICY_PATH
        if cls.ENV_POLICY_PATH in source:
            raw_policy = source[cls.ENV_POLICY_PATH].strip()
            if not raw_policy:
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    f"Environment variable {cls.ENV_POLICY_PATH} must not be empty",
                    {"env_var": cls.ENV_POLICY_PATH},
                )
            policy_path = Path(raw_policy)

        postgres_dsn: SecretStr | None = None
        if cls.ENV_POSTGRES_DSN_VAR in source:
            raw_dsn = source[cls.ENV_POSTGRES_DSN_VAR].strip()
            if not raw_dsn:
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    f"Environment variable {cls.ENV_POSTGRES_DSN_VAR} must not be empty",
                    {"env_var": cls.ENV_POSTGRES_DSN_VAR},
                )
            postgres_dsn = SecretStr(raw_dsn)

        approval_ttl_seconds = cls._parse_int_env(
            source,
            cls.ENV_APPROVAL_TTL_SECONDS,
            cls.DEFAULT_APPROVAL_TTL_SECONDS,
        )
        max_steps_per_trace = cls._parse_int_env(
            source,
            cls.ENV_MAX_STEPS_PER_TRACE,
            cls.DEFAULT_MAX_STEPS_PER_TRACE,
        )
        tools_list_ttl_ms = cls._parse_int_env(
            source,
            cls.ENV_TOOLS_LIST_TTL_MS,
            cls.DEFAULT_TOOLS_LIST_TTL_MS,
        )

        cache_scope_raw = source.get(
            cls.ENV_TOOLS_LIST_CACHE_SCOPE,
            cls.DEFAULT_TOOLS_LIST_CACHE_SCOPE,
        ).strip()
        if cache_scope_raw not in ("public", "private"):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                (
                    f"Environment variable {cls.ENV_TOOLS_LIST_CACHE_SCOPE} "
                    "must be 'public' or 'private'"
                ),
                {"env_var": cls.ENV_TOOLS_LIST_CACHE_SCOPE},
            )
        cache_scope: Literal["public", "private"] = (
            "public" if cache_scope_raw == "public" else "private"
        )

        try:
            return cls(
                hmac_secret=SecretStr(secret_raw),
                allowed_origins=allowed_origins,
                policy_path=policy_path,
                postgres_dsn=postgres_dsn,
                approval_ttl_seconds=approval_ttl_seconds,
                max_steps_per_trace=max_steps_per_trace,
                tools_list_ttl_ms=tools_list_ttl_ms,
                tools_list_cache_scope=cache_scope,
            )
        except ValidationError as exc:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "Invalid MCP server configuration",
                {"errors": exc.errors()},
            ) from exc
