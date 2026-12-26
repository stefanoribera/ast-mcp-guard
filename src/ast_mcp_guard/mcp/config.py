"""Fail-fast configuration and structured error hierarchy for the MCP 2026-07-28 server."""

import os
from collections.abc import Mapping
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from typing import ClassVar, Literal
from urllib.parse import urlsplit

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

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
    APPROVAL_INVALID = "APPROVAL_INVALID"
    APPROVAL_CONSUMED = "APPROVAL_CONSUMED"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    APPROVAL_ALREADY_PENDING = "APPROVAL_ALREADY_PENDING"
    APPROVAL_RESPONSE_INVALID = "APPROVAL_RESPONSE_INVALID"
    ARGUMENTS_INVALID = "ARGUMENTS_INVALID"
    FACTS_NOT_FOUND = "FACTS_NOT_FOUND"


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
    """Raised fail-fast when a required HMAC secret or key is absent."""


class MCPServerConfig(BaseModel):
    """Immutable configuration for the stateless MCP 2026-07-28 Streamable HTTP server."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    SUPPORTED_PROTOCOL_VERSION: ClassVar[str] = "2026-07-28"
    ENV_HMAC_SIGNING_VAR: ClassVar[str] = "AST_MCP_GUARD_HMAC_SECRET"
    ENV_AUDIT_HMAC_KEY: ClassVar[str] = "AST_MCP_GUARD_AUDIT_HMAC_KEY"
    ENV_ALLOWED_ORIGINS: ClassVar[str] = "AST_MCP_GUARD_ALLOWED_ORIGINS"
    ENV_POLICY_PATH: ClassVar[str] = "AST_MCP_GUARD_POLICY_PATH"
    ENV_FACTS_PATH: ClassVar[str] = "AST_MCP_GUARD_FACTS_PATH"
    ENV_POSTGRES_DSN_VAR: ClassVar[str] = "AST_MCP_GUARD_POSTGRES_DSN"
    ENV_APPROVAL_TTL_SECONDS: ClassVar[str] = "AST_MCP_GUARD_APPROVAL_TTL_SECONDS"
    ENV_MAX_STEPS_PER_TRACE: ClassVar[str] = "AST_MCP_GUARD_MAX_STEPS_PER_TRACE"
    ENV_TOOLS_LIST_TTL_MS: ClassVar[str] = "AST_MCP_GUARD_TOOLS_LIST_TTL_MS"
    ENV_TOOLS_LIST_CACHE_SCOPE: ClassVar[str] = "AST_MCP_GUARD_TOOLS_LIST_CACHE_SCOPE"
    ENV_OAUTH_ISSUER: ClassVar[str] = "AST_MCP_GUARD_OAUTH_ISSUER"
    ENV_RESOURCE_URL: ClassVar[str] = "AST_MCP_GUARD_RESOURCE_URL"
    ENV_APPROVAL_UI_BASE_URL: ClassVar[str] = "AST_MCP_GUARD_APPROVAL_UI_BASE_URL"
    ENV_OAUTH_PUBLIC_KEY_PEM: ClassVar[str] = "AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM"
    ENV_OAUTH_ALGORITHMS: ClassVar[str] = "AST_MCP_GUARD_OAUTH_ALGORITHMS"
    ENV_REQUIRED_SCOPES: ClassVar[str] = "AST_MCP_GUARD_REQUIRED_SCOPES"
    ENV_APPROVER_SCOPE: ClassVar[str] = "AST_MCP_GUARD_APPROVER_SCOPE"
    ENV_REQUIRE_ORIGIN: ClassVar[str] = "AST_MCP_GUARD_REQUIRE_ORIGIN"
    ENV_ALLOWED_HOSTS: ClassVar[str] = "AST_MCP_GUARD_ALLOWED_HOSTS"
    ALLOWED_OAUTH_ALGORITHMS: ClassVar[frozenset[str]] = frozenset({"EdDSA", "ES256", "RS256"})
    DEFAULT_OAUTH_ALGORITHMS: ClassVar[tuple[str, ...]] = ("EdDSA",)
    DEFAULT_REQUIRED_SCOPES: ClassVar[tuple[str, ...]] = ("sla:evaluate",)
    DEFAULT_APPROVER_SCOPE: ClassVar[str] = "sla:approve"
    DEFAULT_ALLOWED_HOSTS: ClassVar[tuple[str, ...]] = ("127.0.0.1:*", "localhost:*", "[::1]:*")
    MIN_RSA_KEY_BITS: ClassVar[int] = 2048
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
    DEFAULT_FACTS_PATH: ClassVar[Path] = Path("fixtures/finops_facts_v1.json")
    DEFAULT_APPROVAL_THRESHOLD_USD: ClassVar[Decimal] = Decimal("500.00")
    DEFAULT_APPROVAL_TTL_SECONDS: ClassVar[int] = 300
    DEFAULT_MAX_STEPS_PER_TRACE: ClassVar[int] = 5
    DEFAULT_TOOLS_LIST_TTL_MS: ClassVar[int] = 300_000
    DEFAULT_TOOLS_LIST_CACHE_SCOPE: ClassVar[Literal["public", "private"]] = "public"
    DEFAULT_MAX_REQUEST_BODY_BYTES: ClassVar[int] = 1_048_576

    server_name: str = Field(default="ast-mcp-guard", min_length=1)
    server_version: str = Field(default="0.1.0", min_length=1)
    hmac_secret: SecretStr
    oauth_issuer: str
    resource_server_url: str
    approval_ui_base_url: str
    oauth_public_key_pem: str
    oauth_algorithms: tuple[str, ...] = DEFAULT_OAUTH_ALGORITHMS
    required_scopes: tuple[str, ...] = DEFAULT_REQUIRED_SCOPES
    approver_scope: str = DEFAULT_APPROVER_SCOPE
    allowed_origins: tuple[str, ...] = DEFAULT_ALLOWED_ORIGINS
    require_origin: bool = False
    allowed_hosts: tuple[str, ...] = DEFAULT_ALLOWED_HOSTS
    policy_path: Path = DEFAULT_POLICY_PATH
    facts_path: Path = DEFAULT_FACTS_PATH
    postgres_dsn: SecretStr | None = None
    audit_hmac_key: SecretStr | None = None
    default_policy_id: str = Field(default="finops_sla_v1", min_length=1)
    approval_threshold_usd: Decimal = DEFAULT_APPROVAL_THRESHOLD_USD
    approval_ttl_seconds: int = Field(default=DEFAULT_APPROVAL_TTL_SECONDS, ge=1, le=86_400)
    max_steps_per_trace: int = Field(default=DEFAULT_MAX_STEPS_PER_TRACE, ge=1, le=100)
    tools_list_ttl_ms: int = Field(default=DEFAULT_TOOLS_LIST_TTL_MS, ge=0)
    tools_list_cache_scope: Literal["public", "private"] = DEFAULT_TOOLS_LIST_CACHE_SCOPE
    max_request_body_bytes: int = Field(default=DEFAULT_MAX_REQUEST_BODY_BYTES, ge=1024)

    @field_validator("hmac_secret", "audit_hmac_key")
    @classmethod
    def _validate_hmac_secret(
        cls,
        value: SecretStr | None,
        info: ValidationInfo,
    ) -> SecretStr | None:
        if value is None:
            return None
        label = "Audit HMAC key" if info.field_name == "audit_hmac_key" else "HMAC secret"
        raw_secret = value.get_secret_value()
        if not raw_secret.strip():
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"{label} must not be empty or whitespace-only",
            )
        encoded_len = len(raw_secret.encode("utf-8"))
        if encoded_len < cls.MIN_HMAC_SECRET_BYTES:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                (
                    f"{label} must be at least {cls.MIN_HMAC_SECRET_BYTES} UTF-8 bytes; "
                    f"got {encoded_len}"
                ),
                {"min_bytes": cls.MIN_HMAC_SECRET_BYTES, "actual_bytes": encoded_len},
            )
        return value

    @model_validator(mode="after")
    def _require_audit_hmac_key_with_postgres(self) -> MCPServerConfig:
        if self.postgres_dsn is not None and self.audit_hmac_key is None:
            raise MCPConfigMissingSecretError(
                MCPGuardErrorCode.CONFIG_MISSING_ENV,
                f"{self.ENV_AUDIT_HMAC_KEY} is required when a PostgreSQL DSN is configured",
                {"env_var": self.ENV_AUDIT_HMAC_KEY},
            )
        return self

    @staticmethod
    def _has_control_or_whitespace(value: str) -> bool:
        return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)

    @classmethod
    def _validate_http_url(cls, raw: str, field_name: str) -> tuple[str, str, str | None]:
        stripped = raw.strip()
        if not stripped or cls._has_control_or_whitespace(stripped):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"{field_name} must be a non-empty URL without whitespace or control characters",
            )
        parsed = urlsplit(stripped)
        if not parsed.hostname or parsed.query or parsed.fragment:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"{field_name} must be an absolute URL without query or fragment",
            )
        if parsed.username is not None or parsed.password is not None:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"{field_name} must not contain userinfo credentials",
            )
        try:
            AnyHttpUrl(stripped)
        except ValidationError as exc:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"{field_name} is not a valid HTTP(S) URL",
            ) from exc
        return stripped, parsed.scheme.lower(), parsed.hostname.lower()

    @field_validator("oauth_issuer")
    @classmethod
    def _validate_oauth_issuer(cls, value: str) -> str:
        stripped, scheme, hostname = cls._validate_http_url(value, "oauth_issuer")
        if scheme != "https" and not (scheme == "http" and hostname in ("localhost", "127.0.0.1")):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                (
                    "oauth_issuer must use https:// "
                    "(http:// is allowed only for localhost or 127.0.0.1)"
                ),
            )
        return stripped

    @model_validator(mode="before")
    @classmethod
    def _default_approval_ui_base_url(cls, data: object) -> object:
        if not isinstance(data, Mapping) or "approval_ui_base_url" in data:
            return data
        resource_raw = data.get("resource_server_url")
        if not isinstance(resource_raw, str):
            return data
        parsed = urlsplit(resource_raw.strip())
        if parsed.scheme and parsed.netloc:
            return {
                **data,
                "approval_ui_base_url": f"{parsed.scheme.lower()}://{parsed.netloc}",
            }
        return data

    @field_validator("resource_server_url")
    @classmethod
    def _validate_resource_server_url(cls, value: str) -> str:
        stripped, scheme, _hostname = cls._validate_http_url(value, "resource_server_url")
        if scheme not in ("http", "https") or not stripped.endswith("/mcp"):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "resource_server_url must be an absolute http(s) URL ending in /mcp",
            )
        return stripped

    @field_validator("approval_ui_base_url")
    @classmethod
    def _validate_approval_ui_base_url(cls, value: str) -> str:
        stripped, scheme, _hostname = cls._validate_http_url(value, "approval_ui_base_url")
        if scheme not in ("http", "https"):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "approval_ui_base_url must be an absolute http(s) URL",
            )
        return stripped.rstrip("/")

    @field_validator("oauth_public_key_pem")
    @classmethod
    def _validate_oauth_public_key_pem(cls, value: str) -> str:
        normalized = value.strip().replace("\\n", "\n")
        if not normalized:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "oauth_public_key_pem must not be empty",
            )
        try:
            public_key = load_pem_public_key(normalized.encode("utf-8"))
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "oauth_public_key_pem must be a valid PEM-encoded public key",
            ) from exc

        if isinstance(public_key, Ed25519PublicKey):
            return normalized
        if isinstance(public_key, EllipticCurvePublicKey):
            if not isinstance(public_key.curve, SECP256R1):
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    "EC public key must use curve P-256 (SECP256R1)",
                )
            return normalized
        if isinstance(public_key, RSAPublicKey):
            if public_key.key_size < cls.MIN_RSA_KEY_BITS:
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    f"RSA public key must be at least {cls.MIN_RSA_KEY_BITS} bits",
                )
            return normalized
        raise MCPConfigError(
            MCPGuardErrorCode.CONFIG_INVALID_VALUE,
            "oauth_public_key_pem must be Ed25519, EC P-256, or RSA >= 2048 bits",
        )

    @field_validator("oauth_algorithms")
    @classmethod
    def _validate_oauth_algorithms(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "oauth_algorithms must contain at least one asymmetric algorithm",
            )
        normalized: list[str] = []
        for entry in value:
            stripped = entry.strip()
            if not stripped or stripped not in cls.ALLOWED_OAUTH_ALGORITHMS:
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    (
                        f"Unsupported OAuth JWT algorithm: {stripped!r}; "
                        f"allowed: {sorted(cls.ALLOWED_OAUTH_ALGORITHMS)}"
                    ),
                )
            normalized.append(stripped)
        return tuple(dict.fromkeys(normalized))

    @field_validator("required_scopes")
    @classmethod
    def _validate_required_scopes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "required_scopes must not be empty",
            )
        normalized: list[str] = []
        for entry in value:
            stripped = entry.strip()
            if not stripped or cls._has_control_or_whitespace(stripped):
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    "required_scopes entries must be non-empty tokens without whitespace",
                )
            normalized.append(stripped)
        return tuple(dict.fromkeys(normalized))

    @field_validator("approver_scope")
    @classmethod
    def _validate_approver_scope(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped or cls._has_control_or_whitespace(stripped):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "approver_scope must be a non-empty token without whitespace",
            )
        return stripped

    @field_validator("require_origin", mode="before")
    @classmethod
    def _validate_require_origin(cls, value: object) -> bool:
        if not isinstance(value, bool):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "require_origin must be a boolean",
            )
        return value

    @field_validator("allowed_hosts")
    @classmethod
    def _validate_allowed_hosts(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "allowed_hosts must contain at least one explicit host",
            )
        normalized: list[str] = []
        for entry in value:
            stripped = entry.strip()
            if (
                not stripped
                or cls._has_control_or_whitespace(stripped)
                or stripped.lower() in ("*", "*:*", "null")
            ):
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    f"Invalid or wildcard host in allowed_hosts: {stripped!r}",
                )
            normalized.append(stripped)
        return tuple(dict.fromkeys(normalized))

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
    def _parse_required_env_str(cls, source: Mapping[str, str], key: str) -> str:
        if key not in source:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_MISSING_ENV,
                f"Required environment variable {key} is not set",
                {"env_var": key},
            )
        stripped = source[key].strip()
        if not stripped:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"Environment variable {key} must not be empty",
                {"env_var": key},
            )
        return stripped

    @classmethod
    def _parse_csv_env(
        cls,
        source: Mapping[str, str],
        key: str,
        default: tuple[str, ...],
    ) -> tuple[str, ...]:
        if key not in source:
            return default
        parsed = tuple(part.strip() for part in source[key].split(",") if part.strip())
        if not parsed:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"Environment variable {key} must list at least one value",
                {"env_var": key},
            )
        return parsed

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

        oauth_issuer = cls._parse_required_env_str(source, cls.ENV_OAUTH_ISSUER)
        resource_server_url = cls._parse_required_env_str(source, cls.ENV_RESOURCE_URL)
        approval_ui_base_url_kwargs: dict[str, object] = {}
        if cls.ENV_APPROVAL_UI_BASE_URL in source:
            approval_ui_base_url_kwargs["approval_ui_base_url"] = cls._parse_required_env_str(
                source, cls.ENV_APPROVAL_UI_BASE_URL
            )
        oauth_public_key_pem = cls._parse_required_env_str(source, cls.ENV_OAUTH_PUBLIC_KEY_PEM)
        oauth_algorithms = cls._parse_csv_env(
            source, cls.ENV_OAUTH_ALGORITHMS, cls.DEFAULT_OAUTH_ALGORITHMS
        )
        required_scopes = cls._parse_csv_env(
            source, cls.ENV_REQUIRED_SCOPES, cls.DEFAULT_REQUIRED_SCOPES
        )
        approver_scope = cls.DEFAULT_APPROVER_SCOPE
        if cls.ENV_APPROVER_SCOPE in source:
            approver_scope = cls._parse_required_env_str(source, cls.ENV_APPROVER_SCOPE)

        require_origin = False
        if cls.ENV_REQUIRE_ORIGIN in source:
            raw_require_origin = source[cls.ENV_REQUIRE_ORIGIN].strip()
            if raw_require_origin == "true":
                require_origin = True
            elif raw_require_origin == "false":
                require_origin = False
            else:
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    f"Environment variable {cls.ENV_REQUIRE_ORIGIN} must be 'true' or 'false'",
                    {"env_var": cls.ENV_REQUIRE_ORIGIN},
                )

        allowed_hosts = cls._parse_csv_env(source, cls.ENV_ALLOWED_HOSTS, cls.DEFAULT_ALLOWED_HOSTS)
        allowed_origins = cls._parse_csv_env(
            source, cls.ENV_ALLOWED_ORIGINS, cls.DEFAULT_ALLOWED_ORIGINS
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

        facts_path = cls.DEFAULT_FACTS_PATH
        if cls.ENV_FACTS_PATH in source:
            raw_facts = source[cls.ENV_FACTS_PATH].strip()
            if not raw_facts:
                raise MCPConfigError(
                    MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                    f"Environment variable {cls.ENV_FACTS_PATH} must not be empty",
                    {"env_var": cls.ENV_FACTS_PATH},
                )
            facts_path = Path(raw_facts)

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

        audit_hmac_key: SecretStr | None = None
        if cls.ENV_AUDIT_HMAC_KEY in source:
            audit_hmac_key = SecretStr(source[cls.ENV_AUDIT_HMAC_KEY])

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
                oauth_issuer=oauth_issuer,
                resource_server_url=resource_server_url,
                oauth_public_key_pem=oauth_public_key_pem,
                oauth_algorithms=oauth_algorithms,
                required_scopes=required_scopes,
                approver_scope=approver_scope,
                allowed_origins=allowed_origins,
                require_origin=require_origin,
                allowed_hosts=allowed_hosts,
                policy_path=policy_path,
                facts_path=facts_path,
                postgres_dsn=postgres_dsn,
                audit_hmac_key=audit_hmac_key,
                approval_ttl_seconds=approval_ttl_seconds,
                max_steps_per_trace=max_steps_per_trace,
                tools_list_ttl_ms=tools_list_ttl_ms,
                tools_list_cache_scope=cache_scope,
                **approval_ui_base_url_kwargs,
            )
        except ValidationError as exc:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "Invalid MCP server configuration",
                {"errors": exc.errors()},
            ) from exc
