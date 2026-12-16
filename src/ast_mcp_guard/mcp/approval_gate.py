"""Stateless MRTR HITL approval gate (SEP-2322 + SEP-2567) with HMAC-SHA256 handles."""

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import ClassVar

import mcp.types as types
from pydantic import SecretStr, ValidationError

from ast_mcp_guard.engine.errors import NumericVerificationError
from ast_mcp_guard.engine.numeric_verifier import GroundedNumericVerifier
from ast_mcp_guard.engine.policy_store import PolicyDecisionOutcome, PolicyEvaluationDecision
from ast_mcp_guard.mcp.config import (
    MCPConfigError,
    MCPConfigMissingSecretError,
    MCPGuardError,
    MCPGuardErrorCode,
    MCPServerConfig,
)


class ApprovalGateError(MCPGuardError):
    """Base exception for stateless MRTR human-approval gate failures."""


class ApprovalHandleInvalidError(ApprovalGateError):
    """Raised when an approval_handle is malformed, tampered, or mismatched."""


class ApprovalHandleExpiredError(ApprovalGateError):
    """Raised when an approval_handle TTL has expired."""


class ApprovalResponseInvalidError(ApprovalGateError):
    """Raised when client inputResponses fail SEP-2322/SEP-2567 validation."""


@dataclass(frozen=True, slots=True)
class ApprovalHandleClaims:
    """Verified claims decoded from an HMAC-SHA256 signed approval_handle."""

    version: int
    issued_at: int
    expires_at: int
    nonce: str
    trace_id: str
    tool_name: str
    arguments_sha256: str
    policy_id: str
    net_credit_usd: Decimal


@dataclass(frozen=True, slots=True)
class VerifiedApprovalOutcome:
    """Verified human approval decision bound to a valid HMAC handle."""

    approved: bool
    approver_id: str
    reason: str
    claims: ApprovalHandleClaims


class StatelessApprovalGate:
    """Stateless HMAC-SHA256 approval gate for refunds/credits above threshold."""

    HANDLE_PREFIX: ClassVar[str] = "amg_v1"
    HANDLE_VERSION: ClassVar[int] = 1
    ELICIT_REQUEST_KEY: ClassVar[str] = "finops_human_approval"
    MAX_CLOCK_SKEW_SECONDS: ClassVar[int] = 5
    MIN_SECRET_BYTES: ClassVar[int] = 32
    DEFAULT_TTL_SECONDS: ClassVar[int] = 300
    DEFAULT_THRESHOLD_USD: ClassVar[Decimal] = Decimal("500.00")

    def __init__(
        self,
        secret: bytes | str | SecretStr,
        *,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        threshold_usd: Decimal = DEFAULT_THRESHOLD_USD,
        time_fn: Callable[[], float] | None = None,
    ) -> None:
        """Initialize the approval gate with a validated HMAC secret, TTL, and threshold."""
        if isinstance(secret, SecretStr):
            secret_bytes = secret.get_secret_value().encode("utf-8")
        elif isinstance(secret, str):
            secret_bytes = secret.encode("utf-8")
        elif isinstance(secret, bytes):
            secret_bytes = secret
        else:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "HMAC secret must be bytes, str, or SecretStr",
            )

        if not secret_bytes.strip() or len(secret_bytes) < self.MIN_SECRET_BYTES:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"HMAC secret must be at least {self.MIN_SECRET_BYTES} bytes",
                {"min_bytes": self.MIN_SECRET_BYTES, "actual_bytes": len(secret_bytes)},
            )
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 1:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "ttl_seconds must be a positive integer",
            )
        try:
            parsed_threshold = GroundedNumericVerifier.parse_strict_decimal(
                threshold_usd,
                "approval_threshold_usd",
            )
        except NumericVerificationError as exc:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                exc.message,
                exc.details,
            ) from exc
        if parsed_threshold < Decimal("0.00"):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "approval_threshold_usd must be non-negative",
            )

        self._secret = secret_bytes
        self._ttl_seconds = ttl_seconds
        self._threshold_usd = GroundedNumericVerifier.quantize_usd(parsed_threshold)
        self._time_fn: Callable[[], float] = time_fn if time_fn is not None else time.time

    @property
    def threshold_usd(self) -> Decimal:
        """Return the USD threshold above which human approval is mandatory."""
        return self._threshold_usd

    @property
    def ttl_seconds(self) -> int:
        """Return the approval handle validity window in seconds."""
        return self._ttl_seconds

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        threshold_usd: Decimal = DEFAULT_THRESHOLD_USD,
        time_fn: Callable[[], float] | None = None,
    ) -> StatelessApprovalGate:
        """Construct an approval gate fail-fast from AST_MCP_GUARD_HMAC_SECRET."""
        source = os.environ if env is None else env
        try:
            secret_raw = source[MCPServerConfig.ENV_HMAC_SIGNING_VAR]
        except KeyError as exc:
            raise MCPConfigMissingSecretError(
                MCPGuardErrorCode.CONFIG_MISSING_ENV,
                f"Required environment variable {MCPServerConfig.ENV_HMAC_SIGNING_VAR} is not set",
                {"env_var": MCPServerConfig.ENV_HMAC_SIGNING_VAR},
            ) from exc
        return cls(
            secret=secret_raw,
            ttl_seconds=ttl_seconds,
            threshold_usd=threshold_usd,
            time_fn=time_fn,
        )

    @classmethod
    def hash_arguments(cls, arguments: Mapping[str, object]) -> str:
        """Compute canonical SHA-256 hex digest binding tool arguments to the handle."""
        canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _b64u_encode(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    @classmethod
    def _b64u_decode(cls, text: str) -> bytes:
        if not text or not text.isascii():
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "Malformed approval_handle encoding",
            )
        padded = text + ("=" * (-len(text) % 4))
        try:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        except (binascii.Error, ValueError) as exc:
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "Malformed base64url approval_handle",
            ) from exc
        if cls._b64u_encode(raw) != text:
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "Non-canonical base64url approval_handle",
            )
        return raw

    @staticmethod
    def _reject_json_float(raw_token: str) -> object:
        raise ApprovalHandleInvalidError(
            MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
            f"Floating-point claim forbidden in approval_handle: {raw_token}",
        )

    def _sign_payload_b64(self, payload_b64: str) -> str:
        signing_input = f"{self.HANDLE_PREFIX}.{payload_b64}".encode("ascii")
        digest = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        return self._b64u_encode(digest)

    def mint_handle(
        self,
        *,
        trace_id: str,
        tool_name: str,
        arguments: Mapping[str, object],
        policy_id: str,
        net_credit_usd: Decimal,
    ) -> str:
        """Mint an opaque HMAC-SHA256 signed, TTL-expiring approval_handle."""
        quantized_credit = GroundedNumericVerifier.quantize_usd(
            GroundedNumericVerifier.parse_strict_decimal(net_credit_usd, "net_credit_usd")
        )
        issued_at = int(self._time_fn())
        expires_at = issued_at + self._ttl_seconds
        claims_payload: dict[str, object] = {
            "v": self.HANDLE_VERSION,
            "iat": issued_at,
            "exp": expires_at,
            "nonce": secrets.token_urlsafe(16),
            "trace_id": trace_id,
            "tool_name": tool_name,
            "args_sha256": self.hash_arguments(arguments),
            "policy_id": policy_id,
            "net_credit_usd": str(quantized_credit),
        }
        payload_bytes = json.dumps(
            claims_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        payload_b64 = self._b64u_encode(payload_bytes)
        sig_b64 = self._sign_payload_b64(payload_b64)
        return f"{self.HANDLE_PREFIX}.{payload_b64}.{sig_b64}"

    def verify_handle(
        self,
        handle: object,
        *,
        expected_tool_name: str,
        expected_arguments: Mapping[str, object],
        expected_trace_id: str,
        expected_net_credit_usd: Decimal,
    ) -> ApprovalHandleClaims:
        """Verify HMAC signature, TTL expiration, and exact request binding fail-closed."""
        if not isinstance(handle, str) or not handle:
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "approval_handle must be a non-empty string",
            )
        parts = handle.split(".")
        if len(parts) != 3 or parts[0] != self.HANDLE_PREFIX:
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "Malformed approval_handle structure",
            )
        _, payload_b64, sig_b64 = parts
        expected_sig_b64 = self._sign_payload_b64(payload_b64)
        if not hmac.compare_digest(sig_b64, expected_sig_b64):
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "Invalid approval_handle HMAC signature",
            )

        payload_bytes = self._b64u_decode(payload_b64)
        try:
            decoded = json.loads(
                payload_bytes.decode("utf-8"),
                parse_float=self._reject_json_float,
            )
        except ApprovalHandleInvalidError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "Malformed approval_handle claims JSON",
            ) from exc

        if not isinstance(decoded, dict):
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "approval_handle claims must be a JSON object",
            )

        version = decoded.get("v")
        issued_at = decoded.get("iat")
        expires_at = decoded.get("exp")
        nonce = decoded.get("nonce")
        trace_id = decoded.get("trace_id")
        tool_name = decoded.get("tool_name")
        args_sha256 = decoded.get("args_sha256")
        policy_id = decoded.get("policy_id")
        raw_credit = decoded.get("net_credit_usd")

        if (
            isinstance(version, bool)
            or version != self.HANDLE_VERSION
            or isinstance(issued_at, bool)
            or not isinstance(issued_at, int)
            or isinstance(expires_at, bool)
            or not isinstance(expires_at, int)
            or not isinstance(nonce, str)
            or not nonce
            or not isinstance(trace_id, str)
            or not trace_id
            or not isinstance(tool_name, str)
            or not tool_name
            or not isinstance(args_sha256, str)
            or not args_sha256
            or not isinstance(policy_id, str)
            or not policy_id
            or not isinstance(raw_credit, str)
            or not raw_credit
        ):
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "approval_handle claims failed schema validation",
            )

        try:
            handle_credit = GroundedNumericVerifier.quantize_usd(
                GroundedNumericVerifier.parse_strict_decimal(raw_credit, "net_credit_usd")
            )
        except NumericVerificationError as exc:
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "Invalid Decimal claim in approval_handle",
            ) from exc

        now_ts = int(self._time_fn())
        if issued_at > now_ts + self.MAX_CLOCK_SKEW_SECONDS:
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "approval_handle issued_at is in the future",
            )
        if now_ts >= expires_at:
            raise ApprovalHandleExpiredError(
                MCPGuardErrorCode.APPROVAL_HANDLE_EXPIRED,
                "approval_handle has expired",
                {"expires_at": expires_at, "now": now_ts},
            )

        expected_args_hash = self.hash_arguments(expected_arguments)
        expected_credit = GroundedNumericVerifier.quantize_usd(expected_net_credit_usd)
        if (
            tool_name != expected_tool_name
            or trace_id != expected_trace_id
            or not hmac.compare_digest(args_sha256, expected_args_hash)
            or handle_credit != expected_credit
        ):
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "approval_handle does not match the retried tool call parameters",
            )

        return ApprovalHandleClaims(
            version=version,
            issued_at=issued_at,
            expires_at=expires_at,
            nonce=nonce,
            trace_id=trace_id,
            tool_name=tool_name,
            arguments_sha256=args_sha256,
            policy_id=policy_id,
            net_credit_usd=handle_credit,
        )

    def requires_approval(self, decision: PolicyEvaluationDecision) -> bool:
        """Return True if the claim requires HITL approval under policy or USD threshold."""
        return (
            decision.outcome == PolicyDecisionOutcome.APPROVAL_REQUIRED
            or decision.requires_human_approval
            or decision.net_credit_usd > self._threshold_usd
        )

    def build_input_required_result(
        self,
        *,
        trace_id: str,
        tool_name: str,
        arguments: Mapping[str, object],
        decision: PolicyEvaluationDecision,
    ) -> types.InputRequiredResult:
        """Build an MCP 2026-07-28 InputRequiredResult carrying an HMAC approval_handle."""
        approval_handle = self.mint_handle(
            trace_id=trace_id,
            tool_name=tool_name,
            arguments=arguments,
            policy_id=decision.policy_id,
            net_credit_usd=decision.net_credit_usd,
        )
        return types.InputRequiredResult(
            meta={
                "approval_handle": approval_handle,
                "policy_id": decision.policy_id,
                "net_credit_usd": str(decision.net_credit_usd),
                "threshold_usd": str(self._threshold_usd),
            },
            request_state=approval_handle,
            input_requests={
                self.ELICIT_REQUEST_KEY: types.ElicitRequest(
                    params=types.ElicitRequestFormParams(
                        message=(
                            f"Human approval required for SLA credit of "
                            f"{decision.net_credit_usd} USD (exceeds {self._threshold_usd} USD)."
                        ),
                        requested_schema={
                            "type": "object",
                            "properties": {
                                "approved": {
                                    "type": "boolean",
                                    "description": "True to approve SLA credit issuance.",
                                },
                                "approver_id": {
                                    "type": "string",
                                    "minLength": 1,
                                    "description": "Authorizing FinOps operator identifier.",
                                },
                                "approval_handle": {
                                    "type": "string",
                                    "minLength": 1,
                                    "description": "Opaque HMAC-signed approval handle.",
                                },
                                "reason": {
                                    "type": "string",
                                    "description": "Optional audit justification.",
                                },
                            },
                            "required": ["approved", "approver_id", "approval_handle"],
                        },
                    )
                )
            },
        )

    def verify_input_responses(
        self,
        *,
        input_responses: Mapping[str, object] | None,
        request_state: str | None,
        tool_name: str,
        arguments: Mapping[str, object],
        trace_id: str,
        expected_net_credit_usd: Decimal,
    ) -> VerifiedApprovalOutcome:
        """Verify retried MRTR inputResponses and HMAC approval_handle before execution."""
        if (
            not isinstance(input_responses, Mapping)
            or self.ELICIT_REQUEST_KEY not in input_responses
        ):
            raise ApprovalResponseInvalidError(
                MCPGuardErrorCode.APPROVAL_RESPONSE_INVALID,
                f"Missing '{self.ELICIT_REQUEST_KEY}' entry in inputResponses",
            )

        raw_response = input_responses[self.ELICIT_REQUEST_KEY]
        try:
            elicit_result = types.ElicitResult.model_validate(raw_response)
        except ValidationError as exc:
            raise ApprovalResponseInvalidError(
                MCPGuardErrorCode.APPROVAL_RESPONSE_INVALID,
                "Invalid elicitation response format in inputResponses",
                {"errors": exc.errors()},
            ) from exc

        content_map = elicit_result.content if isinstance(elicit_result.content, Mapping) else {}
        content_handle = content_map.get("approval_handle")
        if content_handle is not None and not isinstance(content_handle, str):
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "approval_handle in inputResponses must be a string",
            )
        if request_state is not None and not isinstance(request_state, str):
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "requestState must be a string",
            )

        if content_handle is not None and request_state is not None:
            if not hmac.compare_digest(content_handle, request_state):
                raise ApprovalHandleInvalidError(
                    MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                    "Mismatched approval_handle between requestState and inputResponses",
                )
            presented_handle = content_handle
        elif request_state is not None:
            presented_handle = request_state
        elif content_handle is not None:
            presented_handle = content_handle
        else:
            raise ApprovalHandleInvalidError(
                MCPGuardErrorCode.APPROVAL_HANDLE_INVALID,
                "Missing required approval_handle in requestState or inputResponses",
            )

        claims = self.verify_handle(
            presented_handle,
            expected_tool_name=tool_name,
            expected_arguments=arguments,
            expected_trace_id=trace_id,
            expected_net_credit_usd=expected_net_credit_usd,
        )

        if elicit_result.action in ("decline", "cancel"):
            approver_raw = content_map.get("approver_id")
            approver_id = (
                approver_raw.strip()
                if isinstance(approver_raw, str) and approver_raw.strip()
                else "human_reviewer"
            )
            return VerifiedApprovalOutcome(
                approved=False,
                approver_id=approver_id,
                reason="Human approver declined or cancelled SLA credit issuance.",
                claims=claims,
            )

        approved = content_map.get("approved")
        if not isinstance(approved, bool):
            raise ApprovalResponseInvalidError(
                MCPGuardErrorCode.APPROVAL_RESPONSE_INVALID,
                "Accepted elicitation response must include boolean 'approved'",
            )
        approver_id = content_map.get("approver_id")
        if not isinstance(approver_id, str) or not approver_id.strip():
            raise ApprovalResponseInvalidError(
                MCPGuardErrorCode.APPROVAL_RESPONSE_INVALID,
                "Accepted elicitation response must include non-empty 'approver_id'",
            )
        reason_raw = content_map.get("reason")
        if reason_raw is not None and not isinstance(reason_raw, str):
            raise ApprovalResponseInvalidError(
                MCPGuardErrorCode.APPROVAL_RESPONSE_INVALID,
                "Optional 'reason' in elicitation response must be a string",
            )
        default_reason = (
            "Human approver authorized SLA credit issuance."
            if approved
            else "Human approver rejected SLA credit issuance."
        )
        reason_text = (
            reason_raw.strip()
            if isinstance(reason_raw, str) and reason_raw.strip()
            else default_reason
        )
        return VerifiedApprovalOutcome(
            approved=approved,
            approver_id=approver_id.strip(),
            reason=reason_text,
            claims=claims,
        )
