"""Human approval gate: SEP-2322 multi round-trip requests with URL-mode elicitation."""

from decimal import Decimal
from typing import ClassVar
from urllib.parse import urlsplit

import mcp.types as types

from ast_mcp_guard.engine.errors import NumericVerificationError
from ast_mcp_guard.engine.numeric_verifier import GroundedNumericVerifier
from ast_mcp_guard.engine.policy_store import PolicyDecisionOutcome, PolicyEvaluationDecision
from ast_mcp_guard.mcp.config import (
    MCPConfigError,
    MCPGuardError,
    MCPGuardErrorCode,
)


class ApprovalGateError(MCPGuardError):
    """Base exception for MRTR human-approval gate failures."""


class ApprovalResponseInvalidError(ApprovalGateError):
    """Raised when client retry state violates expected approval flow invariants."""


class ApprovalGate:
    """URL-mode elicitation gate for SLA credits exceeding the autonomous threshold."""

    ELICIT_REQUEST_KEY: ClassVar[str] = "finops_human_approval"
    DEFAULT_THRESHOLD_USD: ClassVar[Decimal] = Decimal("500.00")

    def __init__(
        self,
        *,
        threshold_usd: Decimal = DEFAULT_THRESHOLD_USD,
        approval_ui_base_url: str,
    ) -> None:
        """Initialize the approval gate with a quantized USD threshold and UI base URL."""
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
        if not isinstance(approval_ui_base_url, str) or not approval_ui_base_url.strip():
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "approval_ui_base_url must be a non-empty URL string",
            )
        stripped_url = approval_ui_base_url.strip().rstrip("/")
        parsed_url = urlsplit(stripped_url)
        if (
            parsed_url.scheme.lower() not in ("http", "https")
            or not parsed_url.netloc
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "approval_ui_base_url must be an absolute http(s) base URL",
            )

        self._threshold_usd = GroundedNumericVerifier.quantize_usd(parsed_threshold)
        self._approval_ui_base_url = stripped_url

    @property
    def threshold_usd(self) -> Decimal:
        """Return the USD threshold above which human approval is mandatory."""
        return self._threshold_usd

    @property
    def approval_ui_base_url(self) -> str:
        """Return the base URL used to construct URL-mode elicitation approval links."""
        return self._approval_ui_base_url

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
        approval_id: str,
        decision: PolicyEvaluationDecision,
    ) -> types.InputRequiredResult:
        """Build an MCP 2026-07-28 InputRequiredResult using URL-mode elicitation."""
        if not isinstance(approval_id, str) or not approval_id.strip():
            raise ApprovalGateError(
                MCPGuardErrorCode.APPROVAL_INVALID,
                "approval_id must be a non-empty string",
            )
        clean_id = approval_id.strip()
        return types.InputRequiredResult(
            meta={
                "approval_id": clean_id,
                "policy_id": decision.policy_id,
                "net_credit_usd": str(decision.net_credit_usd),
                "threshold_usd": str(self._threshold_usd),
            },
            request_state=clean_id,
            input_requests={
                self.ELICIT_REQUEST_KEY: types.ElicitRequest(
                    params=types.ElicitRequestURLParams(
                        message=(
                            f"Human approval required for SLA credit of "
                            f"{decision.net_credit_usd} USD (exceeds {self._threshold_usd} USD)."
                        ),
                        url=f"{self._approval_ui_base_url}/approvals/{clean_id}",
                        elicitation_id=clean_id,
                    )
                )
            },
        )
