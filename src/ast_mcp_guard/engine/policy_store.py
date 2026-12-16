"""Schema-validated FinOps SLA policy store and fail-closed claim evaluator."""

import json
from collections.abc import Mapping
from decimal import Decimal
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ast_mcp_guard.engine.ast_interpreter import ASTInterpreter
from ast_mcp_guard.engine.errors import (
    ASTContextResolutionError,
    ASTEvaluationError,
    ASTTypeSecurityError,
    EngineErrorCode,
    NumericVerificationError,
    PolicyStoreError,
)
from ast_mcp_guard.engine.numeric_verifier import NumericVerifier, SLACreditInput


class PolicyDecisionOutcome(StrEnum):
    """Canonical decision outcomes emitted by PolicyStore.evaluate_claim."""

    ALLOW = "allow"
    DENY = "deny"
    APPROVAL_REQUIRED = "approval_required"
    NO_SLA_BREACH = "no_sla_breach"


class GuardRule(BaseModel):
    """Fail-closed eligibility rule evaluated before any SLA credit calculation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(min_length=1)
    priority: int = Field(ge=0)
    description: str = Field(min_length=1)
    condition: dict[str, object]
    reason: str = Field(min_length=1)


class SLACreditTier(BaseModel):
    """Tiered SLA credit rule mapping uptime thresholds to credit and cap rates."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tier_id: str = Field(min_length=1)
    service_tier: str = Field(min_length=1)
    priority: int = Field(ge=0)
    committed_sla_pct: str = Field(min_length=1)
    credit_rate_pct: str = Field(min_length=1)
    max_monthly_cap_pct: str = Field(min_length=1)
    condition: dict[str, object]


class EscalationRule(BaseModel):
    """Post-calculation escalation rule requiring human approval."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(min_length=1)
    description: str = Field(min_length=1)
    condition: dict[str, object]
    reason: str = Field(min_length=1)


class PolicyDocument(BaseModel):
    """Root policy definition loaded from JSON and validated at registration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    domain: str = Field(min_length=1)
    currency: str = Field(min_length=1)
    max_ast_depth: int = Field(ge=1, le=64)
    human_approval_threshold_usd: str = Field(min_length=1)
    supported_service_tiers: dict[str, str] = Field(min_length=1)
    guard_rules: tuple[GuardRule, ...] = ()
    sla_credit_tiers: tuple[SLACreditTier, ...] = Field(min_length=1)
    escalation_rules: tuple[EscalationRule, ...] = ()


class PolicyEvaluationDecision(BaseModel):
    """Deterministic audit-ready output from evaluating an SLA credit claim."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_id: str
    policy_version: str
    outcome: PolicyDecisionOutcome
    reason: str
    matched_rule_id: str | None = None
    matched_tier_id: str | None = None
    sla_breached: bool = False
    gross_credit_usd: Decimal = Decimal("0.00")
    net_credit_usd: Decimal = Decimal("0.00")
    max_monthly_cap_usd: Decimal = Decimal("0.00")
    remaining_cap_usd: Decimal = Decimal("0.00")
    capped: bool = False
    requires_human_approval: bool = False


class PolicyStore:
    """In-memory registry and deterministic evaluator for FinOps SLA policies."""

    def __init__(self, verifier: NumericVerifier | None = None) -> None:
        """Initialize an empty policy store with a NumericVerifier instance."""
        self._policies: dict[str, PolicyDocument] = {}
        self._verifier = verifier if verifier is not None else NumericVerifier()

    @classmethod
    def _reject_json_float(cls, raw_token: str) -> object:
        raise PolicyStoreError(
            EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN,
            f"Raw JSON float literal is forbidden in policy definitions: {raw_token}",
            {"token": raw_token},
        )

    @classmethod
    def from_json(cls, raw_json: str) -> PolicyStore:
        """Parse and validate a policy JSON payload, rejecting raw JSON floats."""
        try:
            payload = json.loads(raw_json, parse_float=cls._reject_json_float)
        except PolicyStoreError:
            raise
        except json.JSONDecodeError as exc:
            raise PolicyStoreError(
                EngineErrorCode.POLICY_LOAD_ERROR,
                f"Malformed policy JSON: {exc.msg}",
            ) from exc

        try:
            document = PolicyDocument.model_validate(payload)
        except ValidationError as exc:
            raise PolicyStoreError(
                EngineErrorCode.POLICY_VALIDATION_ERROR,
                "Policy JSON failed schema validation",
                {"errors": exc.errors()},
            ) from exc

        store = cls()
        store.register(document)
        return store

    @classmethod
    def from_file(cls, path: Path | str) -> PolicyStore:
        """Load and validate a policy JSON file from disk."""
        file_path = Path(path)
        try:
            raw_json = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise PolicyStoreError(
                EngineErrorCode.POLICY_LOAD_ERROR,
                f"Failed to read policy file: {file_path}",
                {"path": str(file_path)},
            ) from exc
        return cls.from_json(raw_json)

    def register(self, document: PolicyDocument) -> None:
        """Validate all Decimal fields, unique IDs, and AST conditions, then register."""
        self._validate_unique_ids(document)
        self._validate_policy_decimals(document)
        interpreter = ASTInterpreter(max_depth=document.max_ast_depth)
        try:
            for guard in document.guard_rules:
                interpreter.validate_ast(guard.condition)
            for tier in document.sla_credit_tiers:
                interpreter.validate_ast(tier.condition)
            for escalation in document.escalation_rules:
                interpreter.validate_ast(escalation.condition)
        except (ASTEvaluationError, NumericVerificationError) as exc:
            raise PolicyStoreError(
                EngineErrorCode.POLICY_VALIDATION_ERROR,
                f"Invalid AST condition in policy '{document.policy_id}': {exc.message}",
                {"policy_id": document.policy_id, "cause_code": exc.code},
            ) from exc

        self._policies[document.policy_id] = document

    def get_policy(self, policy_id: str) -> PolicyDocument:
        """Retrieve a registered PolicyDocument or fail closed."""
        document = self._policies.get(policy_id)
        if document is None:
            raise PolicyStoreError(
                EngineErrorCode.POLICY_NOT_FOUND,
                f"Policy not found: {policy_id}",
                {"policy_id": policy_id},
            )
        return document

    def evaluate_claim(
        self,
        policy_id: str,
        context: Mapping[str, object],
        claimed_credit_usd: Decimal | int | str | None = None,
    ) -> PolicyEvaluationDecision:
        """Evaluate eligibility guards, SLA tiers, Decimal credits, and escalation rules."""
        policy = self.get_policy(policy_id)
        interpreter = ASTInterpreter(max_depth=policy.max_ast_depth)

        for guard in sorted(policy.guard_rules, key=lambda item: item.priority):
            if interpreter.evaluate_bool(guard.condition, context):
                return PolicyEvaluationDecision(
                    policy_id=policy.policy_id,
                    policy_version=policy.version,
                    outcome=PolicyDecisionOutcome.DENY,
                    reason=guard.reason,
                    matched_rule_id=guard.rule_id,
                )

        if "service_tier" not in context:
            raise ASTContextResolutionError(
                EngineErrorCode.AST_MISSING_CONTEXT_VAR,
                "Missing required context variable: service_tier",
                {"path": "service_tier"},
            )
        service_tier = context["service_tier"]
        if not isinstance(service_tier, str):
            raise ASTTypeSecurityError(
                EngineErrorCode.AST_TYPE_MISMATCH,
                "Context variable 'service_tier' must be a string",
                {"actual_type": type(service_tier).__name__},
            )
        if service_tier not in policy.supported_service_tiers:
            return PolicyEvaluationDecision(
                policy_id=policy.policy_id,
                policy_version=policy.version,
                outcome=PolicyDecisionOutcome.DENY,
                reason=f"Unsupported service tier for SLA credits: {service_tier}",
                matched_rule_id="unsupported_service_tier",
            )

        observed_uptime_pct = self._require_context_decimal(context, "observed_uptime_pct")
        monthly_invoice_usd = self._require_context_decimal(context, "monthly_invoice_usd")
        prior_credits_usd = (
            self._verifier.parse_strict_decimal(
                context["prior_credits_applied_usd"],
                "prior_credits_applied_usd",
            )
            if "prior_credits_applied_usd" in context
            else self._verifier.ZERO_USD
        )
        approval_threshold_usd = self._verifier.parse_strict_decimal(
            policy.human_approval_threshold_usd,
            "human_approval_threshold_usd",
        )
        committed_sla_pct = self._verifier.parse_strict_decimal(
            policy.supported_service_tiers[service_tier],
            "committed_sla_pct",
        )

        if observed_uptime_pct >= committed_sla_pct:
            no_breach_result = self._verifier.compute_sla_credit(
                SLACreditInput(
                    monthly_invoice_usd=monthly_invoice_usd,
                    observed_uptime_pct=observed_uptime_pct,
                    committed_sla_pct=committed_sla_pct,
                    tier_credit_rate_pct=Decimal("0.00"),
                    max_monthly_cap_pct=self._extract_tier_cap_pct(policy, service_tier),
                    prior_credits_applied_usd=prior_credits_usd,
                    approval_threshold_usd=approval_threshold_usd,
                )
            )
            if claimed_credit_usd is not None:
                self._verifier.verify_claimed_amount(
                    claimed_credit_usd,
                    no_breach_result.net_credit_usd,
                )
            return PolicyEvaluationDecision(
                policy_id=policy.policy_id,
                policy_version=policy.version,
                outcome=PolicyDecisionOutcome.NO_SLA_BREACH,
                reason="Observed uptime meets or exceeds committed SLA target.",
                sla_breached=False,
                gross_credit_usd=no_breach_result.gross_credit_usd,
                net_credit_usd=no_breach_result.net_credit_usd,
                max_monthly_cap_usd=no_breach_result.max_monthly_cap_usd,
                remaining_cap_usd=no_breach_result.remaining_cap_usd,
                capped=no_breach_result.capped,
                requires_human_approval=False,
            )

        matched_tier = self._match_sla_tier(policy, interpreter, context)
        if matched_tier is None:
            return PolicyEvaluationDecision(
                policy_id=policy.policy_id,
                policy_version=policy.version,
                outcome=PolicyDecisionOutcome.DENY,
                reason="No SLA credit tier matched the claimed outage parameters.",
                matched_rule_id="unmatched_sla_tier",
            )

        credit_result = self._verifier.compute_sla_credit(
            SLACreditInput(
                monthly_invoice_usd=monthly_invoice_usd,
                observed_uptime_pct=observed_uptime_pct,
                committed_sla_pct=self._verifier.parse_strict_decimal(
                    matched_tier.committed_sla_pct,
                    "committed_sla_pct",
                ),
                tier_credit_rate_pct=self._verifier.parse_strict_decimal(
                    matched_tier.credit_rate_pct,
                    "credit_rate_pct",
                ),
                max_monthly_cap_pct=self._verifier.parse_strict_decimal(
                    matched_tier.max_monthly_cap_pct,
                    "max_monthly_cap_pct",
                ),
                prior_credits_applied_usd=prior_credits_usd,
                approval_threshold_usd=approval_threshold_usd,
            )
        )

        if claimed_credit_usd is not None:
            self._verifier.verify_claimed_amount(
                claimed_credit_usd,
                credit_result.net_credit_usd,
            )

        escalation_context: dict[str, object] = {
            **context,
            "net_credit_usd": credit_result.net_credit_usd,
        }
        triggered_escalation = self._match_escalation_rule(
            policy,
            interpreter,
            escalation_context,
        )
        requires_approval = (
            credit_result.requires_human_approval or triggered_escalation is not None
        )

        if requires_approval:
            reason = (
                triggered_escalation.reason
                if triggered_escalation is not None
                else "Net SLA credit exceeds human approval threshold."
            )
            rule_id = (
                triggered_escalation.rule_id
                if triggered_escalation is not None
                else "human_approval_threshold"
            )
            return PolicyEvaluationDecision(
                policy_id=policy.policy_id,
                policy_version=policy.version,
                outcome=PolicyDecisionOutcome.APPROVAL_REQUIRED,
                reason=reason,
                matched_rule_id=rule_id,
                matched_tier_id=matched_tier.tier_id,
                sla_breached=credit_result.sla_breached,
                gross_credit_usd=credit_result.gross_credit_usd,
                net_credit_usd=credit_result.net_credit_usd,
                max_monthly_cap_usd=credit_result.max_monthly_cap_usd,
                remaining_cap_usd=credit_result.remaining_cap_usd,
                capped=credit_result.capped,
                requires_human_approval=True,
            )

        return PolicyEvaluationDecision(
            policy_id=policy.policy_id,
            policy_version=policy.version,
            outcome=PolicyDecisionOutcome.ALLOW,
            reason="SLA credit claim satisfies policy guards and deterministic thresholds.",
            matched_tier_id=matched_tier.tier_id,
            sla_breached=credit_result.sla_breached,
            gross_credit_usd=credit_result.gross_credit_usd,
            net_credit_usd=credit_result.net_credit_usd,
            max_monthly_cap_usd=credit_result.max_monthly_cap_usd,
            remaining_cap_usd=credit_result.remaining_cap_usd,
            capped=credit_result.capped,
            requires_human_approval=False,
        )

    def _validate_unique_ids(self, document: PolicyDocument) -> None:
        guard_ids = [rule.rule_id for rule in document.guard_rules]
        if len(guard_ids) != len(set(guard_ids)):
            raise PolicyStoreError(
                EngineErrorCode.POLICY_VALIDATION_ERROR,
                "Duplicate guard_rules rule_id detected",
            )
        tier_ids = [tier.tier_id for tier in document.sla_credit_tiers]
        if len(tier_ids) != len(set(tier_ids)):
            raise PolicyStoreError(
                EngineErrorCode.POLICY_VALIDATION_ERROR,
                "Duplicate sla_credit_tiers tier_id detected",
            )
        escalation_ids = [rule.rule_id for rule in document.escalation_rules]
        if len(escalation_ids) != len(set(escalation_ids)):
            raise PolicyStoreError(
                EngineErrorCode.POLICY_VALIDATION_ERROR,
                "Duplicate escalation_rules rule_id detected",
            )

    def _validate_policy_decimals(self, document: PolicyDocument) -> None:
        try:
            threshold = self._verifier.parse_strict_decimal(
                document.human_approval_threshold_usd,
                "human_approval_threshold_usd",
            )
            if threshold < self._verifier.ZERO_USD:
                raise PolicyStoreError(
                    EngineErrorCode.POLICY_VALIDATION_ERROR,
                    "human_approval_threshold_usd must be non-negative",
                )
            for tier_name, pct_str in document.supported_service_tiers.items():
                pct = self._verifier.parse_strict_decimal(
                    pct_str,
                    f"supported_service_tiers.{tier_name}",
                )
                if pct <= Decimal(0) or pct > self._verifier.HUNDRED:
                    raise PolicyStoreError(
                        EngineErrorCode.POLICY_VALIDATION_ERROR,
                        f"Committed SLA pct out of range for tier '{tier_name}'",
                    )
            for tier in document.sla_credit_tiers:
                committed = self._verifier.parse_strict_decimal(
                    tier.committed_sla_pct,
                    "committed_sla_pct",
                )
                rate = self._verifier.parse_strict_decimal(
                    tier.credit_rate_pct,
                    "credit_rate_pct",
                )
                cap = self._verifier.parse_strict_decimal(
                    tier.max_monthly_cap_pct,
                    "max_monthly_cap_pct",
                )
                if (
                    committed <= Decimal(0)
                    or committed > self._verifier.HUNDRED
                    or rate < Decimal(0)
                    or rate > self._verifier.HUNDRED
                    or cap < Decimal(0)
                    or cap > self._verifier.HUNDRED
                ):
                    raise PolicyStoreError(
                        EngineErrorCode.POLICY_VALIDATION_ERROR,
                        f"Percentage out of range in tier '{tier.tier_id}'",
                    )
        except NumericVerificationError as exc:
            raise PolicyStoreError(
                EngineErrorCode.POLICY_VALIDATION_ERROR,
                f"Invalid Decimal configuration in policy '{document.policy_id}': {exc.message}",
            ) from exc

    def _require_context_decimal(self, context: Mapping[str, object], key: str) -> Decimal:
        if key not in context:
            raise ASTContextResolutionError(
                EngineErrorCode.AST_MISSING_CONTEXT_VAR,
                f"Missing required context variable: {key}",
                {"path": key},
            )
        return self._verifier.parse_strict_decimal(context[key], key)

    def _extract_tier_cap_pct(self, policy: PolicyDocument, service_tier: str) -> Decimal:
        for tier in policy.sla_credit_tiers:
            if tier.service_tier == service_tier:
                return self._verifier.parse_strict_decimal(
                    tier.max_monthly_cap_pct,
                    "max_monthly_cap_pct",
                )
        return Decimal("0.00")

    def _match_sla_tier(
        self,
        policy: PolicyDocument,
        interpreter: ASTInterpreter,
        context: Mapping[str, object],
    ) -> SLACreditTier | None:
        for tier in sorted(policy.sla_credit_tiers, key=lambda item: item.priority):
            if interpreter.evaluate_bool(tier.condition, context):
                return tier
        return None

    def _match_escalation_rule(
        self,
        policy: PolicyDocument,
        interpreter: ASTInterpreter,
        context: Mapping[str, object],
    ) -> EscalationRule | None:
        for rule in policy.escalation_rules:
            if interpreter.evaluate_bool(rule.condition, context):
                return rule
        return None
