"""Stateless MCP 2026-07-28 Streamable HTTP server wired to the FinOps policy engine."""

import hmac
import json
import uuid
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import ClassVar, NoReturn

import mcp.types as types
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from mcp.server.auth.provider import TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.caching import CacheHint
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.request_state import RequestStateBoundary, RequestStateSecurity
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from mcp.types.jsonrpc import INVALID_PARAMS
from pydantic import AnyHttpUrl, ValidationError

from ast_mcp_guard.approvals import (
    ApprovalConflictError,
    ApprovalDecisionRequest,
    ApprovalRecord,
    ApprovalRepository,
    ApprovalStatus,
    ApprovalValidator,
    InMemoryApprovalRepository,
    PostgresApprovalRepository,
)
from ast_mcp_guard.engine.errors import (
    CreditLedgerError,
    EngineErrorCode,
    GuardEngineError,
    NumericVerificationError,
)
from ast_mcp_guard.engine.numeric_verifier import GroundedNumericVerifier, SLACreditInput
from ast_mcp_guard.engine.policy_store import (
    PolicyDecisionOutcome,
    PolicyEvaluationDecision,
    PolicyStore,
)
from ast_mcp_guard.facts import (
    EvaluateSlaCreditArgs,
    FactsProvider,
    JsonFixtureFactsProvider,
    PostgresFactsProvider,
)
from ast_mcp_guard.ledger import (
    AuditLogEntry,
    CreditLedger,
    DuplicateSettlementError,
    InMemoryCreditLedger,
    PostgresCreditLedger,
    SettlementResult,
    StaleSettledTotalError,
)
from ast_mcp_guard.mcp.approval_gate import (
    ApprovalGate,
    ApprovalGateError,
    ApprovalResponseInvalidError,
)
from ast_mcp_guard.mcp.auth import (
    AuthenticatedPrincipal,
    JWTAccessTokenVerifier,
    current_principal,
)
from ast_mcp_guard.mcp.config import MCPGuardErrorCode, MCPServerConfig
from ast_mcp_guard.mcp.protocol_firewall import ProtocolFirewallMiddleware
from ast_mcp_guard.mcp.step_limiter import (
    InvalidTraceIdError,
    StepBudgetExceededError,
    StepBudgetStatus,
    StepLimiter,
)


class GuardMCPServer:
    """Stateless MCP 2026-07-28 server enforcing AST policies, Decimal math, and MRTR HITL."""

    TOOL_EVALUATE_SLA_CREDIT: ClassVar[str] = "evaluate_sla_credit"
    TOOL_VERIFY_SLA_CALCULATION: ClassVar[str] = "verify_sla_calculation"
    DUPLICATE_CLAIM_RULE_ID: ClassVar[str] = "duplicate_claim"
    DUPLICATE_CLAIM_REASON: ClassVar[str] = (
        "SLA credit already settled for this incident and billing period."
    )
    MAX_SETTLEMENT_ATTEMPTS: ClassVar[int] = 3

    def __init__(
        self,
        config: MCPServerConfig,
        *,
        policy_store: PolicyStore | None = None,
        facts_provider: FactsProvider | None = None,
        credit_ledger: CreditLedger | None = None,
        approval_repository: ApprovalRepository | None = None,
        now_fn: Callable[[], datetime] | None = None,
        step_limiter: StepLimiter | None = None,
        approval_gate: ApprovalGate | None = None,
        verifier: GroundedNumericVerifier | None = None,
    ) -> None:
        """Initialize the guarded MCP server and register tools and SEP-2549 cache hints."""
        self._config = config
        self._verifier = verifier if verifier is not None else GroundedNumericVerifier()
        self._now_fn: Callable[[], datetime] = (
            now_fn if now_fn is not None else lambda: datetime.now(UTC)
        )
        if policy_store is not None:
            self._policy_store = policy_store
        elif config.postgres_dsn is not None:
            self._policy_store = PolicyStore.from_postgres(
                config.postgres_dsn.get_secret_value(),
                policy_id=config.default_policy_id,
            )
        else:
            self._policy_store = PolicyStore.from_file(config.policy_path)
        if facts_provider is not None:
            self._facts_provider: FactsProvider = facts_provider
        elif config.postgres_dsn is not None:
            self._facts_provider = PostgresFactsProvider(config.postgres_dsn.get_secret_value())
        else:
            self._facts_provider = JsonFixtureFactsProvider(config.facts_path)
        if credit_ledger is not None:
            self._credit_ledger: CreditLedger = credit_ledger
        elif config.postgres_dsn is not None:
            self._credit_ledger = PostgresCreditLedger(
                config.postgres_dsn.get_secret_value(),
                default_scope_id=config.default_policy_id,
            )
        else:
            self._credit_ledger = InMemoryCreditLedger(
                default_scope_id=config.default_policy_id,
                now_fn=self._now_fn,
            )
        if approval_repository is not None:
            self._approval_repository: ApprovalRepository = approval_repository
        elif config.postgres_dsn is not None:
            self._approval_repository = PostgresApprovalRepository(
                config.postgres_dsn.get_secret_value(),
                default_scope_id=config.default_policy_id,
            )
        else:
            self._approval_repository = InMemoryApprovalRepository(now_fn=self._now_fn)
        self._step_limiter = (
            step_limiter
            if step_limiter is not None
            else StepLimiter(max_steps=config.max_steps_per_trace)
        )
        self._approval_gate = (
            approval_gate
            if approval_gate is not None
            else ApprovalGate(
                threshold_usd=config.approval_threshold_usd,
                approval_ui_base_url=config.approval_ui_base_url,
            )
        )
        self._mcp_server = Server(
            name=config.server_name,
            version=config.server_version,
            cache_hints={
                "tools/list": CacheHint(
                    ttl_ms=config.tools_list_ttl_ms,
                    scope=config.tools_list_cache_scope,
                )
            },
            on_list_tools=self._handle_list_tools,
            on_call_tool=self._handle_call_tool,
        )
        self._mcp_server.middleware.append(
            RequestStateBoundary(
                RequestStateSecurity(
                    keys=[config.hmac_secret.get_secret_value()],
                    ttl=float(config.approval_ttl_seconds),
                ),
                default_audience=config.server_name,
            )
        )

    @property
    def mcp_server(self) -> Server[object]:
        """Return the underlying mcp v2.3.0 low-level Server instance."""
        return self._mcp_server

    @property
    def config(self) -> MCPServerConfig:
        """Return the immutable server configuration."""
        return self._config

    @property
    def step_limiter(self) -> StepLimiter:
        """Return the per-trace step limiter."""
        return self._step_limiter

    @property
    def approval_gate(self) -> ApprovalGate:
        """Return the URL-mode elicitation approval gate."""
        return self._approval_gate

    @property
    def approval_repository(self) -> ApprovalRepository:
        """Return the out-of-band human approval repository."""
        return self._approval_repository

    @property
    def facts_provider(self) -> FactsProvider:
        """Return the authoritative system-of-record facts provider."""
        return self._facts_provider

    @property
    def credit_ledger(self) -> CreditLedger:
        """Return the authoritative atomic SLA credit settlement ledger."""
        return self._credit_ledger

    async def _handle_list_tools(
        self,
        ctx: ServerRequestContext[object],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        _ = (ctx, params)
        _ = current_principal()
        tools = [
            types.Tool(
                name=self.TOOL_EVALUATE_SLA_CREDIT,
                title="Evaluate FinOps SLA Credit",
                description=(
                    "Deterministically evaluate an enterprise cloud SLA credit claim from "
                    "server-side system-of-record facts using fail-closed AST rules, "
                    "ROUND_HALF_UP Decimal math, and SEP-2322/2567 human approval for credits "
                    "above 500.00 USD."
                ),
                input_schema=EvaluateSlaCreditArgs.model_json_schema(),
            ),
            types.Tool(
                name=self.TOOL_VERIFY_SLA_CALCULATION,
                title="Verify SLA Decimal Calculation",
                description=(
                    "Compute authoritative uptime percentage and SLA credit amounts using "
                    "GroundedNumericVerifier without floating-point arithmetic."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "trace_id": {"type": "string", "minLength": 1},
                        "monthly_invoice_usd": {"type": ["string", "integer"]},
                        "committed_sla_pct": {"type": ["string", "integer"]},
                        "tier_credit_rate_pct": {"type": ["string", "integer"]},
                        "max_monthly_cap_pct": {"type": ["string", "integer"]},
                        "observed_uptime_pct": {"type": ["string", "integer"]},
                        "total_minutes": {"type": ["string", "integer"]},
                        "downtime_minutes": {"type": ["string", "integer"]},
                        "prior_credits_applied_usd": {"type": ["string", "integer"]},
                        "approval_threshold_usd": {"type": ["string", "integer"]},
                        "claimed_credit_usd": {"type": ["string", "integer"]},
                        "tolerance_usd": {"type": ["string", "integer"]},
                    },
                    "required": [
                        "trace_id",
                        "monthly_invoice_usd",
                        "committed_sla_pct",
                        "tier_credit_rate_pct",
                        "max_monthly_cap_pct",
                    ],
                },
            ),
        ]
        return types.ListToolsResult(
            tools=tools,
            ttl_ms=self._config.tools_list_ttl_ms,
            cache_scope=self._config.tools_list_cache_scope,
        )

    async def _handle_call_tool(
        self,
        ctx: ServerRequestContext[object],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult | types.InputRequiredResult:
        _ = ctx
        principal = current_principal()
        tool_name = params.name
        if tool_name not in (self.TOOL_EVALUATE_SLA_CREDIT, self.TOOL_VERIFY_SLA_CALCULATION):
            raise MCPError(code=INVALID_PARAMS, message=f"Unknown tool: {tool_name}")

        if params.arguments is not None and not isinstance(params.arguments, Mapping):
            raise MCPError(
                code=INVALID_PARAMS,
                message="Invalid tool arguments",
                data={"code": str(MCPGuardErrorCode.ARGUMENTS_INVALID)},
            )
        raw_arguments: Mapping[str, object] = (
            params.arguments if isinstance(params.arguments, Mapping) else {}
        )
        meta_dict: dict[str, object] | None = (
            dict(params.meta) if isinstance(params.meta, Mapping) else None
        )

        try:
            trace_id = self._step_limiter.extract_trace_id(raw_arguments, meta_dict)
            step_status = self._step_limiter.record_step(trace_id)

            if tool_name == self.TOOL_EVALUATE_SLA_CREDIT:
                try:
                    parsed_args = EvaluateSlaCreditArgs.model_validate(raw_arguments)
                except ValidationError as exc:
                    raise MCPError(
                        code=INVALID_PARAMS,
                        message="Invalid tool arguments",
                        data={"code": str(MCPGuardErrorCode.ARGUMENTS_INVALID)},
                    ) from exc
                return self._execute_evaluate_sla_credit(
                    principal=principal,
                    args=parsed_args,
                    step_status=step_status,
                    input_responses=params.input_responses,
                    request_state=params.request_state,
                )
            return self._execute_verify_sla_calculation(
                trace_id=trace_id,
                step_status=step_status,
                arguments=raw_arguments,
            )
        except (StepBudgetExceededError, InvalidTraceIdError, ApprovalGateError) as exc:
            raise MCPError(
                code=INVALID_PARAMS,
                message=exc.message,
                data={"code": str(exc.code), **exc.details},
            ) from exc
        except GuardEngineError as exc:
            structured: dict[str, object] = {
                "error_code": str(exc.code),
                "message": exc.message,
                "details": exc.details,
            }
            return types.CallToolResult(
                is_error=True,
                content=[types.TextContent(type="text", text=f"[{exc.code}] {exc.message}")],
                structured_content=structured,
            )

    def _resolve_observed_uptime(self, arguments: Mapping[str, object]) -> Decimal | None:
        has_total = "total_minutes" in arguments
        has_downtime = "downtime_minutes" in arguments
        if has_total != has_downtime:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                "Both total_minutes and downtime_minutes must be supplied together",
            )
        if not has_total:
            if "observed_uptime_pct" not in arguments:
                return None
            return self._verifier.quantize_pct(
                self._verifier.parse_strict_decimal(
                    arguments["observed_uptime_pct"],
                    "observed_uptime_pct",
                )
            )

        computed_uptime = self._verifier.compute_uptime_pct(
            arguments["total_minutes"],  # type: ignore[arg-type]
            arguments["downtime_minutes"],  # type: ignore[arg-type]
        )
        if "observed_uptime_pct" in arguments:
            claimed_uptime = self._verifier.quantize_pct(
                self._verifier.parse_strict_decimal(
                    arguments["observed_uptime_pct"],
                    "observed_uptime_pct",
                )
            )
            if claimed_uptime != computed_uptime:
                raise NumericVerificationError(
                    EngineErrorCode.NUMERIC_CLAIM_MISMATCH,
                    "Provided observed_uptime_pct does not match computed uptime percentage",
                    {
                        "claimed_uptime_pct": str(claimed_uptime),
                        "computed_uptime_pct": str(computed_uptime),
                    },
                )
        return computed_uptime

    @staticmethod
    def _raise_facts_not_found() -> NoReturn:
        raise MCPError(
            code=INVALID_PARAMS,
            message="Claim facts not found",
            data={"code": str(MCPGuardErrorCode.FACTS_NOT_FOUND)},
        )

    @staticmethod
    def _build_eval_context(
        *,
        incident_verified: bool,
        outage_cause: str,
        account_status: str,
        claim_age_days: int,
        service_tier: str,
        monthly_invoice_usd: Decimal,
        observed_uptime_pct: Decimal | None,
        prior_credits_usd: Decimal,
    ) -> dict[str, object]:
        return {
            "incident_verified": incident_verified,
            "outage_cause": outage_cause,
            "account_status": account_status,
            "claim_age_days": claim_age_days,
            "service_tier": service_tier,
            "monthly_invoice_usd": monthly_invoice_usd,
            "observed_uptime_pct": observed_uptime_pct,
            "prior_credits_applied_usd": prior_credits_usd,
        }

    def _execute_evaluate_sla_credit(
        self,
        *,
        principal: AuthenticatedPrincipal,
        args: EvaluateSlaCreditArgs,
        step_status: StepBudgetStatus,
        input_responses: Mapping[str, object] | None,
        request_state: str | None,
    ) -> types.CallToolResult | types.InputRequiredResult:
        account = self._facts_provider.account(args.account_id)
        if account is None or account.tenant_id != principal.tenant_id:
            self._raise_facts_not_found()

        incident = self._facts_provider.incident(args.incident_id)
        if (
            incident is None
            or incident.account_id != account.account_id
            or incident.billing_period != args.billing_period
        ):
            self._raise_facts_not_found()

        invoice = self._facts_provider.invoice(account.account_id, args.billing_period)
        if invoice is None:
            self._raise_facts_not_found()

        now_utc = self._now_fn().astimezone(UTC)
        claim_age_days = max(0, (now_utc.date() - incident.closed_at.astimezone(UTC).date()).days)
        observed_uptime_pct = self._verifier.compute_uptime_pct(
            incident.total_minutes,
            incident.downtime_minutes,
        )
        args_payload = args.model_dump(exclude_none=True)
        args_sha256 = ApprovalValidator.compute_arguments_digest(args_payload)

        if request_state is not None:
            return self._handle_retried_approval_request(
                principal=principal,
                args=args,
                args_sha256=args_sha256,
                account_id=account.account_id,
                incident_id=incident.incident_id,
                incident_verified=incident.verified,
                outage_cause=incident.cause.value,
                account_status=account.status.value,
                service_tier=account.service_tier,
                monthly_invoice_usd=invoice.amount_usd,
                claim_age_days=claim_age_days,
                observed_uptime_pct=observed_uptime_pct,
                step_status=step_status,
                now_utc=now_utc,
                approval_id=request_state,
            )

        for _attempt in range(self.MAX_SETTLEMENT_ATTEMPTS):
            if self._credit_ledger.is_settled(
                account.account_id,
                incident.incident_id,
                args.billing_period,
            ):
                return self._build_duplicate_claim_result(
                    trace_id=args.trace_id,
                    step_status=step_status,
                    observed_uptime_pct=observed_uptime_pct,
                )

            prior_credits_usd = self._credit_ledger.settled_total(
                account.account_id,
                args.billing_period,
            )

            eval_context = self._build_eval_context(
                incident_verified=incident.verified,
                outage_cause=incident.cause.value,
                account_status=account.status.value,
                claim_age_days=claim_age_days,
                service_tier=account.service_tier,
                monthly_invoice_usd=invoice.amount_usd,
                observed_uptime_pct=observed_uptime_pct,
                prior_credits_usd=prior_credits_usd,
            )

            decision = self._policy_store.evaluate_claim(
                policy_id=self._config.default_policy_id,
                context=eval_context,
                claimed_credit_usd=args.claimed_credit_usd,
            )

            if self._approval_gate.requires_approval(decision):
                record = ApprovalRecord(
                    approval_id=str(uuid.uuid7()),
                    tenant_id=principal.tenant_id,
                    requester_subject=principal.subject,
                    requester_client_id=principal.client_id,
                    tool_name=self.TOOL_EVALUATE_SLA_CREDIT,
                    arguments_sha256=args_sha256,
                    account_id=account.account_id,
                    incident_id=incident.incident_id,
                    billing_period=args.billing_period,
                    policy_id=decision.policy_id,
                    policy_version=decision.policy_version,
                    net_credit_usd=decision.net_credit_usd,
                    status=ApprovalStatus.PENDING,
                    approver_subject=None,
                    reason=None,
                    created_at=now_utc,
                    expires_at=now_utc + timedelta(seconds=self._config.approval_ttl_seconds),
                    decided_at=None,
                )
                try:
                    opened = self._approval_repository.open_claim_approval(record)
                except ApprovalConflictError as exc:
                    raise MCPError(
                        code=INVALID_PARAMS,
                        message="An approval for this claim is already in progress",
                        data={"code": str(MCPGuardErrorCode.APPROVAL_ALREADY_PENDING)},
                    ) from exc
                return self._approval_gate.build_input_required_result(
                    approval_id=opened.approval_id,
                    decision=decision,
                )

            if input_responses is not None:
                raise ApprovalResponseInvalidError(
                    MCPGuardErrorCode.APPROVAL_RESPONSE_INVALID,
                    "Unexpected inputResponses for claim not requiring approval",
                )

            if decision.outcome == PolicyDecisionOutcome.ALLOW:
                try:
                    return self._settle_and_build_allow_result(
                        principal=principal,
                        args=args,
                        step_status=step_status,
                        decision=decision,
                        eval_context=eval_context,
                        expected_settled_total_usd=prior_credits_usd,
                        observed_uptime_pct=observed_uptime_pct,
                        approval_id=None,
                        approver_id=None,
                        approval_verified=False,
                    )
                except StaleSettledTotalError:
                    continue

            payload = self._build_decision_payload(
                trace_id=args.trace_id,
                step_status=step_status,
                decision=decision,
                observed_uptime_pct=observed_uptime_pct,
                settlement=None,
            )
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(payload, sort_keys=True))],
                structured_content=payload,
                is_error=False,
            )

        raise CreditLedgerError(
            EngineErrorCode.LEDGER_SETTLEMENT_ERROR,
            "Settled total kept changing during settlement; no credit was issued",
            {
                "attempts": self.MAX_SETTLEMENT_ATTEMPTS,
                "cause_code": str(EngineErrorCode.LEDGER_STALE_TOTAL),
            },
        )

    def _handle_retried_approval_request(
        self,
        *,
        principal: AuthenticatedPrincipal,
        args: EvaluateSlaCreditArgs,
        args_sha256: str,
        account_id: str,
        incident_id: str,
        incident_verified: bool,
        outage_cause: str,
        account_status: str,
        service_tier: str,
        monthly_invoice_usd: Decimal,
        claim_age_days: int,
        observed_uptime_pct: Decimal | None,
        step_status: StepBudgetStatus,
        now_utc: datetime,
        approval_id: str,
    ) -> types.CallToolResult | types.InputRequiredResult:
        record = self._approval_repository.get(approval_id)
        if (
            record is None
            or record.tenant_id != principal.tenant_id
            or record.requester_subject != principal.subject
            or record.tool_name != self.TOOL_EVALUATE_SLA_CREDIT
            or not hmac.compare_digest(record.arguments_sha256, args_sha256)
            or record.account_id != account_id
            or record.incident_id != incident_id
            or record.billing_period != args.billing_period
        ):
            raise MCPError(
                code=INVALID_PARAMS,
                message="Invalid approval state",
                data={"code": str(MCPGuardErrorCode.APPROVAL_INVALID)},
            )

        if record.status == ApprovalStatus.CONSUMED:
            raise MCPError(
                code=INVALID_PARAMS,
                message="Approval has already been consumed",
                data={"code": str(MCPGuardErrorCode.APPROVAL_CONSUMED)},
            )

        if record.status == ApprovalStatus.EXPIRED or (
            record.status != ApprovalStatus.DECLINED and now_utc >= record.expires_at
        ):
            raise MCPError(
                code=INVALID_PARAMS,
                message="Approval has expired",
                data={"code": str(MCPGuardErrorCode.APPROVAL_EXPIRED)},
            )

        for _attempt in range(self.MAX_SETTLEMENT_ATTEMPTS):
            if self._credit_ledger.is_settled(account_id, incident_id, args.billing_period):
                return self._build_duplicate_claim_result(
                    trace_id=args.trace_id,
                    step_status=step_status,
                    observed_uptime_pct=observed_uptime_pct,
                )

            prior_credits_usd = self._credit_ledger.settled_total(account_id, args.billing_period)
            eval_context = self._build_eval_context(
                incident_verified=incident_verified,
                outage_cause=outage_cause,
                account_status=account_status,
                claim_age_days=claim_age_days,
                service_tier=service_tier,
                monthly_invoice_usd=monthly_invoice_usd,
                observed_uptime_pct=observed_uptime_pct,
                prior_credits_usd=prior_credits_usd,
            )
            decision = self._policy_store.evaluate_claim(
                policy_id=self._config.default_policy_id,
                context=eval_context,
                claimed_credit_usd=args.claimed_credit_usd,
            )

            if (
                not self._approval_gate.requires_approval(decision)
                or record.policy_id != decision.policy_id
                or record.policy_version != decision.policy_version
                or record.net_credit_usd != decision.net_credit_usd
            ):
                raise MCPError(
                    code=INVALID_PARAMS,
                    message="Approval state does not match current policy decision",
                    data={"code": str(MCPGuardErrorCode.APPROVAL_INVALID)},
                )

            if record.status == ApprovalStatus.PENDING:
                return self._approval_gate.build_input_required_result(
                    approval_id=record.approval_id,
                    decision=decision,
                )

            if record.status == ApprovalStatus.DECLINED:
                decline_reason = record.reason or "Human approver declined SLA credit issuance."
                payload = self._build_decision_payload(
                    trace_id=args.trace_id,
                    step_status=step_status,
                    decision=decision,
                    observed_uptime_pct=observed_uptime_pct,
                    settlement=None,
                    outcome_override=PolicyDecisionOutcome.DENY,
                    reason_override=decline_reason,
                    approver_id=record.approver_subject,
                    approval_verified=True,
                )
                return types.CallToolResult(
                    content=[
                        types.TextContent(type="text", text=json.dumps(payload, sort_keys=True))
                    ],
                    structured_content=payload,
                    is_error=False,
                )

            try:
                return self._consume_and_settle_approved(
                    principal=principal,
                    args=args,
                    step_status=step_status,
                    decision=decision,
                    eval_context=eval_context,
                    expected_settled_total_usd=prior_credits_usd,
                    observed_uptime_pct=observed_uptime_pct,
                    record=record,
                )
            except StaleSettledTotalError:
                continue

        raise CreditLedgerError(
            EngineErrorCode.LEDGER_SETTLEMENT_ERROR,
            "Settled total kept changing during settlement; no credit was issued",
            {
                "attempts": self.MAX_SETTLEMENT_ATTEMPTS,
                "cause_code": str(EngineErrorCode.LEDGER_STALE_TOTAL),
            },
        )

    def _consume_and_settle_approved(
        self,
        *,
        principal: AuthenticatedPrincipal,
        args: EvaluateSlaCreditArgs,
        step_status: StepBudgetStatus,
        decision: PolicyEvaluationDecision,
        eval_context: Mapping[str, object],
        expected_settled_total_usd: Decimal,
        observed_uptime_pct: Decimal | None,
        record: ApprovalRecord,
    ) -> types.CallToolResult:
        approve_reason = record.reason or "Human approver authorized SLA credit issuance."
        matched_rule_id, decision_code = self._resolve_audit_rule_and_code(decision)
        prospective_payload = self._format_decision_dict(
            trace_id=args.trace_id,
            step_status=step_status,
            decision=decision,
            observed_uptime_pct=observed_uptime_pct,
            executed=True,
            outcome_override=PolicyDecisionOutcome.ALLOW,
            reason_override=approve_reason,
            approver_id=record.approver_subject,
            approval_verified=True,
        )
        audit_entry = AuditLogEntry(
            scope_id=decision.policy_id,
            matched_rule_id=matched_rule_id,
            decision_code=decision_code,
            outcome=str(PolicyDecisionOutcome.ALLOW),
            gross_credit_usd=decision.gross_credit_usd,
            net_credit_usd=decision.net_credit_usd,
            requires_human_approval=decision.requires_human_approval,
            approval_verified=True,
            approver_id=record.approver_subject,
            evaluation_context=eval_context,
            decision_payload=prospective_payload,
        )
        try:
            consumed, settlement = self._approval_repository.consume_and_settle(
                record.approval_id,
                ledger=self._credit_ledger,
                account_id=args.account_id,
                incident_id=args.incident_id,
                billing_period=args.billing_period,
                net_credit_usd=decision.net_credit_usd,
                expected_settled_total_usd=expected_settled_total_usd,
                trace_id=args.trace_id,
                principal_subject=principal.subject,
                audit_entry=audit_entry,
            )
        except ApprovalConflictError as exc:
            if exc.current_status == ApprovalStatus.CONSUMED:
                raise MCPError(
                    code=INVALID_PARAMS,
                    message="Approval has already been consumed",
                    data={"code": str(MCPGuardErrorCode.APPROVAL_CONSUMED)},
                ) from exc
            if exc.current_status == ApprovalStatus.EXPIRED:
                raise MCPError(
                    code=INVALID_PARAMS,
                    message="Approval has expired",
                    data={"code": str(MCPGuardErrorCode.APPROVAL_EXPIRED)},
                ) from exc
            raise MCPError(
                code=INVALID_PARAMS,
                message="Approval state is not eligible for execution",
                data={"code": str(MCPGuardErrorCode.APPROVAL_INVALID)},
            ) from exc
        except DuplicateSettlementError:
            return self._build_duplicate_claim_result(
                trace_id=args.trace_id,
                step_status=step_status,
                observed_uptime_pct=observed_uptime_pct,
            )

        if not isinstance(settlement, SettlementResult) or not settlement.settlement_id:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_SETTLEMENT_ERROR,
                "CreditLedger.settle did not return a valid SettlementResult",
            )

        payload = self._build_decision_payload(
            trace_id=args.trace_id,
            step_status=step_status,
            decision=decision,
            observed_uptime_pct=observed_uptime_pct,
            settlement=settlement,
            outcome_override=PolicyDecisionOutcome.ALLOW,
            reason_override=approve_reason,
            approver_id=consumed.approver_subject,
            approval_verified=True,
        )
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(payload, sort_keys=True))],
            structured_content=payload,
            is_error=False,
        )

    def _resolve_audit_rule_and_code(
        self,
        decision: PolicyEvaluationDecision,
    ) -> tuple[str | None, str]:
        known_ids = self._policy_store.get_policy(decision.policy_id).known_rule_ids()
        if decision.matched_rule_id is not None and decision.matched_rule_id in known_ids:
            matched_rule_id: str | None = decision.matched_rule_id
        elif decision.matched_tier_id is not None and decision.matched_tier_id in known_ids:
            matched_rule_id = decision.matched_tier_id
        else:
            matched_rule_id = None
        decision_code = (
            decision.matched_rule_id or decision.matched_tier_id or str(decision.outcome)
        )
        return matched_rule_id, decision_code

    def _build_duplicate_claim_result(
        self,
        *,
        trace_id: str,
        step_status: StepBudgetStatus,
        observed_uptime_pct: Decimal | None,
    ) -> types.CallToolResult:
        policy = self._policy_store.get_policy(self._config.default_policy_id)
        duplicate_decision = PolicyEvaluationDecision(
            policy_id=policy.policy_id,
            policy_version=policy.version,
            outcome=PolicyDecisionOutcome.DENY,
            reason=self.DUPLICATE_CLAIM_REASON,
            matched_rule_id=self.DUPLICATE_CLAIM_RULE_ID,
        )
        payload = self._build_decision_payload(
            trace_id=trace_id,
            step_status=step_status,
            decision=duplicate_decision,
            observed_uptime_pct=observed_uptime_pct,
            settlement=None,
        )
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(payload, sort_keys=True))],
            structured_content=payload,
            is_error=False,
        )

    def _settle_and_build_allow_result(
        self,
        *,
        principal: AuthenticatedPrincipal,
        args: EvaluateSlaCreditArgs,
        step_status: StepBudgetStatus,
        decision: PolicyEvaluationDecision,
        eval_context: Mapping[str, object],
        expected_settled_total_usd: Decimal,
        observed_uptime_pct: Decimal | None,
        approval_id: str | None,
        approver_id: str | None,
        approval_verified: bool,
        reason_override: str | None = None,
    ) -> types.CallToolResult:
        matched_rule_id, decision_code = self._resolve_audit_rule_and_code(decision)
        prospective_payload = self._format_decision_dict(
            trace_id=args.trace_id,
            step_status=step_status,
            decision=decision,
            observed_uptime_pct=observed_uptime_pct,
            executed=True,
            outcome_override=PolicyDecisionOutcome.ALLOW,
            reason_override=reason_override,
            approver_id=approver_id,
            approval_verified=approval_verified,
        )
        audit_entry = AuditLogEntry(
            scope_id=decision.policy_id,
            matched_rule_id=matched_rule_id,
            decision_code=decision_code,
            outcome=str(PolicyDecisionOutcome.ALLOW),
            gross_credit_usd=decision.gross_credit_usd,
            net_credit_usd=decision.net_credit_usd,
            requires_human_approval=decision.requires_human_approval,
            approval_verified=approval_verified,
            approver_id=approver_id,
            evaluation_context=eval_context,
            decision_payload=prospective_payload,
        )
        try:
            settlement = self._credit_ledger.settle(
                account_id=args.account_id,
                incident_id=args.incident_id,
                billing_period=args.billing_period,
                net_credit_usd=decision.net_credit_usd,
                expected_settled_total_usd=expected_settled_total_usd,
                trace_id=args.trace_id,
                principal_subject=principal.subject,
                approval_id=approval_id,
                audit_entry=audit_entry,
            )
        except DuplicateSettlementError:
            return self._build_duplicate_claim_result(
                trace_id=args.trace_id,
                step_status=step_status,
                observed_uptime_pct=observed_uptime_pct,
            )

        if not isinstance(settlement, SettlementResult) or not settlement.settlement_id:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_SETTLEMENT_ERROR,
                "CreditLedger.settle did not return a valid SettlementResult",
            )

        payload = self._build_decision_payload(
            trace_id=args.trace_id,
            step_status=step_status,
            decision=decision,
            observed_uptime_pct=observed_uptime_pct,
            settlement=settlement,
            outcome_override=PolicyDecisionOutcome.ALLOW,
            reason_override=reason_override,
            approver_id=approver_id,
            approval_verified=approval_verified,
        )
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(payload, sort_keys=True))],
            structured_content=payload,
            is_error=False,
        )

    def _execute_verify_sla_calculation(
        self,
        *,
        trace_id: str,
        step_status: StepBudgetStatus,
        arguments: Mapping[str, object],
    ) -> types.CallToolResult:
        _ = current_principal()
        observed_uptime = self._resolve_observed_uptime(arguments)
        if observed_uptime is None:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                "observed_uptime_pct or (total_minutes and downtime_minutes) is required",
            )

        for required_key in (
            "monthly_invoice_usd",
            "committed_sla_pct",
            "tier_credit_rate_pct",
            "max_monthly_cap_pct",
        ):
            if required_key not in arguments:
                raise NumericVerificationError(
                    EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                    f"Missing required field '{required_key}'",
                    {"field": required_key},
                )

        prior_credits = (
            self._verifier.parse_strict_decimal(
                arguments["prior_credits_applied_usd"],
                "prior_credits_applied_usd",
            )
            if "prior_credits_applied_usd" in arguments
            else self._verifier.ZERO_USD
        )
        threshold = (
            self._verifier.parse_strict_decimal(
                arguments["approval_threshold_usd"],
                "approval_threshold_usd",
            )
            if "approval_threshold_usd" in arguments
            else self._config.approval_threshold_usd
        )

        credit_input = SLACreditInput(
            monthly_invoice_usd=self._verifier.parse_strict_decimal(
                arguments["monthly_invoice_usd"],
                "monthly_invoice_usd",
            ),
            observed_uptime_pct=observed_uptime,
            committed_sla_pct=self._verifier.parse_strict_decimal(
                arguments["committed_sla_pct"],
                "committed_sla_pct",
            ),
            tier_credit_rate_pct=self._verifier.parse_strict_decimal(
                arguments["tier_credit_rate_pct"],
                "tier_credit_rate_pct",
            ),
            max_monthly_cap_pct=self._verifier.parse_strict_decimal(
                arguments["max_monthly_cap_pct"],
                "max_monthly_cap_pct",
            ),
            prior_credits_applied_usd=prior_credits,
            approval_threshold_usd=threshold,
        )
        credit_result = self._verifier.compute_sla_credit(credit_input)

        claimed_verified: str | None = None
        if "claimed_credit_usd" in arguments and arguments["claimed_credit_usd"] is not None:
            tolerance = arguments.get("tolerance_usd", "0.00")
            verified_amt = self._verifier.verify_claimed_amount(
                arguments["claimed_credit_usd"],  # type: ignore[arg-type]
                credit_result.net_credit_usd,
                tolerance,  # type: ignore[arg-type]
            )
            claimed_verified = str(verified_amt)

        payload: dict[str, object] = {
            "trace_id": trace_id,
            "observed_uptime_pct": str(observed_uptime),
            "sla_breached": credit_result.sla_breached,
            "gross_credit_usd": str(credit_result.gross_credit_usd),
            "net_credit_usd": str(credit_result.net_credit_usd),
            "max_monthly_cap_usd": str(credit_result.max_monthly_cap_usd),
            "remaining_cap_usd": str(credit_result.remaining_cap_usd),
            "capped": credit_result.capped,
            "requires_human_approval": credit_result.requires_human_approval,
            "claimed_credit_verified_usd": claimed_verified,
            "step_budget": {
                "current_step": step_status.current_step,
                "max_steps": step_status.max_steps,
                "remaining_steps": step_status.remaining_steps,
            },
        }
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(payload, sort_keys=True))],
            structured_content=payload,
            is_error=False,
        )

    @classmethod
    def _build_decision_payload(
        cls,
        *,
        trace_id: str,
        step_status: StepBudgetStatus,
        decision: PolicyEvaluationDecision,
        observed_uptime_pct: Decimal | None,
        settlement: SettlementResult | None,
        outcome_override: PolicyDecisionOutcome | None = None,
        reason_override: str | None = None,
        approver_id: str | None = None,
        approval_verified: bool = False,
    ) -> dict[str, object]:
        executed = isinstance(settlement, SettlementResult) and bool(settlement.settlement_id)
        return cls._format_decision_dict(
            trace_id=trace_id,
            step_status=step_status,
            decision=decision,
            observed_uptime_pct=observed_uptime_pct,
            executed=executed,
            outcome_override=outcome_override,
            reason_override=reason_override,
            approver_id=approver_id,
            approval_verified=approval_verified,
        )

    @staticmethod
    def _format_decision_dict(
        *,
        trace_id: str,
        step_status: StepBudgetStatus,
        decision: PolicyEvaluationDecision,
        observed_uptime_pct: Decimal | None,
        executed: bool,
        outcome_override: PolicyDecisionOutcome | None = None,
        reason_override: str | None = None,
        approver_id: str | None = None,
        approval_verified: bool = False,
    ) -> dict[str, object]:
        outcome = outcome_override if outcome_override is not None else decision.outcome
        payload: dict[str, object] = {
            "trace_id": trace_id,
            "policy_id": decision.policy_id,
            "policy_version": decision.policy_version,
            "outcome": str(outcome),
            "executed": executed,
            "reason": reason_override if reason_override is not None else decision.reason,
            "matched_rule_id": decision.matched_rule_id,
            "matched_tier_id": decision.matched_tier_id,
            "sla_breached": decision.sla_breached,
            "observed_uptime_pct": (
                str(observed_uptime_pct) if observed_uptime_pct is not None else None
            ),
            "gross_credit_usd": str(decision.gross_credit_usd),
            "net_credit_usd": str(decision.net_credit_usd),
            "max_monthly_cap_usd": str(decision.max_monthly_cap_usd),
            "remaining_cap_usd": str(decision.remaining_cap_usd),
            "capped": decision.capped,
            "requires_human_approval": decision.requires_human_approval,
            "approval_verified": approval_verified,
            "step_budget": {
                "current_step": step_status.current_step,
                "max_steps": step_status.max_steps,
                "remaining_steps": step_status.remaining_steps,
            },
        }
        if approver_id is not None:
            payload["approver_id"] = approver_id
        return payload


def create_app(
    config: MCPServerConfig | None = None,
    *,
    token_verifier: TokenVerifier | None = None,
    policy_store: PolicyStore | None = None,
    facts_provider: FactsProvider | None = None,
    credit_ledger: CreditLedger | None = None,
    approval_repository: ApprovalRepository | None = None,
    now_fn: Callable[[], datetime] | None = None,
    step_limiter: StepLimiter | None = None,
    approval_gate: ApprovalGate | None = None,
    verifier: GroundedNumericVerifier | None = None,
) -> FastAPI:
    """Create the stateless MCP 2026-07-28 FastAPI Streamable HTTP application."""
    resolved_config = config if config is not None else MCPServerConfig.from_env()
    resolved_verifier = (
        token_verifier if token_verifier is not None else JWTAccessTokenVerifier(resolved_config)
    )
    guard = GuardMCPServer(
        resolved_config,
        policy_store=policy_store,
        facts_provider=facts_provider,
        credit_ledger=credit_ledger,
        approval_repository=approval_repository,
        now_fn=now_fn,
        step_limiter=step_limiter,
        approval_gate=approval_gate,
        verifier=verifier,
    )
    mcp_http_app = guard.mcp_server.streamable_http_app(
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
        max_request_body_size=resolved_config.max_request_body_bytes,
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(resolved_config.oauth_issuer),
            resource_server_url=AnyHttpUrl(resolved_config.resource_server_url),
            required_scopes=list(resolved_config.required_scopes),
            validate_token_resource=True,
        ),
        token_verifier=resolved_verifier,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(resolved_config.allowed_hosts),
            allowed_origins=list(resolved_config.allowed_origins),
        ),
    )
    mcp_http_app.router.redirect_slashes = False

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with guard.mcp_server.session_manager.run():
            yield

    app = FastAPI(
        title=resolved_config.server_name,
        version=resolved_config.server_version,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.router.redirect_slashes = False

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {
            "status": "ok",
            "protocol_version": resolved_config.SUPPORTED_PROTOCOL_VERSION,
        }

    @app.post("/approvals/{approval_id}/decision")
    async def decide_approval(approval_id: str, request: Request) -> JSONResponse:
        auth_header = request.headers.get("authorization")
        token: str | None = None
        if auth_header is not None:
            parts = auth_header.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
                token = parts[1].strip()

        access_token = await resolved_verifier.verify_token(token) if token is not None else None
        approver_subject = access_token.subject if access_token is not None else None
        approver_tenant_id = (
            (access_token.claims or {}).get("tenant_id") if access_token is not None else None
        )
        if (
            access_token is None
            or not isinstance(approver_subject, str)
            or not approver_subject.strip()
            or not isinstance(approver_tenant_id, str)
            or not approver_tenant_id.strip()
        ):
            return JSONResponse(
                status_code=401,
                content={"detail": "Authentication required"},
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )

        if resolved_config.approver_scope not in access_token.scopes:
            return JSONResponse(
                status_code=403,
                content={"detail": "Insufficient scope for approval decision"},
            )

        body_bytes = await request.body()
        try:
            decoded_body = json.loads(body_bytes.decode("utf-8"))
            decision_req = ApprovalDecisionRequest.model_validate(decoded_body)
        except UnicodeDecodeError, json.JSONDecodeError, ValidationError:
            return JSONResponse(
                status_code=422,
                content={"detail": "Invalid approval decision payload"},
            )

        record = guard.approval_repository.get(approval_id)
        if record is None:
            return JSONResponse(
                status_code=404,
                content={"detail": "Approval not found"},
            )

        if record.tenant_id != approver_tenant_id or record.requester_subject == approver_subject:
            return JSONResponse(
                status_code=403,
                content={"detail": "Forbidden approval decision"},
            )

        try:
            updated = guard.approval_repository.decide(
                record.approval_id,
                approver_subject=approver_subject,
                approved=decision_req.approved,
                reason=decision_req.reason,
            )
        except ApprovalConflictError:
            return JSONResponse(
                status_code=409,
                content={"detail": "Approval is no longer pending"},
            )

        return JSONResponse(
            status_code=200,
            content={
                "approval_id": updated.approval_id,
                "status": str(updated.status),
            },
        )

    app.mount("/", mcp_http_app)
    app.add_middleware(ProtocolFirewallMiddleware, config=resolved_config)
    app.state.guard = guard
    return app
