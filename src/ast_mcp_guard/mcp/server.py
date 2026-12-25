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
from fastapi import FastAPI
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
)
from ast_mcp_guard.engine.numeric_verifier import GroundedNumericVerifier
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
from ast_mcp_guard.mcp.approval_routes import ApprovalRoutes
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
    DUPLICATE_CLAIM_RULE_ID: ClassVar[str] = "duplicate_claim"
    DUPLICATE_CLAIM_REASON: ClassVar[str] = (
        "SLA credit already settled for this incident and billing period."
    )
    DECLINED_CLAIM_RULE_ID: ClassVar[str] = "approval_declined"
    DECLINED_CLAIM_REASON: ClassVar[str] = "A human approver has already declined this SLA credit."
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
        """Return the per-principal, per-trace step limiter."""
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
                    "ROUND_HALF_UP Decimal math, and out-of-band human approval (SEP-2322) for "
                    "credits above 500.00 USD."
                ),
                input_schema=EvaluateSlaCreditArgs.model_json_schema(),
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
        if tool_name != self.TOOL_EVALUATE_SLA_CREDIT:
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
            step_status = self._step_limiter.record_step(principal, trace_id)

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
        # trace_id only groups calls for the step budget; it is not part of what is approved.
        args_payload = args.model_dump(exclude_none=True, exclude={"trace_id"})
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
                if opened.status == ApprovalStatus.DECLINED:
                    return self._build_declined_claim_result(
                        trace_id=args.trace_id,
                        step_status=step_status,
                        decision=decision,
                        observed_uptime_pct=observed_uptime_pct,
                    )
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

    def _build_declined_claim_result(
        self,
        *,
        trace_id: str,
        step_status: StepBudgetStatus,
        decision: PolicyEvaluationDecision,
        observed_uptime_pct: Decimal | None,
    ) -> types.CallToolResult:
        """Deny without approver identity or reason: the caller may not be the requester."""
        payload = self._build_decision_payload(
            trace_id=trace_id,
            step_status=step_status,
            decision=decision.model_copy(update={"matched_rule_id": self.DECLINED_CLAIM_RULE_ID}),
            observed_uptime_pct=observed_uptime_pct,
            settlement=None,
            outcome_override=PolicyDecisionOutcome.DENY,
            reason_override=self.DECLINED_CLAIM_REASON,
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
    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(resolved_config.allowed_hosts),
        allowed_origins=list(resolved_config.allowed_origins),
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
        transport_security=transport_security,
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

    app.include_router(
        ApprovalRoutes(
            approver_scope=resolved_config.approver_scope,
            token_verifier=resolved_verifier,
            approval_repository=guard.approval_repository,
            transport_security=transport_security,
            now_fn=now_fn,
        ).build_router()
    )
    app.mount("/", mcp_http_app)
    app.add_middleware(ProtocolFirewallMiddleware, config=resolved_config)
    app.state.guard = guard
    return app
