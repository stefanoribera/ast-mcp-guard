"""Authenticated approver HTTP routes for viewing and deciding human approvals."""

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import ClassVar

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from mcp.server.auth.provider import TokenVerifier
from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from pydantic import ValidationError

from ast_mcp_guard.approvals import (
    ApprovalConflictError,
    ApprovalDecisionRequest,
    ApprovalRecord,
    ApprovalRepository,
    ApprovalStatus,
    ApprovalValidator,
)
from ast_mcp_guard.engine.errors import GuardEngineError
from ast_mcp_guard.ledger import CreditLedger
from ast_mcp_guard.mcp.auth import AuthenticatedPrincipal


class ApprovalRoutes:
    """Approver endpoints guarded by Host/Origin allowlists, bearer token, and scope."""

    MAX_DECISION_BODY_BYTES: ClassVar[int] = 4096

    def __init__(
        self,
        *,
        approver_scope: str,
        token_verifier: TokenVerifier,
        approval_repository: ApprovalRepository,
        credit_ledger: CreditLedger,
        transport_security: TransportSecuritySettings,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        """Bind the routes to the token verifier, stores, and transport allowlists."""
        self._approver_scope = approver_scope
        self._token_verifier = token_verifier
        self._approval_repository = approval_repository
        self._credit_ledger = credit_ledger
        self._transport_security = TransportSecurityMiddleware(transport_security)
        self._now_fn: Callable[[], datetime] = (
            now_fn if now_fn is not None else lambda: datetime.now(UTC)
        )

    def build_router(self) -> APIRouter:
        """Return a router exposing the approval view and decision endpoints."""
        router = APIRouter()
        router.add_api_route("/approvals/{approval_id}", self.view_approval, methods=["GET"])
        router.add_api_route(
            "/approvals/{approval_id}/decision", self.decide_approval, methods=["POST"]
        )
        return router

    async def view_approval(self, approval_id: str, request: Request) -> Response:
        """Return the immutable content and current state of one approval of the tenant."""
        approver = await self._admit_approver(request)
        if isinstance(approver, Response):
            return approver

        headers = {"Cache-Control": "no-store"}
        record = self._approval_repository.get(approval_id)
        if record is None or record.tenant_id != approver.tenant_id:
            return self._not_found(headers)
        return JSONResponse(status_code=200, content=self._render_record(record), headers=headers)

    async def decide_approval(self, approval_id: str, request: Request) -> Response:
        """Record the approver's decision on one pending approval, together with its audit row."""
        approver = await self._admit_approver(request)
        if isinstance(approver, Response):
            return approver

        body_bytes = await self._read_bounded_body(request)
        if body_bytes is None:
            return JSONResponse(
                status_code=413,
                content={"detail": "Approval decision payload too large"},
            )
        try:
            decoded_body = json.loads(body_bytes.decode("utf-8"))
            decision_req = ApprovalDecisionRequest.model_validate(decoded_body)
        except UnicodeDecodeError, json.JSONDecodeError, ValidationError:
            return JSONResponse(
                status_code=422,
                content={"detail": "Invalid approval decision payload"},
            )

        record = self._approval_repository.get(approval_id)
        if record is None:
            return self._not_found()

        if record.tenant_id != approver.tenant_id or record.requester_subject == approver.subject:
            return JSONResponse(
                status_code=403,
                content={"detail": "Forbidden approval decision"},
            )

        try:
            updated = self._approval_repository.decide(
                record.approval_id,
                ledger=self._credit_ledger,
                approver_subject=approver.subject,
                approved=decision_req.approved,
                reason=decision_req.reason,
            )
        except ApprovalConflictError:
            return JSONResponse(
                status_code=409,
                content={"detail": "Approval is no longer pending"},
            )
        except GuardEngineError:
            return JSONResponse(
                status_code=503,
                content={"detail": "Approval decision could not be recorded"},
            )

        return JSONResponse(
            status_code=200,
            content={
                "approval_id": updated.approval_id,
                "status": str(updated.status),
            },
        )

    async def _admit_approver(self, request: Request) -> AuthenticatedPrincipal | Response:
        """Check Host and Origin, then the bearer token, its tenant, and the approver scope."""
        rejection = await self._transport_security.validate_request(request)
        if rejection is not None:
            return rejection

        auth_header = request.headers.get("authorization")
        token: str | None = None
        if auth_header is not None:
            parts = auth_header.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
                token = parts[1].strip()

        access_token = await self._token_verifier.verify_token(token) if token is not None else None
        subject = access_token.subject if access_token is not None else None
        tenant_id = (
            (access_token.claims or {}).get("tenant_id") if access_token is not None else None
        )
        if (
            access_token is None
            or not isinstance(subject, str)
            or not subject.strip()
            or not isinstance(tenant_id, str)
            or not tenant_id.strip()
        ):
            return JSONResponse(
                status_code=401,
                content={"detail": "Authentication required"},
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )

        if self._approver_scope not in access_token.scopes:
            return JSONResponse(
                status_code=403,
                content={"detail": "Insufficient scope for approval decision"},
            )
        return AuthenticatedPrincipal(
            subject=subject,
            client_id=access_token.client_id,
            tenant_id=tenant_id,
            scopes=tuple(access_token.scopes),
        )

    async def _read_bounded_body(self, request: Request) -> bytes | None:
        """Return the body, or None once its declared or received size exceeds the cap."""
        declared = request.headers.get("content-length")
        if declared is not None:
            try:
                declared_bytes = int(declared)
            except ValueError:
                return None
            if declared_bytes > self.MAX_DECISION_BODY_BYTES:
                return None

        received = bytearray()
        async for chunk in request.stream():
            if len(received) + len(chunk) > self.MAX_DECISION_BODY_BYTES:
                return None
            received.extend(chunk)
        return bytes(received)

    @staticmethod
    def _not_found(headers: dict[str, str] | None = None) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={"detail": "Approval not found"},
            headers=headers,
        )

    def _render_record(self, record: ApprovalRecord) -> dict[str, str | None]:
        status = record.status
        if (
            status in ApprovalValidator.LIVE_STATUSES
            and self._now_fn().astimezone(UTC) >= record.expires_at
        ):
            status = ApprovalStatus.EXPIRED
        return {
            "approval_id": record.approval_id,
            "status": str(status),
            "account_id": record.account_id,
            "incident_id": record.incident_id,
            "billing_period": record.billing_period,
            "net_credit_usd": str(record.net_credit_usd),
            "policy_id": record.policy_id,
            "policy_version": record.policy_version,
            "requester_subject": record.requester_subject,
            "requester_client_id": record.requester_client_id,
            "created_at": self._format_utc(record.created_at),
            "expires_at": self._format_utc(record.expires_at),
            "decided_at": (
                self._format_utc(record.decided_at) if record.decided_at is not None else None
            ),
            "approver_subject": record.approver_subject,
            "reason": record.reason,
        }

    @staticmethod
    def _format_utc(moment: datetime) -> str:
        return moment.astimezone(UTC).isoformat()
