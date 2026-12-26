"""Thread-safe in-memory ApprovalRepository for zero-DB operation and tests."""

import threading
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
from uuid import UUID

from ast_mcp_guard.approvals.models import (
    ApprovalConflictError,
    ApprovalRecord,
    ApprovalStatus,
    ApprovalValidator,
)
from ast_mcp_guard.engine.errors import ApprovalRepositoryError, EngineErrorCode
from ast_mcp_guard.ledger.ports import AuditLogEntry, CreditLedger, SettlementResult


class InMemoryApprovalRepository:
    """In-memory ApprovalRepository enforcing atomic transitions under a lock."""

    def __init__(self, *, now_fn: Callable[[], datetime] | None = None) -> None:
        """Initialize an empty thread-safe in-memory approval repository."""
        self._now_fn: Callable[[], datetime] = (
            now_fn if now_fn is not None else lambda: datetime.now(UTC)
        )
        self._lock = threading.Lock()
        self._records: dict[str, ApprovalRecord] = {}

    def _live_claim_approval_locked(self, record: ApprovalRecord) -> ApprovalRecord | None:
        claim = (record.account_id, record.incident_id, record.billing_period)
        now_utc = self._now_fn().astimezone(UTC)
        live: ApprovalRecord | None = None
        for approval_id, existing in list(self._records.items()):
            if (existing.account_id, existing.incident_id, existing.billing_period) != claim:
                continue
            if existing.status not in ApprovalValidator.LIVE_STATUSES:
                continue
            if now_utc >= existing.expires_at:
                self._records[approval_id] = replace(existing, status=ApprovalStatus.EXPIRED)
                continue
            live = existing
        return live

    def _insert_locked(self, validated: ApprovalRecord) -> ApprovalRecord:
        if validated.approval_id in self._records:
            raise ApprovalConflictError(
                validated.approval_id,
                "Approval ID already exists",
                current_status=self._records[validated.approval_id].status,
            )
        self._records[validated.approval_id] = validated
        return validated

    def create(self, record: ApprovalRecord) -> ApprovalRecord:
        """Persist a new pending approval record unless the claim has a live approval."""
        validated = ApprovalValidator.validate_new_record(record)
        with self._lock:
            live = self._live_claim_approval_locked(validated)
            if live is not None:
                raise ApprovalConflictError(
                    validated.approval_id,
                    "A live approval already exists for this claim",
                    current_status=live.status,
                )
            return self._insert_locked(validated)

    def open_claim_approval(self, record: ApprovalRecord) -> ApprovalRecord:
        """Return the identical live or declined approval of the claim, or persist record."""
        validated = ApprovalValidator.validate_new_record(record)
        with self._lock:
            live = self._live_claim_approval_locked(validated)
            if live is None:
                for existing in self._records.values():
                    if ApprovalValidator.is_declined_decision(existing, validated):
                        return existing
                return self._insert_locked(validated)
            if ApprovalValidator.is_same_claim_request(live, validated):
                return live
            raise ApprovalConflictError(
                validated.approval_id,
                "A different live approval already exists for this claim",
                current_status=live.status,
            )

    def get(self, approval_id: str) -> ApprovalRecord | None:
        """Fetch an approval record by UUID string, returning None for unknown or invalid IDs."""
        if not isinstance(approval_id, str) or not approval_id.strip():
            return None
        try:
            canonical_id = str(UUID(approval_id.strip()))
        except ValueError:
            return None
        with self._lock:
            return self._records.get(canonical_id)

    def decide(
        self,
        approval_id: str,
        *,
        ledger: CreditLedger,
        approver_subject: str,
        approved: bool,
        reason: str | None = None,
    ) -> ApprovalRecord:
        """Transition a pending, non-expired approval and record its audit row under the lock."""
        canonical_id = ApprovalValidator.require_uuid_str(approval_id, "approval_id")
        approver = ApprovalValidator.require_non_empty_str(approver_subject, "approver_subject")
        if not isinstance(approved, bool):
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                "approved must be a boolean",
            )
        normalized_reason = ApprovalValidator.validate_optional_str(reason, "reason")

        with self._lock:
            record = self._records.get(canonical_id)
            if record is None:
                raise ApprovalConflictError(
                    canonical_id,
                    "Approval not found",
                    current_status=None,
                )
            if record.requester_subject == approver:
                raise ApprovalConflictError(
                    canonical_id,
                    "Requester cannot approve own request",
                    current_status=record.status,
                )
            if record.status != ApprovalStatus.PENDING:
                raise ApprovalConflictError(
                    canonical_id,
                    f"Approval is already {record.status}",
                    current_status=record.status,
                )
            now_utc = self._now_fn().astimezone(UTC)
            if now_utc >= record.expires_at:
                expired = replace(record, status=ApprovalStatus.EXPIRED)
                self._records[canonical_id] = expired
                raise ApprovalConflictError(
                    canonical_id,
                    "Approval has expired",
                    current_status=ApprovalStatus.EXPIRED,
                )

            next_status = ApprovalStatus.APPROVED if approved else ApprovalStatus.DECLINED
            updated = replace(
                record,
                status=next_status,
                approver_subject=approver,
                reason=normalized_reason,
                decided_at=now_utc,
            )
            ledger.record_audit(ApprovalValidator.decision_audit_entry(updated))
            self._records[canonical_id] = updated
            return updated

    def _prepare_consume_locked(self, canonical_id: str) -> ApprovalRecord:
        record = self._records.get(canonical_id)
        if record is None:
            raise ApprovalConflictError(
                canonical_id,
                "Approval not found",
                current_status=None,
            )
        if record.status == ApprovalStatus.CONSUMED:
            raise ApprovalConflictError(
                canonical_id,
                "Approval has already been consumed",
                current_status=ApprovalStatus.CONSUMED,
            )
        now_utc = self._now_fn().astimezone(UTC)
        if record.status == ApprovalStatus.EXPIRED or now_utc >= record.expires_at:
            if record.status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
                self._records[canonical_id] = replace(record, status=ApprovalStatus.EXPIRED)
            raise ApprovalConflictError(
                canonical_id,
                "Approval has expired",
                current_status=ApprovalStatus.EXPIRED,
            )
        if record.status != ApprovalStatus.APPROVED:
            raise ApprovalConflictError(
                canonical_id,
                f"Approval cannot be consumed from status {record.status}",
                current_status=record.status,
            )
        return replace(record, status=ApprovalStatus.CONSUMED)

    def consume(self, approval_id: str) -> ApprovalRecord:
        """Atomically transition an approved, non-expired approval to consumed."""
        canonical_id = ApprovalValidator.require_uuid_str(approval_id, "approval_id")
        with self._lock:
            consumed = self._prepare_consume_locked(canonical_id)
            self._records[canonical_id] = consumed
            return consumed

    def consume_and_settle(
        self,
        approval_id: str,
        *,
        ledger: CreditLedger,
        account_id: str,
        incident_id: str,
        billing_period: str,
        net_credit_usd: Decimal,
        expected_settled_total_usd: Decimal,
        trace_id: str,
        tenant_id: str,
        principal_subject: str,
        audit_entry: AuditLogEntry | None = None,
    ) -> tuple[ApprovalRecord, SettlementResult]:
        """Atomically consume the approval and settle the credit ledger under the repo lock."""
        canonical_id = ApprovalValidator.require_uuid_str(approval_id, "approval_id")
        with self._lock:
            consumed = self._prepare_consume_locked(canonical_id)
            settlement = ledger.settle(
                account_id=account_id,
                incident_id=incident_id,
                billing_period=billing_period,
                net_credit_usd=net_credit_usd,
                expected_settled_total_usd=expected_settled_total_usd,
                trace_id=trace_id,
                tenant_id=tenant_id,
                principal_subject=principal_subject,
                approval_id=consumed.approval_id,
                audit_entry=audit_entry,
            )
            self._records[canonical_id] = consumed
            return consumed, settlement
