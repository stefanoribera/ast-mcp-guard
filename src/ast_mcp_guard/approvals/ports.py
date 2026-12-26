"""Port interface for persistent out-of-band human approval storage."""

from decimal import Decimal
from typing import Protocol

from ast_mcp_guard.approvals.models import ApprovalRecord
from ast_mcp_guard.ledger.ports import AuditLogEntry, CreditLedger, SettlementResult


class ApprovalRepository(Protocol):
    """Atomic lifecycle repository for out-of-band human approvals."""

    def create(self, record: ApprovalRecord) -> ApprovalRecord:
        """Persist a new pending ApprovalRecord and return the stored record.

        Raises ApprovalConflictError if the claim already has a live approval.
        """
        ...

    def open_claim_approval(self, record: ApprovalRecord) -> ApprovalRecord:
        """Atomically open the single live approval for the claim of record.

        A live approval is pending or approved and not past expires_at; at most one exists
        per (account_id, incident_id, billing_period). Live approvals past expires_at are
        first moved to expired. An identical live approval is returned unchanged, a differing
        one raises ApprovalConflictError.

        Without a live approval, a decline is final for the same decision: if the claim has a
        declined approval with the same policy_id, policy_version, and net_credit_usd, that
        declined record is returned, whoever requested it, and nothing is persisted. Callers
        must check the returned status. Otherwise record is persisted and returned.

        The repository may restamp created_at and expires_at with its own clock; the TTL
        (expires_at - created_at) of record is preserved.
        """
        ...

    def get(self, approval_id: str) -> ApprovalRecord | None:
        """Return the ApprovalRecord for approval_id, or None if not found."""
        ...

    def decide(
        self,
        approval_id: str,
        *,
        ledger: CreditLedger,
        approver_subject: str,
        approved: bool,
        reason: str | None = None,
    ) -> ApprovalRecord:
        """Transition a non-expired pending approval to approved or declined.

        The decision and its audit row, written through ledger, are stored in one unit of work:
        if the audit row cannot be written, the approval stays pending and the error is raised.
        """
        ...

    def consume(self, approval_id: str) -> ApprovalRecord:
        """Atomically transition an approved non-expired approval to consumed."""
        ...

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
        """Atomically consume the approval and settle the credit ledger in one unit of work.

        The approval stays approved if the ledger raises DuplicateSettlementError or
        StaleSettledTotalError.
        """
        ...
