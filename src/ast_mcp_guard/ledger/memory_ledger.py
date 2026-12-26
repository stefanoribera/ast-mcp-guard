"""Thread-safe in-memory CreditLedger for zero-DB operation and deterministic tests."""

import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from decimal import Decimal

from ast_mcp_guard.engine.numeric_verifier import GroundedNumericVerifier
from ast_mcp_guard.ledger.ports import (
    AuditLogEntry,
    DuplicateSettlementError,
    LedgerValidator,
    NormalizedAuditData,
    RecordedAuditRow,
    SettlementResult,
    StaleSettledTotalError,
)


class InMemoryCreditLedger:
    """In-memory CreditLedger enforcing atomic settlement + audit logging under a lock.

    It records the same audit rows as the PostgreSQL ledger, but without a hash chain: the rows
    live and die with the process, so there is nothing to verify later.
    """

    def __init__(
        self,
        *,
        default_scope_id: str = "finops_sla_v1",
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        """Initialize an empty thread-safe in-memory settlement and audit ledger."""
        self._default_scope_id = LedgerValidator.require_non_empty_str(
            default_scope_id,
            "default_scope_id",
        )
        self._now_fn: Callable[[], datetime] = (
            now_fn if now_fn is not None else lambda: datetime.now(UTC)
        )
        self._lock = threading.Lock()
        self._settlements: dict[tuple[str, str, str], SettlementResult] = {}
        self._audit_log: list[RecordedAuditRow] = []

    def is_settled(self, account_id: str, incident_id: str, billing_period: str) -> bool:
        """Return True if (account_id, incident_id, billing_period) has already settled."""
        acct = LedgerValidator.require_non_empty_str(account_id, "account_id")
        inc = LedgerValidator.require_non_empty_str(incident_id, "incident_id")
        period = LedgerValidator.require_non_empty_str(billing_period, "billing_period")
        with self._lock:
            return (acct, inc, period) in self._settlements

    def settled_total(self, account_id: str, billing_period: str) -> Decimal:
        """Return cumulative settled USD credits for (account_id, billing_period)."""
        acct = LedgerValidator.require_non_empty_str(account_id, "account_id")
        period = LedgerValidator.require_non_empty_str(billing_period, "billing_period")
        with self._lock:
            return self._settled_total_locked(acct, period)

    def _settled_total_locked(self, acct: str, period: str) -> Decimal:
        total = sum(
            (
                item.net_credit_usd
                for (item_acct, _inc, item_period), item in self._settlements.items()
                if item_acct == acct and item_period == period
            ),
            start=LedgerValidator.ZERO_USD,
        )
        return GroundedNumericVerifier.quantize_usd(total)

    def settle(
        self,
        *,
        account_id: str,
        incident_id: str,
        billing_period: str,
        net_credit_usd: Decimal,
        expected_settled_total_usd: Decimal,
        trace_id: str,
        tenant_id: str,
        principal_subject: str,
        approval_id: str | None = None,
        audit_entry: AuditLogEntry | None = None,
    ) -> SettlementResult:
        """Atomically record settlement and audit row, or raise without writing anything.

        Raises DuplicateSettlementError if the claim is already settled, otherwise
        StaleSettledTotalError if the settled total differs from expected_settled_total_usd.
        """
        acct = LedgerValidator.require_non_empty_str(account_id, "account_id")
        inc = LedgerValidator.require_non_empty_str(incident_id, "incident_id")
        period = LedgerValidator.require_non_empty_str(billing_period, "billing_period")
        trace = LedgerValidator.require_non_empty_str(trace_id, "trace_id")
        tenant = LedgerValidator.require_non_empty_str(tenant_id, "tenant_id")
        subject = LedgerValidator.require_non_empty_str(principal_subject, "principal_subject")
        approval = LedgerValidator.validate_optional_str(approval_id, "approval_id")
        quantized_net = LedgerValidator.validate_settlement_amount(
            net_credit_usd,
            "net_credit_usd",
        )
        expected_total = LedgerValidator.validate_usd_amount(
            expected_settled_total_usd,
            "expected_settled_total_usd",
        )
        normalized_audit = LedgerValidator.normalize_settlement_audit(
            audit_entry,
            default_scope_id=self._default_scope_id,
            tenant_id=tenant,
            account_id=acct,
            incident_id=inc,
            billing_period=period,
            quantized_net_usd=quantized_net,
            trace_id=trace,
            principal_subject=subject,
            approval_id=approval,
        )

        key = (acct, inc, period)
        with self._lock:
            if key in self._settlements:
                raise DuplicateSettlementError(acct, inc, period)
            current_total = self._settled_total_locked(acct, period)
            if current_total != expected_total:
                raise StaleSettledTotalError(acct, period, expected_total, current_total)
            now_utc = self._now_fn().astimezone(UTC)
            settlement = SettlementResult(
                settlement_id=str(uuid.uuid7()),
                account_id=acct,
                incident_id=inc,
                billing_period=period,
                net_credit_usd=quantized_net,
                trace_id=trace,
                principal_subject=subject,
                approval_id=approval,
                settled_at=now_utc,
            )
            self._append_audit_locked(normalized_audit, now_utc)
            self._settlements[key] = settlement
            return settlement

    def record_audit(self, audit_entry: AuditLogEntry) -> None:
        """Append the audit row of a decision that settles nothing."""
        normalized_audit = LedgerValidator.normalize_audit_entry(audit_entry)
        with self._lock:
            self._append_audit_locked(normalized_audit, self._now_fn().astimezone(UTC))

    def _append_audit_locked(self, data: NormalizedAuditData, now_utc: datetime) -> None:
        self._audit_log.append(
            RecordedAuditRow.from_normalized(
                data,
                audit_id=str(uuid.uuid7()),
                evaluated_at=now_utc,
            )
        )

    def audit_rows(self) -> tuple[RecordedAuditRow, ...]:
        """Return a thread-safe snapshot of recorded immutable audit log rows."""
        with self._lock:
            return tuple(self._audit_log)
