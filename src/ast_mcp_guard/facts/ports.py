"""Ports (Protocols) for authoritative facts resolution and prior-credit ledger reads."""

from decimal import Decimal
from typing import ClassVar, Protocol

from ast_mcp_guard.facts.models import AccountFacts, IncidentFacts, InvoiceFacts


class FactsProvider(Protocol):
    """Server-side trust port for resolving authoritative account, incident, and invoice facts."""

    def account(self, account_id: str) -> AccountFacts | None:
        """Load account standing and tier by account_id, or return None if absent."""
        ...

    def incident(self, incident_id: str) -> IncidentFacts | None:
        """Load incident telemetry and verification by incident_id, or return None if absent."""
        ...

    def invoice(self, account_id: str, billing_period: str) -> InvoiceFacts | None:
        """Load monthly invoice by (account_id, billing_period), or return None if absent."""
        ...


class PriorCreditsReader(Protocol):
    """Read port for total SLA credits already settled in a billing period."""

    def settled_total(self, account_id: str, billing_period: str) -> Decimal:
        """Return cumulative settled SLA credits in USD for (account_id, billing_period)."""
        ...


class ZeroPriorCreditsReader:
    """Placeholder read port returning 0.00 USD prior credits until CreditLedger lands."""

    ZERO_USD: ClassVar[Decimal] = Decimal("0.00")

    def settled_total(self, account_id: str, billing_period: str) -> Decimal:
        """Return 0.00 USD regardless of account or billing period."""
        _ = (account_id, billing_period)
        return self.ZERO_USD
