"""PostgreSQL 18 FactsProvider backed by 3NF accounts, incidents, and invoices tables."""

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import ClassVar

import psycopg
from pydantic import ValidationError

from ast_mcp_guard.engine.errors import (
    EngineErrorCode,
    FactsProviderError,
    NumericVerificationError,
)
from ast_mcp_guard.facts.models import AccountFacts, IncidentFacts, InvoiceFacts


class PostgresFactsProvider:
    """FactsProvider querying PostgreSQL 18 system-of-record tables via psycopg3."""

    SELECT_ACCOUNT_SQL: ClassVar[str] = """
SELECT account_id, tenant_id, status, service_tier
FROM accounts
WHERE account_id = %(account_id)s;
""".strip()

    SELECT_INCIDENT_SQL: ClassVar[str] = """
SELECT incident_id, account_id, verified, cause,
       closed_at, billing_period, total_minutes, downtime_minutes
FROM incidents
WHERE incident_id = %(incident_id)s;
""".strip()

    SELECT_INVOICE_SQL: ClassVar[str] = """
SELECT account_id, billing_period, amount_usd
FROM invoices
WHERE account_id = %(account_id)s
  AND billing_period = %(billing_period)s;
""".strip()

    def __init__(self, dsn: str, *, connect_timeout: int = 5) -> None:
        """Validate the PostgreSQL DSN and connection timeout without opening a connection."""
        stripped_dsn = dsn.strip()
        if not stripped_dsn or not stripped_dsn.startswith(("postgresql://", "postgres://")):
            raise FactsProviderError(
                EngineErrorCode.FACTS_LOAD_ERROR,
                "PostgreSQL DSN must be a non-empty postgresql:// or postgres:// URI",
            )
        if isinstance(connect_timeout, bool) or connect_timeout < 1:
            raise FactsProviderError(
                EngineErrorCode.FACTS_LOAD_ERROR,
                "connect_timeout must be a positive integer",
            )
        self._dsn = stripped_dsn
        self._connect_timeout = connect_timeout

    @staticmethod
    def _coerce_row_mapping(
        row: object,
        columns: tuple[str, ...],
    ) -> dict[str, object]:
        if isinstance(row, Mapping):
            return {col: row[col] for col in columns}
        if isinstance(row, tuple | list) and len(row) == len(columns):
            return dict(zip(columns, row, strict=True))
        raise FactsProviderError(
            EngineErrorCode.FACTS_VALIDATION_ERROR,
            "Unexpected database row shape for facts query",
        )

    @staticmethod
    def _coerce_utc_datetime(raw_value: object) -> datetime:
        if isinstance(raw_value, datetime):
            if raw_value.tzinfo is None or raw_value.utcoffset() is None:
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    "Database incident closed_at timestamp must be timezone-aware",
                )
            return raw_value.astimezone(UTC)
        if isinstance(raw_value, str):
            iso_val = f"{raw_value[:-1]}+00:00" if raw_value.endswith("Z") else raw_value
            try:
                parsed = datetime.fromisoformat(iso_val)
            except ValueError as exc:
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    "Invalid ISO-8601 timestamp in incident closed_at column",
                ) from exc
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    "Database incident closed_at timestamp must include timezone offset",
                )
            return parsed.astimezone(UTC)
        raise FactsProviderError(
            EngineErrorCode.FACTS_VALIDATION_ERROR,
            "Database incident closed_at must be a datetime or ISO-8601 string",
        )

    @classmethod
    def account_from_connection(
        cls,
        conn: psycopg.Connection[object],
        account_id: str,
    ) -> AccountFacts | None:
        """Query and validate AccountFacts using an existing psycopg connection."""
        try:
            with conn.cursor() as cur:
                cur.execute(cls.SELECT_ACCOUNT_SQL, {"account_id": account_id})
                row = cur.fetchone()
        except psycopg.Error as exc:
            raise FactsProviderError(
                EngineErrorCode.FACTS_LOAD_ERROR,
                "PostgreSQL account lookup failed",
                {"account_id": account_id, "error_type": type(exc).__name__},
            ) from exc

        if row is None:
            return None

        mapped = cls._coerce_row_mapping(
            row,
            ("account_id", "tenant_id", "status", "service_tier"),
        )
        try:
            return AccountFacts.model_validate(mapped)
        except ValidationError as exc:
            raise FactsProviderError(
                EngineErrorCode.FACTS_VALIDATION_ERROR,
                "Database account row failed validation",
                {"errors": exc.errors()},
            ) from exc

    @classmethod
    def incident_from_connection(
        cls,
        conn: psycopg.Connection[object],
        incident_id: str,
    ) -> IncidentFacts | None:
        """Query and validate IncidentFacts using an existing psycopg connection."""
        try:
            with conn.cursor() as cur:
                cur.execute(cls.SELECT_INCIDENT_SQL, {"incident_id": incident_id})
                row = cur.fetchone()
        except psycopg.Error as exc:
            raise FactsProviderError(
                EngineErrorCode.FACTS_LOAD_ERROR,
                "PostgreSQL incident lookup failed",
                {"incident_id": incident_id, "error_type": type(exc).__name__},
            ) from exc

        if row is None:
            return None

        mapped = cls._coerce_row_mapping(
            row,
            (
                "incident_id",
                "account_id",
                "verified",
                "cause",
                "closed_at",
                "billing_period",
                "total_minutes",
                "downtime_minutes",
            ),
        )
        mapped["closed_at"] = cls._coerce_utc_datetime(mapped["closed_at"])
        try:
            return IncidentFacts.model_validate(mapped)
        except ValidationError as exc:
            raise FactsProviderError(
                EngineErrorCode.FACTS_VALIDATION_ERROR,
                "Database incident row failed validation",
                {"errors": exc.errors()},
            ) from exc

    @classmethod
    def invoice_from_connection(
        cls,
        conn: psycopg.Connection[object],
        account_id: str,
        billing_period: str,
    ) -> InvoiceFacts | None:
        """Query and validate InvoiceFacts using an existing psycopg connection."""
        try:
            with conn.cursor() as cur:
                cur.execute(
                    cls.SELECT_INVOICE_SQL,
                    {"account_id": account_id, "billing_period": billing_period},
                )
                row = cur.fetchone()
        except psycopg.Error as exc:
            raise FactsProviderError(
                EngineErrorCode.FACTS_LOAD_ERROR,
                "PostgreSQL invoice lookup failed",
                {
                    "account_id": account_id,
                    "billing_period": billing_period,
                    "error_type": type(exc).__name__,
                },
            ) from exc

        if row is None:
            return None

        mapped = cls._coerce_row_mapping(row, ("account_id", "billing_period", "amount_usd"))
        try:
            return InvoiceFacts.model_validate(mapped)
        except NumericVerificationError as exc:
            raise FactsProviderError(exc.code, exc.message, exc.details) from exc
        except ValidationError as exc:
            raise FactsProviderError(
                EngineErrorCode.FACTS_VALIDATION_ERROR,
                "Database invoice row failed validation",
                {"errors": exc.errors()},
            ) from exc

    def _connect(self) -> psycopg.Connection[object]:
        try:
            return psycopg.connect(
                self._dsn,
                connect_timeout=self._connect_timeout,
                autocommit=True,
            )
        except psycopg.Error as exc:
            raise FactsProviderError(
                EngineErrorCode.FACTS_LOAD_ERROR,
                "Failed to connect to PostgreSQL to load facts",
                {"error_type": type(exc).__name__},
            ) from exc

    def account(self, account_id: str) -> AccountFacts | None:
        """Load AccountFacts for account_id from PostgreSQL."""
        with self._connect() as conn:
            return self.account_from_connection(conn, account_id)

    def incident(self, incident_id: str) -> IncidentFacts | None:
        """Load IncidentFacts for incident_id from PostgreSQL."""
        with self._connect() as conn:
            return self.incident_from_connection(conn, incident_id)

    def invoice(self, account_id: str, billing_period: str) -> InvoiceFacts | None:
        """Load InvoiceFacts for (account_id, billing_period) from PostgreSQL."""
        with self._connect() as conn:
            return self.invoice_from_connection(conn, account_id, billing_period)
