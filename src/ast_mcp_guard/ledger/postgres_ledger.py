"""PostgreSQL 18 CreditLedger performing atomic settlement + audit log in one transaction."""

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from typing import ClassVar
from uuid import UUID

import psycopg
from pydantic import SecretStr

from ast_mcp_guard.engine.errors import CreditLedgerError, EngineErrorCode
from ast_mcp_guard.ledger.audit_chain import AuditChain
from ast_mcp_guard.ledger.ports import (
    AuditLogEntry,
    DuplicateSettlementError,
    LedgerValidator,
    NormalizedAuditData,
    RecordedAuditRow,
    SettlementResult,
    StaleSettledTotalError,
)


class PostgresCreditLedger:
    """PostgreSQL 18 CreditLedger backed by sla_credit_ledger and execution_audit_log."""

    SELECT_IS_SETTLED_SQL: ClassVar[str] = """
SELECT 1
FROM sla_credit_ledger
WHERE account_id = %(account_id)s
  AND incident_id = %(incident_id)s
  AND billing_period = %(billing_period)s
LIMIT 1;
""".strip()

    SELECT_SETTLED_TOTAL_SQL: ClassVar[str] = """
SELECT COALESCE(SUM(net_credit_usd), 0.00) AS total_usd
FROM sla_credit_ledger
WHERE account_id = %(account_id)s
  AND billing_period = %(billing_period)s;
""".strip()

    LOCK_ACCOUNT_PERIOD_SQL: ClassVar[str] = """
SELECT pg_advisory_xact_lock(hashtextextended(%(lock_key)s, 0));
""".strip()

    INSERT_SETTLEMENT_SQL: ClassVar[str] = """
INSERT INTO sla_credit_ledger (
    account_id,
    incident_id,
    billing_period,
    net_credit_usd,
    trace_id,
    principal_subject,
    approval_id
) VALUES (
    %(account_id)s,
    %(incident_id)s,
    %(billing_period)s,
    %(net_credit_usd)s,
    %(trace_id)s,
    %(principal_subject)s,
    %(approval_id)s
)
ON CONFLICT (account_id, incident_id, billing_period) DO NOTHING
RETURNING
    settlement_id,
    account_id,
    incident_id,
    billing_period,
    net_credit_usd,
    trace_id,
    principal_subject,
    approval_id,
    settled_at;
""".strip()

    # One fixed key for the whole log. The two-argument form has a key space of its own, so it
    # cannot collide with the hashed keys of the account and claim locks.
    LOCK_AUDIT_CHAIN_SQL: ClassVar[str] = """
SELECT pg_advisory_xact_lock(1096107092, 1);
""".strip()

    SELECT_AUDIT_HEAD_SQL: ClassVar[str] = """
SELECT
    clock_timestamp() AS evaluated_at,
    head.chain_seq,
    head.row_hash
FROM (SELECT 1) AS always_one_row
LEFT JOIN LATERAL (
    SELECT chain_seq, row_hash
    FROM execution_audit_log
    ORDER BY chain_seq DESC
    LIMIT 1
) AS head ON TRUE;
""".strip()

    INSERT_AUDIT_LOG_SQL: ClassVar[str] = """
INSERT INTO execution_audit_log (
    audit_id,
    chain_seq,
    trace_id,
    tenant_id,
    principal_subject,
    account_id,
    incident_id,
    billing_period,
    scope_id,
    matched_rule_id,
    decision_code,
    outcome,
    gross_credit_usd,
    net_credit_usd,
    requires_human_approval,
    approval_verified,
    approver_id,
    evaluation_context,
    decision_payload,
    evaluated_at,
    prev_hash,
    row_hash
) VALUES (
    %(audit_id)s,
    %(chain_seq)s,
    %(trace_id)s,
    %(tenant_id)s,
    %(principal_subject)s,
    %(account_id)s,
    %(incident_id)s,
    %(billing_period)s,
    %(scope_id)s,
    %(matched_rule_id)s,
    %(decision_code)s,
    %(outcome)s,
    %(gross_credit_usd)s,
    %(net_credit_usd)s,
    %(requires_human_approval)s,
    %(approval_verified)s,
    %(approver_id)s,
    %(evaluation_context)s::jsonb,
    %(decision_payload)s::jsonb,
    %(evaluated_at)s,
    %(prev_hash)s,
    %(row_hash)s
);
""".strip()

    def __init__(
        self,
        dsn: str,
        *,
        audit_hmac_key: SecretStr,
        default_scope_id: str = "finops_sla_v1",
        connect_timeout: int = 5,
    ) -> None:
        """Validate DSN, audit key, default scope, and timeout without opening a connection."""
        stripped_dsn = dsn.strip()
        if not stripped_dsn or not stripped_dsn.startswith(("postgresql://", "postgres://")):
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_LOAD_ERROR,
                "PostgreSQL DSN must be a non-empty postgresql:// or postgres:// URI",
            )
        if isinstance(connect_timeout, bool) or connect_timeout < 1:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_LOAD_ERROR,
                "connect_timeout must be a positive integer",
            )
        self._dsn = stripped_dsn
        self._default_scope_id = LedgerValidator.require_non_empty_str(
            default_scope_id,
            "default_scope_id",
        )
        self._connect_timeout = connect_timeout
        self._audit_chain = AuditChain(audit_hmac_key)

    @property
    def audit_chain(self) -> AuditChain:
        """Return the hash chain that a caller sharing its transaction must write with."""
        return self._audit_chain

    @staticmethod
    def _coerce_row_mapping(row: object, columns: tuple[str, ...]) -> dict[str, object]:
        if isinstance(row, Mapping):
            try:
                return {col: row[col] for col in columns}
            except KeyError as exc:
                raise CreditLedgerError(
                    EngineErrorCode.LEDGER_VALIDATION_ERROR,
                    f"Missing column in PostgreSQL ledger row: {exc.args[0]}",
                ) from exc
        if isinstance(row, tuple | list) and len(row) == len(columns):
            return dict(zip(columns, row, strict=True))
        raise CreditLedgerError(
            EngineErrorCode.LEDGER_VALIDATION_ERROR,
            "Unexpected database row shape for ledger query",
        )

    @staticmethod
    def _coerce_utc_datetime(raw_value: object, column: str) -> datetime:
        if isinstance(raw_value, datetime):
            if raw_value.tzinfo is None or raw_value.utcoffset() is None:
                raise CreditLedgerError(
                    EngineErrorCode.LEDGER_VALIDATION_ERROR,
                    f"Database {column} timestamp must be timezone-aware",
                )
            return raw_value.astimezone(UTC)
        if isinstance(raw_value, str):
            iso_val = f"{raw_value[:-1]}+00:00" if raw_value.endswith("Z") else raw_value
            try:
                parsed = datetime.fromisoformat(iso_val)
            except ValueError as exc:
                raise CreditLedgerError(
                    EngineErrorCode.LEDGER_VALIDATION_ERROR,
                    f"Invalid ISO-8601 timestamp in ledger {column} column",
                ) from exc
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise CreditLedgerError(
                    EngineErrorCode.LEDGER_VALIDATION_ERROR,
                    f"Database {column} timestamp must include timezone offset",
                )
            return parsed.astimezone(UTC)
        raise CreditLedgerError(
            EngineErrorCode.LEDGER_VALIDATION_ERROR,
            f"Database {column} must be a datetime or ISO-8601 string",
        )

    @staticmethod
    def _coerce_uuid_str(raw_value: object) -> str:
        if isinstance(raw_value, UUID):
            return str(raw_value)
        if isinstance(raw_value, str) and raw_value.strip():
            try:
                return str(UUID(raw_value.strip()))
            except ValueError as exc:
                raise CreditLedgerError(
                    EngineErrorCode.LEDGER_VALIDATION_ERROR,
                    "Invalid UUID in ledger settlement_id column",
                ) from exc
        raise CreditLedgerError(
            EngineErrorCode.LEDGER_VALIDATION_ERROR,
            "Database settlement_id must be a UUID or UUID string",
        )

    @staticmethod
    def account_period_lock_key(account_id: str, billing_period: str) -> str:
        """Return the advisory lock key serializing settlements of (account_id, billing_period)."""
        return f"sla_credit_ledger:{len(account_id)}:{account_id}:{billing_period}"

    @classmethod
    def is_settled_from_connection(
        cls,
        conn: psycopg.Connection[object],
        account_id: str,
        incident_id: str,
        billing_period: str,
    ) -> bool:
        """Check whether (account_id, incident_id, billing_period) exists via conn."""
        acct = LedgerValidator.require_non_empty_str(account_id, "account_id")
        inc = LedgerValidator.require_non_empty_str(incident_id, "incident_id")
        period = LedgerValidator.require_non_empty_str(billing_period, "billing_period")
        try:
            with conn.cursor() as cur:
                cur.execute(
                    cls.SELECT_IS_SETTLED_SQL,
                    {"account_id": acct, "incident_id": inc, "billing_period": period},
                )
                row = cur.fetchone()
        except psycopg.Error as exc:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_LOAD_ERROR,
                "PostgreSQL ledger settlement lookup failed",
                {"error_type": type(exc).__name__},
            ) from exc
        return row is not None

    @classmethod
    def settled_total_from_connection(
        cls,
        conn: psycopg.Connection[object],
        account_id: str,
        billing_period: str,
    ) -> Decimal:
        """Query cumulative settled USD credits for (account_id, billing_period) via conn."""
        acct = LedgerValidator.require_non_empty_str(account_id, "account_id")
        period = LedgerValidator.require_non_empty_str(billing_period, "billing_period")
        try:
            with conn.cursor() as cur:
                cur.execute(
                    cls.SELECT_SETTLED_TOTAL_SQL,
                    {"account_id": acct, "billing_period": period},
                )
                row = cur.fetchone()
        except psycopg.Error as exc:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_LOAD_ERROR,
                "PostgreSQL settled_total query failed",
                {"error_type": type(exc).__name__},
            ) from exc

        if row is None:
            return LedgerValidator.ZERO_USD
        mapped = cls._coerce_row_mapping(row, ("total_usd",))
        return LedgerValidator.validate_usd_amount(mapped["total_usd"], "total_usd")

    @classmethod
    def _append_audit_row(
        cls,
        cur: psycopg.Cursor[object],
        audit_chain: AuditChain,
        data: NormalizedAuditData,
    ) -> None:
        """Append one row to the hash chain as the last step of the current transaction.

        The chain lock serializes every audit write until this transaction ends. It must always
        be the last lock a transaction takes, so that transactions never wait for each other in a
        cycle: settle locks its account and billing period first, decide its approval, and
        consume_and_settle both; record_audit takes no other lock. Only the insert follows, and
        its foreign-key checks share-lock policy rows that the application never writes.

        The head is read by a separate statement, because under READ COMMITTED only a statement
        that starts after the lock is granted sees the row of the previous lock holder.
        """
        cur.execute(cls.LOCK_AUDIT_CHAIN_SQL)
        cur.execute(cls.SELECT_AUDIT_HEAD_SQL)
        head = cls._coerce_row_mapping(cur.fetchone(), ("evaluated_at", "chain_seq", "row_hash"))
        last_seq, prev_hash = head["chain_seq"], head["row_hash"]
        if last_seq is None:
            last_seq, prev_hash = 0, AuditChain.GENESIS_HASH
        if not isinstance(last_seq, int) or not isinstance(prev_hash, bytes):
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                "Unexpected column types in the audit chain head",
            )
        chain_seq = last_seq + 1
        row = RecordedAuditRow.from_normalized(
            data,
            audit_id=str(uuid.uuid7()),
            evaluated_at=cls._coerce_utc_datetime(head["evaluated_at"], "evaluated_at"),
        )
        cur.execute(
            cls.INSERT_AUDIT_LOG_SQL,
            {
                "audit_id": row.audit_id,
                "chain_seq": chain_seq,
                "trace_id": row.trace_id,
                "tenant_id": row.tenant_id,
                "principal_subject": row.principal_subject,
                "account_id": row.account_id,
                "incident_id": row.incident_id,
                "billing_period": row.billing_period,
                "scope_id": row.scope_id,
                "matched_rule_id": row.matched_rule_id,
                "decision_code": row.decision_code,
                "outcome": row.outcome,
                "gross_credit_usd": row.gross_credit_usd,
                "net_credit_usd": row.net_credit_usd,
                "requires_human_approval": row.requires_human_approval,
                "approval_verified": row.approval_verified,
                "approver_id": row.approver_id,
                "evaluation_context": row.evaluation_context_json,
                "decision_payload": row.decision_payload_json,
                "evaluated_at": row.evaluated_at,
                "prev_hash": prev_hash,
                "row_hash": audit_chain.row_hash(row, chain_seq=chain_seq, prev_hash=prev_hash),
            },
        )
        if isinstance(cur.rowcount, int) and cur.rowcount != 1:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_SETTLEMENT_ERROR,
                "Audit log insert affected unexpected row count",
                {"rowcount": cur.rowcount},
            )

    @classmethod
    def record_audit_from_connection(
        cls,
        conn: psycopg.Connection[object],
        *,
        audit_chain: AuditChain,
        audit_entry: AuditLogEntry,
    ) -> None:
        """Append one audit row via conn, inside the caller's transaction if there is one.

        A caller with an open transaction must do this last; see _append_audit_row.
        """
        data = LedgerValidator.normalize_audit_entry(audit_entry)
        try:
            with conn.transaction(), conn.cursor() as cur:
                cls._append_audit_row(cur, audit_chain, data)
        except psycopg.Error as exc:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_SETTLEMENT_ERROR,
                "PostgreSQL audit log insert failed",
                {"error_type": type(exc).__name__},
            ) from exc

    @classmethod
    def settle_from_connection(
        cls,
        conn: psycopg.Connection[object],
        *,
        audit_chain: AuditChain,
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
        default_scope_id: str = "finops_sla_v1",
    ) -> SettlementResult:
        """Atomically insert settlement + audit row in one transaction via conn.

        The transaction first takes an advisory lock on (account_id, billing_period), so the
        duplicate check, the settled-total comparison, and the insert cannot interleave with
        another settlement of the same account and billing period. The audit row comes last.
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
            default_scope_id=default_scope_id,
            tenant_id=tenant,
            account_id=acct,
            incident_id=inc,
            billing_period=period,
            quantized_net_usd=quantized_net,
            trace_id=trace,
            principal_subject=subject,
            approval_id=approval,
        )

        settlement_columns = (
            "settlement_id",
            "account_id",
            "incident_id",
            "billing_period",
            "net_credit_usd",
            "trace_id",
            "principal_subject",
            "approval_id",
            "settled_at",
        )
        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    cls.LOCK_ACCOUNT_PERIOD_SQL,
                    {"lock_key": cls.account_period_lock_key(acct, period)},
                )
                cur.execute(
                    cls.SELECT_IS_SETTLED_SQL,
                    {"account_id": acct, "incident_id": inc, "billing_period": period},
                )
                if cur.fetchone() is not None:
                    raise DuplicateSettlementError(acct, inc, period)

                cur.execute(
                    cls.SELECT_SETTLED_TOTAL_SQL,
                    {"account_id": acct, "billing_period": period},
                )
                total_row = cur.fetchone()
                current_total = (
                    LedgerValidator.validate_usd_amount(
                        cls._coerce_row_mapping(total_row, ("total_usd",))["total_usd"],
                        "total_usd",
                    )
                    if total_row is not None
                    else LedgerValidator.ZERO_USD
                )
                if current_total != expected_total:
                    raise StaleSettledTotalError(acct, period, expected_total, current_total)

                cur.execute(
                    cls.INSERT_SETTLEMENT_SQL,
                    {
                        "account_id": acct,
                        "incident_id": inc,
                        "billing_period": period,
                        "net_credit_usd": quantized_net,
                        "trace_id": trace,
                        "principal_subject": subject,
                        "approval_id": approval,
                    },
                )
                row = cur.fetchone()
                if row is None:
                    raise DuplicateSettlementError(acct, inc, period)

                mapped = cls._coerce_row_mapping(row, settlement_columns)
                settlement = SettlementResult(
                    settlement_id=cls._coerce_uuid_str(mapped["settlement_id"]),
                    account_id=LedgerValidator.require_non_empty_str(
                        mapped["account_id"], "account_id"
                    ),
                    incident_id=LedgerValidator.require_non_empty_str(
                        mapped["incident_id"], "incident_id"
                    ),
                    billing_period=LedgerValidator.require_non_empty_str(
                        mapped["billing_period"], "billing_period"
                    ),
                    net_credit_usd=LedgerValidator.validate_usd_amount(
                        mapped["net_credit_usd"], "net_credit_usd"
                    ),
                    trace_id=LedgerValidator.require_non_empty_str(mapped["trace_id"], "trace_id"),
                    principal_subject=LedgerValidator.require_non_empty_str(
                        mapped["principal_subject"], "principal_subject"
                    ),
                    approval_id=LedgerValidator.validate_optional_str(
                        mapped["approval_id"], "approval_id"
                    ),
                    settled_at=cls._coerce_utc_datetime(mapped["settled_at"], "settled_at"),
                )

                cls._append_audit_row(cur, audit_chain, normalized_audit)
                return settlement
        except DuplicateSettlementError, StaleSettledTotalError, CreditLedgerError:
            raise
        except psycopg.Error as exc:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_SETTLEMENT_ERROR,
                "PostgreSQL atomic settlement transaction failed",
                {"error_type": type(exc).__name__},
            ) from exc

    def _connect(self) -> psycopg.Connection[object]:
        try:
            conn = psycopg.connect(
                self._dsn,
                connect_timeout=self._connect_timeout,
                autocommit=True,
            )
        except psycopg.Error as exc:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_LOAD_ERROR,
                "Failed to connect to PostgreSQL ledger",
                {"error_type": type(exc).__name__},
            ) from exc
        # Advisory locks need a fresh snapshot per statement, whatever the server default is.
        conn.isolation_level = psycopg.IsolationLevel.READ_COMMITTED
        return conn

    def is_settled(self, account_id: str, incident_id: str, billing_period: str) -> bool:
        """Return True if (account_id, incident_id, billing_period) has already settled."""
        with self._connect() as conn:
            return self.is_settled_from_connection(conn, account_id, incident_id, billing_period)

    def settled_total(self, account_id: str, billing_period: str) -> Decimal:
        """Return cumulative settled SLA credits in USD for (account_id, billing_period)."""
        with self._connect() as conn:
            return self.settled_total_from_connection(conn, account_id, billing_period)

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
        """Atomically persist settlement and audit log row in one PostgreSQL transaction."""
        with self._connect() as conn:
            return self.settle_from_connection(
                conn,
                audit_chain=self._audit_chain,
                account_id=account_id,
                incident_id=incident_id,
                billing_period=billing_period,
                net_credit_usd=net_credit_usd,
                expected_settled_total_usd=expected_settled_total_usd,
                trace_id=trace_id,
                tenant_id=tenant_id,
                principal_subject=principal_subject,
                approval_id=approval_id,
                audit_entry=audit_entry,
                default_scope_id=self._default_scope_id,
            )

    def record_audit(self, audit_entry: AuditLogEntry) -> None:
        """Append the audit row of a decision that settles nothing, in its own transaction."""
        with self._connect() as conn:
            self.record_audit_from_connection(
                conn,
                audit_chain=self._audit_chain,
                audit_entry=audit_entry,
            )
