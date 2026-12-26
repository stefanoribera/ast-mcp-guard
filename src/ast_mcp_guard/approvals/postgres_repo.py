"""PostgreSQL 18 ApprovalRepository enforcing atomic transitions and unit-of-work settle."""

from collections.abc import Mapping
from decimal import Decimal
from typing import ClassVar
from uuid import UUID

import psycopg

from ast_mcp_guard.approvals.models import (
    ApprovalConflictError,
    ApprovalRecord,
    ApprovalStatus,
    ApprovalValidator,
)
from ast_mcp_guard.engine.errors import ApprovalRepositoryError, EngineErrorCode
from ast_mcp_guard.ledger.ports import AuditLogEntry, CreditLedger, SettlementResult
from ast_mcp_guard.ledger.postgres_ledger import PostgresCreditLedger


class PostgresApprovalRepository:
    """PostgreSQL 18 ApprovalRepository backed by the approvals table."""

    RECORD_COLUMNS: ClassVar[tuple[str, ...]] = (
        "approval_id",
        "tenant_id",
        "requester_subject",
        "requester_client_id",
        "tool_name",
        "arguments_sha256",
        "account_id",
        "incident_id",
        "billing_period",
        "policy_id",
        "policy_version",
        "net_credit_usd",
        "status",
        "approver_subject",
        "reason",
        "created_at",
        "expires_at",
        "decided_at",
    )

    INSERT_APPROVAL_SQL: ClassVar[str] = """
INSERT INTO approvals (
    approval_id,
    tenant_id,
    requester_subject,
    requester_client_id,
    tool_name,
    arguments_sha256,
    account_id,
    incident_id,
    billing_period,
    policy_id,
    policy_version,
    net_credit_usd,
    status,
    approver_subject,
    reason,
    created_at,
    expires_at,
    decided_at
) VALUES (
    %(approval_id)s,
    %(tenant_id)s,
    %(requester_subject)s,
    %(requester_client_id)s,
    %(tool_name)s,
    %(arguments_sha256)s,
    %(account_id)s,
    %(incident_id)s,
    %(billing_period)s,
    %(policy_id)s,
    %(policy_version)s,
    %(net_credit_usd)s,
    %(status)s,
    %(approver_subject)s,
    %(reason)s,
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP + %(ttl)s,
    %(decided_at)s
)
ON CONFLICT (approval_id) DO NOTHING
RETURNING
    approval_id,
    tenant_id,
    requester_subject,
    requester_client_id,
    tool_name,
    arguments_sha256,
    account_id,
    incident_id,
    billing_period,
    policy_id,
    policy_version,
    net_credit_usd,
    status,
    approver_subject,
    reason,
    created_at,
    expires_at,
    decided_at;
""".strip()

    SELECT_APPROVAL_SQL: ClassVar[str] = """
SELECT
    approval_id,
    tenant_id,
    requester_subject,
    requester_client_id,
    tool_name,
    arguments_sha256,
    account_id,
    incident_id,
    billing_period,
    policy_id,
    policy_version,
    net_credit_usd,
    status,
    approver_subject,
    reason,
    created_at,
    expires_at,
    decided_at
FROM approvals
WHERE approval_id = %(approval_id)s
LIMIT 1;
""".strip()

    DECIDE_APPROVAL_SQL: ClassVar[str] = """
UPDATE approvals
SET status = %(status)s,
    approver_subject = %(approver_subject)s,
    reason = %(reason)s,
    decided_at = CURRENT_TIMESTAMP
WHERE approval_id = %(approval_id)s
  AND status = 'pending'
  AND expires_at > CURRENT_TIMESTAMP
  AND requester_subject <> %(approver_subject)s
RETURNING
    approval_id,
    tenant_id,
    requester_subject,
    requester_client_id,
    tool_name,
    arguments_sha256,
    account_id,
    incident_id,
    billing_period,
    policy_id,
    policy_version,
    net_credit_usd,
    status,
    approver_subject,
    reason,
    created_at,
    expires_at,
    decided_at;
""".strip()

    CONSUME_APPROVAL_SQL: ClassVar[str] = """
UPDATE approvals
SET status = 'consumed'
WHERE approval_id = %(approval_id)s
  AND status = 'approved'
  AND expires_at > CURRENT_TIMESTAMP
RETURNING
    approval_id,
    tenant_id,
    requester_subject,
    requester_client_id,
    tool_name,
    arguments_sha256,
    account_id,
    incident_id,
    billing_period,
    policy_id,
    policy_version,
    net_credit_usd,
    status,
    approver_subject,
    reason,
    created_at,
    expires_at,
    decided_at;
""".strip()

    LOCK_CLAIM_SQL: ClassVar[str] = """
SELECT pg_advisory_xact_lock(hashtextextended(%(lock_key)s, 0));
""".strip()

    EXPIRE_CLAIM_APPROVALS_SQL: ClassVar[str] = """
UPDATE approvals
SET status = 'expired'
WHERE account_id = %(account_id)s
  AND incident_id = %(incident_id)s
  AND billing_period = %(billing_period)s
  AND status IN ('pending', 'approved')
  AND expires_at <= CURRENT_TIMESTAMP;
""".strip()

    SELECT_LIVE_CLAIM_APPROVAL_SQL: ClassVar[str] = """
SELECT
    approval_id,
    tenant_id,
    requester_subject,
    requester_client_id,
    tool_name,
    arguments_sha256,
    account_id,
    incident_id,
    billing_period,
    policy_id,
    policy_version,
    net_credit_usd,
    status,
    approver_subject,
    reason,
    created_at,
    expires_at,
    decided_at
FROM approvals
WHERE account_id = %(account_id)s
  AND incident_id = %(incident_id)s
  AND billing_period = %(billing_period)s
  AND status IN ('pending', 'approved')
LIMIT 1;
""".strip()

    SELECT_DECLINED_DECISION_SQL: ClassVar[str] = """
SELECT
    approval_id,
    tenant_id,
    requester_subject,
    requester_client_id,
    tool_name,
    arguments_sha256,
    account_id,
    incident_id,
    billing_period,
    policy_id,
    policy_version,
    net_credit_usd,
    status,
    approver_subject,
    reason,
    created_at,
    expires_at,
    decided_at
FROM approvals
WHERE account_id = %(account_id)s
  AND incident_id = %(incident_id)s
  AND billing_period = %(billing_period)s
  AND policy_id = %(policy_id)s
  AND policy_version = %(policy_version)s
  AND net_credit_usd = %(net_credit_usd)s
  AND status = 'declined'
ORDER BY decided_at, approval_id
LIMIT 1;
""".strip()

    SELECT_STATUS_SQL: ClassVar[str] = """
SELECT
    status,
    requester_subject,
    expires_at,
    CURRENT_TIMESTAMP AS now_ts
FROM approvals
WHERE approval_id = %(approval_id)s
LIMIT 1;
""".strip()

    def __init__(
        self,
        dsn: str,
        *,
        default_scope_id: str = "finops_sla_v1",
        connect_timeout: int = 5,
    ) -> None:
        """Validate PostgreSQL DSN, default scope, and timeout without opening a connection."""
        stripped_dsn = dsn.strip()
        if not stripped_dsn or not stripped_dsn.startswith(("postgresql://", "postgres://")):
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_LOAD_ERROR,
                "PostgreSQL DSN must be a non-empty postgresql:// or postgres:// URI",
            )
        if isinstance(connect_timeout, bool) or connect_timeout < 1:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_LOAD_ERROR,
                "connect_timeout must be a positive integer",
            )
        self._dsn = stripped_dsn
        self._default_scope_id = ApprovalValidator.require_non_empty_str(
            default_scope_id,
            "default_scope_id",
        )
        self._connect_timeout = connect_timeout

    @staticmethod
    def _coerce_row_mapping(row: object, columns: tuple[str, ...]) -> dict[str, object]:
        if isinstance(row, Mapping):
            try:
                return {col: row[col] for col in columns}
            except KeyError as exc:
                raise ApprovalRepositoryError(
                    EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                    f"Missing column in PostgreSQL approval row: {exc.args[0]}",
                ) from exc
        if isinstance(row, tuple | list) and len(row) == len(columns):
            return dict(zip(columns, row, strict=True))
        raise ApprovalRepositoryError(
            EngineErrorCode.APPROVAL_VALIDATION_ERROR,
            "Unexpected database row shape for approval query",
        )

    @classmethod
    def _row_to_record(cls, row: object) -> ApprovalRecord:
        mapped = cls._coerce_row_mapping(row, cls.RECORD_COLUMNS)
        raw_status = ApprovalValidator.require_non_empty_str(mapped["status"], "status")
        try:
            status = ApprovalStatus(raw_status)
        except ValueError as exc:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                f"Invalid approval status in database row: {raw_status!r}",
            ) from exc

        decided_raw = mapped["decided_at"]
        decided_at = (
            ApprovalValidator.require_utc_datetime(decided_raw, "decided_at")
            if decided_raw is not None
            else None
        )
        return ApprovalRecord(
            approval_id=ApprovalValidator.require_uuid_str(mapped["approval_id"], "approval_id"),
            tenant_id=ApprovalValidator.require_non_empty_str(mapped["tenant_id"], "tenant_id"),
            requester_subject=ApprovalValidator.require_non_empty_str(
                mapped["requester_subject"], "requester_subject"
            ),
            requester_client_id=ApprovalValidator.require_non_empty_str(
                mapped["requester_client_id"], "requester_client_id"
            ),
            tool_name=ApprovalValidator.require_non_empty_str(mapped["tool_name"], "tool_name"),
            arguments_sha256=ApprovalValidator.require_sha256_hex(
                mapped["arguments_sha256"], "arguments_sha256"
            ),
            account_id=ApprovalValidator.require_non_empty_str(mapped["account_id"], "account_id"),
            incident_id=ApprovalValidator.require_non_empty_str(
                mapped["incident_id"], "incident_id"
            ),
            billing_period=ApprovalValidator.require_non_empty_str(
                mapped["billing_period"], "billing_period"
            ),
            policy_id=ApprovalValidator.require_non_empty_str(mapped["policy_id"], "policy_id"),
            policy_version=ApprovalValidator.require_non_empty_str(
                mapped["policy_version"], "policy_version"
            ),
            net_credit_usd=ApprovalValidator.validate_usd_amount(
                mapped["net_credit_usd"], "net_credit_usd"
            ),
            status=status,
            approver_subject=ApprovalValidator.validate_optional_str(
                mapped["approver_subject"], "approver_subject"
            ),
            reason=ApprovalValidator.validate_optional_str(mapped["reason"], "reason"),
            created_at=ApprovalValidator.require_utc_datetime(mapped["created_at"], "created_at"),
            expires_at=ApprovalValidator.require_utc_datetime(mapped["expires_at"], "expires_at"),
            decided_at=decided_at,
        )

    @classmethod
    def _raise_conflict_from_status_row(
        cls,
        cur: psycopg.Cursor[object],
        canonical_id: str,
        *,
        approver_subject: str | None = None,
    ) -> ApprovalConflictError:
        cur.execute(cls.SELECT_STATUS_SQL, {"approval_id": canonical_id})
        status_row = cur.fetchone()
        if status_row is None:
            return ApprovalConflictError(canonical_id, "Approval not found", current_status=None)
        mapped = cls._coerce_row_mapping(
            status_row,
            ("status", "requester_subject", "expires_at", "now_ts"),
        )
        raw_status = ApprovalValidator.require_non_empty_str(mapped["status"], "status")
        try:
            current_status = ApprovalStatus(raw_status)
        except ValueError as exc:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                f"Invalid approval status in database row: {raw_status!r}",
            ) from exc

        requester_subject = ApprovalValidator.require_non_empty_str(
            mapped["requester_subject"], "requester_subject"
        )
        expires_at = ApprovalValidator.require_utc_datetime(mapped["expires_at"], "expires_at")
        now_ts = ApprovalValidator.require_utc_datetime(mapped["now_ts"], "now_ts")

        if approver_subject is not None and requester_subject == approver_subject:
            return ApprovalConflictError(
                canonical_id,
                "Requester cannot approve own request",
                current_status=current_status,
            )
        if current_status == ApprovalStatus.CONSUMED:
            return ApprovalConflictError(
                canonical_id,
                "Approval has already been consumed",
                current_status=ApprovalStatus.CONSUMED,
            )
        if current_status == ApprovalStatus.EXPIRED or (
            current_status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED)
            and now_ts >= expires_at
        ):
            return ApprovalConflictError(
                canonical_id,
                "Approval has expired",
                current_status=ApprovalStatus.EXPIRED,
            )
        return ApprovalConflictError(
            canonical_id,
            f"Approval cannot transition from status {current_status}",
            current_status=current_status,
        )

    @staticmethod
    def claim_lock_key(account_id: str, incident_id: str, billing_period: str) -> str:
        """Return the advisory lock key serializing approval opening for one claim."""
        return (
            f"approvals:{len(account_id)}:{account_id}:"
            f"{len(incident_id)}:{incident_id}:{billing_period}"
        )

    @classmethod
    def create_from_connection(
        cls,
        conn: psycopg.Connection[object],
        record: ApprovalRecord,
    ) -> ApprovalRecord:
        """Persist a new pending ApprovalRecord via conn unless the claim has a live approval.

        The database clock stamps created_at and expires_at (created_at plus the TTL of record),
        because every later expiry check in this repository also uses the database clock.
        """
        validated = ApprovalValidator.validate_new_record(record)
        try:
            with conn.cursor() as cur:
                cur.execute(
                    cls.INSERT_APPROVAL_SQL,
                    {
                        "approval_id": validated.approval_id,
                        "tenant_id": validated.tenant_id,
                        "requester_subject": validated.requester_subject,
                        "requester_client_id": validated.requester_client_id,
                        "tool_name": validated.tool_name,
                        "arguments_sha256": validated.arguments_sha256,
                        "account_id": validated.account_id,
                        "incident_id": validated.incident_id,
                        "billing_period": validated.billing_period,
                        "policy_id": validated.policy_id,
                        "policy_version": validated.policy_version,
                        "net_credit_usd": validated.net_credit_usd,
                        "status": str(validated.status),
                        "approver_subject": validated.approver_subject,
                        "reason": validated.reason,
                        "ttl": validated.expires_at - validated.created_at,
                        "decided_at": validated.decided_at,
                    },
                )
                row = cur.fetchone()
        except psycopg.errors.UniqueViolation as exc:
            raise ApprovalConflictError(
                validated.approval_id,
                "A live approval already exists for this claim",
            ) from exc
        except psycopg.Error as exc:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_STORE_ERROR,
                "PostgreSQL approval insert failed",
                {"error_type": type(exc).__name__},
            ) from exc
        if row is None:
            raise ApprovalConflictError(validated.approval_id, "Approval ID already exists")
        return cls._row_to_record(row)

    @classmethod
    def open_claim_approval_from_connection(
        cls,
        conn: psycopg.Connection[object],
        record: ApprovalRecord,
    ) -> ApprovalRecord:
        """Open the single live approval of a claim in one PostgreSQL transaction via conn.

        The transaction first takes an advisory lock on the claim, so expiring stale live
        approvals, looking up the live one, and inserting cannot interleave per claim. Deciding
        takes no such lock, so declined approvals are looked up after the live one: an approval
        declined in between is then seen by the second lookup.
        """
        validated = ApprovalValidator.validate_new_record(record)
        claim_params = {
            "account_id": validated.account_id,
            "incident_id": validated.incident_id,
            "billing_period": validated.billing_period,
        }
        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    cls.LOCK_CLAIM_SQL,
                    {
                        "lock_key": cls.claim_lock_key(
                            validated.account_id,
                            validated.incident_id,
                            validated.billing_period,
                        )
                    },
                )
                cur.execute(cls.EXPIRE_CLAIM_APPROVALS_SQL, claim_params)
                cur.execute(cls.SELECT_LIVE_CLAIM_APPROVAL_SQL, claim_params)
                live_row = cur.fetchone()
                if live_row is None:
                    cur.execute(
                        cls.SELECT_DECLINED_DECISION_SQL,
                        {
                            **claim_params,
                            "policy_id": validated.policy_id,
                            "policy_version": validated.policy_version,
                            "net_credit_usd": validated.net_credit_usd,
                        },
                    )
                    declined_row = cur.fetchone()
                    if declined_row is not None:
                        return cls._row_to_record(declined_row)
                    return cls.create_from_connection(conn, validated)
                live = cls._row_to_record(live_row)
                if ApprovalValidator.is_same_claim_request(live, validated):
                    return live
                raise ApprovalConflictError(
                    validated.approval_id,
                    "A different live approval already exists for this claim",
                    current_status=live.status,
                )
        except ApprovalConflictError, ApprovalRepositoryError:
            raise
        except psycopg.Error as exc:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_STORE_ERROR,
                "PostgreSQL open_claim_approval transaction failed",
                {"error_type": type(exc).__name__},
            ) from exc

    @classmethod
    def get_from_connection(
        cls,
        conn: psycopg.Connection[object],
        approval_id: str,
    ) -> ApprovalRecord | None:
        """Load an approval record by UUID string via conn, or None if missing/invalid."""
        if not isinstance(approval_id, str) or not approval_id.strip():
            return None
        try:
            canonical_id = str(UUID(approval_id.strip()))
        except ValueError:
            return None
        try:
            with conn.cursor() as cur:
                cur.execute(cls.SELECT_APPROVAL_SQL, {"approval_id": canonical_id})
                row = cur.fetchone()
        except psycopg.Error as exc:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_LOAD_ERROR,
                "PostgreSQL approval lookup failed",
                {"error_type": type(exc).__name__},
            ) from exc
        if row is None:
            return None
        return cls._row_to_record(row)

    @classmethod
    def decide_from_connection(
        cls,
        conn: psycopg.Connection[object],
        approval_id: str,
        *,
        ledger: CreditLedger,
        approver_subject: str,
        approved: bool,
        reason: str | None = None,
    ) -> ApprovalRecord:
        """Record a decision and its audit row in one PostgreSQL transaction via conn.

        The audit row comes last, so the audit chain lock is taken after the approval row lock.
        """
        canonical_id = ApprovalValidator.require_uuid_str(approval_id, "approval_id")
        approver = ApprovalValidator.require_non_empty_str(approver_subject, "approver_subject")
        if not isinstance(approved, bool):
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_VALIDATION_ERROR,
                "approved must be a boolean",
            )
        normalized_reason = ApprovalValidator.validate_optional_str(reason, "reason")
        target_status = ApprovalStatus.APPROVED if approved else ApprovalStatus.DECLINED

        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    cls.DECIDE_APPROVAL_SQL,
                    {
                        "approval_id": canonical_id,
                        "status": str(target_status),
                        "approver_subject": approver,
                        "reason": normalized_reason,
                    },
                )
                row = cur.fetchone()
                if row is None:
                    raise cls._raise_conflict_from_status_row(
                        cur,
                        canonical_id,
                        approver_subject=approver,
                    )
                decided = cls._row_to_record(row)
                audit_entry = ApprovalValidator.decision_audit_entry(decided)
                if isinstance(ledger, PostgresCreditLedger):
                    PostgresCreditLedger.record_audit_from_connection(
                        conn,
                        audit_chain=ledger.audit_chain,
                        audit_entry=audit_entry,
                    )
                else:
                    ledger.record_audit(audit_entry)
                return decided
        except ApprovalConflictError, ApprovalRepositoryError:
            raise
        except psycopg.Error as exc:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_STORE_ERROR,
                "PostgreSQL approval decision update failed",
                {"error_type": type(exc).__name__},
            ) from exc

    @classmethod
    def consume_from_connection(
        cls,
        conn: psycopg.Connection[object],
        approval_id: str,
    ) -> ApprovalRecord:
        """Atomically transition an approved, non-expired approval to consumed via conn."""
        canonical_id = ApprovalValidator.require_uuid_str(approval_id, "approval_id")
        try:
            with conn.cursor() as cur:
                cur.execute(cls.CONSUME_APPROVAL_SQL, {"approval_id": canonical_id})
                row = cur.fetchone()
                if row is None:
                    raise cls._raise_conflict_from_status_row(cur, canonical_id)
                return cls._row_to_record(row)
        except ApprovalConflictError, ApprovalRepositoryError:
            raise
        except psycopg.Error as exc:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_STORE_ERROR,
                "PostgreSQL approval consume update failed",
                {"error_type": type(exc).__name__},
            ) from exc

    @classmethod
    def consume_and_settle_from_connection(
        cls,
        conn: psycopg.Connection[object],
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
        default_scope_id: str = "finops_sla_v1",
    ) -> tuple[ApprovalRecord, SettlementResult]:
        """Atomically consume approval and settle ledger in one PostgreSQL transaction."""
        canonical_id = ApprovalValidator.require_uuid_str(approval_id, "approval_id")
        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(cls.CONSUME_APPROVAL_SQL, {"approval_id": canonical_id})
                row = cur.fetchone()
                if row is None:
                    raise cls._raise_conflict_from_status_row(cur, canonical_id)
                consumed = cls._row_to_record(row)

                if isinstance(ledger, PostgresCreditLedger):
                    settlement = PostgresCreditLedger.settle_from_connection(
                        conn,
                        audit_chain=ledger.audit_chain,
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
                        default_scope_id=default_scope_id,
                    )
                else:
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
                return consumed, settlement
        except ApprovalConflictError, ApprovalRepositoryError:
            raise
        except psycopg.Error as exc:
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_STORE_ERROR,
                "PostgreSQL consume_and_settle transaction failed",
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
            raise ApprovalRepositoryError(
                EngineErrorCode.APPROVAL_LOAD_ERROR,
                "Failed to connect to PostgreSQL approval repository",
                {"error_type": type(exc).__name__},
            ) from exc
        # Advisory locks need a fresh snapshot per statement, whatever the server default is.
        conn.isolation_level = psycopg.IsolationLevel.READ_COMMITTED
        return conn

    def create(self, record: ApprovalRecord) -> ApprovalRecord:
        """Persist a new pending ApprovalRecord in PostgreSQL."""
        with self._connect() as conn:
            return self.create_from_connection(conn, record)

    def open_claim_approval(self, record: ApprovalRecord) -> ApprovalRecord:
        """Open the single live approval of the claim of record in PostgreSQL."""
        with self._connect() as conn:
            return self.open_claim_approval_from_connection(conn, record)

    def get(self, approval_id: str) -> ApprovalRecord | None:
        """Load an ApprovalRecord from PostgreSQL by approval_id."""
        with self._connect() as conn:
            return self.get_from_connection(conn, approval_id)

    def decide(
        self,
        approval_id: str,
        *,
        ledger: CreditLedger,
        approver_subject: str,
        approved: bool,
        reason: str | None = None,
    ) -> ApprovalRecord:
        """Atomically decide a pending approval and record its audit row in PostgreSQL."""
        with self._connect() as conn:
            return self.decide_from_connection(
                conn,
                approval_id,
                ledger=ledger,
                approver_subject=approver_subject,
                approved=approved,
                reason=reason,
            )

    def consume(self, approval_id: str) -> ApprovalRecord:
        """Atomically consume an approved approval in PostgreSQL."""
        with self._connect() as conn:
            return self.consume_from_connection(conn, approval_id)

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
        """Atomically consume the approval and settle the credit ledger in one transaction."""
        with self._connect() as conn:
            return self.consume_and_settle_from_connection(
                conn,
                approval_id,
                ledger=ledger,
                account_id=account_id,
                incident_id=incident_id,
                billing_period=billing_period,
                net_credit_usd=net_credit_usd,
                expected_settled_total_usd=expected_settled_total_usd,
                trace_id=trace_id,
                tenant_id=tenant_id,
                principal_subject=principal_subject,
                audit_entry=audit_entry,
                default_scope_id=self._default_scope_id,
            )
