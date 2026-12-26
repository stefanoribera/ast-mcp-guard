"""Keyed hash chain over execution_audit_log, shared by the writer and the verifier.

This module is the only definition of the canonical form of an audit row. Changing it makes
every chain written before the change unverifiable.
"""

import hashlib
import hmac
import json
from datetime import UTC
from decimal import Decimal
from typing import ClassVar, NoReturn

from pydantic import SecretStr

from ast_mcp_guard.engine.errors import CreditLedgerError, EngineErrorCode
from ast_mcp_guard.ledger.ports import RecordedAuditRow


class AuditChain:
    """Computes the HMAC-SHA256 that links each audit row to the one before it.

    The hash is keyed: whoever can write to the database but does not hold the key cannot
    compute a valid hash. A chain can only be verified with the key that wrote it.
    """

    MIN_KEY_BYTES: ClassVar[int] = 32
    GENESIS_HASH: ClassVar[bytes] = bytes(32)

    def __init__(self, key: SecretStr) -> None:
        """Bind the chain to its HMAC key of at least 32 UTF-8 bytes."""
        raw_key = key.get_secret_value() if isinstance(key, SecretStr) else ""
        if not raw_key.strip() or len(raw_key.encode("utf-8")) < self.MIN_KEY_BYTES:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                f"Audit HMAC key must be at least {self.MIN_KEY_BYTES} UTF-8 bytes",
            )
        self._key = raw_key.encode("utf-8")

    @staticmethod
    def _reject_non_integer(token: str) -> NoReturn:
        raise CreditLedgerError(
            EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN,
            "Audit JSON columns may contain no numbers other than integers",
        )

    @classmethod
    def _parse_json_column(cls, raw_json: str) -> object:
        return json.loads(
            raw_json,
            parse_float=cls._reject_non_integer,
            parse_constant=cls._reject_non_integer,
        )

    @staticmethod
    def _format_usd(amount: Decimal | None) -> str | None:
        return None if amount is None else format(amount, "f")

    @classmethod
    def canonical_row(cls, row: RecordedAuditRow, *, chain_seq: int, prev_hash: bytes) -> bytes:
        """Return the canonical JSON of every execution_audit_log column except row_hash.

        Keys are the column names, sorted, without whitespace, in ASCII. JSON columns enter as
        objects rather than as text, because jsonb keeps neither key order nor spacing.
        """
        try:
            return json.dumps(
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
                    "gross_credit_usd": cls._format_usd(row.gross_credit_usd),
                    "net_credit_usd": cls._format_usd(row.net_credit_usd),
                    "requires_human_approval": row.requires_human_approval,
                    "approval_verified": row.approval_verified,
                    "approver_id": row.approver_id,
                    "evaluation_context": cls._parse_json_column(row.evaluation_context_json),
                    "decision_payload": cls._parse_json_column(row.decision_payload_json),
                    "evaluated_at": row.evaluated_at.astimezone(UTC).isoformat(
                        timespec="microseconds"
                    ),
                    "prev_hash": prev_hash.hex(),
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")
        except (ValueError, RecursionError) as exc:
            raise CreditLedgerError(
                EngineErrorCode.LEDGER_VALIDATION_ERROR,
                "Audit row has no canonical form",
            ) from exc

    def row_hash(self, row: RecordedAuditRow, *, chain_seq: int, prev_hash: bytes) -> bytes:
        """Return the 32-byte HMAC-SHA256 of the canonical row."""
        message = self.canonical_row(row, chain_seq=chain_seq, prev_hash=prev_hash)
        return hmac.new(self._key, message, hashlib.sha256).digest()
