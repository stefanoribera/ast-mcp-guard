"""Command-line verifier for the hash chain of execution_audit_log.

    python -m ast_mcp_guard.ledger.verify_audit [--expect-head SEQ:HEX]

AST_MCP_GUARD_AUDIT_DSN names a database role that may SELECT the whole table; the server's own
role may not. AST_MCP_GUARD_AUDIT_HMAC_KEY is the key that wrote the chain.

Exit codes: 0 the chain is intact, 1 it is not, 2 it could not be checked.

A chain whose newest rows were deleted is still intact. Only --expect-head, with a head recorded
earlier outside the database, detects that.
"""

import argparse
import os
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import ClassVar

import psycopg
from psycopg.rows import dict_row
from pydantic import SecretStr

from ast_mcp_guard.engine.errors import CreditLedgerError
from ast_mcp_guard.ledger.audit_chain import AuditChain
from ast_mcp_guard.ledger.ports import RecordedAuditRow


class AuditVerifierConfigError(Exception):
    """Raised when the environment or the arguments of the verifier are missing or invalid."""


class ChainProblem(StrEnum):
    """What is wrong at the first bad position of a chain."""

    CHANGED_ROW = "changed row"
    BROKEN_LINK = "broken link"
    MISSING_ROW = "missing row"


class AuditChainBrokenError(Exception):
    """Raised at the first position where the stored rows do not form the expected chain."""

    def __init__(self, seq: int, problem: ChainProblem) -> None:
        """Initialize the error with the first bad chain_seq and the kind of problem."""
        self.seq = seq
        self.problem = problem
        super().__init__(f"{problem} at seq {seq}")


@dataclass(frozen=True, slots=True)
class ChainHead:
    """Position and hash of one chain row; seq 0 with the all-zero hash is the empty chain."""

    TEXT_RE: ClassVar[re.Pattern[str]] = re.compile(r"(0|[1-9][0-9]{0,18}):([0-9a-fA-F]{64})")

    seq: int
    row_hash: bytes

    @classmethod
    def parse(cls, text: str) -> ChainHead:
        """Parse SEQ:HEX, as printed by the verifier."""
        match = cls.TEXT_RE.fullmatch(text)
        if match is None:
            raise AuditVerifierConfigError(
                "--expect-head must be SEQ:HEX with a 64-digit hexadecimal hash"
            )
        return cls(seq=int(match[1]), row_hash=bytes.fromhex(match[2]))

    def __str__(self) -> str:
        """Format the head as SEQ:HEX."""
        return f"{self.seq}:{self.row_hash.hex()}"


class AuditChainVerifier:
    """Recomputes every hash of the chain and checks its links and numbering."""

    ENV_AUDIT_DSN: ClassVar[str] = "AST_MCP_GUARD_AUDIT_DSN"
    ENV_AUDIT_HMAC_KEY: ClassVar[str] = "AST_MCP_GUARD_AUDIT_HMAC_KEY"
    CONNECT_TIMEOUT_SECONDS: ClassVar[int] = 5
    FETCH_SIZE: ClassVar[int] = 1000

    # The two settings fix the text form of evaluated_at.
    SESSION_FORMAT_SQL: ClassVar[str] = """
SELECT set_config('TimeZone', 'UTC', TRUE), set_config('DateStyle', 'ISO', TRUE);
""".strip()

    # The columns are named after the fields of RecordedAuditRow. Text casts keep values that Python
    # cannot represent, such as an infinite timestamp, from failing inside the driver, where the
    # bad row could not be named.
    SELECT_CHAIN_SQL: ClassVar[str] = """
SELECT
    chain_seq,
    prev_hash,
    row_hash,
    audit_id::text AS audit_id,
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
    evaluation_context::text AS evaluation_context_json,
    decision_payload::text AS decision_payload_json,
    evaluated_at::text AS evaluated_at
FROM execution_audit_log
ORDER BY chain_seq;
""".strip()

    def __init__(self, chain: AuditChain) -> None:
        """Bind the verifier to the chain that holds the HMAC key."""
        self._chain = chain

    def verify_database(self, dsn: str, expected_head: ChainHead | None = None) -> ChainHead:
        """Verify the chain stored in the database at dsn in a read-only transaction."""
        with psycopg.connect(dsn, connect_timeout=self.CONNECT_TIMEOUT_SECONDS) as conn:
            conn.read_only = True
            conn.execute(self.SESSION_FORMAT_SQL)
            with conn.cursor(name="audit_chain", row_factory=dict_row) as cur:
                cur.itersize = self.FETCH_SIZE
                cur.execute(self.SELECT_CHAIN_SQL)
                return self.verify_rows(cur, expected_head)

    def verify_rows(
        self,
        rows: Iterable[Mapping[str, object]],
        expected_head: ChainHead | None = None,
    ) -> ChainHead:
        """Return the head of an intact chain, or raise AuditChainBrokenError.

        rows are the results of SELECT_CHAIN_SQL, in chain order.
        """
        head = ChainHead(seq=0, row_hash=AuditChain.GENESIS_HASH)
        self._check_expected_head(head, expected_head)
        for row in rows:
            seq, next_seq = row["chain_seq"], head.seq + 1
            if not isinstance(seq, int):
                raise AuditChainBrokenError(next_seq, ChainProblem.BROKEN_LINK)
            if seq > next_seq:
                raise AuditChainBrokenError(next_seq, ChainProblem.MISSING_ROW)
            if seq < next_seq or row["prev_hash"] != head.row_hash:
                raise AuditChainBrokenError(seq, ChainProblem.BROKEN_LINK)
            expected_hash = self._expected_hash(row, chain_seq=seq, prev_hash=head.row_hash)
            if expected_hash is None or row["row_hash"] != expected_hash:
                raise AuditChainBrokenError(seq, ChainProblem.CHANGED_ROW)
            head = ChainHead(seq=seq, row_hash=expected_hash)
            self._check_expected_head(head, expected_head)
        if expected_head is not None and expected_head.seq > head.seq:
            raise AuditChainBrokenError(head.seq + 1, ChainProblem.MISSING_ROW)
        return head

    @staticmethod
    def _check_expected_head(head: ChainHead, expected_head: ChainHead | None) -> None:
        if expected_head is not None and expected_head.seq == head.seq and expected_head != head:
            raise AuditChainBrokenError(head.seq, ChainProblem.CHANGED_ROW)

    def _expected_hash(
        self,
        row: Mapping[str, object],
        *,
        chain_seq: int,
        prev_hash: bytes,
    ) -> bytes | None:
        """Return the hash that row should have, or None if no writer can have produced it."""
        values = {
            name: value
            for name, value in row.items()
            if name not in ("chain_seq", "prev_hash", "row_hash", "evaluated_at")
        }
        try:
            return self._chain.row_hash(
                RecordedAuditRow(
                    evaluated_at=datetime.fromisoformat(str(row["evaluated_at"])),
                    **values,
                ),
                chain_seq=chain_seq,
                prev_hash=prev_hash,
            )
        except CreditLedgerError, TypeError, ValueError:
            return None


def _require_env(source: Mapping[str, str], name: str) -> str:
    value = source.get(name, "")
    if not value.strip():
        raise AuditVerifierConfigError(f"Environment variable {name} must be set and not empty")
    return value


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    """Verify the chain, print the verdict, and return the exit code."""
    parser = argparse.ArgumentParser(description="Verify the hash chain of the audit log.")
    parser.add_argument(
        "--expect-head",
        metavar="SEQ:HEX",
        help="fail unless this row exists with this hash; detects deletion of the newest rows",
    )
    args = parser.parse_args(argv)
    source = os.environ if env is None else env

    try:
        expected_head = ChainHead.parse(args.expect_head) if args.expect_head is not None else None
        dsn = _require_env(source, AuditChainVerifier.ENV_AUDIT_DSN).strip()
        if not dsn.startswith(("postgresql://", "postgres://")):
            raise AuditVerifierConfigError(
                f"{AuditChainVerifier.ENV_AUDIT_DSN} must be a postgresql:// or postgres:// URI"
            )
        chain = AuditChain(SecretStr(_require_env(source, AuditChainVerifier.ENV_AUDIT_HMAC_KEY)))
        head = AuditChainVerifier(chain).verify_database(dsn, expected_head)
    except AuditChainBrokenError as exc:
        sys.stdout.write(f"Audit chain is broken: {exc}\n")
        return 1
    except (AuditVerifierConfigError, CreditLedgerError) as exc:
        sys.stderr.write(f"Audit chain was not checked: {exc}\n")
        return 2
    except (psycopg.Error, UnicodeError) as exc:
        # The message can quote parts of the DSN.
        sys.stderr.write(f"Audit chain was not checked: {type(exc).__name__}\n")
        return 2
    sys.stdout.write(f"Audit chain is intact: rows={head.seq} head={head}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
