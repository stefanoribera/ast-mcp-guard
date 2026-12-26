"""Tests for the audit hash chain: canonical form, key handling, verifier, and exit codes."""

import hashlib
import hmac
import json
import secrets
from dataclasses import fields, replace
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import SecretStr

from ast_mcp_guard.engine import CreditLedgerError
from ast_mcp_guard.ledger import AuditChain, RecordedAuditRow
from ast_mcp_guard.ledger.verify_audit import (
    AuditChainBrokenError,
    AuditChainVerifier,
    AuditVerifierConfigError,
    ChainHead,
    ChainProblem,
    main,
)
from ast_mcp_guard.mcp import MCPConfigError, MCPConfigMissingSecretError, MCPServerConfig

KEY = "audit-chain-test-key-0123456789abcdef"
GENESIS = bytes(32)


def _row(**changes: object) -> RecordedAuditRow:
    row = RecordedAuditRow(
        audit_id="019b1234-5678-7abc-8def-0123456789ab",
        trace_id="trace-1",
        tenant_id="tenant-alpha",
        principal_subject="agent-ñ",
        account_id="acct_ALPHA0001",
        incident_id="inc_ALPHA0001",
        billing_period="2026-12",
        scope_id="finops_sla_v1",
        matched_rule_id=None,
        decision_code="approver_decision",
        outcome="approved",
        gross_credit_usd=None,
        net_credit_usd=Decimal("1000.00"),
        requires_human_approval=True,
        approval_verified=True,
        approver_id="approver-1",
        evaluation_context_json='{"b":1,"a":{"d":null,"c":[true,"x"]}}',
        decision_payload_json='{"reason":"Vérifié"}',
        evaluated_at=datetime(2026, 12, 25, 10, 0, 0, 120, tzinfo=UTC),
    )
    return replace(row, **changes)  # type: ignore[arg-type]


def test_canonical_form_is_fixed() -> None:
    """A change of these bytes makes every existing chain unverifiable."""
    expected = (
        b'{"account_id":"acct_ALPHA0001","approval_verified":true,"approver_id":"approver-1",'
        b'"audit_id":"019b1234-5678-7abc-8def-0123456789ab","billing_period":"2026-12",'
        b'"chain_seq":1,"decision_code":"approver_decision",'
        b'"decision_payload":{"reason":"V\\u00e9rifi\\u00e9"},'
        b'"evaluated_at":"2026-12-25T10:00:00.000120+00:00",'
        b'"evaluation_context":{"a":{"c":[true,"x"],"d":null},"b":1},"gross_credit_usd":null,'
        b'"incident_id":"inc_ALPHA0001","matched_rule_id":null,"net_credit_usd":"1000.00",'
        b'"outcome":"approved","prev_hash":"' + b"0" * 64 + b'",'
        b'"principal_subject":"agent-\\u00f1","requires_human_approval":true,'
        b'"scope_id":"finops_sla_v1","tenant_id":"tenant-alpha","trace_id":"trace-1"}'
    )
    assert AuditChain.canonical_row(_row(), chain_seq=1, prev_hash=GENESIS) == expected
    assert (
        AuditChain(SecretStr(KEY)).row_hash(_row(), chain_seq=1, prev_hash=GENESIS)
        == hmac.new(KEY.encode(), expected, hashlib.sha256).digest()
    )


def test_canonical_form_ignores_only_json_layout_and_time_zone() -> None:
    chain = AuditChain(SecretStr(KEY))
    reference = chain.row_hash(_row(), chain_seq=1, prev_hash=GENESIS)

    # jsonb returns other key order, other spacing, and unescaped characters.
    same = _row(
        evaluation_context_json='{"a": {"c": [true, "x"], "d": null}, "b": 1}',
        decision_payload_json='{"reason": "V\\u00e9rifi\\u00e9"}',
        evaluated_at=_row().evaluated_at.astimezone(timezone(timedelta(hours=-5))),
    )
    assert chain.row_hash(same, chain_seq=1, prev_hash=GENESIS) == reference

    # Every column counts, and so does a changed type inside a JSON column.
    changes: dict[str, object] = {
        "audit_id": "019b1234-5678-7abc-8def-0123456789ac",
        "gross_credit_usd": Decimal("0.00"),
        "net_credit_usd": Decimal("-1000.00"),
        "requires_human_approval": False,
        "approval_verified": False,
        "matched_rule_id": "",
        "evaluation_context_json": '{"b":"1","a":{"d":null,"c":[true,"x"]}}',
        "decision_payload_json": '{"reason":null}',
        "evaluated_at": _row().evaluated_at + timedelta(microseconds=1),
    }
    hashes = {reference}
    for field in fields(RecordedAuditRow):
        changed = _row(**{field.name: changes.get(field.name, "changed")})
        hashes.add(chain.row_hash(changed, chain_seq=1, prev_hash=GENESIS))
    hashes.add(chain.row_hash(_row(), chain_seq=2, prev_hash=GENESIS))
    hashes.add(chain.row_hash(_row(), chain_seq=1, prev_hash=bytes([1]) + bytes(31)))
    hashes.add(AuditChain(SecretStr(KEY + "x")).row_hash(_row(), chain_seq=1, prev_hash=GENESIS))
    assert len(hashes) == len(fields(RecordedAuditRow)) + 4


@pytest.mark.parametrize(
    "raw_json", ['{"a":1.0}', '{"a":NaN}', "not json", '{"a":' + "[" * 200_000]
)
def test_json_that_no_writer_produces_has_no_canonical_form(raw_json: str) -> None:
    with pytest.raises(CreditLedgerError):
        AuditChain.canonical_row(
            _row(decision_payload_json=raw_json), chain_seq=1, prev_hash=GENESIS
        )


@pytest.mark.parametrize("key", [SecretStr("x" * 31), SecretStr(" " * 40), SecretStr(""), None])
def test_chain_rejects_a_weak_or_missing_key(key: SecretStr | None) -> None:
    with pytest.raises(CreditLedgerError) as weak_exc:
        AuditChain(key)  # type: ignore[arg-type]
    assert "xxx" not in str(weak_exc.value)
    # 32 bytes, not 32 characters.
    AuditChain(SecretStr("ñ" * 16))


def _stored_rows(count: int, key: str = KEY) -> list[dict[str, object]]:
    """Return count chained rows in the shape of AuditChainVerifier.SELECT_CHAIN_SQL."""
    chain = AuditChain(SecretStr(key))
    rows: list[dict[str, object]] = []
    prev_hash = GENESIS
    for seq in range(1, count + 1):
        row = _row(trace_id=f"trace-{seq}")
        row_hash = chain.row_hash(row, chain_seq=seq, prev_hash=prev_hash)
        rows.append(
            {
                "chain_seq": seq,
                "prev_hash": prev_hash,
                "row_hash": row_hash,
                **{field.name: getattr(row, field.name) for field in fields(row)},
                "evaluated_at": "2026-12-25 10:00:00.00012+00",
            }
        )
        prev_hash = row_hash
    return rows


def _verify(rows: list[dict[str, object]], expected_head: ChainHead | None = None) -> ChainHead:
    return AuditChainVerifier(AuditChain(SecretStr(KEY))).verify_rows(rows, expected_head)


def _head_at(rows: list[dict[str, object]], seq: int) -> ChainHead:
    row_hash = rows[seq - 1]["row_hash"]
    assert isinstance(row_hash, bytes)
    return ChainHead(seq=seq, row_hash=row_hash)


def test_verifier_accepts_an_intact_chain_and_any_of_its_heads() -> None:
    rows = _stored_rows(3)
    empty = ChainHead(seq=0, row_hash=GENESIS)
    assert _verify([]) == empty
    assert _verify([], empty) == empty
    for expected in (None, empty, *(_head_at(rows, seq) for seq in (1, 2, 3))):
        assert _verify(rows, expected) == _head_at(rows, 3)
    assert ChainHead.parse(str(_head_at(rows, 3))) == _head_at(rows, 3)


@pytest.mark.parametrize(
    ("seq", "changes", "bad_seq", "problem"),
    [
        (2, {"net_credit_usd": Decimal("1.00")}, 2, ChainProblem.CHANGED_ROW),
        (2, {"net_credit_usd": Decimal("NaN")}, 2, ChainProblem.CHANGED_ROW),
        (2, {"decision_payload_json": "{}"}, 2, ChainProblem.CHANGED_ROW),
        (2, {"decision_payload_json": None}, 2, ChainProblem.CHANGED_ROW),
        (2, {"evaluated_at": "infinity"}, 2, ChainProblem.CHANGED_ROW),
        (2, {"evaluated_at": "2026-12-25 10:00:00.00012+00 BC"}, 2, ChainProblem.CHANGED_ROW),
        (2, {"row_hash": bytes(32)}, 2, ChainProblem.CHANGED_ROW),
        (2, {"row_hash": None}, 2, ChainProblem.CHANGED_ROW),
        (2, {"prev_hash": bytes(32)}, 2, ChainProblem.BROKEN_LINK),
        (1, {"prev_hash": b"\x01" * 32}, 1, ChainProblem.BROKEN_LINK),
        (3, {"chain_seq": 2}, 2, ChainProblem.BROKEN_LINK),
        (3, {"chain_seq": 9}, 3, ChainProblem.MISSING_ROW),
        (3, {"chain_seq": None}, 3, ChainProblem.BROKEN_LINK),
    ],
)
def test_verifier_names_the_first_bad_row(
    seq: int, changes: dict[str, object], bad_seq: int, problem: ChainProblem
) -> None:
    rows = _stored_rows(3)
    rows[seq - 1] |= changes
    with pytest.raises(AuditChainBrokenError) as broken:
        _verify(rows)
    assert (broken.value.seq, broken.value.problem) == (bad_seq, problem)


def test_verifier_detects_missing_rows_and_needs_the_head_for_the_newest() -> None:
    rows = _stored_rows(4)
    for remaining, missing_seq in ((rows[1:], 1), (rows[:1] + rows[2:], 2)):
        with pytest.raises(AuditChainBrokenError) as gap:
            _verify(remaining)
        assert (gap.value.seq, gap.value.problem) == (missing_seq, ChainProblem.MISSING_ROW)

    head = _head_at(rows, 4)
    assert _verify(rows[:2]).seq == 2
    with pytest.raises(AuditChainBrokenError) as truncated:
        _verify(rows[:2], head)
    assert (truncated.value.seq, truncated.value.problem) == (3, ChainProblem.MISSING_ROW)

    # The key holder can rewrite the whole chain, but not to the same head.
    other_head = replace(head, row_hash=bytes(32))
    with pytest.raises(AuditChainBrokenError) as rewritten:
        _verify(rows, other_head)
    assert (rewritten.value.seq, rewritten.value.problem) == (4, ChainProblem.CHANGED_ROW)

    # Rows written with another key do not verify at all.
    with pytest.raises(AuditChainBrokenError) as other_key:
        _verify(_stored_rows(2, key="another-" + KEY))
    assert (other_key.value.seq, other_key.value.problem) == (1, ChainProblem.CHANGED_ROW)


@pytest.mark.parametrize("text", ["", "5", "5:abc", "-1:" + "0" * 64, "5:" + "g" * 64, "05:"])
def test_malformed_expected_head_is_a_usage_error(text: str) -> None:
    with pytest.raises(AuditVerifierConfigError):
        ChainHead.parse(text)
    assert main([f"--expect-head={text}"], env={}) == 2


def test_command_reports_verdicts_and_exit_codes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = _stored_rows(2)
    dsn = "postgresql://auditor:db-password@localhost:5432/guard"
    env = {"AST_MCP_GUARD_AUDIT_DSN": dsn, "AST_MCP_GUARD_AUDIT_HMAC_KEY": KEY}

    def verify_stored_rows(
        self: AuditChainVerifier, used_dsn: str, expected_head: ChainHead | None = None
    ) -> ChainHead:
        assert used_dsn == dsn
        return self.verify_rows(rows, expected_head)

    monkeypatch.setattr(AuditChainVerifier, "verify_database", verify_stored_rows)
    head = str(_head_at(rows, 2))
    assert main([], env=env) == 0
    assert capsys.readouterr().out == f"Audit chain is intact: rows=2 head={head}\n"
    assert main(["--expect-head", head], env=env) == 0
    rows.pop()
    capsys.readouterr()
    assert main(["--expect-head", head], env=env) == 1
    assert capsys.readouterr().out == "Audit chain is broken: missing row at seq 2\n"


@pytest.mark.parametrize(
    "changes",
    [
        {"AST_MCP_GUARD_AUDIT_DSN": None},
        {"AST_MCP_GUARD_AUDIT_DSN": "  "},
        {"AST_MCP_GUARD_AUDIT_DSN": "mysql://auditor:db-password@localhost/guard"},
        {"AST_MCP_GUARD_AUDIT_DSN": "postgresql://auditor:db-password@localhost:bad/guard"},
        # Port 1 refuses the connection.
        {"AST_MCP_GUARD_AUDIT_DSN": "postgresql://auditor:db-password@127.0.0.1:1/guard"},
        {"AST_MCP_GUARD_AUDIT_HMAC_KEY": None},
        {"AST_MCP_GUARD_AUDIT_HMAC_KEY": "short-audit-key"},
    ],
)
def test_command_cannot_check_without_valid_settings(
    changes: dict[str, str | None], capsys: pytest.CaptureFixture[str]
) -> None:
    env = {
        "AST_MCP_GUARD_AUDIT_DSN": "postgresql://auditor:db-password@127.0.0.1:1/guard",
        "AST_MCP_GUARD_AUDIT_HMAC_KEY": KEY,
        **changes,
    }
    assert main([], env={name: value for name, value in env.items() if value is not None}) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("Audit chain was not checked: ")
    for secret in ("db-password", "auditor", KEY, "short-audit-key"):
        assert secret not in captured.err


def test_config_requires_a_strong_audit_key_only_with_a_database() -> None:
    env = {
        "AST_MCP_GUARD_HMAC_SECRET": secrets.token_hex(32),
        "AST_MCP_GUARD_OAUTH_ISSUER": "https://idp.example.test",
        "AST_MCP_GUARD_RESOURCE_URL": "http://localhost:8000/mcp",
        "AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM": Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii"),
    }
    dsn = {"AST_MCP_GUARD_POSTGRES_DSN": "postgresql://ast_guard_app:pw@localhost:5432/guard"}

    assert MCPServerConfig.from_env(env).audit_hmac_key is None
    with pytest.raises(MCPConfigMissingSecretError) as missing:
        MCPServerConfig.from_env({**env, **dsn})
    assert missing.value.details == {"env_var": "AST_MCP_GUARD_AUDIT_HMAC_KEY"}

    # A key that is set must be valid, with or without a database.
    for database in ({}, dsn):
        for weak_key in ("", " " * 40, "x" * 31):
            with pytest.raises(MCPConfigError) as weak:
                MCPServerConfig.from_env(
                    {**env, **database, "AST_MCP_GUARD_AUDIT_HMAC_KEY": weak_key}
                )
            assert weak.value.message.startswith("Audit HMAC key must")
            assert "xxx" not in str(weak.value)

    config = MCPServerConfig.from_env({**env, **dsn, "AST_MCP_GUARD_AUDIT_HMAC_KEY": KEY})
    assert config.audit_hmac_key is not None
    assert config.audit_hmac_key.get_secret_value() == KEY
    assert KEY not in repr(config)
    assert KEY not in json.dumps(config.model_dump(mode="json"))
