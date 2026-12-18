"""Regression tests for audit finding C4 (no authentication on /mcp).

See docs/security/AUDIT-2026-12.md (C4) and docs/security/REMEDIATION-PLAN.md (section C4).
Milestone M-SEC-1 removes the xfail marker; it is strict, so a fix that lands
without removing it also fails the suite.
"""

from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sec_contract import Contract, SecurityHarness, list_tools

pytestmark = pytest.mark.xfail(strict=True, reason="C4 open: docs/security/AUDIT-2026-12.md#c4")


def test_mcp_requires_bearer_token(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path, with_facts=False)
    with harness.client() as client:
        status, _, headers = list_tools(client, None)
        assert status == 401
        assert "resource_metadata" in headers.get("www-authenticate", "")

        status, payload, _ = list_tools(client, harness.mint(subject="agent-1"))
        assert status == 200
        assert "result" in payload


def test_rejects_forged_expired_and_misaddressed_tokens(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path, with_facts=False)
    rejected = (
        harness.mint(subject="agent-1", audience="https://other-service.example.test/mcp"),
        harness.mint(subject="agent-1", issuer="https://evil-idp.example.test"),
        harness.mint(subject="agent-1", ttl_seconds=-60),
        harness.mint(subject="agent-1", signing_key=Ed25519PrivateKey.generate()),
        harness.mint(subject="agent-1", tenant=None),
        "not-a-jwt",
    )
    with harness.client() as client:
        for bearer in rejected:
            status, _, _ = list_tools(client, bearer)
            assert status == 401


def test_rejects_unsigned_alg_none_token(tmp_path: Path) -> None:
    import jwt

    harness = SecurityHarness(tmp_path, with_facts=False)
    unsigned = jwt.encode(
        {
            "iss": Contract.ISSUER,
            "aud": Contract.RESOURCE_URL,
            "sub": "agent-1",
            "tenant_id": Contract.TENANT_ALPHA,
            "scope": Contract.EVALUATE_SCOPE,
            "iat": 0,
            "exp": 4_102_444_800,
        },
        key=None,
        algorithm="none",
    )
    with harness.client() as client:
        status, _, _ = list_tools(client, unsigned)
        assert status == 401


def test_missing_scope_is_forbidden(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path, with_facts=False)
    with harness.client() as client:
        status, _, _ = list_tools(client, harness.mint(subject="agent-1", scopes=()))
        assert status == 403


def test_protected_resource_metadata_is_published(tmp_path: Path) -> None:
    harness = SecurityHarness(tmp_path, with_facts=False)
    with harness.client() as client:
        resp = client.get("/.well-known/oauth-protected-resource/mcp")
        assert resp.status_code == 200
        metadata = resp.json()
        assert metadata["resource"].rstrip("/") == Contract.RESOURCE_URL
        assert any(
            str(server).rstrip("/") == Contract.ISSUER
            for server in metadata["authorization_servers"]
        )


def test_auth_and_origin_settings_load_from_env() -> None:
    import secrets

    from ast_mcp_guard.mcp.config import MCPServerConfig

    public_pem = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    config = MCPServerConfig.from_env(
        {
            "AST_MCP_GUARD_HMAC_SECRET": secrets.token_hex(32),
            "AST_MCP_GUARD_OAUTH_ISSUER": Contract.ISSUER,
            "AST_MCP_GUARD_RESOURCE_URL": Contract.RESOURCE_URL,
            "AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM": public_pem,
            "AST_MCP_GUARD_REQUIRE_ORIGIN": "true",
        }
    )
    assert config.require_origin is True
    assert config.oauth_algorithms == ("EdDSA",)
    assert Contract.EVALUATE_SCOPE in config.required_scopes
