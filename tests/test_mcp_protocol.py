"""Protocol, security, and MRTR round-trip tests for the MCP 2026-07-28 server."""

import ast
import asyncio
import base64
import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mcp.shared.exceptions import MCPError
from mcp.shared.inbound import encode_header_value
from mcp.types.jsonrpc import INVALID_REQUEST
from pydantic import SecretStr

from ast_mcp_guard.facts import JsonFixtureFactsProvider
from ast_mcp_guard.mcp import (
    ApprovalGate,
    AuthenticatedPrincipal,
    JWTAccessTokenVerifier,
    MCPConfigError,
    MCPConfigMissingSecretError,
    MCPGuardErrorCode,
    MCPServerConfig,
    create_app,
    current_principal,
)

PROTOCOL_VERSION = "2026-07-28"
TEST_BASE_URL = "http://localhost:8000"
TEST_ISSUER = "https://idp.example.test"
TEST_RESOURCE_URL = "http://localhost:8000/mcp"
TEST_TENANT_ID = "tenant-protocol-test"


@cache
def _session_keypair() -> tuple[Ed25519PrivateKey, str]:
    signing_key = Ed25519PrivateKey.generate()
    public_pem = (
        signing_key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    return signing_key, public_pem


def _mint_token(
    *,
    subject: str = "agent-protocol-test",
    tenant_id: str = TEST_TENANT_ID,
    scopes: tuple[str, ...] = ("sla:evaluate",),
    issuer: str = TEST_ISSUER,
    audience: str | list[str] = TEST_RESOURCE_URL,
    client_id: str | None = "client-protocol-test",
) -> str:
    signing_key, _ = _session_keypair()
    now = int(time.time())
    claims: dict[str, object] = {
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "tenant_id": tenant_id,
        "scope": " ".join(scopes),
        "iat": now,
        "exp": now + 300,
        "jti": secrets.token_hex(8),
    }
    if client_id is not None:
        claims["client_id"] = client_id
    return jwt.encode(claims, signing_key, algorithm="EdDSA")


def _client(app: FastAPI, *, base_url: str = TEST_BASE_URL) -> TestClient:
    return TestClient(app, base_url=base_url)


def _make_config(
    *,
    require_origin: bool = False,
    approval_ttl_seconds: int = 300,
    max_steps_per_trace: int = 5,
    max_request_body_bytes: int = 1_048_576,
    oauth_issuer: str = TEST_ISSUER,
    resource_server_url: str = TEST_RESOURCE_URL,
    oauth_public_key_pem: str | None = None,
    oauth_algorithms: tuple[str, ...] = ("EdDSA",),
    allowed_hosts: tuple[str, ...] = ("127.0.0.1:*", "localhost:*", "[::1]:*"),
) -> MCPServerConfig:
    _, default_public_pem = _session_keypair()
    return MCPServerConfig(
        hmac_secret=SecretStr(secrets.token_hex(32)),
        oauth_issuer=oauth_issuer,
        resource_server_url=resource_server_url,
        oauth_public_key_pem=(
            oauth_public_key_pem if oauth_public_key_pem is not None else default_public_pem
        ),
        oauth_algorithms=oauth_algorithms,
        require_origin=require_origin,
        allowed_hosts=allowed_hosts,
        approval_ttl_seconds=approval_ttl_seconds,
        max_steps_per_trace=max_steps_per_trace,
        max_request_body_bytes=max_request_body_bytes,
    )


def _envelope_meta() -> dict[str, object]:
    return {
        "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
    }


def _mcp_headers(
    *,
    method: str,
    name: str | None = None,
    origin: str | None = "http://localhost:8000",
    protocol_version: str = PROTOCOL_VERSION,
    bearer: str | None = None,
    include_auth: bool = True,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": protocol_version,
        "Mcp-Method": method,
    }
    if include_auth:
        token_value = bearer if bearer is not None else _mint_token()
        headers["Authorization"] = f"Bearer {token_value}"
    if origin is not None:
        headers["Origin"] = origin
    if name is not None:
        headers["Mcp-Name"] = encode_header_value(name)
    if extra:
        headers.update(extra)
    return headers


def _tools_list_body(req_id: int = 1) -> dict[str, object]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/list",
        "params": {"_meta": _envelope_meta()},
    }


def _tools_call_body(
    *,
    name: str,
    arguments: dict[str, object],
    req_id: int = 1,
    input_responses: dict[str, object] | None = None,
    request_state: str | None = None,
) -> dict[str, object]:
    params: dict[str, object] = {
        "name": name,
        "arguments": arguments,
        "_meta": _envelope_meta(),
    }
    if input_responses is not None:
        params["inputResponses"] = input_responses
    if request_state is not None:
        params["requestState"] = request_state
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": params,
    }


def _default_billing_period() -> str:
    return (datetime.now(UTC) - timedelta(days=2)).strftime("%Y-%m")


def _make_facts_provider() -> JsonFixtureFactsProvider:
    closed_at = datetime.now(UTC) - timedelta(days=2)
    period = closed_at.strftime("%Y-%m")
    closed_iso = closed_at.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    payload = {
        "accounts": [
            {
                "account_id": "acct_PROTO0001",
                "tenant_id": TEST_TENANT_ID,
                "status": "active",
                "service_tier": "enterprise_standard",
            },
            {
                "account_id": "acct_PROTO0002",
                "tenant_id": TEST_TENANT_ID,
                "status": "active",
                "service_tier": "enterprise_standard",
            },
            {
                "account_id": "acct_PROTO0003",
                "tenant_id": TEST_TENANT_ID,
                "status": "active",
                "service_tier": "enterprise_standard",
            },
            {
                "account_id": "acct_PROTO0004",
                "tenant_id": TEST_TENANT_ID,
                "status": "active",
                "service_tier": "enterprise_standard",
            },
            {
                "account_id": "acct_PROTO0005",
                "tenant_id": TEST_TENANT_ID,
                "status": "active",
                "service_tier": "enterprise_standard",
            },
        ],
        "incidents": [
            {
                "incident_id": "inc_PROTO0001",
                "account_id": "acct_PROTO0001",
                "verified": True,
                "cause": "provider_network_failure",
                "closed_at": closed_iso,
                "billing_period": period,
                "total_minutes": 1000,
                "downtime_minutes": 2,
            },
            {
                "incident_id": "inc_PROTO0002",
                "account_id": "acct_PROTO0001",
                "verified": True,
                "cause": "provider_network_failure",
                "closed_at": closed_iso,
                "billing_period": period,
                "total_minutes": 43200,
                "downtime_minutes": 45,
            },
            {
                "incident_id": "inc_PROTO0003",
                "account_id": "acct_PROTO0001",
                "verified": False,
                "cause": "provider_network_failure",
                "closed_at": closed_iso,
                "billing_period": period,
                "total_minutes": 1000,
                "downtime_minutes": 2,
            },
            {
                "incident_id": "inc_PROTO0004",
                "account_id": "acct_PROTO0002",
                "verified": True,
                "cause": "provider_network_failure",
                "closed_at": closed_iso,
                "billing_period": period,
                "total_minutes": 1000,
                "downtime_minutes": 2,
            },
            {
                "incident_id": "inc_PROTO0005",
                "account_id": "acct_PROTO0003",
                "verified": True,
                "cause": "provider_network_failure",
                "closed_at": closed_iso,
                "billing_period": period,
                "total_minutes": 1000,
                "downtime_minutes": 2,
            },
            {
                "incident_id": "inc_PROTO0006",
                "account_id": "acct_PROTO0004",
                "verified": True,
                "cause": "provider_network_failure",
                "closed_at": closed_iso,
                "billing_period": period,
                "total_minutes": 43200,
                "downtime_minutes": 216,
            },
            {
                "incident_id": "inc_PROTO0007",
                "account_id": "acct_PROTO0005",
                "verified": True,
                "cause": "provider_network_failure",
                "closed_at": closed_iso,
                "billing_period": period,
                "total_minutes": 43200,
                "downtime_minutes": 216,
            },
            *[
                {
                    "incident_id": f"inc_PROTO030{idx}",
                    "account_id": "acct_PROTO0003",
                    "verified": True,
                    "cause": "provider_network_failure",
                    "closed_at": closed_iso,
                    "billing_period": period,
                    "total_minutes": 1000,
                    "downtime_minutes": 2,
                }
                for idx in range(1, 7)
            ],
        ],
        "invoices": [
            {"account_id": "acct_PROTO0001", "billing_period": period, "amount_usd": "2000.00"},
            {"account_id": "acct_PROTO0002", "billing_period": period, "amount_usd": "5000.00"},
            {"account_id": "acct_PROTO0003", "billing_period": period, "amount_usd": "1000.00"},
            {"account_id": "acct_PROTO0004", "billing_period": period, "amount_usd": "10000.00"},
            {"account_id": "acct_PROTO0005", "billing_period": period, "amount_usd": "10000.00"},
        ],
    }
    return JsonFixtureFactsProvider.from_json(json.dumps(payload))


def _base_claim_args(
    *,
    trace_id: str = "trace-valid-001",
    account_id: str = "acct_PROTO0001",
    incident_id: str = "inc_PROTO0001",
    billing_period: str | None = None,
    claimed_credit_usd: str | None = None,
) -> dict[str, object]:
    args: dict[str, object] = {
        "trace_id": trace_id,
        "account_id": account_id,
        "incident_id": incident_id,
        "billing_period": billing_period
        if billing_period is not None
        else _default_billing_period(),
    }
    if claimed_credit_usd is not None:
        args["claimed_credit_usd"] = claimed_credit_usd
    return args


def test_config_fail_fast_secret_and_env_loading() -> None:
    """Missing or weak HMAC secrets and invalid OAuth settings must fail fast."""
    _, public_pem = _session_keypair()
    with pytest.raises(MCPConfigMissingSecretError) as missing_exc:
        MCPServerConfig.from_env({})
    assert isinstance(missing_exc.value, KeyError)
    assert missing_exc.value.code == MCPGuardErrorCode.CONFIG_MISSING_ENV

    with pytest.raises(MCPConfigError) as missing_oauth_exc:
        MCPServerConfig.from_env({"AST_MCP_GUARD_HMAC_SECRET": secrets.token_hex(32)})
    assert missing_oauth_exc.value.code == MCPGuardErrorCode.CONFIG_MISSING_ENV

    base_env = {
        "AST_MCP_GUARD_HMAC_SECRET": secrets.token_hex(32),
        "AST_MCP_GUARD_OAUTH_ISSUER": TEST_ISSUER,
        "AST_MCP_GUARD_RESOURCE_URL": TEST_RESOURCE_URL,
        "AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM": public_pem,
    }

    with pytest.raises(MCPConfigError) as short_exc:
        MCPServerConfig.from_env({**base_env, "AST_MCP_GUARD_HMAC_SECRET": "too-short"})
    assert short_exc.value.code == MCPGuardErrorCode.CONFIG_INVALID_VALUE

    with pytest.raises(MCPConfigError):
        MCPServerConfig(
            hmac_secret=SecretStr(secrets.token_hex(32)),
            oauth_issuer=TEST_ISSUER,
            resource_server_url=TEST_RESOURCE_URL,
            oauth_public_key_pem=public_pem,
            allowed_origins=("*",),
        )

    with pytest.raises(MCPConfigError):
        MCPServerConfig(
            hmac_secret=SecretStr(secrets.token_hex(32)),
            oauth_issuer=TEST_ISSUER,
            resource_server_url=TEST_RESOURCE_URL,
            oauth_public_key_pem=public_pem,
            approval_threshold_usd=500.5,  # type: ignore[arg-type]
        )

    valid_secret = secrets.token_hex(32)
    cfg = MCPServerConfig.from_env(
        {
            "AST_MCP_GUARD_HMAC_SECRET": valid_secret,
            "AST_MCP_GUARD_OAUTH_ISSUER": TEST_ISSUER,
            "AST_MCP_GUARD_RESOURCE_URL": TEST_RESOURCE_URL,
            "AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM": public_pem.replace("\n", "\\n"),
            "AST_MCP_GUARD_OAUTH_ALGORITHMS": "EdDSA,ES256",
            "AST_MCP_GUARD_REQUIRED_SCOPES": "sla:evaluate",
            "AST_MCP_GUARD_APPROVER_SCOPE": "sla:approve",
            "AST_MCP_GUARD_REQUIRE_ORIGIN": "true",
            "AST_MCP_GUARD_ALLOWED_HOSTS": "127.0.0.1:*,localhost:*",
            "AST_MCP_GUARD_ALLOWED_ORIGINS": "https://finops.example.com,http://localhost:*",
            "AST_MCP_GUARD_FACTS_PATH": "fixtures/finops_facts_v1.json",
            "AST_MCP_GUARD_APPROVAL_TTL_SECONDS": "120",
            "AST_MCP_GUARD_MAX_STEPS_PER_TRACE": "5",
            "AST_MCP_GUARD_TOOLS_LIST_TTL_MS": "60000",
            "AST_MCP_GUARD_TOOLS_LIST_CACHE_SCOPE": "private",
        }
    )
    assert cfg.approval_ttl_seconds == 120
    assert cfg.tools_list_ttl_ms == 60000
    assert cfg.tools_list_cache_scope == "private"
    assert cfg.allowed_origins == ("https://finops.example.com", "http://localhost:*")
    assert cfg.facts_path == Path("fixtures/finops_facts_v1.json")
    assert cfg.oauth_algorithms == ("EdDSA", "ES256")
    assert cfg.require_origin is True
    assert cfg.allowed_hosts == ("127.0.0.1:*", "localhost:*")
    assert cfg.approval_ui_base_url == "http://localhost:8000"

    ui_cfg = MCPServerConfig.from_env(
        {
            **base_env,
            "AST_MCP_GUARD_APPROVAL_UI_BASE_URL": "https://approvals.example.test/",
        }
    )
    assert ui_cfg.approval_ui_base_url == "https://approvals.example.test"

    with pytest.raises(MCPConfigError):
        MCPServerConfig.from_env({**base_env, "AST_MCP_GUARD_APPROVAL_UI_BASE_URL": "ftp://bad"})

    with pytest.raises(MCPConfigError):
        MCPServerConfig.from_env({**base_env, "AST_MCP_GUARD_FACTS_PATH": "   "})


def test_oauth_config_validation_and_key_constraints() -> None:
    """Validate issuer URLs, resource URLs, asymmetric key types/sizes, and strict booleans."""
    _, ed_pem = _session_keypair()
    ec_p256_pem = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    ec_p384_pem = (
        ec.generate_private_key(ec.SECP384R1())
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    rsa_2048_pem = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    rsa_1024_pem = (
        rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    private_pem = (
        Ed25519PrivateKey.generate()
        .private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        .decode("ascii")
    )

    assert (
        _make_config(oauth_issuer="http://localhost:9000").oauth_issuer == "http://localhost:9000"
    )
    assert (
        _make_config(oauth_issuer="http://127.0.0.1:9000").oauth_issuer == "http://127.0.0.1:9000"
    )
    assert _make_config(oauth_public_key_pem=ec_p256_pem, oauth_algorithms=("ES256",))
    assert _make_config(oauth_public_key_pem=rsa_2048_pem, oauth_algorithms=("RS256",))

    for bad_kwargs in (
        {"oauth_issuer": "http://remote-idp.example.com"},
        {"oauth_issuer": "https://idp.example.test?foo=bar"},
        {"resource_server_url": "http://localhost:8000/api"},
        {"resource_server_url": "http://localhost:8000/mcp/"},
        {"oauth_public_key_pem": ec_p384_pem},
        {"oauth_public_key_pem": rsa_1024_pem},
        {"oauth_public_key_pem": private_pem},
        {"oauth_public_key_pem": "not-a-pem"},
        {"oauth_algorithms": ("none",)},
        {"oauth_algorithms": ("HS256",)},
        {"allowed_hosts": ("*",)},
        {"allowed_hosts": ()},
    ):
        with pytest.raises(MCPConfigError):
            _make_config(**bad_kwargs)  # type: ignore[arg-type]

    base_env = {
        "AST_MCP_GUARD_HMAC_SECRET": secrets.token_hex(32),
        "AST_MCP_GUARD_OAUTH_ISSUER": TEST_ISSUER,
        "AST_MCP_GUARD_RESOURCE_URL": TEST_RESOURCE_URL,
        "AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM": ed_pem,
    }
    for bad_origin_flag in ("1", "yes", "TRUE", ""):
        with pytest.raises(MCPConfigError):
            MCPServerConfig.from_env({**base_env, "AST_MCP_GUARD_REQUIRE_ORIGIN": bad_origin_flag})

    with pytest.raises(MCPConfigError):
        MCPServerConfig.from_env({**base_env, "AST_MCP_GUARD_REQUIRED_SCOPES": "bad scope"})

    with pytest.raises(MCPConfigError):
        MCPServerConfig.from_env({**base_env, "AST_MCP_GUARD_APPROVER_SCOPE": "   "})


def test_jwt_verifier_algorithms_claims_and_current_principal() -> None:
    """Verify ES256/RS256/list-aud/azp handling, fail-closed rejections, and principal guard."""
    ec_sk = ec.generate_private_key(ec.SECP256R1())
    ec_pem = (
        ec_sk.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    rsa_sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = (
        rsa_sk.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )

    now = int(time.time())
    ec_cfg = _make_config(oauth_public_key_pem=ec_pem, oauth_algorithms=("ES256",))
    ec_verifier = JWTAccessTokenVerifier(ec_cfg)
    ec_jwt = jwt.encode(
        {
            "iss": TEST_ISSUER,
            "aud": [TEST_RESOURCE_URL, "https://other.example.test/mcp"],
            "sub": "agent-ec",
            "azp": "azp-client",
            "tenant_id": TEST_TENANT_ID,
            "scope": "sla:evaluate sla:approve",
            "iat": now,
            "exp": now + 300,
        },
        ec_sk,
        algorithm="ES256",
    )
    ec_access = asyncio.run(ec_verifier.verify_token(ec_jwt))
    assert ec_access is not None
    assert ec_access.client_id == "azp-client"
    assert ec_access.resource == TEST_RESOURCE_URL
    assert ec_access.claims == {"iss": TEST_ISSUER, "tenant_id": TEST_TENANT_ID}
    assert ec_access.scopes == ["sla:evaluate", "sla:approve"]

    rsa_cfg = _make_config(oauth_public_key_pem=rsa_pem, oauth_algorithms=("RS256",))
    rsa_verifier = JWTAccessTokenVerifier(rsa_cfg)
    rsa_jwt = jwt.encode(
        {
            "iss": TEST_ISSUER,
            "aud": TEST_RESOURCE_URL,
            "sub": "agent-rsa",
            "tenant_id": TEST_TENANT_ID,
            "scope": "sla:evaluate",
            "iat": now,
            "exp": now + 300,
        },
        rsa_sk,
        algorithm="RS256",
    )
    rsa_access = asyncio.run(rsa_verifier.verify_token(rsa_jwt))
    assert rsa_access is not None
    assert rsa_access.client_id == "agent-rsa"

    # Cross-algorithm/key mismatch must return None rather than raising TypeError.
    assert asyncio.run(ec_verifier.verify_token(rsa_jwt)) is None

    # Empty sub, blank tenant_id, or non-string scope must return None.
    for bad_claims in (
        {"sub": "  ", "tenant_id": TEST_TENANT_ID},
        {"sub": "agent-ec", "tenant_id": "   "},
        {"sub": "agent-ec", "tenant_id": TEST_TENANT_ID, "scope": ["sla:evaluate"]},
    ):
        bad_jwt = jwt.encode(
            {
                "iss": TEST_ISSUER,
                "aud": TEST_RESOURCE_URL,
                "iat": now,
                "exp": now + 300,
                **bad_claims,
            },
            ec_sk,
            algorithm="ES256",
        )
        assert asyncio.run(ec_verifier.verify_token(bad_jwt)) is None

    with pytest.raises(MCPError) as unauth_exc:
        current_principal()
    assert unauth_exc.value.code == INVALID_REQUEST


def test_public_metadata_route_isolation_and_host_allowlist() -> None:
    """Only /healthz and RFC 9728 metadata are public; /mcp* and invalid Host fail closed."""
    app = create_app(_make_config())
    with _client(app) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/.well-known/oauth-protected-resource/mcp").status_code == 200
        assert (
            client.post(
                "/mcp",
                headers=_mcp_headers(method="tools/list", include_auth=False),
                json=_tools_list_body(),
                follow_redirects=False,
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/mcp/",
                headers=_mcp_headers(method="tools/list", include_auth=False),
                json=_tools_list_body(),
                follow_redirects=False,
            ).status_code
            == 404
        )
        assert (
            client.post(
                "/mcp/",
                headers=_mcp_headers(method="tools/list"),
                json=_tools_list_body(),
                follow_redirects=False,
            ).status_code
            == 404
        )
        assert client.post("/mcp/extra", follow_redirects=False).status_code == 404

    bad_host_app = create_app(_make_config())
    with _client(bad_host_app, base_url="http://evil.example.com") as bad_host_client:
        bad_host = bad_host_client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/list"),
            json=_tools_list_body(),
        )
        assert bad_host.status_code == 421


def test_healthz_and_sep2549_tools_list() -> None:
    """Verify /healthz, SEP-2549 ttlMs/cacheScope on tools/list, and zero Mcp-Session-Id."""
    app = create_app(_make_config())
    with _client(app) as client:
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json() == {"status": "ok", "protocol_version": PROTOCOL_VERSION}

        resp = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/list"),
            json=_tools_list_body(),
        )
        assert resp.status_code == 200
        assert "mcp-session-id" not in {k.lower() for k in resp.headers}
        payload = resp.json()
        result = payload["result"]
        assert result["resultType"] == "complete"
        assert result["ttlMs"] == 300_000
        assert result["cacheScope"] == "public"
        assert [tool["name"] for tool in result["tools"]] == ["evaluate_sla_credit"]


def test_stateless_invariants_reject_sse_get_initialize_and_session_id() -> None:
    """Reject /sse, non-POST /mcp, initialize handshake, and Mcp-Session-Id."""
    app = create_app(_make_config())
    with _client(app) as client:
        sse_resp = client.get("/sse")
        assert sse_resp.status_code == 404

        get_mcp = client.get("/mcp")
        assert get_mcp.status_code == 405
        assert get_mcp.headers.get("allow") == "POST"

        del_mcp = client.delete("/mcp")
        assert del_mcp.status_code == 405

        init_resp = client.post(
            "/mcp",
            headers=_mcp_headers(method="initialize"),
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"_meta": _envelope_meta()},
            },
        )
        assert init_resp.status_code == 404
        assert init_resp.json()["error"]["code"] == -32601

        notif_resp = client.post(
            "/mcp",
            headers=_mcp_headers(method="notifications/initialized"),
            json={
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {"_meta": _envelope_meta()},
            },
        )
        assert notif_resp.status_code == 400
        assert notif_resp.json()["error"]["code"] == -32600

        session_resp = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/list",
                extra={"Mcp-Session-Id": "forged-session-123"},
            ),
            json=_tools_list_body(),
        )
        assert session_resp.status_code == 400
        assert session_resp.json()["error"]["data"]["code"] == "SESSION_HEADER_FORBIDDEN"


def test_origin_allowlist_dns_rebinding_defense() -> None:
    """Reject disallowed, spoofed, null, duplicate, or missing-when-required Origins."""
    app = create_app(_make_config(require_origin=False))
    with _client(app) as client:
        for bad_origin in (
            "https://attacker.example.com",
            "null",
            "NULL",
            "http://localhost:8000.evil.com",
            "http://localhost:99999",
            "http://127.0.0.1:0",
            " http://localhost:8000",
        ):
            resp = client.post(
                "/mcp",
                headers=_mcp_headers(method="tools/list", origin=bad_origin),
                json=_tools_list_body(),
            )
            assert resp.status_code == 403
            assert resp.json()["error"]["data"]["code"] == "ORIGIN_FORBIDDEN"

        for good_origin in ("http://localhost", "http://127.0.0.1:8443", "http://[::1]:3000"):
            ok = client.post(
                "/mcp",
                headers=_mcp_headers(method="tools/list", origin=good_origin),
                json=_tools_list_body(),
            )
            assert ok.status_code == 200

    strict_app = create_app(_make_config(require_origin=True))
    with _client(strict_app) as strict_client:
        no_origin = strict_client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/list", origin=None),
            json=_tools_list_body(),
        )
        assert no_origin.status_code == 403
        assert no_origin.json()["error"]["data"]["code"] == "ORIGIN_FORBIDDEN"


def test_sep2243_header_body_matching_and_malformed_requests() -> None:
    """Enforce strict SEP-2243 parity for MCP-Protocol-Version, Mcp-Method, and Mcp-Name."""
    app = create_app(
        _make_config(max_request_body_bytes=4096),
        facts_provider=_make_facts_provider(),
    )
    with _client(app) as client:
        missing_ver = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {_mint_token()}",
                "Origin": "http://localhost:8000",
                "Mcp-Method": "tools/list",
            },
            json=_tools_list_body(),
        )
        assert missing_ver.status_code == 400
        assert missing_ver.json()["error"]["code"] == -32020

        mismatch_meta_ver = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/list", protocol_version="2025-11-25"),
            json=_tools_list_body(),
        )
        assert mismatch_meta_ver.status_code == 400
        assert mismatch_meta_ver.json()["error"]["code"] == -32020

        unsupported_ver = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/list", protocol_version="2025-11-25"),
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2025-11-25",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    }
                },
            },
        )
        assert unsupported_ver.status_code == 400
        assert unsupported_ver.json()["error"]["code"] == -32022
        assert unsupported_ver.json()["error"]["data"]["supported"] == [PROTOCOL_VERSION]

        mismatch_method = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_list_body(),
        )
        assert mismatch_method.status_code == 400
        assert mismatch_method.json()["error"]["code"] == -32020

        missing_name = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name=None),
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments=_base_claim_args(),
            ),
        )
        assert missing_name.status_code == 400
        assert missing_name.json()["error"]["code"] == -32020

        wrong_name = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="approve_sla_credit"),
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments=_base_claim_args(),
            ),
        )
        assert wrong_name.status_code == 400
        assert wrong_name.json()["error"]["code"] == -32020

        unexpected_name = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/list", name="evaluate_sla_credit"),
            json=_tools_list_body(),
        )
        assert unexpected_name.status_code == 400
        assert unexpected_name.json()["error"]["code"] == -32020

        malformed_sentinel = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {_mint_token()}",
                "Origin": "http://localhost:8000",
                "MCP-Protocol-Version": PROTOCOL_VERSION,
                "Mcp-Method": "tools/call",
                "Mcp-Name": "=?base64?***?=",
            },
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments=_base_claim_args(),
            ),
        )
        assert malformed_sentinel.status_code == 400
        assert malformed_sentinel.json()["error"]["code"] == -32020

        b64_name = base64.b64encode(b"evaluate_sla_credit").decode("ascii")
        valid_sentinel = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {_mint_token()}",
                "Origin": "http://localhost:8000",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": PROTOCOL_VERSION,
                "Mcp-Method": "tools/call",
                "Mcp-Name": f"=?base64?{b64_name}?=",
            },
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments=_base_claim_args(),
            ),
        )
        assert valid_sentinel.status_code == 200

        bad_json = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/list"),
            content=b"{not-valid-json",
        )
        assert bad_json.status_code == 400
        assert bad_json.json()["error"]["code"] == -32700

        oversized = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/list"),
            content=b"x" * 5000,
        )
        assert oversized.status_code == 413


def test_valid_tool_calls_below_and_at_threshold_plus_engine_errors() -> None:
    """Verify deterministic Decimal evaluations <= 500 USD and fail-closed engine errors."""
    app = create_app(_make_config(), facts_provider=_make_facts_provider())
    with _client(app) as client:
        allow_200 = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments=_base_claim_args(
                    trace_id="trace-allow-200",
                    account_id="acct_PROTO0001",
                    incident_id="inc_PROTO0001",
                ),
            ),
        )
        assert allow_200.status_code == 200
        res_200 = allow_200.json()["result"]
        assert res_200["resultType"] == "complete"
        assert res_200["isError"] is False
        assert res_200["structuredContent"]["executed"] is True
        assert res_200["structuredContent"]["outcome"] == "allow"
        assert res_200["structuredContent"]["net_credit_usd"] == "200.00"

        exact_500 = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments=_base_claim_args(
                    trace_id="trace-exact-500",
                    account_id="acct_PROTO0002",
                    incident_id="inc_PROTO0004",
                ),
            ),
        )
        assert exact_500.status_code == 200
        res_500 = exact_500.json()["result"]
        assert res_500["resultType"] == "complete"
        assert res_500["structuredContent"]["executed"] is True
        assert res_500["structuredContent"]["net_credit_usd"] == "500.00"
        assert res_500["structuredContent"]["requires_human_approval"] is False

        computed_uptime = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments=_base_claim_args(
                    trace_id="trace-minutes",
                    account_id="acct_PROTO0001",
                    incident_id="inc_PROTO0002",
                ),
            ),
        )
        assert computed_uptime.status_code == 200
        uptime_sc = computed_uptime.json()["result"]["structuredContent"]
        assert uptime_sc["observed_uptime_pct"] == "99.8958"
        assert uptime_sc["executed"] is True

        deny_resp = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments=_base_claim_args(
                    trace_id="trace-deny",
                    account_id="acct_PROTO0001",
                    incident_id="inc_PROTO0003",
                ),
            ),
        )
        assert deny_resp.status_code == 200
        assert deny_resp.json()["result"]["structuredContent"]["outcome"] == "deny"
        assert deny_resp.json()["result"]["structuredContent"]["executed"] is False

        smuggle_err = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments={
                    **_base_claim_args(trace_id="trace-smuggle"),
                    "monthly_invoice_usd": 2000.5,
                },
            ),
        )
        assert smuggle_err.status_code == 400
        assert smuggle_err.json()["error"]["code"] == -32602
        assert smuggle_err.json()["error"]["data"]["code"] == "ARGUMENTS_INVALID"

        # The former calculation tool is unknown, and unknown tools consume no step budget.
        unknown_tool = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="verify_sla_calculation"),
            json=_tools_call_body(
                name="verify_sla_calculation",
                arguments={
                    "trace_id": "trace-unknown-tool",
                    "monthly_invoice_usd": "3000.00",
                    "committed_sla_pct": "99.95",
                    "tier_credit_rate_pct": "10.00",
                    "max_monthly_cap_pct": "25.00",
                    "total_minutes": 43200,
                    "downtime_minutes": 45,
                    "claimed_credit_usd": "300.00",
                },
            ),
        )
        assert unknown_tool.status_code == 400
        assert unknown_tool.json()["error"]["code"] == -32602
        assert unknown_tool.json()["error"]["message"] == "Unknown tool: verify_sla_calculation"
        caller = AuthenticatedPrincipal(
            subject="agent-protocol-test",
            client_id="client-protocol-test",
            tenant_id=TEST_TENANT_ID,
            scopes=("sla:evaluate",),
        )
        limiter = app.state.guard.step_limiter
        assert limiter.get_step_count(caller, "trace-unknown-tool") == 0
        assert limiter.get_step_count(caller, "trace-smuggle") == 1

        float_err = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments={
                    **_base_claim_args(trace_id="trace-float"),
                    "claimed_credit_usd": 200.5,
                },
            ),
        )
        assert float_err.status_code == 400
        assert float_err.json()["error"]["code"] == -32602
        assert float_err.json()["error"]["data"]["code"] == "ARGUMENTS_INVALID"


def test_step_budget_exhaustion_per_trace_id() -> None:
    """Enforce hard max_steps=5 per trace_id while isolating distinct traces."""
    app = create_app(_make_config(max_steps_per_trace=5), facts_provider=_make_facts_provider())
    with _client(app) as client:
        for step in range(1, 6):
            resp = client.post(
                "/mcp",
                headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
                json=_tools_call_body(
                    req_id=step,
                    name="evaluate_sla_credit",
                    arguments=_base_claim_args(
                        trace_id="trace-alpha",
                        account_id="acct_PROTO0003",
                        incident_id=f"inc_PROTO030{step}",
                    ),
                ),
            )
            assert resp.status_code == 200
            budget = resp.json()["result"]["structuredContent"]["step_budget"]
            assert budget["current_step"] == step
            assert budget["remaining_steps"] == 5 - step

        exhausted = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                req_id=6,
                name="evaluate_sla_credit",
                arguments=_base_claim_args(
                    trace_id="trace-alpha",
                    account_id="acct_PROTO0003",
                    incident_id="inc_PROTO0306",
                ),
            ),
        )
        assert exhausted.status_code == 400
        assert exhausted.json()["error"]["code"] == -32602
        assert exhausted.json()["error"]["data"]["code"] == "STEP_BUDGET_EXCEEDED"

        other_trace = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                req_id=7,
                name="evaluate_sla_credit",
                arguments=_base_claim_args(
                    trace_id="trace-beta",
                    account_id="acct_PROTO0003",
                    incident_id="inc_PROTO0306",
                ),
            ),
        )
        assert other_trace.status_code == 200
        assert other_trace.json()["result"]["structuredContent"]["step_budget"]["current_step"] == 1

        missing_trace = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                req_id=8,
                name="evaluate_sla_credit",
                arguments={k: v for k, v in _base_claim_args().items() if k != "trace_id"},
            ),
        )
        assert missing_trace.status_code == 400
        assert missing_trace.json()["error"]["data"]["code"] == "INVALID_TRACE_ID"


def test_step_budget_is_isolated_per_authenticated_principal_over_http() -> None:
    """Another tenant or subject cannot burn a victim's budget by reusing its trace_id."""
    app = create_app(_make_config(max_steps_per_trace=5), facts_provider=_make_facts_provider())
    shared_trace = "trace-shared-victim"
    arguments = _base_claim_args(
        trace_id=shared_trace,
        account_id="acct_PROTO0003",
        incident_id="inc_PROTO0301",
    )
    attackers = (
        _mint_token(tenant_id="tenant-beta"),
        _mint_token(subject="agent-neighbour"),
    )

    with _client(app) as client:

        def _call(bearer: str | None = None) -> dict[str, object]:
            return client.post(
                "/mcp",
                headers=_mcp_headers(
                    method="tools/call", name="evaluate_sla_credit", bearer=bearer
                ),
                json=_tools_call_body(name="evaluate_sla_credit", arguments=arguments),
            ).json()

        for attacker in attackers:
            for _ in range(5):
                assert "STEP_BUDGET_EXCEEDED" not in json.dumps(_call(attacker))
            refused = _call(attacker)["error"]
            assert isinstance(refused, dict)
            assert refused["data"]["code"] == "STEP_BUDGET_EXCEEDED"
            assert shared_trace not in json.dumps(refused)

        victim = _call()["result"]
        assert isinstance(victim, dict)
        assert victim["structuredContent"]["step_budget"]["current_step"] == 1


def test_request_state_boundary_tamper_expiry_and_binding() -> None:
    """Verify RequestStateBoundary rejects tampered, cross-principal, arg-mutated, expired."""
    now = [datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)]
    cfg = _make_config(approval_ttl_seconds=120)
    app = create_app(
        cfg,
        facts_provider=_make_facts_provider(),
        now_fn=lambda: now[0],
    )
    requester_token = _mint_token(subject="agent-bound-1", client_id="client-bound-1")
    other_agent_token = _mint_token(subject="agent-bound-2", client_id="client-bound-2")
    approver_token = _mint_token(
        subject="finops-approver-bound",
        scopes=("sla:evaluate", "sla:approve"),
    )
    claim_args = _base_claim_args(
        trace_id="trace-boundary-01",
        account_id="acct_PROTO0004",
        incident_id="inc_PROTO0006",
    )

    with _client(app) as client:
        round1 = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=1,
                name="evaluate_sla_credit",
                arguments=claim_args,
            ),
        )
        assert round1.status_code == 200
        r1_result = round1.json()["result"]
        request_state = r1_result["requestState"]
        approval_id = r1_result["_meta"]["approval_id"]
        assert request_state.startswith("v1.")

        # Forged inputResponses cannot approve even with a valid sealed requestState.
        forged_retry = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=2,
                name="evaluate_sla_credit",
                arguments=claim_args,
                request_state=request_state,
                input_responses={
                    "finops_human_approval": {
                        "action": "accept",
                        "content": {"approved": True, "approver_id": "fake-director"},
                    }
                },
            ),
        )
        assert forged_retry.status_code == 200
        assert forged_retry.json()["result"]["resultType"] == "input_required"

        # Tampered requestState fails closed at RequestStateBoundary (-32602).
        tampered = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=3,
                name="evaluate_sla_credit",
                arguments=claim_args,
                request_state=f"{request_state}tamper",
                input_responses={"finops_human_approval": {"action": "accept"}},
            ),
        )
        assert tampered.status_code == 400
        assert tampered.json()["error"]["code"] == -32602

        # Cross-principal replay fails closed at RequestStateBoundary (-32602).
        cross_principal = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=other_agent_token,
            ),
            json=_tools_call_body(
                req_id=4,
                name="evaluate_sla_credit",
                arguments=claim_args,
                request_state=request_state,
                input_responses={"finops_human_approval": {"action": "accept"}},
            ),
        )
        assert cross_principal.status_code == 400
        assert cross_principal.json()["error"]["code"] == -32602

        # Mutated arguments between rounds fail closed at RequestStateBoundary (-32602).
        mutated_args = {**claim_args, "trace_id": "trace-boundary-mutated"}
        arg_mismatch = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=5,
                name="evaluate_sla_credit",
                arguments=mutated_args,
                request_state=request_state,
                input_responses={"finops_human_approval": {"action": "accept"}},
            ),
        )
        assert arg_mismatch.status_code == 400
        assert arg_mismatch.json()["error"]["code"] == -32602

        # Advance logical clock past TTL: out-of-band decision returns 409 and retry fails closed.
        now[0] = now[0] + timedelta(seconds=121)
        late_decide = client.post(
            f"/approvals/{approval_id}/decision",
            headers={
                "Authorization": f"Bearer {approver_token}",
                "Content-Type": "application/json",
            },
            json={"approved": True},
        )
        assert late_decide.status_code == 409

        expired_retry = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=6,
                name="evaluate_sla_credit",
                arguments=claim_args,
                request_state=request_state,
                input_responses={"finops_human_approval": {"action": "accept"}},
            ),
        )
        assert expired_retry.status_code == 400
        assert expired_retry.json()["error"]["code"] == -32602
        assert expired_retry.json()["error"]["data"]["code"] == "APPROVAL_EXPIRED"


def test_full_mrtr_approval_round_trip_and_decline_via_http() -> None:
    """Verify SEP-2322/2567 URL-mode elicitation and out-of-band approval/decline/replay."""
    now = [datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)]
    cfg = _make_config(approval_ttl_seconds=120)
    gate = ApprovalGate(
        threshold_usd=cfg.approval_threshold_usd,
        approval_ui_base_url=cfg.approval_ui_base_url,
    )
    app = create_app(
        cfg,
        approval_gate=gate,
        facts_provider=_make_facts_provider(),
        now_fn=lambda: now[0],
    )
    requester_token = _mint_token(subject="agent-mrtr-1", client_id="client-mrtr-1")
    approver_token = _mint_token(
        subject="finops-director-01",
        scopes=("sla:evaluate", "sla:approve"),
    )

    decline_args = _base_claim_args(
        trace_id="trace-mrtr-decline",
        account_id="acct_PROTO0004",
        incident_id="inc_PROTO0006",
    )
    approve_args = _base_claim_args(
        trace_id="trace-mrtr-approve",
        account_id="acct_PROTO0005",
        incident_id="inc_PROTO0007",
    )

    with _client(app) as client:
        dec_r1 = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=1,
                name="evaluate_sla_credit",
                arguments=decline_args,
            ),
        )
        assert dec_r1.status_code == 200
        dec_r1_res = dec_r1.json()["result"]
        assert dec_r1_res["resultType"] == "input_required"
        assert "ttlMs" not in dec_r1_res
        assert "cacheScope" not in dec_r1_res
        elicit = dec_r1_res["inputRequests"]["finops_human_approval"]
        assert elicit["params"]["mode"] == "url"
        dec_approval_id = dec_r1_res["_meta"]["approval_id"]
        assert elicit["params"]["url"] == f"http://localhost:8000/approvals/{dec_approval_id}"
        dec_state = dec_r1_res["requestState"]
        assert dec_state.startswith("v1.")
        assert "approval_handle" not in json.dumps(dec_r1_res)
        assert "amg_v1" not in json.dumps(dec_r1_res)

        # Agent cannot force approval via inputResponses.
        forged = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=2,
                name="evaluate_sla_credit",
                arguments=decline_args,
                request_state=dec_state,
                input_responses={
                    "finops_human_approval": {
                        "action": "accept",
                        "content": {"approved": True, "approver_id": "self-forged"},
                    }
                },
            ),
        )
        assert forged.status_code == 200
        assert forged.json()["result"]["resultType"] == "input_required"

        # Human declines out-of-band via authenticated approver endpoint.
        decline_post = client.post(
            f"/approvals/{dec_approval_id}/decision",
            headers={
                "Authorization": f"Bearer {approver_token}",
                "Content-Type": "application/json",
            },
            json={"approved": False, "reason": "Insufficient root-cause evidence."},
        )
        assert decline_post.status_code == 200
        assert decline_post.json() == {"approval_id": dec_approval_id, "status": "declined"}

        round2_decline = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=3,
                name="evaluate_sla_credit",
                arguments=decline_args,
                request_state=dec_state,
                input_responses={"finops_human_approval": {"action": "accept"}},
            ),
        )
        assert round2_decline.status_code == 200
        dec_sc = round2_decline.json()["result"]["structuredContent"]
        assert dec_sc["executed"] is False
        assert dec_sc["outcome"] == "deny"
        assert dec_sc["approval_verified"] is True
        assert dec_sc["approver_id"] == "finops-director-01"
        assert dec_sc["reason"] == "Insufficient root-cause evidence."

        # Separate claim: out-of-band approval -> single-use execution -> replay rejection.
        app_r1 = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=4,
                name="evaluate_sla_credit",
                arguments=approve_args,
            ),
        )
        assert app_r1.status_code == 200
        app_r1_res = app_r1.json()["result"]
        app_state = app_r1_res["requestState"]
        app_approval_id = app_r1_res["_meta"]["approval_id"]

        approve_post = client.post(
            f"/approvals/{app_approval_id}/decision",
            headers={
                "Authorization": f"Bearer {approver_token}",
                "Content-Type": "application/json",
            },
            json={"approved": True, "reason": "Verified multi-zone outage credit."},
        )
        assert approve_post.status_code == 200
        assert approve_post.json() == {"approval_id": app_approval_id, "status": "approved"}

        round2_accept = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=5,
                name="evaluate_sla_credit",
                arguments=approve_args,
                request_state=app_state,
                input_responses={"finops_human_approval": {"action": "accept"}},
            ),
        )
        assert round2_accept.status_code == 200
        r2_result = round2_accept.json()["result"]
        assert r2_result["resultType"] == "complete"
        assert r2_result["isError"] is False
        sc = r2_result["structuredContent"]
        assert sc["executed"] is True
        assert sc["outcome"] == "allow"
        assert sc["net_credit_usd"] == "1000.00"
        assert sc["approval_verified"] is True
        assert sc["approver_id"] == "finops-director-01"
        assert sc["reason"] == "Verified multi-zone outage credit."

        replay_accept = client.post(
            "/mcp",
            headers=_mcp_headers(
                method="tools/call",
                name="evaluate_sla_credit",
                bearer=requester_token,
            ),
            json=_tools_call_body(
                req_id=6,
                name="evaluate_sla_credit",
                arguments=approve_args,
                request_state=app_state,
                input_responses={"finops_human_approval": {"action": "accept"}},
            ),
        )
        assert replay_accept.status_code == 400
        assert replay_accept.json()["error"]["code"] == -32602
        assert replay_accept.json()["error"]["data"]["code"] == "APPROVAL_CONSUMED"


def test_zero_column_zero_executable_state_across_src() -> None:
    """Enforce AGENTS.md §2.3 zero column-0 executable state across all source modules."""
    src_root = Path("src/ast_mcp_guard")
    py_files = sorted(src_root.rglob("*.py"))
    assert py_files

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for index, node in enumerate(tree.body):
            is_docstring = (
                index == 0
                and isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            )
            is_main_guard = (
                isinstance(node, ast.If)
                and isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name)
                and node.test.left.id == "__name__"
            )
            allowed = (
                is_docstring
                or is_main_guard
                or isinstance(
                    node,
                    ast.Import
                    | ast.ImportFrom
                    | ast.ClassDef
                    | ast.FunctionDef
                    | ast.AsyncFunctionDef,
                )
            )
            assert allowed, (
                f"Disallowed column-0 statement {type(node).__name__} in {py_file}:{node.lineno}"
            )
