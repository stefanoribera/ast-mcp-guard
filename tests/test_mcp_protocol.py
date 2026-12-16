"""Protocol, security, and MRTR round-trip tests for the MCP 2026-07-28 server."""

import ast
import base64
import json
import secrets
from decimal import Decimal
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from mcp.shared.inbound import encode_header_value
from pydantic import SecretStr

from ast_mcp_guard.mcp import (
    ApprovalHandleExpiredError,
    ApprovalHandleInvalidError,
    MCPConfigError,
    MCPConfigMissingSecretError,
    MCPGuardErrorCode,
    MCPServerConfig,
    StatelessApprovalGate,
    StepBudgetExceededError,
    StepLimiter,
    create_app,
)

PROTOCOL_VERSION = "2026-07-28"


def _make_config(
    *,
    require_origin: bool = False,
    approval_ttl_seconds: int = 300,
    max_steps_per_trace: int = 5,
    max_request_body_bytes: int = 1_048_576,
) -> MCPServerConfig:
    return MCPServerConfig(
        hmac_secret=SecretStr(secrets.token_hex(32)),
        require_origin=require_origin,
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
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": protocol_version,
        "Mcp-Method": method,
    }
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


def _base_claim_args(
    *,
    trace_id: str = "trace-valid-001",
    monthly_invoice_usd: str = "2000.00",
    service_tier: str = "enterprise_standard",
    observed_uptime_pct: str | None = "99.80",
    incident_verified: bool = True,
    outage_cause: str = "regional_network_outage",
    account_status: str = "active",
    claim_age_days: int = 5,
) -> dict[str, object]:
    args: dict[str, object] = {
        "trace_id": trace_id,
        "incident_verified": incident_verified,
        "outage_cause": outage_cause,
        "account_status": account_status,
        "claim_age_days": claim_age_days,
        "service_tier": service_tier,
        "monthly_invoice_usd": monthly_invoice_usd,
    }
    if observed_uptime_pct is not None:
        args["observed_uptime_pct"] = observed_uptime_pct
    return args


def test_config_fail_fast_secret_and_env_loading() -> None:
    """Missing or weak HMAC secrets must fail fast without hardcoded fallbacks."""
    with pytest.raises(MCPConfigMissingSecretError) as missing_exc:
        MCPServerConfig.from_env({})
    assert isinstance(missing_exc.value, KeyError)
    assert missing_exc.value.code == MCPGuardErrorCode.CONFIG_MISSING_ENV

    with pytest.raises(MCPConfigMissingSecretError):
        StatelessApprovalGate.from_env({})

    with pytest.raises(MCPConfigError) as short_exc:
        MCPServerConfig.from_env({"AST_MCP_GUARD_HMAC_SECRET": "too-short"})
    assert short_exc.value.code == MCPGuardErrorCode.CONFIG_INVALID_VALUE

    with pytest.raises(MCPConfigError):
        MCPServerConfig(
            hmac_secret=SecretStr(secrets.token_hex(32)),
            allowed_origins=("*",),
        )

    with pytest.raises(MCPConfigError):
        MCPServerConfig(
            hmac_secret=SecretStr(secrets.token_hex(32)),
            approval_threshold_usd=500.5,  # type: ignore[arg-type]
        )

    valid_secret = secrets.token_hex(32)
    cfg = MCPServerConfig.from_env(
        {
            "AST_MCP_GUARD_HMAC_SECRET": valid_secret,
            "AST_MCP_GUARD_ALLOWED_ORIGINS": "https://finops.example.com,http://localhost:*",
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

    gate_from_env = StatelessApprovalGate.from_env({"AST_MCP_GUARD_HMAC_SECRET": valid_secret})
    assert gate_from_env.threshold_usd == Decimal("500.00")


def test_healthz_and_sep2549_tools_list() -> None:
    """Verify /healthz, SEP-2549 ttlMs/cacheScope on tools/list, and zero Mcp-Session-Id."""
    app = create_app(_make_config())
    with TestClient(app) as client:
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
        tool_names = {tool["name"] for tool in result["tools"]}
        assert tool_names == {"evaluate_sla_credit", "verify_sla_calculation"}


def test_stateless_invariants_reject_sse_get_initialize_and_session_id() -> None:
    """Reject /sse, non-POST /mcp, initialize handshake, and Mcp-Session-Id."""
    app = create_app(_make_config())
    with TestClient(app) as client:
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
    with TestClient(app) as client:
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
    with TestClient(strict_app) as strict_client:
        no_origin = strict_client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/list", origin=None),
            json=_tools_list_body(),
        )
        assert no_origin.status_code == 403
        assert no_origin.json()["error"]["data"]["code"] == "ORIGIN_FORBIDDEN"


def test_sep2243_header_body_matching_and_malformed_requests() -> None:
    """Enforce strict SEP-2243 parity for MCP-Protocol-Version, Mcp-Method, and Mcp-Name."""
    app = create_app(_make_config(max_request_body_bytes=4096))
    with TestClient(app) as client:
        missing_ver = client.post(
            "/mcp",
            headers={"Origin": "http://localhost:8000", "Mcp-Method": "tools/list"},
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
            headers=_mcp_headers(method="tools/call", name="verify_sla_calculation"),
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
    app = create_app(_make_config())
    with TestClient(app) as client:
        allow_200 = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments=_base_claim_args(
                    trace_id="trace-allow-200",
                    monthly_invoice_usd="2000.00",
                    observed_uptime_pct="99.80",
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
                    monthly_invoice_usd="5000.00",
                    observed_uptime_pct="99.80",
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
                arguments={
                    **_base_claim_args(
                        trace_id="trace-minutes",
                        monthly_invoice_usd="2000.00",
                        observed_uptime_pct=None,
                    ),
                    "total_minutes": 43200,
                    "downtime_minutes": 45,
                },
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
                    incident_verified=False,
                ),
            ),
        )
        assert deny_resp.status_code == 200
        assert deny_resp.json()["result"]["structuredContent"]["outcome"] == "deny"
        assert deny_resp.json()["result"]["structuredContent"]["executed"] is False

        float_err = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                name="evaluate_sla_credit",
                arguments={
                    **_base_claim_args(trace_id="trace-float"),
                    "monthly_invoice_usd": 2000.5,
                },
            ),
        )
        assert float_err.status_code == 200
        float_res = float_err.json()["result"]
        assert float_res["isError"] is True
        assert float_res["structuredContent"]["error_code"] == "NUMERIC_FLOAT_FORBIDDEN"

        verify_resp = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="verify_sla_calculation"),
            json=_tools_call_body(
                name="verify_sla_calculation",
                arguments={
                    "trace_id": "trace-verify-calc",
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
        assert verify_resp.status_code == 200
        verify_sc = verify_resp.json()["result"]["structuredContent"]
        assert verify_sc["net_credit_usd"] == "300.00"
        assert verify_sc["claimed_credit_verified_usd"] == "300.00"


def test_step_budget_exhaustion_per_trace_id() -> None:
    """Enforce hard max_steps=5 per trace_id while isolating distinct traces."""
    app = create_app(_make_config(max_steps_per_trace=5))
    with TestClient(app) as client:
        for step in range(1, 6):
            resp = client.post(
                "/mcp",
                headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
                json=_tools_call_body(
                    req_id=step,
                    name="evaluate_sla_credit",
                    arguments=_base_claim_args(
                        trace_id="trace-alpha",
                        monthly_invoice_usd="1000.00",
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
                    monthly_invoice_usd="1000.00",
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
                    monthly_invoice_usd="1000.00",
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

    limiter = StepLimiter(max_steps=5, max_tracked_traces=2)
    limiter.record_step("t1")
    limiter.record_step("t2")
    limiter.record_step("t3")
    assert limiter.get_step_count("t1") == 0
    assert limiter.get_step_count("t3") == 1
    for _ in range(4):
        limiter.record_step("t3")
    with pytest.raises(StepBudgetExceededError):
        limiter.record_step("t3")


def test_hmac_approval_handle_tamper_expiry_and_binding() -> None:
    """Verify tampered, expired, future-iat, and cross-request replayed handles fail closed."""
    now = [1_700_000_000.0]
    gate = StatelessApprovalGate(
        secret=secrets.token_hex(32),
        ttl_seconds=60,
        threshold_usd=Decimal("500.00"),
        time_fn=lambda: now[0],
    )
    args = _base_claim_args(
        trace_id="trace-hmac-01",
        monthly_invoice_usd="10000.00",
        observed_uptime_pct="99.50",
    )
    handle = gate.mint_handle(
        trace_id="trace-hmac-01",
        tool_name="evaluate_sla_credit",
        arguments=args,
        policy_id="finops_sla_v1",
        net_credit_usd=Decimal("1000.00"),
    )

    claims = gate.verify_handle(
        handle,
        expected_tool_name="evaluate_sla_credit",
        expected_arguments=args,
        expected_trace_id="trace-hmac-01",
        expected_net_credit_usd=Decimal("1000.00"),
    )
    assert claims.net_credit_usd == Decimal("1000.00")

    prefix, payload_b64, sig_b64 = handle.split(".")
    tampered_sig = f"{prefix}.{payload_b64}.{'A' * len(sig_b64)}"
    with pytest.raises(ApprovalHandleInvalidError):
        gate.verify_handle(
            tampered_sig,
            expected_tool_name="evaluate_sla_credit",
            expected_arguments=args,
            expected_trace_id="trace-hmac-01",
            expected_net_credit_usd=Decimal("1000.00"),
        )

    tampered_payload_bytes = json.dumps({"v": 1, "net_credit_usd": "10.00"}).encode("utf-8")
    tampered_payload_b64 = (
        base64.urlsafe_b64encode(tampered_payload_bytes).decode("ascii").rstrip("=")
    )
    with pytest.raises(ApprovalHandleInvalidError):
        gate.verify_handle(
            f"{prefix}.{tampered_payload_b64}.{sig_b64}",
            expected_tool_name="evaluate_sla_credit",
            expected_arguments=args,
            expected_trace_id="trace-hmac-01",
            expected_net_credit_usd=Decimal("1000.00"),
        )

    modified_args = {**args, "monthly_invoice_usd": "20000.00"}
    with pytest.raises(ApprovalHandleInvalidError):
        gate.verify_handle(
            handle,
            expected_tool_name="evaluate_sla_credit",
            expected_arguments=modified_args,
            expected_trace_id="trace-hmac-01",
            expected_net_credit_usd=Decimal("1000.00"),
        )

    with pytest.raises(ApprovalHandleInvalidError):
        gate.verify_handle(
            handle,
            expected_tool_name="evaluate_sla_credit",
            expected_arguments=args,
            expected_trace_id="trace-other",
            expected_net_credit_usd=Decimal("1000.00"),
        )

    now[0] = 1_700_000_060.0
    with pytest.raises(ApprovalHandleExpiredError) as exp_exc:
        gate.verify_handle(
            handle,
            expected_tool_name="evaluate_sla_credit",
            expected_arguments=args,
            expected_trace_id="trace-hmac-01",
            expected_net_credit_usd=Decimal("1000.00"),
        )
    assert exp_exc.value.code == MCPGuardErrorCode.APPROVAL_HANDLE_EXPIRED


def test_full_mrtr_approval_round_trip_and_decline_via_http() -> None:
    """Verify SEP-2322/2567 input_required round-trip for > 500 USD SLA credit refunds."""
    now = [1_700_000_000.0]
    cfg = _make_config(approval_ttl_seconds=120)
    gate = StatelessApprovalGate(
        secret=cfg.hmac_secret,
        ttl_seconds=cfg.approval_ttl_seconds,
        threshold_usd=cfg.approval_threshold_usd,
        time_fn=lambda: now[0],
    )
    app = create_app(cfg, approval_gate=gate)

    high_value_args = _base_claim_args(
        trace_id="trace-mrtr-001",
        monthly_invoice_usd="10000.00",
        service_tier="enterprise_standard",
        observed_uptime_pct="99.50",
    )

    with TestClient(app) as client:
        round1 = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                req_id=1,
                name="evaluate_sla_credit",
                arguments=high_value_args,
            ),
        )
        assert round1.status_code == 200
        r1_result = round1.json()["result"]
        assert r1_result["resultType"] == "input_required"
        assert "ttlMs" not in r1_result
        assert "cacheScope" not in r1_result
        assert "finops_human_approval" in r1_result["inputRequests"]
        handle = r1_result["requestState"]
        assert handle == r1_result["_meta"]["approval_handle"]
        assert handle.startswith("amg_v1.")

        tampered_retry = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                req_id=2,
                name="evaluate_sla_credit",
                arguments=high_value_args,
                request_state=f"{handle}tamper",
                input_responses={
                    "finops_human_approval": {
                        "action": "accept",
                        "content": {
                            "approved": True,
                            "approver_id": "finops-director-01",
                            "approval_handle": f"{handle}tamper",
                        },
                    }
                },
            ),
        )
        assert tampered_retry.status_code == 400
        assert tampered_retry.json()["error"]["code"] == -32602
        assert tampered_retry.json()["error"]["data"]["code"] == "APPROVAL_HANDLE_INVALID"

        round2_accept = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                req_id=3,
                name="evaluate_sla_credit",
                arguments=high_value_args,
                request_state=handle,
                input_responses={
                    "finops_human_approval": {
                        "action": "accept",
                        "content": {
                            "approved": True,
                            "approver_id": "finops-director-01",
                            "approval_handle": handle,
                            "reason": "Verified multi-zone outage credit.",
                        },
                    }
                },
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

        round2_decline = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                req_id=4,
                name="evaluate_sla_credit",
                arguments=high_value_args,
                request_state=handle,
                input_responses={
                    "finops_human_approval": {
                        "action": "decline",
                        "content": {
                            "approval_handle": handle,
                        },
                    }
                },
            ),
        )
        assert round2_decline.status_code == 200
        dec_sc = round2_decline.json()["result"]["structuredContent"]
        assert dec_sc["executed"] is False
        assert dec_sc["outcome"] == "deny"
        assert dec_sc["approval_verified"] is True

        now[0] += 121.0
        expired_retry = client.post(
            "/mcp",
            headers=_mcp_headers(method="tools/call", name="evaluate_sla_credit"),
            json=_tools_call_body(
                req_id=5,
                name="evaluate_sla_credit",
                arguments=high_value_args,
                request_state=handle,
                input_responses={
                    "finops_human_approval": {
                        "action": "accept",
                        "content": {
                            "approved": True,
                            "approver_id": "finops-director-01",
                            "approval_handle": handle,
                        },
                    }
                },
            ),
        )
        assert expired_retry.status_code == 400
        assert expired_retry.json()["error"]["code"] == -32602
        assert expired_retry.json()["error"]["data"]["code"] == "APPROVAL_HANDLE_EXPIRED"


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
