"""Tests for scripts/demo_env.py, which both README quickstarts rely on."""

import importlib.util
import json
import shlex
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import jwt
import pytest
from fastapi.testclient import TestClient

from ast_mcp_guard.mcp import MCPServerConfig, create_app


@pytest.fixture(scope="module")
def demo_env() -> ModuleType:
    """Import the script by path; scripts/ is not a package."""
    script = Path(__file__).resolve().parents[1] / "scripts" / "demo_env.py"
    spec = importlib.util.spec_from_file_location("demo_env", script)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _claim(client: TestClient, env: dict[str, str], account: str, incident: str) -> dict:
    arguments = {
        "trace_id": f"demo-{incident}",
        "account_id": account,
        "incident_id": incident,
        "billing_period": env["DEMO_BILLING_PERIOD"],
    }
    response = client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {env['DEMO_AGENT_TOKEN']}",
            "Origin": "http://localhost:18000",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2026-07-28",
            "Mcp-Method": "tools/call",
            "Mcp-Name": "evaluate_sla_credit",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "evaluate_sla_credit",
                "arguments": arguments,
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"url": {}}},
                },
            },
        },
    )
    assert response.status_code == 200
    return response.json()["result"]


def test_export_lines_configure_a_server_that_allows_the_demo_claim(
    demo_env: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The printed exports run the server, and the demo claims have the documented results."""
    assert demo_env.main(["--port", "18000", "--output-dir", str(tmp_path)]) == 0
    printed = capsys.readouterr().out
    env: dict[str, str] = {}
    for line in printed.splitlines():
        keyword, assignment = shlex.split(line)
        assert keyword == "export"
        name, _, value = assignment.partition("=")
        env[name] = value

    app = create_app(MCPServerConfig.from_env(env))
    approval_headers = {"Authorization": f"Bearer {env['DEMO_APPROVER_TOKEN']}"}
    with TestClient(app, base_url="http://localhost:18000") as client:
        allowed = _claim(client, env, "acct_DEMO00001", "inc_DEMO00001")["structuredContent"]
        paused = _claim(client, env, "acct_DEMO00002", "inc_DEMO00002")
        approval_id = paused["_meta"]["approval_id"]
        viewed = client.get(f"/approvals/{approval_id}", headers=approval_headers)

    assert (allowed["outcome"], allowed["executed"]) == ("allow", True)
    assert allowed["net_credit_usd"] == "400.00"
    assert paused["resultType"] == "input_required"
    assert viewed.json()["net_credit_usd"] == "1000.00"
    assert viewed.json()["requester_subject"] == "demo-agent"

    written = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert written == [tmp_path / "facts.json"]
    assert "PRIVATE KEY" not in printed


def test_dotenv_output_covers_every_required_compose_variable(
    demo_env: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The .env output satisfies compose.yml, is accepted by the server, and writes no file."""
    assert demo_env.main(["--dotenv", "--output-dir", str(tmp_path / "unused")]) == 0
    printed = capsys.readouterr().out
    env: dict[str, str] = {}
    for line in printed.splitlines():
        name, _, quoted = line.partition("=")
        assert quoted[0] == quoted[-1] == "'"
        assert "'" not in quoted[1:-1]
        env[name] = quoted[1:-1]

    compose = Path("compose.yml").read_text(encoding="utf-8")
    required = {part.split(":?")[0] for part in compose.split("${")[1:] if ":?" in part[:60]}
    assert "POSTGRES_APP_PASSWORD" in required
    assert required <= env.keys()

    config = MCPServerConfig.from_env(env)
    tokens = [
        jwt.decode(
            env[name],
            config.oauth_public_key_pem,
            algorithms=["EdDSA"],
            audience=config.resource_server_url,
            issuer=config.oauth_issuer,
        )
        for name in ("DEMO_AGENT_TOKEN", "DEMO_APPROVER_TOKEN")
    ]
    assert [token["scope"] for token in tokens] == ["sla:evaluate", "sla:approve"]
    assert tokens[0]["sub"] != tokens[1]["sub"]
    assert {token["tenant_id"] for token in tokens} == {"tenant-dev"}
    assert "PRIVATE KEY" not in printed
    assert list(tmp_path.iterdir()) == []


def test_facts_keep_the_fixture_amounts_and_share_one_billing_period(
    demo_env: ModuleType, tmp_path: Path
) -> None:
    """Only closed_at and billing_period differ from the shipped fixture."""
    closed_at = datetime(2027, 3, 1, 0, 30, tzinfo=UTC) - timedelta(days=2)
    path = demo_env.write_current_facts(closed_at, tmp_path)
    rewritten = json.loads(path.read_text(encoding="utf-8"))
    shipped = json.loads(demo_env.SHIPPED_FACTS.read_text(encoding="utf-8"))

    assert {row["closed_at"] for row in rewritten["incidents"]} == {"2027-02-27T00:30:00Z"}
    assert {row["billing_period"] for row in rewritten["incidents"] + rewritten["invoices"]} == {
        "2027-02"
    }
    for table in ("incidents", "invoices"):
        for row in rewritten[table] + shipped[table]:
            row.pop("closed_at", None)
            row.pop("billing_period")
    assert rewritten == shipped
