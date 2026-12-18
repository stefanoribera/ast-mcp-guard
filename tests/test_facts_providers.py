"""Unit and integration tests for EvaluateSlaCreditArgs, FactsProvider, and 02_facts_schema.sql."""

import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from mcp.shared.inbound import encode_header_value
from pydantic import SecretStr, ValidationError

from ast_mcp_guard.engine import EngineErrorCode, FactsProviderError
from ast_mcp_guard.facts import (
    AccountFacts,
    AccountStatus,
    EvaluateSlaCreditArgs,
    IncidentFacts,
    InvoiceFacts,
    JsonFixtureFactsProvider,
    OutageCause,
    PostgresFactsProvider,
    ZeroPriorCreditsReader,
)
from ast_mcp_guard.mcp import MCPServerConfig, create_app


def _sample_facts() -> dict[str, list[dict[str, object]]]:
    closed_at = (datetime.now(UTC) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "accounts": [
            {
                "account_id": "acct_ALPHA0001",
                "tenant_id": "tenant-test-a",
                "status": "active",
                "service_tier": "enterprise_standard",
            },
            {
                "account_id": "acct_BETA00001",
                "tenant_id": "tenant-test-b",
                "status": "active",
                "service_tier": "enterprise_standard",
            },
        ],
        "incidents": [
            {
                "incident_id": "inc_ALPHA0001",
                "account_id": "acct_ALPHA0001",
                "verified": True,
                "cause": "provider_infrastructure_failure",
                "closed_at": closed_at,
                "billing_period": "2026-12",
                "total_minutes": 43200,
                "downtime_minutes": 216,
            }
        ],
        "invoices": [
            {
                "account_id": "acct_ALPHA0001",
                "billing_period": "2026-12",
                "amount_usd": "4000.00",
            }
        ],
    }


def test_evaluate_sla_credit_args_strict_schema_and_validation() -> None:
    """Verify EvaluateSlaCreditArgs rejects extra keys, invalid IDs, and non-strings."""
    valid = EvaluateSlaCreditArgs.model_validate(
        {
            "trace_id": "trace-01.ok:test_1",
            "account_id": "acct_ALPHA0001",
            "incident_id": "inc_ALPHA0001",
            "billing_period": "2026-12",
            "claimed_credit_usd": "400.00",
        }
    )
    assert valid.account_id == "acct_ALPHA0001"
    assert valid.claimed_credit_usd == "400.00"

    schema = EvaluateSlaCreditArgs.model_json_schema()
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == {"trace_id", "account_id", "incident_id", "billing_period"}

    for bad_payload in (
        {
            "trace_id": "t1",
            "account_id": "acct_ALPHA0001",
            "incident_id": "inc_ALPHA0001",
            "billing_period": "2026-12",
            "monthly_invoice_usd": "1000.00",
        },
        {
            "trace_id": "t1",
            "account_id": "acct_short",
            "incident_id": "inc_ALPHA0001",
            "billing_period": "2026-12",
        },
        {
            "trace_id": "t1",
            "account_id": "acct_ALPHA0001",
            "incident_id": "inc_123",
            "billing_period": "2026-12",
        },
        {
            "trace_id": "t1",
            "account_id": "acct_ALPHA0001",
            "incident_id": "inc_ALPHA0001",
            "billing_period": "2026-13",
        },
        {
            "trace_id": "t1",
            "account_id": "acct_ALPHA0001",
            "incident_id": "inc_ALPHA0001",
            "billing_period": "2026-12",
            "claimed_credit_usd": 400.0,
        },
        {
            "trace_id": "t1",
            "account_id": "acct_ALPHA0001",
            "incident_id": "inc_ALPHA0001",
            "billing_period": "2026-12",
            "claimed_credit_usd": "400.0",
        },
    ):
        with pytest.raises(ValidationError):
            EvaluateSlaCreditArgs.model_validate(bad_payload)


def test_json_fixture_facts_provider_loads_demo_and_contract_fixtures(tmp_path: Path) -> None:
    """Verify JsonFixtureFactsProvider loads fixtures/finops_facts_v1.json and contract data."""
    provider = JsonFixtureFactsProvider(Path("fixtures/finops_facts_v1.json"))
    acct = provider.account("acct_DEMO00001")
    assert acct is not None
    assert acct.tenant_id == "tenant-dev"
    assert acct.status == AccountStatus.ACTIVE
    assert acct.service_tier == "enterprise_critical"

    inc = provider.incident("inc_DEMO00001")
    assert inc is not None
    assert inc.cause == OutageCause.PROVIDER_NETWORK_FAILURE
    assert inc.total_minutes == 43200
    assert inc.downtime_minutes == 60

    inv = provider.invoice("acct_DEMO00001", "2026-12")
    assert inv is not None
    assert inv.amount_usd == Decimal("2000.00")

    assert provider.account("acct_UNKNOWN1") is None
    assert provider.incident("inc_UNKNOWN1") is None
    assert provider.invoice("acct_DEMO00001", "2026-11") is None

    contract_path = tmp_path / "contract_facts.json"
    contract_path.write_text(json.dumps(_sample_facts()), encoding="utf-8")
    contract_provider = JsonFixtureFactsProvider(contract_path)
    assert contract_provider.account("acct_BETA00001") is not None

    reader = ZeroPriorCreditsReader()
    assert reader.settled_total("acct_DEMO00001", "2026-12") == Decimal("0.00")


def test_json_fixture_facts_provider_rejects_floats_bad_timestamps_and_duplicates(
    tmp_path: Path,
) -> None:
    """Verify fail-closed validation on floats, malformed JSON, duplicates, and timestamps."""
    missing_path = tmp_path / "missing.json"
    with pytest.raises(FactsProviderError) as missing_exc:
        JsonFixtureFactsProvider(missing_path)
    assert missing_exc.value.code == EngineErrorCode.FACTS_LOAD_ERROR

    with pytest.raises(FactsProviderError) as malformed_exc:
        JsonFixtureFactsProvider.from_json("{not-json")
    assert malformed_exc.value.code == EngineErrorCode.FACTS_LOAD_ERROR

    base_payload = _sample_facts()
    float_json = json.dumps(base_payload).replace('"4000.00"', "4000.5", 1)
    with pytest.raises(FactsProviderError) as float_exc:
        JsonFixtureFactsProvider.from_json(float_json)
    assert float_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    with pytest.raises(FactsProviderError) as keys_exc:
        JsonFixtureFactsProvider.from_json(json.dumps({"accounts": [], "incidents": []}))
    assert keys_exc.value.code == EngineErrorCode.FACTS_VALIDATION_ERROR

    bad_ts_payload = _sample_facts()
    bad_ts_payload["incidents"][0]["closed_at"] = "2026-12-15T12:00:00+00:00"
    with pytest.raises(FactsProviderError) as ts_exc:
        JsonFixtureFactsProvider.from_json(json.dumps(bad_ts_payload))
    assert ts_exc.value.code == EngineErrorCode.FACTS_VALIDATION_ERROR

    dup_acct_payload = _sample_facts()
    dup_acct_payload["accounts"].append(dup_acct_payload["accounts"][0])
    with pytest.raises(FactsProviderError) as dup_exc:
        JsonFixtureFactsProvider.from_json(json.dumps(dup_acct_payload))
    assert dup_exc.value.code == EngineErrorCode.FACTS_VALIDATION_ERROR

    bad_inv_payload = _sample_facts()
    bad_inv_payload["invoices"][0]["amount_usd"] = 4000
    with pytest.raises(FactsProviderError) as inv_exc:
        JsonFixtureFactsProvider.from_json(json.dumps(bad_inv_payload))
    assert inv_exc.value.code == EngineErrorCode.FACTS_VALIDATION_ERROR


def test_fact_models_reject_bool_as_int_naive_datetime_and_subcent_invoice() -> None:
    """Verify strict model invariants across AccountFacts, IncidentFacts, and InvoiceFacts."""
    with pytest.raises(ValidationError):
        AccountFacts(
            account_id="acct_DEMO00001",
            tenant_id="  ",
            status=AccountStatus.ACTIVE,
            service_tier="enterprise_standard",
        )

    now_utc = datetime.now(UTC)
    with pytest.raises(ValidationError):
        IncidentFacts(
            incident_id="inc_DEMO00001",
            account_id="acct_DEMO00001",
            verified=1,  # type: ignore[arg-type]
            cause=OutageCause.PROVIDER_NETWORK_FAILURE,
            closed_at=now_utc,
            billing_period="2026-12",
            total_minutes=100,
            downtime_minutes=1,
        )

    with pytest.raises(ValidationError):
        IncidentFacts(
            incident_id="inc_DEMO00001",
            account_id="acct_DEMO00001",
            verified=True,
            cause=OutageCause.PROVIDER_NETWORK_FAILURE,
            closed_at=datetime(2026, 12, 15, 12, 0),
            billing_period="2026-12",
            total_minutes=100,
            downtime_minutes=1,
        )

    with pytest.raises(ValidationError):
        IncidentFacts(
            incident_id="inc_DEMO00001",
            account_id="acct_DEMO00001",
            verified=True,
            cause=OutageCause.PROVIDER_NETWORK_FAILURE,
            closed_at=now_utc,
            billing_period="2026-12",
            total_minutes=True,  # type: ignore[arg-type]
            downtime_minutes=1,
        )

    with pytest.raises(ValidationError):
        IncidentFacts(
            incident_id="inc_DEMO00001",
            account_id="acct_DEMO00001",
            verified=True,
            cause=OutageCause.PROVIDER_NETWORK_FAILURE,
            closed_at=now_utc,
            billing_period="2026-12",
            total_minutes=100,
            downtime_minutes=101,
        )

    with pytest.raises(ValidationError):
        InvoiceFacts(
            account_id="acct_DEMO00001",
            billing_period="2026-12",
            amount_usd=Decimal("100.005"),
        )


class _FakeFactsCursor:
    def __init__(self, row: object, *, raise_exc: Exception | None = None) -> None:
        self._row = row
        self._raise_exc = raise_exc
        self.executed_sql: str | None = None
        self.executed_params: object = None

    def __enter__(self) -> _FakeFactsCursor:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def execute(self, sql: str, params: object = None) -> None:
        self.executed_sql = sql
        self.executed_params = params
        if self._raise_exc is not None:
            raise self._raise_exc

    def fetchone(self) -> object:
        return self._row


class _FakeFactsConnection:
    def __init__(self, row: object, *, raise_exc: Exception | None = None) -> None:
        self.cursor_obj = _FakeFactsCursor(row, raise_exc=raise_exc)

    def __enter__(self) -> _FakeFactsConnection:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def cursor(self) -> _FakeFactsCursor:
        return self.cursor_obj


def test_postgres_facts_provider_queries_validation_and_errors() -> None:
    """Verify PostgresFactsProvider with fake psycopg connections and fail-closed errors."""
    with pytest.raises(FactsProviderError) as dsn_exc:
        PostgresFactsProvider("sqlite:///local.db")
    assert dsn_exc.value.code == EngineErrorCode.FACTS_LOAD_ERROR

    with pytest.raises(FactsProviderError):
        PostgresFactsProvider("postgresql://user:pass@localhost:5432/guard", connect_timeout=0)

    acct_conn = _FakeFactsConnection(
        ("acct_DEMO00001", "tenant-dev", "active", "enterprise_critical")
    )
    acct = PostgresFactsProvider.account_from_connection(acct_conn, "acct_DEMO00001")  # type: ignore[arg-type]
    assert acct is not None
    assert acct.status == AccountStatus.ACTIVE
    assert acct_conn.cursor_obj.executed_params == {"account_id": "acct_DEMO00001"}

    closed_at = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
    inc_conn = _FakeFactsConnection(
        {
            "incident_id": "inc_DEMO00001",
            "account_id": "acct_DEMO00001",
            "verified": True,
            "cause": "provider_network_failure",
            "closed_at": closed_at,
            "billing_period": "2026-12",
            "total_minutes": 43200,
            "downtime_minutes": 60,
        }
    )
    inc = PostgresFactsProvider.incident_from_connection(inc_conn, "inc_DEMO00001")  # type: ignore[arg-type]
    assert inc is not None
    assert inc.closed_at == closed_at

    inv_conn = _FakeFactsConnection(("acct_DEMO00001", "2026-12", Decimal("2000.00")))
    inv = PostgresFactsProvider.invoice_from_connection(inv_conn, "acct_DEMO00001", "2026-12")  # type: ignore[arg-type]
    assert inv is not None
    assert inv.amount_usd == Decimal("2000.00")

    assert PostgresFactsProvider.account_from_connection(_FakeFactsConnection(None), "x") is None  # type: ignore[arg-type]
    assert PostgresFactsProvider.incident_from_connection(_FakeFactsConnection(None), "x") is None  # type: ignore[arg-type]
    assert (
        PostgresFactsProvider.invoice_from_connection(_FakeFactsConnection(None), "x", "2026-12")
        is None
    )  # type: ignore[arg-type]

    float_inv_conn = _FakeFactsConnection(("acct_DEMO00001", "2026-12", 2000.5))
    with pytest.raises(FactsProviderError) as float_exc:
        PostgresFactsProvider.invoice_from_connection(float_inv_conn, "acct_DEMO00001", "2026-12")  # type: ignore[arg-type]
    assert float_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    db_err_conn = _FakeFactsConnection(None, raise_exc=psycopg.OperationalError("db down"))
    with pytest.raises(FactsProviderError) as db_exc:
        PostgresFactsProvider.account_from_connection(db_err_conn, "acct_DEMO00001")  # type: ignore[arg-type]
    assert db_exc.value.code == EngineErrorCode.FACTS_LOAD_ERROR

    provider = PostgresFactsProvider("postgresql://user:pass@localhost:5432/guard")
    with patch("ast_mcp_guard.facts.postgres_provider.psycopg.connect", return_value=acct_conn):
        assert provider.account("acct_DEMO00001") is not None


def test_db_02_facts_schema_invariants() -> None:
    """Verify db/02_facts_schema.sql 3NF DDL, zero CASCADE, RESTRICT constraints, and seed DML."""
    sql_text = Path("db/02_facts_schema.sql").read_text(encoding="utf-8")
    assert "cascade" not in sql_text.lower()
    for table_name in ("accounts", "incidents", "invoices"):
        assert f"CREATE TABLE IF NOT EXISTS {table_name}" in sql_text
    assert "ON DELETE RESTRICT" in sql_text
    assert "ON UPDATE RESTRICT" in sql_text
    assert "acct_DEMO00001" in sql_text
    assert "inc_DEMO00001" in sql_text


def test_claim_age_days_clamped_at_zero_when_clock_precedes_closed_at(tmp_path: Path) -> None:
    """Verify negative clock skew between now_fn and incident.closed_at clamps to 0."""
    signing_key = Ed25519PrivateKey.generate()
    public_pem = (
        signing_key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    facts_file = tmp_path / "facts.json"
    facts_file.write_text(json.dumps(_sample_facts()), encoding="utf-8")
    issuer = "https://idp.example.test"
    resource_url = "http://localhost:8000/mcp"
    now_epoch = int(time.time())
    bearer = jwt.encode(
        {
            "iss": issuer,
            "aud": resource_url,
            "sub": "agent-1",
            "tenant_id": "tenant-test-a",
            "scope": "sla:evaluate",
            "iat": now_epoch,
            "exp": now_epoch + 300,
            "jti": secrets.token_hex(8),
        },
        signing_key,
        algorithm="EdDSA",
    )
    skewed_now = datetime.now(UTC) - timedelta(days=5)
    cfg = MCPServerConfig(
        hmac_secret=SecretStr(secrets.token_hex(32)),
        oauth_issuer=issuer,
        resource_server_url=resource_url,
        oauth_public_key_pem=public_pem,
        allowed_hosts=("localhost", "localhost:*", "127.0.0.1:*"),
        facts_path=facts_file,
    )
    app = create_app(cfg, now_fn=lambda: skewed_now)
    with TestClient(app, base_url="http://localhost:8000") as client:
        response = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {bearer}",
                "Origin": "http://localhost:8000",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": "tools/call",
                "Mcp-Name": encode_header_value("evaluate_sla_credit"),
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "evaluate_sla_credit",
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                    "arguments": {
                        "trace_id": "c3-skew",
                        "account_id": "acct_ALPHA0001",
                        "incident_id": "inc_ALPHA0001",
                        "billing_period": "2026-12",
                    },
                },
            },
        )
    assert response.status_code == 200
    result = response.json()["result"]
    assert result["isError"] is False
    assert result["structuredContent"]["outcome"] == "allow"
    assert result["structuredContent"]["net_credit_usd"] == "400.00"
