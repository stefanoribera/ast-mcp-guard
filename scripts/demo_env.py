"""Print environment variables and short-lived tokens for a local demo of ast-mcp-guard.

Default output, for running the server without a database:

    eval "$(uv run python scripts/demo_env.py)"

It reads fixtures/finops_facts_v1.json, moves every incident to two days ago and every billing
period to that month, writes the result to .demo/, and prints shell `export` lines.

With --dotenv it prints a complete .env file for compose.yml instead, including generated
database passwords and an audit log key. The facts then come from the seed in
db/02_facts_schema.sql.

Each run creates a new Ed25519 key pair. The private key signs the two demo tokens and is
discarded with the process; it is never printed or written to disk.
"""

import argparse
import json
import secrets
import shlex
import sys
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

REPO_ROOT = Path(__file__).resolve().parents[1]
SHIPPED_FACTS = REPO_ROOT / "fixtures" / "finops_facts_v1.json"
ISSUER = "https://idp.example.invalid"
TENANT_ID = "tenant-dev"
TOKEN_TTL_SECONDS = 3_600


def write_current_facts(closed_at: datetime, output_dir: Path) -> Path:
    """Write the shipped fixture with all dates moved to closed_at; return the new file."""
    facts = json.loads(SHIPPED_FACTS.read_text(encoding="utf-8"))
    for incident in facts["incidents"]:
        incident["closed_at"] = closed_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    for dated_row in facts["incidents"] + facts["invoices"]:
        dated_row["billing_period"] = closed_at.strftime("%Y-%m")
    output_dir.mkdir(parents=True, exist_ok=True)
    facts_path = output_dir / "facts.json"
    facts_path.write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
    return facts_path.resolve()


def mint_token(key: Ed25519PrivateKey, *, audience: str, subject: str, scope: str) -> str:
    """Sign an access token of the demo tenant for one subject and one scope."""
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": audience,
        "sub": subject,
        "client_id": f"{subject}-client",
        "tenant_id": TENANT_ID,
        "scope": scope,
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
    }
    return jwt.encode(claims, key, algorithm="EdDSA")


def build_environment(*, port: int, dotenv: bool, output_dir: Path) -> dict[str, str]:
    """Return every variable the server or the Compose stack needs, plus the DEMO_ ones."""
    base_url = f"http://localhost:{port}"
    resource_url = f"{base_url}/mcp"
    closed_at = datetime.now(UTC) - timedelta(days=2)
    key = Ed25519PrivateKey.generate()
    public_pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    env = {
        "AST_MCP_GUARD_HMAC_SECRET": secrets.token_hex(32),
        "AST_MCP_GUARD_OAUTH_ISSUER": ISSUER,
        # One line with literal \n escapes: the server and .env files both accept this form.
        "AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM": public_pem.decode("ascii")
        .strip()
        .replace("\n", "\\n"),
        "AST_MCP_GUARD_RESOURCE_URL": resource_url,
        "AST_MCP_GUARD_APPROVAL_UI_BASE_URL": base_url,
        "AST_MCP_GUARD_REQUIRE_ORIGIN": "true",
    }
    if dotenv:
        env |= {
            "AST_MCP_GUARD_PORT": str(port),
            "AST_MCP_GUARD_AUDIT_HMAC_KEY": secrets.token_hex(32),
            "POSTGRES_USER": "ast_guard_migrator",
            "POSTGRES_PASSWORD": secrets.token_hex(32),
            "POSTGRES_DB": "ast_mcp_guard",
            "POSTGRES_APP_PASSWORD": secrets.token_hex(32),
        }
    else:
        env["AST_MCP_GUARD_FACTS_PATH"] = str(write_current_facts(closed_at, output_dir))
    env |= {
        "DEMO_BILLING_PERIOD": closed_at.strftime("%Y-%m"),
        "DEMO_AGENT_TOKEN": mint_token(
            key, audience=resource_url, subject="demo-agent", scope="sla:evaluate"
        ),
        "DEMO_APPROVER_TOKEN": mint_token(
            key, audience=resource_url, subject="demo-approver", scope="sla:approve"
        ),
    }
    return env


def main(argv: Sequence[str] | None = None) -> int:
    """Parse the command line and print the environment."""
    parser = argparse.ArgumentParser(description="Print a local demo environment.")
    parser.add_argument(
        "--dotenv",
        action="store_true",
        help="print a .env file for compose.yml instead of shell export lines",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="host port of the server; it is part of the token audience (default: 8000)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=REPO_ROOT / ".demo",
        help="where the rewritten facts file goes (default: .demo in the repository)",
    )
    args = parser.parse_args(argv)

    env = build_environment(port=args.port, dotenv=args.dotenv, output_dir=args.output_dir)
    for name, value in env.items():
        if args.dotenv:
            # Generated values contain no single quote, and Compose takes this form literally.
            sys.stdout.write(f"{name}='{value}'\n")
        else:
            sys.stdout.write(f"export {name}={shlex.quote(value)}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
