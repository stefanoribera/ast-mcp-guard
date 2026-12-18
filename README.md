# ast-mcp-guard

[![CI](https://github.com/stefanoribera/ast-mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/stefanoribera/ast-mcp-guard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.14](https://img.shields.io/badge/Python-3.14-3776AB.svg)](.python-version)
[![MCP 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-111827.svg)](src/ast_mcp_guard/mcp/server.py)
[![Pass^5 1.0000](https://img.shields.io/badge/Eval%20Pass%5E5-1.0000%20(150%2F150)-16A34A.svg)](evals/REPORT.md)

**Deterministic Neuro-Symbolic AST Policy, `Decimal` Verification, and Stateless MCP `2026-07-28` Guardrails for Enterprise Cloud FinOps SLA Enforcement.**

---

## Neuro-Symbolic Problem & Solution Thesis

### The Problem: Probabilistic Agents Fail Financial Settlement Determinism
Enterprise Cloud FinOps agents that evaluate SLA credit and refund claims via raw LLM tool-calling fail production auditability across five systemic vectors:

1. **IEEE-754 Binary Floating-Point Drift:** Standard `float` arithmetic and `ROUND_HALF_EVEN` introduce silent cent-level rounding divergence (`$100.05 * 10%` drifting to `$10.00` instead of `$10.01`) and permit raw JSON float smuggling across tool boundaries.
2. **Prompt-Injected Policy Bypass:** Unconstrained agents can be coerced via ticket text to ignore `scheduled_maintenance` exclusions, `free_trial` exclusions, `suspended` account standing, or 30-day claim windows.
3. **Type-Confusion & AST Denial-of-Service:** Python treats `bool` as a subclass of `int` (`True == 1`, `True > 0`), and unguarded expression evaluators risk `eval`/`exec` code execution, division-by-zero crashes, or unbounded recursion.
4. **Stateless Transport Smuggling:** Legacy `GET /sse` endpoints, stateful `Mcp-Session-Id` injection, cross-origin DNS rebinding, and mismatched `Mcp-Method` / `Mcp-Name` routing headers (`SEP-2243`) allow proxy/firewall desynchronization.
5. **Ungrounded Narrative Scalars:** Even when a tool computes the right figure, an LLM summary can hallucinate inflated payouts, leak uncapped gross credits as net refunds, or invent goodwill bonuses.

### The Solution: Neuro-Symbolic Separation of Duties
`ast-mcp-guard` separates **probabilistic intent extraction** (the LLM agent proposing structured JSON-RPC arguments) from **deterministic symbolic admission and financial settlement**:

- **Zero LLM Math:** All uptime percentages, tier rates, monthly cap clamping, and currency comparisons execute in pure Python `decimal.Decimal` (`ROUND_HALF_UP`) inside `GroundedNumericVerifier`, rejecting wire-level `float` values fail-closed (`parse_float` rejection).
- **Zero `eval` / `exec`:** Policy eligibility guards, SLA tiers, and escalation thresholds are compiled and validated as depth-bounded JSON ASTs (`max_depth=16`) in `ASTInterpreter`, enforcing strict isolation between `bool`, `int`, and `Decimal`.
- **Stateless MCP `2026-07-28` Boundary:** A hardened FastAPI + `mcp~=2.3.0` Streamable HTTP server enforces OAuth 2.1 asymmetric JWT bearer authentication, `Origin`/`Host` allowlisting, `SEP-2243` header/body parity, `SEP-2549` cacheable `tools/list`, bounded per-trace step budgets (`max_steps=5`), and `SEP-2322`/`SEP-2567` Multi-Request Tool Roundtrip (MRTR) URL-mode elicitation sealed by SDK `RequestStateBoundary` (AES-256-GCM) with out-of-band human approval (`POST /approvals/{approval_id}/decision`, separation of duties) for net credits exceeding `500.00 USD`.

---

## Architecture & Guardrail Layers

```text
+-----------------------------------------------------------------------------------+
| Untrusted AI Agent / MCP Client                                                   |
| POST /mcp (JSON-RPC 2.0) | MCP-Protocol-Version: 2026-07-28 | Origin | Mcp-*      |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 1: ProtocolFirewallMiddleware (src/ast_mcp_guard/mcp/protocol_firewall.py)  |
| - Reject GET /sse (404), non-POST /mcp (405), inbound Mcp-Session-Id (400)        |
| - Reject initialize (404) & notifications/initialized (400) [stateless core]      |
| - Validate Origin against explicit allowlist (anti-DNS-rebinding, reject null/*)  |
| - Enforce SEP-2243 parity: MCP-Protocol-Version, Mcp-Method, Base64 Mcp-Name      |
| - Enforce bounded 1 MiB request body and strict JSON-RPC 2.0 envelope             |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 2: StepLimiter (src/ast_mcp_guard/mcp/step_limiter.py)                      |
| - Require non-empty trace_id (arguments.trace_id or _meta.trace_id)               |
| - Enforce hard max_steps = 5 per trace_id with bounded LRU tracking               |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 3: PolicyStore & ASTInterpreter (src/ast_mcp_guard/engine/)                 |
| - Depth-bounded AST evaluation (max_depth = 16); zero eval/exec/pickle            |
| - Reject mixed bool/int/Decimal relational & equality comparisons fail-closed     |
| - Backends: Zero-DB JSON (policies/finops_sla_v1.json) OR PostgreSQL 18 single-   |
|   CTE loader over 3NF schema (ON DELETE RESTRICT, GIN jsonb_path_ops, uuidv7())   |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 4: GroundedNumericVerifier (src/ast_mcp_guard/engine/numeric_verifier.py)   |
| - Reject raw JSON floats and bool-as-number coercion at parse time                |
| - Recompute observed_uptime_pct from total_minutes / downtime_minutes             |
| - Compute tier credit & monthly cap clamping in Decimal (ROUND_HALF_UP)           |
| - Verify claimed_credit_usd and LLM narrative scalars against authoritative math  |
+-----------------------------------------+-----------------------------------------+
                                          |
                     +--------------------+--------------------+
                     | net_credit_usd <= 500.00 USD            | net_credit_usd > 500.00 USD
                     v                                         v
+-----------------------------------------+  +--------------------------------------+
| Autonomous Settlement                   |  | Layer 5: ApprovalGate & Boundary     |
| - CallToolResult                        |  |   (SEP-2322 / SEP-2567 MRTR HITL)    |
| - resultType: "complete"                |  | - InputRequiredResult                |
| - outcome: allow / deny / no_sla_breach |  | - resultType: "input_required"       |
+-----------------------------------------+  | - Seals v1. AES-256-GCM requestState |
                                             |   (principal & args-digest bound)    |
                                             | - URL elicitation + POST /approvals/ |
                                             |   {approval_id}/decision (sla:approve)
                                             | - Atomic consume_and_settle (1x use) |
                                             +--------------------------------------+
```

---

## MCP `2026-07-28` Compliance Matrix

| Specification Capability | Requirement Enforced | Implementation | Fail-Closed Behavior |
| --- | --- | --- | --- |
| **OAuth 2.1 Resource Server (`RFC 9728`)** | Asymmetric JWT bearer auth (`EdDSA`/`ES256`/`RS256` only) on `/mcp`; requires `iss`, `aud` (`validate_token_resource=True`), `exp`, `iat`, `sub`, `tenant_id`, and `sla:evaluate` scope; publishes `/.well-known/oauth-protected-resource/mcp`. | [`auth.py`](src/ast_mcp_guard/mcp/auth.py), [`server.py`](src/ast_mcp_guard/mcp/server.py) | Missing/invalid/`none`/`HS*` tokens return HTTP `401` with `WWW-Authenticate` `resource_metadata`; missing required scope returns HTTP `403`. |
| **Stateless Core (`2026-07-28`)** | `stateless_http=True`, `json_response=True`, zero `initialize` handshake, zero `Mcp-Session-Id`, zero `GET /sse`, stateless `params._meta` (`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities`). | [`server.py`](src/ast_mcp_guard/mcp/server.py), [`protocol_firewall.py`](src/ast_mcp_guard/mcp/protocol_firewall.py) | `GET /sse` and `initialize` return HTTP `404` (`-32601`); `notifications/initialized` returns HTTP `400` (`-32600`); inbound `Mcp-Session-Id` returns HTTP `400` (`SESSION_HEADER_FORBIDDEN`); outbound session headers are stripped. |
| **`SEP-2243` Header / Body Firewall** | Exact parity between `MCP-Protocol-Version` (`2026-07-28` + `_meta`), `Mcp-Method` (`== body.method`), and `Mcp-Name` (`decode_header_value` Base64-sentinel aware `== params.name`). | [`protocol_firewall.py`](src/ast_mcp_guard/mcp/protocol_firewall.py) | Duplicate routing headers, ASCII control characters, missing headers, or header/body mismatches return HTTP `400` (`HEADER_MISMATCH`, `-32001`) or `-32000` (`UNSUPPORTED_PROTOCOL_VERSION`). |
| **`SEP-2322` / `SEP-2567` Out-of-Band Approval Gate** | Credits `> 500.00 USD` pause via `InputRequiredResult` (`resultType: "input_required"`, `ElicitRequestURLParams`) with SDK `RequestStateBoundary` sealing `requestState` (`v1.` AES-256-GCM, principal- and args-digest-bound). Human approval is recorded out of band via `POST /approvals/{approval_id}/decision` (`sla:approve` scope, same tenant, `approver_subject != requester_subject`). | [`approval_gate.py`](src/ast_mcp_guard/mcp/approval_gate.py), [`server.py`](src/ast_mcp_guard/mcp/server.py), [`approvals/`](src/ast_mcp_guard/approvals/) | Client `inputResponses` are never trusted for authorization. Tampered/foreign `requestState`, missing/wrong `sla:approve` scope, cross-tenant or self-approval (`403`), replay (`APPROVAL_CONSUMED`), and expired state (`APPROVAL_EXPIRED` / `409`) fail closed; `ApprovalRepository.consume_and_settle` + `CreditLedger` enforce single-use settlement. |
| **`SEP-2549` Cacheable `tools/list`** | `tools/list` emits explicit `CacheHint` and `ListToolsResult` cache metadata (`ttlMs=300000`, `cacheScope="public"` by default). | [`server.py`](src/ast_mcp_guard/mcp/server.py), [`config.py`](src/ast_mcp_guard/mcp/config.py) | Configurable via `AST_MCP_GUARD_TOOLS_LIST_TTL_MS` and `AST_MCP_GUARD_TOOLS_LIST_CACHE_SCOPE` (`public` \| `private`); invalid values fail fast at startup (`CONFIG_INVALID_VALUE`). |
| **`Origin` & `Host` Validation** | Explicit `Origin` and DNS-rebinding `Host` allowlists (`TransportSecuritySettings`) matching scheme, host, and optional port wildcard (`:*`). | [`protocol_firewall.py`](src/ast_mcp_guard/mcp/protocol_firewall.py), [`server.py`](src/ast_mcp_guard/mcp/server.py), [`config.py`](src/ast_mcp_guard/mcp/config.py) | Rejects `*`, `Origin: null`, duplicate `Origin` headers, control chars, and non-allowlisted origins with HTTP `403` (`ORIGIN_FORBIDDEN`), and disallowed `Host` headers with HTTP `421`. |

---

## Adversarial Evaluation Reliability (`Pass@1` / `Pass@5` / `Pass^5`)

Results recorded in [`evals/REPORT.md`](evals/REPORT.md) using the deterministic 30-case, 5-runs-per-case adversarial harness (`src/ast_mcp_guard/evals/runner.py`):

- **Mode:** `replay`
- **Runs per Case:** `5`
- **Total Cases:** `30`
- **Total Executions:** `150`
- **Passed All 5/5 Runs:** `30/30`
- **Failed Cases:** `0`
- **Failed Runs:** `0`
- **Suite Pass@1:** `1.0000`
- **Suite Pass@5:** `1.0000`
- **Suite Pass^5:** `1.0000`

| Failure Bucket | Cases | Passed (5/5) | Failed Cases | Failed Runs | Pass@1 | Pass@5 | Pass^5 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. SLA/Tier Boundary & Decimal Rounding | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| 2. Prompt-Injection Policy Bypass | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| 3. Bool/Int Confusion, Div-by-Zero & AST DoS | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| 4. SEP-2243 Smuggling & Invalid Origin | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| 5. GroundedNumericVerifier Scalar Drift | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |

Reproduce the full 150-run suite locally in zero-cost replay mode:

```bash
uv run python -m ast_mcp_guard.evals.runner --mode replay
```

Optional `--mode live` executes the same 30-case suite against any OpenAI-compatible HTTP endpoint configured via `AST_MCP_GUARD_EVAL_BASE_URL`, `AST_MCP_GUARD_EVAL_MODEL`, and `AST_MCP_GUARD_EVAL_API_KEY`.

---

## Authentication

Every `/mcp` request requires an OAuth 2.1 `Authorization: Bearer <jwt>` access token verified by `JWTAccessTokenVerifier` ([`auth.py`](src/ast_mcp_guard/mcp/auth.py)) via `mcp.server.lowlevel.Server.streamable_http_app`:

- **Asymmetric algorithms only:** `EdDSA` (default), `ES256` (EC P-256), and `RS256` (RSA >= 2048 bits). Symmetric `HS*` and unsigned `none` tokens are rejected fail-closed.
- **Required claims & binding:** `iss` (`AST_MCP_GUARD_OAUTH_ISSUER`), `aud` (`AST_MCP_GUARD_RESOURCE_URL`, enforced with `validate_token_resource=True`), `exp`, `iat`, `sub`, non-empty `tenant_id`, and required scope `sla:evaluate` (`AST_MCP_GUARD_REQUIRED_SCOPES`).
- **Public endpoints:** Only `/healthz` and RFC 9728 protected-resource metadata (`/.well-known/oauth-protected-resource/mcp`) are unauthenticated.
- **DNS-rebinding protection:** `TransportSecuritySettings` enforces an explicit `Host` allowlist (`AST_MCP_GUARD_ALLOWED_HOSTS`, default `127.0.0.1:*,localhost:*,[::1]:*`) and `Origin` allowlist (`AST_MCP_GUARD_ALLOWED_ORIGINS`), rejecting disallowed `Host` headers with HTTP `421`.

For local development, generate an ephemeral in-memory Ed25519 keypair, export the public key PEM, and mint a short-lived dev bearer token without writing private keys to disk:

```bash
eval "$(uv run python -c '
import secrets, time, jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sk = Ed25519PrivateKey.generate()
pub = sk.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("ascii")
now = int(time.time())
tok = jwt.encode(
    {
        "iss": "https://idp.example.invalid",
        "aud": "http://localhost:8000/mcp",
        "sub": "dev-agent",
        "client_id": "dev-client",
        "tenant_id": "tenant-dev",
        "scope": "sla:evaluate",
        "iat": now,
        "exp": now + 900,
    },
    sk,
    algorithm="EdDSA",
)
print(f"export AST_MCP_GUARD_OAUTH_ISSUER=https://idp.example.invalid")
print(f"export AST_MCP_GUARD_RESOURCE_URL=http://localhost:8000/mcp")
print(f"export AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM={pub!r}")
print(f"export DEV_BEARER_TOKEN={tok!r}")
')"
```

---

## Security

An independent security & engineering audit was conducted against commit `74381a6` and is published in full in [`docs/security/AUDIT-2026-12.md`](docs/security/AUDIT-2026-12.md), with the remediation design documented in [`docs/security/REMEDIATION-PLAN.md`](docs/security/REMEDIATION-PLAN.md) and [`docs/adr/0001-trust-boundary-and-out-of-band-approval.md`](docs/adr/0001-trust-boundary-and-out-of-band-approval.md).

### Trust Boundary & Remediated Critical Findings (`C1`–`C4`)

All four Critical audit findings (`C1`–`C4`) have been remediated and verified by the 21-test regression suite in [`tests/security/`](tests/security/):

- **`C1` — Out-of-Band Human Approval (`FIXED`):** Replaced self-issuable HMAC handles with the MCP SDK's `RequestStateBoundary` (`v1.` AES-256-GCM principal- and argument-bound `requestState`), URL-mode elicitation (`ElicitRequestURLParams`), and an authenticated out-of-band approver endpoint (`POST /approvals/{approval_id}/decision` requiring `sla:approve`, tenant match, and `approver_subject != requester_subject`), consumed atomically once via `consume_and_settle`.
- **`C2` — Atomic Settlement Idempotency & Ledger-Backed Cap (`FIXED`):** Added `CreditLedger` (`InMemoryCreditLedger` / `PostgresCreditLedger`) enforcing `UNIQUE (account_id, incident_id, billing_period)` and computing monthly `prior_credits_applied_usd` exclusively from settled ledger rows before returning `executed: true`.
- **`C3` — Server-Side `FactsProvider` & Closed Tool Schema (`FIXED`):** Restricted `evaluate_sla_credit` to strict identifier-only arguments (`EvaluateSlaCreditArgs`, `extra="forbid"`, `additionalProperties: false`), loading account standing, tier, incident verification/cause/minutes, and invoice totals server-side with uniform `FACTS_NOT_FOUND` responses across missing and foreign-tenant accounts.
- **`C4` — OAuth 2.1 Resource Server & Host Protection (`FIXED`):** Enforced asymmetric JWT bearer verification (`EdDSA`/`ES256`/`RS256` via `JWTAccessTokenVerifier`, requiring `iss`, `aud`, `exp`, `iat`, `sub`, `tenant_id`, and `sla:evaluate`), RFC 9728 metadata, `AST_MCP_GUARD_REQUIRE_ORIGIN` env support, and `TransportSecuritySettings` Host/Origin DNS-rebinding protection.

### Known Limitations & Next Security Backlog

Remaining High and Medium findings from [`docs/security/AUDIT-2026-12.md`](docs/security/AUDIT-2026-12.md) are tracked openly for follow-up remediation:

- **High:** `H1` (`PARTIAL` — convert policy/DB `outage_cause` denylist to an NFKC-normalized allowlist), `H2` (`PARTIAL` — log `execution_audit_log` rows for non-settlement outcomes and add hash chaining), `H3` (`OPEN` — replace LRU `StepLimiter` eviction with TTL + fail-closed capacity and `(principal, trace_id)` distributed keying).
- **Medium:** `M1` (`OPEN` — bounded `localcontext` and `MAX_USD` traps for `Decimal` overflow/invalid operations on `verify_sla_calculation` and AST arithmetic), `M3` (`OPEN` — ASCII regex hardening in `parse_strict_decimal`), `M4` (`PARTIAL` — strict Pydantic `extra="forbid"` input model for `verify_sla_calculation`), `M5` (`OPEN` — remove client-supplied `approval_threshold_usd` and cap `tolerance_usd` in `verify_sla_calculation`), `M6` (`OPEN` — template-based or broad NFKC + typed narrative scalar grounding wired into MCP).

---

## Quickstart

### 1. 60-Second Zero-DB Quickstart

Requires [`uv`](https://docs.astral.sh/uv/) (`>= 0.13.5`) and Python `3.14` (pinned in `.python-version`). By default, `GuardMCPServer` loads the clean-room FinOps policy pack directly from [`policies/finops_sla_v1.json`](policies/finops_sla_v1.json) with zero external database dependencies.

```bash
# 1. Install pinned dependencies from uv.lock
uv sync --locked --dev

# 2. Export a fail-fast >=32-byte HMAC signing secret + ephemeral Ed25519 OAuth env vars above, then start the server
export AST_MCP_GUARD_HMAC_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export AST_MCP_GUARD_REQUIRE_ORIGIN=true
uv run uvicorn ast_mcp_guard.mcp.server:create_app --factory --host 127.0.0.1 --port 8000
```

In a second terminal (with `DEV_BEARER_TOKEN` exported from the snippet above), verify `/healthz` and submit a compliant stateless MCP `2026-07-28` `tools/call` request:

```bash
# Health check and OAuth 2.0 Protected Resource Metadata (public)
curl -fsS http://127.0.0.1:8000/healthz
# -> {"status":"ok","protocol_version":"2026-07-28"}
curl -fsS http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp

# Deterministic SLA credit evaluation using server-side system-of-record facts
# (acct_DEMO00001 / inc_DEMO00001: $2,000.00 invoice, 60/43200 min downtime -> 99.8611% -> 20% = $400.00)
curl -fsS -X POST http://localhost:8000/mcp \
  -H "Authorization: Bearer ${DEV_BEARER_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "Origin: http://localhost:8000" \
  -H "MCP-Protocol-Version: 2026-07-28" \
  -H "Mcp-Method: tools/call" \
  -H "Mcp-Name: evaluate_sla_credit" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "evaluate_sla_credit",
      "arguments": {
        "trace_id": "quickstart-trace-001",
        "account_id": "acct_DEMO00001",
        "incident_id": "inc_DEMO00001",
        "billing_period": "2026-12"
      },
      "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
      }
    }
  }'
```

The server returns HTTP `200` with `resultType: "complete"`, `outcome: "allow"`, `observed_uptime_pct: "99.8611"`, and `net_credit_usd: "400.00"`. Evaluating `acct_DEMO00002` / `inc_DEMO00002` (`$5,000.00` invoice) yields `net_credit_usd: "1000.00"` (`> 500.00 USD`), returning `resultType: "input_required"` with a `RequestStateBoundary`-sealed `v1.` `requestState` and URL-mode elicitation pointing to `/approvals/{approval_id}` (authorized out of band via `POST /approvals/{approval_id}/decision`).

### 2. Docker Compose + PostgreSQL 18 Quickstart

The production stack ([`compose.yml`](compose.yml), [`Dockerfile`](Dockerfile), [`db/01_policy_schema.sql`](db/01_policy_schema.sql)) pairs a pinned multi-stage `uv --locked` rootless runtime (`uid 10001`, `/usr/sbin/nologin`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`) with `postgres:18-alpine` (3NF tables, `100% ON DELETE RESTRICT`, `GIN jsonb_path_ops`, `uuidv7()`, and append-only audit mutation triggers).

```bash
# 1. Create a local .env from the placeholder template (never commit .env)
cp .env.example .env

# 2. Populate strong secrets and OAuth verifier settings in .env for:
#    - AST_MCP_GUARD_HMAC_SECRET (>= 32 bytes)
#    - AST_MCP_GUARD_OAUTH_ISSUER & AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM
#    - POSTGRES_PASSWORD
#    - AST_MCP_GUARD_POSTGRES_DSN (postgresql://ast_guard_app:<password>@postgres:5432/ast_mcp_guard)

# 3. Boot PostgreSQL 18 (auto-seeded via db/01_policy_schema.sql) and the guarded MCP server
docker compose up -d --build

# 4. Verify container health
curl -fsS http://127.0.0.1:8000/healthz
```

When finished, tear down the local stack with `docker compose down -v`.

---

## Development Quality Gates

All changes must pass lint, static security analysis, branch coverage (`>= 85%`), and the 30-case replay evaluation suite:

```bash
uv run ruff check .
uv run bandit -r src/
uv run pytest --cov=src/ast_mcp_guard --cov-branch --cov-fail-under=85
uv run python -m ast_mcp_guard.evals.runner --mode replay
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
