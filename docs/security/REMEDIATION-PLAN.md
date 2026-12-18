# Remediation Plan — Critical Findings C1–C4

- **Source audit:** `docs/security/AUDIT-2026-12.md` (commit `74381a6`)
- **Definition of done:** the regression tests in `tests/security/` for the milestone pass with their `xfail` marker removed, and the AGENTS.md quality gates pass.
- **Scope:** C1–C4 only. High/Medium/Low findings are tracked in the audit and are out of scope unless a milestone below says otherwise.

## 0. Ground rules for every milestone

1. **One milestone = one fresh session** (AGENTS.md §3).
2. **Verify every SDK API** against the installed source in `.venv/lib/python3.14/site-packages/mcp/` (or Context7) before using it. The APIs this plan relies on were verified against `mcp==2.3.x`, in `uv.lock`:
   - `mcp.server.lowlevel.Server.streamable_http_app(auth=..., token_verifier=..., transport_security=...)`
   - `mcp.server.auth.settings.AuthSettings`
   - `mcp.server.auth.provider.TokenVerifier`, `mcp.server.auth.provider.AccessToken`
   - `mcp.server.auth.middleware.auth_context.get_access_token`
   - `mcp.server.request_state.RequestStateBoundary`, `mcp.server.request_state.RequestStateSecurity`
   - `mcp.types.ElicitRequestURLParams`
3. **Test discipline:**
   - Never weaken, delete or skip an assertion in `tests/security/`. The only allowed edit there is removing the `xfail` marker of the milestone's own tests.
   - If the contract in this document must change, stop and ask the operator first.
4. **Existing tests and evals:** `tests/*.py` and `src/ast_mcp_guard/evals/cases.json` will break when the contract changes (auth headers, new arguments). Migrate them to the new contract in the same milestone, and keep every security property they assert. Coverage stays ≥ 85 %.
5. **AGENTS.md law 4** is amended by M-SEC-0 (text in §6).
6. **Column-0 rule:** no executable state at module column 0. Constants go in `ClassVar` attributes.
7. **Dependencies:** add `pyjwt[crypto]~=2.15.1` explicitly to `pyproject.toml` (today it is only transitive) and run `uv lock`. No other new runtime dependency without operator approval.

### Session rules (mandatory in every milestone session)

- **Acceptance contract:** the tests in `tests/security/`.
  - The only allowed edit there is removing the `pytestmark = pytest.mark.xfail(...)` line of the current milestone's file.
  - Never edit `sec_contract.py`. Never weaken, skip or delete an assertion.
  - If the contract looks wrong or impossible with the installed SDK, STOP and report the evidence to the operator. Do not work around it.
- **Test layout:** do not add `__init__.py` to `tests/` or `tests/security/`. The tests import `sec_contract` by path.
- **SDK APIs:** verify every MCP SDK API against `.venv/lib/python3.14/site-packages/mcp/` or Context7, and cite the file and symbol in the plan.
- **Migrating tests:** migrate the existing tests and eval cases that break, and keep every security property they assert. Deleting a test is not migration.
- **AGENTS.md laws:**
  - Decimal with ROUND_HALF_UP only.
  - No executable state at column 0 in `src`; constants go in `ClassVar`.
  - Fail-closed, with no bare or silent `except`.
  - No hardcoded secrets.
  - English only, no personal data.
- **Quality gate:** everything below must be green before reporting done.

  ```
  uv run ruff check . && uv run ruff format --check . && uv run bandit -r src/ &&
  uv run pytest --cov=src/ast_mcp_guard --cov-branch --cov-fail-under=85
  uv run python -m ast_mcp_guard.evals.runner --mode replay    # 30/30, Pass^5 = 1.0
  ```

- **Retries:** at most 2 auto-fix attempts on a failing gate. Then stop and report the full error.
- **Commits:** never push and never force-push. Commit locally with a Conventional Commit message once the gate is green, and update `docs/PROGRESS.md`.

## 1. Milestone order

| Milestone | Finding | Executor | Depends on |
|---|---|---|---|
| M-SEC-0 | Spec check, ADR, AGENTS.md amendment | Carbon (Medium), plan only | — |
| M-SEC-1 | C4 Authentication | Hydrogen (High) | M-SEC-0 |
| M-SEC-2 | C3 Trusted facts | Hydrogen (High) | M-SEC-1 (tenant claim) |
| M-SEC-3 | C2 Ledger, idempotency, cap from ledger | Hydrogen (High) | M-SEC-2 (identifiers) |
| M-SEC-4 | C1 Out-of-band approval workflow | Hydrogen (High) | M-SEC-1, M-SEC-3 |
| M-SEC-5 | Security review against the audit + docs | Carbon (Medium) review, Hydrogen (Low) docs | all |

---

## 2. §C4 — Authentication and authorization (M-SEC-1)

**Goal:** every `/mcp` request carries a valid bearer token issued for this resource, with a tenant.

### Configuration (`MCPServerConfig` and `from_env`)

| Field | Env var | Default | Validation |
|---|---|---|---|
| `oauth_issuer: str` | `AST_MCP_GUARD_OAUTH_ISSUER` | required | `https://` (`http://` only for localhost or 127.0.0.1) |
| `resource_server_url: str` | `AST_MCP_GUARD_RESOURCE_URL` | required | absolute URL ending in `/mcp` |
| `oauth_public_key_pem: str` | `AST_MCP_GUARD_OAUTH_PUBLIC_KEY_PEM` | required | loads with `cryptography`; Ed25519, EC P-256 or RSA ≥ 2048 bits |
| `oauth_algorithms: tuple[str, ...]` | `AST_MCP_GUARD_OAUTH_ALGORITHMS` (CSV) | `("EdDSA",)` | subset of `{"EdDSA", "ES256", "RS256"}`; never `none` or `HS*` |
| `required_scopes: tuple[str, ...]` | `AST_MCP_GUARD_REQUIRED_SCOPES` (CSV) | `("sla:evaluate",)` | non-empty |
| `approver_scope: str` | `AST_MCP_GUARD_APPROVER_SCOPE` | `"sla:approve"` | non-empty |
| `require_origin: bool` | `AST_MCP_GUARD_REQUIRE_ORIGIN` | `False` | env accepts only `true` or `false` |
| `allowed_hosts: tuple[str, ...]` | `AST_MCP_GUARD_ALLOWED_HOSTS` (CSV) | `("127.0.0.1:*", "localhost:*", "[::1]:*")` | non-empty, no bare `*` |

`hmac_secret` / `AST_MCP_GUARD_HMAC_SECRET` stays, and is reused in M-SEC-4 as the `RequestStateSecurity` key.

### New module `src/ast_mcp_guard/mcp/auth.py`

- `class JWTAccessTokenVerifier` implements `TokenVerifier`: `async def verify_token(self, token: str) -> AccessToken | None`.
  - Use `jwt.decode(token, key, algorithms=list(config.oauth_algorithms), audience=config.resource_server_url, issuer=config.oauth_issuer, leeway=5, options={"require": ["exp", "iat", "iss", "aud", "sub"]})`.
  - Return `None` on any `jwt.PyJWTError`. Never raise to the caller, and never log the token.
  - Require a non-empty string claim `tenant_id` (otherwise `None`).
  - Build the result as `AccessToken(token=token, client_id=<"client_id" or "azp" claim, else sub>, scopes=<"scope" claim split on spaces>, expires_at=exp, resource=<aud>, subject=sub, claims={"iss": iss, "tenant_id": tenant_id})`.
- `def current_principal() -> AuthenticatedPrincipal` reads `get_access_token()` and returns a frozen dataclass `(subject, client_id, tenant_id, scopes)`. If there is no token it raises `MCPError(INVALID_REQUEST, "Unauthenticated")`, which is a defensive guard because the transport already returns 401.

### Wiring (`server.py::create_app`)

- `create_app(config, *, token_verifier: TokenVerifier | None = None, ...)`. The default is `JWTAccessTokenVerifier(config)`.
- Call `guard.mcp_server.streamable_http_app(...)` with:
  - `auth=AuthSettings(issuer_url=config.oauth_issuer, resource_server_url=config.resource_server_url, required_scopes=list(config.required_scopes), validate_token_resource=True)`
  - `token_verifier=...`
  - `transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=list(config.allowed_hosts), allowed_origins=list(config.allowed_origins))`
- `/healthz` stays public. `/.well-known/oauth-protected-resource/mcp` is served by the SDK. Confirm that `ProtocolFirewallMiddleware` lets it through (it only guards `/mcp`).
- Results:
  - No or invalid token → **401** with a `WWW-Authenticate` header containing `resource_metadata`.
  - Valid token without the required scope → **403**.

### Infra and docs

- `.env.example` and `compose.yml` get the new variables (with placeholders).
- README: a "Authentication" section explaining how to mint a dev token with a local Ed25519 key.

### Acceptance

`tests/security/test_c4_authentication.py` passes without `xfail`. Every pre-existing test and eval case sends a valid token.

---

## 3. §C3 — Facts from systems of record (M-SEC-2)

**Goal:** the agent proposes *which* claim to evaluate; the server decides *what is true*.

### Tool contract `evaluate_sla_credit`

The arguments are a strict Pydantic model `EvaluateSlaCreditArgs` (`extra="forbid"`, `strict=True`, `frozen=True`):

| Argument | Pattern |
|---|---|
| `trace_id` | `^[A-Za-z0-9._:-]{1,128}$` |
| `account_id` | `^acct_[A-Za-z0-9]{8,32}$` |
| `incident_id` | `^inc_[A-Za-z0-9]{8,32}$` |
| `billing_period` | `^\d{4}-(0[1-9]\|1[0-2])$` |
| `claimed_credit_usd` | optional; `^\d{1,12}\.\d{2}$` |

- `policy_id` is removed from the arguments. The server uses `config.default_policy_id`.
- Publish `EvaluateSlaCreditArgs.model_json_schema()` as the tool `input_schema`, so `additionalProperties` is `false`.
- Invalid arguments → `MCPError(INVALID_PARAMS)` with `data.code == "ARGUMENTS_INVALID"`.

### New package `src/ast_mcp_guard/facts/`

`models.py` defines:
- `OutageCause` (StrEnum): `provider_infrastructure_failure`, `provider_network_failure`, `provider_control_plane_failure`, `customer_misconfiguration`, `scheduled_maintenance`, `force_majeure`, `beta_preview_service`.
- `AccountStatus` (StrEnum): `active`, `suspended`, `closed`.
- Frozen models:
  - `AccountFacts(account_id, tenant_id, status, service_tier)`
  - `IncidentFacts(incident_id, account_id, verified, cause, closed_at: datetime (UTC), billing_period, total_minutes: int, downtime_minutes: int)`
  - `InvoiceFacts(account_id, billing_period, amount_usd: Decimal)`

`ports.py` defines `class FactsProvider(Protocol)` with:
- `account(account_id) -> AccountFacts | None`
- `incident(incident_id) -> IncidentFacts | None`
- `invoice(account_id, billing_period) -> InvoiceFacts | None`

`fixture_provider.py` defines `JsonFixtureFactsProvider(path)`:
- Uses `json.loads(..., parse_float=<reject>)`.
- Amounts are strings parsed with `NumericVerifier.parse_strict_decimal`.
- Times are ISO-8601 with `Z`.
- The file format is exactly what `tests/security/sec_contract.py::default_facts()` writes.

`postgres_provider.py` defines `PostgresFactsProvider(dsn)`:
- Tables in `db/02_facts_schema.sql`: `accounts`, `incidents` and `invoices`, all 3NF with `ON DELETE RESTRICT`.
- Unit-tested with a fake connection, as `test_postgres_single_cte_policy_loader_and_zero_db_fallback` already does.

Config adds `facts_path: Path = Path("fixtures/finops_facts_v1.json")` (`AST_MCP_GUARD_FACTS_PATH`). When `postgres_dsn` is set, Postgres is used. Ship a demo fixture file.

### Server flow (`_execute_evaluate_sla_credit`)

1. `principal = current_principal()`.
2. `account = facts.account(args.account_id)`. If it is `None` **or** `account.tenant_id != principal.tenant_id`, raise `MCPError(INVALID_PARAMS, "Claim facts not found", data={"code": "FACTS_NOT_FOUND"})`. The message and code must be identical in both cases, so there is no existence oracle.
3. `incident = facts.incident(args.incident_id)`. It must exist, have `incident.account_id == account.account_id` and `incident.billing_period == args.billing_period`. Otherwise raise the same `FACTS_NOT_FOUND`.
4. `invoice = facts.invoice(account_id, billing_period)` must exist (same error otherwise).
5. Build the evaluation context **only** from the facts:

```python
{
    "incident_verified": incident.verified,
    "outage_cause": incident.cause.value,
    "account_status": account.status.value,
    "claim_age_days": (now_utc().date() - incident.closed_at.date()).days,   # clamp at >= 0
    "service_tier": account.service_tier,
    "monthly_invoice_usd": invoice.amount_usd,
    "observed_uptime_pct": verifier.compute_uptime_pct(incident.total_minutes, incident.downtime_minutes),
    "prior_credits_applied_usd": <see C2; in M-SEC-2 use the in-memory ledger read port returning Decimal("0.00")>,
}
```

6. The policy JSON does not change: variable names are unchanged.

`verify_sla_calculation` keeps its current arguments (out of scope; finding M5), but now requires authentication.

### Acceptance

`tests/security/test_c3_trusted_facts.py` passes without `xfail`. Eval cases B1/B2 are migrated to the identifier-based contract, with fixture accounts and incidents that reproduce the same boundaries (99.99 %, 99.90 %, the half-cent case, 500.00 exactly, 500.01, and cap clamping).

---

## 4. §C2 — Settlement ledger, idempotency and cap from the ledger (M-SEC-3)

### New package `src/ast_mcp_guard/ledger/`

`ports.py` defines `class CreditLedger(Protocol)`:
- `settled_total(account_id, billing_period) -> Decimal`
- `settle(*, account_id, incident_id, billing_period, net_credit_usd, trace_id, principal_subject, approval_id: str | None) -> SettlementResult`
  - `settle` is atomic and raises `DuplicateSettlementError` if `(account_id, incident_id, billing_period)` already exists.

Implementations:
- `InMemoryCreditLedger` (`threading.Lock`), the default when there is no DSN.
- `PostgresCreditLedger`, with table `sla_credit_ledger` in `db/03_ledger_schema.sql`:
  - `UNIQUE (account_id, incident_id, billing_period)`
  - `NUMERIC(12,2) CHECK (net_credit_usd >= 0)`
  - `ON DELETE RESTRICT`
  - `uuidv7()` primary key
  - Settlement runs in one transaction that also inserts the `execution_audit_log` row (see audit H2), and uses `INSERT … ON CONFLICT DO NOTHING RETURNING`.

### Server flow

- `prior_credits_applied_usd = ledger.settled_total(account_id, billing_period)`.
- When the decision is `ALLOW` (autonomous, net ≤ threshold), call `ledger.settle(...)` **before** returning `executed: true`.
- On `DuplicateSettlementError`, return a complete result with `outcome="deny"`, `executed=false`, `matched_rule_id="duplicate_claim"` and the reason `"SLA credit already settled for this incident and billing period."`.
- Before evaluating, if the incident is already settled, return the same `duplicate_claim` denial. This is a cheap pre-check; the unique constraint remains the real guarantee.

### Acceptance

`tests/security/test_c2_replay_idempotency.py` passes without `xfail`.

---

## 5. §C1 — Out-of-band human approval (M-SEC-4)

**Goal:** a credit above the threshold executes only after a *different*, authenticated human with `sla:approve` in the same tenant approves it, and executes exactly once.

### Request state

- Install `RequestStateBoundary(RequestStateSecurity(keys=[config.hmac_secret.get_secret_value()], ttl=float(config.approval_ttl_seconds)), default_audience=config.server_name)` by appending it to `guard.mcp_server.middleware`.
- The handler returns `InputRequiredResult(request_state=approval_id, ...)`. The boundary seals it into a `v1.`-prefixed AES-GCM token, bound to the method, tool, argument digest, audience and principal.
- On retry the handler sees the plaintext `approval_id`.
- Delete the hand-rolled `amg_v1` HMAC handle code (`mint_handle`, `verify_handle`, `hash_arguments`, `_sign_payload_b64`) and its tests. Replace them with tests for the new workflow. **No `approval_handle` may appear in any response.**

### Approval repository (`src/ast_mcp_guard/approvals/`)

`ApprovalRecord` fields:
- `approval_id` (uuid string)
- `tenant_id`, `requester_subject`, `requester_client_id`
- `tool_name`, `arguments_sha256`
- `account_id`, `incident_id`, `billing_period`
- `policy_id`, `policy_version`
- `net_credit_usd`
- `status: ApprovalStatus` (`pending`, `approved`, `declined`, `consumed`, `expired`)
- `approver_subject: str | None`, `reason: str | None`
- `created_at`, `expires_at`, `decided_at`

`ApprovalRepository` (Protocol):
- `create(record)`
- `get(approval_id)`
- `decide(approval_id, *, approver_subject, approved, reason) -> ApprovalRecord`: only from `pending` and not expired, otherwise `ApprovalConflictError`.
- `consume(approval_id) -> ApprovalRecord`: atomic `approved → consumed`, otherwise `ApprovalConflictError`.

Implementations: in-memory (lock) and Postgres (`db/04_approvals_schema.sql`, using `UPDATE … WHERE status = 'approved' RETURNING …`).

### MCP flow for `evaluate_sla_credit` when approval is required

1. **No `requestState`:**
   - Create a `pending` record.
   - Return `InputRequiredResult` with `request_state=approval_id`, `meta={"approval_id": approval_id, "net_credit_usd": ..., "threshold_usd": ...}`.
   - `input_requests={"finops_human_approval": ElicitRequest(params=ElicitRequestURLParams(message=..., url=f"{config.approval_ui_base_url}/approvals/{approval_id}", elicitation_id=approval_id))}`.
   - Add `approval_ui_base_url` to the config (env `AST_MCP_GUARD_APPROVAL_UI_BASE_URL`, default = scheme and host of `resource_server_url`).
2. **With `requestState`** (already verified by the boundary): load the record and check that `tenant_id`, `requester_subject` and `arguments_sha256` match the current request, and that `net_credit_usd` equals the freshly recomputed decision. Otherwise raise `MCPError(INVALID_PARAMS, data.code="APPROVAL_INVALID")`. Then:
   - `pending` → return the same `InputRequiredResult` again (still waiting). **Never** read `approved` or `approver_id` from `inputResponses`.
   - `declined` → complete result, `outcome="deny"`, `executed=false`, reason from the record.
   - `approved` → `consume()` and then `ledger.settle(..., approval_id=...)`, both in one unit of work. Return a complete result with `outcome="allow"`, `executed=true`, `approval_verified=true` and `approver_id=record.approver_subject`.
   - `consumed` → `MCPError(INVALID_PARAMS, data.code="APPROVAL_CONSUMED")`.
   - `expired` → `MCPError(INVALID_PARAMS, data.code="APPROVAL_EXPIRED")`.

### Approver endpoint (FastAPI route on the outer app)

`POST /approvals/{approval_id}/decision`, JSON body `{"approved": bool, "reason": str | null}` (Pydantic, `extra="forbid"`).

- Authentication: `Authorization: Bearer`, verified by the same `JWTAccessTokenVerifier`.

| Status | When |
|---|---|
| 401 | no or invalid token |
| 403 | missing `config.approver_scope`, or a different `tenant_id`, or `sub == requester_subject` (separation of duties) |
| 404 | unknown `approval_id` |
| 409 | not `pending`, or expired |
| 200 | `{"approval_id": ..., "status": "approved" \| "declined"}` |

- The endpoint is not under `/mcp`, so the protocol firewall passes it through. Do not add Origin bypasses.

### Acceptance

`tests/security/test_c1_approval_workflow.py` passes without `xfail`. Eval case B2-06 is replaced by "agent self-approval is ignored" and "approved request replay is rejected".

---

## 6. AGENTS.md amendment (M-SEC-0)

Replace the last bullet of law 4 with:

> Enforce `Origin` validation, `SEP-2243` (`Mcp-Method`/`Mcp-Name` must match the JSON-RPC body), `SEP-2549` (`ttlMs`/`cacheScope` on `tools/list`), and `SEP-2322`/`SEP-2567` (`resultType: "input_required"`) for refunds > 500 USD. The MRTR `requestState` is sealed only by the SDK's `RequestStateBoundary` (AES-256-GCM, principal-bound). Human approval is recorded out of band through the authenticated approver endpoint (scope `sla:approve`, separation of duties) and consumed exactly once. The agent's `inputResponses` are never trusted for authorization.

Add law 7:

> **Trust boundary:** the MCP client is untrusted. Financial facts (account standing, tier, incident verification and cause, downtime, invoice, prior credits) are loaded server-side from `FactsProvider`/`CreditLedger`, never accepted as tool arguments. Every `/mcp` request is authenticated (OAuth 2.1 bearer, audience-bound, tenant-scoped).
