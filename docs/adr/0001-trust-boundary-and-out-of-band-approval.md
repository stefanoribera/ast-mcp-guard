# ADR 0001: Explicit Trust Boundary, Server-Side System-of-Record Facts, and Out-of-Band Human Approval

- **Status:** Accepted
- **Date:** 2026-12-17
- **Deciders:** Architecture & Security Review (`M-SEC-0`)
- **References:** `docs/security/AUDIT-2026-12.md` (`C1`–`C4`), `docs/security/REMEDIATION-PLAN.md`

## Context and Problem Statement

Security audit `AUDIT-2026-12` against commit `74381a6` confirmed that while `ast-mcp-guard`'s deterministic `Decimal` arithmetic (`ROUND_HALF_UP`), strict `bool`/`int`/`Decimal` isolation, depth-bounded AST evaluation, and stateless `SEP-2243` protocol firewall operate as designed, four critical trust-boundary flaws broke end-to-end financial enforcement:

1. **Unauthenticated `/mcp` Endpoint (`C4`):** `POST /mcp` accepted unauthenticated calls without OAuth 2.1 bearer verification, RFC 8707 audience binding, tenant scoping, or SDK `Host` header DNS-rebinding enforcement.
2. **Client-Supplied Financial Facts (`C3`):** `evaluate_sla_credit` accepted financial and operational ground truth (`monthly_invoice_usd`, `observed_uptime_pct`, `prior_credits_applied_usd`, `incident_verified`, `outage_cause`, `account_status`, `claim_age_days`, `service_tier`) directly from the untrusted MCP client, enabling prompt-injected or compromised agents to fabricate invoice amounts, reset monthly caps, or evade outage exclusions.
3. **Missing Settlement Idempotency and Ledger-Backed Caps (`C2`):** Neither autonomous approvals (`<= 500.00 USD`) nor escalated retries enforced single-settlement uniqueness per `(account_id, incident_id, billing_period)` or derived `prior_credits_applied_usd` from an authoritative ledger.
4. **Agent Self-Issuable Human Approval (`C1`):** Hand-rolled `amg_v1` HMAC handles in `StatelessApprovalGate` proved only that the server minted the pause token, not that a human authorized the payout. Because the calling agent received the handle and supplied `approved: true` and `approver_id` inside `inputResponses`, the agent could self-approve and replay refunds exceeding `500.00 USD`.

## Decision

Establish four strict trust domains enforced across milestones `M-SEC-1` through `M-SEC-4`:

### 1. Untrusted MCP Client Boundary (`POST /mcp` — `M-SEC-1` & `M-SEC-2`)

- **Authentication & Authorization (`C4`):** Every `/mcp` request requires an OAuth 2.1 asymmetric JWT Bearer token (`EdDSA`, `ES256`, or `RS256`; never `none` or `HS*`) verified by `JWTAccessTokenVerifier` via the official `mcp==2.3.0` resource-server stack (`AuthSettings(..., validate_token_resource=True)`, `BearerAuthBackend`, `AuthContextMiddleware`, `RequireAuthMiddleware`).
  - Tokens must carry valid `iss`, `aud` matching `resource_server_url`, `exp`, `iat`, `sub`, required scope `sla:evaluate`, and a non-empty `tenant_id` claim.
  - Unauthenticated or invalid tokens return HTTP `401` with `WWW-Authenticate` advertising RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource/mcp`); missing scopes return HTTP `403` (`insufficient_scope`).
  - SDK `TransportSecuritySettings(enable_dns_rebinding_protection=True)` enforces the `Host` and `Origin` allowlists alongside `ProtocolFirewallMiddleware`.
- **Identifier-Only Tool Contract (`C3`):** `evaluate_sla_credit` accepts only strict identifier arguments (`trace_id`, `account_id`, `incident_id`, `billing_period`, and optional `claimed_credit_usd`) validated by `EvaluateSlaCreditArgs` (`extra="forbid"`, `strict=True`, `additionalProperties: false`). Client-supplied financial facts and `policy_id` overrides are rejected fail-closed (`ARGUMENTS_INVALID`).

### 2. Authoritative Systems of Record (`FactsProvider` & `CreditLedger` — `M-SEC-2` & `M-SEC-3`)

- **Facts Resolution (`C3`):** Account standing and tier (`AccountFacts`), incident verification, enum outage cause, closure timestamp, and minute telemetry (`IncidentFacts`), and billed amounts (`InvoiceFacts`) are loaded exclusively server-side through `FactsProvider` (`JsonFixtureFactsProvider` in zero-DB mode; `PostgresFactsProvider` over 3NF `ON DELETE RESTRICT` tables when `AST_MCP_GUARD_POSTGRES_DSN` is configured).
- **Zero Cross-Tenant Existence Oracle (`C3`):** Missing accounts, cross-tenant accounts (`account.tenant_id != principal.tenant_id`), mismatched incident-to-account or billing-period bindings, and missing invoices raise an identical `MCPError(INVALID_PARAMS, "Claim facts not found", data={"code": "FACTS_NOT_FOUND"})`.
- **Idempotent Settlement & Monthly Cap Enforcement (`C2`):** `CreditLedger` (`InMemoryCreditLedger` / `PostgresCreditLedger`) supplies `prior_credits_applied_usd = ledger.settled_total(account_id, billing_period)` and atomically records settlements under `UNIQUE (account_id, incident_id, billing_period)` (with transactional `execution_audit_log` insertion in PostgreSQL). Re-evaluating or racing an already settled `(account_id, incident_id, billing_period)` returns `outcome="deny"`, `executed=false`, `matched_rule_id="duplicate_claim"`.

### 3. Sealed MRTR Wire State (`RequestStateBoundary` — `M-SEC-4`)

- Retire and delete the custom `amg_v1` HMAC handle codec; no `approval_handle` field or `amg_v1` token may appear in any response.
- Append `mcp.server.request_state.RequestStateBoundary(RequestStateSecurity(keys=[...], ttl=...), default_audience=config.server_name)` to `guard.mcp_server.middleware`.
- Handlers pass only the plaintext `approval_id` UUID in `InputRequiredResult.request_state`. `RequestStateBoundary` encrypts and authenticates it at the wire boundary into a `v1.` AES-256-GCM token (HKDF-SHA256 key derivation) bound to JSON-RPC method, tool name, canonical argument digest, server audience, TTL, and the default `authenticated_principal` `(client_id, iss, sub)`. Tampered, expired, or cross-principal tokens are rejected at the boundary with JSON-RPC `-32602` (`INVALID_PARAMS`).

### 4. Out-of-Band Human Approval Authority (`ApprovalRepository` & Approver Endpoint — `M-SEC-4`)

- When `evaluate_sla_credit` requires human approval (`net_credit_usd > 500.00 USD` or escalation rule match) and no `requestState` is present:
  1. Persist a `pending` `ApprovalRecord` bound to `(tenant_id, requester_subject, requester_client_id, tool_name, arguments_sha256, account_id, incident_id, billing_period, policy_id, policy_version, net_credit_usd, expires_at)`.
  2. Return `InputRequiredResult` with `request_state=approval_id`, `_meta={"approval_id": approval_id, "net_credit_usd": ..., "threshold_usd": ...}`, and URL-mode elicitation (`ElicitRequestURLParams`) pointing to `{approval_ui_base_url}/approvals/{approval_id}`.
- Human decisions are recorded **only** via `POST /approvals/{approval_id}/decision` on the outer FastAPI application, authenticated by `JWTAccessTokenVerifier` and enforcing:
  - `401` on missing/invalid bearer token;
  - `403` on missing `sla:approve` scope, `approver.tenant_id != record.tenant_id`, or `approver.subject == record.requester_subject` (mandatory separation of duties);
  - `404` on unknown `approval_id`;
  - `409` when status is not `pending` or the record has expired.
- When the MCP client retries `tools/call` with the unsealed `requestState`:
  - The server re-verifies `tenant_id`, `requester_subject`, `arguments_sha256`, and freshly recomputed `net_credit_usd` (`APPROVAL_INVALID` otherwise).
  - Client `inputResponses` are **never** read for `approved` or `approver_id`; an agent retry while `pending` receives `InputRequiredResult` again.
  - `approved` transitions atomically `approved -> consumed` (`ApprovalRepository.consume`) in the same unit of work as `CreditLedger.settle(..., approval_id=approval_id)`, executing at most once; subsequent replays fail closed with `APPROVAL_CONSUMED`.

## Architecture Diagram (Post-Remediation Trust Boundaries)

```text
+------------------------+     Bearer JWT (sla:evaluate, tenant_id)     +-----------------------------+
| Untrusted MCP Client   | -------------------------------------------> | POST /mcp                   |
| (LLM Agent)            |     Identifier-only EvaluateSlaCreditArgs    | - ProtocolFirewallMiddleware|
|                        | <------------------------------------------- | - BearerAuth + RequireAuth  |
+------------------------+     InputRequiredResult (v1. sealed state,   | - RequestStateBoundary      |
                               URL elicitation, zero approval_handle)   +--------------+--------------+
                                                                                       |
+------------------------+     Bearer JWT (sla:approve, tenant_id,                     | Server-side ports
| Human FinOps Approver  |     sub != requester_subject)                               v
| (Separate Principal)   | ---> POST /approvals/{id}/decision --------> +-----------------------------+
+------------------------+                                              | Authoritative Core & Stores |
                                                                        | - FactsProvider (3NF / JSON)|
                                                                        | - PolicyStore & NumericVerif|
                                                                        | - ApprovalRepository (1-use)|
                                                                        | - CreditLedger (UNIQUE key) |
                                                                        +-----------------------------+
```

## Verified `mcp==2.3.0` SDK Invariants

Verified against `.venv/lib/python3.14/site-packages/mcp/`:

- `mcp/server/request_state.py:80-138,399-449`: `RequestStateSecurity` binds `authenticated_principal` `(client_id, iss, sub)` by default and seals `v1.` AES-256-GCM envelopes via `RequestStateBoundary`.
- `mcp/server/auth/middleware/bearer_auth.py:91-165` & `mcp/server/lowlevel/server.py:812-842`: `RequireAuthMiddleware` emits HTTP `401` (`error="invalid_token"`, `resource_metadata=...`) and HTTP `403` (`error="insufficient_scope"`).
- `mcp/server/auth/routes.py:201-261`: `build_resource_metadata_url` maps `http://localhost:8000/mcp` to `/.well-known/oauth-protected-resource/mcp` (RFC 9728 §3.1).
- `mcp/server/transport_security.py:50-70`: `TransportSecuritySettings` supports `"host:*"` port wildcards (`127.0.0.1:*`, `localhost:*`, `[::1]:*`), requiring an explicit `:port` when `:*` is used and rejecting unauthorized `Host` headers with HTTP `421`.
- `mcp_types` (`mcp.types.ElicitRequestURLParams`): URL-mode elicitation serializes cleanly on `2026-07-28` (`elicitation_id` sieved automatically on the `2026-07-28` wire).

## Alternatives Considered

1. **Asymmetric Approver Signatures Embedded Inside Client `inputResponses`:** Rejected. Still relies on routing authorization artifacts through the untrusted MCP client channel, complicates browser/IdP UX compared to standard OAuth 2.1 endpoints, and requires server-side state anyway to guarantee single-use consumption before TTL expiry.
2. **Signed Fact Attestations Passed as Tool Arguments:** Rejected. Bloats tool schemas, exposes raw financial attributes to prompt context unnecessarily, and duplicates system-of-record lookups the server can perform directly by identifier.

## Consequences

- **Positive:** Eliminates self-approval (`C1`), double-settlement and cap-reset (`C2`), fact fabrication (`C3`), and unauthenticated access (`C4`) while preserving 100% deterministic `Decimal` evaluation and zero-DB testability via in-memory/JSON port implementations.
- **Trade-offs / Migration Cost:** Breaking schema change for `evaluate_sla_credit` callers, existing unit tests (`tests/test_mcp_protocol.py`, `tests/test_eval_harness.py`), and adversarial evaluation cases (`src/ast_mcp_guard/evals/cases.json`), tracked in `docs/PROGRESS.md` across `M-SEC-1`..`M-SEC-4`.
