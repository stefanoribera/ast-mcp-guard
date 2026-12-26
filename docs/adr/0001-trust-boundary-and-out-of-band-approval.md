# ADR 0001: Trust boundary, server-side facts, and out-of-band approval

- **Status:** Accepted
- **Date:** 2026-12-17; revised 2026-12-25 to match the implementation
- **Related:** [`docs/security/AUDIT-2026-12.md`](../security/AUDIT-2026-12.md), findings `C1` to `C4`, `R1`, `R4` to `R7`

## Context

The server decides whether a cloud customer receives an SLA credit, and how much. Its client is an LLM agent. The agent reads text written by others, so its behaviour can be steered by whoever writes that text, and it has to be treated as an attacker with valid credentials.

The first version (commit `74381a6`) computed credits correctly but trusted the agent. An internal review found four critical flaws:

1. **`C1`:** the agent could approve its own claim. The server returned a signed handle and accepted `approved: true` from whoever sent it back.
2. **`C2`:** nothing recorded that a claim had been paid, so a replay paid it again, and the agent supplied the prior credits that the monthly cap depends on.
3. **`C3`:** the agent supplied the financial facts: invoice amount, uptime, outage cause, account status.
4. **`C4`:** `POST /mcp` had no authentication.

## Decision

### 1. The agent passes identifiers and nothing else

`evaluate_sla_credit` is the only tool. It accepts `trace_id`, `account_id`, `incident_id`, `billing_period`, and an optional `claimed_credit_usd`, which can only be checked against the computed amount. The model is closed (`EvaluateSlaCreditArgs`, `extra="forbid"`); anything else is rejected with `ARGUMENTS_INVALID`.

Every `/mcp` request needs an OAuth bearer token: a JWT signed with EdDSA, ES256, or RS256, with valid `iss`, `aud`, `exp`, `iat`, and `sub`, a non-empty `tenant_id`, and the scope `sla:evaluate`. `JWTAccessTokenVerifier` checks it through the resource-server support of the official SDK. The SDK also enforces the Host and Origin allowlists.

### 2. Facts and prior credits come from systems of record

`FactsProvider` loads the account, the incident, and the invoice, from PostgreSQL when a DSN is configured and from a JSON file otherwise. The server computes uptime and claim age itself. A missing account, an account of another tenant, and an incident or invoice that does not match all produce the same `FACTS_NOT_FOUND` error, so the tool does not reveal which accounts exist.

`CreditLedger` records settlements and supplies the prior credits for the monthly cap:

- A claim, identified by `(account_id, incident_id, billing_period)`, settles at most once. A second attempt is denied with `duplicate_claim`.
- The caller passes the settled total its decision was based on. The ledger recomputes that total inside the settlement critical section and writes nothing if it has changed. The server then evaluates the claim again, at most three times, and fails closed after that. This keeps the cap intact when several instances settle claims of one account at once.
- In PostgreSQL, the settlement and its audit row are written in one transaction. The audit log also records every decision that settles nothing; see [ADR 0002](0002-tamper-evident-audit-log.md).

### 3. Approval is a server-side record, decided by someone else

When the policy requires approval (a net credit above 500.00 USD), the server stores a pending `ApprovalRecord` and returns an MCP `input_required` result ([SEP-2322](https://modelcontextprotocol.io/seps/2322-MRTR)) with a URL-mode elicitation that points to the approval.

- The record is bound to the tenant, the requester, the tool, a digest of the arguments, the claim, the policy id and version, and the exact amount. It expires after a configurable time, 300 seconds by default.
- The digest excludes `trace_id`, which only groups calls for the step budget. An agent that starts a new trace resumes the same approval.
- A claim has at most one pending or approved record. The same request returns the existing one; a different request for the same claim is refused with `APPROVAL_ALREADY_PENDING`.
- The approver reads the record with `GET /approvals/{approval_id}` and decides with `POST /approvals/{approval_id}/decision`. Both need a token of the same tenant with the scope `sla:approve`. The decision is refused when the approver's subject equals the requester's.
- A decision on a record that is not pending, or has expired, returns 409. A declined claim stays declined for the same amount and policy version, whoever asks again.

The agent then repeats the call with the `requestState` it received. The server checks the record against the caller and the arguments, evaluates the claim again, and requires the same policy version and amount. `ApprovalRepository.consume_and_settle` moves the record from `approved` to `consumed` and settles the credit in one unit of work, so an approval executes at most once. The server does not read the agent's `inputResponses` for authorization.

### 4. The SDK seals the round-trip state

`requestState` carries only the approval id. The SDK's `RequestStateBoundary` seals it with AES-256-GCM and binds it to the method, the tool, the arguments, the server, and the authenticated principal. The project contains no signing or encryption code of its own for this purpose. All instances must share `AST_MCP_GUARD_HMAC_SECRET`.

## Alternatives considered

- **Approver signatures inside the agent's `inputResponses`.** Rejected: authorization would still travel through the untrusted channel, and single use would need server-side state anyway.
- **Signed facts passed as tool arguments.** Rejected: this exposes financial data to the prompt and duplicates lookups that the server can do by identifier.

## Consequences

- The agent cannot choose the facts, the amount, or the approval, whatever it is told. It can still file valid claims it should not have filed.
- Separation of duties compares token subjects. It holds only if the identity provider gives people and agents distinct subjects.
- The server needs state: a ledger and an approval store. The protocol stays stateless, but several instances require PostgreSQL. The in-memory stores are for one process and for tests.
- A mistaken decline cannot be undone through the API.
- The approval URL is an authenticated JSON API. A deployment needs its own approval page in front of it.
