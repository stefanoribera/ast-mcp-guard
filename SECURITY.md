# Security policy

## Supported versions

The project has no releases yet. Only the latest commit on the default branch receives security fixes.

## Reporting a vulnerability

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/stefanoribera/ast-mcp-guard/security/advisories/new)). Please do not open a public issue.

Include the commit, the configuration that matters, and the requests that reproduce the problem. There is no guaranteed response time and no bounty.

## Trust boundaries

| Party | Trusted? | Why |
| --- | --- | --- |
| LLM agent (`POST /mcp`) | No | It reads text that others write. A valid token identifies it but does not make its claims true. |
| Human approver (`/approvals/...`) | For decisions within its tenant | It needs the scope `sla:approve` and a token subject different from the requester's. |
| Identity provider | Yes | It issues subjects, tenants, and scopes. The server verifies its signature with one configured public key. |
| Facts source and policy | Yes | The server applies them as they are. |
| Database owner | Yes | It can change any row. Only changes to the audit log are detectable, and only while the owner does not hold the audit key. The server itself connects as the restricted role `ast_guard_app`. |

## What it protects against

- **Invented facts.** The tool accepts identifiers only. Amounts, uptime, causes, and prior credits come from the server's own sources.
- **Self-approval.** A credit above 500.00 USD needs a decision by another subject, made on a separate endpoint that requires the scope `sla:approve`. What the agent reports about the approval is ignored.
- **Double payment.** A claim settles at most once and an approval executes at most once, also when several server instances share one PostgreSQL database.
- **Exceeding the monthly cap** by splitting or racing claims.
- **Access across tenants.** The tool answers the same for a foreign account and a missing one. One exception is known: the decision endpoint answers 403 for an approval of another tenant and 404 for an unknown id.
- **Forged or misdirected tokens.** Unsigned, symmetric, expired, and wrong-audience tokens are rejected.
- **Browser-based requests** from foreign origins, and DNS rebinding, through the Origin and Host allowlists.
- **Rewriting history through the server's database role**, which cannot update or delete ledger and audit rows.
- **Unnoticed changes to the audit log.** On PostgreSQL, each audit row carries an HMAC that covers its content and the previous row. [`verify_audit`](src/ast_mcp_guard/ledger/verify_audit.py) detects rows that someone without the key has changed, reordered, inserted, or deleted, except for the case below.

## What it does not protect against

- **Wrong facts.** An incorrect invoice or incident record yields an incorrect credit.
- **A valid but unwanted claim.** An agent can file any claim that the policy allows for its tenant.
- **One person with two identities.** Separation of duties compares token subjects only.
- **Stolen tokens.** Tokens are bearer tokens. The server checks no revocation list, so a token works until it expires.
- **Misleading text from the model.** The server does not check what the agent tells the customer.
- **Load.** The step budget bounds one agent's loops within one process. It is not a rate limiter, and database calls block the event loop.
- **Plain HTTP.** The server does not terminate TLS; put it behind a proxy that does.
- **Deletion of the newest audit rows**, unless the verifier is given a chain head that was recorded outside the database (`--expect-head`).
- **Tampering by whoever holds both the audit key and owner rights on the database.** They can rewrite the whole chain. The server holds the key too, so a compromised server can add false rows, but its database role cannot change old ones.
- **Tampering with other tables.** Settlements, approvals, facts, and the policy are not hash-chained.
- **A record of refused requests.** The audit log contains decisions only, not calls that were rejected before a decision.

The remaining open findings are listed in the [audit](docs/security/AUDIT-2026-12.md), and the practical consequences in the README under [Known limitations](README.md#known-limitations).
