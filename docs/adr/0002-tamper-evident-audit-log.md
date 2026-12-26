# ADR 0002: Tamper-evident audit log

- **Status:** Accepted
- **Date:** 2026-12-25
- **Related:** [ADR 0001](0001-trust-boundary-and-out-of-band-approval.md); [`docs/security/AUDIT-2026-12.md`](../security/AUDIT-2026-12.md), finding `H2`

## Context

`execution_audit_log` should let someone reconstruct later which credits were granted or refused, to whom, and on what grounds. At first it recorded settlements only. A row did not name its claim or its caller, and denials, pauses, and the approver's decisions left no trace.

Triggers and grants keep the server's database role from changing rows. They do not bind the table owner, who can disable the triggers, and nothing would show that a row had been changed.

## Decision

### 1. Every decision writes exactly one row

A row names the tenant, the acting subject, and the claim (`account_id`, `incident_id`, `billing_period`). The events are:

| Event | `outcome` | Written |
| --- | --- | --- |
| Credit settled | `allow` | in the settlement transaction |
| Claim denied: by the policy, as a duplicate, or after a decline | `deny` | before the result is returned |
| No SLA breach | `no_sla_breach` | before the result is returned |
| `input_required` returned, also when the approval is still pending | `approval_required` | before the result is returned |
| Approver decides | `approved` or `declined` | in the transaction that changes the approval |

If the row cannot be written, the caller gets an error instead of the result: a tool result with `isError`, or HTTP 503 from the decision endpoint. In that case nothing is settled and no approver decision is stored. A pending approval may already have been opened; the next call returns it.

Requests refused before a decision exists are not logged: invalid arguments, unknown facts, a wrong claimed amount, an exhausted step budget, and an invalid or used approval state. A settlement attempt that is retried because the monthly total changed is not logged either; the final result is.

### 2. In PostgreSQL, the rows form a keyed hash chain

Each row stores `chain_seq` (1, 2, 3, and so on), `prev_hash` (the `row_hash` of the previous row, or 32 zero bytes for the first), and `row_hash`. The last is the HMAC-SHA256 of a canonical JSON form of every other column. `audit_chain.py` is the only definition of that form, for the writer and the verifier alike.

`chain_seq` defines the order, not `evaluated_at`, because clocks can step back.

### 3. The key is separate

`AST_MCP_GUARD_AUDIT_HMAC_KEY` is required with a database and has no other use. It is not `AST_MCP_GUARD_HMAC_SECRET`, so either can be rotated alone. A chain can only be verified with the key that wrote it. The verifier takes one key and starts at the first row, so a new key needs a new log, in a recreated database; the old log has to be kept together with its key.

### 4. There is one chain, and writes to it are serialised

A transaction appends its row last. It takes one advisory lock for the whole log, reads the head and the database clock, and inserts. The lock is held until the commit, so the next writer sees the row. It is always the last lock a transaction takes, which rules out deadlocks with the locks on accounts, claims, and approvals.

The application role may insert rows and read `chain_seq` and `row_hash`. It cannot read any other column.

### 5. A separate command verifies the chain

`python -m ast_mcp_guard.ledger.verify_audit` recomputes every hash and checks links and numbering in a read-only transaction. It connects with `AST_MCP_GUARD_AUDIT_DSN`, as a role that may read the table; `GRANT SELECT ON execution_audit_log` is enough. It prints the number of rows and the head as `SEQ:HEX`, or the first bad position. With `--expect-head SEQ:HEX` it also fails if that row is missing or has another hash.

## Alternatives considered

- **A chain without a key.** Rejected: whoever can change a row can recompute all later hashes. It would only reveal careless changes.
- **Hashes computed by a database trigger.** Rejected: the key would have to be in the database, within reach of the owner whose changes the chain should reveal.
- **One chain per tenant.** Rejected for now: it would let tenants write in parallel, but each chain would need its own recorded head, and removing a whole tenant's chain would leave no gap.

## Consequences

- A change, a swap, a forged row, or a deletion in the middle is detected if whoever did it lacks the key.
- Deleting the newest rows leaves a valid, shorter chain. Only `--expect-head`, with a head recorded outside the database, reveals it. Someone has to record heads regularly.
- Whoever holds the key and owner rights on the database can rewrite the chain. The server holds the key, so the key must not be available to the database's administrators.
- The chain covers the audit log only. Settlements, approvals, facts, and the policy can still be changed by the owner.
- Audit writes are serialised across all instances. A transaction that hangs while it holds the chain lock blocks every other decision until `idle_in_transaction_session_timeout` ends it after 10 seconds; meanwhile, waiting calls fail after 5 seconds (`lock_timeout`). Both are set on the role in `db/00_roles.sql`.
- An agent can make the log grow with claims that are denied. The step budget limits that per trace only.
- The in-memory ledger records the same rows without a chain. They are lost on restart.
