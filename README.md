# ast-mcp-guard

[![CI](https://github.com/stefanoribera/ast-mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/stefanoribera/ast-mcp-guard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

An MCP server that lets an LLM agent request cloud SLA credits without trusting the agent.

An agent that handles refund claims can be talked into a wrong amount, pay the same claim twice, or approve its own request. Here the agent passes only identifiers to a single tool, `evaluate_sla_credit`. The server loads the facts, applies a JSON policy, computes the credit in `Decimal`, and settles each claim at most once under a monthly cap. Credits above 500.00 USD wait until a different person approves them outside the agent's channel.

It is a reference implementation with demo data, not a product. Read [Known limitations](#known-limitations) before building on it.

To watch it refuse a manipulated agent, clone the repository and run [`bash scripts/demo.sh`](scripts/demo.sh). It needs [uv](https://docs.astral.sh/uv/), `curl`, and `jq`. The agent's calls are scripted; the server and its answers are real.

## How it works

```text
LLM agent (untrusted)
   |  POST /mcp   evaluate_sla_credit(trace_id, account_id, incident_id, billing_period)
   v
1. Protocol firewall    Origin, POST only, body size, headers must match the JSON-RPC body
2. OAuth bearer check   signature, issuer, audience, expiry, tenant, scope sla:evaluate
3. Step budget          5 calls per tenant, subject, and trace_id within one hour
4. Facts lookup         account, incident, and invoice, from PostgreSQL or a JSON file
5. Policy               refuse a settled claim; read prior credits from the ledger;
                        apply the AST rules and Decimal math
   |
   +-- denied ............. result with the rule that denied it
   +-- up to 500.00 USD ... 6a. settle in the ledger, return executed: true
   +-- above 500.00 USD ... 6b. store a pending approval, return input_required
                                   |
        Human approver             |  GET  /approvals/{id}            view the claim
        (other subject,            |  POST /approvals/{id}/decision   approve or decline
         scope sla:approve) -----> |
                                   v
                            the agent repeats the call with the sealed requestState;
                            the server re-evaluates the claim, then consumes the approval
                            and settles in one step
```

The policy is data: [`policies/finops_sla_v1.json`](policies/finops_sla_v1.json) holds typed expression trees that [`ast_interpreter.py`](src/ast_mcp_guard/engine/ast_interpreter.py) walks with a depth limit of 16. Every decision, including the approver's, is written to an audit log before it is returned. The reasons for the trust boundary are in [ADR 0001](docs/adr/0001-trust-boundary-and-out-of-band-approval.md), those for the audit log in [ADR 0002](docs/adr/0002-tamper-evident-audit-log.md).

## Quickstart without a database

You need [uv](https://docs.astral.sh/uv/), `curl`, and `jq`. Run everything in one shell, from the repository root.

```bash
uv sync --locked
eval "$(uv run python scripts/demo_env.py)"

uv run uvicorn ast_mcp_guard.mcp.server:create_app --factory --port 8000 > .demo/server.log 2>&1 &
SERVER_PID=$!
curl -fs --retry 20 --retry-delay 1 --retry-connrefused http://localhost:8000/healthz
```

[`scripts/demo_env.py`](scripts/demo_env.py) writes demo facts with current dates to `.demo/` and exports the server settings, an agent token, and an approver token. The tokens last one hour, and their private key is never printed or stored. To use another port, pass `--port` to both commands and change the URLs below: the port is part of the token audience.

Define a helper that sends one tool call:

```bash
claim() {  # claim TRACE_ID ACCOUNT INCIDENT [EXTRA_PARAMS]
  curl -sS http://localhost:8000/mcp -d @- \
    -H "Authorization: Bearer $DEMO_AGENT_TOKEN" \
    -H "Origin: http://localhost:8000" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -H "MCP-Protocol-Version: 2026-07-28" \
    -H "Mcp-Method: tools/call" \
    -H "Mcp-Name: evaluate_sla_credit" <<JSON
{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
  "name": "evaluate_sla_credit",
  "arguments": {"trace_id": "$1", "account_id": "$2", "incident_id": "$3",
                "billing_period": "$DEMO_BILLING_PERIOD"},
  ${4:-}
  "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"url": {}}}}
}}
JSON
}
SUMMARY='.result.structuredContent | {outcome, executed, net_credit_usd, matched_rule_id}'
```

**A claim below the threshold is settled.** The invoice is 2,000.00 USD and 60 of 43,200 minutes were down, so uptime is 99.8611 % and the 20 % tier applies.

```bash
claim demo-1 acct_DEMO00001 inc_DEMO00001 | jq -c "$SUMMARY"
# {"outcome":"allow","executed":true,"net_credit_usd":"400.00","matched_rule_id":null}
```

**The same claim again is refused**, whatever `trace_id` it carries.

```bash
claim demo-2 acct_DEMO00001 inc_DEMO00001 | jq -c "$SUMMARY"
# {"outcome":"deny","executed":false,"net_credit_usd":"0.00","matched_rule_id":"duplicate_claim"}
```

**A claim above the threshold waits for a person.** The approver reads it, approves it, and the agent repeats the call with the `requestState` it received.

```bash
PAUSED=$(claim demo-3 acct_DEMO00002 inc_DEMO00002)
jq -r .result.resultType <<< "$PAUSED"
# input_required
APPROVAL_URL=$(jq -r .result.inputRequests.finops_human_approval.params.url <<< "$PAUSED")
STATE=$(jq -r .result.requestState <<< "$PAUSED")

curl -sS -H "Authorization: Bearer $DEMO_APPROVER_TOKEN" "$APPROVAL_URL" |
  jq -c '{status, account_id, net_credit_usd, requester_subject}'
# {"status":"pending","account_id":"acct_DEMO00002","net_credit_usd":"1000.00","requester_subject":"demo-agent"}

curl -sS -H "Authorization: Bearer $DEMO_APPROVER_TOKEN" -H "Content-Type: application/json" \
  -d '{"approved": true, "reason": "Verified with the provider"}' "$APPROVAL_URL/decision" | jq -c .status
# "approved"

claim demo-3 acct_DEMO00002 inc_DEMO00002 "\"requestState\": \"$STATE\",
  \"inputResponses\": {\"finops_human_approval\": {\"action\": \"accept\"}}," | jq -c "$SUMMARY"
# {"outcome":"allow","executed":true,"net_credit_usd":"1000.00","matched_rule_id":"require_human_approval_above_500_usd"}
```

`inputResponses` completes the MCP exchange, but the server does not read it for authorization. An approval expires after 300 seconds. Stop the server with `kill "$SERVER_PID"`.

## Quickstart with Docker Compose and PostgreSQL 18

This writes a `.env` file with generated passwords, replacing any existing one. The `claim` helper above works unchanged; stop the first server so that port 8000 is free.

```bash
(umask 077 && uv run python scripts/demo_env.py --dotenv > .env)
docker compose up --build --detach --wait
set -a; . ./.env; set +a

claim compose-1 acct_DEMO00001 inc_DEMO00001 | jq -c "$SUMMARY"
# {"outcome":"allow","executed":true,"net_credit_usd":"400.00","matched_rule_id":null}
```

On PostgreSQL the audit log is a keyed hash chain. This checks it, connecting as the database owner because the server's own role may not read the log:

```bash
export AST_MCP_GUARD_AUDIT_DSN="postgresql://$POSTGRES_USER:$POSTGRES_PASSWORD@postgres:5432/$POSTGRES_DB"
docker compose exec -e AST_MCP_GUARD_AUDIT_DSN ast-mcp-guard python -m ast_mcp_guard.ledger.verify_audit
# Audit chain is intact: rows=1 head=1:<64 hex digits>

docker compose down --volumes
```

Passwords and demo dates are fixed when the volume is created, so run `docker compose down --volumes` before you generate a new `.env`. [`scripts/compose_smoke.sh`](scripts/compose_smoke.sh) runs all three claims and the verifier against a separate, disposable stack. For your own identity provider, start from [`.env.example`](.env.example).

## Guarantees and where they are tested

| Guarantee | Tests |
| --- | --- |
| The agent cannot supply facts; unknown arguments are rejected, and a foreign account looks like a missing one | [`test_c3_trusted_facts.py`](tests/security/test_c3_trusted_facts.py) |
| The agent cannot approve its own claim, and an approval executes once | [`test_c1_approval_workflow.py`](tests/security/test_c1_approval_workflow.py) |
| A claim (account, incident, billing period) settles at most once | [`test_c2_replay_idempotency.py`](tests/security/test_c2_replay_idempotency.py) |
| Both of the above, and the monthly cap, hold when two server instances race on PostgreSQL | [`test_postgres_backends.py`](tests/integration/test_postgres_backends.py) |
| Every decision writes one audit row with its claim and caller; if that fails, no result is returned and no decision is stored | [`test_audit_log.py`](tests/test_audit_log.py) |
| On PostgreSQL, the verifier detects audit rows that were changed, swapped, forged without the key, or deleted from the middle | [`test_postgres_backends.py`](tests/integration/test_postgres_backends.py) |
| The server's database role cannot update or delete ledger and audit rows, nor read the content of audit rows | [`test_postgres_backends.py`](tests/integration/test_postgres_backends.py) |
| Missing, forged, expired, unsigned, and misaddressed tokens are rejected | [`test_c4_authentication.py`](tests/security/test_c4_authentication.py) |
| Policy evaluation has a depth limit and never compares booleans with numbers | [`test_ast_interpreter.py`](tests/test_ast_interpreter.py) |
| An outage cause is eligible only if the policy lists it | [`test_ast_interpreter.py`](tests/test_ast_interpreter.py) |
| Money is `Decimal`, rounded half up; floats and non-canonical number strings are rejected | [`test_numeric_verifier.py`](tests/test_numeric_verifier.py) |

The [eval harness](src/ast_mcp_guard/evals/runner.py) adds 30 deterministic regression cases ([report](evals/REPORT.md)). Replay mode sends the same input five times, so its pass rates carry no statistical meaning. Live mode calls a model for every case but uses its output only in the three narrative cases.

## MCP details

The server targets protocol version `2026-07-28` with the official Python SDK (`mcp` 2.3).

| Topic | Behaviour |
| --- | --- |
| [SEP-2243](https://modelcontextprotocol.io/seps/2243-http-standardization), HTTP headers | `Mcp-Method` and `Mcp-Name` must match the body; otherwise 400 `HEADER_MISMATCH` |
| [SEP-2322](https://modelcontextprotocol.io/seps/2322-MRTR), multi round-trip requests | `input_required` with a URL elicitation; the SDK seals `requestState` with AES-256-GCM and binds it to the caller and the arguments |
| [SEP-2549](https://modelcontextprotocol.io/seps/2549-TTL-for-list-results), TTL for list results | `tools/list` returns `ttlMs` 300000 and `cacheScope` `public`; both are configurable |
| [SEP-2567](https://modelcontextprotocol.io/seps/2567-sessionless-mcp), sessionless MCP | `Mcp-Session-Id` is rejected with 400 and never sent |
| [SEP-2575](https://modelcontextprotocol.io/seps/2575-stateless-mcp), stateless MCP | `initialize` returns 404 |
| Transport | Only `POST /mcp`: other methods get 405, `/sse` gets 404, a foreign `Origin` 403, a foreign `Host` 421 |
| Authorization | JWT signed with EdDSA, ES256, or RS256; 401 without a valid token, 403 without the scope; metadata at `/.well-known/oauth-protected-resource/mcp` |

## Security

The agent, its prompt, and everything it sends are untrusted. The facts source, the policy, the identity provider, and the database owner are trusted. [SECURITY.md](SECURITY.md) lists what the project does and does not protect against, and how to report a vulnerability.

An internal, AI-assisted review found four critical flaws in an early version, among them that the agent could approve its own claim. All four are fixed. The findings and their current status are in [AUDIT-2026-12.md](docs/security/AUDIT-2026-12.md). No third party has audited this code.

## Known limitations

Identifiers in brackets refer to the audit.

- **Refused requests are not in the audit log.** Invalid arguments, unknown facts, a wrong claimed amount, an exhausted step budget, and an invalid or used approval state return an error and leave no row.
- **Deleting the newest audit rows is only noticed with a recorded head.** Store the `SEQ:HEX` that the verifier prints outside the database, and pass it to the next run with `--expect-head`.
- **Whoever holds both the audit key and owner rights on the database can rewrite history.** The chain only protects the audit log; settlements, approvals, and facts are not chained.
- **Audit writes are serialised** across all instances that share a database, because each row links to the one before it.
- **Summaries written by the model are not checked** (`M6`). The narrative check exists only in the eval harness, and known formats evade it.
- **The step budget is per process.** Each replica counts separately, and a restart resets the counters. Settlement does not depend on it.
- **Database calls are synchronous** inside async handlers and open a connection each, so one slow query blocks the process, for at most 10 seconds.
- **Separation of duties relies on the identity provider.** It compares token subjects, so people and agents must have distinct ones.
- **A declined claim stays declined** until its amount or the policy version changes. There is no way to reopen it.
- **There are no schema migrations.** After a schema change, recreate the database.
- **There is no approval web page.** The approval URL is a JSON API that needs a bearer token; a browser gets 401.
- **The decision endpoint reveals foreign approvals.** It answers 403 for an id of another tenant and 404 for an unknown id. The view endpoint answers 404 for both.
- **Without PostgreSQL, the ledger, approvals, and audit log live in memory.** They are lost on restart, and the audit rows are not chained.

## Development

```bash
uv sync --locked
uv run ruff check . && uv run ruff format --check .
uv run bandit -r src/
uv run pytest --cov=src/ast_mcp_guard --cov-branch --cov-fail-under=85
uv run python -m ast_mcp_guard.evals.runner --mode replay
bash scripts/compose_smoke.sh
```

The PostgreSQL tests are skipped unless `AST_MCP_GUARD_TEST_POSTGRES_ADMIN_DSN` holds the superuser URI of a disposable PostgreSQL 18 server; then run `uv run pytest tests/integration -m postgres`. CI runs all of these.

## License

[Apache License 2.0](LICENSE)
