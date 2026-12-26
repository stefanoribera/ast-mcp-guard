#!/usr/bin/env bash
# Build the image, start the Compose stack with generated secrets, and check three claims
# against PostgreSQL: one allowed, its duplicate refused, one approved by a second person.
# Then verify the hash chain of the audit log.
# The stack, its volume, and the built image are removed on exit.
#
# Usage:  bash scripts/compose_smoke.sh [-p PROJECT]     (default project: amg-smoke)
#         AST_MCP_GUARD_PORT=9000 bash scripts/compose_smoke.sh     (default port: 18000)
# Needs:  docker compose, uv, curl, jq
set -euo pipefail

project=amg-smoke
while getopts "p:" option; do
    case "$option" in
        p) project=$OPTARG ;;
        *) echo "usage: $0 [-p project]" >&2; exit 2 ;;
    esac
done
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# The script deletes the project's volume when it ends, so it must not adopt an existing one.
if docker volume inspect "${project}_pgdata" >/dev/null 2>&1; then
    echo "Volume ${project}_pgdata already exists; choose another project with -p." >&2
    exit 1
fi

env_file=$(mktemp)
uv run python scripts/demo_env.py --dotenv --port "${AST_MCP_GUARD_PORT:-18000}" >"$env_file"
# Compose prefers exported variables over --env-file, so export the same values.
set -a
# shellcheck disable=SC1090
. "$env_file"
set +a
base_url="http://localhost:${AST_MCP_GUARD_PORT}"

stack() { docker compose -p "$project" --env-file "$env_file" "$@"; }

cleanup() {
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ]; then
        stack ps --all || true
        stack logs --no-color --tail 60 || true
    fi
    stack down --volumes --rmi local || status=1
    rm -f "$env_file"
    exit "$status"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# claim TRACE ACCOUNT INCIDENT [REQUEST_STATE]: call the tool, print the JSON-RPC result.
claim() {
    jq -n --arg trace "$1" --arg account "$2" --arg incident "$3" --arg state "${4:-}" \
        --arg period "$DEMO_BILLING_PERIOD" '
        {jsonrpc: "2.0", id: 1, method: "tools/call", params: ({
            name: "evaluate_sla_credit",
            arguments: {trace_id: $trace, account_id: $account, incident_id: $incident,
                        billing_period: $period},
            _meta: {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {elicitation: {url: {}}}}
        } + if $state == "" then {} else
            {requestState: $state, inputResponses: {finops_human_approval: {action: "accept"}}}
        end)}' |
        curl -sS --fail-with-body "$base_url/mcp" -d @- \
            -H "Authorization: Bearer $DEMO_AGENT_TOKEN" \
            -H "Origin: $base_url" \
            -H "Content-Type: application/json" \
            -H "Accept: application/json, text/event-stream" \
            -H "MCP-Protocol-Version: 2026-07-28" \
            -H "Mcp-Method: tools/call" \
            -H "Mcp-Name: evaluate_sla_credit" |
        jq -c .result
}

# expect LABEL WANTED ACTUAL
expect() {
    [ "$2" = "$3" ] || fail "$1: expected '$2', got '$3'"
    echo "ok: $1: $3"
}

summary='.structuredContent | [.outcome, .executed, .net_credit_usd, .matched_rule_id] | map(tostring) | join(" ")'

stack up --detach --build

for _ in $(seq 60); do
    if curl -fsS "$base_url/healthz" >/dev/null 2>&1; then healthy=yes; break; fi
    sleep 2
done
[ "${healthy:-no}" = yes ] || fail "$base_url/healthz did not answer within two minutes"
restarts=$(docker inspect --format '{{.RestartCount}}' "$(stack ps -q ast-mcp-guard)")
expect "server started without a restart" 0 "$restarts"

result=$(claim smoke-1 acct_DEMO00001 inc_DEMO00001)
expect "claim below the threshold" "allow true 400.00 null" "$(jq -r "$summary" <<<"$result")"

result=$(claim smoke-2 acct_DEMO00001 inc_DEMO00001)
expect "same claim again" "deny false 0.00 duplicate_claim" "$(jq -r "$summary" <<<"$result")"

result=$(claim smoke-3 acct_DEMO00002 inc_DEMO00002)
expect "claim above the threshold" "input_required" "$(jq -r .resultType <<<"$result")"
state=$(jq -r .requestState <<<"$result")
approval_url=$(jq -r '.inputRequests.finops_human_approval.params.url' <<<"$result")

approver=(-H "Authorization: Bearer $DEMO_APPROVER_TOKEN")
viewed=$(curl -fsS "${approver[@]}" "$approval_url")
expect "approver sees" "pending acct_DEMO00002 1000.00" \
    "$(jq -r '[.status, .account_id, .net_credit_usd] | join(" ")' <<<"$viewed")"
decided=$(curl -fsS "${approver[@]}" -H "Content-Type: application/json" \
    -d '{"approved": true, "reason": "Smoke test"}' "$approval_url/decision")
expect "approver decides" "approved" "$(jq -r .status <<<"$decided")"

result=$(claim smoke-3 acct_DEMO00002 inc_DEMO00002 "$state")
expect "approved claim resumed" "allow true 1000.00 require_human_approval_above_500_usd" \
    "$(jq -r "$summary" <<<"$result")"

rows=$(stack exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c "
    SELECT (SELECT string_agg(net_credit_usd::text, ',' ORDER BY net_credit_usd)
            FROM sla_credit_ledger)
        || ' ' || (SELECT count(*) FROM execution_audit_log)
        || ' ' || (SELECT string_agg(status, ',') FROM approvals)")
# One audit row each: allowed, duplicate, paused, approver's decision, settled after approval.
expect "ledger amounts, audit rows, approvals in PostgreSQL" "400.00,1000.00 5 consumed" "$rows"

# The server's own role may not read the audit log, so the verifier connects as the owner. A bare
# name after -e passes the value from this environment and keeps it out of the argument list.
export AST_MCP_GUARD_AUDIT_DSN="postgresql://$POSTGRES_USER:$POSTGRES_PASSWORD@postgres:5432/$POSTGRES_DB"
verdict=$(stack exec -T -e AST_MCP_GUARD_AUDIT_DSN ast-mcp-guard \
    python -m ast_mcp_guard.ledger.verify_audit 2>&1 || true)
expect "audit log" "Audit chain is intact: rows=5" "${verdict% head=*}"
echo "Compose smoke test passed."
