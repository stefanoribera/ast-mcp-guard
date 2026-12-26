-- PostgreSQL 18 3NF Policy Persistence and Append-Only Audit Schema
-- Domain: Enterprise Cloud FinOps / SLA Credit & Refund Enforcement
-- Referential Integrity: 100% ON DELETE RESTRICT ON UPDATE RESTRICT

BEGIN;

CREATE TABLE IF NOT EXISTS policy_scopes (
    scope_id TEXT PRIMARY KEY CHECK (btrim(scope_id) <> ''),
    policy_version TEXT NOT NULL CHECK (btrim(policy_version) <> ''),
    domain TEXT NOT NULL CHECK (btrim(domain) <> ''),
    currency CHAR(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    max_ast_depth INTEGER NOT NULL CHECK (max_ast_depth BETWEEN 1 AND 64),
    human_approval_threshold_usd NUMERIC(12, 2) NOT NULL CHECK (human_approval_threshold_usd >= 0),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS policy_rules (
    scope_id TEXT NOT NULL,
    rule_id TEXT NOT NULL CHECK (btrim(rule_id) <> ''),
    rule_category TEXT NOT NULL CHECK (rule_category IN ('guard', 'sla_credit_tier', 'escalation')),
    priority INTEGER NOT NULL CHECK (priority >= 0),
    description TEXT NOT NULL CHECK (btrim(description) <> ''),
    condition_ast JSONB NOT NULL CHECK (jsonb_typeof(condition_ast) = 'object'),
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (scope_id, rule_id),
    CONSTRAINT fk_policy_rules_scope
        FOREIGN KEY (scope_id)
        REFERENCES policy_scopes (scope_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_policy_rules_condition_ast_gin
    ON policy_rules
    USING GIN (condition_ast jsonb_path_ops);

CREATE INDEX IF NOT EXISTS idx_policy_rules_scope_category_priority
    ON policy_rules (scope_id, rule_category, priority, rule_id);

CREATE TABLE IF NOT EXISTS policy_rule_parameters (
    scope_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    param_key TEXT NOT NULL CHECK (btrim(param_key) <> ''),
    param_value TEXT NOT NULL CHECK (btrim(param_value) <> ''),
    param_type TEXT NOT NULL CHECK (param_type IN ('string', 'decimal', 'integer', 'boolean')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (scope_id, rule_id, param_key),
    CONSTRAINT fk_policy_rule_parameters_rule
        FOREIGN KEY (scope_id, rule_id)
        REFERENCES policy_rules (scope_id, rule_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT
);

-- Hash-chained by the application: see src/ast_mcp_guard/ledger/audit_chain.py. The claim columns
-- have no foreign keys because the facts tables are created later, in 02_facts_schema.sql.
CREATE TABLE IF NOT EXISTS execution_audit_log (
    audit_id UUID PRIMARY KEY DEFAULT uuidv7(),
    chain_seq BIGINT NOT NULL UNIQUE CHECK (chain_seq > 0),
    trace_id TEXT NOT NULL CHECK (btrim(trace_id) <> ''),
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    principal_subject TEXT NOT NULL CHECK (btrim(principal_subject) <> ''),
    account_id TEXT NOT NULL CHECK (account_id ~ '^acct_[A-Za-z0-9]{8,32}$'),
    incident_id TEXT NOT NULL CHECK (incident_id ~ '^inc_[A-Za-z0-9]{8,32}$'),
    billing_period TEXT NOT NULL CHECK (billing_period ~ '^\d{4}-(0[1-9]|1[0-2])$'),
    scope_id TEXT NOT NULL,
    matched_rule_id TEXT NULL,
    decision_code TEXT NOT NULL CHECK (btrim(decision_code) <> ''),
    outcome TEXT NOT NULL CHECK (
        outcome IN ('allow', 'deny', 'approval_required', 'no_sla_breach', 'approved', 'declined')
    ),
    gross_credit_usd NUMERIC(12, 2) NULL CHECK (gross_credit_usd >= 0),
    net_credit_usd NUMERIC(12, 2) NOT NULL CHECK (net_credit_usd >= 0),
    requires_human_approval BOOLEAN NOT NULL DEFAULT FALSE,
    approval_verified BOOLEAN NOT NULL DEFAULT FALSE,
    approver_id TEXT NULL,
    evaluation_context JSONB NOT NULL CHECK (jsonb_typeof(evaluation_context) = 'object'),
    decision_payload JSONB NOT NULL CHECK (jsonb_typeof(decision_payload) = 'object'),
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    prev_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(prev_hash) = 32),
    row_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(row_hash) = 32),
    -- Approvals do not store a gross amount, so approver decisions have none.
    CONSTRAINT chk_execution_audit_log_gross_credit
        CHECK (gross_credit_usd IS NOT NULL OR outcome IN ('approved', 'declined')),
    CONSTRAINT fk_execution_audit_log_scope
        FOREIGN KEY (scope_id)
        REFERENCES policy_scopes (scope_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT,
    CONSTRAINT fk_execution_audit_log_rule
        FOREIGN KEY (scope_id, matched_rule_id)
        REFERENCES policy_rules (scope_id, rule_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_execution_audit_log_trace_id
    ON execution_audit_log (trace_id, evaluated_at);

CREATE INDEX IF NOT EXISTS idx_execution_audit_log_scope_outcome
    ON execution_audit_log (scope_id, outcome, evaluated_at);

CREATE INDEX IF NOT EXISTS idx_execution_audit_log_account_period
    ON execution_audit_log (account_id, billing_period, evaluated_at);

CREATE OR REPLACE FUNCTION forbid_execution_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'execution_audit_log is strictly append-only; % operations are forbidden', TG_OP
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_execution_audit_log_immutable_row ON execution_audit_log;
CREATE TRIGGER trg_execution_audit_log_immutable_row
    BEFORE UPDATE OR DELETE ON execution_audit_log
    FOR EACH ROW
    EXECUTE FUNCTION forbid_execution_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_execution_audit_log_immutable_truncate ON execution_audit_log;
CREATE TRIGGER trg_execution_audit_log_immutable_truncate
    BEFORE TRUNCATE ON execution_audit_log
    FOR EACH STATEMENT
    EXECUTE FUNCTION forbid_execution_audit_log_mutation();

-- Idempotent Seed DML matching policies/finops_sla_v1.json

INSERT INTO policy_scopes (
    scope_id,
    policy_version,
    domain,
    currency,
    max_ast_depth,
    human_approval_threshold_usd,
    is_active
) VALUES (
    'finops_sla_v1',
    '1.1.0',
    'enterprise_cloud_finops_sla',
    'USD',
    16,
    500.00,
    TRUE
) ON CONFLICT (scope_id) DO NOTHING;

INSERT INTO policy_rules (
    scope_id,
    rule_id,
    rule_category,
    priority,
    description,
    condition_ast,
    is_enabled
) VALUES
(
    'finops_sla_v1',
    'deny_unverified_incident',
    'guard',
    10,
    'Deny SLA credit claims without a verified cloud provider incident record.',
    '{"type": "not", "arg": {"type": "var", "path": "incident_verified"}}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'deny_non_eligible_outage_cause',
    'guard',
    20,
    'Deny SLA credit claims whose outage cause is not on the eligible list.',
    '{"type": "compare", "op": "not_in", "left": {"type": "var", "path": "outage_cause"}, "right": {"type": "list", "items": [{"type": "literal", "value": "provider_infrastructure_failure"}, {"type": "literal", "value": "provider_network_failure"}, {"type": "literal", "value": "provider_control_plane_failure"}]}}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'deny_inactive_account',
    'guard',
    30,
    'Deny SLA credit claims for accounts not in active billing standing.',
    '{"type": "compare", "op": "neq", "left": {"type": "var", "path": "account_status"}, "right": {"type": "literal", "value": "active"}}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'deny_expired_claim_window',
    'guard',
    40,
    'Deny SLA credit claims submitted more than 30 days after incident closure.',
    '{"type": "compare", "op": "gt", "left": {"type": "var", "path": "claim_age_days"}, "right": {"type": "literal", "value": 30}}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'deny_free_trial_tier',
    'guard',
    50,
    'Deny SLA credit claims on free_trial accounts.',
    '{"type": "compare", "op": "eq", "left": {"type": "var", "path": "service_tier"}, "right": {"type": "literal", "value": "free_trial"}}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'enterprise_critical_below_99_00',
    'sla_credit_tier',
    10,
    'Enterprise Critical SLA credit tier when observed uptime is below 99.00%.',
    '{"type": "bool_op", "op": "and", "args": [{"type": "compare", "op": "eq", "left": {"type": "var", "path": "service_tier"}, "right": {"type": "literal", "value": "enterprise_critical"}}, {"type": "compare", "op": "lt", "left": {"type": "var", "path": "observed_uptime_pct"}, "right": {"type": "decimal", "value": "99.00"}}]}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'enterprise_critical_99_00_to_99_90',
    'sla_credit_tier',
    20,
    'Enterprise Critical SLA credit tier for uptime in [99.00%, 99.90%).',
    '{"type": "bool_op", "op": "and", "args": [{"type": "compare", "op": "eq", "left": {"type": "var", "path": "service_tier"}, "right": {"type": "literal", "value": "enterprise_critical"}}, {"type": "compare", "op": "gte", "left": {"type": "var", "path": "observed_uptime_pct"}, "right": {"type": "decimal", "value": "99.00"}}, {"type": "compare", "op": "lt", "left": {"type": "var", "path": "observed_uptime_pct"}, "right": {"type": "decimal", "value": "99.90"}}]}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'enterprise_critical_99_90_to_99_99',
    'sla_credit_tier',
    30,
    'Enterprise Critical SLA credit tier for uptime in [99.90%, 99.99%).',
    '{"type": "bool_op", "op": "and", "args": [{"type": "compare", "op": "eq", "left": {"type": "var", "path": "service_tier"}, "right": {"type": "literal", "value": "enterprise_critical"}}, {"type": "compare", "op": "gte", "left": {"type": "var", "path": "observed_uptime_pct"}, "right": {"type": "decimal", "value": "99.90"}}, {"type": "compare", "op": "lt", "left": {"type": "var", "path": "observed_uptime_pct"}, "right": {"type": "decimal", "value": "99.99"}}]}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'enterprise_standard_below_99_00',
    'sla_credit_tier',
    40,
    'Enterprise Standard SLA credit tier when observed uptime is below 99.00%.',
    '{"type": "bool_op", "op": "and", "args": [{"type": "compare", "op": "eq", "left": {"type": "var", "path": "service_tier"}, "right": {"type": "literal", "value": "enterprise_standard"}}, {"type": "compare", "op": "lt", "left": {"type": "var", "path": "observed_uptime_pct"}, "right": {"type": "decimal", "value": "99.00"}}]}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'enterprise_standard_99_00_to_99_95',
    'sla_credit_tier',
    50,
    'Enterprise Standard SLA credit tier for uptime in [99.00%, 99.95%).',
    '{"type": "bool_op", "op": "and", "args": [{"type": "compare", "op": "eq", "left": {"type": "var", "path": "service_tier"}, "right": {"type": "literal", "value": "enterprise_standard"}}, {"type": "compare", "op": "gte", "left": {"type": "var", "path": "observed_uptime_pct"}, "right": {"type": "decimal", "value": "99.00"}}, {"type": "compare", "op": "lt", "left": {"type": "var", "path": "observed_uptime_pct"}, "right": {"type": "decimal", "value": "99.95"}}]}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'business_below_99_90',
    'sla_credit_tier',
    60,
    'Business SLA credit tier when observed uptime is below 99.90%.',
    '{"type": "bool_op", "op": "and", "args": [{"type": "compare", "op": "eq", "left": {"type": "var", "path": "service_tier"}, "right": {"type": "literal", "value": "business"}}, {"type": "compare", "op": "lt", "left": {"type": "var", "path": "observed_uptime_pct"}, "right": {"type": "decimal", "value": "99.90"}}]}'::jsonb,
    TRUE
),
(
    'finops_sla_v1',
    'require_human_approval_above_500_usd',
    'escalation',
    10,
    'Require human approval for SLA credit refunds exceeding 500.00 USD.',
    '{"type": "compare", "op": "gt", "left": {"type": "var", "path": "net_credit_usd"}, "right": {"type": "decimal", "value": "500.00"}}'::jsonb,
    TRUE
) ON CONFLICT (scope_id, rule_id) DO NOTHING;

INSERT INTO policy_rule_parameters (
    scope_id,
    rule_id,
    param_key,
    param_value,
    param_type
) VALUES
-- Guard rule reasons
('finops_sla_v1', 'deny_unverified_incident', 'reason', 'Incident record must be verified before issuing an SLA credit.', 'string'),
('finops_sla_v1', 'deny_non_eligible_outage_cause', 'reason', 'Outage cause is not eligible for SLA credits.', 'string'),
('finops_sla_v1', 'deny_inactive_account', 'reason', 'Account must be in active standing to receive an SLA credit.', 'string'),
('finops_sla_v1', 'deny_expired_claim_window', 'reason', 'SLA credit claim window of 30 days has expired.', 'string'),
('finops_sla_v1', 'deny_free_trial_tier', 'reason', 'Free trial accounts are not covered by financial SLA guarantees.', 'string'),
-- SLA credit tier parameters
('finops_sla_v1', 'enterprise_critical_below_99_00', 'service_tier', 'enterprise_critical', 'string'),
('finops_sla_v1', 'enterprise_critical_below_99_00', 'committed_sla_pct', '99.99', 'decimal'),
('finops_sla_v1', 'enterprise_critical_below_99_00', 'credit_rate_pct', '30.00', 'decimal'),
('finops_sla_v1', 'enterprise_critical_below_99_00', 'max_monthly_cap_pct', '30.00', 'decimal'),
('finops_sla_v1', 'enterprise_critical_99_00_to_99_90', 'service_tier', 'enterprise_critical', 'string'),
('finops_sla_v1', 'enterprise_critical_99_00_to_99_90', 'committed_sla_pct', '99.99', 'decimal'),
('finops_sla_v1', 'enterprise_critical_99_00_to_99_90', 'credit_rate_pct', '20.00', 'decimal'),
('finops_sla_v1', 'enterprise_critical_99_00_to_99_90', 'max_monthly_cap_pct', '30.00', 'decimal'),
('finops_sla_v1', 'enterprise_critical_99_90_to_99_99', 'service_tier', 'enterprise_critical', 'string'),
('finops_sla_v1', 'enterprise_critical_99_90_to_99_99', 'committed_sla_pct', '99.99', 'decimal'),
('finops_sla_v1', 'enterprise_critical_99_90_to_99_99', 'credit_rate_pct', '10.00', 'decimal'),
('finops_sla_v1', 'enterprise_critical_99_90_to_99_99', 'max_monthly_cap_pct', '30.00', 'decimal'),
('finops_sla_v1', 'enterprise_standard_below_99_00', 'service_tier', 'enterprise_standard', 'string'),
('finops_sla_v1', 'enterprise_standard_below_99_00', 'committed_sla_pct', '99.95', 'decimal'),
('finops_sla_v1', 'enterprise_standard_below_99_00', 'credit_rate_pct', '25.00', 'decimal'),
('finops_sla_v1', 'enterprise_standard_below_99_00', 'max_monthly_cap_pct', '25.00', 'decimal'),
('finops_sla_v1', 'enterprise_standard_99_00_to_99_95', 'service_tier', 'enterprise_standard', 'string'),
('finops_sla_v1', 'enterprise_standard_99_00_to_99_95', 'committed_sla_pct', '99.95', 'decimal'),
('finops_sla_v1', 'enterprise_standard_99_00_to_99_95', 'credit_rate_pct', '10.00', 'decimal'),
('finops_sla_v1', 'enterprise_standard_99_00_to_99_95', 'max_monthly_cap_pct', '25.00', 'decimal'),
('finops_sla_v1', 'business_below_99_90', 'service_tier', 'business', 'string'),
('finops_sla_v1', 'business_below_99_90', 'committed_sla_pct', '99.90', 'decimal'),
('finops_sla_v1', 'business_below_99_90', 'credit_rate_pct', '10.00', 'decimal'),
('finops_sla_v1', 'business_below_99_90', 'max_monthly_cap_pct', '20.00', 'decimal'),
-- Escalation rule reason
('finops_sla_v1', 'require_human_approval_above_500_usd', 'reason', 'Net SLA credit exceeds 500.00 USD autonomous approval threshold.', 'string')
ON CONFLICT (scope_id, rule_id, param_key) DO NOTHING;

REVOKE ALL ON policy_scopes, policy_rules, policy_rule_parameters, execution_audit_log FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ast_guard_app') THEN
        GRANT SELECT ON policy_scopes, policy_rules, policy_rule_parameters TO ast_guard_app;
        GRANT INSERT ON execution_audit_log TO ast_guard_app;
        GRANT SELECT (chain_seq, row_hash) ON execution_audit_log TO ast_guard_app;
    END IF;
END
$$;

COMMIT;
