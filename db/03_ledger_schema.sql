-- PostgreSQL 18 3NF Atomic SLA Credit Ledger Schema
-- Domain: Enterprise Cloud FinOps / SLA Credit & Refund Enforcement
-- Referential Integrity: 100% ON DELETE RESTRICT ON UPDATE RESTRICT

BEGIN;

ALTER TABLE execution_audit_log
    ADD COLUMN IF NOT EXISTS decision_code TEXT NOT NULL CHECK (btrim(decision_code) <> '');

CREATE TABLE IF NOT EXISTS sla_credit_ledger (
    settlement_id UUID PRIMARY KEY DEFAULT uuidv7(),
    account_id TEXT NOT NULL CHECK (account_id ~ '^acct_[A-Za-z0-9]{8,32}$'),
    incident_id TEXT NOT NULL CHECK (incident_id ~ '^inc_[A-Za-z0-9]{8,32}$'),
    billing_period TEXT NOT NULL CHECK (billing_period ~ '^\d{4}-(0[1-9]|1[0-2])$'),
    net_credit_usd NUMERIC(12, 2) NOT NULL CHECK (net_credit_usd >= 0),
    trace_id TEXT NOT NULL CHECK (btrim(trace_id) <> ''),
    principal_subject TEXT NOT NULL CHECK (btrim(principal_subject) <> ''),
    approval_id TEXT NULL CHECK (approval_id IS NULL OR btrim(approval_id) <> ''),
    settled_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_sla_credit_ledger_claim
        UNIQUE (account_id, incident_id, billing_period),
    CONSTRAINT fk_sla_credit_ledger_account
        FOREIGN KEY (account_id)
        REFERENCES accounts (account_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT,
    CONSTRAINT fk_sla_credit_ledger_incident
        FOREIGN KEY (incident_id)
        REFERENCES incidents (incident_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT,
    CONSTRAINT fk_sla_credit_ledger_invoice
        FOREIGN KEY (account_id, billing_period)
        REFERENCES invoices (account_id, billing_period)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_sla_credit_ledger_account_period
    ON sla_credit_ledger (account_id, billing_period);

CREATE OR REPLACE FUNCTION forbid_sla_credit_ledger_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'sla_credit_ledger is strictly append-only; % operations are forbidden', TG_OP
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_sla_credit_ledger_immutable_row ON sla_credit_ledger;
CREATE TRIGGER trg_sla_credit_ledger_immutable_row
    BEFORE UPDATE OR DELETE ON sla_credit_ledger
    FOR EACH ROW
    EXECUTE FUNCTION forbid_sla_credit_ledger_mutation();

DROP TRIGGER IF EXISTS trg_sla_credit_ledger_immutable_truncate ON sla_credit_ledger;
CREATE TRIGGER trg_sla_credit_ledger_immutable_truncate
    BEFORE TRUNCATE ON sla_credit_ledger
    FOR EACH STATEMENT
    EXECUTE FUNCTION forbid_sla_credit_ledger_mutation();

REVOKE ALL ON sla_credit_ledger FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ast_guard_app') THEN
        GRANT SELECT, INSERT ON sla_credit_ledger TO ast_guard_app;
    END IF;
END
$$;

COMMIT;
