-- PostgreSQL 18 3NF Out-of-Band Human Approval Workflow Schema
-- Domain: Enterprise Cloud FinOps / SLA Credit & Refund Enforcement
-- Referential Integrity: 100% ON DELETE RESTRICT ON UPDATE RESTRICT

BEGIN;

CREATE TABLE IF NOT EXISTS approvals (
    approval_id UUID PRIMARY KEY DEFAULT uuidv7(),
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    requester_subject TEXT NOT NULL CHECK (btrim(requester_subject) <> ''),
    requester_client_id TEXT NOT NULL CHECK (btrim(requester_client_id) <> ''),
    tool_name TEXT NOT NULL CHECK (btrim(tool_name) <> ''),
    arguments_sha256 TEXT NOT NULL CHECK (arguments_sha256 ~ '^[0-9a-f]{64}$'),
    account_id TEXT NOT NULL CHECK (account_id ~ '^acct_[A-Za-z0-9]{8,32}$'),
    incident_id TEXT NOT NULL CHECK (incident_id ~ '^inc_[A-Za-z0-9]{8,32}$'),
    billing_period TEXT NOT NULL CHECK (billing_period ~ '^\d{4}-(0[1-9]|1[0-2])$'),
    policy_id TEXT NOT NULL CHECK (btrim(policy_id) <> ''),
    policy_version TEXT NOT NULL CHECK (btrim(policy_version) <> ''),
    net_credit_usd NUMERIC(12, 2) NOT NULL CHECK (net_credit_usd >= 0),
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'declined', 'consumed', 'expired')),
    approver_subject TEXT NULL CHECK (approver_subject IS NULL OR btrim(approver_subject) <> ''),
    reason TEXT NULL CHECK (reason IS NULL OR btrim(reason) <> ''),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ NULL,
    CONSTRAINT chk_approvals_expiry_after_created
        CHECK (expires_at > created_at),
    CONSTRAINT chk_approvals_separation_of_duties
        CHECK (approver_subject IS NULL OR approver_subject <> requester_subject),
    CONSTRAINT chk_approvals_decision_fields_consistency
        CHECK (
            (status = 'pending' AND approver_subject IS NULL AND decided_at IS NULL)
            OR (
                status = 'expired'
                AND (
                    (approver_subject IS NULL AND decided_at IS NULL)
                    OR (approver_subject IS NOT NULL AND decided_at IS NOT NULL)
                )
            )
            OR (status IN ('approved', 'declined', 'consumed') AND approver_subject IS NOT NULL AND decided_at IS NOT NULL)
        ),
    CONSTRAINT fk_approvals_account
        FOREIGN KEY (account_id)
        REFERENCES accounts (account_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT,
    CONSTRAINT fk_approvals_incident
        FOREIGN KEY (incident_id)
        REFERENCES incidents (incident_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT,
    CONSTRAINT fk_approvals_invoice
        FOREIGN KEY (account_id, billing_period)
        REFERENCES invoices (account_id, billing_period)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT,
    CONSTRAINT fk_approvals_policy_scope
        FOREIGN KEY (policy_id)
        REFERENCES policy_scopes (scope_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status
    ON approvals (tenant_id, status);

CREATE INDEX IF NOT EXISTS idx_approvals_claim_tuple
    ON approvals (account_id, incident_id, billing_period);

CREATE UNIQUE INDEX IF NOT EXISTS uq_approvals_live_claim
    ON approvals (account_id, incident_id, billing_period)
    WHERE status IN ('pending', 'approved');

CREATE OR REPLACE FUNCTION enforce_approvals_lifecycle()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'approvals rows cannot be deleted or truncated'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.approval_id <> OLD.approval_id
            OR NEW.tenant_id <> OLD.tenant_id
            OR NEW.requester_subject <> OLD.requester_subject
            OR NEW.requester_client_id <> OLD.requester_client_id
            OR NEW.tool_name <> OLD.tool_name
            OR NEW.arguments_sha256 <> OLD.arguments_sha256
            OR NEW.account_id <> OLD.account_id
            OR NEW.incident_id <> OLD.incident_id
            OR NEW.billing_period <> OLD.billing_period
            OR NEW.policy_id <> OLD.policy_id
            OR NEW.policy_version <> OLD.policy_version
            OR NEW.net_credit_usd <> OLD.net_credit_usd
            OR NEW.created_at <> OLD.created_at
            OR NEW.expires_at <> OLD.expires_at THEN
            RAISE EXCEPTION 'immutable approval binding columns cannot be modified'
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;

        IF OLD.status = 'pending' AND NEW.status IN ('approved', 'declined', 'expired') THEN
            RETURN NEW;
        ELSIF OLD.status = 'approved' AND NEW.status IN ('consumed', 'expired') THEN
            IF NEW.approver_subject <> OLD.approver_subject OR NEW.decided_at <> OLD.decided_at THEN
                RAISE EXCEPTION 'approver_subject and decided_at cannot change after decision'
                    USING ERRCODE = 'integrity_constraint_violation';
            END IF;
            RETURN NEW;
        END IF;

        RAISE EXCEPTION 'illegal approval status transition from % to %', OLD.status, NEW.status
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_approvals_lifecycle_row ON approvals;
CREATE TRIGGER trg_approvals_lifecycle_row
    BEFORE UPDATE OR DELETE ON approvals
    FOR EACH ROW
    EXECUTE FUNCTION enforce_approvals_lifecycle();

DROP TRIGGER IF EXISTS trg_approvals_lifecycle_truncate ON approvals;
CREATE TRIGGER trg_approvals_lifecycle_truncate
    BEFORE TRUNCATE ON approvals
    FOR EACH STATEMENT
    EXECUTE FUNCTION enforce_approvals_lifecycle();

REVOKE ALL ON approvals FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ast_guard_app') THEN
        GRANT SELECT, INSERT, UPDATE (status, approver_subject, reason, decided_at)
            ON approvals TO ast_guard_app;
    END IF;
END
$$;

COMMIT;
