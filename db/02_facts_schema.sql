-- PostgreSQL 18 3NF System-of-Record Facts Schema
-- Domain: Enterprise Cloud FinOps / SLA Credit & Refund Enforcement
-- Referential Integrity: 100% ON DELETE RESTRICT ON UPDATE RESTRICT

BEGIN;

CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY CHECK (account_id ~ '^acct_[A-Za-z0-9]{8,32}$'),
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'closed')),
    service_tier TEXT NOT NULL CHECK (btrim(service_tier) <> ''),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_accounts_tenant_id
    ON accounts (tenant_id, account_id);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY CHECK (incident_id ~ '^inc_[A-Za-z0-9]{8,32}$'),
    account_id TEXT NOT NULL,
    verified BOOLEAN NOT NULL,
    cause TEXT NOT NULL CHECK (
        cause IN (
            'provider_infrastructure_failure',
            'provider_network_failure',
            'provider_control_plane_failure',
            'customer_misconfiguration',
            'scheduled_maintenance',
            'force_majeure',
            'beta_preview_service'
        )
    ),
    closed_at TIMESTAMPTZ NOT NULL,
    billing_period TEXT NOT NULL CHECK (billing_period ~ '^\d{4}-(0[1-9]|1[0-2])$'),
    total_minutes INTEGER NOT NULL CHECK (total_minutes > 0),
    downtime_minutes INTEGER NOT NULL CHECK (downtime_minutes >= 0 AND downtime_minutes <= total_minutes),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_incidents_account
        FOREIGN KEY (account_id)
        REFERENCES accounts (account_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_incidents_account_billing_period
    ON incidents (account_id, billing_period);

CREATE TABLE IF NOT EXISTS invoices (
    account_id TEXT NOT NULL,
    billing_period TEXT NOT NULL CHECK (billing_period ~ '^\d{4}-(0[1-9]|1[0-2])$'),
    amount_usd NUMERIC(14, 2) NOT NULL CHECK (amount_usd >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (account_id, billing_period),
    CONSTRAINT fk_invoices_account
        FOREIGN KEY (account_id)
        REFERENCES accounts (account_id)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT
);

-- Idempotent Demo Seed DML matching fixtures/finops_facts_v1.json

INSERT INTO accounts (account_id, tenant_id, status, service_tier) VALUES
    ('acct_DEMO00001', 'tenant-dev', 'active', 'enterprise_critical'),
    ('acct_DEMO00002', 'tenant-dev', 'active', 'enterprise_critical'),
    ('acct_DEMO00003', 'tenant-dev', 'suspended', 'enterprise_standard'),
    ('acct_OTHER0001', 'tenant-other', 'active', 'enterprise_standard')
ON CONFLICT (account_id) DO NOTHING;

INSERT INTO incidents (
    incident_id,
    account_id,
    verified,
    cause,
    closed_at,
    billing_period,
    total_minutes,
    downtime_minutes
) VALUES
    ('inc_DEMO00001', 'acct_DEMO00001', TRUE, 'provider_network_failure', '2026-12-15T12:00:00Z', '2026-12', 43200, 60),
    ('inc_DEMO00002', 'acct_DEMO00002', TRUE, 'provider_infrastructure_failure', '2026-12-15T12:00:00Z', '2026-12', 43200, 60),
    ('inc_DEMO00003', 'acct_DEMO00003', TRUE, 'provider_control_plane_failure', '2026-12-15T12:00:00Z', '2026-12', 43200, 216),
    ('inc_OTHER0001', 'acct_OTHER0001', TRUE, 'provider_network_failure', '2026-12-15T12:00:00Z', '2026-12', 43200, 216)
ON CONFLICT (incident_id) DO NOTHING;

INSERT INTO invoices (account_id, billing_period, amount_usd) VALUES
    ('acct_DEMO00001', '2026-12', 2000.00),
    ('acct_DEMO00002', '2026-12', 5000.00),
    ('acct_DEMO00003', '2026-12', 4000.00),
    ('acct_OTHER0001', '2026-12', 4000.00)
ON CONFLICT (account_id, billing_period) DO NOTHING;

REVOKE ALL ON accounts, incidents, invoices FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ast_guard_app') THEN
        GRANT SELECT ON accounts, incidents, invoices TO ast_guard_app;
    END IF;
END
$$;

COMMIT;
