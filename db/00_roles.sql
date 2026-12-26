-- PostgreSQL 18 Least-Privilege Runtime Role Setup (Non-Owner App Role)
-- Executed by the schema owner / migrator (POSTGRES_USER); ast_guard_app never owns tables.

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ast_guard_app') THEN
        CREATE ROLE ast_guard_app
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END
$$;

-- Every decision waits for the audit chain lock, so a transaction that hangs while holding it
-- would block all others. These limits end the wait and the hung transaction.
ALTER ROLE ast_guard_app SET lock_timeout = '5s';
ALTER ROLE ast_guard_app SET statement_timeout = '10s';
ALTER ROLE ast_guard_app SET idle_in_transaction_session_timeout = '10s';

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO ast_guard_app;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_tables
        WHERE schemaname = 'public'
          AND tableowner = 'ast_guard_app'
    ) THEN
        RAISE EXCEPTION 'ast_guard_app must never own schema tables';
    END IF;

    IF to_regclass('public.policy_scopes') IS NOT NULL
        AND to_regclass('public.policy_rules') IS NOT NULL
        AND to_regclass('public.policy_rule_parameters') IS NOT NULL THEN
        GRANT SELECT ON policy_scopes, policy_rules, policy_rule_parameters TO ast_guard_app;
    END IF;

    IF to_regclass('public.accounts') IS NOT NULL
        AND to_regclass('public.incidents') IS NOT NULL
        AND to_regclass('public.invoices') IS NOT NULL THEN
        GRANT SELECT ON accounts, incidents, invoices TO ast_guard_app;
    END IF;

    IF to_regclass('public.execution_audit_log') IS NOT NULL THEN
        GRANT INSERT ON execution_audit_log TO ast_guard_app;
        GRANT SELECT (chain_seq, row_hash) ON execution_audit_log TO ast_guard_app;
    END IF;

    IF to_regclass('public.sla_credit_ledger') IS NOT NULL THEN
        GRANT SELECT, INSERT ON sla_credit_ledger TO ast_guard_app;
    END IF;

    IF to_regclass('public.approvals') IS NOT NULL THEN
        GRANT SELECT, INSERT, UPDATE (status, approver_subject, reason, decided_at)
            ON approvals TO ast_guard_app;
    END IF;
END
$$;

COMMIT;
