#!/bin/sh
# Set the password of the runtime role ast_guard_app from POSTGRES_APP_PASSWORD.
# Runs once, when the postgres image initialises an empty data directory. The image executes
# this file, or sources it when the executable bit is missing, so shell options stay untouched.

: "${POSTGRES_APP_PASSWORD:?POSTGRES_APP_PASSWORD must be set}"

# compose.yml places the same value in a postgresql:// URI without encoding it.
case "$POSTGRES_APP_PASSWORD" in
    *[!A-Za-z0-9._~-]*)
        echo "POSTGRES_APP_PASSWORD may contain only A-Z a-z 0-9 . _ ~ -" >&2
        exit 1
        ;;
esac

# \getenv reads the value inside psql, so it never appears in a process argument list. The SET
# keeps the statement, and with it the password, out of the server log if ALTER ROLE fails.
psql -v ON_ERROR_STOP=1 --no-psqlrc --quiet \
    --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL' || exit 1
\getenv app_password POSTGRES_APP_PASSWORD
SET log_min_error_statement = panic;
ALTER ROLE ast_guard_app PASSWORD :'app_password';
SQL
