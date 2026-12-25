# syntax=docker/dockerfile:1

FROM python:3.14-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:0.13.5 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --locked --no-install-project --no-dev

COPY README.md LICENSE ./
COPY src ./src
COPY policies ./policies
COPY fixtures ./fixtures
RUN uv sync --locked --no-dev --no-editable

FROM python:3.14-slim-bookworm AS runtime

RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home appuser

WORKDIR /app

COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --from=builder --chown=10001:10001 /app/policies /app/policies
COPY --from=builder --chown=10001:10001 /app/fixtures /app/fixtures

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AST_MCP_GUARD_POLICY_PATH="/app/policies/finops_sla_v1.json" \
    AST_MCP_GUARD_FACTS_PATH="/app/fixtures/finops_facts_v1.json"

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import httpx2; httpx2.get('http://127.0.0.1:8000/healthz', timeout=3).raise_for_status()"]

CMD ["uvicorn", "ast_mcp_guard.mcp.server:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
