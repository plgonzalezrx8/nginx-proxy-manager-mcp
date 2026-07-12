FROM ghcr.io/astral-sh/uv:0.8.3 AS uv
FROM python:3.12.13-slim-bookworm AS builder
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.12.13-slim-bookworm
RUN groupadd --system --gid 10001 npm-mcp && useradd --system --uid 10001 --gid npm-mcp --home /app npm-mcp
WORKDIR /app
COPY --from=builder --chown=npm-mcp:npm-mcp /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8005
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8005/healthz', timeout=2)"]
ENTRYPOINT ["nginx-proxy-manager-mcp"]
