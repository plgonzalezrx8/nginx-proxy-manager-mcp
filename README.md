# Nginx Proxy Manager MCP

Restricted FastMCP adapter for Nginx Proxy Manager **2.17.1**, packaged as
`2.17.1+blueforce.1`. Exact upstream versions `2.15.1`, `2.16.0` and `2.17.1` are
supported; any other version fails closed in `get_system_health`. This MIT-licensed fork
keeps the broad Python API client but exposes only the production allowlist below.

## MCP allowlist

`get_system_health`, `list_proxy_hosts`, `get_proxy_host`, `list_certificates`,
`get_certificate`, `list_access_lists`, `get_access_list`, `list_audit_log`,
`get_host_report`, `create_proxy_host`, `update_proxy_host`, `enable_proxy_host`, and
`disable_proxy_host`.

No delete tools, user tools, settings writes, stream tools, redirection/dead-host writes,
certificate mutation, access-list mutation, or `advanced_config` input are exposed.
Every proxy-host write requires the literal JSON boolean `true` for `confirm`; the string
`"true"`, numbers such as `1`, any other nonboolean value, and omission are rejected before
any client access, operation record, or network call. A write records sanitized rollback
state before the API mutation and performs a read-back verification. Sensitive fields are
recursively redacted, and upstream metadata payloads are projected away: certificate
responses omit chains, private keys and DNS-challenge values; proxy-host output and
operation records omit `meta`; audit-log rows and the host report are finite field/count
summaries.

## Local use

Python 3.10+ and a locked `uv` install are required.

```sh
uv sync --frozen --all-extras
NPM_URL=https://npm.example.test NPM_EMAIL=admin@example.test NPM_PASSWORD='[REPLACE]' uv run nginx-proxy-manager-mcp
uv run pytest
uv run ruff check .
```

The default transport is stdio. For HTTP set `NPM_MCP_TRANSPORT=streamable-http`; host,
port, and MCP path use `NPM_MCP_HOST`, `NPM_MCP_PORT`, and `NPM_MCP_PATH`. `/healthz`
is credential-free; `get_system_health` authenticates to NPM and returns the observed version.

See [README-OPS.md](README-OPS.md) for the mcp-behemoth deployment and rollback procedure.
