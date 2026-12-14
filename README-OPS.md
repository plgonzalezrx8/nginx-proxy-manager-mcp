# mcp-behemoth operations

## Security boundary and credentials

This service is intended for Docker Compose on `mcp-behemoth`, bound to
`192.168.1.248:8005`. Streamable HTTP is served at `/mcp`; unauthenticated liveness is
served at `/healthz`. The health route proves only that the process is alive.
`get_system_health` obtains an NPM JWT using `NPM_EMAIL` and `NPM_PASSWORD`, then makes an
authenticated API request. The JWT remains in process memory and is never returned or logged.

Per the deployment ADR, credentials are placed directly in the protected server-side Compose
file. There is no Infisical integration. Repository Compose values are placeholders only.
Restrict the deployed Compose file to its administrator, restrict port 8005 at the network
layer, and treat anyone able to call `/mcp` as authorized for every allowlisted operation.

Read tools return closed projections. Certificate responses omit `meta` (chain, private key,
DNS-challenge and Let's Encrypt account values), proxy-host output and operation records omit
their `meta` payload, and audit-log rows plus the host report are reduced to finite
field/count summaries. The client boundary projects these payloads away and the output
boundary re-applies the projection, so a redaction key list is not what protects them.

## Deploy (operator-run only)

1. Copy this checkout to mcp-behemoth and review `compose.yaml`.
2. Verify the preconfigured private-LAN NPM URL `http://192.168.1.15:81` and its
   explicit `NPM_ALLOW_INSECURE_HTTP=true` opt-in, then replace the two credential
   placeholders with a dedicated NPM automation account. Do not commit the
   credential-bearing Compose file after replacement.
3. Run `docker compose build --pull` and `docker compose up -d` on mcp-behemoth.
4. Verify `curl --fail http://192.168.1.248:8005/healthz` returns `{"status":"ok"}`.
5. Connect an MCP client to `http://192.168.1.248:8005/mcp`, confirm the exact allowlist in
   README, then call `get_system_health` and check authenticated access and a supported version
   (`2.15.1`, `2.16.0` or `2.17.1`). Any other version is reported as an error rather than a
   silent success.

No deployment or credential validation is performed by repository tests.

## Writes, backup, and rollback

All four writes require the literal JSON boolean `true` for `confirm`; the string `"true"`,
numeric `1` / `1.0`, any other nonboolean value, and omission are rejected before any client
access, operation record, or network call. Before any mutation the service makes a fresh
authenticated version observation; an unknown or malformed version aborts the write. NPM
2.17.1 create and update payloads are validated against the exact schema patterns for
`domain_names`, `forward_host` and location `path` / `forward_host` / `forward_path`, and an
update validates the merged host including preserved fields. Those rules apply only to
2.17.1; 2.15.1 and 2.16.0 keep their existing behavior. Location `id`, `forward_path` and
`advanced_config`, when NPM returns them, are carried through full-object PUTs internally and
are never exposed in tool inputs, outputs, operation records or logs. A location that cannot
be round-tripped exactly is rejected before mutation. Mutations are never retried.

Create rejects domains already present (case and a trailing dot are normalized). Before
mutation, a mode-0600 timestamped JSON record is written
under `NPM_MCP_OPERATIONS_DIR` (default `/data/operations`). Create records the complete modeled
proxy-host inventory; other writes record the target's pre-change state. Arguments and state are
recursively redacted for keys containing password, secret, token, credential, or authorization.
Access-list item passwords are therefore removed as well. If recording fails, mutation is aborted.

After mutation, the service reads the proxy host back and returns that verified record and the
operation-record path. An API or verification failure is an MCP error, never success text.
Back up the `npm-mcp-operations` volume with the normal host volume backup. To roll back, inspect
the relevant JSON record and deliberately apply its `pre_change` fields through
`update_proxy_host(..., confirm=true)`; records are evidence, not an automatic rollback engine.

## Verification and recovery

```sh
docker compose config
docker compose build
docker compose up -d
docker compose ps
curl --fail http://192.168.1.248:8005/healthz
docker compose logs --tail=100 npm-mcp
```

If NPM authentication fails, correct the protected Compose credentials and recreate the service.
Never paste JWTs or credentials into operation records, issues, logs, or MCP arguments.
