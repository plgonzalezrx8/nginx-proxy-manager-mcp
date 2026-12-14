"""Restricted FastMCP surface for Nginx Proxy Manager."""

import asyncio
import json
import os
import re
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import uvicorn
from mcp.server.fastmcp import FastMCP
from pydantic import StrictBool
from starlette.requests import Request
from starlette.responses import JSONResponse

from .client import NPMClient, create_client_from_env, host_report_summary
from .models import ProxyHost, validate_proxy_host_write

TOOL_ALLOWLIST = {
    "get_system_health", "list_proxy_hosts", "get_proxy_host",
    "list_certificates", "get_certificate", "list_access_lists",
    "get_access_list", "list_audit_log", "get_host_report",
    "create_proxy_host", "update_proxy_host", "enable_proxy_host",
    "disable_proxy_host",
}
REDACTED = "[REDACTED]"
_SENSITIVE = re.compile(r"password|secret|token|credential|authorization", re.I)
# Key material can also arrive as a plain string value, where a key-name match never
# applies. Scrubbing the PEM envelope itself closes that path for every output, including
# operation records, without touching unrelated tools' field contracts.
_PEM_BLOCK = re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", re.S)
_client: NPMClient | None = None


@dataclass(frozen=True)
class RuntimeSettings:
    transport: str
    host: str
    port: int
    path: str


def runtime_settings() -> RuntimeSettings:
    transport = os.getenv("NPM_MCP_TRANSPORT", "stdio").lower()
    if transport not in {"stdio", "streamable-http"}:
        raise ValueError("NPM_MCP_TRANSPORT must be stdio or streamable-http")
    try:
        port = int(os.getenv("NPM_MCP_PORT", "8000"))
    except ValueError as exc:
        raise ValueError("NPM_MCP_PORT must be an integer") from exc
    path = os.getenv("NPM_MCP_PATH", "/mcp")
    if not path.startswith("/"):
        raise ValueError("NPM_MCP_PATH must start with /")
    return RuntimeSettings(transport, os.getenv("NPM_MCP_HOST", "127.0.0.1"), port, path)


def _boundary_projection(value: Any) -> Any:
    """Return a model's closed boundary projection when it defines one."""
    projection = getattr(value, "safe_summary", None)
    return projection() if callable(projection) else value


def redact(value: Any) -> Any:
    """Project, then redact, a value on its way out of the process.

    Models that can carry an upstream metadata payload define ``safe_summary()``; that
    allowlisted projection runs first so the payload is never serialized at all. Recursive
    key redaction remains the second layer for free-form fields, and PEM blocks are scrubbed
    from string values because a key-name match cannot reach inside a string.
    """
    value = _boundary_projection(value)
    if hasattr(value, "model_dump"):
        value = value.model_dump()
    if isinstance(value, dict):
        return {str(k): REDACTED if _SENSITIVE.search(str(k)) else redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return _PEM_BLOCK.sub(REDACTED, value)
    return value


def get_client() -> NPMClient:
    global _client
    if _client is None:
        _client = create_client_from_env()
    return _client


async def close_client() -> None:
    global _client
    if _client is not None:
        await _client.close()
        _client = None


def _make_server(settings: RuntimeSettings) -> FastMCP:
    return FastMCP(
        "nginx-proxy-manager",
        host=settings.host,
        port=settings.port,
        streamable_http_path=settings.path,
        stateless_http=True,
    )


_settings = runtime_settings()
mcp = _make_server(_settings)
app = mcp  # compatibility for importers


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


def _clean(value: Any) -> Any:
    return redact(value)


def _normalized_domains(domains: list[str]) -> set[str]:
    return {domain.strip().lower().rstrip(".") for domain in domains}


def _require_confirm(confirm: bool) -> None:
    if confirm is not True:
        raise ValueError("This write requires confirm=true")


def _record(operation: str, arguments: dict[str, Any], pre_change: Any) -> str:
    directory = Path(os.getenv("NPM_MCP_OPERATIONS_DIR", "/data/operations"))
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    now = datetime.now(timezone.utc)
    path = directory / f"{now.strftime('%Y%m%dT%H%M%S.%fZ')}-{operation}.json"
    payload = {
        "timestamp": now.isoformat(), "operation": operation,
        "arguments": redact(arguments), "pre_change": redact(pre_change),
    }
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2, default=str)
        stream.write("\n")
    return str(path)


def _host_kwargs(**values: Any) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value is not None}


@mcp.tool()
async def get_system_health() -> dict[str, Any]:
    """Verify authenticated NPM API access and report its version."""
    return _clean(await get_client().get_system_health())


@mcp.tool()
async def list_proxy_hosts() -> list[dict[str, Any]]:
    return _clean(await get_client().list_proxy_hosts())


@mcp.tool()
async def get_proxy_host(host_id: int) -> dict[str, Any]:
    return _clean(await get_client().get_proxy_host(host_id))


@mcp.tool()
async def list_certificates() -> list[dict[str, Any]]:
    return _clean(await get_client().list_certificates())


@mcp.tool()
async def get_certificate(certificate_id: int) -> dict[str, Any]:
    return _clean(await get_client().get_certificate(certificate_id))


@mcp.tool()
async def list_access_lists() -> list[dict[str, Any]]:
    return _clean(await get_client().list_access_lists())


@mcp.tool()
async def get_access_list(access_list_id: int) -> dict[str, Any]:
    return _clean(await get_client().get_access_list(access_list_id))


@mcp.tool()
async def list_audit_log() -> list[dict[str, Any]]:
    return _clean(await get_client().list_audit_log())


@mcp.tool()
async def get_host_report() -> dict[str, Any]:
    # Re-applied here as well as in the client: the report is an untyped object, so the
    # finite count contract must not depend on a single projection point.
    return _clean(host_report_summary(await get_client().get_host_report()))


@mcp.tool()
async def create_proxy_host(
    domain_names: list[str], forward_host: str, forward_port: int,
    confirm: StrictBool = False, forward_scheme: str = "http", access_list_id: int | None = None,
    certificate_id: int | None = None, ssl_forced: bool = False,
    block_exploits: bool = True, allow_websocket_upgrade: bool = False,
    http2_support: bool = False, hsts_enabled: bool = False, hsts_subdomains: bool = False,
) -> dict[str, Any]:
    _require_confirm(confirm)
    client = get_client()
    # Confirmation is checked above, before any network call. The version is observed
    # freshly for this write: a prior get_system_health result is not reused.
    version = await client.observe_authenticated_version()
    args = _host_kwargs(domain_names=domain_names, forward_host=forward_host, forward_port=forward_port,
        forward_scheme=forward_scheme, access_list_id=access_list_id, certificate_id=certificate_id,
        ssl_forced=ssl_forced, block_exploits=block_exploits,
        allow_websocket_upgrade=allow_websocket_upgrade, http2_support=http2_support,
        hsts_enabled=hsts_enabled, hsts_subdomains=hsts_subdomains)
    host = ProxyHost(**args)
    validate_proxy_host_write(host, version)
    inventory = await client.list_proxy_hosts()
    wanted = _normalized_domains(domain_names)
    duplicates = sorted(wanted & set().union(*(_normalized_domains(h.domain_names) for h in inventory))) if inventory else []
    if duplicates:
        raise ValueError(f"Domain already configured: {', '.join(duplicates)}")
    record = _record("create_proxy_host", args, inventory)
    created = await client.create_proxy_host(host)
    if created.id is None:
        raise RuntimeError("NPM create response did not include a proxy host id")
    verified = await client.get_proxy_host(created.id)
    return {"proxy_host": _clean(verified), "operation_record": record}


@mcp.tool()
async def update_proxy_host(host_id: int, confirm: StrictBool = False, domain_names: list[str] | None = None,
    forward_scheme: str | None = None, forward_host: str | None = None,
    forward_port: int | None = None, access_list_id: int | None = None,
    certificate_id: int | None = None, ssl_forced: bool | None = None,
    block_exploits: bool | None = None, allow_websocket_upgrade: bool | None = None,
    http2_support: bool | None = None, hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None) -> dict[str, Any]:
    _require_confirm(confirm)
    client = get_client()
    current = await client.get_proxy_host(host_id)
    # Fresh authenticated observation for this write; never a cached health result.
    version = await client.observe_authenticated_version()
    changes = _host_kwargs(domain_names=domain_names, forward_scheme=forward_scheme,
        forward_host=forward_host, forward_port=forward_port, access_list_id=access_list_id,
        certificate_id=certificate_id, ssl_forced=ssl_forced, block_exploits=block_exploits,
        allow_websocket_upgrade=allow_websocket_upgrade, http2_support=http2_support,
        hsts_enabled=hsts_enabled, hsts_subdomains=hsts_subdomains)
    # NPM's PUT endpoint expects a complete host. Preserve any existing advanced_config
    # byte-for-byte, but never accept it as MCP input; clearing it here would silently break
    # hosts configured through NPM. NPM uses integer 0 (not null) to detach certificate and
    # access-list associations, and _host_kwargs intentionally preserves 0 values.
    # model_dump_for_put also carries location id/forward_path/advanced_config invisibly.
    data = current.model_dump_for_put()
    data.update(changes)
    merged = ProxyHost(**data)
    validate_proxy_host_write(merged, version, source=current)
    if domain_names is not None:
        wanted = _normalized_domains(domain_names)
        inventory = await client.list_proxy_hosts()
        other_domains = set().union(
            *(
                _normalized_domains(host.domain_names)
                for host in inventory
                if host.id != host_id
            )
        ) if inventory else set()
        duplicates = sorted(wanted & other_domains)
        if duplicates:
            raise ValueError(f"Domain already configured: {', '.join(duplicates)}")
    record = _record("update_proxy_host", {"host_id": host_id, **changes}, current)
    await client.update_proxy_host(host_id, merged)
    return {"proxy_host": _clean(await client.get_proxy_host(host_id)), "operation_record": record}


async def _toggle(host_id: int, confirm: bool, operation: str) -> dict[str, Any]:
    _require_confirm(confirm)
    client = get_client()
    current = await client.get_proxy_host(host_id)
    # Fresh authenticated observation for this write; unknown versions fail closed.
    await client.observe_authenticated_version()
    record = _record(operation, {"host_id": host_id}, current)
    await getattr(client, operation)(host_id)
    return {"proxy_host": _clean(await client.get_proxy_host(host_id)), "operation_record": record}


@mcp.tool()
async def enable_proxy_host(host_id: int, confirm: StrictBool = False) -> dict[str, Any]:
    return await _toggle(host_id, confirm, "enable_proxy_host")


@mcp.tool()
async def disable_proxy_host(host_id: int, confirm: StrictBool = False) -> dict[str, Any]:
    return await _toggle(host_id, confirm, "disable_proxy_host")


def main() -> None:
    settings = runtime_settings()
    if settings.transport == "stdio":
        try:
            mcp.run(transport="stdio")
        finally:
            asyncio.run(close_client())
        return
    http_app = mcp.streamable_http_app()
    original_lifespan = http_app.router.lifespan_context
    @asynccontextmanager
    async def lifespan(app):
        try:
            async with original_lifespan(app):
                yield
        finally:
            await close_client()
    http_app.router.lifespan_context = lifespan
    uvicorn.run(http_app, host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()
