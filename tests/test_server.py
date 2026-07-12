import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient

from npm_mcp.models import AccessList, ProxyHost
from npm_mcp.server import (
    TOOL_ALLOWLIST,
    create_proxy_host,
    disable_proxy_host,
    enable_proxy_host,
    get_access_list,
    healthz,
    redact,
    update_proxy_host,
)


def host(host_id=1, domains=None, enabled=True):
    return ProxyHost(
        id=host_id,
        domain_names=domains or ["example.com"],
        forward_host="10.0.0.2",
        forward_port=8080,
        enabled=enabled,
    )


def test_exact_tool_allowlist_has_no_forbidden_tools():
    assert TOOL_ALLOWLIST == {
        "get_system_health", "list_proxy_hosts", "get_proxy_host",
        "list_certificates", "get_certificate", "list_access_lists",
        "get_access_list", "list_audit_log", "get_host_report",
        "create_proxy_host", "update_proxy_host", "enable_proxy_host",
        "disable_proxy_host",
    }
    assert not any("delete" in name or "advanced" in name for name in TOOL_ALLOWLIST)


@pytest.mark.asyncio
async def test_write_tool_schemas_omit_advanced_config_and_require_confirm():
    tools = {tool.name: tool for tool in await __import__("npm_mcp.server", fromlist=["mcp"]).mcp.list_tools()}
    assert set(tools) == TOOL_ALLOWLIST
    for name in ("create_proxy_host", "update_proxy_host", "enable_proxy_host", "disable_proxy_host"):
        schema = tools[name].inputSchema
        assert "confirm" in schema["properties"]
        assert "advanced_config" not in schema["properties"]


@pytest.mark.asyncio
async def test_confirm_gate_prevents_all_writes():
    client = AsyncMock()
    with patch("npm_mcp.server.get_client", return_value=client):
        for function, arguments in (
            (create_proxy_host, dict(domain_names=["a.test"], forward_host="x", forward_port=80)),
            (update_proxy_host, dict(host_id=1)),
            (enable_proxy_host, dict(host_id=1)),
            (disable_proxy_host, dict(host_id=1)),
        ):
            with pytest.raises(ValueError, match="confirm=true"):
                await function(**arguments, confirm=False)
    client.assert_not_awaited()


@pytest.mark.asyncio
async def test_create_rejects_duplicate_domain(tmp_path):
    client = AsyncMock()
    client.list_proxy_hosts.return_value = [host(domains=["Example.COM."])]
    with patch("npm_mcp.server.get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        with pytest.raises(ValueError, match="already configured"):
            await create_proxy_host(["example.com"], "x", 80, confirm=True)
    client.create_proxy_host.assert_not_awaited()


@pytest.mark.asyncio
async def test_write_records_prestate_and_returns_readback(tmp_path):
    client = AsyncMock()
    before = host(enabled=False)
    after = host(enabled=True)
    client.get_proxy_host.side_effect = [before, after]
    with patch("npm_mcp.server.get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        result = await enable_proxy_host(1, confirm=True)
    assert result["proxy_host"]["enabled"] is True
    record_path = Path(result["operation_record"])
    assert record_path.exists()
    record = json.loads(record_path.read_text())
    assert record["operation"] == "enable_proxy_host"
    assert record["pre_change"]["enabled"] is False
    client.enable_proxy_host.assert_awaited_once_with(1)


def test_recursive_redaction_including_access_list_item_passwords():
    data = {"token": "jwt", "nested": {"api_secret": "x"}, "items": [{"password": "p"}]}
    clean = redact(data)
    assert clean == {"token": "[REDACTED]", "nested": {"api_secret": "[REDACTED]"}, "items": [{"password": "[REDACTED]"}]}


@pytest.mark.asyncio
async def test_all_output_is_redacted():
    client = AsyncMock()
    client.get_access_list.return_value = AccessList(name="private", items=[{"username": "u", "password": "p"}])
    with patch("npm_mcp.server.get_client", return_value=client):
        result = await get_access_list(1)
    assert result["items"][0]["password"] == "[REDACTED]"


def test_health_route_needs_no_credentials():
    response = TestClient(Starlette(routes=[Route("/", healthz)])).get("/")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

@pytest.mark.asyncio
async def test_update_rejects_domain_owned_by_another_host(tmp_path):
    client = AsyncMock()
    client.get_proxy_host.return_value = host(host_id=1, domains=["one.test"])
    client.list_proxy_hosts.return_value = [
        host(host_id=1, domains=["one.test"]),
        host(host_id=2, domains=["Taken.TEST."]),
    ]
    with patch("npm_mcp.server.get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        with pytest.raises(ValueError, match="already configured"):
            await update_proxy_host(1, confirm=True, domain_names=["taken.test"])
    client.update_proxy_host.assert_not_awaited()
    assert not list(tmp_path.iterdir())
