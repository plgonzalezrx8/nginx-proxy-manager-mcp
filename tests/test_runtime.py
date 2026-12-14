import pytest

from npm_mcp.client import NPMClient, NPMConfigError, NPMNetworkError
from npm_mcp.models import NPMConfig
from npm_mcp.server import runtime_settings


@pytest.mark.parametrize("url", ["ftp://npm.local", "npm.local", "http://user:pass@npm.local"])
def test_rejects_unsafe_npm_urls(url):
    with pytest.raises(NPMConfigError):
        NPMClient(NPMConfig(url=url, email="admin@example.com", password="secret"))


def test_transport_defaults_to_stdio(monkeypatch):
    monkeypatch.delenv("NPM_MCP_TRANSPORT", raising=False)
    assert runtime_settings().transport == "stdio"


def test_streamable_http_settings(monkeypatch):
    monkeypatch.setenv("NPM_MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("NPM_MCP_HOST", "127.0.0.1")
    monkeypatch.setenv("NPM_MCP_PORT", "9000")
    monkeypatch.setenv("NPM_MCP_PATH", "/mcp")
    settings = runtime_settings()
    assert (settings.transport, settings.host, settings.port, settings.path) == ("streamable-http", "127.0.0.1", 9000, "/mcp")


@pytest.mark.asyncio
async def test_system_health_requires_target_version(httpx_mock):
    client = NPMClient(NPMConfig(url="http://npm.local", email="admin@example.com", password="secret"))
    httpx_mock.add_response(method="POST", url="http://npm.local/api/tokens", json={"token": "jwt"})
    httpx_mock.add_response(method="GET", url="http://npm.local/api/", json={"version": "2.14.0"})
    with pytest.raises(NPMNetworkError, match="Unsupported NPM version"):
        await client.get_system_health()
    await client.close()

@pytest.mark.asyncio
async def test_system_health_accepts_npm_2_15_1_version_object(httpx_mock):
    client = NPMClient(
        NPMConfig(url="http://npm.local", email="admin@example.com", password="secret")
    )
    httpx_mock.add_response(
        method="POST", url="http://npm.local/api/tokens", json={"token": "jwt"}
    )
    httpx_mock.add_response(
        method="GET",
        url="http://npm.local/api/",
        json={"version": {"major": 2, "minor": 15, "revision": 1}},
    )
    result = await client.get_system_health()
    assert result["version"] == "2.15.1"
    assert result["authenticated"] is True
    await client.close()

