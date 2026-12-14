"""NPM 2.16.0 compatibility contract for the exposed proxy-host surface.

The fixture next to this test records the field surface of the two operations that
can break the allowlisted proxy-host tools when upstream changes: the proxy-host
request body (create ``POST`` / full-object ``PUT``) and the proxy-host response
object. Its values were taken from the upstream ``v2.16.0`` schema files
(``backend/schema/paths/nginx/proxy-hosts/hostID/put.json``,
``backend/schema/paths/nginx/proxy-hosts/post.json``,
``backend/schema/components/proxy-host-object.json``) and confirmed equal on the
live NPM 2.16.0 instance's ``GET /api/schema``.

NPM validates these bodies with ``additionalProperties: false``, so a key the MCP
adds that upstream no longer accepts is an HTTP 400. These checks keep the pinned
contract and the adapter in step without weakening the version gate.
"""

import json
from pathlib import Path

import pytest

from npm_mcp.client import NPMClient, NPMNetworkError
from npm_mcp.models import NPMConfig, ProxyHost, ProxyHostLocation

CONTRACT = json.loads(
    (Path(__file__).parent / "fixtures" / "npm-2.16.0-proxy-host-contract.json").read_text()
)


def _health_responses(httpx_mock, version):
    httpx_mock.add_response(method="POST", url="http://npm.local/api/tokens", json={"token": "jwt"})
    httpx_mock.add_response(method="GET", url="http://npm.local/api/", json={"version": version})


def _full_object_put_payload(host: ProxyHost) -> dict:
    """Reproduce exactly what ``NPMClient.update_proxy_host`` serializes."""
    return host.model_dump(
        exclude_none=True,
        exclude={"id", "created_on", "modified_on", "owner_user_id"},
    )


def test_contract_fixture_describes_npm_2_16_0():
    assert CONTRACT["_source"]["npm_version"] == "2.16.0"
    assert CONTRACT["_source"]["upstream_tag"] == "v2.16.0"
    assert CONTRACT["proxy_host_write_additional_properties"] is False


def test_supported_versions_are_an_exact_allowlist():
    from npm_mcp.client import SUPPORTED_NPM_VERSIONS

    assert SUPPORTED_NPM_VERSIONS == ("2.15.1", "2.16.0", "2.17.1")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "version",
    ["2.16.0", {"major": 2, "minor": 16, "revision": 0}],
    ids=["dotted-string", "version-object"],
)
async def test_health_accepts_npm_2_16_0(httpx_mock, version):
    client = NPMClient(
        NPMConfig(url="http://npm.local", email="admin@example.com", password="secret")
    )
    _health_responses(httpx_mock, version)
    try:
        result = await client.get_system_health()
    finally:
        await client.close()
    assert result["status"] == "ok"
    assert result["authenticated"] is True
    assert result["version"] == "2.16.0"
    assert result["target_version"] == "2.16.0"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "version",
    [
        "2.14.0",
        "2.17.0",
        "2.16",
        "2.16.0.1",
        "2.16.1",
        "3.0.0",
        {"major": 2, "minor": 16, "revision": 1},
        {"major": 2, "minor": 17, "revision": 0},
    ],
    ids=[
        "older-patch",
        "newer-minor",
        "truncated",
        "four-part",
        "later-patch",
        "next-major",
        "object-later-patch",
        "object-next-minor",
    ],
)
async def test_health_fails_closed_on_unsupported_versions(httpx_mock, version):
    client = NPMClient(
        NPMConfig(url="http://npm.local", email="admin@example.com", password="secret")
    )
    _health_responses(httpx_mock, version)
    try:
        with pytest.raises(NPMNetworkError, match="Unsupported NPM version"):
            await client.get_system_health()
    finally:
        await client.close()


def test_version_object_with_missing_keys_still_fails_closed(httpx_mock):
    """A malformed version object is a contract failure, not a silent pass."""
    client = NPMClient(
        NPMConfig(url="http://npm.local", email="admin@example.com", password="secret")
    )
    _health_responses(httpx_mock, {"major": 2, "minor": 16})
    with pytest.raises(NPMNetworkError):
        import asyncio

        asyncio.run(client.get_system_health())


def test_full_object_put_payload_is_within_the_2_16_0_schema():
    """The adapter's complete PUT body must stay inside upstream's closed schema.

    A host carrying every optional value exercises the widest possible payload,
    including custom locations, certificate and access-list associations.
    """
    host = ProxyHost(
        id=7,
        owner_user_id=1,
        created_on="2026-01-01 00:00:00",
        modified_on="2026-01-02 00:00:00",
        domain_names=["app.example.test"],
        forward_scheme="https",
        forward_host="10.0.0.10",
        forward_port=8443,
        access_list_id=3,
        certificate_id=4,
        ssl_forced=True,
        caching_enabled=True,
        block_exploits=True,
        advanced_config="proxy_buffering off;",
        meta={"nginx_online": True},
        allow_websocket_upgrade=True,
        http2_support=True,
        hsts_enabled=True,
        hsts_subdomains=True,
        trust_forwarded_proto=True,
        enabled=True,
        locations=[
            ProxyHostLocation(
                path="/api",
                forward_scheme="http",
                forward_host="10.0.0.11",
                forward_port=8080,
            )
        ],
    )
    payload = _full_object_put_payload(host)

    unexpected = sorted(set(payload) - set(CONTRACT["proxy_host_write_properties"]))
    assert unexpected == [], f"PUT body keys rejected by NPM 2.16.0: {unexpected}"
    assert set(CONTRACT["proxy_host_write_required"]) <= set(payload)
    assert "advanced_config" in payload, "existing advanced_config must be preserved"

    assert len(payload["locations"]) == 1
    location = payload["locations"][0]
    unexpected_location = sorted(
        set(location) - set(CONTRACT["proxy_host_location_properties"])
    )
    assert unexpected_location == [], f"location keys rejected by NPM 2.16.0: {unexpected_location}"
    assert set(CONTRACT["proxy_host_location_required"]) <= set(location)


def test_captured_response_object_fits_the_model():
    """Every 2.16.0 response field either maps to the model or is known-ignored."""
    row = {
        "id": 7,
        "created_on": "2026-01-01 00:00:00",
        "modified_on": "2026-01-02 00:00:00",
        "owner_user_id": 1,
        "domain_names": ["app.example.test"],
        "forward_scheme": "http",
        "forward_host": "10.0.0.10",
        "forward_port": 80,
        "access_list_id": 0,
        "certificate_id": 0,
        "ssl_forced": 0,
        "caching_enabled": 0,
        "block_exploits": 1,
        "advanced_config": "",
        "meta": {},
        "allow_websocket_upgrade": 0,
        "http2_support": 0,
        "hsts_enabled": 0,
        "hsts_subdomains": 0,
        "trust_forwarded_proto": 0,
        "enabled": 1,
        "locations": [],
        "owner": {"id": 1},
        "certificate": None,
        "access_list": None,
    }
    assert set(row) == set(CONTRACT["proxy_host_response_properties"])
    parsed = ProxyHost(**row)
    assert parsed.trust_forwarded_proto is False
    # Integer 0 is NPM's detach sentinel and must survive serialization.
    assert _full_object_put_payload(parsed)["access_list_id"] == 0


def test_location_access_list_id_survives_a_full_object_put():
    """`locations[].access_list_id` is new in the 2.16.0 write contract.

    NPM 2.15.1 rejected it (``additionalProperties: false`` without the field), so a
    value can only arrive from a 2.16.0 read. Re-serializing the host for PUT must not
    drop it, otherwise an MCP-driven update would silently clear a location-level
    access list.
    """
    assert "access_list_id" in CONTRACT["proxy_host_location_properties"]

    row = {
        "id": 7,
        "domain_names": ["app.example.test"],
        "forward_host": "10.0.0.10",
        "forward_port": 80,
        "locations": [
            {
                "path": "/api",
                "forward_scheme": "http",
                "forward_host": "10.0.0.11",
                "forward_port": 8080,
                "access_list_id": 3,
            }
        ],
    }
    location = _full_object_put_payload(ProxyHost(**row))["locations"][0]
    assert location["access_list_id"] == 3

    detached = dict(row)
    detached["locations"] = [dict(row["locations"][0], access_list_id=0)]
    assert _full_object_put_payload(ProxyHost(**detached))["locations"][0]["access_list_id"] == 0
