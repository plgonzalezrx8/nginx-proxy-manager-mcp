"""NPM 2.17.1 compatibility contract for the exposed proxy-host surface.

The fixture next to this test was extracted from the authenticated-free
``GET /api/schema`` response of an NPM 2.17.1 instance (relative
``/api/schema``, SHA-256
``94143da2aad595c110c6c2fec672a067c07544b2662da7c457059f0bf7cd27d6``). It records
only the write/response property sets and the four stricter patterns; no NPM data,
credential or live object is included.

2.17.1 tightened five patterns (domain item, top-level and location
``forward_host``, location ``path`` and location ``forward_path``) and allows
location ``id`` / ``forward_path`` / ``advanced_config``.  Those three location
fields are internal only: they must survive a full-object ``PUT`` byte-for-byte
while never appearing in tool input, tool output, operation records or logs.
"""

import copy
import json
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import mcp.types as types
import pytest

import npm_mcp.models as models
import npm_mcp.server as server
from npm_mcp.client import NPMClient, NPMNetworkError
from npm_mcp.models import NPMConfig, ProxyHost

CONTRACT = json.loads(
    (Path(__file__).parent / "fixtures" / "npm-2.17.1-proxy-host-contract.json").read_text()
)
TOKENS_URL = "http://npm.local:81/api/tokens"
API_URL = "http://npm.local:81/api/"
HOSTS_URL = "http://npm.local:81/api/nginx/proxy-hosts"
LOCATION_MARKER = "LOC-ADV-MARKER-7c"
PATH_MARKER = "/internal-only-7c"


def _client() -> NPMClient:
    return NPMClient(
        NPMConfig(url="http://npm.local:81", email="admin@example.com", password="secret")
    )


def _token(httpx_mock) -> None:
    httpx_mock.add_response(method="POST", url=TOKENS_URL, json={"token": "jwt"})


def _version(httpx_mock, version) -> None:
    _token(httpx_mock)
    httpx_mock.add_response(method="GET", url=API_URL, json={"version": version})


def _host(**overrides) -> ProxyHost:
    data = {
        "id": 42,
        "domain_names": ["app.example.test"],
        "forward_scheme": "http",
        "forward_host": "10.0.0.5",
        "forward_port": 8080,
        "access_list_id": 0,
        "certificate_id": 0,
        "ssl_forced": False,
        "caching_enabled": False,
        "block_exploits": True,
        "advanced_config": "proxy_buffering off;",
        "meta": {"note": "SYNTHETIC"},
        "allow_websocket_upgrade": False,
        "http2_support": False,
        "hsts_enabled": False,
        "hsts_subdomains": False,
        "trust_forwarded_proto": True,
        "enabled": True,
        "locations": [],
    }
    data.update(overrides)
    return ProxyHost(**data)


def _row(**overrides) -> dict:
    row = {
        "id": 42,
        "created_on": "2026-01-01 00:00:00",
        "modified_on": "2026-01-02 00:00:00",
        "owner_user_id": 1,
        "domain_names": ["app.example.test"],
        "forward_scheme": "http",
        "forward_host": "10.0.0.5",
        "forward_port": 8080,
        "access_list_id": 0,
        "certificate_id": 0,
        "ssl_forced": False,
        "caching_enabled": False,
        "block_exploits": True,
        "advanced_config": "proxy_buffering off;",
        "meta": {"note": "SYNTHETIC"},
        "allow_websocket_upgrade": False,
        "http2_support": False,
        "hsts_enabled": False,
        "hsts_subdomains": False,
        "trust_forwarded_proto": True,
        "enabled": True,
        "locations": [],
        "owner": {"id": 1},
        "certificate": None,
        "access_list": None,
    }
    row.update(overrides)
    return row


def _location(**overrides) -> dict:
    location = {
        "id": 901,
        "path": "/api",
        "forward_scheme": "http",
        "forward_host": "10.0.0.6",
        "forward_port": 8081,
        "forward_path": PATH_MARKER,
        "advanced_config": LOCATION_MARKER,
        "access_list_id": 0,
    }
    location.update(overrides)
    return location


def _put_request(httpx_mock):
    requests = [request for request in httpx_mock.get_requests() if request.method == "PUT"]
    assert len(requests) == 1
    return requests[0]


def _no_host_mutation(httpx_mock, method: str) -> None:
    assert not [
        request
        for request in httpx_mock.get_requests()
        if request.method == method and "/api/nginx/proxy-hosts" in str(request.url)
    ]


# --------------------------------------------------------------------------------------
# Contract fixture and version gate
# --------------------------------------------------------------------------------------


def test_contract_fixture_matches_npm_2_17_1():
    assert CONTRACT["_source"]["npm_version"] == "2.17.1"
    assert CONTRACT["_source"]["upstream_tag"] == "v2.17.1"
    assert (
        CONTRACT["_source"]["schema_sha256"]
        == "94143da2aad595c110c6c2fec672a067c07544b2662da7c457059f0bf7cd27d6"
    )
    assert CONTRACT["proxy_host_write_additional_properties"] is False
    assert CONTRACT["proxy_host_location_additional_properties"] is False


def test_internal_location_fields_are_exactly_the_unmodelled_ones():
    public = {"path", "forward_scheme", "forward_host", "forward_port", "access_list_id"}
    assert set(CONTRACT["proxy_host_location_properties"]) - public == {
        "id",
        "forward_path",
        "advanced_config",
    }
    assert set(models.NPM_2_17_1_WRITE_PATTERNS) == set(CONTRACT["patterns"])
    assert models.NPM_2_17_1_WRITE_PATTERNS == CONTRACT["patterns"]


def test_supported_versions_include_only_exact_2_17_1():
    from npm_mcp.client import SUPPORTED_NPM_VERSIONS

    assert SUPPORTED_NPM_VERSIONS == ("2.15.1", "2.16.0", "2.17.1")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "version",
    ["2.17.1", {"major": 2, "minor": 17, "revision": 1}],
    ids=["dotted-string", "version-object"],
)
async def test_health_accepts_npm_2_17_1(httpx_mock, version):
    client = _client()
    _version(httpx_mock, version)
    try:
        result = await client.get_system_health()
    finally:
        await client.close()
    assert result == {
        "status": "ok",
        "authenticated": True,
        "version": "2.17.1",
        "target_version": "2.17.1",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "version",
    [
        "2.17.0",
        "2.17.2",
        "2.17",
        "2.17.1.0",
        {"major": 2, "minor": 17, "revision": 0},
        {"major": "2", "minor": 17, "revision": 1},
        {"major": 2, "minor": 17, "revision": True},
        {"major": 2, "minor": 17},
        2.171,
    ],
    ids=[
        "other-minor",
        "later-patch",
        "truncated",
        "four-part",
        "object-other-minor",
        "object-string-component",
        "object-boolean-component",
        "object-missing-key",
        "number",
    ],
)
async def test_health_fails_closed_on_unknown_or_malformed_2_17_1(httpx_mock, version):
    client = _client()
    _version(httpx_mock, version)
    try:
        with pytest.raises(NPMNetworkError, match="version"):
            await client.get_system_health()
    finally:
        await client.close()


# --------------------------------------------------------------------------------------
# 2.17.1 write patterns
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domain",
    ["app.example.test", "*.example.test", "under_score.example.test", "host\u200b.test"],
    ids=["plain", "wildcard", "underscore", "zero-width-space-is-not-js-whitespace"],
)
def test_2_17_1_domain_names_accept_valid_values(domain):
    models.validate_proxy_host_write(_host(domain_names=[domain]), "2.17.1")


@pytest.mark.parametrize(
    "domain",
    [
        "app@example.test",
        "app:80",
        "app/example",
        "app example",
        "app\u00a0example",
        "app\ufeffexample",
        "app\x01example",
        "app&example",
        "app|example",
        "MARKER@example",
        "",
    ],
    ids=[
        "at",
        "colon",
        "slash",
        "space",
        "nbsp",
        "bom",
        "control",
        "ampersand",
        "pipe",
        "marker",
        "empty",
    ],
)
def test_2_17_1_domain_names_reject_invalid_values_without_echo(domain):
    with pytest.raises(ValueError) as excinfo:
        models.validate_proxy_host_write(_host(domain_names=[domain]), "2.17.1")
    assert "domain_names[0]" in str(excinfo.value)
    assert "MARKER" not in str(excinfo.value)


@pytest.mark.parametrize(
    "forward_host",
    ["10.0.0.5", "service.local/path", "a/b/c", "host:8080", "a/b$c"],
    ids=["ip", "single-slash", "two-slashes", "port", "dollar-after-slash"],
)
def test_2_17_1_forward_host_accepts_valid_values(forward_host):
    models.validate_proxy_host_write(_host(forward_host=forward_host), "2.17.1")


@pytest.mark.parametrize(
    "forward_host",
    [
        "",
        "a b",
        "a\u00a0b",
        "a\ufeffb",
        "a\x01b",
        "a;b",
        "a{b",
        "a}b",
        'a"b',
        "a'b",
        "a#b",
        "a\\b",
        "a$b",
        "/leading",
        "a/\x01",
        "a/\ufeff",
        "MARKER;host",
    ],
    ids=[
        "empty",
        "space",
        "nbsp",
        "bom",
        "control",
        "semicolon",
        "open-brace",
        "close-brace",
        "quote",
        "apostrophe",
        "hash",
        "backslash",
        "dollar",
        "leading-slash",
        "control-after-slash",
        "bom-after-slash",
        "marker",
    ],
)
def test_2_17_1_forward_host_rejects_invalid_values_without_echo(forward_host):
    with pytest.raises(ValueError) as excinfo:
        models.validate_proxy_host_write(_host(forward_host=forward_host), "2.17.1")
    assert "forward_host" in str(excinfo.value)
    assert "MARKER" not in str(excinfo.value)


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/api",
        "= /exact",
        "~ ^/regex$",
        "~* ^/case-insensitive",
        "^~ /prefix",
        '"/path with space"',
        '"a;b"',
        '~* "\\.php$"',
    ],
    ids=[
        "root",
        "plain",
        "exact-modifier",
        "regex-modifier",
        "case-insensitive-modifier",
        "prefix-modifier",
        "quoted-space",
        "quoted-semicolon",
        "quoted-escaped-dot",
    ],
)
def test_2_17_1_location_path_accepts_valid_values(path):
    models.validate_proxy_host_write(
        _host(
            locations=[
                {
                    "path": path,
                    "forward_scheme": "http",
                    "forward_host": "h",
                    "forward_port": 80,
                }
            ]
        ),
        "2.17.1",
    )


@pytest.mark.parametrize(
    "path",
    [
        "",
        "=",
        "~",
        "~*",
        "^~",
        "= ",
        "~  ",
        "foo bar",
        "foo\tbar",
        "foo\u00a0bar",
        "foo\ufeffbar",
        "foo\x01bar",
        "foo;bar",
        'foo"bar',
        "foo'bar",
        "foo#bar",
        "foo\\ bar",
        "foo\\",
        '"unterminated',
        '"a"junk',
        '"a\x01"',
        'MARKER;path',
    ],
    ids=[
        "empty",
        "bare-equal",
        "bare-tilde",
        "bare-tilde-star",
        "bare-caret-tilde",
        "empty-exact",
        "empty-prefix-spaces",
        "space",
        "tab",
        "nbsp",
        "bom",
        "control",
        "semicolon",
        "quote",
        "apostrophe",
        "hash",
        "backslash",
        "trailing-backslash",
        "unterminated-quote",
        "junk-after-quote",
        "control-in-quote",
        "marker",
    ],
)
def test_2_17_1_location_path_rejects_invalid_values_without_echo(path):
    with pytest.raises(ValueError) as excinfo:
        models.validate_proxy_host_write(
            _host(
                locations=[
                    {
                        "path": path,
                        "forward_scheme": "http",
                        "forward_host": "h",
                        "forward_port": 80,
                    }
                ]
            ),
            "2.17.1",
        )
    assert "locations[0].path" in str(excinfo.value)
    assert "MARKER" not in str(excinfo.value)


@pytest.mark.parametrize(
    "forward_path",
    ["", "/", "/v1", "/a/b", "$1", "/a$b"],
    ids=["empty", "root", "segment", "two-segments", "dollar", "dollar-in-segment"],
)
def test_2_17_1_location_forward_path_accepts_valid_values(forward_path):
    models.validate_proxy_host_write(
        _host(
            locations=[
                {
                    "path": "/api",
                    "forward_scheme": "http",
                    "forward_host": "h",
                    "forward_port": 80,
                    "forward_path": forward_path,
                }
            ]
        ),
        "2.17.1",
    )


@pytest.mark.parametrize(
    "forward_path",
    ["a b", "a\u00a0b", "a\ufeffb", "a\x01b", "a;b", "a{b", 'a"b', "a\\b", "MARKER;path"],
    ids=["space", "nbsp", "bom", "control", "semicolon", "brace", "quote", "backslash", "marker"],
)
def test_2_17_1_location_forward_path_rejects_invalid_values_without_echo(forward_path):
    with pytest.raises(ValueError) as excinfo:
        models.validate_proxy_host_write(
            _host(
                locations=[
                    {
                        "path": "/api",
                        "forward_scheme": "http",
                        "forward_host": "h",
                        "forward_port": 80,
                        "forward_path": forward_path,
                    }
                ]
            ),
            "2.17.1",
        )
    assert "locations[0].forward_path" in str(excinfo.value)
    assert "MARKER" not in str(excinfo.value)


def test_older_versions_keep_their_existing_write_behavior():
    host = _host(
        domain_names=["app@example.test"],
        forward_host="a$b",
        locations=[
            {
                "path": "foo bar",
                "forward_host": "a$b",
                "forward_port": 80,
                "forward_path": "a;b",
            }
        ],
    )
    models.validate_proxy_host_write(host, "2.15.1")
    models.validate_proxy_host_write(host, "2.16.0")


# --------------------------------------------------------------------------------------
# Read contract: new rules must not reject existing data
# --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_2_17_1_read_accepts_values_the_write_patterns_reject(httpx_mock):
    client = _client()
    _token(httpx_mock)
    httpx_mock.add_response(
        method="GET",
        url=HOSTS_URL,
        json=[
            _row(
                domain_names=["legacy@example.test"],
                locations=[_location(path="foo bar", forward_path="a;b")],
            )
        ],
    )
    try:
        hosts = await client.list_proxy_hosts()
    finally:
        await client.close()
    assert hosts[0].domain_names == ["legacy@example.test"]
    assert hosts[0].locations[0].path == "foo bar"
    assert hosts[0].locations[0].forward_path == "a;b"


# --------------------------------------------------------------------------------------
# Full-object PUT preservation
# --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_2_17_1_update_preserves_internal_location_fields(tmp_path, httpx_mock):
    client = _client()
    before = _row(
        locations=[
            _location(),
            {
                "path": "/static",
                "forward_scheme": "http",
                "forward_host": "10.0.0.7",
                "forward_port": 8082,
            },
        ]
    )
    after = copy.deepcopy(before)
    after["forward_port"] = 9090
    _version(httpx_mock, "2.17.1")
    httpx_mock.add_response(method="GET", url=f"{HOSTS_URL}/42", json=before)
    httpx_mock.add_response(method="PUT", url=f"{HOSTS_URL}/42", json=after)
    httpx_mock.add_response(method="GET", url=f"{HOSTS_URL}/42", json=after)

    with patch.object(server, "get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        result = await server.update_proxy_host(42, confirm=True, forward_port=9090)

    payload = json.loads(_put_request(httpx_mock).content)
    assert payload["forward_port"] == 9090
    assert payload["access_list_id"] == 0
    assert payload["certificate_id"] == 0
    assert payload["trust_forwarded_proto"] is True
    assert payload["advanced_config"] == "proxy_buffering off;"
    assert [location["path"] for location in payload["locations"]] == ["/api", "/static"]
    assert payload["locations"][0] == {
        "id": 901,
        "path": "/api",
        "forward_scheme": "http",
        "forward_host": "10.0.0.6",
        "forward_port": 8081,
        "forward_path": PATH_MARKER,
        "advanced_config": LOCATION_MARKER,
        "access_list_id": 0,
    }
    assert payload["locations"][1] == {
        "path": "/static",
        "forward_scheme": "http",
        "forward_host": "10.0.0.7",
        "forward_port": 8082,
    }
    assert result["proxy_host"]["forward_port"] == 9090

    nested = result["proxy_host"]["locations"][0]
    assert set(nested) == {
        "path",
        "forward_scheme",
        "forward_host",
        "forward_port",
        "access_list_id",
    }
    serialized_result = json.dumps(result)
    assert LOCATION_MARKER not in serialized_result
    assert PATH_MARKER not in serialized_result
    assert "forward_path" not in serialized_result

    record = json.loads(Path(result["operation_record"]).read_text())
    assert record["pre_change"]["locations"][0] == {
        "path": "/api",
        "forward_scheme": "http",
        "forward_host": "10.0.0.6",
        "forward_port": 8081,
        "access_list_id": 0,
    }
    assert LOCATION_MARKER not in json.dumps(record)
    assert PATH_MARKER not in json.dumps(record)
    assert "forward_path" not in json.dumps(record)
    assert 901 not in [location.get("id") for location in record["pre_change"]["locations"]]


@pytest.mark.asyncio
async def test_2_17_1_update_rejects_unknown_location_field_before_mutation(tmp_path, httpx_mock):
    client = _client()
    before = _row(locations=[_location(future_field="FUTURE-MARKER")])
    _version(httpx_mock, "2.17.1")
    httpx_mock.add_response(method="GET", url=f"{HOSTS_URL}/42", json=before)

    with patch.object(server, "get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        with pytest.raises(ValueError) as excinfo:
            await server.update_proxy_host(42, confirm=True, forward_port=9090)

    assert "locations[0]" in str(excinfo.value)
    assert "FUTURE-MARKER" not in str(excinfo.value)
    _no_host_mutation(httpx_mock, "PUT")
    assert not list(tmp_path.iterdir())


@pytest.mark.asyncio
async def test_2_17_1_update_rejects_non_roundtrippable_location_value(tmp_path, httpx_mock):
    client = _client()
    before = _row(locations=[_location(forward_port=8081.0)])
    _version(httpx_mock, "2.17.1")
    httpx_mock.add_response(method="GET", url=f"{HOSTS_URL}/42", json=before)

    with patch.object(server, "get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        with pytest.raises(ValueError, match="locations\\[0\\]"):
            await server.update_proxy_host(42, confirm=True, forward_port=9090)

    _no_host_mutation(httpx_mock, "PUT")
    assert not list(tmp_path.iterdir())


@pytest.mark.asyncio
async def test_2_17_1_update_validates_merged_preserved_location(tmp_path, httpx_mock):
    client = _client()
    before = _row(locations=[_location(path="foo bar")])
    _version(httpx_mock, "2.17.1")
    httpx_mock.add_response(method="GET", url=f"{HOSTS_URL}/42", json=before)

    with patch.object(server, "get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        with pytest.raises(ValueError, match="locations\\[0\\]\\.path"):
            await server.update_proxy_host(42, confirm=True, forward_port=9090)

    _no_host_mutation(httpx_mock, "PUT")
    assert not list(tmp_path.iterdir())


@pytest.mark.asyncio
async def test_2_16_0_update_does_not_add_absent_internal_fields(tmp_path, httpx_mock):
    client = _client()
    before = _row(locations=[{"path": "/api", "forward_scheme": "http",
                              "forward_host": "10.0.0.6", "forward_port": 8081}])
    after = copy.deepcopy(before)
    after["forward_port"] = 9090
    _version(httpx_mock, "2.16.0")
    httpx_mock.add_response(method="GET", url=f"{HOSTS_URL}/42", json=before)
    httpx_mock.add_response(method="PUT", url=f"{HOSTS_URL}/42", json=after)
    httpx_mock.add_response(method="GET", url=f"{HOSTS_URL}/42", json=after)

    with patch.object(server, "get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        await server.update_proxy_host(42, confirm=True, forward_port=9090)

    location = json.loads(_put_request(httpx_mock).content)["locations"][0]
    assert location == {
        "path": "/api",
        "forward_scheme": "http",
        "forward_host": "10.0.0.6",
        "forward_port": 8081,
    }


# --------------------------------------------------------------------------------------
# Create, version binding and mutation retry safety
# --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_2_17_1_create_validates_and_observes_version_first(tmp_path, httpx_mock):
    client = _client()
    created = _row(id=43, domain_names=["new.example.test"])
    _version(httpx_mock, "2.17.1")
    httpx_mock.add_response(method="GET", url=HOSTS_URL, json=[])
    httpx_mock.add_response(method="POST", url=HOSTS_URL, json=created)
    httpx_mock.add_response(method="GET", url=f"{HOSTS_URL}/43", json=created)

    with patch.object(server, "get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        result = await server.create_proxy_host(
            ["new.example.test"], "10.0.0.5", 8080, confirm=True
        )

    assert result["proxy_host"]["id"] == 43
    requests = httpx_mock.get_requests()
    api_index = next(
        index for index, request in enumerate(requests) if str(request.url) == API_URL
    )
    post_index = next(
        index
        for index, request in enumerate(requests)
        if request.method == "POST" and str(request.url) == HOSTS_URL
    )
    assert api_index < post_index


@pytest.mark.asyncio
async def test_2_17_1_create_rejects_invalid_pattern_before_mutation(tmp_path, httpx_mock):
    client = _client()
    _version(httpx_mock, "2.17.1")

    with patch.object(server, "get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        with pytest.raises(ValueError, match="domain_names\\[0\\]"):
            await server.create_proxy_host(
                ["bad@example.test"], "10.0.0.5", 8080, confirm=True
            )

    _no_host_mutation(httpx_mock, "POST")
    assert not list(tmp_path.iterdir())


@pytest.mark.asyncio
async def test_2_17_1_write_reobserves_version_instead_of_reusing_health(
    tmp_path, httpx_mock
):
    client = _client()
    created = _row(id=43, domain_names=["new.example.test"])
    _version(httpx_mock, "2.17.1")
    httpx_mock.add_response(method="GET", url=API_URL, json={"version": "2.17.1"})
    httpx_mock.add_response(method="GET", url=HOSTS_URL, json=[])
    httpx_mock.add_response(method="POST", url=HOSTS_URL, json=created)
    httpx_mock.add_response(method="GET", url=f"{HOSTS_URL}/43", json=created)

    await client.get_system_health()
    with patch.object(server, "get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        await server.create_proxy_host(["new.example.test"], "10.0.0.5", 8080, confirm=True)

    api_requests = [
        request for request in httpx_mock.get_requests() if str(request.url) == API_URL
    ]
    assert len(api_requests) == 2
    await client.close()


@pytest.mark.asyncio
async def test_write_does_not_call_get_system_health():
    fake = AsyncMock()
    fake.observe_authenticated_version.return_value = "2.17.1"
    fake.list_proxy_hosts.return_value = []
    fake.create_proxy_host.return_value = _host(id=43, domain_names=["new.example.test"])
    fake.get_proxy_host.return_value = _host(id=43, domain_names=["new.example.test"])

    with patch.object(server, "get_client", return_value=fake), patch.object(
        server, "_record", return_value="/synthetic/record.json"
    ):
        await server.create_proxy_host(["new.example.test"], "10.0.0.5", 8080, confirm=True)

    fake.observe_authenticated_version.assert_awaited_once_with()
    fake.get_system_health.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["create", "update", "enable"])
async def test_unknown_version_fails_closed_before_mutation(operation, tmp_path, httpx_mock):
    client = _client()
    _version(httpx_mock, "2.17.2")
    if operation in {"update", "enable"}:
        httpx_mock.add_response(method="GET", url=f"{HOSTS_URL}/42", json=_row())

    with patch.object(server, "get_client", return_value=client), patch.dict(
        "os.environ", {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        with pytest.raises(NPMNetworkError, match="Unsupported NPM version"):
            if operation == "create":
                await server.create_proxy_host(
                    ["new.example.test"], "10.0.0.5", 8080, confirm=True
                )
            elif operation == "update":
                await server.update_proxy_host(42, confirm=True, forward_port=9090)
            else:
                await server.enable_proxy_host(42, confirm=True)

    _no_host_mutation(httpx_mock, "POST" if operation != "update" else "PUT")
    assert not list(tmp_path.iterdir())


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["create", "update", "enable"])
async def test_mutation_401_is_not_retried(operation, httpx_mock):
    client = _client()
    _token(httpx_mock)
    if operation == "create":
        method, url = "POST", HOSTS_URL
    elif operation == "update":
        method, url = "PUT", f"{HOSTS_URL}/42"
    else:
        method, url = "POST", f"{HOSTS_URL}/42/enable"
    httpx_mock.add_response(method=method, url=url, status_code=401)
    with pytest.raises(NPMNetworkError):
        if operation == "create":
            await client.create_proxy_host(_host())
        elif operation == "update":
            await client.update_proxy_host(42, _host())
        else:
            await client.enable_proxy_host(42)
    requests = httpx_mock.get_requests()
    assert len(
        [
            request
            for request in requests
            if request.method == method and str(request.url) == url
        ]
    ) == 1
    assert len(
        [
            request
            for request in requests
            if request.method == "POST" and str(request.url) == TOKENS_URL
        ]
    ) == 1
    await client.close()


@pytest.mark.asyncio
async def test_confirmation_is_checked_before_any_network(httpx_mock):
    client = _client()
    with patch.object(server, "get_client", return_value=client):
        with pytest.raises(ValueError, match="confirm=true"):
            await server.create_proxy_host(["a.test"], "10.0.0.5", 8080, confirm=False)
    assert httpx_mock.get_requests() == []
    await client.close()


# --------------------------------------------------------------------------------------
# Registered MCP boundary: literal JSON boolean true only
# --------------------------------------------------------------------------------------

WRITE_TOOLS = (
    "create_proxy_host",
    "update_proxy_host",
    "enable_proxy_host",
    "disable_proxy_host",
)
NONBOOLEAN_CONFIRM_VALUES = (1, "true", "True", "1", 0, 1.0, None, [True], {"value": True})


def _write_arguments(tool: str, confirm: object = None, *, include: bool = True) -> dict:
    if tool == "create_proxy_host":
        arguments = {
            "domain_names": ["new.example.test"],
            "forward_host": "10.0.0.5",
            "forward_port": 8080,
        }
    elif tool == "update_proxy_host":
        arguments = {"host_id": 42, "forward_port": 9090}
    else:
        arguments = {"host_id": 42}
    if include:
        arguments["confirm"] = confirm
    return arguments


def _synthetic_client() -> AsyncMock:
    client = AsyncMock()
    client.observe_authenticated_version.return_value = "2.17.1"
    client.list_proxy_hosts.return_value = []
    client.get_proxy_host.return_value = _host()
    client.create_proxy_host.return_value = _host(
        id=43, domain_names=["new.example.test"]
    )
    client.update_proxy_host.return_value = _host()
    client.enable_proxy_host.return_value = _host()
    client.disable_proxy_host.return_value = _host()
    return client


async def _call_registered_tool(name: str, arguments: dict):
    """Invoke the tool through FastMCP's registered CallToolRequest handler."""
    handler = server.mcp._mcp_server.request_handlers[types.CallToolRequest]
    request = types.CallToolRequest(
        method="tools/call",
        params=types.CallToolRequestParams(name=name, arguments=arguments),
    )
    result = await handler(request)
    return getattr(result, "root", result)


def _result_text(result) -> str:
    assert result.isError is True
    return " ".join(
        block.text
        for block in result.content
        if getattr(block, "type", None) == "text"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", WRITE_TOOLS)
@pytest.mark.parametrize(
    "confirm_value",
    NONBOOLEAN_CONFIRM_VALUES,
    ids=["int-one", "string-true", "string-True", "string-one", "int-zero",
         "float-one", "null", "list", "object"],
)
async def test_mcp_boundary_rejects_nonboolean_confirm(tool, confirm_value):
    client_factory = Mock(return_value=_synthetic_client())
    record_guard = Mock(return_value="/synthetic/record.json")
    with patch.object(server, "get_client", client_factory), patch.object(
        server, "_record", record_guard
    ):
        result = await _call_registered_tool(
            tool, _write_arguments(tool, confirm_value)
        )

    text = _result_text(result)
    assert "confirm" in text
    client_factory.assert_not_called()
    record_guard.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", WRITE_TOOLS)
@pytest.mark.parametrize("include", [False, True], ids=["omitted", "explicit-false"])
async def test_mcp_boundary_rejects_missing_or_false_confirm(tool, include):
    client_factory = Mock(return_value=_synthetic_client())
    record_guard = Mock(return_value="/synthetic/record.json")
    with patch.object(server, "get_client", client_factory), patch.object(
        server, "_record", record_guard
    ):
        result = await _call_registered_tool(
            tool, _write_arguments(tool, False, include=include)
        )

    text = _result_text(result)
    assert "confirm=true" in text
    client_factory.assert_not_called()
    record_guard.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", WRITE_TOOLS)
async def test_mcp_boundary_accepts_literal_true_with_synthetic_service(tool):
    client = _synthetic_client()
    with patch.object(server, "get_client", return_value=client), patch.object(
        server, "_record", return_value="/synthetic/record.json"
    ):
        result = await _call_registered_tool(tool, _write_arguments(tool, True))

    assert result.isError is False
    method = {
        "create_proxy_host": "create_proxy_host",
        "update_proxy_host": "update_proxy_host",
        "enable_proxy_host": "enable_proxy_host",
        "disable_proxy_host": "disable_proxy_host",
    }[tool]
    getattr(client, method).assert_awaited_once()
