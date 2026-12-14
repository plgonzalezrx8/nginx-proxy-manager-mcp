"""Boundary tests: upstream metadata payloads must never leave the process.

Every fixture here is synthetic and non-secret. The markers exist only to detect
accidental serialization, so no live NPM response, certificate or key is involved.

The tests cover the four surfaces the payload could escape through: the client boundary,
the MCP text content, the MCP structured content, and the on-disk operation record plus
logs.
"""

import json
import logging
import os
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from mcp.types import CallToolRequest, CallToolRequestParams
from pydantic import ValidationError
from pytest_httpx import HTTPXMock

import npm_mcp.server as server
from npm_mcp.client import NPMClient, NPMNetworkError
from npm_mcp.models import (
    AuditLogEntry,
    AuditLogSummary,
    Certificate,
    CertificateSummary,
    HostReportSummary,
    NPMConfig,
    ProxyHost,
)
from npm_mcp.server import REDACTED, redact

MARKER = "NONSECRET-MARKER-9f3a"
TOKENS_URL = "http://npm.local:81/api/tokens"
CERTIFICATES_URL = "http://npm.local:81/api/nginx/certificates"
AUDIT_URL = "http://npm.local:81/api/audit-log"
REPORT_URL = "http://npm.local:81/api/reports/hosts"


def _pem(label: str) -> str:
    """A PEM-shaped, non-secret marker block."""
    return f"-----BEGIN {label}-----\n{MARKER}-{label}-BODY\n-----END {label}-----"


def certificate_row(**overrides):
    """One upstream certificate row with every known ``meta`` key populated."""
    row = {
        "id": 7,
        "created_on": "2026-01-01 00:00:00",
        "modified_on": "2026-01-02 00:00:00",
        "provider": "other",
        "nice_name": "synthetic.test",
        "domain_names": ["synthetic.test", "www.synthetic.test"],
        "expires_on": "2027-01-01 00:00:00",
        "meta": {
            "certificate": _pem("CERTIFICATE"),
            "intermediate_certificate": _pem("CERTIFICATE"),
            "certificate_key": _pem("PRIVATE KEY"),
            "dns_challenge": f"{MARKER}-DNS-CHALLENGE",
            "letsencrypt_agree": True,
            "letsencrypt_email": f"{MARKER}@example.test",
        },
    }
    row.update(overrides)
    return row


def host_row(**overrides):
    """One upstream proxy-host row whose ``meta`` carries a marker payload."""
    row = {
        "id": 3,
        "domain_names": ["host.test"],
        "forward_host": "10.0.0.5",
        "forward_port": 8080,
        "meta": {"note": f"{MARKER}-HOST-META", "blob": _pem("PRIVATE KEY")},
        "locations": [],
    }
    row.update(overrides)
    return row


def audit_row(**overrides):
    """One upstream audit-log row whose untyped ``meta`` carries a marker payload."""
    row = {
        "id": 11,
        "created_on": "2026-01-03 00:00:00",
        "modified_on": "2026-01-03 00:00:00",
        "user_id": 1,
        "object_type": "proxy_host",
        "object_id": 3,
        "action": "created",
        "meta": {"object_name": f"{MARKER}-AUDIT", "blob": _pem("PRIVATE KEY")},
    }
    row.update(overrides)
    return row


@pytest.fixture
def npm_client():
    return NPMClient(
        NPMConfig(url="http://npm.local:81", email="admin@example.com", password="changeme")
    )


def _token(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(method="POST", url=TOKENS_URL, json={"token": "jwt"})


async def call_tool(name: str, arguments: dict) -> dict:
    """Call a registered tool through the real MCP request handler.

    This is the same path the transport uses, so ``content`` holds the serialized text
    blocks and ``structuredContent`` holds the machine-readable copy.
    """
    handler = server.mcp._mcp_server.request_handlers[CallToolRequest]
    request = CallToolRequest(
        method="tools/call",
        params=CallToolRequestParams(name=name, arguments=arguments),
    )
    payload = (await handler(request)).model_dump(mode="json")
    return payload.get("root", payload)


def _assert_free_of_payload(serialized: str) -> None:
    """No marker and no metadata payload in a serialized JSON payload."""
    assert MARKER not in serialized
    assert "certificate_key" not in serialized
    assert '"meta"' not in serialized


def _tool_payloads(result: dict) -> list:
    """The tool's own output from both MCP channels, envelope fields excluded."""
    payloads = []
    for block in result["content"]:
        if block.get("type") == "text":
            payloads.append(json.loads(block["text"]))
    if result.get("structuredContent") is not None:
        payloads.append(result["structuredContent"])
    assert payloads, "the tool produced no payload to inspect"
    return payloads


def _keys(value) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            found.add(str(key))
            found |= _keys(item)
    elif isinstance(value, list):
        for item in value:
            found |= _keys(item)
    return found


def _assert_mcp_output_is_clean(result: dict) -> None:
    payloads = _tool_payloads(result)
    _assert_free_of_payload(json.dumps(payloads))
    assert "meta" not in _keys(payloads), "metadata payload reached MCP output"


# --------------------------------------------------------------------------------------
# Client boundary: certificate metadata
# --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_certificates_projects_meta_away(httpx_mock: HTTPXMock, npm_client):
    _token(httpx_mock)
    httpx_mock.add_response(
        method="GET",
        url=CERTIFICATES_URL,
        json=[certificate_row(), certificate_row(id=8, nice_name="second.test")],
    )

    certs = await npm_client.list_certificates()

    assert [cert.id for cert in certs] == [7, 8], "every row and its order must survive"
    assert all(isinstance(cert, CertificateSummary) for cert in certs)
    dumped = json.dumps([cert.model_dump(mode="json") for cert in certs])
    _assert_free_of_payload(dumped)
    assert set(certs[0].model_dump()) == {
        "id",
        "created_on",
        "modified_on",
        "provider",
        "nice_name",
        "domain_names",
        "expires_on",
    }


@pytest.mark.asyncio
async def test_get_certificate_projects_meta_away(httpx_mock: HTTPXMock, npm_client):
    _token(httpx_mock)
    httpx_mock.add_response(
        method="GET", url=f"{CERTIFICATES_URL}/7", json=certificate_row()
    )

    cert = await npm_client.get_certificate(7)

    assert isinstance(cert, CertificateSummary)
    assert cert.nice_name == "synthetic.test"
    _assert_free_of_payload(cert.model_dump_json())


@pytest.mark.asyncio
async def test_renew_and_request_certificate_project_meta_away(
    httpx_mock: HTTPXMock, npm_client
):
    """Unexposed certificate mutations share the same upstream object shape."""
    _token(httpx_mock)
    httpx_mock.add_response(method="POST", url=f"{CERTIFICATES_URL}/7/renew", json=certificate_row())
    renewed = await npm_client.renew_certificate(7)
    _assert_free_of_payload(renewed.model_dump_json())

    httpx_mock.add_response(method="POST", url=CERTIFICATES_URL, json=certificate_row())
    created = await npm_client.request_certificate(
        Certificate(nice_name="synthetic.test", domain_names=["synthetic.test"])
    )
    _assert_free_of_payload(created.model_dump_json())


# --------------------------------------------------------------------------------------
# Client boundary: audit log and host report
# --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_audit_log_rows_are_finite(httpx_mock: HTTPXMock, npm_client):
    _token(httpx_mock)
    httpx_mock.add_response(
        method="GET",
        url=AUDIT_URL,
        json=[audit_row(), audit_row(id=12, action="updated")],
    )

    rows = await npm_client.list_audit_log()

    assert [row.id for row in rows] == [11, 12], "every row and its order must survive"
    assert all(isinstance(row, AuditLogSummary) for row in rows)
    assert set(rows[0].model_dump()) == {
        "id",
        "created_on",
        "modified_on",
        "user_id",
        "object_type",
        "object_id",
        "action",
    }
    _assert_free_of_payload(json.dumps([row.model_dump(mode="json") for row in rows]))


@pytest.mark.asyncio
async def test_host_report_is_a_finite_count_summary(httpx_mock: HTTPXMock, npm_client):
    _token(httpx_mock)
    httpx_mock.add_response(
        method="GET",
        url=REPORT_URL,
        json={
            "proxy": 2,
            "redirection": 1,
            "stream": 0,
            "dead": 0,
            "unexpected": MARKER,
            "nested": {"certificate_key": _pem("PRIVATE KEY")},
        },
    )

    report = await npm_client.get_host_report()

    assert report == {"proxy": 2, "redirection": 1, "stream": 0, "dead": 0}
    assert MARKER not in json.dumps(report)


@pytest.mark.parametrize(
    "payload",
    [
        {"proxy": MARKER},
        {"proxy": True},
        {"proxy": -1},
        {"proxy": "2"},
        {"unexpected": MARKER},
        ["proxy"],
        "text",
    ],
    ids=["marker-count", "boolean-count", "negative", "string-count", "unknown-keys", "list", "text"],
)
@pytest.mark.asyncio
async def test_host_report_fails_closed_on_shape_drift(
    httpx_mock: HTTPXMock, npm_client, payload
):
    _token(httpx_mock)
    httpx_mock.add_response(method="GET", url=REPORT_URL, json=payload)

    with pytest.raises(NPMNetworkError) as excinfo:
        await npm_client.get_host_report()

    assert MARKER not in str(excinfo.value)


# --------------------------------------------------------------------------------------
# MCP serialization: text content and structured content
# --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_certificate_metadata_never_reaches_mcp_output(httpx_mock: HTTPXMock, npm_client):
    """End-to-end through the real client, the real handler and both output channels."""
    _token(httpx_mock)
    httpx_mock.add_response(method="GET", url=CERTIFICATES_URL, json=[certificate_row()])

    with patch.object(server, "get_client", return_value=npm_client):
        result = await call_tool("list_certificates", {})

    assert result["isError"] is False
    _assert_mcp_output_is_clean(result)


@pytest.mark.asyncio
async def test_boundary_drops_metadata_even_from_a_raw_model():
    """A caller that hands the boundary an unprojected row still cannot leak it."""
    fake = AsyncMock()
    fake.list_certificates.return_value = [Certificate(**certificate_row())]
    fake.list_audit_log.return_value = [AuditLogEntry(**audit_row())]

    with patch.object(server, "get_client", return_value=fake):
        certs = await call_tool("list_certificates", {})
        audit = await call_tool("list_audit_log", {})

    for result in (certs, audit):
        assert result["isError"] is False
        _assert_mcp_output_is_clean(result)


@pytest.mark.asyncio
async def test_audit_metadata_never_reaches_mcp_output(httpx_mock: HTTPXMock, npm_client):
    _token(httpx_mock)
    httpx_mock.add_response(method="GET", url=AUDIT_URL, json=[audit_row()])

    with patch.object(server, "get_client", return_value=npm_client):
        result = await call_tool("list_audit_log", {})

    _assert_mcp_output_is_clean(result)


@pytest.mark.asyncio
async def test_host_report_mcp_output_is_counts_only(httpx_mock: HTTPXMock, npm_client):
    _token(httpx_mock)
    httpx_mock.add_response(
        method="GET",
        url=REPORT_URL,
        json={"proxy": 4, "redirection": 0, "stream": 1, "dead": 2, "extra": MARKER},
    )

    with patch.object(server, "get_client", return_value=npm_client):
        result = await call_tool("get_host_report", {})

    body = json.dumps(_tool_payloads(result))
    assert MARKER not in body
    assert "proxy" in body
    assert _keys(_tool_payloads(result)) == {"proxy", "redirection", "stream", "dead"}


@pytest.mark.asyncio
async def test_host_report_boundary_rejects_a_leaky_caller():
    """The finite contract cannot depend on the client projection alone."""
    fake = AsyncMock()
    fake.get_host_report.return_value = {
        "proxy": 2,
        "unexpected": MARKER,
        "nested": {"certificate_key": _pem("PRIVATE KEY")},
    }
    with patch.object(server, "get_client", return_value=fake):
        result = await call_tool("get_host_report", {})

    assert result["isError"] is False
    assert _keys(_tool_payloads(result)) == {"proxy"}
    assert MARKER not in json.dumps(_tool_payloads(result))

    fake.get_host_report.return_value = [MARKER]
    with patch.object(server, "get_client", return_value=fake):
        errored = await call_tool("get_host_report", {})
    assert errored["isError"] is True
    assert MARKER not in json.dumps(errored)


# --------------------------------------------------------------------------------------
# Operation records, logs and error text
# --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_operation_record_and_readback_carry_no_metadata(tmp_path):
    fake = AsyncMock()
    fake.get_proxy_host.side_effect = [
        ProxyHost(**host_row(enabled=False)),
        ProxyHost(**host_row(enabled=True)),
    ]
    with patch.object(server, "get_client", return_value=fake), patch.dict(
        os.environ, {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        result = await server.enable_proxy_host(1, confirm=True)

    record = Path(result["operation_record"]).read_text()
    assert '"meta"' not in record
    assert MARKER not in record
    assert "meta" not in result["proxy_host"]
    assert MARKER not in json.dumps(result)


@pytest.mark.asyncio
async def test_create_proxy_host_record_has_no_metadata(tmp_path):
    fake = AsyncMock()
    fake.list_proxy_hosts.return_value = [ProxyHost(**host_row())]
    fake.create_proxy_host.return_value = ProxyHost(**host_row(id=9, domain_names=["new.test"]))
    fake.get_proxy_host.return_value = ProxyHost(**host_row(id=9, domain_names=["new.test"]))
    with patch.object(server, "get_client", return_value=fake), patch.dict(
        os.environ, {"NPM_MCP_OPERATIONS_DIR": str(tmp_path)}
    ):
        result = await server.create_proxy_host(
            ["new.test"], "10.0.0.6", 8080, confirm=True
        )

    record = Path(result["operation_record"]).read_text()
    assert '"meta"' not in record
    assert MARKER not in record, "the recorded inventory must not carry host metadata"


@pytest.mark.asyncio
async def test_logs_carry_no_metadata_payload(caplog, httpx_mock: HTTPXMock, npm_client):
    caplog.set_level(logging.DEBUG)
    _token(httpx_mock)
    httpx_mock.add_response(method="GET", url=CERTIFICATES_URL, json=[certificate_row()])

    with patch.object(server, "get_client", return_value=npm_client):
        await call_tool("list_certificates", {})

    assert MARKER not in caplog.text
    assert "certificate_key" not in caplog.text


@pytest.mark.asyncio
async def test_schema_drift_error_does_not_echo_the_payload(
    httpx_mock: HTTPXMock, npm_client
):
    _token(httpx_mock)
    httpx_mock.add_response(
        method="GET",
        url=CERTIFICATES_URL,
        json=[certificate_row(nice_name={"leak": MARKER})],
    )

    with pytest.raises(NPMNetworkError) as excinfo:
        await npm_client.list_certificates()

    assert str(excinfo.value) == "Certificate response did not match the expected schema"
    assert MARKER not in str(excinfo.value)
    assert excinfo.value.__cause__ is None, "the raw validation error must not be chained"


def test_pem_strings_are_scrubbed_without_mangling_config_text():
    block = _pem("PRIVATE KEY")
    config = (
        "proxy_set_header Authorization $http_authorization;\n"
        "proxy_buffering off;"
    )
    clean = redact({"note": block, "wrapped": f"chain {_pem('CERTIFICATE')} end",
                    "advanced_config": config})

    assert clean["note"] == REDACTED
    assert clean["wrapped"] == f"chain {REDACTED} end"
    assert clean["advanced_config"] == config, "operator config text must be untouched"
    assert MARKER not in json.dumps(clean)


# --------------------------------------------------------------------------------------
# Contract shape guards
# --------------------------------------------------------------------------------------


def test_summaries_are_closed_and_immutable():
    summary = Certificate(**certificate_row()).safe_summary()
    with pytest.raises(ValidationError):
        summary.nice_name = "changed"
    with pytest.raises(ValidationError):
        CertificateSummary(nice_name="x", domain_names=["a"], unexpected=MARKER)
    with pytest.raises(ValidationError):
        HostReportSummary(proxy=1, unexpected=MARKER)


def test_proxy_host_summary_is_the_host_contract_minus_meta():
    host = ProxyHost(**host_row())
    assert set(host.safe_summary().model_dump()) == set(host.model_dump(exclude={"meta"}))
    assert "meta" not in host.safe_summary().model_dump_json()
