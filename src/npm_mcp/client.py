"""NPM API client with authentication handling."""

import os
import re
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ValidationError

from .models import (
    HOST_REPORT_COUNT_KEYS,
    AccessList,
    AuditLogEntry,
    AuditLogSummary,
    Certificate,
    CertificateSummary,
    DeadHost,
    HostReportSummary,
    NPMConfig,
    ProxyHost,
    RedirectionHost,
    Setting,
    Stream,
    User,
)


class NPMClientError(Exception):
    pass


class NPMConfigError(NPMClientError):
    pass


class NPMAuthenticationError(NPMClientError):
    pass


class NPMNetworkError(NPMClientError):
    pass


def _validate_int_id(value, name: str) -> int:
    """Cast to int and validate positive. Prevents path traversal via string IDs."""
    try:
        int_val = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a positive integer, got: {type(value).__name__}")
    if int_val < 1:
        raise ValueError(f"{name} must be >= 1, got: {int_val}")
    return int_val


_SETTING_ID_PATTERN = re.compile(r"^[a-z0-9\-]{1,64}$")

# Exact NPM releases this allowlist is verified against. Anything else fails closed:
# upstream changes have silently altered proxy-host PUT semantics before, so an
# unreviewed version must not be treated as compatible.
SUPPORTED_NPM_VERSIONS: tuple[str, ...] = ("2.15.1", "2.16.0", "2.17.1")


def _validate_setting_id(value) -> str:
    """Validate setting_id is a safe alphanumeric-dash string."""
    s = str(value)
    if not _SETTING_ID_PATTERN.match(s):
        raise ValueError(f"setting_id must match [a-z0-9-]{{1,64}}, got: {s!r}")
    return s


def _parse_row(model: type[BaseModel], row: object, what: str) -> BaseModel:
    """Parse one upstream row, failing closed without echoing its values.

    Pydantic's ``ValidationError`` text quotes the offending input value, and this layer
    forwards exception text to MCP callers. A closed message keeps upstream payload data
    out of error output for a malformed or drifted response.
    """
    try:
        return model(**row)
    except ValidationError:
        raise NPMNetworkError(f"{what} response did not match the expected schema") from None


def host_report_summary(raw: object) -> dict[str, int]:
    """Reduce ``/api/reports/hosts`` to its finite count contract.

    The upstream object is untyped, so only known non-negative integer counts are
    projected; unknown keys and any other value type are never passed through. A payload
    with no recognized count field is a contract failure, not an empty success. The server
    boundary re-applies this projection, so the finite contract does not depend on the
    client alone. Calling it on an already-projected dict is a no-op.
    """
    if not isinstance(raw, dict):
        raise NPMNetworkError("Host report response was not a JSON object")
    counts = {key: raw[key] for key in HOST_REPORT_COUNT_KEYS if key in raw}
    if not counts:
        raise NPMNetworkError(
            "Host report response did not include any of the expected count fields"
        )
    for key, value in counts.items():
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise NPMNetworkError(
                f"Host report field {key!r} was not a non-negative integer"
            )
    projected = HostReportSummary(**counts).model_dump()
    return {key: projected[key] for key in HOST_REPORT_COUNT_KEYS if key in counts}


class NPMClient:
    def __init__(self, config: NPMConfig):
        self.config = config
        self.base_url = config.url.rstrip("/") if config.url else ""
        self._token: str | None = None
        self._client = httpx.AsyncClient(timeout=30.0, follow_redirects=False)
        self._validate_config()

    def _validate_config(self):
        if not self.config.url:
            raise NPMConfigError("NPM_URL is required but not set")
        if not self.config.email:
            raise NPMConfigError("NPM_EMAIL is required but not set")
        if not self.config.password.get_secret_value():
            raise NPMConfigError("NPM_PASSWORD is required but not set")
        parsed = urlsplit(self.config.url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise NPMConfigError("NPM_URL must be an absolute http or https URL")
        if parsed.username is not None or parsed.password is not None:
            raise NPMConfigError("NPM_URL must not contain embedded credentials")

    @staticmethod
    def _observed_version(data: object) -> str:
        """Return the exact supported version, failing closed on drift.

        Only a dotted string or a complete integer object is accepted. The observed
        value is checked against the exact allowlist before it can be used to select
        write-validation rules.
        """
        if not isinstance(data, dict):
            raise NPMNetworkError(
                "Authenticated NPM API response did not include a version"
            )
        version = data.get("version")
        if version is None:
            nested = data.get("data")
            if isinstance(nested, dict):
                version = nested.get("version")
        if version is None:
            raise NPMNetworkError(
                "Authenticated NPM API response did not include a version"
            )
        if isinstance(version, dict):
            parts = []
            for key in ("major", "minor", "revision"):
                value = version.get(key)
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise NPMNetworkError(
                        "NPM API returned an incomplete version object"
                    )
                parts.append(str(value))
            observed = ".".join(parts)
        elif isinstance(version, str):
            observed = version
        else:
            raise NPMNetworkError("NPM API returned an unsupported version value")
        if observed not in SUPPORTED_NPM_VERSIONS:
            raise NPMNetworkError(
                f"Unsupported NPM version: authenticated API reported {observed}; "
                f"supported versions are {', '.join(SUPPORTED_NPM_VERSIONS)}"
            )
        return observed

    async def observe_authenticated_version(self) -> str:
        """Make a fresh authenticated ``GET /api/`` version observation.

        Writes call this immediately before deciding whether 2.17.1 rules apply. It is
        deliberately not cached and does not reuse a previous ``get_system_health``.
        """
        response = await self._request("GET", "/api/")
        return self._observed_version(response.json())

    async def get_system_health(self) -> dict:
        observed = await self.observe_authenticated_version()
        return {
            "status": "ok",
            "authenticated": True,
            "version": observed,
            "target_version": observed,
        }

    async def _get_token(self) -> str:
        if self._token:
            return self._token

        try:
            response = await self._client.post(
                f"{self.base_url}/api/tokens",
                json={
                    "identity": self.config.email,
                    "secret": self.config.password.get_secret_value(),
                },
            )
            response.raise_for_status()
            data = response.json()
            self._token = data["token"]
            return self._token
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 401:
                raise NPMAuthenticationError(
                    "Authentication failed: invalid NPM email or password"
                ) from e
            raise NPMNetworkError(f"HTTP error {e.response.status_code}") from e
        except httpx.ConnectError as e:
            raise NPMNetworkError("Cannot connect to NPM. Check NPM_URL and that NPM is running.") from e
        except httpx.TimeoutException as e:
            raise NPMNetworkError("Request to NPM timed out") from e
        except NPMClientError:
            raise
        except Exception as e:
            raise NPMNetworkError(f"Unexpected error: {type(e).__name__}") from e

    async def _request(
        self,
        method: str,
        path: str,
        retry_auth: bool = True,
        **kwargs,
    ) -> httpx.Response:
        try:
            token = await self._get_token()
            headers = kwargs.pop("headers", {})
            headers["Authorization"] = f"Bearer {token}"

            response = await self._client.request(
                method,
                f"{self.base_url}{path}",
                headers=headers,
                **kwargs,
            )

            # A mutation must never be replayed: a 401 does not prove the request was
            # not applied (a proxy or upstream could have processed it before failing),
            # and duplicate proxy-host writes are not idempotent. Only reads retry.
            if (
                response.status_code == 401
                and retry_auth
                and method.upper() in {"GET", "HEAD"}
            ):
                self._token = None
                return await self._request(method, path, retry_auth=False, **kwargs)

            response.raise_for_status()
            return response
        except NPMClientError:
            raise
        except httpx.HTTPStatusError as e:
            raise NPMNetworkError(
                f"HTTP {e.response.status_code} error on {method} {path}"
            ) from e
        except httpx.ConnectError as e:
            raise NPMNetworkError("Cannot connect to NPM. Check network connectivity.") from e
        except httpx.TimeoutException as e:
            raise NPMNetworkError("Request to NPM timed out") from e

    # Proxy hosts deliberately return the full parse model: `update_proxy_host` re-serializes
    # the current host for NPM's full-object PUT, so upstream's `meta` payload must survive
    # this layer. The server boundary projects it out of tool output and operation records.
    async def list_proxy_hosts(self) -> list[ProxyHost]:
        response = await self._request("GET", "/api/nginx/proxy-hosts")
        return [_parse_row(ProxyHost, row, "Proxy host") for row in response.json()]

    async def get_proxy_host(self, host_id: int) -> ProxyHost:
        host_id = _validate_int_id(host_id, "host_id")
        response = await self._request("GET", f"/api/nginx/proxy-hosts/{host_id}")
        return _parse_row(ProxyHost, response.json(), "Proxy host")

    async def create_proxy_host(self, host: ProxyHost) -> ProxyHost:
        response = await self._request(
            "POST",
            "/api/nginx/proxy-hosts",
            json=host.model_dump_for_put(exclude={"id", "created_on", "modified_on"}),
        )
        return _parse_row(ProxyHost, response.json(), "Proxy host")

    async def update_proxy_host(self, host_id: int, host: ProxyHost) -> ProxyHost:
        host_id = _validate_int_id(host_id, "host_id")
        response = await self._request(
            "PUT",
            f"/api/nginx/proxy-hosts/{host_id}",
            json=host.model_dump_for_put(
                exclude={"id", "created_on", "modified_on", "owner_user_id"}
            ),
        )
        return _parse_row(ProxyHost, response.json(), "Proxy host")

    async def delete_proxy_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("DELETE", f"/api/nginx/proxy-hosts/{host_id}")

    async def enable_proxy_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("POST", f"/api/nginx/proxy-hosts/{host_id}/enable")

    async def disable_proxy_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("POST", f"/api/nginx/proxy-hosts/{host_id}/disable")

    async def list_certificates(self) -> list[CertificateSummary]:
        """Certificate summaries only.

        ``Certificate.meta`` holds the chain, the private key and the DNS-challenge
        values upstream. The row is validated first, then projected, so the metadata
        payload never leaves this method. Every row and its order is preserved.
        """
        response = await self._request("GET", "/api/nginx/certificates")
        return [
            _parse_row(Certificate, row, "Certificate").safe_summary()
            for row in response.json()
        ]

    # Certificate creation and renewal are not part of the exposed tool allowlist, but they
    # return the same upstream object, so they project to the same summary to keep a future
    # allowlist change from reintroducing the metadata payload.
    async def request_certificate(self, cert: Certificate) -> CertificateSummary:
        response = await self._request(
            "POST",
            "/api/nginx/certificates",
            json=cert.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on"}),
        )
        return _parse_row(Certificate, response.json(), "Certificate").safe_summary()

    async def get_certificate(self, cert_id: int) -> CertificateSummary:
        cert_id = _validate_int_id(cert_id, "certificate_id")
        response = await self._request("GET", f"/api/nginx/certificates/{cert_id}")
        return _parse_row(Certificate, response.json(), "Certificate").safe_summary()

    async def delete_certificate(self, cert_id: int) -> None:
        cert_id = _validate_int_id(cert_id, "certificate_id")
        await self._request("DELETE", f"/api/nginx/certificates/{cert_id}")

    async def renew_certificate(self, cert_id: int) -> CertificateSummary:
        cert_id = _validate_int_id(cert_id, "certificate_id")
        response = await self._request("POST", f"/api/nginx/certificates/{cert_id}/renew")
        return _parse_row(Certificate, response.json(), "Certificate").safe_summary()

    async def list_dns_providers(self) -> list[dict]:
        response = await self._request("GET", "/api/nginx/certificates/dns-providers")
        return response.json()

    async def test_http_challenge(self, domains: list[str]) -> dict:
        response = await self._request(
            "POST", "/api/nginx/certificates/test-http", json={"domains": domains}
        )
        return response.json()

    async def list_access_lists(self) -> list[AccessList]:
        response = await self._request("GET", "/api/nginx/access-lists")
        return [AccessList(**al) for al in response.json()]

    async def create_access_list(self, access_list: AccessList) -> AccessList:
        response = await self._request(
            "POST",
            "/api/nginx/access-lists",
            json=access_list.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on"}),
        )
        return AccessList(**response.json())

    async def update_access_list(self, access_list_id: int, access_list: AccessList) -> AccessList:
        access_list_id = _validate_int_id(access_list_id, "access_list_id")
        response = await self._request(
            "PUT",
            f"/api/nginx/access-lists/{access_list_id}",
            json=access_list.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on"}),
        )
        return AccessList(**response.json())

    async def get_access_list(self, access_list_id: int) -> AccessList:
        access_list_id = _validate_int_id(access_list_id, "access_list_id")
        response = await self._request("GET", f"/api/nginx/access-lists/{access_list_id}")
        return AccessList(**response.json())

    async def delete_access_list(self, access_list_id: int) -> None:
        access_list_id = _validate_int_id(access_list_id, "access_list_id")
        await self._request("DELETE", f"/api/nginx/access-lists/{access_list_id}")

    async def list_redirection_hosts(self) -> list[RedirectionHost]:
        response = await self._request("GET", "/api/nginx/redirection-hosts")
        return [RedirectionHost(**h) for h in response.json()]

    async def get_redirection_host(self, host_id: int) -> RedirectionHost:
        host_id = _validate_int_id(host_id, "host_id")
        response = await self._request("GET", f"/api/nginx/redirection-hosts/{host_id}")
        return RedirectionHost(**response.json())

    async def create_redirection_host(self, host: RedirectionHost) -> RedirectionHost:
        response = await self._request(
            "POST", "/api/nginx/redirection-hosts",
            json=host.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on"}),
        )
        return RedirectionHost(**response.json())

    async def update_redirection_host(self, host_id: int, host: RedirectionHost) -> RedirectionHost:
        host_id = _validate_int_id(host_id, "host_id")
        response = await self._request(
            "PUT", f"/api/nginx/redirection-hosts/{host_id}",
            json=host.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on", "owner_user_id"}),
        )
        return RedirectionHost(**response.json())

    async def delete_redirection_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("DELETE", f"/api/nginx/redirection-hosts/{host_id}")

    async def enable_redirection_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("POST", f"/api/nginx/redirection-hosts/{host_id}/enable")

    async def disable_redirection_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("POST", f"/api/nginx/redirection-hosts/{host_id}/disable")

    async def list_streams(self) -> list[Stream]:
        response = await self._request("GET", "/api/nginx/streams")
        return [Stream(**s) for s in response.json()]

    async def get_stream(self, stream_id: int) -> Stream:
        stream_id = _validate_int_id(stream_id, "stream_id")
        response = await self._request("GET", f"/api/nginx/streams/{stream_id}")
        return Stream(**response.json())

    async def create_stream(self, stream: Stream) -> Stream:
        response = await self._request(
            "POST", "/api/nginx/streams",
            json=stream.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on"}),
        )
        return Stream(**response.json())

    async def update_stream(self, stream_id: int, stream: Stream) -> Stream:
        stream_id = _validate_int_id(stream_id, "stream_id")
        response = await self._request(
            "PUT", f"/api/nginx/streams/{stream_id}",
            json=stream.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on", "owner_user_id"}),
        )
        return Stream(**response.json())

    async def delete_stream(self, stream_id: int) -> None:
        stream_id = _validate_int_id(stream_id, "stream_id")
        await self._request("DELETE", f"/api/nginx/streams/{stream_id}")

    async def enable_stream(self, stream_id: int) -> None:
        stream_id = _validate_int_id(stream_id, "stream_id")
        await self._request("POST", f"/api/nginx/streams/{stream_id}/enable")

    async def disable_stream(self, stream_id: int) -> None:
        stream_id = _validate_int_id(stream_id, "stream_id")
        await self._request("POST", f"/api/nginx/streams/{stream_id}/disable")

    async def list_dead_hosts(self) -> list[DeadHost]:
        response = await self._request("GET", "/api/nginx/dead-hosts")
        return [DeadHost(**h) for h in response.json()]

    async def get_dead_host(self, host_id: int) -> DeadHost:
        host_id = _validate_int_id(host_id, "host_id")
        response = await self._request("GET", f"/api/nginx/dead-hosts/{host_id}")
        return DeadHost(**response.json())

    async def create_dead_host(self, host: DeadHost) -> DeadHost:
        response = await self._request(
            "POST", "/api/nginx/dead-hosts",
            json=host.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on"}),
        )
        return DeadHost(**response.json())

    async def update_dead_host(self, host_id: int, host: DeadHost) -> DeadHost:
        host_id = _validate_int_id(host_id, "host_id")
        response = await self._request(
            "PUT", f"/api/nginx/dead-hosts/{host_id}",
            json=host.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on", "owner_user_id"}),
        )
        return DeadHost(**response.json())

    async def delete_dead_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("DELETE", f"/api/nginx/dead-hosts/{host_id}")

    async def enable_dead_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("POST", f"/api/nginx/dead-hosts/{host_id}/enable")

    async def disable_dead_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("POST", f"/api/nginx/dead-hosts/{host_id}/disable")

    async def list_users(self) -> list[User]:
        response = await self._request("GET", "/api/users")
        return [User(**u) for u in response.json()]

    async def get_user(self, user_id: int) -> User:
        user_id = _validate_int_id(user_id, "user_id")
        response = await self._request("GET", f"/api/users/{user_id}")
        return User(**response.json())

    async def create_user(self, user: User) -> User:
        response = await self._request(
            "POST", "/api/users",
            json=user.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on"}),
        )
        return User(**response.json())

    async def update_user(self, user_id: int, user: User) -> User:
        user_id = _validate_int_id(user_id, "user_id")
        response = await self._request(
            "PUT", f"/api/users/{user_id}",
            json=user.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on"}),
        )
        return User(**response.json())

    async def delete_user(self, user_id: int) -> None:
        user_id = _validate_int_id(user_id, "user_id")
        await self._request("DELETE", f"/api/users/{user_id}")

    async def list_settings(self) -> list[Setting]:
        response = await self._request("GET", "/api/settings")
        return [Setting(**s) for s in response.json()]

    async def get_setting(self, setting_id: str) -> Setting:
        setting_id = _validate_setting_id(setting_id)
        response = await self._request("GET", f"/api/settings/{setting_id}")
        return Setting(**response.json())

    async def update_setting(self, setting_id: str, setting: Setting) -> Setting:
        setting_id = _validate_setting_id(setting_id)
        response = await self._request(
            "PUT", f"/api/settings/{setting_id}",
            json=setting.model_dump(exclude_none=True, exclude={"id"}),
        )
        return Setting(**response.json())

    async def list_audit_log(self) -> list[AuditLogSummary]:
        """Audit rows projected to their finite field contract.

        ``AuditLogEntry.meta`` is untyped upstream storage, so each row is validated and
        then projected; every row and its order is preserved.
        """
        response = await self._request("GET", "/api/audit-log")
        return [
            _parse_row(AuditLogEntry, row, "Audit log").safe_summary()
            for row in response.json()
        ]

    async def get_host_report(self) -> dict[str, int]:
        """Finite host counts; see :func:`host_report_summary`."""
        response = await self._request("GET", "/api/reports/hosts")
        return host_report_summary(response.json())

    async def close(self):
        await self._client.aclose()


def create_client_from_env() -> NPMClient:
    url = os.getenv("NPM_URL", "")
    allow_insecure = os.getenv("NPM_ALLOW_INSECURE_HTTP", "").strip().lower() in {
        "1", "true", "yes", "on"
    }
    if urlsplit(url).scheme == "http" and not allow_insecure:
        raise NPMConfigError(
            "Plain HTTP NPM_URL requires explicit NPM_ALLOW_INSECURE_HTTP=true"
        )
    config = NPMConfig(
        url=url,
        email=os.getenv("NPM_EMAIL", ""),
        password=os.getenv("NPM_PASSWORD", ""),
    )
    return NPMClient(config)
