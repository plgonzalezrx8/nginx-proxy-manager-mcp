"""NPM API client with authentication handling."""

import os
import re
from urllib.parse import urlsplit

import httpx

from .models import (
    AccessList,
    AuditLogEntry,
    Certificate,
    DeadHost,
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


def _validate_setting_id(value) -> str:
    """Validate setting_id is a safe alphanumeric-dash string."""
    s = str(value)
    if not _SETTING_ID_PATTERN.match(s):
        raise ValueError(f"setting_id must match [a-z0-9-]{{1,64}}, got: {s!r}")
    return s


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

    async def get_system_health(self) -> dict:
        response = await self._request("GET", "/api/")
        data = response.json()
        version = data.get("version") or data.get("data", {}).get("version")
        if not version:
            raise NPMNetworkError("Authenticated NPM API response did not include a version")
        if isinstance(version, dict):
            try:
                observed = ".".join(str(version[key]) for key in ("major", "minor", "revision"))
            except KeyError as exc:
                raise NPMNetworkError("NPM API returned an incomplete version object") from exc
        else:
            observed = str(version)
        if observed != "2.15.1":
            raise NPMNetworkError(
                f"Expected NPM 2.15.1 but authenticated API reported {observed}"
            )
        return {
            "status": "ok",
            "authenticated": True,
            "version": observed,
            "target_version": "2.15.1",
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

            if response.status_code == 401 and retry_auth:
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

    async def list_proxy_hosts(self) -> list[ProxyHost]:
        response = await self._request("GET", "/api/nginx/proxy-hosts")
        return [ProxyHost(**host) for host in response.json()]

    async def get_proxy_host(self, host_id: int) -> ProxyHost:
        host_id = _validate_int_id(host_id, "host_id")
        response = await self._request("GET", f"/api/nginx/proxy-hosts/{host_id}")
        return ProxyHost(**response.json())

    async def create_proxy_host(self, host: ProxyHost) -> ProxyHost:
        response = await self._request(
            "POST",
            "/api/nginx/proxy-hosts",
            json=host.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on"}),
        )
        return ProxyHost(**response.json())

    async def update_proxy_host(self, host_id: int, host: ProxyHost) -> ProxyHost:
        host_id = _validate_int_id(host_id, "host_id")
        response = await self._request(
            "PUT",
            f"/api/nginx/proxy-hosts/{host_id}",
            json=host.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on", "owner_user_id"}),
        )
        return ProxyHost(**response.json())

    async def delete_proxy_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("DELETE", f"/api/nginx/proxy-hosts/{host_id}")

    async def enable_proxy_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("POST", f"/api/nginx/proxy-hosts/{host_id}/enable")

    async def disable_proxy_host(self, host_id: int) -> None:
        host_id = _validate_int_id(host_id, "host_id")
        await self._request("POST", f"/api/nginx/proxy-hosts/{host_id}/disable")

    async def list_certificates(self) -> list[Certificate]:
        response = await self._request("GET", "/api/nginx/certificates")
        return [Certificate(**cert) for cert in response.json()]

    async def request_certificate(self, cert: Certificate) -> Certificate:
        response = await self._request(
            "POST",
            "/api/nginx/certificates",
            json=cert.model_dump(exclude_none=True, exclude={"id", "created_on", "modified_on"}),
        )
        return Certificate(**response.json())

    async def get_certificate(self, cert_id: int) -> Certificate:
        cert_id = _validate_int_id(cert_id, "certificate_id")
        response = await self._request("GET", f"/api/nginx/certificates/{cert_id}")
        return Certificate(**response.json())

    async def delete_certificate(self, cert_id: int) -> None:
        cert_id = _validate_int_id(cert_id, "certificate_id")
        await self._request("DELETE", f"/api/nginx/certificates/{cert_id}")

    async def renew_certificate(self, cert_id: int) -> Certificate:
        cert_id = _validate_int_id(cert_id, "certificate_id")
        response = await self._request("POST", f"/api/nginx/certificates/{cert_id}/renew")
        return Certificate(**response.json())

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

    async def list_audit_log(self) -> list[AuditLogEntry]:
        response = await self._request("GET", "/api/audit-log")
        return [AuditLogEntry(**e) for e in response.json()]

    async def get_host_report(self) -> dict:
        response = await self._request("GET", "/api/reports/hosts")
        return response.json()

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
