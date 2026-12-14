"""Data models for NPM entities.

Two layers live here. The parse models below mirror what upstream returns and are what the
client round-trips internally. The ``*Summary`` models next to them are the boundary
contract: they are closed (``extra="forbid"``), immutable, and they drop upstream's
free-form ``meta`` payload, which can hold certificate chains, private keys, DNS-challenge
values and Let's Encrypt account fields. A projection is used instead of adding those field
names to the shared redactor, because the redactor also serves unrelated tools.
"""

import unicodedata
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, SecretStr, model_validator

# Exact NPM 2.17.1 write patterns, extracted from the anonymous
# ``GET /api/schema`` response whose SHA-256 is
# ``94143da2aad595c110c6c2fec672a067c07544b2662da7c457059f0bf7cd27d6``. They are
# ECMAScript patterns: ``\s`` and ``\p{Cc}`` are evaluated with JavaScript semantics by
# the helpers below, not with Python's ``re`` (whose whitespace and Unicode support differ).
NPM_2_17_1_WRITE_PATTERNS: dict[str, str] = {
    "domain_names_item": r'''^[^&| @!#%^();:/\\}{=+?<>,~`'"\s\p{Cc}]+$''',
    "forward_host": r'''^[^\s\p{Cc};{}"'#\\$/]+(?:/[^\s\p{Cc};{}"'#\\]*)?$''',
    "location_path": r'''^(?!(?:=|~\*?|\^~)$)(?:(?:=|~\*?|\^~) +)?(?:"(?:[^"\\\p{Cc}]|\\[^\p{Cc}])+"|(?:[^\s\p{Cc};{}"'#\\]|\\[^\s\p{Cc}])+)$''',
    "location_forward_path": r'''^[^\s\p{Cc};{}"'#\\]*$''',
}

# ECMAScript WhiteSpace + LineTerminator. Python's ``str.isspace`` differs (for
# example it excludes U+FEFF and includes U+001C..U+001F, which JavaScript does not).
_JS_WHITESPACE = frozenset(
    "\u0009\u000a\u000b\u000c\u000d\u0020\u00a0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000\ufeff"
)

_DOMAIN_FORBIDDEN = frozenset("&| @!#%^();:/\\}{=+?<>,~`'\"")
_FORWARD_HOST_FIRST_FORBIDDEN = frozenset(";{}\"'#\\$/")
_FORWARD_HOST_REST_FORBIDDEN = frozenset(";{}\"'#\\")
_FORWARD_PATH_FORBIDDEN = frozenset(";{}\"'#\\")
_UNQUOTED_PATH_FORBIDDEN = frozenset(";{}\"'#\\")

_LOCATION_WRITE_PROPERTIES = frozenset(
    {
        "id",
        "path",
        "forward_scheme",
        "forward_host",
        "forward_port",
        "forward_path",
        "advanced_config",
        "access_list_id",
    }
)


def _forbidden(character: str, extra: frozenset[str]) -> bool:
    return (
        character in _JS_WHITESPACE
        or unicodedata.category(character) == "Cc"
        or character in extra
    )


def _valid_domain_name(value: str) -> bool:
    return bool(value) and all(
        not _forbidden(character, _DOMAIN_FORBIDDEN) for character in value
    )


def _valid_forward_host(value: str) -> bool:
    first, separator, rest = value.partition("/")
    if not first or any(
        _forbidden(character, _FORWARD_HOST_FIRST_FORBIDDEN) for character in first
    ):
        return False
    return not separator or not any(
        _forbidden(character, _FORWARD_HOST_REST_FORBIDDEN) for character in rest
    )


def _valid_forward_path(value: str) -> bool:
    return all(
        not _forbidden(character, _FORWARD_PATH_FORBIDDEN) for character in value
    )


def _valid_quoted_path(value: str) -> bool:
    if len(value) < 3 or not value.endswith('"'):
        return False
    inner = value[1:-1]
    if not inner:
        return False
    index = 0
    while index < len(inner):
        character = inner[index]
        if character == "\\":
            index += 1
            if index >= len(inner) or unicodedata.category(inner[index]) == "Cc":
                return False
            index += 1
            continue
        if character == '"' or unicodedata.category(character) == "Cc":
            return False
        index += 1
    return True


def _valid_unquoted_path(value: str) -> bool:
    if not value:
        return False
    index = 0
    while index < len(value):
        character = value[index]
        if character == "\\":
            index += 1
            if index >= len(value):
                return False
            escaped = value[index]
            if escaped in _JS_WHITESPACE or unicodedata.category(escaped) == "Cc":
                return False
            index += 1
            continue
        if _forbidden(character, _UNQUOTED_PATH_FORBIDDEN):
            return False
        index += 1
    return True


def _valid_location_path(value: str) -> bool:
    # The negative lookahead rejects a modifier with no path.
    if not value or value in {"=", "~", "~*", "^~"}:
        return False
    for modifier in ("~*", "^~", "=", "~"):
        if value.startswith(modifier):
            remainder = value[len(modifier) :]
            if remainder.startswith(" "):
                value = remainder.lstrip(" ")
                break
    if not value:
        return False
    if value.startswith('"'):
        return _valid_quoted_path(value)
    return _valid_unquoted_path(value)


class ProxyHostLocation(BaseModel):
    model_config = ConfigDict(extra="ignore")

    path: str = Field("/", max_length=1024)
    forward_scheme: Literal["http", "https"] = "http"
    forward_host: str = Field(..., max_length=255)
    forward_port: int = Field(..., ge=1, le=65535)
    # Introduced by NPM 2.16.0 (components/proxy-host-object.json, inherited by the
    # proxy-host PUT body through a $ref). It is not MCP input, but it must survive a
    # full-object PUT so an MCP update cannot silently clear a location-level access list.
    access_list_id: int | None = Field(None, ge=0)
    # Internal round-trip fields. NPM 2.17.1 (and 2.16.0's write schema) accepts these,
    # but the adapter never exposes them: ``exclude=True`` keeps them out of every
    # model dump, tool output, operation record and log, while ``model_dump_for_put``
    # adds them back only when upstream actually returned them.
    id: int | None = Field(None, exclude=True, repr=False)
    forward_path: str | None = Field(None, exclude=True, repr=False)
    advanced_config: str | None = Field(None, exclude=True, repr=False)

    _present_fields: frozenset[str] = PrivateAttr(default=frozenset())
    _raw_source: dict | None = PrivateAttr(default=None)

    @model_validator(mode="wrap")
    @classmethod
    def _capture_source(cls, data, handler):
        instance = handler(data)
        if isinstance(data, dict):
            instance._present_fields = frozenset(
                key for key in ("id", "forward_path", "advanced_config") if key in data
            )
            instance._raw_source = dict(data)
        return instance

    def model_dump_for_put(self) -> dict:
        """Serialize for NPM's full-object PUT, preserving observed internal fields.

        Absent fields stay absent; present fields keep their exact value (including
        empty strings). This is the only dump that carries location internals.
        """
        data = self.model_dump(exclude_none=True)
        for key in ("id", "forward_path", "advanced_config"):
            if key in self._present_fields:
                data[key] = getattr(self, key)
        return data


def _validate_location_roundtrip(location: ProxyHostLocation, index: int) -> None:
    """Fail closed when a re-serialized location would not equal the upstream row.

    Unknown keys and type coercions would be silently dropped or rewritten by a full
    object PUT. Only NPM 2.17.1 calls this; older versions keep their prior behavior.
    """
    raw = location._raw_source
    if raw is None:
        return
    serialized = location.model_dump_for_put()
    if set(raw) - _LOCATION_WRITE_PROPERTIES:
        raise ValueError(
            f"locations[{index}] contains a field that cannot be preserved for NPM 2.17.1"
        )
    for key, value in raw.items():
        if key not in serialized:
            if value is not None:
                raise ValueError(
                    f"locations[{index}] cannot be preserved exactly for NPM 2.17.1"
                )
        elif serialized[key] != value or type(serialized[key]) is not type(value):
            raise ValueError(
                f"locations[{index}] cannot be preserved exactly for NPM 2.17.1"
            )
    if set(serialized) - set(raw):
        raise ValueError(
            f"locations[{index}] cannot be preserved exactly for NPM 2.17.1"
        )


def validate_proxy_host_write(
    host: "ProxyHost", version: str, *, source: "ProxyHost | None" = None
) -> None:
    """Apply the exact NPM 2.17.1 write patterns, or do nothing for older versions.

    ``source`` is the freshly parsed pre-change host on an update. Its locations keep
    the raw upstream row, so the round-trip check sees values the merged model may
    already have normalized. Error text names only the field, never its value.
    """
    if version != "2.17.1":
        return
    for index, domain in enumerate(host.domain_names):
        if not _valid_domain_name(domain):
            raise ValueError(f"domain_names[{index}] is not valid for NPM 2.17.1")
    if not _valid_forward_host(host.forward_host):
        raise ValueError("forward_host is not valid for NPM 2.17.1")
    origin = source if source is not None else host
    for index, location in enumerate(origin.locations):
        _validate_location_roundtrip(location, index)
    if source is not None:
        if len(origin.locations) != len(host.locations):
            raise ValueError("locations cannot be preserved exactly for NPM 2.17.1")
        for index, (before, after) in enumerate(zip(origin.locations, host.locations)):
            if before.model_dump_for_put() != after.model_dump_for_put():
                raise ValueError(
                    f"locations[{index}] cannot be preserved exactly for NPM 2.17.1"
                )
    for index, location in enumerate(host.locations):
        if not _valid_location_path(location.path):
            raise ValueError(f"locations[{index}].path is not valid for NPM 2.17.1")
        if not _valid_forward_host(location.forward_host):
            raise ValueError(
                f"locations[{index}].forward_host is not valid for NPM 2.17.1"
            )
        if "forward_path" in location._present_fields:
            if not isinstance(location.forward_path, str) or not _valid_forward_path(
                location.forward_path
            ):
                raise ValueError(
                    f"locations[{index}].forward_path is not valid for NPM 2.17.1"
                )


class ProxyHost(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int | None = None
    created_on: str | None = None
    modified_on: str | None = None
    owner_user_id: int | None = None
    domain_names: list[str] = Field(..., max_length=100)
    forward_scheme: Literal["http", "https"] = "http"
    forward_host: str = Field(..., max_length=255)
    forward_port: int = Field(..., ge=1, le=65535)
    access_list_id: int | None = None
    certificate_id: int | None = None
    ssl_forced: bool = False
    caching_enabled: bool = False
    block_exploits: bool = True
    advanced_config: str = Field("", max_length=16384)
    meta: dict = Field(default_factory=dict)
    allow_websocket_upgrade: bool = False
    http2_support: bool = False
    hsts_enabled: bool = False
    hsts_subdomains: bool = False
    trust_forwarded_proto: bool = False
    enabled: bool = True
    locations: list[ProxyHostLocation] = Field(default_factory=list)

    def safe_summary(self) -> "ProxyHostSummary":
        """Project to the boundary contract before anything is serialized."""
        return ProxyHostSummary(**self.model_dump(exclude={"meta"}))

    def model_dump_for_put(self, exclude: set[str] | None = None) -> dict:
        """Serialize the full object for NPM, including internal location fields."""
        data = self.model_dump(exclude_none=True, exclude=exclude or set())
        data["locations"] = [
            location.model_dump_for_put() for location in self.locations
        ]
        return data


class ProxyHostSummary(ProxyHost):
    """Proxy-host readback and rollback evidence without the ``meta`` payload.

    Inherited from :class:`ProxyHost` so a reviewed field change cannot silently disappear
    from the boundary view, but ``meta`` is excluded from every dump, which keeps
    free-form upstream metadata out of tool output and operation records alike.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    meta: dict = Field(default_factory=dict, exclude=True, repr=False)


class Certificate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int | None = None
    created_on: str | None = None
    modified_on: str | None = None
    provider: Literal["letsencrypt", "other"] = "letsencrypt"
    nice_name: str = Field(..., max_length=255)
    domain_names: list[str] = Field(..., max_length=100)
    expires_on: str | None = None
    meta: dict = Field(default_factory=dict)

    def safe_summary(self) -> "CertificateSummary":
        """Project to the boundary contract: ``meta`` never leaves the client."""
        return CertificateSummary(**self.model_dump(exclude={"meta"}))


class CertificateSummary(Certificate):
    """Allowlisted certificate view: identity, domains and timestamps only.

    NPM keeps ``certificate``, ``intermediate_certificate``, ``certificate_key``,
    ``dns_challenge``, ``letsencrypt_agree`` and ``letsencrypt_email`` under
    ``Certificate.meta``. A denylist cannot keep up with upstream key names
    (``certificate_key`` does not match a password/secret/token redactor), so the payload
    is dropped by omitting the field instead of redacting parts of it.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    meta: dict = Field(default_factory=dict, exclude=True, repr=False)


class AccessList(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int | None = None
    created_on: str | None = None
    modified_on: str | None = None
    name: str = Field(..., max_length=255)
    satisfy_any: bool = False
    pass_auth: bool = True
    meta: dict = Field(default_factory=dict)
    items: list[dict] = Field(default_factory=list)


class RedirectionHost(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int | None = None
    created_on: str | None = None
    modified_on: str | None = None
    owner_user_id: int | None = None
    domain_names: list[str] = Field(..., max_length=100)
    forward_scheme: Literal["auto", "http", "https"] = "auto"
    forward_http_code: int = Field(302, ge=300, le=308)
    forward_domain_name: str = Field(..., max_length=255)
    preserve_path: bool = False
    certificate_id: int | None = None
    ssl_forced: bool = False
    hsts_enabled: bool = False
    hsts_subdomains: bool = False
    http2_support: bool = False
    block_exploits: bool = True
    advanced_config: str = Field("", max_length=16384)
    meta: dict = Field(default_factory=dict)
    enabled: bool = True


class Stream(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int | None = None
    created_on: str | None = None
    modified_on: str | None = None
    owner_user_id: int | None = None
    incoming_port: int = Field(..., ge=1, le=65535)
    forwarding_host: str = Field(..., max_length=255)
    forwarding_port: int = Field(..., ge=1, le=65535)
    tcp_forwarding: bool = True
    udp_forwarding: bool = False
    certificate_id: int | None = None
    meta: dict = Field(default_factory=dict)
    enabled: bool = True


class DeadHost(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int | None = None
    created_on: str | None = None
    modified_on: str | None = None
    owner_user_id: int | None = None
    domain_names: list[str] = Field(..., max_length=100)
    certificate_id: int | None = None
    ssl_forced: bool = False
    hsts_enabled: bool = False
    hsts_subdomains: bool = False
    http2_support: bool = False
    advanced_config: str = Field("", max_length=16384)
    meta: dict = Field(default_factory=dict)
    enabled: bool = True


class User(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int | None = None
    created_on: str | None = None
    modified_on: str | None = None
    name: str = Field(..., max_length=255)
    nickname: str = Field("", max_length=255)
    email: str = Field(..., max_length=255)
    avatar: str = ""
    roles: list[str] = Field(default_factory=list)
    is_disabled: bool = False


class Setting(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    name: str | None = None
    description: str | None = None
    value: str = ""
    meta: dict = Field(default_factory=dict)


class AuditLogEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int | None = None
    created_on: str | None = None
    modified_on: str | None = None
    user_id: int | None = None
    object_type: str | None = None
    object_id: int | None = None
    action: str | None = None
    meta: dict = Field(default_factory=dict)

    def safe_summary(self) -> "AuditLogSummary":
        """Project to the boundary contract: ``meta`` never leaves the client."""
        return AuditLogSummary(**self.model_dump(exclude={"meta"}))


class AuditLogSummary(AuditLogEntry):
    """Finite audit row: identifiers, object reference, action and timestamps only.

    ``AuditLogEntry.meta`` is untyped upstream storage. It is not part of this contract, so
    a row is projected field by field while every row and its order is preserved.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    meta: dict = Field(default_factory=dict, exclude=True, repr=False)


# ``GET /api/reports/hosts`` is an untyped object upstream. Only these count fields are
# part of the boundary contract; anything else in the payload is dropped, and a payload
# with none of them is a contract failure rather than a passthrough.
HOST_REPORT_COUNT_KEYS: tuple[str, ...] = ("proxy", "redirection", "stream", "dead")


class HostReportSummary(BaseModel):
    """Finite host report: non-negative integer counts and nothing else."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    proxy: int = Field(0, ge=0)
    redirection: int = Field(0, ge=0)
    stream: int = Field(0, ge=0)
    dead: int = Field(0, ge=0)


class NPMToken(BaseModel):
    token: str
    expires: str


class NPMConfig(BaseModel):
    url: str
    email: str
    password: SecretStr
