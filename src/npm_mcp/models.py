"""Data models for NPM entities."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class ProxyHostLocation(BaseModel):
    path: str = Field("/", max_length=1024)
    forward_scheme: Literal["http", "https"] = "http"
    forward_host: str = Field(..., max_length=255)
    forward_port: int = Field(..., ge=1, le=65535)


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


class NPMToken(BaseModel):
    token: str
    expires: str


class NPMConfig(BaseModel):
    url: str
    email: str
    password: SecretStr
