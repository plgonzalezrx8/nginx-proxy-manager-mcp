"""Nginx Proxy Manager MCP Server."""

from .client import (
    NPMAuthenticationError,
    NPMClient,
    NPMClientError,
    NPMConfigError,
    NPMNetworkError,
    create_client_from_env,
)
from .models import AccessList, Certificate, NPMConfig, ProxyHost

__version__ = "2.17.1+blueforce.1"

__all__ = [
    "NPMClient",
    "NPMClientError",
    "NPMConfigError",
    "NPMAuthenticationError",
    "NPMNetworkError",
    "create_client_from_env",
    "ProxyHost",
    "Certificate",
    "AccessList",
    "NPMConfig",
]
