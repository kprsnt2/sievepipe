"""SievePipe v0.5 — A Two-Stage, Handle-Gated MCP Gateway (pure Python stdlib + jsonschema)."""

from __future__ import annotations

__version__ = "0.5.0"

from .cli import build_gateway_from_config, load_servers_config
from .gateway import GatewayConfig, SievePipeGateway
from .http_client import PinnedStreamableHttpClient
from .stdio_client import StdioUpstreamClient
from .tools import TOOL_DEFINITIONS

__all__ = [
    "GatewayConfig",
    "PinnedStreamableHttpClient",
    "SievePipeGateway",
    "StdioUpstreamClient",
    "TOOL_DEFINITIONS",
    "__version__",
    "build_gateway_from_config",
    "load_servers_config",
]
