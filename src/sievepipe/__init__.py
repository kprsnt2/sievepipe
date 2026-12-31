"""SievePipe v0.6 — A Two-Stage, Handle-Gated MCP Gateway (pure Python stdlib + jsonschema)."""

from __future__ import annotations

__version__ = "0.6.0"

from .cli import build_gateway_from_config, load_servers_config
from .gateway import GatewayConfig, SievePipeGateway
from .http_client import PinnedStreamableHttpClient
from .ifc import CapabilityToken, CompiledContract, SessionCanaryState
from .retrieval import BM25FConfig, BM25FIndex
from .stdio_client import StdioUpstreamClient
from .tools import TOOL_DEFINITIONS

__all__ = [
    "BM25FConfig",
    "BM25FIndex",
    "CapabilityToken",
    "CompiledContract",
    "GatewayConfig",
    "PinnedStreamableHttpClient",
    "SessionCanaryState",
    "SievePipeGateway",
    "StdioUpstreamClient",
    "TOOL_DEFINITIONS",
    "__version__",
    "build_gateway_from_config",
    "load_servers_config",
]
