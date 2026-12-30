"""Benchmark adapters for the frozen SievePipe Loop 3 evaluation harness."""

from __future__ import annotations

from typing import Any

from .base import (
    BenchmarkAdapter,
    CatalogEvalResult,
    PayloadResult,
    SecurityCaseResult,
    WorkflowResult,
)
from .code_mode_scripted import CodeModeScriptedAdapter
from .direct import DirectPassthroughAdapter

__all__ = [
    "BenchmarkAdapter",
    "CatalogEvalResult",
    "PayloadResult",
    "SecurityCaseResult",
    "WorkflowResult",
    "DirectPassthroughAdapter",
    "LeanMcpProxyAdapter",
    "CodeModeScriptedAdapter",
]


def __getattr__(name: str) -> Any:
    if name == "LeanMcpProxyAdapter":
        from .lean_mcp_proxy import LeanMcpProxyAdapter

        return LeanMcpProxyAdapter
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
