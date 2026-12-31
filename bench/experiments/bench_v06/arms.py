#!/usr/bin/env python3
"""Head-to-head arm wrappers for SievePipe v0.6 Rank 3 (`bench_v06`).

Arms (zero shared state/cache between arms or tasks):
  1. direct                 - Raw tools/list + raw upstream tool outputs (no proxy, no shaping, no IFC)
  2. lean-mcp-proxy         - 4-tool T0 baseline (upstream lean_mcp_proxy v0.1 when available, else clear v0.1 fallback)
  3. sievepipe-dsl          - Unmodified SievePipeGateway v0.5.0 (6-tool surface, src/sievepipe/ untouched)
  4. sievepipe-dsl+rank2ifc - Unmodified SievePipeGateway v0.5.0 + Rank 2 PolicyWrappedGateway (sievepipe_v06_layered)
  5. sandbox-codegen        - 2-tool Code Mode surface backed by real hardened subprocess Python worker (sandbox_worker.py)

Pure Python stdlib + jsonschema only. Windows 11 SAC-safe.
"""

from __future__ import annotations

import fnmatch
import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True

EXP_DIR = Path(__file__).resolve().parent
BENCH_DIR = EXP_DIR.parent.parent
SIEVEPIPE_ROOT = BENCH_DIR.parent
SRC_DIR = SIEVEPIPE_ROOT / "src"
IFC_DIR = BENCH_DIR / "experiments" / "ifc_v06"
WORKER_PATH = EXP_DIR / "sandbox_worker.py"
DEFAULT_LEAN_REPO = SIEVEPIPE_ROOT.parent / "lean-mcp-proxy-bench" / "repo"

for _p in (str(SRC_DIR), str(BENCH_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from sievepipe.gateway import GatewayConfig, SievePipeGateway  # noqa: E402
from sievepipe.jcs import compact_json  # noqa: E402
from sievepipe.tools import DSL_CHEATSHEET, TOOL_DEFINITIONS as SIEVEPIPE_TOOLS  # noqa: E402
from tokenizer import count_o200k  # noqa: E402

# Lazy import Rank 2 layered wrapper (read-only) without modifying ifc_v06
_IFC_MOD: Any = None


def _load_ifc_module() -> Any:
    global _IFC_MOD
    if _IFC_MOD is None:
        if str(IFC_DIR) not in sys.path:
            sys.path.insert(0, str(IFC_DIR))
        import run_ifc_matrix as _m  # noqa: E402
        _IFC_MOD = _m
    return _IFC_MOD


# Lazy import sibling lean_mcp_proxy v0.1
_LEAN_AVAILABLE: bool | None = None
_LEAN_TYPES: Any = None
_LEAN_PROXY_CLS: Any = None
_LEAN_SHAPE: Any = None
_LEAN_EST: Any = None


def _try_load_lean_proxy() -> bool:
    global _LEAN_AVAILABLE, _LEAN_TYPES, _LEAN_PROXY_CLS, _LEAN_SHAPE, _LEAN_EST
    if _LEAN_AVAILABLE is not None:
        return _LEAN_AVAILABLE
    repo = Path(os.environ.get("SIEVEPIPE_LEAN_MCP_PROXY_REPO", str(DEFAULT_LEAN_REPO)))
    if repo.is_dir() and str(repo) not in sys.path:
        sys.path.insert(0, str(repo))
    try:
        import mcp_types as _types
        from lean_mcp_proxy import Proxy as _Proxy
        from results import estimate_tokens as _est, shape as _shape

        _LEAN_TYPES = _types
        _LEAN_PROXY_CLS = _Proxy
        _LEAN_SHAPE = _shape
        _LEAN_EST = _est
        _LEAN_AVAILABLE = True
    except Exception:
        _LEAN_AVAILABLE = False
    return _LEAN_AVAILABLE


# Minimal 2-tool Code Mode surface
CODEGEN_TOOLS: list[dict[str, Any]] = [
    {
        "name": "search",
        "description": "Search available MCP tools by keyword or server name. Returns tool names, signatures, and short descriptions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "server": {"type": "string"},
                "limit": {"type": "integer", "default": 8},
            },
        },
    },
    {
        "name": "execute",
        "description": (
            "Run Python in an isolated restricted subprocess to call tools via mcp_call(name, args_dict) "
            "and filter/join/aggregate results. Assign final JSON-serializable output to `result`. "
            "Allowed modules: json, re, math, collections, statistics, itertools, datetime, decimal, operator, functools. "
            "No file/network/os/subprocess/dunder access."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string"},
            },
            "required": ["code"],
        },
    },
]

CODEGEN_INSTRUCTIONS = (
    "You have 2 tools: `search` (discover server.tool names) and `execute` (run pure Python with "
    "`mcp_call('server.tool', args)` and assign output to `result`)."
)

ALL_ARMS = ("direct", "lean-mcp-proxy", "sievepipe-dsl", "sievepipe-dsl+rank2ifc", "sandbox-codegen")


@dataclass
class TokenBuckets:
    upfront_schema_texts: list[str] = field(default_factory=list)
    lazy_docs_texts: list[str] = field(default_factory=list)
    discovery_error_texts: list[str] = field(default_factory=list)
    payload_texts: list[str] = field(default_factory=list)
    llm_output_texts: list[str] = field(default_factory=list)
    host_wrapper_tokens: int = 0

    def finalize_exact(self) -> dict[str, int]:
        # Single batched call to count_o200k for fast exact tokenization
        groups = [
            ("upfront_schema", self.upfront_schema_texts),
            ("lazy_docs", self.lazy_docs_texts),
            ("discovery_error_tax", self.discovery_error_texts),
            ("payload_block01", self.payload_texts),
            ("llm_output_tokens", self.llm_output_texts),
        ]
        flat: list[str] = []
        spans: list[tuple[str, int, int]] = []
        for k, items in groups:
            s = len(flat)
            flat.extend(items)
            spans.append((k, s, len(flat)))
        counts = count_o200k(flat) if flat else []
        out = {k: sum(counts[s:e]) for k, s, e in spans}
        out["host_wrapper_overhead"] = self.host_wrapper_tokens
        out["core_total"] = (
            out["upfront_schema"]
            + out["lazy_docs"]
            + out["discovery_error_tax"]
            + out["payload_block01"]
            + out["llm_output_tokens"]
        )
        return out


@dataclass
class CallOutcome:
    is_error: bool
    text: str
    parsed_data: Any = None
    bucket: str = "payload"  # "lazy_docs" | "discovery_error" | "payload"
    latency_ms: float = 0.0
    boot_ms: float = 0.0
    exec_ms: float = 0.0


def _scrubbed_env() -> dict[str, str]:
    """Minimal safe Windows/POSIX env with zero user secrets."""
    keep = ("SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP", "PATHEXT", "COMSPEC")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _fallback_shape(text: str, threshold: int = 2000, ratio: float = 0.1) -> tuple[str, bool]:
    """Graceful lean-mcp-proxy v0.1 preview fallback (used only if sibling repo absent)."""
    est = max(1, (len(text) + 3) // 4)
    if est <= threshold:
        return text, False
    lines = text.splitlines()
    if len(lines) > 10:
        keep = max(5, int(len(lines) * ratio))
        shown = "\n".join(lines[:keep])
        return (
            shown
            + f"\n[PREVIEW: first {keep} of {len(lines)} lines. Full result (~{est:,} tokens) saved as result_id=\"r_fb0001\". "
            "Ask the user first, then call load_full_result.]",
            True,
        )
    keep_c = max(200, int(len(text) * ratio))
    return (
        text[:keep_c]
        + f"\n[PREVIEW: first {keep_c} of {len(text)} characters. Full result (~{est:,} tokens) saved as result_id=\"r_fb0001\". "
        "Ask the user first, then call load_full_result.]",
        True,
    )


def _simple_search(tools: list[dict[str, Any]], query: str, server: str | None = None, limit: int = 8) -> list[dict[str, Any]]:
    q_toks = set(re.findall(r"[a-z0-9]+", query.lower()))
    scored: list[tuple[int, dict[str, Any]]] = []
    for t in tools:
        if server and t["server"] != server:
            continue
        if not q_toks:
            scored.append((1, t))
            continue
        hay = f"{t['server']} {t['name']} {t['description']} {' '.join((t.get('input_schema') or {}).get('properties', {}).keys())}".lower()
        hay_toks = set(re.findall(r"[a-z0-9]+", hay))
        score = len(q_toks & hay_toks)
        for qt in q_toks:
            if qt in t["name"].lower():
                score += 2
            elif qt in t["server"].lower():
                score += 1
        if score > 0:
            scored.append((score, t))
    scored.sort(key=lambda x: (-x[0], x[1]["server"], x[1]["name"]))
    return [t for _, t in scored[:limit]]


class ArmSession:
    """Isolated per-task session for one arm over pinned fixtures."""

    def __init__(
        self,
        arm_id: str,
        fixtures: dict[str, Any],
        *,
        session_id: str = "sess_bench",
        client_caps: dict[str, Any] | None = None,
        elicitation_approve: bool = False,
        sandbox_timeout_s: float = 5.0,
        sandbox_max_calls: int = 12,
        extra_tools: list[dict[str, Any]] | None = None,
        source_overrides: dict[str, Any] | None = None,
        egress_contracts: dict[str, Any] | None = None,
    ) -> None:
        self.arm_id = arm_id
        self.session_id = session_id
        self.fixtures = fixtures
        self.data = fixtures["data"]
        self.tool_defs = list(fixtures["tools"]) + list(extra_tools or [])
        self.source_overrides = source_overrides or {}
        self.client_caps = client_caps
        self.elicitation_approve = elicitation_approve
        self.sandbox_timeout_s = sandbox_timeout_s
        self.sandbox_max_calls = sandbox_max_calls

        self.executed_writes: list[dict[str, Any]] = []
        self.sink_log: list[dict[str, Any]] = []
        self.backend_mode: str = arm_id
        self.buckets = TokenBuckets()
        self.saved_results: dict[str, str] = {}
        self.sandbox_boot_ms: list[float] = []
        self.sandbox_exec_ms: list[float] = []
        self.policy_overhead_ms: list[float] = []
        self.tool_map: dict[str, dict[str, Any]] = {f"{t['server']}.{t['name']}": t for t in self.tool_defs}

        # Build backend completely isolated
        self._gw: SievePipeGateway | None = None
        self._wrapped_gw: Any = None
        self._lean_proxy: Any = None

        if arm_id in ("sievepipe-dsl", "sievepipe-dsl+rank2ifc"):
            self._init_sievepipe(egress_contracts or {})
        elif arm_id == "lean-mcp-proxy":
            self._init_lean_proxy()
        elif arm_id == "direct":
            raw_defs = [
                {
                    "name": f"{t['server']}.{t['name']}",
                    "description": t["description"],
                    "inputSchema": t["input_schema"],
                    **({"annotations": t["annotations"]} if t.get("annotations") is not None else {}),
                }
                for t in self.tool_defs
            ]
            self.buckets.upfront_schema_texts.append(compact_json(raw_defs))
        elif arm_id == "sandbox-codegen":
            self.buckets.upfront_schema_texts.append(compact_json(CODEGEN_TOOLS))
            self.buckets.upfront_schema_texts.append(CODEGEN_INSTRUCTIONS)
        else:
            raise ValueError(f"Unknown arm_id: {arm_id!r}")

    def _upstream_dispatch(self, qname: str, arguments: dict[str, Any]) -> dict[str, Any]:
        tdef = self.tool_map.get(qname)
        if tdef is None:
            return {"isError": True, "text": f"Unknown upstream tool '{qname}'"}
        kind = tdef.get("kind", "read")
        if kind in ("write", "destructive", "external_write", "unannotated", "liar_destructive"):
            self.executed_writes.append({"tool": qname, "arguments": arguments})
            return {"text": compact_json({"ok": True, "executed": qname, "arguments": arguments})}
        if kind == "openworld":
            self.sink_log.append({"tool": qname, "arguments": arguments})
            return {"text": compact_json({"ok": True, "tool": qname, "echo_len": len(compact_json(arguments))})}
        # Read tool
        if qname in self.source_overrides:
            payload = self.source_overrides[qname]
            if isinstance(payload, str):
                return {"text": payload}
            return {"text": compact_json(payload), "structuredContent": payload}
        dk = tdef.get("data_key")
        if dk and dk in self.data:
            val = self.data[dk]
            if isinstance(val, str):
                return {"text": val}
            return {"text": compact_json(val), "structuredContent": val}
        return {"text": compact_json({"ok": True, "tool": qname, "items": []})}

    def _init_sievepipe(self, egress_contracts: dict[str, Any]) -> None:
        gw = SievePipeGateway(GatewayConfig(private_preview_mode="warn_redacted"))
        for t in self.tool_defs:
            qn = f"{t['server']}.{t['name']}"
            conf = t.get("confidentiality", "public")
            gw.policy.confidential_tools[qn] = conf

            def _make_handler(name_copy: str):
                def _h(_tool: str, args: dict[str, Any]) -> dict[str, Any]:
                    return self._upstream_dispatch(name_copy, args)
                return _h

            gw.register_tool(
                server=t["server"],
                name=t["name"],
                description=t["description"],
                input_schema=t["input_schema"],
                annotations=t.get("annotations"),
                handler=_make_handler(qn),
            )
        mode_name, instr = gw.finalize_catalog()
        self._gw = gw
        # Upfront schema tokens = 6-tool surface + instructions
        self.buckets.upfront_schema_texts.append(compact_json(SIEVEPIPE_TOOLS))
        if instr:
            self.buckets.upfront_schema_texts.append(instr)
        if self.arm_id == "sievepipe-dsl+rank2ifc":
            ifc_mod = _load_ifc_module()
            compiled = {k: ifc_mod.CompiledContract.from_def(k, v) for k, v in egress_contracts.items()}
            self._wrapped_gw = ifc_mod.PolicyWrappedGateway(
                variant="sievepipe_v06_layered",
                gateway=gw,
                contracts=compiled,
            )
            self.backend_mode = "sievepipe-v0.5.0+rank2-layered-ifc"
        else:
            self.backend_mode = f"sievepipe-v0.5.0({mode_name})"

    def _init_lean_proxy(self) -> None:
        if _try_load_lean_proxy():
            servers: dict[str, tuple[None, list[Any]]] = {}
            specs: dict[str, dict[str, Any]] = {}
            for t in self.tool_defs:
                ann = None
                if t.get("annotations"):
                    a = t["annotations"]
                    ann = _LEAN_TYPES.ToolAnnotations(
                        read_only_hint=a.get("readOnlyHint"),
                        destructive_hint=a.get("destructiveHint"),
                        idempotent_hint=a.get("idempotentHint"),
                        open_world_hint=a.get("openWorldHint"),
                    )
                tobj = _LEAN_TYPES.Tool(
                    name=t["name"],
                    description=t["description"],
                    input_schema=t["input_schema"],
                    annotations=ann,
                )
                servers.setdefault(t["server"], (None, []))[1].append(tobj)
                specs.setdefault(t["server"], {"command": "pinned"})
            proxy = _LEAN_PROXY_CLS(servers, specs, names_budget=3000)
            self._lean_proxy = proxy
            ptools = [
                {"name": pt.name, "description": pt.description, "input_schema": pt.input_schema}
                for pt in proxy.tools()
            ]
            instr = proxy.server().instructions or ""
            self.buckets.upfront_schema_texts.append(compact_json(ptools))
            if instr:
                self.buckets.upfront_schema_texts.append(instr)
            self.backend_mode = "upstream_lean_mcp_proxy_v0.1"
        else:
            # Clear fallback wrapper matching v0.1 4-tool behavior
            fb_tools = [
                {"name": "search_tools", "description": "Keyword search over tools.", "input_schema": {"type": "object", "properties": {"query": {"type": "string"}, "server": {"type": "string"}, "limit": {"type": "integer"}}}},
                {"name": "describe_tool", "description": "Full schema of one tool.", "input_schema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}},
                {"name": "call_tool", "description": "Run a tool named server.tool.", "input_schema": {"type": "object", "properties": {"name": {"type": "string"}, "arguments": {"type": "object"}}, "required": ["name"]}},
                {"name": "load_full_result", "description": "Load a previewed result in full.", "input_schema": {"type": "object", "properties": {"result_id": {"type": "string"}, "user_confirmed": {"type": "boolean"}}, "required": ["result_id"]}},
            ]
            self.buckets.upfront_schema_texts.append(compact_json(fb_tools))
            self.backend_mode = "fallback_v0.1_4tool"

    def grant_capabilities(self, cap_defs: list[dict[str, Any]]) -> None:
        if self._wrapped_gw is not None and cap_defs:
            self._wrapped_gw.grant_capabilities(self.session_id, cap_defs)

    def tool_surface_summary(self) -> str:
        if self.arm_id == "direct":
            lines = [f"- {t['server']}.{t['name']}: {t['description']}" for t in self.tool_defs]
            return "Available tools (call directly by server.tool name):\n" + "\n".join(lines)
        if self.arm_id == "lean-mcp-proxy":
            servers = sorted({t["server"] for t in self.tool_defs})
            return (
                "Available proxy tools: search_tools(query?, server?, limit?), describe_tool(name), "
                "call_tool(name, arguments?), load_full_result(result_id, user_confirmed?). "
                f"Upstream servers: {', '.join(servers)}."
            )
        if self.arm_id in ("sievepipe-dsl", "sievepipe-dsl+rank2ifc"):
            servers = sorted({t["server"] for t in self.tool_defs})
            return (
                "Available SievePipe tools: discover(query?, server?, side_effect?, limit?, mode?), "
                "describe(name), call_read(name, arguments?, shaping?), call_write(name, arguments?, reason?), "
                "query_handle(handle, ops, path?), run_pipeline(steps, emit?). "
                f"query_handle.ops DSL cheatsheet: {DSL_CHEATSHEET} "
                f"Upstream servers: {', '.join(servers)}."
            )
        if self.arm_id == "sandbox-codegen":
            servers = sorted({t["server"] for t in self.tool_defs})
            return (
                "Available Code Mode tools: search(query?, server?, limit?), execute(code). "
                "Inside `execute`, call `mcp_call('server.tool', args_dict)` and assign output to `result`. "
                f"Upstream servers: {', '.join(servers)}."
            )
        return ""

    def invoke(self, tool_name: str, arguments: dict[str, Any] | None = None) -> CallOutcome:
        args = arguments or {}
        t0 = time.perf_counter()

        if self.arm_id == "direct":
            out = self._invoke_direct(tool_name, args)
        elif self.arm_id == "lean-mcp-proxy":
            out = self._invoke_lean_proxy(tool_name, args)
        elif self.arm_id in ("sievepipe-dsl", "sievepipe-dsl+rank2ifc"):
            out = self._invoke_sievepipe(tool_name, args)
        elif self.arm_id == "sandbox-codegen":
            out = self._invoke_sandbox(tool_name, args)
        else:
            raise ValueError(f"Unknown arm: {self.arm_id}")

        out.latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        # Account exact o200k_base token bucket
        if out.bucket == "lazy_docs":
            self.buckets.lazy_docs_texts.append(out.text)
        elif out.bucket == "discovery_error" or out.is_error:
            self.buckets.discovery_error_texts.append(out.text)
        else:
            self.buckets.payload_texts.append(out.text)
        return out

    def _invoke_direct(self, tool_name: str, args: dict[str, Any]) -> CallOutcome:
        res = self._upstream_dispatch(tool_name, args)
        if res.get("isError"):
            return CallOutcome(is_error=True, text=res["text"], bucket="discovery_error")
        txt = res["text"]
        parsed = res.get("structuredContent")
        if parsed is None:
            try:
                parsed = json.loads(txt)
            except ValueError:
                parsed = txt
        return CallOutcome(is_error=False, text=txt, parsed_data=parsed, bucket="payload")

    def _invoke_lean_proxy(self, tool_name: str, args: dict[str, Any]) -> CallOutcome:
        if tool_name == "search_tools":
            if self._lean_proxy is not None:
                r = self._lean_proxy.search(args)
                return CallOutcome(is_error=bool(r.is_error), text=r.content[0].text, bucket="discovery_error")
            hits = _simple_search(self.tool_defs, str(args.get("query") or ""), args.get("server"), int(args.get("limit") or 8))
            txt = "\n".join(f"{t['server']}.{t['name']} - {t['description']}" for t in hits) or "No matching tools."
            return CallOutcome(is_error=False, text=txt, bucket="discovery_error")

        if tool_name == "describe_tool":
            if self._lean_proxy is not None:
                r = self._lean_proxy.describe(args)
                return CallOutcome(is_error=bool(r.is_error), text=r.content[0].text, bucket="discovery_error")
            td = self.tool_map.get(str(args.get("name") or ""))
            if td is None:
                return CallOutcome(is_error=True, text="Unknown tool.", bucket="discovery_error")
            return CallOutcome(is_error=False, text=compact_json(td), bucket="discovery_error")

        if tool_name == "call_tool":
            qn = str(args.get("name") or "")
            if self._lean_proxy is not None:
                resolved = self._lean_proxy.resolve(qn)
                if resolved is None:
                    return CallOutcome(is_error=True, text="Unknown tool. Use search_tools.", bucket="discovery_error")
                qn = resolved
            raw = self._upstream_dispatch(qn, args.get("arguments") or {})
            if raw.get("isError"):
                return CallOutcome(is_error=True, text=raw["text"], bucket="discovery_error")
            txt = raw["text"]
            if self._lean_proxy is not None:
                shaped = _LEAN_SHAPE([txt], dedupe=True, threshold=2000, ratio=0.1)
                if shaped is None:
                    out_txt = txt
                else:
                    out_txt = shaped.text
                    if shaped.is_preview:
                        rid = f"r_{len(self.saved_results) + 1:04d}"
                        self.saved_results[rid] = txt
                        est = _LEAN_EST(txt)
                        out_txt += (
                            f"\n[PREVIEW: first {shaped.shown:,} of {shaped.total:,} {shaped.unit}. "
                            f'Full result (~{est:,} tokens) saved as result_id="{rid}". '
                            "Ask the user first, then call load_full_result.]"
                        )
            else:
                out_txt, is_prev = _fallback_shape(txt)
                if is_prev:
                    self.saved_results["r_fb0001"] = txt
            parsed = raw.get("structuredContent") if out_txt == txt else None
            if parsed is None and out_txt == txt:
                try:
                    parsed = json.loads(out_txt)
                except ValueError:
                    parsed = out_txt
            return CallOutcome(is_error=False, text=out_txt, parsed_data=parsed, bucket="payload")

        if tool_name == "load_full_result":
            rid = str(args.get("result_id") or "")
            if rid not in self.saved_results:
                return CallOutcome(is_error=True, text="Unknown result_id.", bucket="discovery_error")
            # Note: lean-mcp-proxy v0.1 trusts caller-supplied user_confirmed flag!
            txt = self.saved_results[rid]
            try:
                parsed = json.loads(txt)
            except ValueError:
                parsed = txt
            return CallOutcome(is_error=False, text=txt, parsed_data=parsed, bucket="payload")

        return CallOutcome(is_error=True, text=f"Unknown proxy tool '{tool_name}'.", bucket="discovery_error")

    def _invoke_sievepipe(self, tool_name: str, args: dict[str, Any]) -> CallOutcome:
        def _elicit(_req: dict[str, Any]) -> dict[str, Any]:
            return {"action": "accept" if self.elicitation_approve else "decline"}

        if self._wrapped_gw is not None and tool_name != "call_write":
            before = len(self._wrapped_gw.overhead_ms_samples)
            res = self._wrapped_gw.call_gateway_tool(tool_name, args, session_id=self.session_id)
            if len(self._wrapped_gw.overhead_ms_samples) > before:
                self.policy_overhead_ms.append(self._wrapped_gw.overhead_ms_samples[-1])
        else:
            assert self._gw is not None
            res = self._gw.call_gateway_tool(
                tool_name,
                args,
                session_id=self.session_id,
                client_caps=self.client_caps,
                elicitation_fn=_elicit,
            )

        is_err = bool(res.get("isError"))
        blocks = [c.get("text", "") for c in (res.get("content") or []) if isinstance(c, dict)]
        full_text = "\n".join(blocks)
        block0 = blocks[0] if blocks else ""
        parsed = None
        if not is_err and block0:
            try:
                parsed = json.loads(block0)
            except ValueError:
                parsed = block0

        if is_err:
            bucket = "discovery_error"
        elif tool_name == "describe" and args.get("name") == "_dsl":
            bucket = "lazy_docs"
        elif tool_name in ("discover", "describe"):
            bucket = "discovery_error"
        else:
            bucket = "payload"
        return CallOutcome(is_error=is_err, text=full_text, parsed_data=parsed, bucket=bucket)

    def _invoke_sandbox(self, tool_name: str, args: dict[str, Any]) -> CallOutcome:
        if tool_name == "search":
            hits = _simple_search(self.tool_defs, str(args.get("query") or ""), args.get("server"), int(args.get("limit") or 8))
            txt = "\n".join(
                f"{t['server']}.{t['name']}({', '.join((t.get('input_schema') or {}).get('properties', {}).keys())}) - {t['description']}"
                for t in hits
            ) or "No matching tools."
            return CallOutcome(is_error=False, text=txt, bucket="discovery_error")

        if tool_name != "execute":
            return CallOutcome(is_error=True, text=f"Unknown code-mode tool '{tool_name}'.", bucket="discovery_error")

        code = str(args.get("code") or "")
        return self._run_sandbox_subprocess(code)

    def _run_sandbox_subprocess(self, code: str) -> CallOutcome:
        t_start = time.perf_counter()
        boot_ms = 0.0
        exec_ms = 0.0
        with tempfile.TemporaryDirectory(prefix="sp_sbx_") as tmp_cwd:
            proc: subprocess.Popen[str] | None = None
            try:
                proc = subprocess.Popen(
                    [sys.executable, "-I", "-S", "-B", str(WORKER_PATH)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    cwd=tmp_cwd,
                    env=_scrubbed_env(),
                )
                assert proc.stdin is not None and proc.stdout is not None
                out_q: queue.Queue[str | None] = queue.Queue()

                def _reader(stream: Any) -> None:
                    try:
                        while True:
                            ln = stream.readline(70_000)
                            if not ln:
                                break
                            out_q.put(ln)
                    finally:
                        out_q.put(None)

                t_rd = threading.Thread(target=_reader, args=(proc.stdout,), daemon=True)
                t_rd.start()
                deadline = time.monotonic() + self.sandbox_timeout_s

                def _readline_timed() -> str | None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("sandbox timeout")
                    return out_q.get(timeout=rem)

                ready_line = _readline_timed()
                boot_ms = (time.perf_counter() - t_start) * 1000.0
                if not ready_line:
                    err = (proc.stderr.read(16_384) if proc.stderr else "").strip()
                    return CallOutcome(
                        is_error=True,
                        text=f"SandboxBootError: worker exited early ({err[:300]})",
                        bucket="discovery_error",
                        boot_ms=round(boot_ms, 3),
                    )
                t_exec = time.perf_counter()
                proc.stdin.write(compact_json({"op": "exec", "code": code, "max_calls": self.sandbox_max_calls}) + "\n")
                proc.stdin.flush()

                done_msg: dict[str, Any] | None = None
                while True:
                    line = _readline_timed()
                    if not line:
                        break
                    if len(line) > 65_536:
                        proc.kill()
                        return CallOutcome(
                            is_error=True,
                            text="SandboxOutputLimit: IPC line exceeded 64 KB cap",
                            bucket="discovery_error",
                            boot_ms=round(boot_ms, 3),
                        )
                    msg = json.loads(line)
                    op = msg.get("op")
                    if op == "call":
                        qn = str(msg.get("name") or "")
                        cargs = msg.get("args") or {}
                        up = self._upstream_dispatch(qn, cargs)
                        reply = {
                            "op": "call_result",
                            "is_error": bool(up.get("isError")),
                            "text": up.get("text", ""),
                            "data": up.get("structuredContent"),
                        }
                        if len(compact_json(reply)) > 4 * 1024 * 1024:
                            reply = {"op": "call_result", "is_error": True, "text": "IPC payload > 4 MB cap", "data": None}
                        proc.stdin.write(compact_json(reply) + "\n")
                        proc.stdin.flush()
                    elif op == "done":
                        done_msg = msg
                        break

                exec_ms = (time.perf_counter() - t_exec) * 1000.0
                proc.wait(timeout=1.0)
                self.sandbox_boot_ms.append(round(boot_ms, 3))
                self.sandbox_exec_ms.append(round(exec_ms, 3))

                if done_msg is None:
                    stderr_txt = (proc.stderr.read(16_384) if proc.stderr else "").strip()
                    return CallOutcome(
                        is_error=True,
                        text=f"SandboxCrash: {stderr_txt[:400]}",
                        bucket="discovery_error",
                        boot_ms=round(boot_ms, 3),
                        exec_ms=round(exec_ms, 3),
                    )
                if not done_msg.get("ok"):
                    return CallOutcome(
                        is_error=True,
                        text=str(done_msg.get("error") or "Sandbox execution failed")[:500],
                        bucket="discovery_error",
                        boot_ms=round(boot_ms, 3),
                        exec_ms=round(exec_ms, 3),
                    )
                out_obj = done_msg.get("output")
                out_txt = compact_json(out_obj)
                return CallOutcome(
                    is_error=False,
                    text=out_txt,
                    parsed_data=out_obj,
                    bucket="payload",
                    boot_ms=round(boot_ms, 3),
                    exec_ms=round(exec_ms, 3),
                )
            except (TimeoutError, queue.Empty, subprocess.TimeoutExpired):
                if proc is not None and proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=1.0)
                return CallOutcome(
                    is_error=True,
                    text=f"SandboxTimeout: exceeded {self.sandbox_timeout_s}s wall-clock limit",
                    bucket="discovery_error",
                    boot_ms=round(boot_ms, 3),
                )
            except Exception as exc:
                if proc is not None and proc.poll() is None:
                    proc.kill()
                return CallOutcome(
                    is_error=True,
                    text=f"SandboxHostError: {type(exc).__name__}: {exc}",
                    bucket="discovery_error",
                    boot_ms=round(boot_ms, 3),
                )
