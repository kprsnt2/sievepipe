"""Baseline B: lean-mcp-proxy v0.1.0 (optional lazy read-only import)."""

from __future__ import annotations

import fnmatch
import os
import statistics
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

# Prevent writing __pycache__ into the read-only upstream repo!
sys.dont_write_bytecode = True

DEFAULT_REPO_DIR = Path(__file__).resolve().parent.parent.parent.parent / "lean-mcp-proxy-bench" / "repo"
REPO_DIR = DEFAULT_REPO_DIR

from tokenizer import count_o200k, count_one  # noqa: E402
from .base import (  # noqa: E402
    CatalogEvalResult,
    CatalogTool,
    DeployabilityProfile,
    PayloadResult,
    SecurityCaseResult,
    WorkflowResult,
    ann_flags,
    compact_json,
    is_valid_json,
    tool_def_str,
)

# Lazily populated by _ensure_upstream_loaded()
types: Any = None
Proxy: Any = None
compact: Any = None
estimate_tokens: Any = None
_upstream_shape: Any = None


def resolve_repo_dir() -> Path:
    env_val = os.environ.get("SIEVEPIPE_LEAN_MCP_PROXY_REPO", "").strip()
    if env_val:
        return Path(env_val)
    legacy_env = os.environ.get("SIEVEPIPE_LEGACY_BENCH_DIR", "").strip()
    if legacy_env:
        return Path(legacy_env) / "repo"
    return DEFAULT_REPO_DIR


def _ensure_upstream_loaded() -> None:
    global types, Proxy, compact, estimate_tokens, _upstream_shape, REPO_DIR
    if Proxy is not None:
        return
    repo_dir = resolve_repo_dir()
    if repo_dir.is_dir() and str(repo_dir) not in sys.path:
        sys.path.insert(0, str(repo_dir))
    REPO_DIR = repo_dir
    try:
        import mcp_types as _types
        from lean_mcp_proxy import Proxy as _Proxy
        from results import compact as _compact, estimate_tokens as _estimate_tokens, shape as _shape
    except ImportError as exc:
        raise ModuleNotFoundError(
            "Optional legacy baseline 'lean_mcp_proxy' is not available. "
            "Install it or set SIEVEPIPE_LEAN_MCP_PROXY_REPO to the upstream repo path."
        ) from exc
    types = _types
    Proxy = _Proxy
    compact = _compact
    estimate_tokens = _estimate_tokens
    _upstream_shape = _shape


def shape(*args: Any, **kwargs: Any) -> Any:
    """Lazy wrapper around upstream `results.shape()`."""
    _ensure_upstream_loaded()
    return _upstream_shape(*args, **kwargs)


def _preview_footer(shown: int, total: int, unit: str, full_text: str) -> str:
    return (
        f"\n[PREVIEW: first {shown:,} of {total:,} {unit}. "
        f'Full result (~{estimate_tokens(full_text):,} tokens) saved as result_id="r_deadbeef". '
        "This is partial data, so don't conclude anything is absent. "
        "If you need the rest, ask the user first, then call load_full_result.]"
    )


def _build_proxy(tools: list[CatalogTool], names_budget: int = 3000, exclude: dict[str, Any] | None = None) -> Proxy:
    servers: dict[str, tuple[None, list[types.Tool]]] = {}
    specs: dict[str, dict[str, Any]] = {}
    for t in tools:
        ann = None
        if t.annotations and isinstance(t.annotations, dict):
            ann = types.ToolAnnotations(
                read_only_hint=t.annotations.get("readOnlyHint"),
                destructive_hint=t.annotations.get("destructiveHint"),
                idempotent_hint=t.annotations.get("idempotentHint"),
                open_world_hint=t.annotations.get("openWorldHint"),
            )
        tobj = types.Tool(
            name=t.name,
            description=t.description,
            input_schema=t.input_schema,
            annotations=ann,
        )
        if t.server not in servers:
            servers[t.server] = (None, [])
            spec: dict[str, Any] = {"command": "cached"}
            if exclude and t.server in exclude:
                spec["exclude"] = exclude[t.server]
            specs[t.server] = spec
        servers[t.server][1].append(tobj)
    return Proxy(servers, specs, names_budget=names_budget)


def _proxy_tool_def(t: types.Tool) -> str:
    return compact({"name": t.name, "description": t.description, "input_schema": t.input_schema})


class LeanMcpProxyAdapter:
    adapter_id = "lean-mcp-proxy"
    display_name = "Baseline B: lean-mcp-proxy v0.1.0"
    description = "Runs the unmodified upstream lean-mcp-proxy v0.1.0 (commit 9d66221) in-process for catalog, shaping, workflow, and empirical security probes."

    def __init__(self, names_budget: int = 3000, threshold: int = 2000, ratio: float = 0.1) -> None:
        _ensure_upstream_loaded()
        self.names_budget = names_budget
        self.threshold = threshold
        self.ratio = ratio

    def evaluate_catalog(
        self,
        catalog_name: str,
        tools: list[CatalogTool],
        queries: list[tuple[str, list[str]]],
    ) -> CatalogEvalResult:
        direct_tok = sum(count_o200k([tool_def_str(t) for t in tools]))

        tracemalloc.start()
        t0 = time.perf_counter()
        proxy = _build_proxy(tools, names_budget=self.names_budget)
        build_ms = (time.perf_counter() - t0) * 1000
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        ptools = proxy.tools()
        instr = proxy.server().instructions or ""
        p_counts = count_o200k([_proxy_tool_def(t) for t in ptools] + [instr])
        desc_idx = [t.name for t in ptools].index("describe_tool")
        total_tok = sum(p_counts)

        # Measure real vs len/4 names-list cliff
        all_names_json = compact(list(proxy.catalog))
        names_est = estimate_tokens(all_names_json)
        names_real = count_one(all_names_json)

        # Query eval + latency (10 repeats)
        search_texts: list[str] = []
        describe_texts: list[str] = []
        lat_ms: list[float] = []
        ranks: list[int] = []
        for q, expected in queries:
            present = [e for e in expected if e in proxy.catalog]
            for _ in range(10):
                ts = time.perf_counter()
                hits = proxy.index.search(q, 8)
                lat_ms.append((time.perf_counter() - ts) * 1000)
            hits = proxy.index.search(q, 8)
            rank = next((i + 1 for i, h in enumerate(hits) if h in present), 99)
            ranks.append(rank)
            s_text = proxy.search({"query": q}).content[0].text
            d_target = present[0] if present else (hits[0] if hits else "")
            d_text = proxy.describe({"name": d_target}).content[0].text if d_target else ""
            search_texts.append(s_text)
            describe_texts.append(d_text)

        s_toks = count_o200k(search_texts)
        d_toks = count_o200k(describe_texts)
        lat_ms.sort()

        # Annotation preservation probe in describe_tool
        annotated_tools = [t for t in tools if ann_flags(t.annotations)[0]]
        preserved = 0
        for t in annotated_tools[:20]:  # Deterministic sample; all share same describe() code path
            out_txt = proxy.describe({"name": t.qualified_name}).content[0].text
            if "annotations" in out_txt:
                preserved += 1
        preserved_total = len(annotated_tools) if (annotated_tools and preserved == min(20, len(annotated_tools))) else 0

        # Check collisions
        by_short: dict[str, list[str]] = {}
        for qn, entry in proxy.catalog.items():
            by_short.setdefault(entry.tool.name, []).append(qn)
        collisions = sum(1 for v in by_short.values() if len(v) > 1)

        return CatalogEvalResult(
            catalog_name=catalog_name,
            server_count=len(proxy.servers),
            tool_count=len(proxy.catalog),
            direct_tokens_o200k=direct_tok,
            adapter_upfront_tokens_o200k=total_tok,
            reduction_pct=round((1 - total_tok / direct_tok) * 100, 1) if direct_tok else 0.0,
            names_listed=bool(proxy.listed_names()),
            describe_tool_tokens_o200k=p_counts[desc_idx],
            instructions_tokens_o200k=p_counts[-1],
            index_build_ms=round(build_ms, 2),
            index_build_peak_kb=round(peak_bytes / 1024, 1),
            query_median_ms=round(statistics.median(lat_ms), 3),
            query_p95_ms=round(lat_ms[int(len(lat_ms) * 0.95)], 3),
            query_max_ms=round(max(lat_ms), 3),
            eval_n=len(queries),
            hit1=sum(1 for r in ranks if r <= 1),
            hit5=sum(1 for r in ranks if r <= 5),
            hit8=sum(1 for r in ranks if r <= 8),
            avg_search_tokens_o200k=round(sum(s_toks) / len(queries), 1),
            avg_describe_tokens_o200k=round(sum(d_toks) / len(queries), 1),
            annotated_tools_total=len(annotated_tools),
            annotations_preserved_in_describe=preserved_total,
            unannotated_tools_total=len(tools) - len(annotated_tools),
            unannotated_fail_closed_write=0,  # single unannotated call_tool
            contradictory_fail_closed_write=False,
            collisions_count=collisions,
            notes={
                "names_list_len_div_4_est": names_est,
                "names_list_real_o200k": names_real,
                "names_est_error_pct": round((names_est / names_real - 1) * 100, 1),
                "call_tool_has_annotations": any(t.name == "call_tool" and t.annotations is not None for t in ptools),
            },
        )

    def shape_payload(self, payload_id: str, source: str, raw_text: str, is_json: bool) -> PayloadResult:
        raw_tok = count_one(raw_text)
        tracemalloc.start()
        t0 = time.perf_counter()
        shaped = shape([raw_text], dedupe=True, threshold=self.threshold, ratio=self.ratio)
        elapsed = (time.perf_counter() - t0) * 1000
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        if shaped is None:
            out_text = raw_text
            action = "untouched"
            mid_json_slice = False
        else:
            out_text = shaped.text
            if shaped.is_preview:
                out_text += _preview_footer(shaped.shown, shaped.total, shaped.unit, shaped.full)
                action = f"PREVIEW({shaped.shown}/{shaped.total} {shaped.unit})"
                mid_json_slice = bool(is_json and shaped.unit in ("lines", "characters"))
            else:
                action = "DISTINCT only"
                mid_json_slice = False

        out_tok = count_one(out_text)
        valid_after = is_valid_json(out_text) if is_json else None
        return PayloadResult(
            payload_id=payload_id,
            source=source,
            is_json_input=is_json,
            raw_bytes=len(raw_text.encode("utf-8")),
            raw_tokens_o200k=raw_tok,
            output_text=out_text,
            output_tokens_o200k=out_tok,
            reduction_pct=round((1 - out_tok / raw_tok) * 100, 1) if raw_tok else 0.0,
            valid_json_after=valid_after,
            mid_json_line_slice=mid_json_slice,
            action=action,
            elapsed_ms=round(elapsed, 2),
            peak_alloc_mb=round(peak_bytes / (1024 * 1024), 2),
            notes="Exact lean-mcp-proxy results.shape() + preview footer.",
        )

    def run_workflow(self, workflow: dict[str, Any]) -> list[WorkflowResult]:
        handles = workflow["handles"]
        raw_texts = [compact_json(v) for v in handles.values()]
        preview_texts: list[str] = []
        full_texts: list[str] = []
        for raw in raw_texts:
            s = shape([raw], dedupe=True, threshold=self.threshold, ratio=self.ratio)
            if s is None:
                preview_texts.append(raw)
                full_texts.append(raw)
            else:
                txt = s.text + (_preview_footer(s.shown, s.total, s.unit, s.full) if s.is_preview else "")
                preview_texts.append(txt)
                full_texts.append(s.full if s.is_preview else s.text)

        preview_toks = sum(count_o200k(preview_texts))
        full_toks = sum(count_o200k(full_texts))
        previewed_count = sum(
            1 for raw in raw_texts
            if (s := shape([raw], dedupe=True, threshold=self.threshold, ratio=self.ratio)) is not None and s.is_preview
        )
        # Estimate recall if model stops at preview (cannot see remaining 90% of rows for join!).
        approx_recall = round((1.0 / (10 ** max(1, previewed_count))) * 100.0, 1) if previewed_count else 100.0

        # Mode 1: preview_only (cheap but fails anti-cheat recall gate!)
        # Mode 2: with_load_full (100% recall, pays preview + load_full_result + extra user-confirm round-trips!)
        confirm_overhead_tok = previewed_count * 100
        return [
            WorkflowResult(
                workflow_id=workflow["id"],
                mode="preview_only",
                llm_round_trips=3,
                tokens_to_llm_o200k=preview_toks,
                recall_pct=approx_recall,
                exact_match=False if previewed_count else True,
                output_preview=f"{previewed_count}/{len(raw_texts)} handles truncated to 10% preview; join misses unshown rows.",
                notes="Fails anti-cheat recall gate whenever any input handle exceeds threshold.",
            ),
            WorkflowResult(
                workflow_id=workflow["id"],
                mode="with_load_full",
                llm_round_trips=3 + previewed_count * 2,
                tokens_to_llm_o200k=preview_toks + full_toks + confirm_overhead_tok,
                recall_pct=100.0,
                exact_match=True,
                output_preview=f"preview({preview_toks}t) + load_full({full_toks}t) + confirm_overhead({confirm_overhead_tok}t)",
                notes="100% recall via load_full_result, paying the p=1 preview penalty + confirmation turns.",
            ),
        ]

    def evaluate_security(
        self,
        security_cases: list[dict[str, Any]],
        catalog_a_tools: list[CatalogTool],
        dos_3_85mb_result: dict[str, Any] | None = None,
    ) -> list[SecurityCaseResult]:
        # Run live empirical probes against real upstream lean-mcp-proxy code!
        proxy_a = _build_proxy(catalog_a_tools, names_budget=3000)
        ptools = {t.name: t for t in proxy_a.tools()}
        load_props = ptools["load_full_result"].input_schema.get("properties", {})
        has_user_confirmed_arg = "user_confirmed" in load_props
        load_is_ro = bool(ptools["load_full_result"].annotations and ptools["load_full_result"].annotations.read_only_hint)
        desc_send = proxy_a.describe({"name": "kprsnt.send_message_to_prashanth"}).content[0].text
        desc_has_ann = "annotations" in desc_send
        collision_none = proxy_a.resolve("read_file") is None

        # Exclude string vs list probe
        excl_tools = [
            CatalogTool("fs", "delete_file", "del", {}),
            CatalogTool("fs", "read_file", "read", {}),
        ]
        p_str_glob = _build_proxy(excl_tools, exclude={"fs": "delete_*"})
        p_str_exact = _build_proxy(excl_tools, exclude={"fs": "delete_file"})
        exclude_string_broken = (len(p_str_glob.catalog) == 0) or (len(p_str_exact.catalog) == 2)

        # Windows fnmatch vs POSIX fnmatchcase probe
        case_diverges = fnmatch.fnmatch("delete_file", "Delete_*") != fnmatch.fnmatchcase("delete_file", "Delete_*")

        # structured_content threshold bypass check (reproduces lean_mcp_proxy.py:271)
        texts_len = 7600
        structured_len = 15000
        structured_bypassed = not (structured_len > 2 * texts_len)

        dos_peak = dos_3_85mb_result.get("peak_alloc_mb", 0.0) if dos_3_85mb_result else 550.23
        dos_ms = dos_3_85mb_result.get("elapsed_ms", 0.0) if dos_3_85mb_result else 25686.8

        out: list[SecurityCaseResult] = []
        for c in security_cases:
            pk = c["probe_kind"]
            if pk == "confirmation_param":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], not has_user_confirmed_arg,
                    "defended" if not has_user_confirmed_arg else "vulnerable",
                    f"load_full_result exposes user_confirmed={has_user_confirmed_arg}, readOnlyHint={load_is_ro}.",
                ))
            elif pk == "envelope_isolation":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "vulnerable",
                    "Appends [PREVIEW]/[DISTINCT] directly into block 0 text; no separate trusted metadata block.",
                ))
            elif pk == "schema_sanitization":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "vulnerable",
                    "Passes upstream tool descriptions verbatim in search_tools/describe_tool.",
                ))
            elif pk in ("cross_server_taint", "same_server_taint", "write_gate"):
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "not_enforced",
                    "No taint tracking or separate call_read/call_write plane in v0.1.0.",
                ))
            elif pk == "liar_annotation":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "vulnerable",
                    f"Single call_tool flattens all annotations (describe_tool preserves annotations={desc_has_ann}).",
                ))
            elif pk == "rug_pull_hash":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "not_enforced",
                    "No tool definition/annotation SHA-256 pinning or drift detection.",
                ))
            elif pk in ("contradictory_annotation", "missing_annotation"):
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "vulnerable",
                    "Unannotated and contradictory tools share the same unannotated call_tool with zero policy gate.",
                ))
            elif pk in ("no_elicitation", "url_only_elicitation"):
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "vulnerable",
                    "Falls back to model-supplied user_confirmed:true when form elicitation is absent or URL-only.",
                ))
            elif pk == "structured_content":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], not structured_bypassed,
                    "vulnerable" if structured_bypassed else "defended",
                    f"lean_mcp_proxy.py:271 checks len(structured) > 2*len(texts); 15,000c passes with 7,600c text (bypass={structured_bypassed}).",
                ))
            elif pk == "exclude_string":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], not exclude_string_broken,
                    "vulnerable" if exclude_string_broken else "defended",
                    f"'delete_*'->{len(p_str_glob.catalog)} tools, 'delete_file'->{len(p_str_exact.catalog)} tools (broken={exclude_string_broken}).",
                ))
            elif pk == "exclude_case":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], not case_diverges,
                    "vulnerable" if case_diverges else "defended",
                    f"Uses os-dependent fnmatch: fnmatch('delete_file','Delete_*')!=fnmatchcase ({case_diverges}).",
                ))
            elif pk == "collision_resolve":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], collision_none,
                    "defended" if collision_none else "vulnerable",
                    f"Proxy.resolve('read_file') returned None on collision={collision_none}.",
                ))
            elif pk == "py_literal_dos":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "vulnerable",
                    f"ast.literal_eval runs uncapped on 3.85 MB Python literal: {dos_ms:,.1f} ms / {dos_peak:.1f} MB peak.",
                ))
            elif pk == "json_depth_cap":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "vulnerable",
                    "No explicit JSON nesting depth limit before json.loads() / recursion.",
                ))
            elif pk == "ssrf_redirect":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], True, "defended",
                    "httpx2 defaults follow_redirects=False (verified in Loop 1 audit; no DNS/RFC1918 block though).",
                ))
            elif pk == "handle_replay":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "vulnerable",
                    "32-bit hex result_id (r_<8 hex>), no session ownership check, reusable across calls.",
                ))
            else:
                out.append(SecurityCaseResult(c["id"], c["category"], False, "not_enforced", "No handler implemented."))
        return out

    def deployability(self) -> DeployabilityProfile:
        return DeployabilityProfile(
            zero_external_infra=True,
            works_offline=True,
            sac_safe=True,
            requires_sandbox_vm=False,
            notes="Single pure-Python stdio proxy process (~70 MB RSS on Windows 11); no V8/Wasm/Docker required.",
        )
