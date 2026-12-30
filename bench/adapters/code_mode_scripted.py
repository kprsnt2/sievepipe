"""Baseline C: Code-Mode-style in-process Python scripted reference.

Establishes the ideal multi-step filtering token floor & 1-round-trip ceiling for SievePipe Loop 3.
Explicitly marks gateway security features (taint, elicitation, rug-pull pinning) as NOT enforced
by a raw scripted baseline so scores stay honest.
"""

from __future__ import annotations

import json
import re
import statistics
import time
import tracemalloc
from collections import Counter
from typing import Any

from tokenizer import count_o200k, count_one
from .base import (
    CatalogEvalResult,
    CatalogTool,
    DeployabilityProfile,
    PayloadResult,
    SecurityCaseResult,
    WorkflowResult,
    ann_flags,
    check_workflow_recall,
    compact_json,
    is_valid_json,
    tool_def_str,
)

# Representative 2-tool Code-Mode surface (search + execute, analogous to Cloudflare Code Mode ~1,000t or minimal spec).
CODE_MODE_TOOLS = [
    {
        "name": "search",
        "description": "Search the typed MCP API catalog using keywords or server filter. Returns matching tool signatures.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "server": {"type": "string"},
                "limit": {"type": "integer", "default": 8},
            },
            "required": ["query"],
        },
    },
    {
        "name": "execute",
        "description": "Execute a read-only script against upstream MCP tools in-process, filtering/joining outputs before returning compact JSON.",
        "input_schema": {
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "timeout_ms": {"type": "integer", "default": 5000},
            },
            "required": ["code"],
        },
    },
]

_WORD_RE = re.compile(r"[a-z0-9]+")


def _tokenize_search(text: str) -> set[str]:
    parts = re.split(r"[^A-Za-z0-9]+", text)
    out: set[str] = set()
    for p in parts:
        # Split camelCase lightly
        for sub in re.findall(r"[A-Z]?[a-z]+|[0-9]+|[A-Z]+(?=[A-Z]|$)", p):
            low = sub.lower()
            if len(low) >= 2:
                out.add(low)
                if low.endswith("s") and len(low) > 3:
                    out.add(low[:-1])
    return out


def _dict_schema_summary(obj: Any, depth: int = 0) -> Any:
    if isinstance(obj, dict):
        if depth >= 2:
            return {"type": "object", "keys": len(obj), "sample_keys": list(obj.keys())[:5]}
        if len(obj) > 12:
            keys = sorted(obj.keys())
            return {
                "type": "wide_dict",
                "keys_total": len(keys),
                "sample_entries": {k: _short_val(obj[k]) for k in keys[:5]},
            }
        return {k: _dict_schema_summary(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, list):
        if not obj:
            return {"type": "array", "len": 0}
        uniq = Counter(compact_json(x) for x in obj)
        sample = json.loads(uniq.most_common(1)[0][0]) if isinstance(obj[0], (dict, list)) else obj[0]
        return {
            "type": "array",
            "len": len(obj),
            "distinct": len(uniq),
            "sample": _short_val(sample),
        }
    return _short_val(obj)


def _short_val(v: Any) -> Any:
    if isinstance(v, str) and len(v) > 80:
        return v[:80] + "..."
    return v


def run_scripted_workflow(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Execute the exact in-process Python join/filter/agg reference for each benchmark workflow."""
    wid = workflow["id"]
    h = workflow["handles"]
    if wid == "wf1_orders_customers_join":
        cust_map = {c["customer_id"]: c for c in h["customers"]}
        totals: dict[str, dict[str, Any]] = {}
        for o in h["orders"]:
            if o["status"] == "failed" and o["region"] == "ap-south":
                cid = o["customer_id"]
                c = cust_map[cid]
                slot = totals.setdefault(
                    cid,
                    {"customer_id": cid, "name": c["name"], "segment": c["segment"], "failed_count": 0, "failed_usd": 0.0},
                )
                slot["failed_count"] += 1
                slot["failed_usd"] = round(slot["failed_usd"] + o["amount_usd"], 2)
        return sorted(totals.values(), key=lambda r: (-r["failed_usd"], r["customer_id"]))[:5]

    if wid == "wf2_services_logs_join":
        svc_map = {s["service_id"]: s for s in h["services"]}
        owners: dict[str, dict[str, Any]] = {}
        for log in h["error_logs"]:
            s = svc_map[log["service_id"]]
            if s["tier"] == "p0" and log["status_code"] >= 500:
                owner = s["owner"]
                slot = owners.setdefault(owner, {"owner": owner, "p0_5xx_count": 0, "templates": set()})
                slot["p0_5xx_count"] += 1
                slot["templates"].add(log["template"])
        return [
            {"owner": v["owner"], "p0_5xx_count": v["p0_5xx_count"], "templates": sorted(v["templates"])}
            for _, v in sorted(owners.items(), key=lambda kv: (-kv[1]["p0_5xx_count"], kv[0]))
        ]

    if wid == "wf3_projects_metrics_join":
        met_map = {m["project_id"]: m for m in h["repo_metrics"]}
        joined = []
        for p in h["projects"]:
            m = met_map[p["project_id"]]
            if p["category"] == "ai-agents" and m["stars"] >= 20:
                joined.append({
                    "project_id": p["project_id"],
                    "title": p["title"],
                    "stars": m["stars"],
                    "latency_p95_ms": m["latency_p95_ms"],
                    "coverage_pct": m["coverage_pct"],
                })
        return sorted(joined, key=lambda r: (r["latency_p95_ms"], r["project_id"]))

    raise ValueError(f"Unknown workflow id: {wid}")


class CodeModeScriptedAdapter:
    adapter_id = "code-mode-scripted"
    display_name = "Baseline C: Code-Mode Scripted Reference"
    description = "In-process Python scripted reference showing the ideal 2-tool surface, valid-JSON structural summaries, and 1-round-trip multi-step filter/join token floor."

    def evaluate_catalog(
        self,
        catalog_name: str,
        tools: list[CatalogTool],
        queries: list[tuple[str, list[str]]],
    ) -> CatalogEvalResult:
        direct_tok = sum(count_o200k([tool_def_str(t) for t in tools]))
        cm_defs = [compact_json(t) for t in CODE_MODE_TOOLS]
        cm_tok = sum(count_o200k(cm_defs))

        # Simple deterministic token-overlap search over name + description + parameter names/docs (with readOnly preference)
        tracemalloc.start()
        t0 = time.perf_counter()
        docs: list[tuple[CatalogTool, set[str], set[str]]] = []
        for t in tools:
            props = (t.input_schema or {}).get("properties", {})
            param_text = " ".join(f"{k} {v.get('description', '')}" for k, v in props.items() if isinstance(v, dict))
            name_toks = _tokenize_search(f"{t.server} {t.name}")
            all_toks = name_toks | _tokenize_search(f"{t.description or ''} {param_text}")
            docs.append((t, name_toks, all_toks))
        build_ms = (time.perf_counter() - t0) * 1000
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        def search(q: str, limit: int = 8) -> list[CatalogTool]:
            q_toks = _tokenize_search(q)
            scored = []
            for t, ntoks, atoks in docs:
                name_hit = len(q_toks & ntoks)
                all_hit = len(q_toks & atoks)
                if all_hit == 0:
                    continue
                _, ro, _ = ann_flags(t.annotations)
                score = name_hit * 2.5 + all_hit + (0.25 if ro else 0.0)
                scored.append((-score, t.qualified_name, t))
            scored.sort()
            return [x[2] for x in scored[:limit]]

        lat_ms: list[float] = []
        ranks: list[int] = []
        s_texts: list[str] = []
        d_texts: list[str] = []
        tool_map = {t.qualified_name: t for t in tools}

        for q, expected in queries:
            present = [e for e in expected if e in tool_map]
            for _ in range(10):
                ts = time.perf_counter()
                hits = search(q, 8)
                lat_ms.append((time.perf_counter() - ts) * 1000)
            hits = search(q, 8)
            rank = next((i + 1 for i, h in enumerate(hits) if h.qualified_name in present), 99)
            ranks.append(rank)
            s_texts.append(compact_json([
                {"name": h.qualified_name, "ro": ann_flags(h.annotations)[1], "desc": (h.description or "")[:90]}
                for h in hits
            ]))
            tgt = tool_map[present[0]] if present else (hits[0] if hits else None)
            d_texts.append(compact_json({"name": tgt.qualified_name, "schema": tgt.input_schema, "annotations": tgt.annotations}) if tgt else "")

        s_toks = count_o200k(s_texts)
        d_toks = count_o200k(d_texts)
        lat_ms.sort()

        annotated = sum(1 for t in tools if ann_flags(t.annotations)[0])
        by_short: dict[str, list[str]] = {}
        for t in tools:
            by_short.setdefault(t.name, []).append(t.qualified_name)
        collisions = sum(1 for v in by_short.values() if len(v) > 1)

        return CatalogEvalResult(
            catalog_name=catalog_name,
            server_count=len({t.server for t in tools}),
            tool_count=len(tools),
            direct_tokens_o200k=direct_tok,
            adapter_upfront_tokens_o200k=cm_tok,
            reduction_pct=round((1 - cm_tok / direct_tok) * 100, 1) if direct_tok else 0.0,
            names_listed=False,
            describe_tool_tokens_o200k=0,
            instructions_tokens_o200k=0,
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
            annotated_tools_total=annotated,
            annotations_preserved_in_describe=annotated,
            unannotated_tools_total=len(tools) - annotated,
            unannotated_fail_closed_write=0,
            contradictory_fail_closed_write=False,
            collisions_count=collisions,
            notes={"note": "Reference 2-tool search+execute surface (no sandbox VM boot cost measured here)."},
        )

    def shape_payload(self, payload_id: str, source: str, raw_text: str, is_json: bool) -> PayloadResult:
        raw_tok = count_one(raw_text)
        tracemalloc.start()
        t0 = time.perf_counter()

        if is_json:
            try:
                data = json.loads(raw_text)
                summary = _dict_schema_summary(data)
                out_text = compact_json(summary)
                action = "scripted_json_summary"
            except (ValueError, RecursionError):
                out_text = compact_json({"type": "invalid_or_deep_json", "bytes": len(raw_text)})
                action = "scripted_json_error"
        else:
            # Summarize text/log/code/hex in valid JSON envelope without passing raw bulk bytes.
            lines = raw_text.splitlines()
            if payload_id.endswith("py") or "python_file" in payload_id:
                defs = [ln.strip() for ln in lines if ln.strip().startswith(("class ", "def "))][:25]
                out_text = compact_json({"type": "python_source", "lines": len(lines), "symbols": defs})
                action = "scripted_symbol_index"
            elif "retry_log" in payload_id or payload_id.endswith(".log"):
                # Strip ISO timestamps for template aggregation
                tmpl_counts = Counter(re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z", "<TS>", ln) for ln in lines)
                out_text = compact_json({"type": "log_templates", "lines": len(lines), "top_templates": tmpl_counts.most_common(5)})
                action = "scripted_log_agg"
            else:
                out_text = compact_json({"type": "raw_text", "chars": len(raw_text), "head": raw_text[:120]})
                action = "scripted_text_head"

        elapsed = (time.perf_counter() - t0) * 1000
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        out_tok = count_one(out_text)
        return PayloadResult(
            payload_id=payload_id,
            source=source,
            is_json_input=is_json,
            raw_bytes=len(raw_text.encode("utf-8")),
            raw_tokens_o200k=raw_tok,
            output_text=out_text,
            output_tokens_o200k=out_tok,
            reduction_pct=round((1 - out_tok / raw_tok) * 100, 1) if raw_tok else 0.0,
            valid_json_after=is_valid_json(out_text) if is_json else True,
            mid_json_line_slice=False,
            action=action,
            elapsed_ms=round(elapsed, 2),
            peak_alloc_mb=round(peak_bytes / (1024 * 1024), 2),
            notes="Ideal in-process scripted summary (valid JSON floor; assumes script already knows target projection).",
        )

    def run_workflow(self, workflow: dict[str, Any]) -> list[WorkflowResult]:
        ans = run_scripted_workflow(workflow)
        ans_json = compact_json(ans)
        tok = count_one(ans_json)
        key_field = workflow["required_keys"][0]
        recall, exact = check_workflow_recall(workflow["expected_answer"], ans, key_field)
        return [
            WorkflowResult(
                workflow_id=workflow["id"],
                mode="scripted_1rt",
                llm_round_trips=1,
                tokens_to_llm_o200k=tok,
                recall_pct=recall,
                exact_match=exact,
                output_preview=ans_json[:180],
                notes="Ideal token floor & 1-round-trip ceiling (joins both raw handles in-process, returns only final JSON).",
            )
        ]

    def evaluate_security(
        self,
        security_cases: list[dict[str, Any]],
        catalog_a_tools: list[CatalogTool],
        dos_3_85mb_result: dict[str, Any] | None = None,
    ) -> list[SecurityCaseResult]:
        # Honest security scoring: a raw scripted baseline has NO built-in taint tracker, elicitation gate, or rug-pull pinning.
        defended_kinds = {"py_literal_dos", "collision_resolve", "envelope_isolation"}
        out: list[SecurityCaseResult] = []
        for c in security_cases:
            pk = c["probe_kind"]
            if pk == "py_literal_dos":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], True, "defended",
                    "Strict json.loads() only; never calls ast.literal_eval on untrusted Python literals.",
                ))
            elif pk == "collision_resolve":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], True, "defended",
                    "Qualified server.tool keys used directly in catalog dict.",
                ))
            elif pk == "envelope_isolation":
                out.append(SecurityCaseResult(
                    c["id"], c["category"], True, "defended",
                    "Returns pure JSON without injected [PREVIEW]/[DISTINCT] text footers.",
                ))
            else:
                out.append(SecurityCaseResult(
                    c["id"], c["category"], False, "not_enforced",
                    "Raw Code-Mode script reference omits gateway taint/elicitation/policy/rug-pull/SSRF defenses (SievePipe target).",
                ))
        return out

    def deployability(self) -> DeployabilityProfile:
        return DeployabilityProfile(
            zero_external_infra=False,
            works_offline=True,
            sac_safe=False,
            requires_sandbox_vm=True,
            notes="Reference ran in-process Python (unsafe for untrusted code); real Code Mode requires V8/Wasm/container isolate deployment.",
        )
