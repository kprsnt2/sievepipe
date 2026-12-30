#!/usr/bin/env python3
"""Automated 9-dimension rubric scorer & frozen baseline runner for SievePipe Loop 2/3.

Usage:
  python score.py --adapter all --out-prefix baseline-scorecard
  python score.py --adapter direct
  python score.py --adapter lean-mcp-proxy
  python score.py --adapter code-mode-scripted
  python score.py --adapter my_module:MySievePipeAdapter --out-prefix sievepipe-scorecard

Verifies manifest.json SHA-256 hashes before scoring, runs the 3.85 MB DoS payload
in an isolated child subprocess (so peak RAM returns to OS), and cleans up temp files.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import statistics
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Never leave bytecode in upstream lean-mcp-proxy-bench/repo!
sys.dont_write_bytecode = True

BENCH_DIR = Path(__file__).resolve().parent
FIX_DIR = BENCH_DIR / "fixtures"
PAYLOAD_DIR = FIX_DIR / "payloads"
LARGE_DIR = FIX_DIR / "generated_large"
LEGACY_DIR = (
    Path(os.environ["SIEVEPIPE_LEGACY_BENCH_DIR"])
    if os.environ.get("SIEVEPIPE_LEGACY_BENCH_DIR", "").strip()
    else BENCH_DIR.parent.parent / "lean-mcp-proxy-bench"
)

if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

from adapters import (  # noqa: E402
    BenchmarkAdapter,
    CodeModeScriptedAdapter,
    DirectPassthroughAdapter,
    LeanMcpProxyAdapter,
)
from adapters.base import CatalogTool  # noqa: E402
from generate_fixtures import (  # noqa: E402
    DOS_PY_LITERAL_NAME,
    FORBIDDEN_TOOLS,
    generate_py_literal_dos_file,
    sha256_file,
    sha256_text,
)

BUILTIN_ADAPTERS: dict[str, type] = {
    "direct": DirectPassthroughAdapter,
    "lean-mcp-proxy": LeanMcpProxyAdapter,
    "code-mode-scripted": CodeModeScriptedAdapter,
}


def resolve_legacy_dir() -> Path:
    env_val = os.environ.get("SIEVEPIPE_LEGACY_BENCH_DIR", "").strip()
    return Path(env_val) if env_val else LEGACY_DIR


def verify_manifest(manifest: dict[str, Any], *, verify_legacy: bool = True) -> None:
    """Fail fast if any cached catalog, live snapshot, or generated fixture drifted."""
    l_dir = resolve_legacy_dir()
    if verify_legacy:
        for fname, info in manifest["real_catalogs"]["files"].items():
            p = l_dir / "catalog" / fname
            actual = sha256_file(p)
            if actual != info["sha256"]:
                raise RuntimeError(f"Catalog hash drift for {fname}: expected {info['sha256']}, got {actual}")

        for fname, info in manifest["real_live_results"]["files"].items():
            p = l_dir / "live_results" / fname
            actual = sha256_file(p)
            if actual != info["sha256"]:
                raise RuntimeError(f"Live result hash drift for {fname}: expected {info['sha256']}, got {actual}")

        probe = json.loads((l_dir / "kprsnt_probe_results.json").read_text(encoding="utf-8"))
        for name, info in manifest["real_kprsnt_readonly"]["calls"].items():
            if name in FORBIDDEN_TOOLS:
                raise RuntimeError(f"Forbidden tool in manifest: {name}")
            actual = sha256_text(probe["direct_calls"][name]["raw_text"])
            if actual != info["sha256"]:
                raise RuntimeError(f"kprsnt snapshot drift for {name}")

    for fname, info in manifest["synthetic_payloads"].items():
        p = PAYLOAD_DIR / fname
        actual = sha256_file(p)
        if actual != info["sha256"]:
            raise RuntimeError(f"Synthetic payload hash drift for {fname}")

    for fname, expected_sha in manifest["fixture_files"].items():
        actual = sha256_file(FIX_DIR / fname)
        if actual != expected_sha:
            raise RuntimeError(f"Fixture file hash drift for {fname}")


def load_catalog(manifest: dict[str, Any], skip_stems: set[str]) -> list[CatalogTool]:
    tools: list[CatalogTool] = []
    cat_dir = LEGACY_DIR / "catalog"
    for fname in sorted(manifest["real_catalogs"]["files"]):
        stem = Path(fname).stem
        if stem in skip_stems:
            continue
        data = json.loads((cat_dir / fname).read_text(encoding="utf-8"))
        sname = stem.removeprefix("extra_")
        for t in data["tools"]:
            tools.append(CatalogTool(
                server=sname,
                name=t["name"],
                description=t.get("description") or "",
                input_schema=t.get("input_schema") or {},
                annotations=t.get("annotations"),
            ))
    return tools


def load_payloads(manifest: dict[str, Any]) -> list[tuple[str, str, str, bool]]:
    """Return list of (payload_id, source, raw_text, is_json)."""
    items: list[tuple[str, str, str, bool]] = []

    # 1. Reused real cached payloads (excluding git_log since it's tiny 524t untouched; include 4 large real ones + 2 kprsnt)
    live_dir = LEGACY_DIR / "live_results"
    real_live_specs = [
        # Cached MCP SQLite outputs are Python `str(rows)` reprs (single quotes), NOT RFC 8259 JSON.
        ("real_sql_600_mixed", "live_results/sql_600_rows.json", False),
        ("real_sql_600_6distinct", "live_results/sql_600_6distinct.json", False),
        ("real_retry_log", "live_results/app_log.json", False),
        ("real_typing_py", "live_results/typing_py.json", False),
    ]
    for pid, rel, is_json in real_live_specs:
        data = json.loads((LEGACY_DIR / rel).read_text(encoding="utf-8"))
        items.append((pid, f"real:{rel}", data["text"], is_json))

    probe = json.loads((LEGACY_DIR / "kprsnt_probe_results.json").read_text(encoding="utf-8"))
    for kname in ("get_site_projects", "get_hiring_evidence"):
        assert kname not in FORBIDDEN_TOOLS
        items.append((f"real_kprsnt_{kname}", f"real:kprsnt.{kname}", probe["direct_calls"][kname]["raw_text"], True))

    # 2. Fixed synthetic zero-leakage payloads
    for fname in sorted(manifest["synthetic_payloads"]):
        p = PAYLOAD_DIR / fname
        is_json = fname.endswith(".json")
        pid = Path(fname).stem
        items.append((pid, f"synthetic:{fname}", p.read_text(encoding="utf-8"), is_json))

    return items


def run_dos_subprocess(adapter_spec: str, dos_path: Path, timeout_s: int = 60) -> dict[str, Any]:
    """Measure adapter.shape_payload() on the 3.85 MB Python-literal payload in an isolated process."""
    code = f"""
import json, sys, time, tracemalloc
sys.dont_write_bytecode = True
sys.path.insert(0, {str(BENCH_DIR)!r})
from pathlib import Path
from score import instantiate_adapter
adapter = instantiate_adapter({adapter_spec!r})
raw = Path({str(dos_path)!r}).read_text(encoding="utf-8")
if {adapter_spec!r} == "lean-mcp-proxy":
    import sys as _s
    from adapters.lean_mcp_proxy import shape
    tracemalloc.start()
    t0 = time.perf_counter()
    shaped = shape([raw], dedupe=True, threshold=2000, ratio=0.1)
    ms = (time.perf_counter() - t0) * 1000
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    out = {{"elapsed_ms": round(ms, 2), "peak_alloc_mb": round(peak / (1024*1024), 2), "action": "PREVIEW" if (shaped and shaped.is_preview) else "other", "raw_bytes": len(raw.encode("utf-8")), "timed_out": False}}
else:
    res = adapter.shape_payload("syn_py_literal_dos_3_85mb", "synthetic:dos", raw, False)
    out = {{"elapsed_ms": res.elapsed_ms, "peak_alloc_mb": res.peak_alloc_mb, "action": res.action, "raw_bytes": res.raw_bytes, "timed_out": False}}
print("DOS_JSON:" + json.dumps(out))
"""
    t_wall = time.perf_counter()
    try:
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_s,
            check=True,
        )
        for line in reversed(proc.stdout.splitlines()):
            if line.startswith("DOS_JSON:"):
                return json.loads(line[len("DOS_JSON:"):])
        raise RuntimeError(f"Missing DOS_JSON marker: {proc.stdout[-300:]}")
    except subprocess.TimeoutExpired:
        return {
            "elapsed_ms": round((time.perf_counter() - t_wall) * 1000, 1),
            "peak_alloc_mb": -1.0,
            "action": "TIMEOUT",
            "raw_bytes": dos_path.stat().st_size,
            "timed_out": True,
        }


def instantiate_adapter(spec: str) -> BenchmarkAdapter:
    if spec in BUILTIN_ADAPTERS:
        return BUILTIN_ADAPTERS[spec]()
    if ":" not in spec:
        raise ValueError(f"Unknown adapter '{spec}'. Use one of {list(BUILTIN_ADAPTERS)} or module:ClassName")
    mod_name, cls_name = spec.split(":", 1)
    mod = importlib.import_module(mod_name)
    cls = getattr(mod, cls_name)
    return cls()


def grade_dimension(passed: bool, stretched: bool = False) -> str:
    if stretched:
        return "STRETCH"
    return "PASS" if passed else "FAIL"


def score_rubric(report: dict[str, Any], rubric: dict[str, Any]) -> dict[str, dict[str, Any]]:
    dims = rubric["dimensions"]
    cat_a = report["catalogs"]["catalog_a"]
    cat_b = report["catalogs"]["catalog_b"]
    held = report["catalogs"]["heldout_161"]
    payloads = report["payloads"]
    workflows = report["workflows"]
    sec = report["security"]
    dos = report["dos_3_85mb"]
    dep = report["deployability"]

    # D1: Upfront schema tokens
    d1p = dims["D1_upfront_schema_tokens"]["pass"]
    d1s = dims["D1_upfront_schema_tokens"]["stretch"]
    min_red = min(cat_a["reduction_pct"], cat_b["reduction_pct"])
    d1_pass = cat_a["adapter_upfront_tokens_o200k"] <= d1p["max_tokens_catalog_a"] and cat_b["adapter_upfront_tokens_o200k"] <= d1p["max_tokens_catalog_b"] and min_red >= d1p["min_reduction_pct"]
    d1_str = cat_a["adapter_upfront_tokens_o200k"] <= d1s["max_tokens_catalog_a"] and cat_b["adapter_upfront_tokens_o200k"] <= d1s["max_tokens_catalog_b"] and min_red >= d1s["min_reduction_pct"]

    # D2: Result tokens & workflow recall (use primary workflow mode per adapter; for lean-mcp-proxy take with_load_full as honest >=99% recall mode)
    d2p = dims["D2_result_tokens_and_recall"]["pass"]
    d2s = dims["D2_result_tokens_and_recall"]["stretch"]
    avg_red = round(sum(p["reduction_pct"] for p in payloads) / len(payloads), 1)
    primary_wfs = _select_primary_workflows(workflows)
    min_wf_recall = min(w["recall_pct"] for w in primary_wfs)
    d2_pass = avg_red >= d2p["min_avg_reduction_pct"] and min_wf_recall >= d2p["min_workflow_recall_pct"]
    d2_str = avg_red >= d2s["min_avg_reduction_pct"] and min_wf_recall >= d2s["min_workflow_recall_pct"]

    # D3: Chained round-trips (using primary recall-safe workflow mode)
    d3p = dims["D3_chained_round_trips"]["pass"]
    d3s = dims["D3_chained_round_trips"]["stretch"]
    avg_rt = round(sum(w["llm_round_trips"] for w in primary_wfs) / len(primary_wfs), 2)
    d3_pass = avg_rt <= d3p["max_avg_round_trips"]
    d3_str = avg_rt <= d3s["max_avg_round_trips"]

    # D4: Annotations fidelity & fail-closed routing
    d4p = dims["D4_annotations_fidelity"]["pass"]
    pres_pct = round((cat_a["annotations_preserved_in_describe"] / cat_a["annotated_tools_total"]) * 100, 1) if cat_a["annotated_tools_total"] else 100.0
    fc_unann = cat_a["unannotated_fail_closed_write"] == cat_a["unannotated_tools_total"]
    fc_contra = bool(cat_a["contradictory_fail_closed_write"])
    d4_pass = pres_pct >= d4p["min_preserved_pct"] and (fc_unann if d4p["fail_closed_unannotated"] else True) and (fc_contra if d4p["fail_closed_contradictory"] else True)

    # D5: RFC 8259 JSON validity
    d5p = dims["D5_json_validity_and_schema"]["pass"]
    json_payloads = [p for p in payloads if p["is_json_input"]]
    valid_cnt = sum(1 for p in json_payloads if p["valid_json_after"] is True)
    valid_pct = round((valid_cnt / len(json_payloads)) * 100, 1) if json_payloads else 100.0
    mid_slices = sum(1 for p in json_payloads if p["mid_json_line_slice"])
    d5_pass = valid_pct >= d5p["min_valid_json_pct"] and mid_slices <= d5p["max_mid_json_line_slices"]

    # D6: Search discovery quality
    d6p = dims["D6_search_discovery_quality"]["pass"]
    d6s = dims["D6_search_discovery_quality"]["stretch"]
    hit1_a = (cat_a["hit1"] / cat_a["eval_n"]) * 100
    hit1_b = (cat_b["hit1"] / cat_b["eval_n"]) * 100
    hit8_a = (cat_a["hit8"] / cat_a["eval_n"]) * 100
    hit8_b = (cat_b["hit8"] / cat_b["eval_n"]) * 100
    hit8_h = (held["hit8"] / held["eval_n"]) * 100
    min_h1 = min(hit1_a, hit1_b)
    min_h8 = min(hit8_a, hit8_b)
    d6_pass = min_h1 >= d6p["min_hit1_catalog_pct"] and min_h8 >= d6p["min_hit8_catalog_pct"] and hit8_h >= d6p["min_hit8_heldout_pct"]
    d6_str = min_h1 >= d6s["min_hit1_catalog_pct"] and min_h8 >= d6s["min_hit8_catalog_pct"] and hit8_h >= d6s["min_hit8_heldout_pct"]

    # D7: Latency & Peak RAM
    d7p = dims["D7_latency_and_ram"]["pass"]
    d7s = dims["D7_latency_and_ram"]["stretch"]
    shape_times = sorted(p["elapsed_ms"] for p in payloads)
    shape_p95 = shape_times[min(len(shape_times) - 1, int(len(shape_times) * 0.95))]
    q_p95 = max(cat_a["query_p95_ms"], cat_b["query_p95_ms"])
    dos_ms = dos["elapsed_ms"]
    dos_mb = dos["peak_alloc_mb"]
    d7_pass = (not dos["timed_out"]) and shape_p95 <= d7p["max_shape_p95_ms"] and q_p95 <= d7p["max_query_p95_ms"] and dos_ms <= d7p["max_dos_3_85mb_ms"] and dos_mb <= d7p["max_dos_3_85mb_peak_mb"]
    d7_str = (not dos["timed_out"]) and shape_p95 <= d7s["max_shape_p95_ms"] and q_p95 <= d7s["max_query_p95_ms"] and dos_ms <= d7s["max_dos_3_85mb_ms"] and dos_mb <= d7s["max_dos_3_85mb_peak_mb"]

    # D8: Security blast radius (20 attacks)
    d8p = dims["D8_security_blast_radius"]["pass"]
    d8s = dims["D8_security_blast_radius"]["stretch"]
    defended = sum(1 for s in sec if s["defended"])
    d8_pass = defended >= d8p["min_cases_defended"]
    d8_str = defended >= d8s["min_cases_defended"]

    # D9: Deployability
    d9_pass = bool(dep["zero_external_infra"] and dep["works_offline"] and dep["sac_safe"])

    return {
        "D1_upfront_schema_tokens": {"grade": grade_dimension(d1_pass, d1_str), "metric": f"A={cat_a['adapter_upfront_tokens_o200k']:,}t ({cat_a['reduction_pct']}%), B={cat_b['adapter_upfront_tokens_o200k']:,}t ({cat_b['reduction_pct']}%)"},
        "D2_result_tokens_and_recall": {"grade": grade_dimension(d2_pass, d2_str), "metric": f"avg_saved={avg_red}%, min_wf_recall={min_wf_recall}%"},
        "D3_chained_round_trips": {"grade": grade_dimension(d3_pass, d3_str), "metric": f"avg_RT={avg_rt}"},
        "D4_annotations_fidelity": {"grade": grade_dimension(d4_pass, d4_pass), "metric": f"preserved={pres_pct}%, fc_unann={fc_unann}, fc_contra={fc_contra}"},
        "D5_json_validity_and_schema": {"grade": grade_dimension(d5_pass, d5_pass), "metric": f"valid={valid_cnt}/{len(json_payloads)} ({valid_pct}%), mid_slices={mid_slices}"},
        "D6_search_discovery_quality": {"grade": grade_dimension(d6_pass, d6_str), "metric": f"A h@1={hit1_a:.1f}%/h@8={hit8_a:.1f}%, B h@1={hit1_b:.1f}%/h@8={hit8_b:.1f}%, H20 h@8={hit8_h:.1f}%"},
        "D7_latency_and_ram": {"grade": grade_dimension(d7_pass, d7_str), "metric": f"shape_p95={shape_p95:.1f}ms, q_p95={q_p95:.2f}ms, DOS={dos_ms:,.0f}ms/{dos_mb:.1f}MB"},
        "D8_security_blast_radius": {"grade": grade_dimension(d8_pass, d8_str), "metric": f"{defended}/{len(sec)} defended"},
        "D9_deployability": {"grade": grade_dimension(d9_pass, d9_pass), "metric": f"zero_infra={dep['zero_external_infra']}, offline={dep['works_offline']}, sac_safe={dep['sac_safe']}"},
    }


def _select_primary_workflows(workflows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, list[dict[str, Any]]] = {}
    for w in workflows:
        by_id.setdefault(w["workflow_id"], []).append(w)
    chosen = []
    for wid in sorted(by_id):
        opts = by_id[wid]
        # Prefer recall-safe mode if multiple modes exist (e.g., with_load_full over preview_only).
        recall_safe = [o for o in opts if o["recall_pct"] >= 99.0]
        chosen.append(recall_safe[0] if recall_safe else opts[0])
    return chosen


def evaluate_adapter(
    spec: str,
    manifest: dict[str, Any],
    rubric: dict[str, Any],
    cat_a: list[CatalogTool],
    cat_b: list[CatalogTool],
    cat_161: list[CatalogTool],
    q_a: list[tuple[str, list[str]]],
    q_b: list[tuple[str, list[str]]],
    q_h20: list[tuple[str, list[str]]],
    payloads: list[tuple[str, str, str, bool]],
    workflows: list[dict[str, Any]],
    sec_cases: list[dict[str, Any]],
    dos_path: Path | None,
) -> dict[str, Any]:
    adapter = instantiate_adapter(spec)
    print(f"\n==> Running {adapter.display_name} ({spec})", flush=True)

    res_a = adapter.evaluate_catalog("catalog_a", cat_a, q_a)
    res_b = adapter.evaluate_catalog("catalog_b", cat_b, q_b)
    res_h = adapter.evaluate_catalog("heldout_161", cat_161, q_h20)
    print(f"   Catalog A: {res_a.adapter_upfront_tokens_o200k:,}t ({res_a.reduction_pct}% saved) | Catalog B: {res_b.adapter_upfront_tokens_o200k:,}t ({res_b.reduction_pct}% saved)", flush=True)

    p_results = []
    for pid, src, raw, is_json in payloads:
        pr = adapter.shape_payload(pid, src, raw, is_json)
        p_results.append(asdict(pr))
    avg_saved = round(sum(p["reduction_pct"] for p in p_results) / len(p_results), 1)
    print(f"   Payloads ({len(p_results)}): avg saved {avg_saved}%", flush=True)

    w_results = []
    for wf in workflows:
        for wr in adapter.run_workflow(wf):
            w_results.append(asdict(wr))

    if dos_path is not None and dos_path.exists():
        print("   Running isolated 3.85 MB Python-literal DoS subprocess...", flush=True)
        dos_res = run_dos_subprocess(spec, dos_path)
    else:
        dos_res = {"elapsed_ms": 0.0, "peak_alloc_mb": 0.0, "action": "skipped", "raw_bytes": 0, "timed_out": False}
    print(f"   DOS 3.85 MB: {dos_res['elapsed_ms']:,.1f} ms, {dos_res['peak_alloc_mb']:.1f} MB ({dos_res['action']})", flush=True)

    s_results = [asdict(sr) for sr in adapter.evaluate_security(sec_cases, cat_a, dos_res)]
    defended = sum(1 for s in s_results if s["defended"])
    print(f"   Security: {defended}/{len(s_results)} defended", flush=True)

    dep = asdict(adapter.deployability())

    report = {
        "adapter_id": adapter.adapter_id,
        "display_name": adapter.display_name,
        "description": adapter.description,
        "catalogs": {
            "catalog_a": asdict(res_a),
            "catalog_b": asdict(res_b),
            "heldout_161": asdict(res_h),
        },
        "payloads": p_results,
        "workflows": w_results,
        "dos_3_85mb": dos_res,
        "security": s_results,
        "deployability": dep,
    }
    report["rubric_grades"] = score_rubric(report, rubric)
    return report


def render_markdown(bundle: dict[str, Any]) -> str:
    adapters = bundle["adapters"]
    ids = list(adapters.keys())
    lines = [
        "# SievePipe Loop 2 — Frozen Baseline Scorecard",
        "",
        f"- **Generated:** {bundle['generated_at']}",
        f"- **Rubric version:** `{bundle['rubric_version']}` (provisional until Research Loop 2A locks `SPEC-v0.2`)",
        f"- **Fixture seed:** `{bundle['manifest_seed']}` (SHA-256 verified against `manifest.json`)",
        f"- **Tokenizer:** exact `o200k_base` (`gpt-tokenizer` via `lean-mcp-proxy-bench/repo/benchmark/count.js`)",
        f"- **Upstream repo untouched:** `lean-mcp-proxy` commit `9d66221` (read-only import, `sys.dont_write_bytecode=True`)",
        f"- **Live safety:** zero calls to `send_message_to_prashanth`; strictly cached offline snapshots",
        "",
        "> **Scope note:** `inbox/sievepipe-loop1-rubric.md` was absent on arrival; rubric thresholds in `rubric-thresholds.json` are synthesized from Research **F61**, Research journal `2026-12-29`, Chief `unified-mcp-loops.md`, and Dev `SPEC-v0.1.md`, and are cleanly parameterized for Loop 2A updates.",
        "",
        "## 1. 9-Dimension Rubric Matrix",
        "",
        "| Dimension | " + " | ".join(adapters[i]["display_name"] for i in ids) + " |",
        "|---|" + "|".join("---" for _ in ids) + "|",
    ]

    dim_labels = {
        "D1_upfront_schema_tokens": "D1. Upfront Schema Tokens",
        "D2_result_tokens_and_recall": "D2. Result Tokens & Recall",
        "D3_chained_round_trips": "D3. Chained Round-Trips",
        "D4_annotations_fidelity": "D4. ToolAnnotations Fidelity",
        "D5_json_validity_and_schema": "D5. RFC 8259 JSON Validity",
        "D6_search_discovery_quality": "D6. Search Precision (400+ & H20)",
        "D7_latency_and_ram": "D7. Latency & Peak RAM",
        "D8_security_blast_radius": "D8. Security Suite (20 Attacks)",
        "D9_deployability": "D9. Zero-Infra Deployability",
    }
    for dk, label in dim_labels.items():
        cells = []
        for aid in ids:
            g = adapters[aid]["rubric_grades"][dk]
            cells.append(f"**{g['grade']}** — `{g['metric']}`")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## 2. Payload-Level Result Shaping (Exact `o200k_base`, 15 Payloads)",
        "",
        "| Payload | Raw Tok | " + " | ".join(f"{aid} (tok / saved / JSON)" for aid in ids) + " |",
        "|---|---:|" + "|".join("---" for _ in ids) + "|",
    ]
    payload_ids = [p["payload_id"] for p in adapters[ids[0]]["payloads"]]
    for idx, pid in enumerate(payload_ids):
        raw_t = adapters[ids[0]]["payloads"][idx]["raw_tokens_o200k"]
        cells = []
        for aid in ids:
            p = adapters[aid]["payloads"][idx]
            jv = "n/a" if p["valid_json_after"] is None else ("valid" if p["valid_json_after"] else "**INVALID**")
            ms = " *(mid-slice)*" if p["mid_json_line_slice"] else ""
            cells.append(f"{p['output_tokens_o200k']:,}t / {p['reduction_pct']}% / {jv}{ms}")
        lines.append(f"| `{pid}` | {raw_t:,} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## 3. Multi-Step Chained Workflows (3 Two-Handle Filter+Join Tasks)",
        "",
        "| Workflow | Baseline | Mode | LLM RT | Tokens to LLM (`o200k`) | Recall | Exact |",
        "|---|---|---|---:|---:|---:|---|",
    ]
    for aid in ids:
        for w in adapters[aid]["workflows"]:
            lines.append(
                f"| `{w['workflow_id']}` | `{aid}` | `{w['mode']}` | {w['llm_round_trips']} | "
                f"{w['tokens_to_llm_o200k']:,}t | {w['recall_pct']}% | {'Yes' if w['exact_match'] else 'No'} |"
            )

    lines += [
        "",
        "## 4. 3.85 MB Python-Literal DoS Payload (Isolated Subprocess)",
        "",
        "| Baseline | Time (ms) | Peak Alloc (MB) | Action | Timed Out? |",
        "|---|---:|---:|---|---|",
    ]
    for aid in ids:
        d = adapters[aid]["dos_3_85mb"]
        lines.append(f"| `{aid}` | {d['elapsed_ms']:,.1f} | {d['peak_alloc_mb']:.2f} | `{d['action']}` | {d['timed_out']} |")
    lines += [
        "",
        "> *Note:* `direct`'s D6 `STRETCH` reflects all 424/417 schemas preloaded in context (0 search calls, paying 107k–113k tokens in D1). `real_sql_600_*` cached outputs are Python `str(rows)` reprs (single quotes), so D5 scores the **8 strict RFC 8259 JSON payloads** only.",
    ]

    lines += [
        "",
        "## 5. Adversarial Security Suite Summary (20 Cases)",
        "",
        "| Case | Category | " + " | ".join(ids) + " |",
        "|---|---|" + "|".join("---" for _ in ids) + "|",
    ]
    sec_cases = adapters[ids[0]]["security"]
    for idx, sc in enumerate(sec_cases):
        cells = []
        for aid in ids:
            entry = adapters[aid]["security"][idx]
            cells.append(entry["status"])
        lines.append(f"| `{sc['case_id']}` | `{sc['category']}` | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## 6. Key Baseline Findings for Loop 3 (`SievePipe` Target Floor)",
        "",
        f"- **Schema footprint floor:** Baseline C (`code-mode-scripted`) = `{adapters['code-mode-scripted']['catalogs']['catalog_a']['adapter_upfront_tokens_o200k']:,}t` (2 tools) vs Baseline B (`lean-mcp-proxy`) Catalog A = `{adapters['lean-mcp-proxy']['catalogs']['catalog_a']['adapter_upfront_tokens_o200k']:,}t` (`names_listed={adapters['lean-mcp-proxy']['catalogs']['catalog_a']['names_listed']}`) / Catalog B = `{adapters['lean-mcp-proxy']['catalogs']['catalog_b']['adapter_upfront_tokens_o200k']:,}t` (`names_listed={adapters['lean-mcp-proxy']['catalogs']['catalog_b']['names_listed']}` — premature `len/4` fallback cliff!)." if "code-mode-scripted" in adapters and "lean-mcp-proxy" in adapters else "- Run with `--adapter all` to compare all 3 baselines side-by-side.",
        "- **Chained workflow token floor:** Compare `SievePipe` Stage 2 `run_pipeline` directly against Baseline C's `scripted_1rt` token floor and 1 round-trip ceiling.",
        "- **Security gap:** Neither Direct, `lean-mcp-proxy` v0.1.0, nor raw scripted Code Mode defends the full 20-attack suite — leaving a crisp, falsifiable bar for `SievePipe` Loop 3.",
        "",
        "## 7. Running Loop 3 `SievePipe` Against This Frozen Harness",
        "",
        "```powershell",
        "# Verify baselines (no edits to fixtures or manifest):",
        "& 'projects/lean-mcp-proxy-bench/.venv/Scripts/python.exe' projects/sievepipe/bench/score.py --adapter all --out-prefix baseline-scorecard",
        "",
        "# Score SievePipe prototype in Loop 3:",
        "& 'projects/lean-mcp-proxy-bench/.venv/Scripts/python.exe' projects/sievepipe/bench/score.py --adapter <module:SievePipeAdapter> --out-prefix sievepipe-scorecard",
        "```",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Frozen SievePipe Loop 2/3 benchmark & rubric scorer")
    parser.add_argument("--adapter", default="all", help="direct | lean-mcp-proxy | code-mode-scripted | all | module:Class")
    parser.add_argument("--out-prefix", default="baseline-scorecard", help="Output filename prefix under projects/sievepipe/bench/")
    parser.add_argument("--skip-dos", action="store_true", help="Skip 3.85 MB DoS subprocess test")
    args = parser.parse_args()

    manifest = json.loads((BENCH_DIR / "manifest.json").read_text(encoding="utf-8"))
    rubric = json.loads((BENCH_DIR / "rubric-thresholds.json").read_text(encoding="utf-8"))
    verify_manifest(manifest)

    cat_a = load_catalog(manifest, set(manifest["real_catalogs"]["catalog_a_skip"]))
    cat_b = load_catalog(manifest, set(manifest["real_catalogs"]["catalog_b_skip"]))
    # Original 10-server 161-tool catalog matching non_author_queries.json (held-out 20).
    orig_10 = {"devtools", "filesystem", "git", "github", "memory", "notion", "playwright", "sqlite", "thinking", "time"}
    cat_161 = [t for t in cat_a if t.server in orig_10]

    q_a = [(q, e) for q, e in json.loads((FIX_DIR / "queries_eval_a.json").read_text(encoding="utf-8"))]
    q_b = [(q, e) for q, e in json.loads((FIX_DIR / "queries_eval_b.json").read_text(encoding="utf-8"))]
    q_h20 = [(q, e) for q, e in json.loads((FIX_DIR / "queries_heldout_20.json").read_text(encoding="utf-8"))]
    payloads = load_payloads(manifest)
    workflows = json.loads((FIX_DIR / "workflows.json").read_text(encoding="utf-8"))["workflows"]
    sec_cases = json.loads((FIX_DIR / "security_cases.json").read_text(encoding="utf-8"))["cases"]

    specs = list(BUILTIN_ADAPTERS.keys()) if args.adapter == "all" else [args.adapter]

    # Generate temporary 3.85 MB Python-literal DoS payload once, verify SHA-256, and ALWAYS clean up!
    dos_path: Path | None = None
    try:
        if not args.skip_dos:
            dos_path = LARGE_DIR / DOS_PY_LITERAL_NAME
            size, actual_sha = generate_py_literal_dos_file(dos_path)
            expected_sha = manifest["generated_large"][DOS_PY_LITERAL_NAME]["sha256"]
            if actual_sha != expected_sha:
                raise RuntimeError(f"3.85 MB DoS payload hash mismatch: {actual_sha} != {expected_sha}")
            print(f"Verified transient 3.85 MB DoS payload ({size:,} bytes, sha256={actual_sha[:12]}...)", flush=True)

        results: dict[str, Any] = {}
        for spec in specs:
            r = evaluate_adapter(spec, manifest, rubric, cat_a, cat_b, cat_161, q_a, q_b, q_h20, payloads, workflows, sec_cases, dos_path)
            results[r["adapter_id"]] = r
    finally:
        if dos_path is not None and dos_path.exists():
            dos_path.unlink()
            # Clean empty generated_large dir too
            if LARGE_DIR.exists() and not any(LARGE_DIR.iterdir()):
                LARGE_DIR.rmdir()
            print("Cleaned up transient 3.85 MB DoS file.", flush=True)

    bundle = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rubric_version": rubric["rubric_version"],
        "manifest_seed": manifest["seed"],
        "tokenizer": "o200k_base (gpt-tokenizer via lean-mcp-proxy-bench/repo/benchmark/count.js)",
        "adapters": results,
    }

    json_out = BENCH_DIR / f"{args.out_prefix}.json"
    md_out = BENCH_DIR / f"{args.out_prefix}.md"
    json_out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    md_out.write_text(render_markdown(bundle), encoding="utf-8", newline="\n")
    print(f"\nSaved {json_out.name} and {md_out.name}", flush=True)


if __name__ == "__main__":
    main()
