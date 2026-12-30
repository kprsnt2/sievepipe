#!/usr/bin/env python3
"""Run the frozen 4-way benchmark: direct vs lean-mcp-proxy v0.1.0 vs code-mode-scripted vs SievePipe v0.2.

Leaves score.py, manifest.json, fixtures/, rubric-thresholds.json, and baseline-scorecard.* completely untouched!
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

BENCH_DIR = Path(__file__).resolve().parent
SRC_DIR = BENCH_DIR.parent / "src"
for p in (str(BENCH_DIR), str(SRC_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import score  # noqa: E402
from generate_fixtures import DOS_PY_LITERAL_NAME, generate_py_literal_dos_file  # noqa: E402
from tokenizer import count_o200k, count_one  # noqa: E402
from sievepipe.dsl import get_full_dsl_schema  # noqa: E402
from sievepipe.tools import TOOL_DEFINITIONS  # noqa: E402
from sievepipe.jcs import compact_json  # noqa: E402


def run_sievepipe_dos_subprocess(dos_path: Path, timeout_s: int = 60) -> dict[str, Any]:
    code = f"""
import json, sys, time, tracemalloc
sys.dont_write_bytecode = True
sys.path.insert(0, {str(BENCH_DIR)!r})
sys.path.insert(0, {str(SRC_DIR)!r})
from pathlib import Path
from sievepipe.bench_adapter import SievePipeAdapter
adapter = SievePipeAdapter()
raw = Path({str(dos_path)!r}).read_text(encoding="utf-8")
res = adapter.shape_payload("syn_py_literal_dos_3_85mb", "synthetic:dos", raw, False)
print("DOS_JSON:" + json.dumps({{
    "elapsed_ms": res.elapsed_ms,
    "peak_alloc_mb": res.peak_alloc_mb,
    "action": res.action,
    "raw_bytes": res.raw_bytes,
    "timed_out": False,
}}))
"""
    t0 = time.perf_counter()
    try:
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, encoding="utf-8", timeout=timeout_s, check=True)
        for line in reversed(proc.stdout.splitlines()):
            if line.startswith("DOS_JSON:"):
                return json.loads(line[len("DOS_JSON:"):])
        raise RuntimeError(f"Missing DOS_JSON marker: {proc.stdout[-300:]}")
    except subprocess.TimeoutExpired:
        return {"elapsed_ms": round((time.perf_counter() - t0) * 1000, 1), "peak_alloc_mb": -1.0, "action": "TIMEOUT", "raw_bytes": dos_path.stat().st_size, "timed_out": True}


def render_4way_md(bundle: dict[str, Any], surface_stats: dict[str, Any]) -> str:
    adapters = bundle["adapters"]
    ids = list(adapters.keys())
    lines = [
        "# SievePipe v0.2 — Frozen 4-Way Head-to-Head Scorecard (Loop 3)",
        "",
        f"- **Generated:** {bundle['generated_at']}",
        f"- **Rubric version:** `{bundle['rubric_version']}` (frozen Loop 2 harness, untouched)",
        f"- **Fixture seed:** `{bundle['manifest_seed']}` (SHA-256 verified against `manifest.json`)",
        f"- **Tokenizer:** exact `o200k_base` (`gpt-tokenizer` via `lean-mcp-proxy-bench/repo/benchmark/count.js`)",
        f"- **Upstream repo untouched:** `lean-mcp-proxy` commit `9d66221` (read-only import, `sys.dont_write_bytecode=True`)",
        f"- **Live safety:** zero calls to `send_message_to_prashanth`; strictly cached offline snapshots",
        f"- **SievePipe v0.2 6-tool surface (full serialized JSON, RT-18):** **`{surface_stats['full_tools_list_o200k']:,}t`** (`{surface_stats['schemas_only_o200k']:,}t` schemas only; lazy `describe('_dsl')` = `{surface_stats['lazy_dsl_schema_o200k']:,}t`)",
        "",
        "## 1. 9-Dimension Rubric Matrix (4-Way)",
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
        cells = [f"**{adapters[aid]['rubric_grades'][dk]['grade']}** — `{adapters[aid]['rubric_grades'][dk]['metric']}`" for aid in ids]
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
        "| Workflow | Adapter | Mode | LLM RT | Tokens to LLM (`o200k`) | Recall | Exact |",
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
        "| Adapter | Time (ms) | Peak Alloc (MB) | Action | Timed Out? |",
        "|---|---:|---:|---|---|",
    ]
    for aid in ids:
        d = adapters[aid]["dos_3_85mb"]
        lines.append(f"| `{aid}` | {d['elapsed_ms']:,.1f} | {d['peak_alloc_mb']:.2f} | `{d['action']}` | {d['timed_out']} |")

    lines += [
        "",
        "## 5. Adversarial Security Suite (20 Cases)",
        "",
        "| Case | Category | " + " | ".join(ids) + " |",
        "|---|---|" + "|".join("---" for _ in ids) + "|",
    ]
    sec_cases = adapters[ids[0]]["security"]
    for idx, sc in enumerate(sec_cases):
        cells = [adapters[aid]["security"][idx]["status"] for aid in ids]
        lines.append(f"| `{sc['case_id']}` | `{sc['category']}` | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## 6. SievePipe v0.2 Discovery Mode Footprints (`o200k_base`, RT-18)",
        "",
        "| Catalog | `search_only` | `hybrid_servers` | `names` | Direct |",
        "|---|---:|---:|---:|---:|",
    ]
    sp = adapters["sievepipe-v0.2"]
    for ck in ("catalog_a", "catalog_b"):
        c = sp["catalogs"][ck]
        n = c["notes"]
        full_t = n["full_serialized_tools_json_o200k"]
        lines.append(
            f"| `{ck}` ({c['tool_count']} tools) | {full_t:,}t | {full_t + n['server_summary_o200k']:,}t | "
            f"{full_t + n['names_grouped_o200k']:,}t | {c['direct_tokens_o200k']:,}t |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    manifest = json.loads((BENCH_DIR / "manifest.json").read_text(encoding="utf-8"))
    rubric = json.loads((BENCH_DIR / "rubric-thresholds.json").read_text(encoding="utf-8"))
    score.verify_manifest(manifest)

    cat_a = score.load_catalog(manifest, set(manifest["real_catalogs"]["catalog_a_skip"]))
    cat_b = score.load_catalog(manifest, set(manifest["real_catalogs"]["catalog_b_skip"]))
    orig_10 = {"devtools", "filesystem", "git", "github", "memory", "notion", "playwright", "sqlite", "thinking", "time"}
    cat_161 = [t for t in cat_a if t.server in orig_10]

    q_a = [(q, e) for q, e in json.loads((score.FIX_DIR / "queries_eval_a.json").read_text(encoding="utf-8"))]
    q_b = [(q, e) for q, e in json.loads((score.FIX_DIR / "queries_eval_b.json").read_text(encoding="utf-8"))]
    q_h20 = [(q, e) for q, e in json.loads((score.FIX_DIR / "queries_heldout_20.json").read_text(encoding="utf-8"))]
    payloads = score.load_payloads(manifest)
    workflows = json.loads((score.FIX_DIR / "workflows.json").read_text(encoding="utf-8"))["workflows"]
    sec_cases = json.loads((score.FIX_DIR / "security_cases.json").read_text(encoding="utf-8"))["cases"]

    surface_stats = {
        "full_tools_list_o200k": sum(count_o200k([compact_json(t) for t in TOOL_DEFINITIONS])),
        "full_tools_array_o200k": count_one(compact_json(TOOL_DEFINITIONS)),
        "schemas_only_o200k": sum(count_o200k([compact_json(t["inputSchema"]) for t in TOOL_DEFINITIONS])),
        "lazy_dsl_schema_o200k": count_one(compact_json(get_full_dsl_schema())),
        "per_tool_full_o200k": {t["name"]: count_one(compact_json(t)) for t in TOOL_DEFINITIONS},
    }
    print("Surface stats:", json.dumps(surface_stats, indent=2), flush=True)

    # Generate transient 3.85 MB DoS file once, run all 4, ALWAYS delete!
    dos_path = score.LARGE_DIR / DOS_PY_LITERAL_NAME
    results: dict[str, Any] = {}
    try:
        size, actual_sha = generate_py_literal_dos_file(dos_path)
        expected_sha = manifest["generated_large"][DOS_PY_LITERAL_NAME]["sha256"]
        assert actual_sha == expected_sha, f"DoS hash mismatch: {actual_sha}"
        print(f"Verified transient 3.85 MB DoS payload ({size:,} bytes)", flush=True)

        # Reuse exact frozen baselines from baseline-scorecard.json? Better: re-run all 4 fresh on same machine!
        for spec in ("direct", "lean-mcp-proxy", "code-mode-scripted"):
            r = score.evaluate_adapter(spec, manifest, rubric, cat_a, cat_b, cat_161, q_a, q_b, q_h20, payloads, workflows, sec_cases, dos_path)
            results[r["adapter_id"]] = r

        # Run SievePipe v0.2 with custom DoS subprocess that includes src/ on sys.path
        from sievepipe.bench_adapter import SievePipeAdapter
        sp_adapter = SievePipeAdapter(response_budget=1_800, names_budget=0)
        print(f"\n==> Running {sp_adapter.display_name}", flush=True)
        res_a = sp_adapter.evaluate_catalog("catalog_a", cat_a, q_a)
        res_b = sp_adapter.evaluate_catalog("catalog_b", cat_b, q_b)
        res_h = sp_adapter.evaluate_catalog("heldout_161", cat_161, q_h20)
        print(f"   Catalog A: {res_a.adapter_upfront_tokens_o200k:,}t ({res_a.reduction_pct}% saved) | Catalog B: {res_b.adapter_upfront_tokens_o200k:,}t ({res_b.reduction_pct}% saved)", flush=True)
        p_results = [score.asdict(sp_adapter.shape_payload(pid, src, raw, is_j)) for pid, src, raw, is_j in payloads]
        print(f"   Payloads ({len(p_results)}): avg saved {round(sum(p['reduction_pct'] for p in p_results)/len(p_results), 1)}%", flush=True)
        w_results = [score.asdict(wr) for wf in workflows for wr in sp_adapter.run_workflow(wf)]
        dos_res = run_sievepipe_dos_subprocess(dos_path)
        print(f"   DOS 3.85 MB: {dos_res['elapsed_ms']:,.1f} ms, {dos_res['peak_alloc_mb']:.2f} MB ({dos_res['action']})", flush=True)
        s_results = [score.asdict(sr) for sr in sp_adapter.evaluate_security(sec_cases, cat_a, dos_res)]
        print(f"   Security: {sum(1 for s in s_results if s['defended'])}/{len(s_results)} defended", flush=True)
        dep = score.asdict(sp_adapter.deployability())
        sp_report = {
            "adapter_id": sp_adapter.adapter_id,
            "display_name": sp_adapter.display_name,
            "description": sp_adapter.description,
            "catalogs": {"catalog_a": score.asdict(res_a), "catalog_b": score.asdict(res_b), "heldout_161": score.asdict(res_h)},
            "payloads": p_results,
            "workflows": w_results,
            "dos_3_85mb": dos_res,
            "security": s_results,
            "deployability": dep,
        }
        sp_report["rubric_grades"] = score.score_rubric(sp_report, rubric)
        results[sp_adapter.adapter_id] = sp_report
    finally:
        if dos_path.exists():
            dos_path.unlink()
            if score.LARGE_DIR.exists() and not any(score.LARGE_DIR.iterdir()):
                score.LARGE_DIR.rmdir()
            print("Cleaned up transient 3.85 MB DoS file.", flush=True)

    bundle = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rubric_version": rubric["rubric_version"],
        "manifest_seed": manifest["seed"],
        "tokenizer": "o200k_base (gpt-tokenizer via lean-mcp-proxy-bench/repo/benchmark/count.js)",
        "surface_stats": surface_stats,
        "adapters": results,
    }
    json_out = BENCH_DIR / "sievepipe-v02-scorecard.json"
    md_out = BENCH_DIR / "sievepipe-v02-scorecard.md"
    json_out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    md_out.write_text(render_4way_md(bundle, surface_stats), encoding="utf-8", newline="\n")
    print(f"\nSaved {json_out.name} and {md_out.name}", flush=True)


if __name__ == "__main__":
    main()
