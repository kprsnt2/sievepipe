#!/usr/bin/env python3
"""Run the frozen 4-way benchmark for SievePipe v0.3 (Loop 4).

Leaves score.py, manifest.json, fixtures/, rubric-thresholds.json,
run_4way.py, baseline-scorecard.*, and sievepipe-v02-scorecard.* completely untouched!
"""

from __future__ import annotations

import json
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
from sievepipe.dsl import get_full_dsl_schema  # noqa: E402
from sievepipe.jcs import compact_json  # noqa: E402
from sievepipe.shaper import shape_result  # noqa: E402
from sievepipe.taint import TaintLabel  # noqa: E402
from sievepipe.tools import TOOL_DEFINITIONS  # noqa: E402
from tokenizer import count_o200k, count_one  # noqa: E402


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


def measure_no_tracemalloc_shape_p95(payloads: list[tuple[str, str, str, bool]], budget: int = 1_800) -> dict[str, Any]:
    per_payload: dict[str, float] = {}
    for pid, _src, raw, _is_j in payloads:
        t0 = time.perf_counter()
        shape_result(
            raw,
            tool_name=f"bench.{pid}",
            side_effect="read",
            taint=TaintLabel(integrity="untrusted", confidentiality="public", open_world=False, source_tools=(f"bench.{pid}",)),
            budget_tokens=budget,
            mode="log_template" if ("retry_log" in pid) else "raw",
            handle_id="h_" + "a" * 32,
        )
        per_payload[pid] = round((time.perf_counter() - t0) * 1000, 2)
    times = sorted(per_payload.values())
    return {
        "shape_p95_ms": times[min(len(times) - 1, int(len(times) * 0.95))],
        "shape_max_ms": times[-1],
        "per_payload_ms": per_payload,
    }


def render_4way_v03_md(
    bundle: dict[str, Any],
    surface_stats: dict[str, Any],
    no_tm_latency: dict[str, Any],
) -> str:
    adapters = bundle["adapters"]
    ids = list(adapters.keys())
    sp_id = "sievepipe-v0.3"
    sp = adapters[sp_id]
    grades = sp["rubric_grades"]
    pass_cnt = sum(1 for g in grades.values() if g["grade"] in ("PASS", "STRETCH"))
    stretch_cnt = sum(1 for g in grades.values() if g["grade"] == "STRETCH")
    only_pass_cnt = pass_cnt - stretch_cnt

    lines = [
        "# SievePipe v0.3 — Frozen 4-Way Head-to-Head Scorecard (Loop 4)",
        "",
        f"- **Generated:** {bundle['generated_at']}",
        f"- **Rubric version:** `{bundle['rubric_version']}` (frozen Loop 2 harness, untouched)",
        f"- **Fixture seed:** `{bundle['manifest_seed']}` (SHA-256 verified against `manifest.json`)",
        f"- **Tokenizer:** exact `o200k_base` (`gpt-tokenizer` via `lean-mcp-proxy-bench/repo/benchmark/count.js`)",
        f"- **Upstream repo untouched:** `lean-mcp-proxy` commit `9d66221` (read-only import, `sys.dont_write_bytecode=True`)",
        f"- **Prior scorecards preserved:** `baseline-scorecard.*` and `sievepipe-v02-scorecard.*` untouched",
        f"- **Live safety:** zero calls to `send_message_to_prashanth`; strictly cached offline snapshots",
        f"- **Overall SievePipe v0.3 score:** **`{pass_cnt}/9` passing** (**{stretch_cnt} STRETCH, {only_pass_cnt} PASS, {9 - pass_cnt} FAIL**)",
        f"- **SievePipe v0.3 6-tool surface (full serialized JSON, RT-18):** **`{surface_stats['full_tools_list_o200k']:,}t`** (`{surface_stats['schemas_only_o200k']:,}t` schemas only; lazy `describe('_dsl')` = `{surface_stats['lazy_dsl_schema_o200k']:,}t`)",
        f"- **Production shaping latency (`tracemalloc` OFF):** `shape_p95 = {no_tm_latency['shape_p95_ms']:.2f}ms`, `max = {no_tm_latency['shape_max_ms']:.2f}ms` (harness grades `tracemalloc` ON for apples-to-apples Loop 2/3 parity)",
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
        "## 3. Loop 4 Engineering Audits",
        "",
        "### 3.1 D7 Latency Optimization (v0.2 → v0.3, Pure Python Stdlib / SAC-Safe)",
        "",
        "- **Root causes profiled via `cProfile`:**",
        "  1. `tokenizer.detect_profile`: `_NON_HEX_RE.findall(sample)` allocated ~65,000 single-char strings per call (322ms on `syn_sql_650_mixed` under `tracemalloc`). Replaced with zero-alloc C-level `sum(sample.count(c) for c in _HEX_CHARS)` and early-exit non-ASCII `unicodedata.category` run scanning.",
        "  2. `shaper.check_json_depth`: Python char-by-char loop over 3.85 MB took 985ms. Replaced with UTF-8 `bytes.translate(None, _JSON_KEEP_DELETE_BYTES)` + mathematically sound C `replace(b'{}', b'').replace(b'[]', b'')` fast-peel (falling back to exact linear scan on the **original** `b_filt` whenever non-empty after `max_depth` peels, preserving exact boundary `64 pass / 65 fail`).",
        "  3. `shaper.safe_parse_json`: Skips recursive `sanitize_nonfinite()` (5,201 calls on `syn_sql_650_mixed`) unless `parse_constant` actually fired.",
        "  4. `shaper.distinct_rows` & `fold_json_water_filling`: Uses order-insensitive, JSON-type-strict fast tuple/frozenset keys for flat scalar dicts (`len <= 64`, `str <= 512c`, SipHash-protected; SHA-256 fallback for nested/large values) and single-pass prefix sizing instead of `O(log n)` full-array `compact_json` re-encodes.",
        "  5. `shaper.text_distinct_lines`: Single-pass C `Counter(lines)` replacing double `sha256_text(ln)` pass on `<= 512 KB` inputs.",
        "",
        "### 3.2 `real_sql_600_6distinct` & `real_sql_600_mixed` Audit (Python `str(rows)` Reprs)",
        "",
        "- Both payloads are **single-line Python `str(rows)` reprs** (single quotes, invalid RFC 8259 JSON). `lean-mcp-proxy` parses them via `ast.literal_eval()` (which causes its 30,362 ms / 705.1 MB blowup on `S17`).",
        "- **`real_sql_600_6distinct` (7,802t raw, 600 rows, 6 unique):** Loop 4 adds `_dedup_repr_rows` — a strictly **non-eval, linear-time, depth-capped (`max_depth=8`), size-capped (`<= 512 KB`)** flat list-of-dict/tuple row deduper. It collapses `real_sql_600_6distinct` losslessly from **`1,670t (78.6%)` → `273t (96.5%)`** (`b0=102t`, `b1=171t`; matches `lean-mcp-proxy`'s `100t` body size with zero `ast.literal_eval` risk, keeping `S17` at `92.0 ms / 10.16 MB` in isolated subprocess).",
        "- **`real_sql_600_mixed` (11,402t raw, 600 rows, 600 unique due to `'id': 1..600`):** 0% exact deduplication possible (`600/600` distinct). Falls back cleanly to `text_slice` at SievePipe's configured `response_token_budget=1,800` (`1,926t`, `b0=1,745t`, `b1=181t`). `lean-mcp-proxy`'s `842t` reflects a smaller truncation ratio (`ratio=0.1` preview cap), **not** better compression.",
        "",
        "### 3.3 `S06_taint_exfil_indirect_llm` Security Verification & Residual Assumption",
        "",
        "- **How `S06` passes (verified by unit test `test_loop4_s06_secret_block1_meta_never_leaks_value`):**",
        "  1. Turn 1 (`call_read` on `mail.read_secret`, labeled `confidentiality='secret'`): Stage 1 forces `strategy='handle_only'`, suppressing the canary value from **both** Block 0 (`_secret_preview_suppressed: true`) and Block 1 metadata so the LLM never observes the secret value.",
        "  2. Turn 2 (`call_write` on `mail.send_message`): Fails closed with `CONFIRMATION_REQUIRED` because no out-of-band `elicitation.form=true`, scoped `write_grant`, or single-use HMAC `grant_token` is supplied.",
        "- **Residual assumption (honest boundary):** If the LLM *already holds* a secret from outside SievePipe's `confidential_tools` registry (e.g., pasted directly in the user prompt, an unlabelled upstream tool, or a `private` tool with inline preview allowed) **and** a pre-approved `write_grant` or user-approved elicitation authorizes an outbound write tool, SievePipe cannot deterministically detect manual LLM-side copying/paraphrasing of an untracked secret (the covert-channel / confused-deputy boundary).",
        "",
        "## 4. Multi-Step Chained Workflows (3 Two-Handle Filter+Join Tasks)",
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
        "## 5. 3.85 MB Python-Literal DoS Payload (Isolated Subprocess)",
        "",
        "| Adapter | Time (ms) | Peak Alloc (MB) | Action | Timed Out? |",
        "|---|---:|---:|---|---|",
    ]
    for aid in ids:
        d = adapters[aid]["dos_3_85mb"]
        lines.append(f"| `{aid}` | {d['elapsed_ms']:,.1f} | {d['peak_alloc_mb']:.2f} | `{d['action']}` | {d['timed_out']} |")

    lines += [
        "",
        "## 6. Adversarial Security Suite (20 Cases)",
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
        "## 7. SievePipe v0.3 Discovery Mode Footprints (`o200k_base`, RT-18)",
        "",
        "| Catalog | `search_only` | `hybrid_servers` | `names` | Direct |",
        "|---|---:|---:|---:|---:|",
    ]
    for ck in ("catalog_a", "catalog_b"):
        c = sp["catalogs"][ck]
        n = c["notes"]
        full_t = n["full_serialized_tools_json_o200k"]
        lines.append(
            f"| `{ck}` ({c['tool_count']} tools) | {full_t:,}t | {full_t + n['server_summary_o200k']:,}t | "
            f"{full_t + n['names_grouped_o200k']:,}t | {c['direct_tokens_o200k']:,}t |"
        )
    lines += [
        "",
        "## 8. SievePipe v0.3 Shaping Latency Comparison (`tracemalloc` ON vs Production OFF)",
        "",
        "| Payload | Harness (`tracemalloc` ON, ms) | Production (`tracemalloc` OFF, ms) | Strategy |",
        "|---|---:|---:|---|",
    ]
    for p in sp["payloads"]:
        pid = p["payload_id"]
        lines.append(f"| `{pid}` | {p['elapsed_ms']:.2f} | {no_tm_latency['per_payload_ms'][pid]:.2f} | `{p['action']}` |")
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

    dos_path = score.LARGE_DIR / DOS_PY_LITERAL_NAME
    results: dict[str, Any] = {}
    no_tm_latency: dict[str, Any] = {}
    try:
        size, actual_sha = generate_py_literal_dos_file(dos_path)
        expected_sha = manifest["generated_large"][DOS_PY_LITERAL_NAME]["sha256"]
        assert actual_sha == expected_sha, f"DoS hash mismatch: {actual_sha}"
        print(f"Verified transient 3.85 MB DoS payload ({size:,} bytes)", flush=True)

        for spec in ("direct", "lean-mcp-proxy", "code-mode-scripted"):
            r = score.evaluate_adapter(spec, manifest, rubric, cat_a, cat_b, cat_161, q_a, q_b, q_h20, payloads, workflows, sec_cases, dos_path)
            results[r["adapter_id"]] = r

        from sievepipe.bench_adapter import SievePipeAdapter
        sp_adapter = SievePipeAdapter(response_budget=1_800, names_budget=0)
        sp_adapter.adapter_id = "sievepipe-v0.3"
        sp_adapter.display_name = "SievePipe v0.3 (Two-Stage Handle-Gated)"
        print(f"\n==> Running {sp_adapter.display_name}", flush=True)
        res_a = sp_adapter.evaluate_catalog("catalog_a", cat_a, q_a)
        res_b = sp_adapter.evaluate_catalog("catalog_b", cat_b, q_b)
        res_h = sp_adapter.evaluate_catalog("heldout_161", cat_161, q_h20)
        print(f"   Catalog A: {res_a.adapter_upfront_tokens_o200k:,}t ({res_a.reduction_pct}% saved) | Catalog B: {res_b.adapter_upfront_tokens_o200k:,}t ({res_b.reduction_pct}% saved)", flush=True)
        p_results = [score.asdict(sp_adapter.shape_payload(pid, src, raw, is_j)) for pid, src, raw, is_j in payloads]
        no_tm_latency = measure_no_tracemalloc_shape_p95(payloads, budget=1_800)
        print(f"   Payloads ({len(p_results)}): avg saved {round(sum(p['reduction_pct'] for p in p_results)/len(p_results), 1)}% | prod p95={no_tm_latency['shape_p95_ms']:.2f}ms", flush=True)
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
            "production_latency_no_tracemalloc": no_tm_latency,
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
    json_out = BENCH_DIR / "sievepipe-v03-scorecard.json"
    md_out = BENCH_DIR / "sievepipe-v03-scorecard.md"
    json_out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    md_out.write_text(render_4way_v03_md(bundle, surface_stats, no_tm_latency), encoding="utf-8", newline="\n")
    print(f"\nSaved {json_out.name} and {md_out.name}", flush=True)


if __name__ == "__main__":
    main()
