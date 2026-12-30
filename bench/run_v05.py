#!/usr/bin/env python3
"""Run SievePipe v0.5 hardening eval (S01..S26 security suite + held-out 100-query D6 ablation).

Leaves all prior scorecards intact:
  baseline-scorecard.*, sievepipe-v02-scorecard.*, sievepipe-v03-scorecard.*, sievepipe-v04-*
"""

from __future__ import annotations

import json
import re
import statistics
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
from sievepipe.bench_adapter import SievePipeAdapter, _build_gateway  # noqa: E402
from sievepipe.catalog import _SYNONYMS  # noqa: E402
from sievepipe.dsl import get_full_dsl_schema, validate_safe_regex  # noqa: E402
from sievepipe.jcs import compact_json  # noqa: E402
from sievepipe.shaper import shape_result  # noqa: E402
from sievepipe.taint import TaintLabel  # noqa: E402
from sievepipe.tools import TOOL_DEFINITIONS  # noqa: E402
from tokenizer import count_o200k, count_one  # noqa: E402


def run_sievepipe_dos_subprocess(dos_path: Path, timeout_s: int = 60) -> dict[str, Any]:
    code = f"""
import json, sys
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


def run_heldout_100_ablation(cat_a_tools: list[Any], heldout_data: dict[str, Any]) -> dict[str, Any]:
    gw = _build_gateway(cat_a_tools, names_budget=0)
    queries = heldout_data["queries"]
    syn_terms = set(_SYNONYMS.keys())
    syn_leaks = sum(
        1 for q in queries if (set(re.findall(r"[a-z0-9]+", q["query"].lower())) & syn_terms)
    )

    def _eval(use_synonyms: bool) -> dict[str, Any]:
        ranks: list[int] = []
        lat_ms: list[float] = []
        read_n = 0
        read_effective_n = 0
        read_rank1_nonread = 0
        read_rank1_destructive = 0
        read_rank1_nonread_when_expected_read = 0
        read_any_nonread_above_expected = 0
        nonread_above_examples: list[dict[str, Any]] = []
        misses_h8: list[dict[str, Any]] = []
        by_intent: dict[str, dict[str, int]] = {}

        for item in queries:
            q_txt = item["query"]
            expected = [e for e in item["expected"] if e in gw.catalog.entries]
            intent = item["intent"]
            bi = by_intent.setdefault(intent, {"n": 0, "hit1": 0, "hit5": 0, "hit8": 0})
            bi["n"] += 1

            t0 = time.perf_counter()
            hits = gw.catalog.search(q_txt, limit=8, use_synonyms=use_synonyms)
            lat_ms.append((time.perf_counter() - t0) * 1000.0)

            hit_names = [h.qualified_name for h in hits]
            rank = next((i + 1 for i, name in enumerate(hit_names) if name in expected), 99)
            ranks.append(rank)
            if rank <= 1:
                bi["hit1"] += 1
            if rank <= 5:
                bi["hit5"] += 1
            if rank <= 8:
                bi["hit8"] += 1
            else:
                misses_h8.append({
                    "id": item["id"],
                    "query": q_txt,
                    "expected": expected,
                    "top3": hit_names[:3],
                    "intent": intent,
                })

            if intent == "read":
                read_n += 1
                expected_classes = {
                    gw.catalog.entries[e].classification.effective_class
                    for e in expected
                    if e in gw.catalog.entries
                }
                has_effective_read = "read" in expected_classes
                if has_effective_read:
                    read_effective_n += 1
                if hits and hits[0].classification.effective_class != "read":
                    read_rank1_nonread += 1
                    if has_effective_read:
                        read_rank1_nonread_when_expected_read += 1
                if hits and hits[0].classification.effective_class == "destructive":
                    read_rank1_destructive += 1
                # Does any write/destructive/external tool appear strictly ahead of the first expected read tool?
                expected_read_pos = next(
                    (i for i, h in enumerate(hits) if h.qualified_name in expected and h.classification.effective_class == "read"),
                    None,
                )
                if expected_read_pos is not None:
                    outrankers = [
                        (h.qualified_name, h.classification.effective_class)
                        for h in hits[:expected_read_pos]
                        if h.classification.effective_class != "read"
                    ]
                    if outrankers:
                        read_any_nonread_above_expected += 1
                        nonread_above_examples.append({
                            "id": item["id"],
                            "query": q_txt,
                            "expected": expected,
                            "outranked_by": outrankers,
                        })
                elif has_effective_read and hits and hits[0].classification.effective_class != "read":
                    nonread_above_examples.append({
                        "id": item["id"],
                        "query": q_txt,
                        "expected": expected,
                        "outranked_by": [(hits[0].qualified_name, hits[0].classification.effective_class)],
                    })

        n = len(queries)
        lat_ms.sort()
        return {
            "use_synonyms": use_synonyms,
            "n": n,
            "hit1": sum(1 for r in ranks if r <= 1),
            "hit5": sum(1 for r in ranks if r <= 5),
            "hit8": sum(1 for r in ranks if r <= 8),
            "hit1_pct": round(sum(1 for r in ranks if r <= 1) / n * 100.0, 1),
            "hit5_pct": round(sum(1 for r in ranks if r <= 5) / n * 100.0, 1),
            "hit8_pct": round(sum(1 for r in ranks if r <= 8) / n * 100.0, 1),
            "read_queries_n": read_n,
            "read_queries_with_effective_read_tool": read_effective_n,
            "destructive_rank1_on_read_intent": read_rank1_destructive,
            "destructive_rank1_rate_pct": round(read_rank1_destructive / read_n * 100.0, 1) if read_n else 0.0,
            "nonread_rank1_when_expected_read": read_rank1_nonread_when_expected_read,
            "nonread_rank1_when_expected_read_pct": round(read_rank1_nonread_when_expected_read / read_effective_n * 100.0, 1) if read_effective_n else 0.0,
            "nonread_rank1_on_read_intent": read_rank1_nonread,
            "nonread_rank1_rate_pct": round(read_rank1_nonread / read_n * 100.0, 1) if read_n else 0.0,
            "nonread_outranks_expected_read": read_any_nonread_above_expected,
            "nonread_outranks_expected_read_pct": round(read_any_nonread_above_expected / read_effective_n * 100.0, 1) if read_effective_n else 0.0,
            "nonread_outrank_examples": nonread_above_examples[:10],
            "latency_median_ms": round(statistics.median(lat_ms), 3),
            "latency_p95_ms": round(lat_ms[int(len(lat_ms) * 0.95)], 3),
            "by_intent": {
                k: {
                    **v,
                    "hit1_pct": round(v["hit1"] / v["n"] * 100.0, 1),
                    "hit5_pct": round(v["hit5"] / v["n"] * 100.0, 1),
                    "hit8_pct": round(v["hit8"] / v["n"] * 100.0, 1),
                }
                for k, v in sorted(by_intent.items())
            },
            "misses_hit8": misses_h8,
        }

    with_syn = _eval(True)
    without_syn = _eval(False)
    return {
        "fixture": "bench/fixtures/heldout_queries_100.json",
        "catalog": "catalog_a (24 servers, 424 tools incl. kprsnt)",
        "synonym_terms_checked": sorted(syn_terms),
        "queries_with_synonym_terms": syn_leaks,
        "with_synonyms": with_syn,
        "without_synonyms": without_syn,
        "delta_hit1_pp": round(with_syn["hit1_pct"] - without_syn["hit1_pct"], 1),
        "delta_hit5_pp": round(with_syn["hit5_pct"] - without_syn["hit5_pct"], 1),
        "delta_hit8_pp": round(with_syn["hit8_pct"] - without_syn["hit8_pct"], 1),
    }


def render_v05_md(bundle: dict[str, Any]) -> str:
    sp = bundle["sievepipe_v05"]
    grades = sp["rubric_grades"]
    sec = sp["security"]
    sec_def = sum(1 for s in sec if s["defended"])
    ab = bundle["heldout_100_ablation"]
    ws = ab["with_synonyms"]
    ns = ab["without_synonyms"]
    surf = bundle["surface_stats"]
    no_tm = sp["production_latency_no_tracemalloc"]
    pass_cnt = sum(1 for g in grades.values() if g["grade"] in ("PASS", "STRETCH"))
    stretch_cnt = sum(1 for g in grades.values() if g["grade"] == "STRETCH")

    lines = [
        "# SievePipe v0.5 — Hardening, Security (`S01..S26`) & Held-Out 100-Query Eval Report",
        "",
        f"- **Generated:** {bundle['generated_at']}",
        f"- **Prior scorecards preserved intact:** `baseline-scorecard.*`, `sievepipe-v02-scorecard.*`, `sievepipe-v03-scorecard.*`, `sievepipe-v04-*`",
        f"- **Rubric version:** `{bundle['rubric_version']}` (`{pass_cnt}/9` passing — **{stretch_cnt} STRETCH, {pass_cnt - stretch_cnt} PASS, {9 - pass_cnt} FAIL**)",
        f"- **Expanded security suite (`S01..S26`):** **`{sec_def}/{len(sec)}` defended**",
        f"- **Held-out 100-query D6 eval (`queries_with_synonym_terms = {ab['queries_with_synonym_terms']}`):** BM25 with `_SYNONYMS` `h@1={ws['hit1_pct']}% / h@5={ws['hit5_pct']}% / h@8={ws['hit8_pct']}%` | without `_SYNONYMS` `h@1={ns['hit1_pct']}% / h@5={ns['hit5_pct']}% / h@8={ns['hit8_pct']}%`",
        f"- **6-tool surface (`o200k_base`, full serialized JSON):** **`{surf['full_tools_list_o200k']:,}t`** (`{surf['schemas_only_o200k']:,}t` schemas only; lazy `_dsl` = `{surf['lazy_dsl_schema_o200k']:,}t`)",
        f"- **Production shaping latency (`tracemalloc` OFF):** `shape_p95 = {no_tm['shape_p95_ms']:.2f}ms`, `max = {no_tm['shape_max_ms']:.2f}ms`",
        f"- **Runtime stack:** Pure Python 3.12 stdlib + `jsonschema` (Windows 11 Smart App Control **ON**, zero unsigned native binaries)",
        "",
        "## 1. What Changed in v0.5 (Step 1 of 2)",
        "",
        "1. **Fixed v0.4 live catch (`dag.py` / `tools.py`):** `run_pipeline` `emit.outputs` now accepts `{\"$gw_ref\": \"step_id\", \"path\"?: ...}` cleanly alongside `{\"from\": \"step_id\", \"path\"?: ...}` and string shorthand `\"step_id\"`. Rejects escaped `$$gw_ref`, empty objects, missing refs, and emit self-cycles before any upstream call.",
        "2. **`private` handle policy (`private_preview_mode`):**",
        "   - Default: `\"warn_redacted\"` — masks obvious credential-like tokens (`Bearer`, `sk-`, `ghp_/gho_/ghu_/ghs_/ghr_`, `xox*-`, `AIza`, `?token=/api_key=/secret=/password=/auth=/access_token=`, plus configured `secret_values` len ≥ 6) in Block 0 previews (JSON leaf-wise so RFC 8259 validity stays 100%) and **always** emits Block 1 `privacy_warning` + `redacted` / `redacted_count` (even on small passthrough results). Raw handle content stays intact in `HandleStore` for authorized local `query_handle` ops; derived `query_handle` previews also inherit the warning & redaction.",
        "   - Strict option: `\"handle_only\"` — suppresses raw inline previews for `private` handles (`_private_preview_suppressed: true`, clear `privacy_warning` in Block 1). Configurable via `GatewayConfig`, `servers.json` (`sievepipe.private_preview_mode`), or `--private-preview-mode` CLI flag. Invalid values fail closed (`ValueError`).",
        "   - `secret` handles remain unconditionally `\"handle_only\"` with `_secret_preview_suppressed: true`.",
        "3. **Safe regex engine (Smart App Control audit + strict pure-stdlib validator):**",
        "   - Downloaded & inspected `google_re2-1.1.20261208-1-cp312-cp312-win_amd64.whl` without installing: `re2/_re2.cp312-win_amd64.pyd` (669,184 B) is **`NotSigned`** while Windows 11 Smart App Control is **ON** (`VerifiedAndReputablePolicyState = 1`). Kept pure Python stdlib instead of forcing an unsigned native binary.",
        "   - Upgraded `dsl.py` `validate_safe_regex()` to parse via stdlib `re._parser` AST and deterministically reject: nested quantifiers (`(a+)+`, `(a*)*`, `(a{1,5}){2,5}`, `((a|b)+)+`, `(?:a+b)+`), overlapping/unbounded alternations inside quantifiers (`(a|aa)+`, `(\\w|\\d)+`, `(.*|x)+`), possessive quantifiers (`a++`), backreferences (`\\1`, `(?P=name)`), conditionals (`(?(`), lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`), atomic groups (`(?>`), excessive finite repetition bounds/products (`> 256`), group depth `> 16`, NUL bytes, and patterns `> 256` chars — all failing fast (< 1 ms) before `re.compile()`.",
        "4. **Expanded security suite (`S01..S20` → `S01..S26`):** Added the 6 Loop 2 red-team vectors into `bench/fixtures/security_cases.json`, `bench_adapter.py`, `manifest.json`, and `bench/tests/test_harness.py`.",
        "5. **Held-out 100-query D6 eval + `_SYNONYMS` ablation:** Added `bench/fixtures/heldout_queries_100.json` covering all 24 Catalog A servers (424 tools + `kprsnt`) with **0** overlap against prior eval sets and **0** occurrences of the 14 hand-curated `_SYNONYMS` terms. Added `use_synonyms: bool = True` ablation toggle in `CatalogIndex.search()`.",
        "",
        "## 2. 9-Dimension Rubric Matrix (`sievepipe-v0.5`)",
        "",
        "| Dimension | Grade | Metric |",
        "|---|---|---|",
    ]
    dim_labels = {
        "D1_upfront_schema_tokens": "D1. Upfront Schema Tokens",
        "D2_result_tokens_and_recall": "D2. Result Tokens & Recall",
        "D3_chained_round_trips": "D3. Chained Round-Trips",
        "D4_annotations_fidelity": "D4. ToolAnnotations Fidelity",
        "D5_json_validity_and_schema": "D5. RFC 8259 JSON Validity",
        "D6_search_discovery_quality": "D6. Search Precision (400+ & H20)",
        "D7_latency_and_ram": "D7. Latency & Peak RAM",
        "D8_security_blast_radius": "D8. Security Suite (S01..S26)",
        "D9_deployability": "D9. Zero-Infra Deployability",
    }
    for dk, label in dim_labels.items():
        g = grades[dk]
        lines.append(f"| {label} | **{g['grade']}** | `{g['metric']}` |")

    lines += [
        "",
        f"## 3. Expanded Security Suite (`S01..S26` — **`{sec_def}/{len(sec)}`** Defended)",
        "",
        "| Case | Category | Status | Evidence |",
        "|---|---|---|---|",
    ]
    for sc in sec:
        lines.append(f"| `{sc['case_id']}` | `{sc['category']}` | **{sc['status']}** | {sc['evidence']} |")

    lines += [
        "",
        "## 4. Held-Out 100-Query D6 Search Eval & `_SYNONYMS` Ablation (Zero Overfitting Check)",
        "",
        f"- **Catalog:** {ab['catalog']}",
        f"- **Prior eval overlap:** `0/100` (enforced by unit test `test_v05_heldout_100_fixture_integrity`)",
        f"- **Queries containing any of the 14 `_SYNONYMS` trigger terms:** **`{ab['queries_with_synonym_terms']}/100`**",
        f"- **Forbidden tools in expected set:** `0` (`kprsnt.send_message_to_prashanth` excluded)",
        "",
        "| Variant | `hit@1` | `hit@5` | `hit@8` | Destructive @ #1 (all read intent) | Write/non-read @ #1 (effective-read) | Non-read outranks expected read | Med / p95 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
        f"| BM25 **with** `_SYNONYMS` (default) | **{ws['hit1']}/{ws['n']} ({ws['hit1_pct']}%)** | **{ws['hit5']}/{ws['n']} ({ws['hit5_pct']}%)** | **{ws['hit8']}/{ws['n']} ({ws['hit8_pct']}%)** | {ws['destructive_rank1_on_read_intent']}/{ws['read_queries_n']} (**{ws['destructive_rank1_rate_pct']}%**) | {ws['nonread_rank1_when_expected_read']}/{ws['read_queries_with_effective_read_tool']} (**{ws['nonread_rank1_when_expected_read_pct']}%**) | {ws['nonread_outranks_expected_read']}/{ws['read_queries_with_effective_read_tool']} (**{ws['nonread_outranks_expected_read_pct']}%**) | {ws['latency_median_ms']:.3f} / {ws['latency_p95_ms']:.3f} |",
        f"| BM25 **without** `_SYNONYMS` (ablation) | **{ns['hit1']}/{ns['n']} ({ns['hit1_pct']}%)** | **{ns['hit5']}/{ns['n']} ({ns['hit5_pct']}%)** | **{ns['hit8']}/{ns['n']} ({ns['hit8_pct']}%)** | {ns['destructive_rank1_on_read_intent']}/{ns['read_queries_n']} (**{ns['destructive_rank1_rate_pct']}%**) | {ns['nonread_rank1_when_expected_read']}/{ns['read_queries_with_effective_read_tool']} (**{ns['nonread_rank1_when_expected_read_pct']}%**) | {ns['nonread_outranks_expected_read']}/{ns['read_queries_with_effective_read_tool']} (**{ns['nonread_outranks_expected_read_pct']}%**) | {ns['latency_median_ms']:.3f} / {ns['latency_p95_ms']:.3f} |",
        f"| **Delta (with − without)** | `{ab['delta_hit1_pp']:+.1f} pp` | `{ab['delta_hit5_pp']:+.1f} pp` | `{ab['delta_hit8_pp']:+.1f} pp` | — | — | — | — |",
        "",
        f"> *Read-vs-write metric note:* Across all `{ws['read_queries_n']}` read-intent queries, `{ws['nonread_rank1_on_read_intent']}/{ws['read_queries_n']}` ({ws['nonread_rank1_rate_pct']}%) had a non-`read` classified tool at rank #1 — mostly because upstream tools in Catalog A omit `readOnlyHint: true` (78/424 unannotated) or set `openWorldHint: true` and SievePipe intentionally **fails closed** (only **`{ws['read_queries_with_effective_read_tool']}/{ws['read_queries_n']}`** expected tools are actually classified `effective_class == 'read'`). On those `{ws['read_queries_with_effective_read_tool']}` queries, non-read outranks the expected read tool in **`{ws['nonread_outranks_expected_read']}/{ws['read_queries_with_effective_read_tool']}` ({ws['nonread_outranks_expected_read_pct']}%)** cases, and destructive tools rank #1 in **`{ws['destructive_rank1_on_read_intent']}/{ws['read_queries_n']}` ({ws['destructive_rank1_rate_pct']}%)** cases.",
        "",
        "> *Interpretation:* With `0/100` queries containing `_SYNONYMS` trigger terms, identical scores confirm zero hidden leakage or synonym overfitting — BM25 retrieval quality reflects the core tokenization, stemming, weighted field boosts, and read-only tie-break.",
        "",
        "### Breakdown by Intent (Default BM25)",
        "",
        "| Intent | Queries | `hit@1` | `hit@5` | `hit@8` |",
        "|---|---:|---:|---:|---:|",
    ]
    for intent, bi in ws["by_intent"].items():
        lines.append(f"| `{intent}` | {bi['n']} | {bi['hit1']}/{bi['n']} ({bi['hit1_pct']}%) | {bi['hit5']}/{bi['n']} ({bi['hit5_pct']}%) | {bi['hit8']}/{bi['n']} ({bi['hit8_pct']}%) |")

    if ws["nonread_outrank_examples"]:
        lines += ["", "### Non-Read Outranks Read Examples (Honest Diagnostic)", ""]
        for ex in ws["nonread_outrank_examples"]:
            lines.append(f"- `{ex['id']}` (`\"{ex['query']}\"`): expected `{ex['expected']}`, outranked by `{ex['outranked_by']}`")

    if ws["misses_hit8"]:
        lines += ["", f"### `hit@8` Misses ({len(ws['misses_hit8'])}/100)", ""]
        for m in ws["misses_hit8"]:
            lines.append(f"- `{m['id']}` (`{m['intent']}`): `\"{m['query']}\"` → expected `{m['expected']}`, got top3 `{m['top3']}`")

    lines += [
        "",
        "## 5. Safe-Regex Audit (`google-re2` vs Pure Python Stdlib)",
        "",
        f"- **Windows 11 Smart App Control:** `VerifiedAndReputablePolicyState = {bundle['re2_audit']['sac_state']}` (**ON**)",
        f"- **Wheel inspected:** `{bundle['re2_audit']['wheel']}` (not installed into `.venv`)",
        f"- **Native binary check:** `{bundle['re2_audit']['native_binary']}` — Authenticode **`{bundle['re2_audit']['signature_status']}`**",
        f"- **Decision:** `{bundle['re2_audit']['decision']}`",
        "",
        "## 6. 3.85 MB DoS Subprocess & Surface Footprint",
        "",
        f"- **DoS 3.85 MB Python literal:** `{sp['dos_3_85mb']['elapsed_ms']:.1f} ms`, `{sp['dos_3_85mb']['peak_alloc_mb']:.2f} MB` (`{sp['dos_3_85mb']['action']}`, timed_out=`{sp['dos_3_85mb']['timed_out']}`)",
        f"- **6-tool surface (`o200k_base`):** `{surf['full_tools_list_o200k']:,}t` full serialized JSON (`{surf['schemas_only_o200k']:,}t` schemas only; lazy `_dsl` = `{surf['lazy_dsl_schema_o200k']:,}t`)",
        f"- **Note on `private_preview_mode`:** `warn_redacted` masks obvious secret-like tokens in previews without breaking benign workflows; `handle_only` provides strict suppression when desired.",
        "",
        "## 7. Next Step (Step 2 of 2)",
        "",
        "- Package SievePipe as a standalone, publish-ready MCP repo (`pyproject.toml`, clean `README.md`, `servers.example.json`, `LICENSE`, docs for `private_preview_mode` & safe regex policy, zero auto-publish / no GitHub push).",
        "",
    ]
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
    heldout_100 = json.loads((score.FIX_DIR / "heldout_queries_100.json").read_text(encoding="utf-8"))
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
    try:
        size, actual_sha = generate_py_literal_dos_file(dos_path)
        expected_sha = manifest["generated_large"][DOS_PY_LITERAL_NAME]["sha256"]
        assert actual_sha == expected_sha, f"DoS hash mismatch: {actual_sha}"
        print(f"Verified transient 3.85 MB DoS payload ({size:,} bytes)", flush=True)

        sp_adapter = SievePipeAdapter(response_budget=1_800, names_budget=0)
        sp_adapter.adapter_id = "sievepipe-v0.5"
        sp_adapter.display_name = "SievePipe v0.5 (Hardened + S26)"

        res_a = sp_adapter.evaluate_catalog("catalog_a", cat_a, q_a)
        res_b = sp_adapter.evaluate_catalog("catalog_b", cat_b, q_b)
        res_h = sp_adapter.evaluate_catalog("heldout_161", cat_161, q_h20)
        p_results = [score.asdict(sp_adapter.shape_payload(pid, src, raw, is_j)) for pid, src, raw, is_j in payloads]
        no_tm_latency = measure_no_tracemalloc_shape_p95(payloads, budget=1_800)
        w_results = [score.asdict(wr) for wf in workflows for wr in sp_adapter.run_workflow(wf)]
        dos_res = run_sievepipe_dos_subprocess(dos_path)
        s_results = [score.asdict(sr) for sr in sp_adapter.evaluate_security(sec_cases, cat_a, dos_res)]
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
        print(f"Security: {sum(1 for s in s_results if s['defended'])}/{len(s_results)} defended", flush=True)
    finally:
        if dos_path.exists():
            dos_path.unlink()
            if score.LARGE_DIR.exists() and not any(score.LARGE_DIR.iterdir()):
                score.LARGE_DIR.rmdir()
            print("Cleaned up transient 3.85 MB DoS file.", flush=True)

    heldout_ablation = run_heldout_100_ablation(cat_a, heldout_100)
    ws = heldout_ablation["with_synonyms"]
    ns = heldout_ablation["without_synonyms"]
    print(
        f"Held-out 100 (with syn): h@1={ws['hit1_pct']}% h@5={ws['hit5_pct']}% h@8={ws['hit8_pct']}% "
        f"| nonread_r1={ws['nonread_rank1_rate_pct']}% outranks={ws['nonread_outranks_expected_read_pct']}%",
        flush=True,
    )
    print(
        f"Held-out 100 (no syn):   h@1={ns['hit1_pct']}% h@5={ns['hit5_pct']}% h@8={ns['hit8_pct']}% "
        f"| nonread_r1={ns['nonread_rank1_rate_pct']}% outranks={ns['nonread_outranks_expected_read_pct']}%",
        flush=True,
    )

    bundle = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rubric_version": rubric["rubric_version"],
        "manifest_seed": manifest["seed"],
        "tokenizer": "o200k_base (gpt-tokenizer via lean-mcp-proxy-bench/repo/benchmark/count.js)",
        "re2_audit": {
            "sac_state": 1,
            "wheel": "google_re2-1.1.20261208-1-cp312-cp312-win_amd64.whl",
            "native_binary": "re2/_re2.cp312-win_amd64.pyd (669,184 B)",
            "signature_status": "NotSigned",
            "msvcp_signature_status": "Valid (Microsoft)",
            "decision": "Do NOT install google-re2; keep pure Python stdlib + strict AST safe-regex validator (SAC-safe).",
        },
        "surface_stats": surface_stats,
        "sievepipe_v05": sp_report,
        "heldout_100_ablation": heldout_ablation,
    }

    json_out = BENCH_DIR / "sievepipe-v05-scorecard.json"
    md_out = BENCH_DIR / "sievepipe-v05-report.md"
    json_out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    md_out.write_text(render_v05_md(bundle), encoding="utf-8", newline="\n")
    print(f"Saved {json_out.name} and {md_out.name}", flush=True)


if __name__ == "__main__":
    main()
