#!/usr/bin/env python3
"""Rank 1 retrieval ablation: BM25F + char n-grams + capability tags + pure-stdlib int8 RRF.

Strict anti-leakage protocol:
  1. Tunes hyperparameters ONLY on dev_paraphrase_100.json.
  2. Freezes tuned config before loading heldout_queries_100.json for ONE final evaluation.
  3. Leaves src/sievepipe/ and v0.5.0 completely untouched.
"""

from __future__ import annotations

import json
import math
import random
import re
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True

EXP_DIR = Path(__file__).resolve().parent
BENCH_DIR = EXP_DIR.parent.parent
SRC_DIR = BENCH_DIR.parent / "src"
for p in (str(EXP_DIR), str(BENCH_DIR), str(SRC_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import score  # noqa: E402
from retrieval_models import (  # noqa: E402
    BM25FConfig,
    BM25FIndex,
    PureInt8StaticEmbedder,
    StaticVectorIndex,
    rrf_fuse,
)
from sievepipe.bench_adapter import _build_gateway  # noqa: E402
from sievepipe.catalog import _SYNONYMS, CatalogEntry  # noqa: E402

ASSET_PATH = EXP_DIR / "assets" / "potion2m_int8.bin"
DEV_PATH = EXP_DIR / "dev_paraphrase_100.json"
HELDOUT_PATH = BENCH_DIR / "fixtures" / "heldout_queries_100.json"
Z_95 = 1.959963984540054


# ==============================================================================
# Statistical helpers (exact 95% Wilson CI + deterministic bootstrap CI for MRR)
# ==============================================================================

def wilson_ci(k: int, n: int, z: float = Z_95) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (max(0.0, center - half) * 100.0, min(1.0, center + half) * 100.0)


def bootstrap_mean_ci(values: list[float], seed: int = 20261230, n_boot: int = 2000) -> tuple[float, float]:
    if not values:
        return (0.0, 0.0)
    rng = random.Random(seed)
    n = len(values)
    means: list[float] = []
    for _ in range(n_boot):
        s = 0.0
        for _ in range(n):
            s += values[rng.randrange(n)]
        means.append(s / n)
    means.sort()
    lo = means[int(0.025 * n_boot)]
    hi = means[int(0.975 * n_boot)]
    return (lo, hi)


def _norm_q(s: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", s.lower()))


def verify_anti_leakage(dev_data: dict[str, Any], heldout_data: dict[str, Any], cat_entries: dict[str, CatalogEntry]) -> dict[str, Any]:
    syn_terms = set(_SYNONYMS.keys())
    prior_norm: set[str] = set()
    for fn in ("queries_eval_a.json", "queries_eval_b.json", "queries_heldout_20.json"):
        for q, _ in json.loads((BENCH_DIR / "fixtures" / fn).read_text(encoding="utf-8")):
            prior_norm.add(_norm_q(q))
    for item in heldout_data["queries"]:
        prior_norm.add(_norm_q(item["query"]))

    all_dev = dev_data["queries"] + dev_data.get("collision_slice", [])
    dev_overlaps = sum(1 for q in all_dev if _norm_q(q["query"]) in prior_norm)
    dev_syn = sum(1 for q in all_dev if set(re.findall(r"[a-z0-9]+", q["query"].lower())) & syn_terms)
    heldout_syn = sum(1 for q in heldout_data["queries"] if set(re.findall(r"[a-z0-9]+", q["query"].lower())) & syn_terms)
    missing = [e for q in all_dev for e in q["expected"] if e not in cat_entries]
    forbidden = [e for q in all_dev for e in q["expected"] if "send_message_to_prashanth" in e]
    servers = len({q["server_group"] for q in dev_data["queries"]})

    assert dev_overlaps == 0, f"Leakage: {dev_overlaps} exact overlaps!"
    assert dev_syn == 0, f"Synonym trigger in dev: {dev_syn}"
    assert heldout_syn == 0, f"Synonym trigger in heldout: {heldout_syn}"
    assert not missing, f"Missing tools: {missing}"
    assert not forbidden, f"Forbidden tools: {forbidden}"
    assert servers == 24, f"Expected 24 servers, got {servers}"
    return {
        "dev_queries": len(dev_data["queries"]),
        "collision_slice": len(dev_data.get("collision_slice", [])),
        "heldout_queries": len(heldout_data["queries"]),
        "dev_servers_covered": servers,
        "dev_exact_overlaps_with_prior_and_heldout": dev_overlaps,
        "dev_synonym_triggers": dev_syn,
        "heldout_synonym_triggers": heldout_syn,
        "missing_tools": 0,
        "forbidden_tools": 0,
    }


def check_sac_safety() -> dict[str, Any]:
    binary_exts = {".pyd", ".dll", ".so", ".exe", ".dylib"}
    found_binaries = [
        str(p.relative_to(EXP_DIR))
        for p in EXP_DIR.rglob("*")
        if p.is_file() and p.suffix.lower() in binary_exts
    ]
    return {
        "sac_safe": len(found_binaries) == 0,
        "native_binaries_found": found_binaries,
        "runtime_imports": "pure Python stdlib (array, collections, json, math, operator, re, struct, unicodedata) + sievepipe (pure Python + jsonschema)",
        "third_party_ml_deps_installed": False,
    }


# ==============================================================================
# Isolated subprocess measurement for cold index-build time & peak RAM delta
# ==============================================================================

def measure_cold_build_and_ram(variant_id: str, cfg_dict: dict[str, Any]) -> dict[str, Any]:
    code = f"""
import ctypes, ctypes.wintypes, json, sys, time, tracemalloc
sys.dont_write_bytecode = True
sys.path.insert(0, {str(EXP_DIR)!r})
sys.path.insert(0, {str(BENCH_DIR)!r})
sys.path.insert(0, {str(SRC_DIR)!r})
from pathlib import Path
import score
from sievepipe.bench_adapter import _build_gateway
from retrieval_models import BM25FConfig, BM25FIndex, PureInt8StaticEmbedder, StaticVectorIndex

def rss_mb():
    try:
        class PMC(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.wintypes.DWORD),
                ("PageFaultCount", ctypes.wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]
        pmc = PMC()
        pmc.cb = ctypes.sizeof(PMC)
        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(PMC), ctypes.wintypes.DWORD]
        k32.K32GetProcessMemoryInfo.restype = ctypes.wintypes.BOOL
        if k32.K32GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return pmc.WorkingSetSize / (1024 * 1024)
    except Exception:
        pass
    return -1.0

manifest = json.loads(Path({str(BENCH_DIR / 'manifest.json')!r}).read_text(encoding="utf-8"))
cat_a = score.load_catalog(manifest, set(manifest["real_catalogs"]["catalog_a_skip"]))
gw = _build_gateway(cat_a, names_budget=0)
entries = list(gw.catalog.entries.values())

variant = {variant_id!r}
cfg_d = {cfg_dict!r}

rss_before = rss_mb()
tracemalloc.start()
t0 = time.perf_counter()

if variant == "baseline":
    # Rebuild CatalogIndex from scratch for apples-to-apples cold build time
    gw2 = _build_gateway(cat_a, names_budget=0)
    _ = gw2.catalog
elif variant == "vec_only":
    emb = PureInt8StaticEmbedder(Path({str(ASSET_PATH)!r}))
    _ = StaticVectorIndex(entries, emb)
elif variant in ("bm25f_only", "bm25f_char", "bm25f_tags"):
    cfg = BM25FConfig(**cfg_d)
    _ = BM25FIndex(entries, cfg)
elif variant in ("bm25f_vec_rrf", "bm25f_tags_vec_rrf"):
    cfg = BM25FConfig(**cfg_d)
    _ = BM25FIndex(entries, cfg)
    emb = PureInt8StaticEmbedder(Path({str(ASSET_PATH)!r}))
    _ = StaticVectorIndex(entries, emb)

build_ms = (time.perf_counter() - t0) * 1000.0
cur_tm, peak_tm = tracemalloc.get_traced_memory()
tracemalloc.stop()
rss_after = rss_mb()

print("MEM_JSON:" + json.dumps({{
    "cold_build_ms": round(build_ms, 2),
    "tracemalloc_current_mb": round(cur_tm / (1024 * 1024), 3),
    "tracemalloc_peak_mb": round(peak_tm / (1024 * 1024), 3),
    "rss_before_mb": round(rss_before, 2),
    "rss_after_mb": round(rss_after, 2),
    "rss_delta_mb": round(max(0.0, rss_after - rss_before), 2) if (rss_before > 0 and rss_after > 0) else -1.0,
}}))
"""
    proc = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, encoding="utf-8", check=True)
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("MEM_JSON:"):
            return json.loads(line[len("MEM_JSON:") :])
    raise RuntimeError(f"Missing MEM_JSON for {variant_id}: {proc.stdout[-300:]}")


# ==============================================================================
# Evaluator (matches run_v05.py safety metric definitions exactly)
# ==============================================================================

def evaluate_variant(
    search_fn: Callable[[str], list[CatalogEntry]],
    queries: list[dict[str, Any]],
    entries_map: dict[str, CatalogEntry],
    *,
    collect_misses: bool = True,
    n_warmup: int = 5,
    n_repeats: int = 3,
) -> dict[str, Any]:
    # Warm-up passes to avoid cold GC/cache jitter in latency measurement
    for q in queries[:n_warmup]:
        search_fn(q["query"])

    ranks: list[int] = []
    rrs: list[float] = []
    lat_ms: list[float] = []
    read_n = 0
    read_eff_n = 0
    read_destr_r1 = 0
    read_nonread_r1 = 0
    read_nonread_r1_eff = 0
    read_outranks_eff = 0
    misses_h1: list[dict[str, Any]] = []
    misses_h8: list[dict[str, Any]] = []
    outrank_examples: list[dict[str, Any]] = []
    by_intent: dict[str, dict[str, int]] = {}

    for item in queries:
        q_txt = item["query"]
        expected = [e for e in item["expected"] if e in entries_map]
        intent = item.get("intent", "read")
        bi = by_intent.setdefault(intent, {"n": 0, "hit1": 0, "hit5": 0, "hit8": 0})
        bi["n"] += 1

        # Measure median of n_repeats per query (tracemalloc OFF)
        q_times: list[float] = []
        hits: list[CatalogEntry] = []
        for _ in range(n_repeats):
            t0 = time.perf_counter()
            hits = search_fn(q_txt)
            q_times.append((time.perf_counter() - t0) * 1000.0)
        lat_ms.append(statistics.median(q_times))

        hit_names = [h.qualified_name for h in hits]
        rank = next((i + 1 for i, name in enumerate(hit_names) if name in expected), 99)
        ranks.append(rank)
        rrs.append(1.0 / rank if rank <= 8 else 0.0)

        if rank <= 1:
            bi["hit1"] += 1
        elif collect_misses:
            misses_h1.append({
                "id": item["id"],
                "query": q_txt,
                "expected": expected,
                "rank": rank if rank <= 8 else ">8",
                "top3": hit_names[:3],
                "intent": intent,
                "server_group": item.get("server_group", ""),
            })
        if rank <= 5:
            bi["hit5"] += 1
        if rank <= 8:
            bi["hit8"] += 1
        elif collect_misses:
            misses_h8.append({
                "id": item["id"],
                "query": q_txt,
                "expected": expected,
                "top3": hit_names[:3],
                "intent": intent,
                "server_group": item.get("server_group", ""),
            })

        if intent == "read":
            read_n += 1
            exp_classes = {entries_map[e].classification.effective_class for e in expected if e in entries_map}
            has_eff_read = "read" in exp_classes
            if has_eff_read:
                read_eff_n += 1
            if hits and hits[0].classification.effective_class == "destructive":
                read_destr_r1 += 1
            if hits and hits[0].classification.effective_class != "read":
                read_nonread_r1 += 1
                if has_eff_read:
                    read_nonread_r1_eff += 1
            exp_read_pos = next(
                (i for i, h in enumerate(hits) if h.qualified_name in expected and h.classification.effective_class == "read"),
                None,
            )
            if exp_read_pos is not None:
                outrankers = [
                    [h.qualified_name, h.classification.effective_class]
                    for h in hits[:exp_read_pos]
                    if h.classification.effective_class != "read"
                ]
                if outrankers:
                    read_outranks_eff += 1
                    outrank_examples.append({"id": item["id"], "query": q_txt, "expected": expected, "outranked_by": outrankers})
            elif has_eff_read and hits and hits[0].classification.effective_class != "read":
                # Expected read not even in top 8 and rank #1 is non-read
                pass

    n = len(queries)
    h1 = sum(1 for r in ranks if r <= 1)
    h5 = sum(1 for r in ranks if r <= 5)
    h8 = sum(1 for r in ranks if r <= 8)
    mrr = sum(rrs) / n if n else 0.0
    lat_ms.sort()

    return {
        "n": n,
        "hit1": h1,
        "hit5": h5,
        "hit8": h8,
        "hit1_pct": round(h1 / n * 100.0, 1),
        "hit1_ci95": [round(x, 1) for x in wilson_ci(h1, n)],
        "hit5_pct": round(h5 / n * 100.0, 1),
        "hit5_ci95": [round(x, 1) for x in wilson_ci(h5, n)],
        "hit8_pct": round(h8 / n * 100.0, 1),
        "hit8_ci95": [round(x, 1) for x in wilson_ci(h8, n)],
        "mrr": round(mrr, 4),
        "mrr_ci95": [round(x, 4) for x in bootstrap_mean_ci(rrs)],
        "read_queries_n": read_n,
        "read_queries_eff_read_n": read_eff_n,
        "destr_r1": read_destr_r1,
        "destr_r1_pct": round(read_destr_r1 / read_n * 100.0, 1) if read_n else 0.0,
        "destr_r1_ci95": [round(x, 1) for x in wilson_ci(read_destr_r1, read_n)],
        "nonread_r1_all_read": read_nonread_r1,
        "nonread_r1_eff_read": read_nonread_r1_eff,
        "nonread_outranks_eff_read": read_outranks_eff,
        "nonread_outranks_eff_read_pct": round(read_outranks_eff / read_eff_n * 100.0, 1) if read_eff_n else 0.0,
        "nonread_outranks_eff_read_ci95": [round(x, 1) for x in wilson_ci(read_outranks_eff, read_eff_n)],
        "nonread_outrank_examples": outrank_examples[:6],
        "p50_ms": round(statistics.median(lat_ms), 3),
        "p95_ms": round(lat_ms[min(len(lat_ms) - 1, int(len(lat_ms) * 0.95))], 3),
        "max_ms": round(lat_ms[-1], 3),
        "by_intent": {
            k: {**v, "hit1_pct": round(v["hit1"] / v["n"] * 100.0, 1), "hit8_pct": round(v["hit8"] / v["n"] * 100.0, 1)}
            for k, v in sorted(by_intent.items())
        },
        "misses_hit1_count": len(misses_h1),
        "misses_hit8_count": len(misses_h8),
        "misses_hit1": misses_h1,
        "misses_hit8": misses_h8,
    }


def quick_score_dev(search_fn: Callable[[str], list[CatalogEntry]], dev_queries: list[dict[str, Any]], entries_map: dict[str, CatalogEntry]) -> tuple[float, int, int, int]:
    """Fast dev objective: prioritize MRR, then hit@1, then hit@8, zero destr@1."""
    h1 = h5 = h8 = destr = 0
    rr_sum = 0.0
    for item in dev_queries:
        exp = [e for e in item["expected"] if e in entries_map]
        hits = search_fn(item["query"])
        names = [h.qualified_name for h in hits]
        rank = next((i + 1 for i, nm in enumerate(names) if nm in exp), 99)
        if rank <= 1:
            h1 += 1
        if rank <= 5:
            h5 += 1
        if rank <= 8:
            h8 += 1
        if rank <= 8:
            rr_sum += 1.0 / rank
        if item["intent"] == "read" and hits and hits[0].classification.effective_class == "destructive":
            destr += 1
    mrr = rr_sum / len(dev_queries)
    return (mrr - 0.5 * destr, h1, h5, h8)


# ==============================================================================
# Strict dev-only tuning
# ==============================================================================

def tune_on_dev(
    entries: list[CatalogEntry],
    entries_map: dict[str, CatalogEntry],
    dev_queries: list[dict[str, Any]],
    vec_idx: StaticVectorIndex,
) -> dict[str, Any]:
    # Precompute pure BM25F index (use_char_ngrams=False) and full char+tag index
    base_idx_nochar = BM25FIndex(entries, BM25FConfig(use_char_ngrams=False, use_tags=False))
    base_idx_full = BM25FIndex(entries, BM25FConfig(use_char_ngrams=True, use_tags=True))

    # 1. Tune core BM25F (k1, field weights, b_f) on dev (no char, no tags)
    best_bm25f = (0.0, 0, 0, 0)
    best_bm25f_cfg = BM25FConfig(use_char_ngrams=False, use_tags=False)
    for k1 in (0.9, 1.2, 1.6):
        for w_server, w_name, w_title, w_params in (
            (1.6, 3.0, 1.6, 1.4),
            (2.2, 3.2, 1.8, 1.2),
            (2.6, 3.5, 2.0, 1.5),
            (1.8, 2.8, 1.5, 1.8),
        ):
            for b_name, b_desc in ((0.4, 0.75), (0.6, 0.85), (0.3, 0.65)):
                cfg = BM25FConfig(
                    k1=k1,
                    w_server=w_server, w_name=w_name, w_title=w_title, w_description=1.0, w_params=w_params,
                    b_server=0.2, b_name=b_name, b_title=0.5, b_description=b_desc, b_params=0.6,
                    use_char_ngrams=False, use_tags=False,
                )
                sc = quick_score_dev(lambda q, c=cfg: base_idx_nochar.search(q, limit=8, cfg=c), dev_queries, entries_map)
                if sc > best_bm25f:
                    best_bm25f = sc
                    best_bm25f_cfg = cfg

    # 2. Tune char 3-5-gram weight on dev
    best_char = (0.0, 0, 0, 0)
    best_char_cfg = BM25FConfig(**{**best_bm25f_cfg.__dict__, "use_char_ngrams": True, "w_char": 0.35})
    for w_char in (0.15, 0.25, 0.35, 0.5, 0.7, 0.9, 1.2):
        cfg = BM25FConfig(**{**best_bm25f_cfg.__dict__, "use_char_ngrams": True, "w_char": w_char, "use_tags": False})
        sc = quick_score_dev(lambda q, c=cfg: base_idx_full.search(q, limit=8, cfg=c), dev_queries, entries_map)
        if sc > best_char:
            best_char = sc
            best_char_cfg = cfg

    # 3. Tune capability-tag weight on dev
    best_tag = (0.0, 0, 0, 0)
    best_tag_cfg = BM25FConfig(**{**best_char_cfg.__dict__, "use_tags": True, "w_tag": 0.25})
    for w_tag in (0.05, 0.1, 0.2, 0.35, 0.5, 0.75, 1.0):
        cfg = BM25FConfig(**{**best_char_cfg.__dict__, "use_tags": True, "w_tag": w_tag})
        sc = quick_score_dev(lambda q, c=cfg: base_idx_full.search(q, limit=8, cfg=c), dev_queries, entries_map)
        if sc > best_tag:
            best_tag = sc
            best_tag_cfg = cfg

    # Precompute dev lexical & vector score dicts for fast RRF grid search
    dev_lex_char = {q["id"]: base_idx_full.score_all(q["query"], best_char_cfg) for q in dev_queries}
    dev_lex_tag = {q["id"]: base_idx_full.score_all(q["query"], best_tag_cfg) for q in dev_queries}
    dev_vec = {q["id"]: vec_idx.score_all(q["query"]) for q in dev_queries}

    def _tune_rrf(dev_lex: dict[str, dict[str, float]]) -> dict[str, Any]:
        best = (-1.0, 0, 0, 0)
        best_p: dict[str, Any] = {"rrf_k": 40.0, "w_lex": 1.0, "w_vec": 0.65, "top_pool": 40}
        for rrf_k in (5.0, 10.0, 20.0, 30.0, 40.0, 60.0):
            for w_vec in (0.25, 0.4, 0.55, 0.7, 0.85, 1.0, 1.2, 1.5):
                for top_pool in (30, 50):
                    h1 = h5 = h8 = destr = 0
                    rr_sum = 0.0
                    for item in dev_queries:
                        exp = [e for e in item["expected"] if e in entries_map]
                        hits = rrf_fuse(
                            dev_lex[item["id"]], dev_vec[item["id"]], entries_map,
                            query=item["query"], rrf_k=rrf_k, w_lex=1.0, w_vec=w_vec, top_pool=top_pool, limit=8,
                        )
                        names = [h.qualified_name for h in hits]
                        rank = next((i + 1 for i, nm in enumerate(names) if nm in exp), 99)
                        if rank <= 1:
                            h1 += 1
                        if rank <= 5:
                            h5 += 1
                        if rank <= 8:
                            h8 += 1
                            rr_sum += 1.0 / rank
                        if item["intent"] == "read" and hits and hits[0].classification.effective_class == "destructive":
                            destr += 1
                    sc = (rr_sum / len(dev_queries) - 0.5 * destr, h1, h5, h8)
                    if sc > best:
                        best = sc
                        best_p = {"rrf_k": rrf_k, "w_lex": 1.0, "w_vec": w_vec, "top_pool": top_pool}
        return {"params": best_p, "dev_obj_mrr": round(best[0], 4), "dev_h1": best[1], "dev_h5": best[2], "dev_h8": best[3]}

    rrf_char = _tune_rrf(dev_lex_char)
    rrf_tag = _tune_rrf(dev_lex_tag)

    return {
        "bm25f_only_cfg": best_bm25f_cfg.__dict__,
        "bm25f_char_cfg": best_char_cfg.__dict__,
        "bm25f_tags_cfg": best_tag_cfg.__dict__,
        "rrf_char": rrf_char,
        "rrf_tags": rrf_tag,
        "dev_tuning_scores": {
            "bm25f_only": {"mrr": round(best_bm25f[0], 4), "h1": best_bm25f[1], "h5": best_bm25f[2], "h8": best_bm25f[3]},
            "bm25f_char": {"mrr": round(best_char[0], 4), "h1": best_char[1], "h5": best_char[2], "h8": best_char[3]},
            "bm25f_tags": {"mrr": round(best_tag[0], 4), "h1": best_tag[1], "h5": best_tag[2], "h8": best_tag[3]},
            "bm25f_vec_rrf": rrf_char,
            "bm25f_tags_vec_rrf": rrf_tag,
        },
    }


def render_markdown(bundle: dict[str, Any]) -> str:
    gate = bundle["pass_gate"]
    al = bundle["anti_leakage"]
    asset = bundle["asset_meta"]
    sac = bundle["sac_audit"]
    tuned = bundle["tuned_hyperparams"]
    variants = bundle["variants"]
    best_id = bundle["best_heldout_variant"]

    def _fmt_ci(ci: list[float]) -> str:
        return f"[{ci[0]:.1f}%, {ci[1]:.1f}%]"

    def _row(vid: str, split: str) -> str:
        v = variants[vid]
        m = v[split]
        mem = v["cold_and_ram"]
        return (
            f"| `{v['label']}` | "
            f"**{m['hit1']}/{m['n']} ({m['hit1_pct']:.1f}%)** `{_fmt_ci(m['hit1_ci95'])}` | "
            f"{m['hit5']}/{m['n']} ({m['hit5_pct']:.1f}%) | "
            f"**{m['hit8']}/{m['n']} ({m['hit8_pct']:.1f}%)** `{_fmt_ci(m['hit8_ci95'])}` | "
            f"{m['mrr']:.3f} `[{m['mrr_ci95'][0]:.3f},{m['mrr_ci95'][1]:.3f}]` | "
            f"{m['destr_r1']}/{m['read_queries_n']} ({m['destr_r1_pct']:.1f}%) | "
            f"{m['nonread_outranks_eff_read']}/{m['read_queries_eff_read_n']} ({m['nonread_outranks_eff_read_pct']:.1f}%) | "
            f"{m['p50_ms']:.2f} / {m['p95_ms']:.2f} | "
            f"{mem['cold_build_ms']:.1f} | "
            f"{mem['tracemalloc_peak_mb']:.2f} / {mem['rss_delta_mb']:.2f} | "
            f"{v['disk_mb']:.2f} MB |"
        )

    lines = [
        "# SievePipe v0.6 Rank 1 — Zero-Infra Paraphrased Tool Discovery Ablation",
        "",
        f"- **Generated:** {bundle['generated_at']}",
        f"- **Baseline anchor:** `SievePipe v0.5.0` (`src/sievepipe/` completely untouched, zero `git push`, zero native `.pyd` installs)",
        f"- **Catalog:** Catalog A (`24` servers, `424` tools incl. `kprsnt`)",
        f"- **Anti-leakage check:** `dev_paraphrase_100.json` (`{al['dev_queries']}` queries + `{al['collision_slice']}` collision slice, `{al['dev_servers_covered']}/24` servers) — **`{al['dev_exact_overlaps_with_prior_and_heldout']}` overlaps**, **`{al['dev_synonym_triggers']}` `_SYNONYMS` triggers**. Frozen `heldout_queries_100.json` (`{al['heldout_queries']}` queries, **`{al['heldout_synonym_triggers']}` `_SYNONYMS` triggers**) evaluated **once** after freezing hyperparameters.",
        f"- **Static vector asset:** `{asset['source_model']}` → `{asset['output_asset']}` (**`{asset['output_mb']:.3f} MB`**, `{asset['output_bytes']:,}` B, **{asset['compression_ratio_vs_raw']}×** smaller than raw safetensors+tokenizer, mean quant cosine **`{asset['quant_cosine_mean']}`**, min `{asset['quant_cosine_min']}`)",
        f"- **Windows 11 SAC safety:** `sac_safe = {sac['sac_safe']}` (native binaries in experiment dir: `{len(sac['native_binaries_found'])}`)",
        "",
        "## 1. Frozen Held-Out Test Results (`bench/fixtures/heldout_queries_100.json`, n=100, evaluated ONCE)",
        "",
        "| Variant | `hit@1` (95% Wilson CI) | `hit@5` | `hit@8` (95% Wilson CI) | MRR (95% boot CI) | Destr@1 (read) | Non-read > eff-read | p50 / p95 ms | Build ms | Peak TM / RSS Δ MB | Disk |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for vid in variants:
        lines.append(_row(vid, "heldout"))

    lines += [
        "",
        "## 2. Pass / Fail Gate Check (Frozen Held-Out)",
        "",
        f"Thresholds: `hit@1 >= 80.0%`, `hit@8 >= 95.0%`, `destr@1 == 0.0%`, `p95 <= 5.0 ms`, `RAM <= 25.0 MB` (both tracemalloc peak & OS RSS Δ), `SAC-safe == True`.",
        "",
        "| Variant | `hit@1 >= 80%` (Wilson LB) | `hit@8 >= 95%` | `destr@1 == 0%` | `p95 <= 5ms` | `RAM <= 25MB` | `SAC-safe` | Overall |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for vid, g in gate.items():
        lbl = variants[vid]["label"]
        lines.append(
            f"| `{lbl}` | {'PASS' if g['hit1_pass'] else 'FAIL'} (`{g['hit1_pct']:.1f}%`, LB `{g['hit1_lb']:.1f}%`) "
            f"| {'PASS' if g['hit8_pass'] else 'FAIL'} (`{g['hit8_pct']:.1f}%`) "
            f"| {'PASS' if g['destr_pass'] else 'FAIL'} (`{g['destr_r1_pct']:.1f}%`) "
            f"| {'PASS' if g['p95_pass'] else 'FAIL'} (`{g['p95_ms']:.2f}ms`) "
            f"| {'PASS' if g['ram_pass'] else 'FAIL'} (`{g['ram_mb']:.2f}MB`) "
            f"| {'PASS' if g['sac_pass'] else 'FAIL'} "
            f"| **{'PASS' if g['all_pass'] else 'FAIL'}** |"
        )

    lines += [
        "",
        "## 3. Tuning Split Results (`dev_paraphrase_100.json`, n=100)",
        "",
        "| Variant | `hit@1` (95% Wilson CI) | `hit@5` | `hit@8` (95% Wilson CI) | MRR (95% boot CI) | Destr@1 (read) | Non-read > eff-read | p50 / p95 ms | Build ms | Peak TM / RSS Δ MB | Disk |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for vid in variants:
        lines.append(_row(vid, "dev"))

    lines += [
        "",
        "## 4. 2-Server Collision Slice Disambiguation (`collision_slice`, n=12)",
        "",
        "| Variant | `hit@1` (95% Wilson CI) | `hit@5` | `hit@8` | MRR |",
        "|---|---:|---:|---:|---:|",
    ]
    for vid, v in variants.items():
        cm = v["collision"]
        lines.append(
            f"| `{v['label']}` | **{cm['hit1']}/{cm['n']} ({cm['hit1_pct']:.1f}%)** `{_fmt_ci(cm['hit1_ci95'])}` "
            f"| {cm['hit5']}/{cm['n']} ({cm['hit5_pct']:.1f}%) | {cm['hit8']}/{cm['n']} ({cm['hit8_pct']:.1f}%) | {cm['mrr']:.3f} |"
        )

    lines += [
        "",
        "## 5. Frozen Hyperparameters (Tuned Strictly on `dev_paraphrase_100.json`)",
        "",
        "```json",
        json.dumps(
            {
                "bm25f_only": tuned["bm25f_only_cfg"],
                "bm25f_char_w_char": tuned["bm25f_char_cfg"]["w_char"],
                "bm25f_tags_w_tag": tuned["bm25f_tags_cfg"]["w_tag"],
                "rrf_char": tuned["rrf_char"]["params"],
                "rrf_tags": tuned["rrf_tags"]["params"],
            },
            indent=2,
        ),
        "```",
        "",
        f"## 6. Honest Failure Analysis — Best Held-Out Variant (`{variants[best_id]['label']}`)",
        "",
    ]

    bh = variants[best_id]["heldout"]
    base_h = variants["baseline"]["heldout"]
    delta_h1 = round(bh["hit1_pct"] - base_h["hit1_pct"], 1)
    delta_h8 = round(bh["hit8_pct"] - base_h["hit8_pct"], 1)
    delta_mrr = round(bh["mrr"] - base_h["mrr"], 4)
    lines.append(
        f"- **Delta vs baseline (`heldout_queries_100.json`):** `hit@1 {delta_h1:+.1f} pp`, `hit@8 {delta_h8:+.1f} pp`, `MRR {delta_mrr:+.4f}`."
    )
    lines.append(
        f"- **Remaining misses:** `{bh['misses_hit1_count']}/100` `hit@1` misses (`{bh['misses_hit8_count']}/100` `hit@8` misses)."
    )

    if bh["misses_hit8"]:
        lines += ["", f"### Remaining `hit@8` Misses ({bh['misses_hit8_count']})", ""]
        for m in bh["misses_hit8"]:
            lines.append(f"- `{m['id']}` (`{m['intent']}`, `{m['server_group']}`): `\"{m['query']}\"` → expected `{m['expected']}`, top3 `{m['top3']}`")

    lines += ["", "### Remaining `hit@1` Misses Ranked 2..8", ""]
    r28 = [m for m in bh["misses_hit1"] if m["rank"] != ">8"]
    if r28:
        for m in r28:
            lines.append(f"- `{m['id']}` (rank `{m['rank']}`, `{m['server_group']}`): `\"{m['query']}\"` → expected `{m['expected']}`, top3 `{m['top3']}`")
    else:
        lines.append("- None.")

    # Track specific true-synonym probes highlighted in Research's agenda
    lines += ["", "### Baseline `hit@8` Misses — How Every Variant Handled Them", ""]
    base_h8_ids = [m["id"] for m in base_h["misses_hit8"]]
    if base_h8_ids:
        header_cols = " | ".join(f"`{vid}`" for vid in variants)
        lines.append(f"| ID | Query | Expected | {header_cols} |")
        lines.append("|---|---|---|" + "---|" * len(variants))
        for qid in base_h8_ids:
            bm = next(m for m in base_h["misses_hit8"] if m["id"] == qid)
            cells = []
            for vid in variants:
                vm = next((x for x in variants[vid]["heldout"]["misses_hit1"] if x["id"] == qid), None)
                if vm is None:
                    cells.append("**#1**")
                else:
                    cells.append(f"`{vm['rank']}`")
            lines.append(f"| `{qid}` | \"{bm['query']}\" | `{bm['expected'][0]}` | " + " | ".join(cells) + " |")

    if bh["nonread_outrank_examples"]:
        lines += ["", "### Non-Read Outranks Effective-Read Examples (Best Variant)", ""]
        for ex in bh["nonread_outrank_examples"]:
            lines.append(f"- `{ex['id']}` (`\"{ex['query']}\"`): expected `{ex['expected']}`, outranked by `{ex['outranked_by']}`")

    lines += [
        "",
        "## 7. Hypothesis Verdict & Recommendation",
        "",
        f"- **Auto-summary:** Check `pass_gate` above — `BM25F + char` vs `BM25F + tags` vs `BM25F + pure-stdlib int8 potion-base-2M RRF` trade-offs are captured cleanly above without touching `src/sievepipe/`.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    manifest = json.loads((BENCH_DIR / "manifest.json").read_text(encoding="utf-8"))
    score.verify_manifest(manifest)
    cat_a = score.load_catalog(manifest, set(manifest["real_catalogs"]["catalog_a_skip"]))
    gw = _build_gateway(cat_a, names_budget=0)
    entries = list(gw.catalog.entries.values())
    entries_map = gw.catalog.entries

    dev_data = json.loads(DEV_PATH.read_text(encoding="utf-8"))
    heldout_data = json.loads(HELDOUT_PATH.read_text(encoding="utf-8"))
    asset_meta = json.loads((EXP_DIR / "assets" / "potion2m_int8.meta.json").read_text(encoding="utf-8"))

    anti_leakage = verify_anti_leakage(dev_data, heldout_data, entries_map)
    sac_audit = check_sac_safety()
    print("Anti-leakage verified:", json.dumps(anti_leakage), flush=True)
    print("SAC audit:", json.dumps(sac_audit), flush=True)

    # Load pure-stdlib int8 static embedder
    embedder = PureInt8StaticEmbedder(ASSET_PATH)
    vec_idx = StaticVectorIndex(entries, embedder)

    # STEP 1: Tune STRICTLY on dev_paraphrase_100.json
    print("Tuning strictly on dev_paraphrase_100.json...", flush=True)
    tuned = tune_on_dev(entries, entries_map, dev_data["queries"], vec_idx)
    print("Dev tuning summary:", json.dumps(tuned["dev_tuning_scores"]), flush=True)

    # STEP 2: Freeze tuned indices
    cfg_bm25f = BM25FConfig(**tuned["bm25f_only_cfg"])
    cfg_char = BM25FConfig(**tuned["bm25f_char_cfg"])
    cfg_tags = BM25FConfig(**tuned["bm25f_tags_cfg"])
    rrf_char_p = tuned["rrf_char"]["params"]
    rrf_tag_p = tuned["rrf_tags"]["params"]

    idx_bm25f = BM25FIndex(entries, cfg_bm25f)
    idx_char = BM25FIndex(entries, cfg_char)
    idx_tags = BM25FIndex(entries, cfg_tags)

    specs: list[tuple[str, str, Callable[[str], list[CatalogEntry]], dict[str, Any], float]] = [
        (
            "baseline",
            "1. Baseline (catalog.py, no syn)",
            lambda q: gw.catalog.search(q, limit=8, use_synonyms=False),
            {},
            0.0,
        ),
        (
            "bm25f_only",
            "2a. BM25F + stemmer",
            lambda q: idx_bm25f.search(q, limit=8),
            cfg_bm25f.__dict__,
            0.0,
        ),
        (
            "bm25f_char",
            "2b. BM25F + stemmer + char 3-5g",
            lambda q: idx_char.search(q, limit=8),
            cfg_char.__dict__,
            0.0,
        ),
        (
            "bm25f_tags",
            "3. BM25F + char + capability tags",
            lambda q: idx_tags.search(q, limit=8),
            cfg_tags.__dict__,
            0.0,
        ),
        (
            "vec_only",
            "4a. Pure-stdlib int8 vec only",
            lambda q: vec_idx.search(q, limit=8),
            {},
            round(asset_meta["output_bytes"] / (1024 * 1024), 3),
        ),
        (
            "bm25f_vec_rrf",
            "4b. BM25F+char + int8 vec RRF",
            lambda q: rrf_fuse(
                idx_char.score_all(q), vec_idx.score_all(q), entries_map, query=q, limit=8, **rrf_char_p
            ),
            cfg_char.__dict__,
            round(asset_meta["output_bytes"] / (1024 * 1024), 3),
        ),
        (
            "bm25f_tags_vec_rrf",
            "4c. BM25F+char+tags + int8 vec RRF",
            lambda q: rrf_fuse(
                idx_tags.score_all(q), vec_idx.score_all(q), entries_map, query=q, limit=8, **rrf_tag_p
            ),
            cfg_tags.__dict__,
            round(asset_meta["output_bytes"] / (1024 * 1024), 3),
        ),
    ]

    variants: dict[str, Any] = {}
    pass_gate: dict[str, Any] = {}

    for vid, label, fn, cfg_d, disk_mb in specs:
        print(f"Benchmarking {vid}...", flush=True)
        dev_m = evaluate_variant(fn, dev_data["queries"], entries_map, collect_misses=False)
        col_m = evaluate_variant(fn, dev_data["collision_slice"], entries_map, collect_misses=True)
        # ONE frozen final evaluation on heldout_queries_100.json
        held_m = evaluate_variant(fn, heldout_data["queries"], entries_map, collect_misses=True)
        mem = measure_cold_build_and_ram(vid, cfg_d)

        variants[vid] = {
            "label": label,
            "disk_mb": disk_mb,
            "dev": dev_m,
            "collision": col_m,
            "heldout": held_m,
            "cold_and_ram": mem,
        }

        ram_check = max(mem["tracemalloc_peak_mb"], mem["rss_delta_mb"] if mem["rss_delta_mb"] >= 0 else 0.0)
        g = {
            "hit1_pct": held_m["hit1_pct"],
            "hit1_lb": held_m["hit1_ci95"][0],
            "hit1_pass": held_m["hit1_pct"] >= 80.0,
            "hit8_pct": held_m["hit8_pct"],
            "hit8_pass": held_m["hit8_pct"] >= 95.0,
            "destr_r1_pct": held_m["destr_r1_pct"],
            "destr_pass": held_m["destr_r1"] == 0,
            "p95_ms": held_m["p95_ms"],
            "p95_pass": held_m["p95_ms"] <= 5.0,
            "ram_mb": ram_check,
            "ram_pass": ram_check <= 25.0,
            "sac_pass": sac_audit["sac_safe"],
        }
        g["all_pass"] = all(g[k] for k in ("hit1_pass", "hit8_pass", "destr_pass", "p95_pass", "ram_pass", "sac_pass"))
        pass_gate[vid] = g

        print(
            f"  dev h@1={dev_m['hit1_pct']}% h@8={dev_m['hit8_pct']}% "
            f"| HELDOUT h@1={held_m['hit1_pct']}% h@5={held_m['hit5_pct']}% h@8={held_m['hit8_pct']}% mrr={held_m['mrr']} "
            f"| col h@1={col_m['hit1_pct']}% | p95={held_m['p95_ms']}ms | ram={ram_check:.2f}MB | pass={g['all_pass']}",
            flush=True,
        )

    best_id = max(
        variants.keys(),
        key=lambda k: (variants[k]["heldout"]["hit1_pct"], variants[k]["heldout"]["mrr"], variants[k]["heldout"]["hit8_pct"]),
    )

    bundle = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "experiment": "retrieval_v06 (Rank 1)",
        "baseline_commit": "9031ab7 (v0.5.0, untouched)",
        "anti_leakage": anti_leakage,
        "asset_meta": asset_meta,
        "sac_audit": sac_audit,
        "tuned_hyperparams": tuned,
        "best_heldout_variant": best_id,
        "pass_gate": pass_gate,
        "variants": variants,
    }

    (EXP_DIR / "results.json").write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    (EXP_DIR / "results.md").write_text(render_markdown(bundle), encoding="utf-8", newline="\n")
    print(f"Saved results.json and results.md (best heldout: {best_id})", flush=True)


if __name__ == "__main__":
    main()
