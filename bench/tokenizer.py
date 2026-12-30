"""Exact o200k_base tokenizer wrapper with clean offline estimator fallback.

Uses `SIEVEPIPE_COUNT_JS` (or the sibling `lean-mcp-proxy-bench/repo/benchmark/count.js`
when present) via Node gpt-tokenizer so RAM stays bounded on an 8 GB laptop.
When `count.js` is absent, falls back cleanly to `sievepipe.tokenizer.estimate_tokens`
so offline tests run on any standalone clone.
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
SIEVEPIPE_ROOT = BENCH_DIR.parent
SRC_DIR = SIEVEPIPE_ROOT / "src"
DEV_PROJECTS = SIEVEPIPE_ROOT.parent
REPO_BENCH_DIR = DEV_PROJECTS / "lean-mcp-proxy-bench" / "repo" / "benchmark"
COUNT_JS = REPO_BENCH_DIR / "count.js"


def resolve_count_js() -> Path | None:
    """Return path to `count.js` if configured/present on disk, else None."""
    env_val = os.environ.get("SIEVEPIPE_COUNT_JS", "").strip()
    if env_val:
        candidate = Path(env_val)
        return candidate if candidate.is_file() else None
    return COUNT_JS if COUNT_JS.is_file() else None


def using_exact_tokenizer() -> bool:
    """True when exact `o200k_base` Node helper (`count.js`) is available."""
    return resolve_count_js() is not None


def _estimate_offline(texts: list[str]) -> list[int]:
    if str(SRC_DIR) not in sys.path:
        sys.path.insert(0, str(SRC_DIR))
    from sievepipe.tokenizer import estimate_tokens

    return [estimate_tokens(t)[0] for t in texts]


def _batch_items(texts: list[str], max_items: int = 80, max_chars: int = 350_000) -> list[list[str]]:
    batches: list[list[str]] = []
    cur: list[str] = []
    cur_chars = 0
    for text in texts:
        tlen = len(text)
        if cur and (len(cur) >= max_items or cur_chars + tlen > max_chars):
            batches.append(cur)
            cur = []
            cur_chars = 0
        cur.append(text)
        cur_chars += tlen
    if cur:
        batches.append(cur)
    return batches


def count_o200k(texts: list[str]) -> list[int]:
    """Return exact o200k_base token counts when `count.js` is available, else offline estimates."""
    if not texts:
        return []
    count_js = resolve_count_js()
    if count_js is None:
        return _estimate_offline(texts)

    out: list[int] = []
    for chunk in _batch_items(texts):
        proc = subprocess.run(
            ["node", str(count_js)],
            input=json.dumps(chunk, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=str(count_js.parent),
            check=True,
        )
        out.extend(json.loads(proc.stdout))
    if len(out) != len(texts):
        raise RuntimeError(f"Tokenizer returned {len(out)} counts for {len(texts)} inputs")
    return out


def count_one(text: str) -> int:
    return count_o200k([text])[0]


def estimate_len_div_4(text: str) -> int:
    """Naive len/4 estimator used by lean-mcp-proxy v0.1.0 (for comparison only)."""
    return math.ceil(len(text) / 4)
