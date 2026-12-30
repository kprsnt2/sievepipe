"""Exact o200k_base tokenizer wrapper reusing lean-mcp-proxy-bench/repo/benchmark/count.js.

Batches strings via stdin to Node gpt-tokenizer so RAM stays bounded on an 8 GB laptop.
"""

from __future__ import annotations

import json
import math
import subprocess
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
DEV_PROJECTS = BENCH_DIR.parent.parent
REPO_BENCH_DIR = DEV_PROJECTS / "lean-mcp-proxy-bench" / "repo" / "benchmark"
COUNT_JS = REPO_BENCH_DIR / "count.js"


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
    """Return exact o200k_base token counts for each string in `texts`."""
    if not texts:
        return []
    if not COUNT_JS.exists():
        raise FileNotFoundError(f"Missing tokenizer helper: {COUNT_JS}")

    out: list[int] = []
    for chunk in _batch_items(texts):
        proc = subprocess.run(
            ["node", str(COUNT_JS)],
            input=json.dumps(chunk, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=str(REPO_BENCH_DIR),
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
