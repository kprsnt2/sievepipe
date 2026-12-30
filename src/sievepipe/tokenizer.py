"""Calibrated 6-profile token estimator + stratified 3x8 KB exact-tokenizer hook (RT-08)."""

from __future__ import annotations

import math
import re
import unicodedata
from typing import Callable

_U_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]+")
_HEX_CHARS = "0123456789abcdefABCDEF"
_CJK_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\uf900-\ufaff]")
_EMOJI_RE = re.compile(r"[\U0001f300-\U0001faff\u2600-\u27bf\ufe00-\ufe0f]")
_PRESCAN_BYTES = 65_536
_SAMPLE_SLICE_CHARS = 8_192
_SAFETY_MARGIN = 1.15

# Empirical chars/token ratios anchored on o200k_base (gpt-tokenizer 4.1.2, Loop 2/v0.5 red-team).
PROFILE_RATIOS = {
    "names_array": 4.65,
    "prose_code": 3.80,
    "json_structured": 2.55,
    "dense_high_entropy": 1.55,
    "cjk_escaped": 1.45,
    "unicode_dense": 0.50,  # Worst-case fallback for supplementary emoji (2 tok/char in o200k_base)
}


def _estimate_unicode_dense(text: str) -> int:
    """Component-aware conservative estimator for emoji/zalgo/combining/CJK-dense text (RT-08, S25).

    Avoids both emoji/zalgo underestimation (o200k_base charges ~2.0 tok/emoji, ~1.4 tok/combining mark)
    and over-inflating mixed JSON+CJK payloads by 2x.
    """
    sample = text[:_PRESCAN_BYTES]
    n = len(sample)
    if n == 0:
        return 0
    emoji = len(_EMOJI_RE.findall(sample))
    cjk = len(_CJK_RE.findall(sample))
    combining = 0
    cf_invis = 0
    uc_cat = unicodedata.category
    for run in _NON_ASCII_RE.findall(sample):
        for ch in run:
            cat = uc_cat(ch)
            if cat in ("Mn", "Mc", "Me"):
                combining += 1
            elif cat == "Cf":
                cf_invis += 1
    other = max(0, n - emoji - cjk - combining - cf_invis)
    est_sample = emoji * 2.2 + combining * 1.6 + cf_invis * 1.5 + cjk * 0.8 + other * 0.45
    if len(text) > n:
        return math.ceil(est_sample * (len(text) / n))
    return math.ceil(est_sample)


def detect_profile(text: str, *, is_names_array: bool = False) -> str:
    """Fast C-accelerated pre-scan (capped at 64 KB) selecting token density profile (RT-08)."""
    if is_names_array:
        return "names_array"
    sample = text[:_PRESCAN_BYTES]
    n = len(sample)
    if n == 0:
        return "prose_code"

    if not sample.isascii():
        # Fast regex count for CJK / emoji first; scan combining/Cf only on non-ASCII runs with early exit
        emoji = len(_EMOJI_RE.findall(sample))
        if emoji / n > 0.05:
            return "unicode_dense"
        dense_limit = n * 0.05
        combining = 0
        cf_invis = 0
        uc_cat = unicodedata.category
        for run in _NON_ASCII_RE.findall(sample):
            for ch in run:
                cat = uc_cat(ch)
                if cat in ("Mn", "Mc", "Me"):
                    combining += 1
                    if combining + cf_invis + emoji > dense_limit:
                        return "unicode_dense"
                elif cat == "Cf":
                    cf_invis += 1
                    if combining + cf_invis + emoji > dense_limit:
                        return "unicode_dense"
        cjk = len(_CJK_RE.findall(sample))
        if cjk / n > 0.15:
            return "cjk_escaped"

    if "\\u" in sample and (len(_U_ESCAPE_RE.findall(sample)) * 6) / n > 0.10:
        return "cjk_escaped"

    # Low-whitespace check using C-level str.count (zero allocations)
    ws = sample.count(" ") + sample.count("\n") + sample.count("\t") + sample.count("\r")
    ws_ratio = ws / n
    if n >= 500 and ws_ratio < 0.04:
        hex_count = sum(sample.count(c) for c in _HEX_CHARS)
        if hex_count / n > 0.70:
            return "dense_high_entropy"

    # Compact valid JSON containers have low whitespace & long single lines — classify as json_structured!
    stripped = sample.lstrip()
    if stripped and stripped[0] in ("{", "["):
        jp = sample.count("{") + sample.count("}") + sample.count("[") + sample.count("]") + sample.count(":") + sample.count(",") + sample.count('"')
        if jp / n > 0.04:
            return "json_structured"

    # Single-line non-JSON minified JS / base64 / dense blob
    if n >= 500 and ws_ratio < 0.04:
        first_nl = sample.find("\n")
        if first_nl == -1 or first_nl > 500:
            return "dense_high_entropy"

    return "prose_code"


def estimate_tokens(
    text: str,
    *,
    is_names_array: bool = False,
    exact_counter: Callable[[str], int] | None = None,
) -> tuple[int, str]:
    """Return (estimated_tokens, profile_or_method).

    When `exact_counter` is supplied and payload >= 1,000 chars, runs stratified
    3x8 KB head/mid/tail exact sampling with a conservative 1.15x safety margin (RT-08).
    """
    if not text:
        return 0, "empty"

    profile = detect_profile(text, is_names_array=is_names_array)
    if profile == "unicode_dense":
        heuristic_est = _estimate_unicode_dense(text)
    else:
        heuristic_est = math.ceil(len(text) / PROFILE_RATIOS[profile])

    if exact_counter is None:
        return heuristic_est, profile

    n = len(text)
    if n <= _SAMPLE_SLICE_CHARS * 3:
        return exact_counter(text), "exact_full"

    if n >= 1_000:
        head = text[:_SAMPLE_SLICE_CHARS]
        mid_start = max(0, (n - _SAMPLE_SLICE_CHARS) // 2)
        mid = text[mid_start : mid_start + _SAMPLE_SLICE_CHARS]
        tail = text[n - _SAMPLE_SLICE_CHARS :]
        rates = [exact_counter(s) / len(s) for s in (head, mid, tail) if s]
        max_rate = max(rates)
        sampled_est = math.ceil(n * max_rate * _SAFETY_MARGIN)
        # Never underestimate below the unicode_dense profile if adversarial middle triggers it.
        return max(sampled_est, heuristic_est if profile in ("unicode_dense", "cjk_escaped") else 0), f"sampled_3x8k:{profile}"

    return heuristic_est, profile
