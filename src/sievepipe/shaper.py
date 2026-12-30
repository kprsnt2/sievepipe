"""Stage 1 Result Shaper: zero ast.literal_eval, SHA-256 DISTINCT, water-filling JSON folding,
wide-dict pagination, adaptive skip-preview, outputSchema validation, and 2-block envelope
(RT-07, RT-08, RT-09, RT-11, RT-14, RT-19).
"""

from __future__ import annotations

import json
import re
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable

import jsonschema

from .jcs import sanitize_nonfinite, sha256_text
from .sanitize import redact_secrets_counted, redact_secrets_in_value


def compact_json(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
from .taint import TaintLabel
from .tokenizer import PROFILE_RATIOS, detect_profile, estimate_tokens

DEFAULT_RESPONSE_BUDGET = 1_800
DEFAULT_MAX_JSON_PARSE_BYTES = 5 * 1024 * 1024  # 5 MB
DEFAULT_MAX_JSON_DEPTH = 64
DEFAULT_DISTINCT_KEY_CAP = 50_000
MAX_SKETCH_ENTRIES = 64
PRIVATE_PREVIEW_MODES = ("warn_redacted", "handle_only")

_ISO_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_HEX_ID_RE = re.compile(r"\b(?:req|trace|span|id|tx)[=:]\s*[0-9a-fA-F]{6,}\b", re.IGNORECASE)
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{12,}\b")


def _utf8_len(text: str) -> int:
    """Fast UTF-8 byte length without allocating an encoded buffer for ASCII strings."""
    return len(text) if text.isascii() else len(text.encode("utf-8"))


_JSON_KEEP_DELETE_BYTES = bytes(i for i in range(256) if i not in b'"{}[]\\')
_EMPTY_JSON_PAIR_RE = re.compile(rb"\{\}|\[\]")
_REPR_TOKEN_RE = re.compile(r"['\"\\{}\[\](),]")
_REPR_FAST_ITEM_RE = re.compile(
    r"\s*(\{(?:[^{}'\"\\]|'[^'\\]*'|\"[^\"\\]*\")*\}|\((?:[^()'\"\\]|'[^'\\]*'|\"[^\"\\]*\")*\))\s*(?:,|$)"
)
_SORTED_COMPACT_ENCODER = json.JSONEncoder(
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=False,
    allow_nan=False,
).encode
_MAX_REPR_DEDUP_BYTES = 524_288
_MAX_REPR_DEPTH = 8
_SCALAR_TYPES = (str, int, float, bool, type(None))


def check_json_depth(text: str, max_depth: int = DEFAULT_MAX_JSON_DEPTH) -> bool:
    """Fast linear scan verifying JSON nesting depth <= max_depth without risking RecursionError (S18).

    UTF-8 guarantees multi-byte lead/continuation bytes are always >= 0x80, so stripping down
    to ASCII structural bytes (\" { } [ ] \\) is exact for both ASCII and full Unicode strings.
    """
    raw = text.encode("ascii") if text.isascii() else text.encode("utf-8")
    b_filt = raw.translate(None, _JSON_KEEP_DELETE_BYTES)
    if 34 not in b_filt:
        # Pure C fast-peel: if repeated innermost pair removal empties b_filt within max_depth,
        # nesting depth is mathematically proven <= max_depth. Otherwise scan ORIGINAL b_filt.
        cur = b_filt
        sub_empty = _EMPTY_JSON_PAIR_RE.sub
        for _ in range(max_depth):
            # Simultaneous single-layer peel prevents chained replace() from peeling 2 layers per step.
            nxt = sub_empty(b"", cur)
            if not nxt:
                return True
            if len(nxt) == len(cur):
                break
            cur = nxt
        depth = 0
        for b in b_filt:
            if b == 123 or b == 91:
                depth += 1
                if depth > max_depth:
                    return False
            elif b == 125 or b == 93:
                depth -= 1
        return True
    depth = 0
    in_str = False
    esc = False
    for b in b_filt:
        if in_str:
            if esc:
                esc = False
            elif b == 92:
                esc = True
            elif b == 34:
                in_str = False
        else:
            if b == 34:
                in_str = True
            elif b == 123 or b == 91:
                depth += 1
                if depth > max_depth:
                    return False
            elif b == 125 or b == 93:
                depth -= 1
    return True


def safe_parse_json(
    text: str,
    *,
    max_parse_bytes: int = DEFAULT_MAX_JSON_PARSE_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> tuple[bool, Any, bool, str | None]:
    """Parse strictly RFC 8259 JSON (ZERO ast.literal_eval!).

    Returns (ok, value, sanitized_nonfinite, error_reason).
    """
    if len(text) > max_parse_bytes:
        return False, None, False, f"exceeds max_json_parse_bytes ({_utf8_len(text)} > {max_parse_bytes})"
    raw_bytes = _utf8_len(text)
    if raw_bytes > max_parse_bytes:
        return False, None, False, f"exceeds max_json_parse_bytes ({raw_bytes} > {max_parse_bytes})"
    stripped = text.lstrip()
    if not stripped or stripped[0] not in ("{", "["):
        return False, None, False, "not_json_container"
    if not check_json_depth(text, max_depth=max_depth):
        return False, None, False, f"json_depth_exceeded (>{max_depth})"
    saw_nonfinite = False

    def _on_constant(c: str) -> float:
        nonlocal saw_nonfinite
        saw_nonfinite = True
        return float("nan") if c == "NaN" else float("inf") if c == "Infinity" else float("-inf")

    try:
        parsed = json.loads(text, parse_constant=_on_constant)
    except (ValueError, TypeError, RecursionError) as exc:
        return False, None, False, f"invalid_json: {exc}"
    if saw_nonfinite:
        clean, had_nf = sanitize_nonfinite(parsed)
        return True, clean, had_nf, None
    return True, parsed, False, None


def _row_canonical_sha256(obj: Any) -> str:
    """Fast C-accelerated canonical SHA-256 for bulk DISTINCT keying (RT-09).

    Uses Python's C `json.dumps(sort_keys=True)` for 10x speedup on multi-MB JSON arrays;
    RFC 8785 JCS (`jcs_sha256`) remains used for security pins and HMAC grant tokens.
    """
    return sha256_text(_SORTED_COMPACT_ENCODER(obj))


def distinct_rows(
    rows: list[Any],
    *,
    mode: str = "exact",
    by: list[str] | None = None,
    count_field: str = "__gw_count",
    max_keys: int = DEFAULT_DISTINCT_KEY_CAP,
) -> tuple[list[Any], dict[str, Any]]:
    """Single-pass SHA-256 keyed lossless DISTINCT with collision-safe count wrapping (RT-09).

    Returns (deduped_rows, stats).
    """
    if mode == "none" or not rows:
        return rows, {"distinct_mode": mode, "input_rows": len(rows), "output_rows": len(rows), "lossy": False}

    def row_key(item: Any, *, key_order: tuple[str, ...] | None = None, key_set: frozenset[str] | None = None) -> Any:
        if by and isinstance(item, dict):
            sub = {k: item.get(k) for k in by}
            return _row_canonical_sha256(sub)
        if type(item) is dict and len(item) <= 64:
            # Fast exact structural key for flat scalar dicts (SipHash-protected, exact type equality);
            # falls back to canonical SHA-256 for nested containers or large strings (RT-09).
            vals = item.values()
            is_flat = True
            for v in vals:
                tv = type(v)
                if tv not in _SCALAR_TYPES or (tv is str and len(v) > 512):
                    is_flat = False
                    break
            if is_flat:
                if key_order is not None:
                    if tuple(item.keys()) == key_order:
                        return (key_order, tuple(vals), tuple(type(v) for v in vals))
                    if key_set is not None and item.keys() == key_set:
                        ord_vals = tuple(item[k] for k in key_order)
                        return (key_order, ord_vals, tuple(type(v) for v in ord_vals))
                return frozenset((k, type(v), v) for k, v in item.items())
        return _row_canonical_sha256(item)

    # Collision check: if ANY dict row already has count_field, wrap ALL rows uniformly {"item": row, "count": n}.
    needs_wrap = any(isinstance(r, dict) and (count_field in r or "_count" in r and count_field == "_count") for r in rows)
    uniform_key_order: tuple[str, ...] | None = None
    uniform_key_set: frozenset[str] | None = None
    if not by and type(rows[0]) is dict and len(rows[0]) <= 64:
        uniform_key_order = tuple(rows[0].keys())
        uniform_key_set = frozenset(uniform_key_order)

    if mode == "contiguous":
        groups: list[tuple[Any, int]] = []
        prev_k: Any = None
        for r in rows:
            k = row_key(r, key_order=uniform_key_order, key_set=uniform_key_set)
            if prev_k is not None and k == prev_k:
                last_r, last_c = groups[-1]
                groups[-1] = (last_r, last_c + 1)
            else:
                groups.append((r, 1))
                prev_k = k
    else:
        # "exact" — global dedup preserving first appearance order
        buckets: dict[Any, list[Any]] = {}
        capped = False
        for r in rows:
            k = row_key(r, key_order=uniform_key_order, key_set=uniform_key_set)
            hit = buckets.get(k)
            if hit is not None:
                hit[1] += 1
            elif len(buckets) < max_keys:
                buckets[k] = [r, 1]
            else:
                capped = True
                # Stop merging new keys once cap hit to bound RAM strictly (RT-09)
                buckets[f"__cap_{len(buckets)}"] = [r, 1]
        groups = [(b[0], b[1]) for b in buckets.values()]

    if len(groups) == len(rows):
        return rows, {"distinct_mode": mode, "input_rows": len(rows), "output_rows": len(rows), "lossy": False, "wrapped": False}

    out: list[Any] = []
    if needs_wrap:
        for r, cnt in groups:
            out.append({"item": r, "count": cnt})
    else:
        for r, cnt in groups:
            if isinstance(r, dict):
                copy_r = dict(r)
                copy_r[count_field] = cnt
                out.append(copy_r)
            else:
                out.append({"item": r, "count": cnt})

    return out, {
        "distinct_mode": mode,
        "input_rows": len(rows),
        "output_rows": len(out),
        "lossy": False,
        "wrapped": needs_wrap,
        "count_field": "count" if needs_wrap else count_field,
    }


def _json_type_name(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, (int, float)):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    return type(val).__name__


def infer_schema_sketch(value: Any, *, depth: int = 0, max_depth: int = 4) -> dict[str, Any]:
    """Runtime-inferred JSON schema sketch with all untrusted concrete values stripped (RT-11)."""
    t = _json_type_name(value)
    if depth >= max_depth:
        return {"type": t}
    if isinstance(value, dict):
        keys = sorted(value.keys())
        shown = keys[:24]
        props = {k: infer_schema_sketch(value[k], depth=depth + 1, max_depth=max_depth) for k in shown}
        out: dict[str, Any] = {"type": "object", "keys_total": len(keys), "properties": props}
        if len(keys) > len(shown):
            out["keys_truncated"] = True
        return out
    if isinstance(value, list):
        out = {"type": "array", "length": len(value)}
        if value:
            out["items"] = infer_schema_sketch(value[0], depth=depth + 1, max_depth=max_depth)
        return out
    return {"type": t}


class SchemaSketchCache:
    """Bounded LRU cache of runtime-inferred schema sketches per qualified tool (RT-11)."""

    def __init__(self, max_entries: int = MAX_SKETCH_ENTRIES) -> None:
        self.max_entries = max_entries
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def record(self, qualified_tool: str, value: Any) -> dict[str, Any]:
        sketch = infer_schema_sketch(value)
        if qualified_tool in self._cache:
            self._cache.move_to_end(qualified_tool)
        elif len(self._cache) >= self.max_entries:
            self._cache.popitem(last=False)
        self._cache[qualified_tool] = sketch
        return sketch

    def get(self, qualified_tool: str) -> dict[str, Any] | None:
        return self._cache.get(qualified_tool)


def validate_output_schema(structured_content: Any, output_schema: dict[str, Any] | None) -> tuple[bool, str | None]:
    """Validate structuredContent against declared outputSchema (JSON Schema 2020-12, RT-11)."""
    if output_schema is None or structured_content is None:
        return True, None
    try:
        jsonschema.validate(instance=structured_content, schema=output_schema)
        return True, None
    except jsonschema.ValidationError as exc:
        path = "/".join(str(p) for p in exc.absolute_path) or "$"
        return False, f"{path}: {exc.message[:180]}"
    except jsonschema.SchemaError as exc:
        return False, f"invalid_output_schema: {exc.message[:180]}"


def _node_outline(val: Any) -> dict[str, Any]:
    raw_bytes = _utf8_len(compact_json(val))
    if isinstance(val, list):
        info: dict[str, Any] = {"_type": "array", "_count": len(val), "_bytes": raw_bytes}
        if val and isinstance(val[0], dict):
            info["_sample_keys"] = list(val[0].keys())[:10]
        return info
    if isinstance(val, dict):
        hist = Counter(_json_type_name(v) for v in val.values())
        return {
            "_type": "object",
            "_keys_total": len(val),
            "_bytes": raw_bytes,
            "_type_hist": dict(hist),
            "_sample_keys": sorted(val.keys())[:8],
        }
    if isinstance(val, str):
        return {"_type": "string", "_chars": len(val), "_bytes": raw_bytes, "_head": val[:48]}
    return val


def _paginate_wide_dict(d: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    """Deterministic wide-dict key pagination keeping strict valid JSON (RT-07)."""
    keys = sorted(d.keys())
    hist = Counter(_json_type_name(v) for v in d.values())
    meta: dict[str, Any] = {
        "_keys_total": len(keys),
        "_keys_shown": 0,
        "_type_hist": dict(hist),
    }
    shown: dict[str, Any] = {}
    used = _utf8_len(compact_json(meta)) + 16
    for k in keys:
        v = d[k]
        # Keep small scalars directly, outline large nested values
        entry_val = v if (not isinstance(v, (dict, list)) and _utf8_len(compact_json(v)) <= 120) else _node_outline(v)
        pair_bytes = _utf8_len(compact_json({k: entry_val}))
        if used + pair_bytes > max_bytes and len(shown) >= 5:
            break
        shown[k] = entry_val
        used += pair_bytes
    meta["_keys_shown"] = len(shown)
    out = dict(shown)
    out.update(meta)
    return out


def _compact_sample_list(arr: list[Any], max_bytes: int) -> tuple[list[Any] | dict[str, Any], bool]:
    """Keep leading items fitting max_bytes, or return structural outline if even item 0 exceeds budget."""
    if not arr:
        return [], False
    out: list[Any] = []
    used = 2
    for item in arr:
        s_len = len(compact_json(item).encode("utf-8")) + 1
        if used + s_len > max_bytes:
            break
        out.append(item)
        used += s_len
    if out:
        return out, len(out) < len(arr)
    return _node_outline(arr), True


def fold_json_water_filling(
    data: Any,
    *,
    budget_tokens: int,
    exact_counter: Callable[[str], int] | None = None,
    cached_profile: str | None = None,
) -> tuple[Any, str, list[dict[str, Any]]]:
    """Guarantee strictly valid JSON fitting budget using multi-branch fair-share folding (RT-07).

    NEVER slices mid-JSON lines! Returns (folded_obj, strategy, outline_paths).
    """
    outline_paths: list[dict[str, Any]] = []
    max_bytes = max(400, int(budget_tokens * 2.55))
    tok_limit = int(budget_tokens * 1.15)
    fast_ratio = PROFILE_RATIOS.get(cached_profile, 2.55) if (exact_counter is None and cached_profile) else None

    def fits(obj: Any) -> bool:
        txt = compact_json(obj)
        if fast_ratio is not None and cached_profile == "json_structured" and txt.isascii():
            return (len(txt) / fast_ratio) <= tok_limit
        toks, _ = estimate_tokens(txt, exact_counter=exact_counter)
        return toks <= tok_limit

    if fits(data):
        return data, "untouched", outline_paths

    # Case 1: Root is a list -> lossless DISTINCT first, then slice head items
    if isinstance(data, list):
        deduped, dstats = distinct_rows(data, mode="exact")
        if dstats["output_rows"] < dstats["input_rows"] and fits(deduped):
            return deduped, "distinct_only", outline_paths
        target = deduped if dstats["output_rows"] < dstats["input_rows"] else data
        # Fast single-pass prefix sizing avoids re-serializing target[:mid] O(log n) times
        if exact_counter is None:
            ratio = PROFILE_RATIOS.get(cached_profile or "json_structured", 2.55)
            char_limit = int(tok_limit * ratio)
            used_chars = 2  # []
            best = 0
            for item in target:
                s_len = len(compact_json(item)) + (1 if best > 0 else 0)
                if used_chars + s_len > char_limit:
                    break
                used_chars += s_len
                best += 1
            # Verify once with full profile check (shrinks if non-ASCII/CJK raises density)
            while best > 0 and not fits(target[:best]):
                best = max(0, best - max(1, best // 8))
        else:
            lo, hi, best = 0, len(target), 0
            while lo <= hi:
                mid = (lo + hi) // 2
                if fits(target[:mid]):
                    best = mid
                    lo = mid + 1
                else:
                    hi = mid - 1
        if best > 0:
            outline_paths.append({"path": "$", "type": "array", "shown": best, "total": len(target)})
            return target[:best], "distinct_then_slice" if target is deduped else "list_slice", outline_paths
        return _node_outline(target), "array_outline", [{"path": "$", "type": "array", "count": len(target)}]

    # Case 2: Root is a dict -> water-filling fair-share folding across competing branches
    if isinstance(data, dict):
        # Step 2a: Wide flat dict (> 40 keys or key-only cost > budget)
        key_only_cost = len(compact_json(list(data.keys())).encode("utf-8"))
        if len(data) > 40 or key_only_cost > max_bytes:
            paged = _paginate_wide_dict(data, max_bytes=max_bytes)
            outline_paths.append({"path": "$", "type": "wide_dict", "keys_shown": paged["_keys_shown"], "keys_total": paged["_keys_total"]})
            return paged, "wide_dict_page", outline_paths

        # Step 2b: Water-filling recursive folding — keep small scalars, iteratively fold largest container child
        working = dict(data)
        folded_keys: set[str] = set()

        def child_bytes(k: str) -> int:
            return len(compact_json(working[k]).encode("utf-8"))

        for _ in range(len(working) * 2 + 4):
            if fits(working):
                return working, "dict_outline" if folded_keys else "untouched", outline_paths
            # Pick largest container/string child not yet reduced to minimal outline
            candidates = [
                (child_bytes(k), k)
                for k in working
                if k not in folded_keys and isinstance(working[k], (dict, list, str))
            ]
            if not candidates:
                break
            candidates.sort(reverse=True)
            _, big_k = candidates[0]
            val = working[big_k]
            if isinstance(val, list):
                # Try lossless DISTINCT first
                deduped, ds = distinct_rows(val, mode="exact")
                if ds["output_rows"] < ds["input_rows"]:
                    working[big_k] = deduped
                    if fits(working):
                        return working, "distinct_only", outline_paths
                # Replace with compact outline
                info = _node_outline(val)
                working[big_k] = info
                folded_keys.add(big_k)
                outline_paths.append({"path": f"$.{big_k}", "type": "array", "count": len(val), "bytes": info["_bytes"]})
            elif isinstance(val, dict):
                # If a nested dict holds sub-lists/sub-dicts (like kprsnt.get_hiring_evidence.categorized_domains),
                # outline its children first so top-level category structure stays visible!
                if len(val) <= 20 and any(isinstance(sv, (dict, list)) for sv in val.values()):
                    sub_out = {}
                    for sk, sv in val.items():
                        so = _node_outline(sv)
                        sub_out[sk] = so
                        path_esc = f"$.{big_k}['{sk}']" if (" " in sk or "." in sk) else f"$.{big_k}.{sk}"
                        if isinstance(sv, list):
                            outline_paths.append({"path": path_esc, "type": "array", "count": len(sv), "bytes": so["_bytes"]})
                        elif isinstance(sv, dict):
                            outline_paths.append({"path": path_esc, "type": "object", "keys": len(sv), "bytes": so["_bytes"]})
                    working[big_k] = sub_out
                else:
                    info = _node_outline(val)
                    working[big_k] = info
                    outline_paths.append({"path": f"$.{big_k}", "type": "object", "keys": len(val), "bytes": info["_bytes"]})
                folded_keys.add(big_k)
            elif isinstance(val, str):
                info = _node_outline(val)
                working[big_k] = info
                folded_keys.add(big_k)
                outline_paths.append({"path": f"$.{big_k}", "type": "string", "chars": len(val), "bytes": info["_bytes"]})

        # Final safety valve: paginate root dict keys if outline still slightly exceeded budget
        if not fits(working):
            paged = _paginate_wide_dict(working, max_bytes=max_bytes)
            return paged, "wide_dict_page", outline_paths
        return working, "dict_outline", outline_paths

    # Case 3: Scalar JSON leaf
    return _node_outline(data), "scalar_outline", outline_paths


def collapse_log_templates(text: str, *, max_templates: int = 25) -> tuple[str, dict[str, Any]]:
    """Explicitly opt-in lossy log template collapse (RT-14: mode='log_template')."""
    lines = text.splitlines()
    counts: Counter[str] = Counter()
    for ln in lines:
        norm = _ISO_TS_RE.sub("<TS>", ln)
        norm = _UUID_RE.sub("<UUID>", norm)
        norm = _HEX_ID_RE.sub("<HEX_ID>", norm)
        norm = _LONG_HEX_RE.sub("<HEX>", norm)
        counts[norm] += 1
    parts = [f"[{c}x] {tmpl}" for tmpl, c in counts.most_common(max_templates)]
    if len(counts) > max_templates:
        parts.append(f"... ({len(counts) - max_templates} additional distinct templates omitted)")
    return "\n".join(parts), {"lossy": True, "lines_in": len(lines), "templates_total": len(counts)}


def _dedup_repr_rows(
    text: str,
    *,
    max_bytes: int = _MAX_REPR_DEDUP_BYTES,
    max_depth: int = _MAX_REPR_DEPTH,
    min_items: int = 20,
) -> tuple[str | None, dict[str, Any] | None]:
    """Strictly non-eval, linear-time, depth-capped deduper for flat Python list-of-dict/tuple reprs.

    Never calls ast.literal_eval/eval/exec and never recurses.
    Returns (deduped_text, stats) when exact dedup saves >= 30% of rows; else (None, None).
    """
    if _utf8_len(text) > max_bytes:
        return None, None
    s = text.strip()
    if len(s) < 6 or s[0] != "[" or s[-1] != "]":
        return None, None
    i = 1
    n = len(s)
    while i < n and s[i].isspace():
        i += 1
    if i >= n or s[i] not in ("{", "("):
        return None, None

    # Fast linear C-regex path for flat dict/tuple list reprs without backslash escapes.
    items: list[str] = []
    inner = s[1:-1]
    pos = 0
    end_inner = len(inner)
    fast_ok = "\\" not in inner
    if fast_ok:
        for m in _REPR_FAST_ITEM_RE.finditer(inner):
            if m.start() != pos:
                fast_ok = False
                break
            items.append(m.group(1))
            pos = m.end()
        if pos != end_inner:
            fast_ok = False

    if not fast_ok:
        # Exact fallback scanner (handles escaped quotes and bounded nested containers <= max_depth).
        items = []
        depth = 1
        quote: str | None = None
        elem_start: int | None = None
        prev_pos = 1
        end_idx = n - 1
        for m in _REPR_TOKEN_RE.finditer(s, i, end_idx):
            pos = m.start()
            ch = m.group(0)
            if quote is not None:
                if ch == quote:
                    bs = 0
                    idx = pos - 1
                    while idx >= 0 and s[idx] == "\\":
                        bs += 1
                        idx -= 1
                    if not (bs & 1):
                        quote = None
                continue
            if depth == 1 and elem_start is None and pos > prev_pos:
                gap = s[prev_pos:pos]
                if gap and not gap.isspace():
                    return None, None
            prev_pos = pos + 1
            if ch == "'" or ch == '"':
                if depth == 1:
                    return None, None
                quote = ch
            elif ch == "{" or ch == "(" or ch == "[":
                if depth == 1 and elem_start is None:
                    if ch not in ("{", "("):
                        return None, None
                    elem_start = pos
                depth += 1
                if depth > max_depth:
                    return None, None
            elif ch == "}" or ch == ")" or ch == "]":
                depth -= 1
                if depth < 1:
                    return None, None
                if depth == 1 and elem_start is not None:
                    items.append(s[elem_start : pos + 1])
                    elem_start = None
            elif ch == ",":
                if depth == 1 and elem_start is not None:
                    return None, None

        if quote is not None or depth != 1 or elem_start is not None:
            return None, None
        tail = s[prev_pos:end_idx]
        if tail and not tail.isspace():
            return None, None

    if len(items) < min_items:
        return None, None

    # Exact insertion-ordered C Counter deduplication (SipHash-protected, zero collisions, bounded <= 512 KB).
    counts = Counter(items)
    if len(counts) >= len(items) * 0.7:
        return None, None

    dedup_lines = [f"[{cnt}x] {item}" if cnt > 1 else item for item, cnt in counts.items()]
    return "\n".join(dedup_lines), {
        "lossy": False,
        "input_rows": len(items),
        "output_rows": len(counts),
        "parser": "non_eval_linear_scan",
        "max_depth_cap": max_depth,
    }


def _slice_text_lines(
    text: str,
    budget_tokens: int,
    exact_counter: Callable[[str], int] | None = None,
    *,
    cached_profile: str | None = None,
) -> tuple[str, int, int]:
    """Slice plain text on line boundaries (or char boundary for monolithic single-line dense blobs)."""
    profile = cached_profile or detect_profile(text)
    ratio = PROFILE_RATIOS.get(profile, 2.55)
    # Fast char-budget pre-cap avoids scanning multi-MB text repeatedly on DoS payloads!
    char_budget = max(256, int(budget_tokens * ratio))
    if exact_counter is None:
        head = text[: char_budget + 512]
        nl_idx = head.find("\n")
        if nl_idx == -1 or nl_idx > 1000:
            # Monolithic single-line dense blob (hex/base64/Python literal DoS)
            sliced = text[:char_budget]
            return sliced, len(sliced), len(text)
        cut = text[:char_budget]
        last_nl = cut.rfind("\n")
        sliced = cut[:last_nl] if last_nl > 0 else cut
        # Estimate total lines cheaply via newline count on slice or full string only if <= 1 MB
        shown_lines = sliced.count("\n") + 1
        total_lines = text.count("\n") + 1 if len(text) <= 1_048_576 else -1
        return sliced, shown_lines, total_lines

    lines = text.splitlines()
    total = len(lines)
    if total <= 1 or max(len(ln) for ln in lines[:10]) > 1000:
        lo, hi, best = 0, min(len(text), budget_tokens * 4), 0
        while lo <= hi:
            mid = (lo + hi) // 2
            toks, _ = estimate_tokens(text[:mid], exact_counter=exact_counter)
            if toks <= budget_tokens:
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1
        return text[:best], best, len(text)

    lo, hi, best = 0, total, 0
    while lo <= hi:
        mid = (lo + hi) // 2
        toks, _ = estimate_tokens("\n".join(lines[:mid]), exact_counter=exact_counter)
        if toks <= budget_tokens:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    best = max(1, best)
    return "\n".join(lines[:best]), best, total


@dataclass
class ShapedResponse:
    block0_text: str
    block1_meta: dict[str, Any] | None
    is_json_block0: bool
    shaped: bool
    strategy: str
    lossy: bool
    raw_bytes: int
    raw_est_tokens: int
    shown_est_tokens: int
    raw_tok_profile: str
    output_schema_mismatch: bool = False
    output_schema_error: str | None = None
    sanitized_nonfinite: bool = False
    outline_paths: list[dict[str, Any]] = field(default_factory=list)


def shape_result(
    raw_text: str,
    *,
    tool_name: str,
    side_effect: str,
    taint: TaintLabel,
    structured_content: Any = None,
    output_schema: dict[str, Any] | None = None,
    shaping: str = "auto",
    distinct_mode: str = "exact",
    mode: str = "raw",
    budget_tokens: int = DEFAULT_RESPONSE_BUDGET,
    max_json_parse_bytes: int = DEFAULT_MAX_JSON_PARSE_BYTES,
    max_json_depth: int = DEFAULT_MAX_JSON_DEPTH,
    handle_id: str | None = None,
    ttl_s: int = 900,
    exact_counter: Callable[[str], int] | None = None,
    extra_meta: dict[str, Any] | None = None,
    private_preview_mode: str = "warn_redacted",
    secret_values: list[str] | set[str] | None = None,
) -> ShapedResponse:
    """Apply Stage 1 shaping and produce a 2-block TextContent result (Block 0 valid JSON if JSON input)."""
    if private_preview_mode not in PRIVATE_PREVIEW_MODES:
        raise ValueError(
            f"Invalid private_preview_mode={private_preview_mode!r}; expected one of {PRIVATE_PREVIEW_MODES}."
        )

    is_private_only = (taint.confidentiality == "private") and (not taint.is_secret)
    priv_meta: dict[str, Any] = {}
    redacted_count = 0

    # RT-04: Secret handles ALWAYS default to handle_only (suppress raw inline preview!).
    # v0.5: Private handles default to 'warn_redacted' (mask obvious secrets + emit Block 1 warning)
    #       and support strict 'handle_only' suppression.
    effective_shaping = shaping
    if taint.is_secret and shaping == "auto":
        effective_shaping = "handle_only"
    elif is_private_only:
        priv_meta["private_preview_mode"] = private_preview_mode
        if private_preview_mode == "handle_only" and shaping == "auto":
            effective_shaping = "handle_only"
            priv_meta["privacy_warning"] = (
                "private_handle_suppressed: raw content withheld under private_preview_mode='handle_only'; "
                "use query_handle with explicit ops."
            )
        else:
            priv_meta["privacy_warning"] = (
                "private_handle: preview may contain sensitive data; obvious credential tokens redacted. "
                "Set private_preview_mode='handle_only' for strict suppression."
            )

    raw_bytes = _utf8_len(raw_text)
    raw_toks, raw_profile = estimate_tokens(raw_text, exact_counter=exact_counter)

    # Check structuredContent size independently (fixes S13 threshold bypass!)
    struct_toks = 0
    if structured_content is not None:
        struct_txt = compact_json(structured_content)
        struct_toks, _ = estimate_tokens(struct_txt, exact_counter=exact_counter)
    effective_raw_toks = max(raw_toks, struct_toks)

    # RT-11: Validate structuredContent against declared outputSchema if present
    os_ok, os_err = validate_output_schema(structured_content, output_schema)

    ok_json, parsed, had_nf, parse_err = safe_parse_json(
        raw_text,
        max_parse_bytes=max_json_parse_bytes,
        max_depth=max_json_depth,
    )

    # Apply non-destructive preview redaction for 'private' handles in warn_redacted mode
    # (HandleStore keeps the raw text untouched for authorized non-openWorld local query_handle ops).
    display_text = raw_text
    display_parsed = parsed
    if is_private_only and effective_shaping != "handle_only" and private_preview_mode == "warn_redacted":
        if ok_json:
            display_parsed, redacted_count = redact_secrets_in_value(parsed, secret_values)
            if redacted_count > 0:
                display_text = compact_json(display_parsed)
        else:
            display_text, redacted_count = redact_secrets_counted(raw_text, secret_values)
        if redacted_count > 0:
            priv_meta["redacted"] = True
            priv_meta["redacted_count"] = redacted_count

    merged_extra_meta: dict[str, Any] | None = dict(extra_meta) if extra_meta else None
    if priv_meta:
        merged_extra_meta = dict(merged_extra_meta or {})
        merged_extra_meta.update(priv_meta)

    # Use merged_extra_meta for all downstream metadata emission
    extra_meta = merged_extra_meta
    raw_text = display_text
    parsed = display_parsed

    # Explicit handle_only mode (or secret/private suppression)
    if effective_shaping == "handle_only":
        stub: dict[str, Any] = {"_handle_only": True, "_raw_bytes": raw_bytes, "_raw_est_tokens": raw_toks}
        if taint.is_secret:
            stub["_secret_preview_suppressed"] = True
        elif is_private_only:
            stub["_private_preview_suppressed"] = True
        b0 = compact_json(stub)
        b0_toks, _ = estimate_tokens(b0, exact_counter=exact_counter)
        meta = _build_meta(
            tool_name=tool_name,
            side_effect=side_effect,
            handle_id=handle_id,
            ttl_s=ttl_s,
            shaped=True,
            strategy="handle_only",
            lossy=True,
            valid_json_block0=True,
            raw_bytes=raw_bytes,
            raw_toks=raw_toks,
            shown_toks=b0_toks,
            taint=taint,
            os_ok=os_ok,
            os_err=os_err,
            had_nf=had_nf,
            outline_paths=[],
            extra_meta=extra_meta,
        )
        return ShapedResponse(
            block0_text=b0,
            block1_meta=meta,
            is_json_block0=True,
            shaped=True,
            strategy="handle_only",
            lossy=True,
            raw_bytes=raw_bytes,
            raw_est_tokens=raw_toks,
            shown_est_tokens=b0_toks,
            raw_tok_profile=raw_profile,
            output_schema_mismatch=not os_ok,
            output_schema_error=os_err,
            sanitized_nonfinite=had_nf,
        )

    # RT-19: Adaptive skip-preview rule when payload <= 2,500t AND valid JSON AND DISTINCT saves < 35%
    if effective_shaping == "auto" and ok_json and struct_toks <= budget_tokens:
        if effective_raw_toks <= budget_tokens:
            has_spoof_marker_j = any(m in raw_text for m in ("[PREVIEW:", "[DISTINCT:", "[GW]"))
            b0 = compact_json(parsed) if had_nf else raw_text
            meta = None
            if (not os_ok) or had_nf or extra_meta or has_spoof_marker_j:
                em_j = dict(extra_meta or {})
                if has_spoof_marker_j:
                    em_j["spoof_marker_detected"] = True
                meta = _build_meta(
                    tool_name=tool_name, side_effect=side_effect, handle_id=handle_id, ttl_s=ttl_s,
                    shaped=False, strategy="untouched", lossy=False, valid_json_block0=True,
                    raw_bytes=raw_bytes, raw_toks=raw_toks, shown_toks=raw_toks, taint=taint,
                    os_ok=os_ok, os_err=os_err, had_nf=had_nf, outline_paths=[], extra_meta=em_j,
                )
            return ShapedResponse(
                block0_text=b0, block1_meta=meta, is_json_block0=True, shaped=False,
                strategy="untouched", lossy=False, raw_bytes=raw_bytes,
                raw_est_tokens=raw_toks, shown_est_tokens=raw_toks, raw_tok_profile=raw_profile,
                output_schema_mismatch=not os_ok, output_schema_error=os_err, sanitized_nonfinite=had_nf,
            )
        if effective_raw_toks <= 2_500 and isinstance(parsed, list):
            deduped, ds = distinct_rows(parsed, mode=distinct_mode)
            d_txt = compact_json(deduped)
            d_toks, _ = estimate_tokens(d_txt, exact_counter=exact_counter)
            if d_toks > 0.65 * raw_toks:
                # Skip preview overhead entirely!
                b0 = compact_json(parsed) if had_nf else raw_text
                meta = None
                if (not os_ok) or had_nf or extra_meta:
                    meta = _build_meta(
                        tool_name=tool_name, side_effect=side_effect, handle_id=handle_id, ttl_s=ttl_s,
                        shaped=False, strategy="skip_preview_passthrough", lossy=False, valid_json_block0=True,
                        raw_bytes=raw_bytes, raw_toks=raw_toks, shown_toks=raw_toks, taint=taint,
                        os_ok=os_ok, os_err=os_err, had_nf=had_nf, outline_paths=[], extra_meta=extra_meta,
                    )
                return ShapedResponse(
                    block0_text=b0, block1_meta=meta, is_json_block0=True, shaped=False,
                    strategy="skip_preview_passthrough", lossy=False, raw_bytes=raw_bytes,
                    raw_est_tokens=raw_toks, shown_est_tokens=raw_toks, raw_tok_profile=raw_profile,
                    output_schema_mismatch=not os_ok, output_schema_error=os_err, sanitized_nonfinite=had_nf,
                )

    # JSON shaping path (strictly valid JSON in Block 0, ZERO mid-JSON line slicing!)
    if ok_json:
        if effective_shaping == "distinct_only" and isinstance(parsed, list):
            deduped, _ = distinct_rows(parsed, mode=distinct_mode)
            b0 = compact_json(deduped)
            b0_toks, _ = estimate_tokens(b0, exact_counter=exact_counter)
            meta = _build_meta(
                tool_name=tool_name, side_effect=side_effect, handle_id=handle_id, ttl_s=ttl_s,
                shaped=True, strategy="distinct_only", lossy=False, valid_json_block0=True,
                raw_bytes=raw_bytes, raw_toks=raw_toks, shown_toks=b0_toks, taint=taint,
                os_ok=os_ok, os_err=os_err, had_nf=had_nf, outline_paths=[], extra_meta=extra_meta,
            )
            return ShapedResponse(
                block0_text=b0, block1_meta=meta, is_json_block0=True, shaped=True,
                strategy="distinct_only", lossy=False, raw_bytes=raw_bytes,
                raw_est_tokens=raw_toks, shown_est_tokens=b0_toks, raw_tok_profile=raw_profile,
                output_schema_mismatch=not os_ok, output_schema_error=os_err, sanitized_nonfinite=had_nf,
            )

        folded, strategy, paths = fold_json_water_filling(
            parsed, budget_tokens=budget_tokens, exact_counter=exact_counter, cached_profile=raw_profile
        )
        b0 = compact_json(folded)
        b0_toks, _ = estimate_tokens(b0, exact_counter=exact_counter)
        lossy = strategy not in ("untouched", "distinct_only")
        meta = _build_meta(
            tool_name=tool_name, side_effect=side_effect, handle_id=handle_id, ttl_s=ttl_s,
            shaped=(strategy != "untouched"), strategy=strategy, lossy=lossy, valid_json_block0=True,
            raw_bytes=raw_bytes, raw_toks=raw_toks, shown_toks=b0_toks, taint=taint,
            os_ok=os_ok, os_err=os_err, had_nf=had_nf, outline_paths=paths, extra_meta=extra_meta,
        )
        return ShapedResponse(
            block0_text=b0, block1_meta=meta, is_json_block0=True, shaped=(strategy != "untouched"),
            strategy=strategy, lossy=lossy, raw_bytes=raw_bytes,
            raw_est_tokens=raw_toks, shown_est_tokens=b0_toks, raw_tok_profile=raw_profile,
            output_schema_mismatch=not os_ok, output_schema_error=os_err, sanitized_nonfinite=had_nf,
            outline_paths=paths,
        )

    # Plain-text / log / Python-literal / oversized-JSON path (NO ast.literal_eval!)
    if effective_raw_toks <= budget_tokens and mode != "log_template":
        has_spoof_marker = any(m in raw_text for m in ("[PREVIEW:", "[DISTINCT:", "[GW]"))
        meta = None
        is_depth_err = bool(parse_err and parse_err.startswith("json_depth_exceeded"))
        if (not os_ok) or extra_meta or is_depth_err or has_spoof_marker:
            em = dict(extra_meta or {})
            if is_depth_err:
                em["json_parse_note"] = parse_err
            if has_spoof_marker:
                em["spoof_marker_detected"] = True
            meta = _build_meta(
                tool_name=tool_name, side_effect=side_effect, handle_id=handle_id, ttl_s=ttl_s,
                shaped=False, strategy="untouched_flagged" if is_depth_err else "untouched",
                lossy=False, valid_json_block0=False,
                raw_bytes=raw_bytes, raw_toks=raw_toks, shown_toks=raw_toks, taint=taint,
                os_ok=os_ok, os_err=os_err, had_nf=False, outline_paths=[], extra_meta=em,
            )
        return ShapedResponse(
            block0_text=raw_text, block1_meta=meta, is_json_block0=False, shaped=False,
            strategy="untouched_flagged" if is_depth_err else "untouched", lossy=False, raw_bytes=raw_bytes,
            raw_est_tokens=raw_toks, shown_est_tokens=raw_toks, raw_tok_profile=raw_profile,
            output_schema_mismatch=not os_ok, output_schema_error=os_err,
        )

    # Try explicit log-template collapse if mode='log_template' (RT-14)
    if mode == "log_template":
        collapsed, lstats = collapse_log_templates(raw_text)
        c_toks, _ = estimate_tokens(collapsed, exact_counter=exact_counter)
        if c_toks > budget_tokens:
            collapsed, shown, total = _slice_text_lines(collapsed, budget_tokens, exact_counter=exact_counter)
            c_toks, _ = estimate_tokens(collapsed, exact_counter=exact_counter)
            strat = "log_template_sliced"
        else:
            strat = "log_template"
        em = dict(extra_meta or {})
        em["log_stats"] = lstats
        meta = _build_meta(
            tool_name=tool_name, side_effect=side_effect, handle_id=handle_id, ttl_s=ttl_s,
            shaped=True, strategy=strat, lossy=True, valid_json_block0=False,
            raw_bytes=raw_bytes, raw_toks=raw_toks, shown_toks=c_toks, taint=taint,
            os_ok=os_ok, os_err=os_err, had_nf=False, outline_paths=[], extra_meta=em,
        )
        return ShapedResponse(
            block0_text=collapsed, block1_meta=meta, is_json_block0=False, shaped=True,
            strategy=strat, lossy=True, raw_bytes=raw_bytes,
            raw_est_tokens=raw_toks, shown_est_tokens=c_toks, raw_tok_profile=raw_profile,
            output_schema_mismatch=not os_ok, output_schema_error=os_err,
        )

    # Raw text lossless line dedup (or non-eval linear flat-repr row dedup) + slice if needed.
    # Strictly skip full-text hashing above 512 KB for DoS safety (S17)!
    raw_for_slice = raw_text
    strat = "text_slice"
    repr_stats: dict[str, Any] | None = None
    if raw_bytes <= _MAX_REPR_DEDUP_BYTES:
        lines = raw_text.splitlines()
        if len(lines) >= 20:
            line_counts = Counter(lines)
            if len(line_counts) < len(lines) * 0.7:
                dedup_lines = [f"[{cnt}x] {ln}" if cnt > 1 else ln for ln, cnt in line_counts.items()]
                dedup_text = "\n".join(dedup_lines)
                d_toks, _ = estimate_tokens(dedup_text, exact_counter=exact_counter)
                if d_toks <= budget_tokens:
                    meta = _build_meta(
                        tool_name=tool_name, side_effect=side_effect, handle_id=handle_id, ttl_s=ttl_s,
                        shaped=True, strategy="text_distinct_lines", lossy=False, valid_json_block0=False,
                        raw_bytes=raw_bytes, raw_toks=raw_toks, shown_toks=d_toks, taint=taint,
                        os_ok=os_ok, os_err=os_err, had_nf=False, outline_paths=[], extra_meta=extra_meta,
                    )
                    return ShapedResponse(
                        block0_text=dedup_text, block1_meta=meta, is_json_block0=False, shaped=True,
                        strategy="text_distinct_lines", lossy=False, raw_bytes=raw_bytes,
                        raw_est_tokens=raw_toks, shown_est_tokens=d_toks, raw_tok_profile=raw_profile,
                        output_schema_mismatch=not os_ok, output_schema_error=os_err,
                    )
                raw_for_slice = dedup_text
                strat = "text_distinct_then_slice"
        else:
            dedup_repr, repr_stats = _dedup_repr_rows(raw_text)
            if dedup_repr is not None:
                d_toks, _ = estimate_tokens(dedup_repr, exact_counter=exact_counter)
                if d_toks <= budget_tokens:
                    em = dict(extra_meta or {})
                    em["repr_dedup"] = repr_stats
                    meta = _build_meta(
                        tool_name=tool_name, side_effect=side_effect, handle_id=handle_id, ttl_s=ttl_s,
                        shaped=True, strategy="text_distinct_repr_rows", lossy=False, valid_json_block0=False,
                        raw_bytes=raw_bytes, raw_toks=raw_toks, shown_toks=d_toks, taint=taint,
                        os_ok=os_ok, os_err=os_err, had_nf=False, outline_paths=[], extra_meta=em,
                    )
                    return ShapedResponse(
                        block0_text=dedup_repr, block1_meta=meta, is_json_block0=False, shaped=True,
                        strategy="text_distinct_repr_rows", lossy=False, raw_bytes=raw_bytes,
                        raw_est_tokens=raw_toks, shown_est_tokens=d_toks, raw_tok_profile=raw_profile,
                        output_schema_mismatch=not os_ok, output_schema_error=os_err,
                    )
                raw_for_slice = dedup_repr
                strat = "text_distinct_repr_then_slice"

    sliced, shown, total = _slice_text_lines(raw_for_slice, budget_tokens, exact_counter=exact_counter, cached_profile=raw_profile)
    s_toks, _ = estimate_tokens(sliced, exact_counter=exact_counter)
    em = dict(extra_meta or {})
    if repr_stats is not None:
        em["repr_dedup"] = repr_stats
    if parse_err and parse_err != "not_json_container":
        em["json_parse_note"] = parse_err
    meta = _build_meta(
        tool_name=tool_name, side_effect=side_effect, handle_id=handle_id, ttl_s=ttl_s,
        shaped=True, strategy=strat, lossy=True, valid_json_block0=False,
        raw_bytes=raw_bytes, raw_toks=raw_toks, shown_toks=s_toks, taint=taint,
        os_ok=os_ok, os_err=os_err, had_nf=False,
        outline_paths=[{"path": "$", "shown": shown, "total": total}],
        extra_meta=em,
    )
    return ShapedResponse(
        block0_text=sliced, block1_meta=meta, is_json_block0=False, shaped=True,
        strategy=strat, lossy=True, raw_bytes=raw_bytes,
        raw_est_tokens=raw_toks, shown_est_tokens=s_toks, raw_tok_profile=raw_profile,
        output_schema_mismatch=not os_ok, output_schema_error=os_err,
        outline_paths=[{"path": "$", "shown": shown, "total": total}],
    )


def _build_meta(
    *,
    tool_name: str,
    side_effect: str,
    handle_id: str | None,
    ttl_s: int,
    shaped: bool,
    strategy: str,
    lossy: bool,
    valid_json_block0: bool,
    raw_bytes: int,
    raw_toks: int,
    shown_toks: int,
    taint: TaintLabel,
    os_ok: bool,
    os_err: str | None,
    had_nf: bool,
    outline_paths: list[dict[str, Any]],
    extra_meta: dict[str, Any] | None,
) -> dict[str, Any]:
    m: dict[str, Any] = {
        "gw": "2",
        "tool": tool_name,
        "side_effect": side_effect,
        "shaped": shaped,
        "strategy": strategy,
        "lossy": lossy,
        "valid_json_block0": valid_json_block0,
        "raw_bytes": raw_bytes,
        "raw_est_tokens": raw_toks,
        "shown_est_tokens": shown_toks,
        "taint": taint.to_dict(),
    }
    if handle_id:
        m["result_id"] = handle_id
        m["cached_raw"] = True
        m["ttl_s"] = ttl_s
    if not os_ok:
        m["output_schema_mismatch"] = True
        m["output_schema_error"] = os_err
    if had_nf:
        m["sanitized_nonfinite"] = True
    if outline_paths:
        m["outline_paths"] = outline_paths[:8]
    if handle_id and shaped:
        m["next_hint"] = f"Use query_handle(handle='{handle_id}', ops=[...])"
    if extra_meta:
        m.update(extra_meta)
    return m
