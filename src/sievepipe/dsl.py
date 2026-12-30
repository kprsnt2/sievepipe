"""Stage 2 safe non-Turing 13-op Query DSL validator + executor (RT-09, RT-12, RT-13, RT-14).

Strict discriminated AST validation with 1-shot syntax-repair hints, lazy full `oneOf` JSON Schema
for `describe("_dsl")`, bounded intermediate bytes (8 MB after every op), streaming join byte cap,
group key/byte caps, SHA-256 distinct keying, and pure finite `compute` allowlist.
"""

from __future__ import annotations

import math
import re
import time
from collections import OrderedDict
from typing import Any, Callable

try:
    import re._parser as _re_parser  # Python 3.11+ stdlib AST parser
except ImportError:  # pragma: no cover
    import sre_parse as _re_parser  # type: ignore[no-redef]

from .jcs import compact_json, sanitize_nonfinite
from .shaper import DEFAULT_DISTINCT_KEY_CAP, distinct_rows

MAX_DSL_OPS = 12
MAX_INTERMEDIATE_BYTES = 8 * 1024 * 1024  # 8 MB after EVERY op (RT-09)
MAX_JOIN_INPUT_ROWS = 50_000
MAX_JOIN_OUTPUT_ROWS = 20_000
MAX_JOIN_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_JOIN_BUCKET_FANOUT = 500
MAX_GROUP_BUCKETS = 10_000
MAX_GROUP_KEY_BYTES = 512
MAX_GROUP_BYTES = 8 * 1024 * 1024
MAX_REGEX_LEN = 256
MAX_REGEX_TIME_S = 0.05  # 50 ms guard
MAX_PATH_DEPTH = 12
MAX_PRED_DEPTH = 5
MAX_PRED_CLAUSES = 32
MAX_COMPUTE_DEPTH = 4
MAX_COMPUTE_ARGS = 4
MAX_SPLIT_PARTS = 64

ALLOWED_OPS = (
    "select_path",
    "where",
    "grep",
    "pick",
    "distinct",
    "group",
    "sort",
    "join",
    "slice",
    "unwind",
    "extract",
    "compute",
    "keys_match",
)

ALLOWED_COMPUTE_FNS = (
    "add",
    "sub",
    "mul",
    "div",
    "round",
    "abs",
    "len",
    "lower",
    "upper",
    "split",
    "date_trunc",
    "coalesce",
)

_OP_TYPO_HINTS = {
    "filter": ("where", '{"op":"where","pred":{"field":"...","op":"eq|ne|lt|gt|in|contains","value":"..."}}'),
    "select": ("pick", '{"op":"pick","fields":["col1","col2"]}'),
    "project": ("pick", '{"op":"pick","fields":["col1","col2"]}'),
    "map": ("compute", '{"op":"compute","as":"out","expr":{"fn":"div","args":[{"field":"ms"},1000]}}'),
    "dedup": ("distinct", '{"op":"distinct","by":["id"]}'),
    "dedupe": ("distinct", '{"op":"distinct","by":["id"]}'),
    "unique": ("distinct", '{"op":"distinct","by":["id"]}'),
    "aggregate": ("group", '{"op":"group","by":"k","agg":{"n":{"fn":"count"}}}'),
    "groupby": ("group", '{"op":"group","by":"k","agg":{"n":{"fn":"count"}}}'),
    "order": ("sort", '{"op":"sort","by":[{"field":"x","dir":"desc"}]}'),
    "limit": ("slice", '{"op":"slice","offset":0,"limit":10}'),
    "head": ("slice", '{"op":"slice","offset":0,"limit":10}'),
    "flatten": ("unwind", '{"op":"unwind","field":"tags","as":"tag"}'),
    "explode": ("unwind", '{"op":"unwind","field":"tags","as":"tag"}'),
    "regex": ("extract", '{"op":"extract","field":"msg","pattern":"lat=(?P<ms>\\\\d+)","as":"parsed"}'),
}

# Pure-stdlib strict safe-regex validator (SAC-safe; google-re2 ships unsigned _re2.pyd on Win11).
MAX_REGEX_GROUP_DEPTH = 16
MAX_REGEX_REPEAT_BOUND = 256
_REPEAT_OPS = tuple(
    op for name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")
    if (op := getattr(_re_parser, name, None)) is not None
)
_POSSESSIVE_OP = getattr(_re_parser, "POSSESSIVE_REPEAT", None)


def _has_numeric_backref_outside_charclass(pattern: str) -> bool:
    """Detect numeric backreferences (\\1..\\9) outside character classes and escaped backslashes."""
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if not in_class and nxt in "123456789":
                return True
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        i += 1
    return False


def _has_disallowed_group_syntax(pattern: str) -> str | None:
    """Detect lookarounds, atomic groups, conditionals, and named backreferences outside [...] classes."""
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
            i += 1
            continue
        if ch == "]" and in_class:
            in_class = False
            i += 1
            continue
        if not in_class and ch == "(" and i + 1 < n and pattern[i + 1] == "?":
            tail = pattern[i + 2 : i + 4]
            if tail.startswith(("=", "!", "<=", "<!")):
                return "Lookaround assertions are disallowed (linear-time regex policy)."
            if tail.startswith(">"):
                return "Atomic groups '(?>...)' are disallowed (linear-time regex policy)."
            if tail.startswith("("):
                return "Conditional subpatterns '(?(...))' are disallowed (linear-time regex policy)."
            if tail.startswith("P="):
                return "Named backreferences '(?P=...)' are disallowed (linear-time regex policy)."
        i += 1
    return None


def _branch_first_chars(subpattern: Any) -> tuple[bool, set[int]]:
    """Return (is_wildcard_or_nullable, approx_first_codepoints) for conservative overlap detection."""
    if not subpattern:
        return True, set()
    op, av = subpattern[0]
    if op == _re_parser.LITERAL:
        return False, {av}
    if op == _re_parser.NOT_LITERAL:
        return True, set()
    if op == _re_parser.ANY:
        return True, set()
    if op == _re_parser.IN:
        if av and av[0][0] == _re_parser.NEGATE:
            return True, set()
        chars: set[int] = set()
        for iop, iav in av:
            if iop == _re_parser.LITERAL:
                chars.add(iav)
            elif iop == _re_parser.RANGE:
                lo, hi = iav
                if hi - lo > 64:
                    return True, set()
                chars.update(range(lo, hi + 1))
            elif iop == _re_parser.CATEGORY:
                return True, set()
        return False, chars
    if op == _re_parser.SUBPATTERN:
        return _branch_first_chars(av[3])
    if op == _re_parser.BRANCH:
        all_chars: set[int] = set()
        for br in av[1]:
            wild, bc = _branch_first_chars(br)
            if wild:
                return True, set()
            all_chars.update(bc)
        return False, all_chars
    if op in _REPEAT_OPS:
        min_r, _max_r, inner = av
        if min_r == 0:
            return True, set()
        return _branch_first_chars(inner)
    return True, set()


def _walk_safe_regex_ast(
    parsed: Any,
    *,
    in_repeat: bool = False,
    group_depth: int = 0,
    finite_product: int = 1,
) -> None:
    for op, av in parsed:
        if op in (_re_parser.GROUPREF, _re_parser.GROUPREF_EXISTS):
            raise DSLError("DSL_VALIDATION_ERROR", "Backreferences and conditional groups are disallowed (linear-time regex policy).")
        if op in (_re_parser.ASSERT, _re_parser.ASSERT_NOT):
            raise DSLError("DSL_VALIDATION_ERROR", "Lookaround assertions are disallowed (linear-time regex policy).")
        if op == _re_parser.SUBPATTERN:
            if group_depth + 1 > MAX_REGEX_GROUP_DEPTH:
                raise DSLError("DSL_VALIDATION_ERROR", f"Regex group nesting exceeds max {MAX_REGEX_GROUP_DEPTH}.")
            _walk_safe_regex_ast(av[3], in_repeat=in_repeat, group_depth=group_depth + 1, finite_product=finite_product)
        elif op == _re_parser.BRANCH:
            branches = av[1]
            if in_repeat and len(branches) > 1:
                seen_chars: set[int] = set()
                has_wild = False
                for br in branches:
                    wild, bc = _branch_first_chars(br)
                    if wild or has_wild or (seen_chars & bc):
                        raise DSLError(
                            "DSL_VALIDATION_ERROR",
                            "Overlapping or unbounded alternation inside quantifier disallowed (ReDoS protection).",
                        )
                    has_wild = wild
                    seen_chars.update(bc)
            for br in branches:
                _walk_safe_regex_ast(br, in_repeat=in_repeat, group_depth=group_depth, finite_product=finite_product)
        elif op in _REPEAT_OPS:
            if _POSSESSIVE_OP is not None and op == _POSSESSIVE_OP:
                raise DSLError("DSL_VALIDATION_ERROR", "Possessive quantifiers are disallowed (linear-time regex policy).")
            min_r, max_r, inner = av
            is_unbounded = (max_r == _re_parser.MAXREPEAT)
            if not is_unbounded and max_r > MAX_REGEX_REPEAT_BOUND:
                raise DSLError("DSL_VALIDATION_ERROR", f"Regex quantifier bound {max_r} exceeds max {MAX_REGEX_REPEAT_BOUND}.")
            if min_r > MAX_REGEX_REPEAT_BOUND:
                raise DSLError("DSL_VALIDATION_ERROR", f"Regex quantifier min bound {min_r} exceeds max {MAX_REGEX_REPEAT_BOUND}.")
            is_multi = is_unbounded or max_r > 1
            if in_repeat and is_multi:
                raise DSLError("DSL_VALIDATION_ERROR", "Nested quantifiers disallowed (ReDoS protection).")
            next_prod = finite_product * (max_r if (not is_unbounded and max_r > 1) else 1)
            if next_prod > MAX_REGEX_REPEAT_BOUND:
                raise DSLError("DSL_VALIDATION_ERROR", f"Nested bounded repetition product {next_prod} exceeds max {MAX_REGEX_REPEAT_BOUND}.")
            _walk_safe_regex_ast(
                inner,
                in_repeat=(in_repeat or is_multi),
                group_depth=group_depth,
                finite_product=next_prod,
            )


def validate_safe_regex(pattern: str) -> None:
    """Deterministically reject ReDoS-prone regexes before compilation (pure Python stdlib, SAC-safe)."""
    if not isinstance(pattern, str) or not pattern:
        raise DSLError("DSL_VALIDATION_ERROR", "Regex pattern must be a non-empty string.")
    if "\x00" in pattern:
        raise DSLError("DSL_VALIDATION_ERROR", "Regex pattern must not contain NUL bytes.")
    if len(pattern) > MAX_REGEX_LEN:
        raise DSLError("DSL_VALIDATION_ERROR", f"Regex pattern exceeds max length {MAX_REGEX_LEN}.")
    if _has_numeric_backref_outside_charclass(pattern):
        raise DSLError("DSL_VALIDATION_ERROR", "Backreferences are disallowed (linear-time regex policy).")
    group_err = _has_disallowed_group_syntax(pattern)
    if group_err is not None:
        raise DSLError("DSL_VALIDATION_ERROR", group_err)
    try:
        parsed = _re_parser.parse(pattern)
    except Exception as exc:
        raise DSLError("DSL_VALIDATION_ERROR", f"Invalid regex: {exc}") from exc
    _walk_safe_regex_ast(parsed)


class DSLError(ValueError):
    def __init__(self, code: str, message: str, *, expected: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.expected = expected


def _compile_safe_regex(pattern: str, *, ignore_case: bool = False) -> re.Pattern[str]:
    validate_safe_regex(pattern)
    flags = re.IGNORECASE if ignore_case else 0
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise DSLError("DSL_VALIDATION_ERROR", f"Invalid regex: {exc}") from exc


def parse_safe_path(path: str) -> list[tuple[str, Any]]:
    """Parse restricted JSONPath subset: $, $.a.b, $['k'], $.items[0], $.items[*] (NO '..'!)."""
    if not path or path == "$":
        return []
    if ".." in path:
        raise DSLError("DSL_VALIDATION_ERROR", "Recursive descent '..' is forbidden in safe JSONPath.")
    if not path.startswith("$"):
        raise DSLError("DSL_VALIDATION_ERROR", f"JSONPath must start with '$', got {path!r}.")
    tokens: list[tuple[str, Any]] = []
    i = 1
    n = len(path)
    while i < n:
        if path[i] == ".":
            i += 1
            start = i
            while i < n and path[i] not in ".[":
                i += 1
            key = path[start:i]
            if not key:
                raise DSLError("DSL_VALIDATION_ERROR", f"Empty segment in JSONPath {path!r}.")
            tokens.append(("key", key))
        elif path[i] == "[":
            i += 1
            if i < n and path[i] == "*":
                if i + 1 >= n or path[i + 1] != "]":
                    raise DSLError("DSL_VALIDATION_ERROR", f"Invalid wildcard in JSONPath {path!r}.")
                tokens.append(("wildcard", None))
                i += 2
            elif i < n and path[i] in ("'", '"'):
                quote = path[i]
                i += 1
                buf = []
                while i < n and path[i] != quote:
                    if path[i] == "\\" and i + 1 < n:
                        i += 1
                    buf.append(path[i])
                    i += 1
                if i >= n or i + 1 >= n or path[i + 1] != "]":
                    raise DSLError("DSL_VALIDATION_ERROR", f"Unterminated bracket key in JSONPath {path!r}.")
                tokens.append(("key", "".join(buf)))
                i += 2
            else:
                start = i
                while i < n and path[i] != "]":
                    i += 1
                idx_s = path[start:i]
                if i >= n or not idx_s.lstrip("-").isdigit():
                    raise DSLError("DSL_VALIDATION_ERROR", f"Invalid index in JSONPath {path!r}.")
                tokens.append(("idx", int(idx_s)))
                i += 1
        else:
            raise DSLError("DSL_VALIDATION_ERROR", f"Unexpected char {path[i]!r} in JSONPath {path!r}.")
        if len(tokens) > MAX_PATH_DEPTH:
            raise DSLError("DSL_VALIDATION_ERROR", f"JSONPath depth exceeds max {MAX_PATH_DEPTH}.")
    return tokens


def eval_safe_path(data: Any, path: str) -> Any:
    tokens = parse_safe_path(path)
    cur: Any = data
    has_wildcard = False
    for kind, arg in tokens:
        if has_wildcard:
            # Map remaining access over list
            nxt = []
            for item in cur:
                if kind == "key" and isinstance(item, dict) and arg in item:
                    nxt.append(item[arg])
                elif kind == "idx" and isinstance(item, list) and -len(item) <= arg < len(item):
                    nxt.append(item[arg])
                elif kind == "wildcard" and isinstance(item, list):
                    nxt.extend(item)
            cur = nxt
            continue
        if kind == "key":
            if isinstance(cur, dict):
                cur = cur.get(arg)
            else:
                return None
        elif kind == "idx":
            if isinstance(cur, list) and -len(cur) <= arg < len(cur):
                cur = cur[arg]
            else:
                return None
        elif kind == "wildcard":
            if isinstance(cur, list):
                has_wildcard = True
            else:
                return []
    return cur


def _get_field(obj: Any, path: str) -> Any:
    if path == "$" or not path:
        return obj
    if not isinstance(obj, dict):
        return None
    if path in obj:
        return obj[path]
    cur: Any = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _eval_pred(row: Any, pred: dict[str, Any], depth: int = 0) -> bool:
    if depth > MAX_PRED_DEPTH:
        raise DSLError("DSL_VALIDATION_ERROR", f"Predicate nesting exceeds {MAX_PRED_DEPTH}.")
    if "and" in pred:
        return all(_eval_pred(row, sub, depth + 1) for sub in pred["and"])
    if "or" in pred:
        return any(_eval_pred(row, sub, depth + 1) for sub in pred["or"])
    if "not" in pred:
        return not _eval_pred(row, pred["not"], depth + 1)

    field = pred["field"]
    op = pred["op"]
    target = pred.get("value")
    val = _get_field(row, field)

    if op == "exists":
        return isinstance(row, dict) and (field in row or _get_field(row, field) is not None)
    if op == "is_null":
        return val is None
    if op == "eq":
        return type(val) is type(target) and val == target or (
            isinstance(val, (int, float)) and not isinstance(val, bool)
            and isinstance(target, (int, float)) and not isinstance(target, bool)
            and val == target
        )
    if op == "ne":
        return not _eval_pred(row, {"field": field, "op": "eq", "value": target}, depth + 1)
    if op in ("lt", "lte", "gt", "gte"):
        if val is None or target is None:
            return False
        if isinstance(val, bool) or isinstance(target, bool):
            return False
        if isinstance(val, (int, float)) and isinstance(target, (int, float)):
            pass
        elif type(val) is not type(target):
            return False
        if op == "lt":
            return val < target
        if op == "lte":
            return val <= target
        if op == "gt":
            return val > target
        return val >= target
    if op == "in":
        return isinstance(target, list) and any(
            (type(val) is type(t) and val == t)
            or (isinstance(val, (int, float)) and not isinstance(val, bool) and isinstance(t, (int, float)) and not isinstance(t, bool) and val == t)
            for t in target
        )
    if op == "contains":
        if isinstance(val, list):
            return target in val
        if isinstance(val, str) and isinstance(target, str):
            return target in val
        return False
    if op == "starts_with":
        return isinstance(val, str) and isinstance(target, str) and val.startswith(target)
    if op == "ends_with":
        return isinstance(val, str) and isinstance(target, str) and val.endswith(target)
    if op == "matches":
        if not isinstance(val, str):
            return False
        rx = pred["_compiled_rx"]
        return rx.search(val) is not None
    raise DSLError("DSL_VALIDATION_ERROR", f"Unknown predicate op {op!r}.")


def _prepare_pred(pred: Any, *, _depth: int = 0, _count: list[int] | None = None) -> dict[str, Any]:
    if _count is None:
        _count = [0]
    _count[0] += 1
    if _count[0] > MAX_PRED_CLAUSES:
        raise DSLError("DSL_VALIDATION_ERROR", f"Predicate exceeds max {MAX_PRED_CLAUSES} clauses.")
    if _depth > MAX_PRED_DEPTH:
        raise DSLError("DSL_VALIDATION_ERROR", f"Predicate depth exceeds {MAX_PRED_DEPTH}.")
    if not isinstance(pred, dict):
        raise DSLError("DSL_VALIDATION_ERROR", "Predicate 'pred' must be an object.")
    if "and" in pred:
        if not isinstance(pred["and"], list):
            raise DSLError("DSL_VALIDATION_ERROR", "'and' must be an array of predicates.")
        return {"and": [_prepare_pred(p, _depth=_depth + 1, _count=_count) for p in pred["and"]]}
    if "or" in pred:
        if not isinstance(pred["or"], list):
            raise DSLError("DSL_VALIDATION_ERROR", "'or' must be an array of predicates.")
        return {"or": [_prepare_pred(p, _depth=_depth + 1, _count=_count) for p in pred["or"]]}
    if "not" in pred:
        return {"not": _prepare_pred(pred["not"], _depth=_depth + 1, _count=_count)}

    if "field" not in pred or "op" not in pred:
        raise DSLError(
            "DSL_VALIDATION_ERROR",
            "Leaf predicate requires 'field' and 'op'.",
            expected='{"field":"status","op":"eq","value":"failed"}',
        )
    allowed_p_ops = {"eq", "ne", "lt", "lte", "gt", "gte", "in", "contains", "starts_with", "ends_with", "exists", "is_null", "matches"}
    if pred["op"] not in allowed_p_ops:
        raise DSLError("DSL_VALIDATION_ERROR", f"Unknown predicate op {pred['op']!r}. Allowed: {sorted(allowed_p_ops)}.")
    out = dict(pred)
    if out["op"] == "matches":
        out["_compiled_rx"] = _compile_safe_regex(str(out.get("value", "")))
    return out


def _eval_compute(row: Any, expr: Any, depth: int = 0) -> Any:
    if depth > MAX_COMPUTE_DEPTH:
        raise DSLError("DSL_VALIDATION_ERROR", f"compute expr depth exceeds {MAX_COMPUTE_DEPTH}.")
    if isinstance(expr, (int, float, str, bool)) or expr is None:
        return expr
    if isinstance(expr, dict) and set(expr.keys()) == {"field"}:
        return _get_field(row, expr["field"])
    if not isinstance(expr, dict) or "fn" not in expr:
        raise DSLError("DSL_VALIDATION_ERROR", f"Invalid compute expr: {expr!r}")
    fn = expr["fn"]
    if fn not in ALLOWED_COMPUTE_FNS:
        raise DSLError("DSL_VALIDATION_ERROR", f"Unsupported compute fn {fn!r}. Allowed: {list(ALLOWED_COMPUTE_FNS)}.")
    raw_args = expr.get("args", [])
    if not isinstance(raw_args, list) or len(raw_args) > MAX_COMPUTE_ARGS:
        raise DSLError("DSL_VALIDATION_ERROR", f"compute '{fn}' args must be a list of <= {MAX_COMPUTE_ARGS} items.")
    args = [_eval_compute(row, a, depth + 1) for a in raw_args]

    if fn == "add":
        return sum(a for a in args if isinstance(a, (int, float)) and not isinstance(a, bool))
    if fn == "sub":
        if len(args) != 2 or not all(isinstance(a, (int, float)) and not isinstance(a, bool) for a in args):
            return None
        return args[0] - args[1]
    if fn == "mul":
        res = 1
        for a in args:
            if not isinstance(a, (int, float)) or isinstance(a, bool):
                return None
            res *= a
        return res
    if fn == "div":
        if len(args) != 2 or not all(isinstance(a, (int, float)) and not isinstance(a, bool) for a in args):
            return None
        if args[1] == 0:
            return None  # Never emit Infinity/NaN! (RT-09)
        v = args[0] / args[1]
        return v if math.isfinite(v) else None
    if fn == "round":
        if not args or not isinstance(args[0], (int, float)) or isinstance(args[0], bool):
            return None
        ndigits = int(args[1]) if len(args) > 1 and isinstance(args[1], int) else 0
        ndigits = max(-6, min(6, ndigits))
        return round(args[0], ndigits)
    if fn == "abs":
        if not args or not isinstance(args[0], (int, float)) or isinstance(args[0], bool):
            return None
        return abs(args[0])
    if fn == "len":
        if not args or args[0] is None:
            return 0
        return len(args[0]) if isinstance(args[0], (str, list, dict)) else None
    if fn == "lower":
        return args[0].lower() if args and isinstance(args[0], str) else None
    if fn == "upper":
        return args[0].upper() if args and isinstance(args[0], str) else None
    if fn == "split":
        if len(args) < 2 or not isinstance(args[0], str) or not isinstance(args[1], str):
            return None
        return args[0].split(args[1], MAX_SPLIT_PARTS - 1)
    if fn == "date_trunc":
        if len(args) < 2 or not isinstance(args[0], str) or not isinstance(args[1], str):
            return None
        s, unit = args[0], args[1].lower()
        if unit == "year":
            return s[:4]
        if unit == "month":
            return s[:7]
        if unit == "day":
            return s[:10]
        if unit == "hour":
            return s[:13]
        raise DSLError("DSL_VALIDATION_ERROR", f"Unsupported date_trunc unit {unit!r} (year|month|day|hour).")
    if fn == "coalesce":
        for a in args:
            if a is not None:
                return a
        return None
    return None


def validate_dsl_ops(ops: Any) -> list[dict[str, Any]]:
    """Strict discriminated AST validator with 1-shot syntax-repair hints (RT-12, RT-13)."""
    if not isinstance(ops, list) or not ops:
        raise DSLError("DSL_VALIDATION_ERROR", "'ops' must be a non-empty array.")
    if len(ops) > MAX_DSL_OPS:
        raise DSLError("DSL_VALIDATION_ERROR", f"'ops' exceeds max {MAX_DSL_OPS} operations.")

    validated: list[dict[str, Any]] = []
    for idx, raw_op in enumerate(ops):
        if not isinstance(raw_op, dict) or "op" not in raw_op:
            raise DSLError(
                "DSL_VALIDATION_ERROR",
                f"ops[{idx}] must be an object containing 'op'.",
                expected='{"op":"where","pred":{"field":"...","op":"eq","value":"..."}}',
            )
        op_name = raw_op["op"]
        if op_name == "sandbox_expr":
            raise DSLError("SANDBOX_DISABLED", "Tier-3 'sandbox_expr' is disabled by default in SievePipe v0.2.")
        if op_name not in ALLOWED_OPS:
            if op_name in _OP_TYPO_HINTS:
                canon, ex = _OP_TYPO_HINTS[op_name]
                raise DSLError(
                    "DSL_VALIDATION_ERROR",
                    f"Unknown op '{op_name}'; did you mean '{canon}'?",
                    expected=ex,
                )
            raise DSLError(
                "DSL_VALIDATION_ERROR",
                f"Unknown op '{op_name}'. Allowed: {', '.join(ALLOWED_OPS)}.",
            )
        if op_name == "select_path":
            if "path" not in raw_op:
                raise DSLError("DSL_VALIDATION_ERROR", "select_path requires 'path'.", expected='{"op":"select_path","path":"$.items"}')
            parse_safe_path(raw_op["path"])
        elif op_name == "where":
            if "pred" not in raw_op:
                raise DSLError("DSL_VALIDATION_ERROR", "where requires 'pred'.", expected='{"op":"where","pred":{"field":"x","op":"eq","value":1}}')
            _prepare_pred(raw_op["pred"])
        elif op_name == "grep":
            if "pattern" not in raw_op:
                raise DSLError("DSL_VALIDATION_ERROR", "grep requires 'pattern'.", expected='{"op":"grep","pattern":"ERROR","is_regex":false}')
            if raw_op.get("is_regex"):
                _compile_safe_regex(raw_op["pattern"], ignore_case=raw_op.get("ignore_case", True))
        elif op_name == "pick":
            if "fields" not in raw_op or not isinstance(raw_op["fields"], list):
                raise DSLError("DSL_VALIDATION_ERROR", "pick requires array 'fields'.", expected='{"op":"pick","fields":["id","name"]}')
        elif op_name == "group":
            if "by" not in raw_op or "agg" not in raw_op or not isinstance(raw_op["agg"], dict):
                raise DSLError("DSL_VALIDATION_ERROR", "group requires 'by' and 'agg' dict.", expected='{"op":"group","by":"k","agg":{"n":{"fn":"count"}}}')
        elif op_name == "sort":
            if "by" not in raw_op or not isinstance(raw_op["by"], list):
                raise DSLError("DSL_VALIDATION_ERROR", "sort requires 'by' array.", expected='{"op":"sort","by":[{"field":"x","dir":"desc"}]}')
        elif op_name == "join":
            for req in ("right_handle", "left_on", "right_on"):
                if req not in raw_op:
                    raise DSLError("DSL_VALIDATION_ERROR", f"join requires '{req}'.", expected='{"op":"join","right_handle":"h_...","left_on":"id","right_on":"id","how":"inner"}')
        elif op_name == "slice":
            lim = raw_op.get("limit", 100)
            if not isinstance(lim, int) or lim < 1 or lim > 500:
                raise DSLError("DSL_VALIDATION_ERROR", "slice 'limit' must be integer in 1..500.")
        elif op_name == "unwind":
            if "field" not in raw_op:
                raise DSLError("DSL_VALIDATION_ERROR", "unwind requires 'field'.", expected='{"op":"unwind","field":"tags","as":"tag"}')
        elif op_name == "extract":
            for req in ("field", "pattern", "as"):
                if req not in raw_op:
                    raise DSLError("DSL_VALIDATION_ERROR", f"extract requires '{req}'.", expected='{"op":"extract","field":"msg","pattern":"lat=(?P<ms>\\\\d+)","as":"parsed"}')
            _compile_safe_regex(raw_op["pattern"])
        elif op_name == "compute":
            if "as" not in raw_op or "expr" not in raw_op:
                raise DSLError("DSL_VALIDATION_ERROR", "compute requires 'as' and 'expr'.", expected='{"op":"compute","as":"s","expr":{"fn":"div","args":[{"field":"ms"},1000]}}')
        elif op_name == "keys_match":
            if "pattern" not in raw_op:
                raise DSLError("DSL_VALIDATION_ERROR", "keys_match requires 'pattern'.", expected='{"op":"keys_match","pattern":"^db_","offset":0,"limit":50}')
            _compile_safe_regex(raw_op["pattern"])
        validated.append(raw_op)
    return validated


def _check_intermediate_size(data: Any, cap_bytes: int = MAX_INTERMEDIATE_BYTES) -> None:
    size = len(compact_json(data).encode("utf-8"))
    if size > cap_bytes:
        raise DSLError("PAYLOAD_TOO_LARGE", f"Intermediate DSL result {size} bytes exceeds max_intermediate_bytes={cap_bytes}.")


def _sort_key_tuple(val: Any) -> tuple[int, Any]:
    if val is None:
        return (4, "")
    if isinstance(val, bool):
        return (0, int(val))
    if isinstance(val, (int, float)):
        return (1, val)
    if isinstance(val, str):
        return (2, val)
    return (3, compact_json(val))


def execute_dsl(
    data: Any,
    ops: list[dict[str, Any]],
    *,
    path: str = "$",
    handle_resolver: Callable[[str], Any] | None = None,
    max_intermediate_bytes: int = MAX_INTERMEDIATE_BYTES,
    max_join_output_bytes: int = MAX_JOIN_OUTPUT_BYTES,
    max_join_bucket_fanout: int = MAX_JOIN_BUCKET_FANOUT,
    max_group_key_bytes: int = MAX_GROUP_KEY_BYTES,
    max_group_bytes: int = MAX_GROUP_BYTES,
) -> tuple[Any, list[str], bool]:
    """Execute validated non-Turing DSL pipeline.

    Returns (result, referenced_right_handles, sanitized_nonfinite).
    """
    validated = validate_dsl_ops(ops)
    cur = eval_safe_path(data, path) if path and path != "$" else data
    right_handles_used: list[str] = []
    had_nf_any = False

    for step in validated:
        op = step["op"]

        if op == "select_path":
            cur = eval_safe_path(cur, step["path"])

        elif op == "where":
            if not isinstance(cur, list):
                raise DSLError("DSL_VALIDATION_ERROR", "'where' requires an array input.")
            pred = _prepare_pred(step["pred"])
            cur = [row for row in cur if _eval_pred(row, pred)]

        elif op == "grep":
            pat = step["pattern"]
            is_rx = bool(step.get("is_regex", False))
            ic = bool(step.get("ignore_case", True))
            ctx = max(0, min(5, int(step.get("context", 0))))
            fields = step.get("fields")
            rx = _compile_safe_regex(pat, ignore_case=ic) if is_rx else None
            t0 = time.monotonic()

            def matched(s: str) -> bool:
                if time.monotonic() - t0 > MAX_REGEX_TIME_S:
                    raise DSLError("DSL_TIMEOUT", "grep exceeded 50 ms regex time cap.")
                if rx is not None:
                    return rx.search(s) is not None
                return (pat.lower() in s.lower()) if ic else (pat in s)

            if isinstance(cur, list):
                out_rows = []
                for row in cur:
                    if isinstance(row, dict) and fields:
                        hay = " ".join(str(_get_field(row, f) or "") for f in fields)
                    else:
                        hay = row if isinstance(row, str) else compact_json(row)
                    if matched(hay):
                        out_rows.append(row)
                cur = out_rows
            elif isinstance(cur, str):
                lines = cur.splitlines()
                hit_idx = {i for i, ln in enumerate(lines) if matched(ln)}
                keep: set[int] = set()
                for i in hit_idx:
                    for j in range(max(0, i - ctx), min(len(lines), i + ctx + 1)):
                        keep.add(j)
                cur = "\n".join(lines[i] for i in sorted(keep))

        elif op == "pick":
            fields = step["fields"]
            omit_missing = bool(step.get("omit_missing", False))

            def project(item: Any) -> Any:
                if not isinstance(item, dict):
                    return item
                out: dict[str, Any] = {}
                for f in fields:
                    if isinstance(f, str):
                        val = _get_field(item, f)
                        if val is not None or (not omit_missing and f in item):
                            out[f.split(".")[-1]] = val
                        elif not omit_missing:
                            out[f.split(".")[-1]] = None
                    elif isinstance(f, dict):
                        for alias, src in f.items():
                            val = _get_field(item, src)
                            if val is not None or not omit_missing:
                                out[alias] = val
                return out

            if isinstance(cur, list):
                cur = [project(r) for r in cur]
            elif isinstance(cur, dict):
                cur = project(cur)

        elif op == "distinct":
            if not isinstance(cur, list):
                raise DSLError("DSL_VALIDATION_ERROR", "'distinct' requires an array input.")
            cur, _ = distinct_rows(
                cur,
                mode="exact",
                by=step.get("by"),
                count_field=step.get("count_field", "__gw_count"),
                max_keys=DEFAULT_DISTINCT_KEY_CAP,
            )

        elif op == "group":
            if not isinstance(cur, list):
                raise DSLError("DSL_VALIDATION_ERROR", "'group' requires an array input.")
            by_raw = step["by"]
            by_fields = [by_raw] if isinstance(by_raw, str) else list(by_raw)
            agg_spec = step["agg"]
            buckets: OrderedDict[tuple[Any, ...], dict[str, Any]] = OrderedDict()
            total_grp_bytes = 0

            for row in cur:
                if not isinstance(row, dict):
                    continue
                k_vals = tuple(_get_field(row, f) for f in by_fields)
                # Freeze list/dict key values to JSON strings for hashability
                norm_k = tuple(compact_json(v) if isinstance(v, (dict, list)) else v for v in k_vals)
                kb = len(compact_json(norm_k).encode("utf-8"))
                if kb > max_group_key_bytes:
                    raise DSLError("PAYLOAD_TOO_LARGE", f"Group key size {kb} exceeds max_group_key_bytes={max_group_key_bytes}.")
                if norm_k not in buckets:
                    if len(buckets) >= MAX_GROUP_BUCKETS:
                        raise DSLError("PAYLOAD_TOO_LARGE", f"Group buckets exceeded cap {MAX_GROUP_BUCKETS}.")
                    total_grp_bytes += kb + 64
                    if total_grp_bytes > max_group_bytes:
                        raise DSLError("PAYLOAD_TOO_LARGE", f"Group state exceeded max_group_bytes={max_group_bytes}.")
                    state: dict[str, Any] = {
                        "_keys": {f: _get_field(row, f) for f in by_fields},
                        "_aggs": {},
                        "_skipped": 0,
                    }
                    for out_name, spec in agg_spec.items():
                        fn = spec["fn"]
                        if fn in ("distinct_values", "distinct_count"):
                            state["_aggs"][out_name] = set()
                        elif fn == "sum":
                            state["_aggs"][out_name] = 0.0
                        elif fn == "count":
                            state["_aggs"][out_name] = 0
                        elif fn == "avg":
                            state["_aggs"][out_name] = [0.0, 0]
                        elif fn in ("min", "max"):
                            state["_aggs"][out_name] = None
                    buckets[norm_k] = state

                st = buckets[norm_k]
                for out_name, spec in agg_spec.items():
                    fn = spec["fn"]
                    fld = spec.get("field")
                    v = _get_field(row, fld) if fld else None
                    if fn == "count":
                        st["_aggs"][out_name] += 1
                    elif fn == "sum":
                        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
                            st["_aggs"][out_name] += v
                        else:
                            st["_skipped"] += 1
                    elif fn == "avg":
                        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
                            st["_aggs"][out_name][0] += v
                            st["_aggs"][out_name][1] += 1
                        else:
                            st["_skipped"] += 1
                    elif fn == "min":
                        if v is not None and (st["_aggs"][out_name] is None or v < st["_aggs"][out_name]):
                            st["_aggs"][out_name] = v
                    elif fn == "max":
                        if v is not None and (st["_aggs"][out_name] is None or v > st["_aggs"][out_name]):
                            st["_aggs"][out_name] = v
                    elif fn == "distinct_count":
                        st["_aggs"][out_name].add(compact_json(v) if isinstance(v, (dict, list)) else v)
                    elif fn == "distinct_values":
                        if len(st["_aggs"][out_name]) < 200:
                            st["_aggs"][out_name].add(compact_json(v) if isinstance(v, (dict, list)) else v)
                    else:
                        raise DSLError("DSL_VALIDATION_ERROR", f"Unknown agg fn {fn!r}.")

            out_grp = []
            for st in buckets.values():
                rec = dict(st["_keys"])
                for out_name, spec in agg_spec.items():
                    fn = spec["fn"]
                    val = st["_aggs"][out_name]
                    if fn == "sum":
                        rec[out_name] = round(val, 6) if isinstance(val, float) else val
                    elif fn == "avg":
                        rec[out_name] = round(val[0] / val[1], 6) if val[1] else None
                    elif fn == "distinct_count":
                        rec[out_name] = len(val)
                    elif fn == "distinct_values":
                        rec[out_name] = sorted(val, key=lambda x: str(x))
                    else:
                        rec[out_name] = val
                if st["_skipped"]:
                    rec["_skipped_non_numeric"] = st["_skipped"]
                out_grp.append(rec)
            cur = out_grp

        elif op == "sort":
            if not isinstance(cur, list):
                raise DSLError("DSL_VALIDATION_ERROR", "'sort' requires an array input.")
            by_list = step["by"]
            # Python sort is Timsort (stable) — apply keys from least-significant to most-significant
            arr = list(cur)
            for spec in reversed(by_list):
                fld = spec["field"]
                desc = spec.get("dir", "asc") == "desc"
                if desc:
                    # Keep nulls last even in desc!
                    non_null = [r for r in arr if _get_field(r, fld) is not None]
                    nulls = [r for r in arr if _get_field(r, fld) is None]
                    non_null.sort(key=lambda r: _sort_key_tuple(_get_field(r, fld)), reverse=True)
                    arr = non_null + nulls
                else:
                    arr.sort(key=lambda r: _sort_key_tuple(_get_field(r, fld)))
            cur = arr

        elif op == "join":
            if not isinstance(cur, list):
                raise DSLError("DSL_VALIDATION_ERROR", "'join' requires an array left input.")
            if handle_resolver is None:
                raise DSLError("DSL_VALIDATION_ERROR", "No handle_resolver available for 'join'.")
            rh = step["right_handle"]
            right_handles_used.append(rh)
            right_data = handle_resolver(rh)
            rpath = step.get("right_path", "$")
            right_rows = eval_safe_path(right_data, rpath) if rpath and rpath != "$" else right_data
            if not isinstance(right_rows, list):
                raise DSLError("DSL_VALIDATION_ERROR", "'join' right_path must resolve to an array.")
            if len(cur) > MAX_JOIN_INPUT_ROWS or len(right_rows) > MAX_JOIN_INPUT_ROWS:
                raise DSLError("PAYLOAD_TOO_LARGE", f"join input exceeds {MAX_JOIN_INPUT_ROWS} rows.")

            left_on = step["left_on"]
            right_on = step["right_on"]
            how = step.get("how", "inner")
            prefix = step.get("right_prefix", "r_")

            idx_map: dict[Any, list[dict[str, Any]]] = {}
            for rr in right_rows:
                if not isinstance(rr, dict):
                    continue
                rk = _get_field(rr, right_on)
                norm_rk = compact_json(rk) if isinstance(rk, (dict, list)) else rk
                bucket = idx_map.setdefault(norm_rk, [])
                if len(bucket) >= max_join_bucket_fanout:
                    raise DSLError("PAYLOAD_TOO_LARGE", f"join bucket fanout exceeded {max_join_bucket_fanout} for key {norm_rk!r}.")
                bucket.append(rr)

            joined: list[dict[str, Any]] = []
            emitted_bytes = 0
            for lr in cur:
                if not isinstance(lr, dict):
                    continue
                lk = _get_field(lr, left_on)
                norm_lk = compact_json(lk) if isinstance(lk, (dict, list)) else lk
                matches = idx_map.get(norm_lk)
                if not matches:
                    if how == "left":
                        joined.append(dict(lr))
                        emitted_bytes += len(compact_json(lr).encode("utf-8"))
                else:
                    for rr in matches:
                        merged = dict(lr)
                        for k, v in rr.items():
                            if k == right_on and k in merged:
                                continue
                            merged[f"{prefix}{k}" if k in merged else k] = v
                        emitted_bytes += len(compact_json(merged).encode("utf-8"))
                        if len(joined) >= MAX_JOIN_OUTPUT_ROWS or emitted_bytes > max_join_output_bytes:
                            raise DSLError(
                                "PAYLOAD_TOO_LARGE",
                                f"join output exceeded byte/row cap ({emitted_bytes}B / {len(joined)} rows).",
                            )
                        joined.append(merged)
            cur = joined

        elif op == "slice":
            offset = max(0, int(step.get("offset", 0)))
            limit = max(1, min(500, int(step.get("limit", 100))))
            unit = step.get("unit", "auto")
            if isinstance(cur, list):
                cur = cur[offset : offset + limit]
            elif isinstance(cur, str):
                if unit == "chars":
                    cur = cur[offset : offset + limit]
                else:
                    lines = cur.splitlines()
                    cur = "\n".join(lines[offset : offset + limit])

        elif op == "unwind":
            if not isinstance(cur, list):
                raise DSLError("DSL_VALIDATION_ERROR", "'unwind' requires an array input.")
            fld = step["field"]
            alias = step.get("as", fld)
            preserve = bool(step.get("preserve_empty", False))
            unwound = []
            for row in cur:
                if not isinstance(row, dict):
                    continue
                val = _get_field(row, fld)
                if isinstance(val, list) and val:
                    for elem in val:
                        nr = dict(row)
                        nr[alias] = elem
                        unwound.append(nr)
                elif preserve:
                    nr = dict(row)
                    nr[alias] = None
                    unwound.append(nr)
            cur = unwound

        elif op == "extract":
            if not isinstance(cur, list):
                raise DSLError("DSL_VALIDATION_ERROR", "'extract' requires an array input.")
            fld = step["field"]
            rx = _compile_safe_regex(step["pattern"])
            alias = step["as"]
            out_ex = []
            t0 = time.monotonic()
            for row in cur:
                if time.monotonic() - t0 > MAX_REGEX_TIME_S:
                    raise DSLError("DSL_TIMEOUT", "extract exceeded 50 ms regex time cap.")
                if not isinstance(row, dict):
                    out_ex.append(row)
                    continue
                nr = dict(row)
                val = _get_field(row, fld)
                if isinstance(val, str):
                    m = rx.search(val)
                    if m:
                        nr[alias] = m.groupdict() if m.groupdict() else (m.group(1) if m.groups() else m.group(0))
                    else:
                        nr[alias] = None
                else:
                    nr[alias] = None
                out_ex.append(nr)
            cur = out_ex

        elif op == "compute":
            if not isinstance(cur, list):
                raise DSLError("DSL_VALIDATION_ERROR", "'compute' requires an array input.")
            alias = step["as"]
            expr = step["expr"]
            out_c = []
            for row in cur:
                if not isinstance(row, dict):
                    out_c.append(row)
                    continue
                nr = dict(row)
                nr[alias] = _eval_compute(row, expr)
                out_c.append(nr)
            cur = out_c

        elif op == "keys_match":
            if not isinstance(cur, dict):
                raise DSLError("DSL_VALIDATION_ERROR", "'keys_match' requires a JSON object input.")
            rx = _compile_safe_regex(step["pattern"])
            offset = max(0, int(step.get("offset", 0)))
            limit = max(1, min(200, int(step.get("limit", 50))))
            matched_keys = sorted(k for k in cur.keys() if rx.search(k))
            page = matched_keys[offset : offset + limit]
            cur = {
                "keys_total_matched": len(matched_keys),
                "offset": offset,
                "limit": limit,
                "entries": {k: cur[k] for k in page},
            }

        # RT-09: Sanitize non-finite numbers and enforce per-op intermediate byte cap!
        cur, nf = sanitize_nonfinite(cur)
        had_nf_any = had_nf_any or nf
        _check_intermediate_size(cur, max_intermediate_bytes)

    return cur, right_handles_used, had_nf_any


def get_full_dsl_schema() -> dict[str, Any]:
    """Lazy Draft 2020-12 strict oneOf schema served via describe('_dsl') (RT-12, 0 extra tool slots!)."""
    pred_schema: dict[str, Any] = {
        "oneOf": [
            {
                "type": "object",
                "required": ["field", "op"],
                "properties": {
                    "field": {"type": "string"},
                    "op": {"enum": ["eq", "ne", "lt", "lte", "gt", "gte", "in", "contains", "starts_with", "ends_with", "exists", "is_null", "matches"]},
                    "value": {},
                },
            },
            {"type": "object", "required": ["and"], "properties": {"and": {"type": "array"}}},
            {"type": "object", "required": ["or"], "properties": {"or": {"type": "array"}}},
            {"type": "object", "required": ["not"], "properties": {"not": {"type": "object"}}},
        ]
    }
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "SievePipe v0.2 Query DSL (13 pure non-Turing ops)",
        "type": "array",
        "minItems": 1,
        "maxItems": MAX_DSL_OPS,
        "items": {
            "oneOf": [
                {"type": "object", "required": ["op", "path"], "properties": {"op": {"const": "select_path"}, "path": {"type": "string"}}},
                {"type": "object", "required": ["op", "pred"], "properties": {"op": {"const": "where"}, "pred": pred_schema}},
                {"type": "object", "required": ["op", "pattern"], "properties": {"op": {"const": "grep"}, "pattern": {"type": "string"}, "is_regex": {"type": "boolean"}, "ignore_case": {"type": "boolean"}, "context": {"type": "integer", "minimum": 0, "maximum": 5}, "fields": {"type": "array", "items": {"type": "string"}}}},
                {"type": "object", "required": ["op", "fields"], "properties": {"op": {"const": "pick"}, "fields": {"type": "array"}, "omit_missing": {"type": "boolean"}}},
                {"type": "object", "required": ["op"], "properties": {"op": {"const": "distinct"}, "by": {"type": "array", "items": {"type": "string"}}, "count_field": {"type": "string"}}},
                {"type": "object", "required": ["op", "by", "agg"], "properties": {"op": {"const": "group"}, "by": {}, "agg": {"type": "object"}}},
                {"type": "object", "required": ["op", "by"], "properties": {"op": {"const": "sort"}, "by": {"type": "array"}}},
                {"type": "object", "required": ["op", "right_handle", "left_on", "right_on"], "properties": {"op": {"const": "join"}, "right_handle": {"type": "string"}, "right_path": {"type": "string"}, "left_on": {"type": "string"}, "right_on": {"type": "string"}, "how": {"enum": ["inner", "left"]}, "right_prefix": {"type": "string"}}},
                {"type": "object", "required": ["op"], "properties": {"op": {"const": "slice"}, "unit": {"enum": ["auto", "items", "lines", "chars"]}, "offset": {"type": "integer", "minimum": 0}, "limit": {"type": "integer", "minimum": 1, "maximum": 500}}},
                {"type": "object", "required": ["op", "field"], "properties": {"op": {"const": "unwind"}, "field": {"type": "string"}, "as": {"type": "string"}, "preserve_empty": {"type": "boolean"}}},
                {"type": "object", "required": ["op", "field", "pattern", "as"], "properties": {"op": {"const": "extract"}, "field": {"type": "string"}, "pattern": {"type": "string"}, "as": {"type": "string"}}},
                {"type": "object", "required": ["op", "as", "expr"], "properties": {"op": {"const": "compute"}, "as": {"type": "string"}, "expr": {"type": "object", "description": f"Pure allowlist: {list(ALLOWED_COMPUTE_FNS)}"}}},
                {"type": "object", "required": ["op", "pattern"], "properties": {"op": {"const": "keys_match"}, "pattern": {"type": "string"}, "offset": {"type": "integer", "minimum": 0}, "limit": {"type": "integer", "minimum": 1, "maximum": 200}}},
            ]
        },
        "bounds": {
            "max_dsl_ops": MAX_DSL_OPS,
            "max_intermediate_bytes": MAX_INTERMEDIATE_BYTES,
            "max_join_input_rows": MAX_JOIN_INPUT_ROWS,
            "max_join_output_rows": MAX_JOIN_OUTPUT_ROWS,
            "max_join_output_bytes": MAX_JOIN_OUTPUT_BYTES,
            "max_join_bucket_fanout": MAX_JOIN_BUCKET_FANOUT,
            "max_group_buckets": MAX_GROUP_BUCKETS,
            "max_group_key_bytes": MAX_GROUP_KEY_BYTES,
            "max_group_bytes": MAX_GROUP_BYTES,
            "sandbox_expr": "DISABLED_BY_DEFAULT",
        },
    }
