"""RFC 8785 (JCS) JSON Canonicalization Scheme, SHA-256 hashing, and non-finite sanitization.

Pure Python stdlib implementation targeting deterministic cross-runtime hashes (RT-01, RT-09).
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any


def sanitize_nonfinite(value: Any) -> tuple[Any, bool]:
    """Recursively replace NaN/Infinity/-Infinity with None (RFC 8259 strictness, RT-09).

    Returns (sanitized_value, had_nonfinite).
    """
    if isinstance(value, float):
        if not math.isfinite(value):
            return None, True
        return value, False
    if isinstance(value, list):
        changed = False
        out = []
        for item in value:
            s_item, c = sanitize_nonfinite(item)
            changed = changed or c
            out.append(s_item)
        return out, changed
    if isinstance(value, dict):
        changed = False
        out = {}
        for k, v in value.items():
            s_val, c = sanitize_nonfinite(v)
            changed = changed or c
            out[k] = s_val
        return out, changed
    return value, False


def _jcs_number(n: int | float) -> str:
    """Format a finite JSON number per RFC 8785 §3.2.2.3 (ECMAScript Number.prototype.toString)."""
    if isinstance(n, bool):
        return "true" if n else "false"
    if isinstance(n, int):
        return str(n)
    if not math.isfinite(n):
        raise ValueError(f"Non-finite number not allowed in JCS: {n!r}")
    if n == 0.0:
        return "0"
    neg = n < 0
    val = abs(n)
    # Use Python's shortest round-trip repr (David Gay dtoa, matches ES6 for IEEE-754 doubles).
    s = repr(val)
    if "e" in s or "E" in s:
        mant_s, exp_s = s.lower().split("e")
        exp = int(exp_s)
    else:
        mant_s = s
        exp = 0
    # Strip trailing zeros and dot from mantissa to normalize digits + decimal exponent
    if "." in mant_s:
        int_part, frac_part = mant_s.split(".")
        digits = (int_part + frac_part).lstrip("0")
        dec_exp = len(int_part) - (len(int_part + frac_part) - len((int_part + frac_part).lstrip("0"))) + exp - 1
        # Actually compute exponent from position of first nonzero digit
        full = int_part + frac_part
        first_nz = len(full) - len(full.lstrip("0"))
        digits = full[first_nz:].rstrip("0")
        dec_exp = len(int_part) - 1 - first_nz + exp
    else:
        stripped = mant_s.lstrip("0")
        digits = stripped.rstrip("0")
        dec_exp = len(stripped) - 1 + exp

    if not digits:
        return "0"
    # k = number of digits, n_exp = dec_exp + 1 (per ES6 NumberToString)
    k = len(digits)
    n_exp = dec_exp + 1
    if k <= n_exp <= 21:
        out = digits + ("0" * (n_exp - k))
    elif 0 < n_exp <= 21:
        out = digits[:n_exp] + "." + digits[n_exp:]
    elif -6 < n_exp <= 0:
        out = "0." + ("0" * (-n_exp)) + digits
    else:
        e_val = n_exp - 1
        sign = "+" if e_val >= 0 else "-"
        mant = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
        out = f"{mant}e{sign}{abs(e_val)}"
    return f"-{out}" if neg else out


def _jcs_string(s: str) -> str:
    """Serialize string per RFC 8785 §3.2.2.2 (minimal escaping, raw UTF-8 where valid)."""
    parts = ['"']
    for ch in s:
        code = ord(ch)
        if code == 0x08:
            parts.append("\\b")
        elif code == 0x09:
            parts.append("\\t")
        elif code == 0x0A:
            parts.append("\\n")
        elif code == 0x0C:
            parts.append("\\f")
        elif code == 0x0D:
            parts.append("\\r")
        elif code == 0x22:
            parts.append('\\"')
        elif code == 0x5C:
            parts.append("\\\\")
        elif code < 0x20:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(ch)
    parts.append('"')
    return "".join(parts)


def _utf16_sort_key(s: str) -> bytes:
    """RFC 8785 §3.2.3 sorts object property names by UTF-16 code units."""
    return s.encode("utf-16-be")


def jcs_dumps(obj: Any) -> str:
    """Serialize a JSON-compatible Python value to RFC 8785 canonical JSON text."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, (int, float)):
        return _jcs_number(obj)
    if isinstance(obj, str):
        return _jcs_string(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(jcs_dumps(item) for item in obj) + "]"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: _utf16_sort_key(str(kv[0])))
        return "{" + ",".join(f"{_jcs_string(str(k))}:{jcs_dumps(v)}" for k, v in items) + "}"
    raise TypeError(f"Unsupported type for JCS serialization: {type(obj).__name__}")


def jcs_bytes(obj: Any) -> bytes:
    return jcs_dumps(obj).encode("utf-8")


def jcs_sha256(obj: Any) -> str:
    """Return lowercase 64-char hex SHA-256 of RFC 8785 canonical JSON."""
    return hashlib.sha256(jcs_bytes(obj)).hexdigest()


def compact_json(obj: Any, *, sanitize: bool = True) -> str:
    """Compact strict RFC 8259 JSON serializer (no NaN/Infinity emitted)."""
    if sanitize:
        obj, _ = sanitize_nonfinite(obj)
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
