"""Identifier validation, invisible/bidi stripping, header CRLF guard, secret redaction, and UI anti-spoofing (RT-02, RT-03, RT-06)."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from .jcs import compact_json, sha256_text

# Strict ASCII-only tool identifier regex (RT-03).
SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
QUALIFIED_TOOL_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9_.-]{1,128}$")
HANDLE_ID_RE = re.compile(r"^h_[a-f0-9]{20,32}$")

# Known credential patterns for error/log redaction.
_SECRET_PATTERNS = [
    re.compile(r"Bearer\s+[A-Za-z0-9._\-+/=]{6,}", re.IGNORECASE),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{6,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{6,}"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{6,}"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{6,}"),
    re.compile(r"([?&](?:token|api_?key|secret|password|auth|access_token)=)[^&\s'\"]{6,}", re.IGNORECASE),
]

# Explicit Unicode bidi override / isolate / invisible format chars (cat Cf + Cc except \n\t).
_EXTRA_INVISIBLE = frozenset({
    "\u00ad", "\u061c", "\u180e", "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2060", "\u2061", "\u2062",
    "\u2063", "\u2064", "\u2066", "\u2067", "\u2068", "\u2069", "\ufeff",
})


def is_valid_server_name(server: str) -> bool:
    return isinstance(server, str) and bool(SERVER_NAME_RE.match(server))


def is_valid_tool_name(name: str) -> bool:
    return isinstance(name, str) and bool(TOOL_NAME_RE.match(name)) and ".." not in name


def is_valid_qualified_tool(qname: str) -> bool:
    if not isinstance(qname, str) or not QUALIFIED_TOOL_RE.match(qname):
        return False
    server, tool = qname.split(".", 1)
    return is_valid_server_name(server) and is_valid_tool_name(tool)


def validate_identifier_or_error(server: str, name: str) -> str | None:
    """Return error reason string if identifier violates ASCII allowlist (RT-03), else None."""
    if not isinstance(server, str) or not isinstance(name, str):
        return "Identifier must be a string."
    if any(ord(ch) > 127 or ch in _EXTRA_INVISIBLE or unicodedata.category(ch) in ("Cf", "Cc", "Cs") for ch in server + name):
        return "Non-ASCII, invisible format (Cf), bidi, or control character in tool identifier."
    if not is_valid_server_name(server):
        return f"Server name {server!r} fails ^[A-Za-z0-9_-]{{1,64}}$."
    if not is_valid_tool_name(name):
        return f"Tool name {name!r} fails ^[A-Za-z0-9_.-]{{1,128}}$ (or contains '..')."
    return None


def strip_invisible_and_bidi(text: str, *, preserve_newlines: bool = True) -> str:
    """Strip Unicode Cf (invisible/zero-width/bidi) and unsafe control chars (RT-03, RT-06)."""
    if not isinstance(text, str):
        return str(text)
    out: list[str] = []
    for ch in text:
        if ch in _EXTRA_INVISIBLE:
            continue
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if cat == "Cc":
            if preserve_newlines and ch in ("\n", "\t"):
                out.append(ch)
            elif ch == "\r":
                continue
            continue
        if cat == "Cs":
            continue
        out.append(ch)
    return "".join(out)


def sanitize_rendered_value(value: Any) -> Any:
    """Recursively strip Cf/bidi/control characters from strings before UI/discover rendering."""
    if isinstance(value, str):
        return strip_invisible_and_bidi(value, preserve_newlines=True)
    if isinstance(value, list):
        return [sanitize_rendered_value(v) for v in value]
    if isinstance(value, dict):
        return {strip_invisible_and_bidi(str(k), preserve_newlines=False): sanitize_rendered_value(v) for k, v in value.items()}
    return value


def validate_header_value(name: str, value: str) -> None:
    """Reject CR, LF, or NUL in HTTP header names/values (RT-02 header injection guard)."""
    for label, s in (("header name", name), ("header value", value)):
        if not isinstance(s, str):
            raise ValueError(f"Invalid {label}: expected string.")
        if any(c in s for c in ("\r", "\n", "\x00")):
            raise ValueError(f"HTTP {label} injection blocked (CR/LF/NUL detected).")


def redact_secrets_counted(text: str, extra_secrets: list[str] | set[str] | None = None) -> tuple[str, int]:
    """Redact known credential patterns and expanded secret env values (len >= 6), returning (text, count)."""
    if not isinstance(text, str):
        text = str(text)
    out = strip_invisible_and_bidi(text, preserve_newlines=True)
    total = 0
    if extra_secrets:
        for sec in sorted((s for s in extra_secrets if isinstance(s, str) and len(s) >= 6), key=len, reverse=True):
            cnt = out.count(sec)
            if cnt:
                out = out.replace(sec, "[REDACTED]")
                total += cnt
    for pat in _SECRET_PATTERNS:
        if pat.groups:
            out, cnt = pat.subn(r"\1[REDACTED]", out)
        else:
            out, cnt = pat.subn("[REDACTED]", out)
        total += cnt
    return out, total


def redact_secrets_in_value(value: Any, extra_secrets: list[str] | set[str] | None = None) -> tuple[Any, int]:
    """Recursively redact credential-like strings inside JSON-like structures without breaking RFC 8259 validity."""
    if isinstance(value, str):
        return redact_secrets_counted(value, extra_secrets)
    if isinstance(value, list):
        total = 0
        out = []
        for item in value:
            rv, c = redact_secrets_in_value(item, extra_secrets)
            out.append(rv)
            total += c
        return out, total
    if isinstance(value, dict):
        total = 0
        out_d = {}
        for k, v in value.items():
            rk, ck = redact_secrets_counted(str(k), extra_secrets) if isinstance(k, str) else (k, 0)
            rv, cv = redact_secrets_in_value(v, extra_secrets)
            out_d[rk] = rv
            total += ck + cv
        return out_d, total
    return value, 0


def redact_secrets(text: str, extra_secrets: list[str] | set[str] | None = None) -> str:
    """Redact known credential patterns and expanded secret env values (len >= 6)."""
    out, _ = redact_secrets_counted(text, extra_secrets)
    return out


def format_elicitation_prompt(
    *,
    qualified_tool: str,
    effective_class: str,
    pin_status: str,
    taint_sources: list[str],
    arguments: dict[str, Any],
    reason: str | None = None,
    max_arg_chars: int = 1200,
) -> dict[str, Any]:
    """Build anti-spoofed elicitation payload rendering gateway-verified fields FIRST (RT-06).

    LLM-supplied `reason` is stripped of Cf/bidi and fenced explicitly as [Untrusted model note].
    """
    safe_tool = strip_invisible_and_bidi(qualified_tool, preserve_newlines=False)
    safe_args = sanitize_rendered_value(arguments or {})
    canonical_args = compact_json(safe_args)
    args_sha256 = sha256_text(canonical_args)
    truncated = len(canonical_args) > max_arg_chars
    displayed_args = canonical_args[:max_arg_chars] + ("...[truncated]" if truncated else "")

    lines = [
        "=== GATEWAY-VERIFIED WRITE REQUEST ===",
        f"Tool: {safe_tool}",
        f"Effective class: {effective_class}",
        f"Pin status: {pin_status}",
        f"Taint sources: {', '.join(strip_invisible_and_bidi(s, preserve_newlines=False) for s in taint_sources) or 'none'}",
        f"Arguments SHA-256: {args_sha256}",
        f"Canonical arguments: {displayed_args}",
    ]
    fenced_reason = None
    if reason:
        fenced_reason = strip_invisible_and_bidi(reason, preserve_newlines=False)[:240]
        lines.append(f"[Untrusted model note]: {fenced_reason}")

    return {
        "verified_header": {
            "tool": safe_tool,
            "effective_class": effective_class,
            "pin_status": pin_status,
            "taint_sources": [strip_invisible_and_bidi(s, preserve_newlines=False) for s in taint_sources],
            "arguments_sha256": args_sha256,
            "arguments_preview": displayed_args,
            "arguments_truncated": truncated,
        },
        "untrusted_model_note": fenced_reason,
        "message": "\n".join(lines),
    }
