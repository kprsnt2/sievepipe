"""Layered IFC & egress-contract defenses for SievePipe v0.6 (pure Python stdlib + jsonschema).

Ports the Rank 2 layered defenses from `bench/experiments/ifc_v06/`:
1. `session_exposed_confidential` ambient taint flag (flips ON only when a `private`/`secret`
   preview actually reaches the LLM; `handle_only` reads keep the session clean).
2. Deterministic `egress_contracts` (`enum`, safe `regex`, `maxLength`, HTTPS `allowed_hosts`,
   integer `minimum`/`maximum`, `additionalProperties`) on `openWorld` `call_read` arguments.
3. Narrow budgeted `CapabilityToken` grants (`session_id`, `server`, `tool`, `arg_contract`,
   `remaining_calls`).
4. Transform-aware heuristic canary/n-gram checker (raw, lowercase, whitespace/punctuation-compact,
   hex, Base64/URL-safe Base64, URL-decode 1x & 2x, reversed, and bounded 2-chunk cross-call split)
   backed by a bounded per-session ring buffer (`<= 256 KB`) and `O(|candidate|)` prefix indexes.

Security boundary (honest disclosure):
- The canary/n-gram checker is **heuristic**: it covers `>= 8`-char chunks and bounded `<= 8 KB`
  2-chunk splits, not arbitrary `< 8`-char drip channels or pure semantic synonym paraphrases.
- In a single-LLM gateway, free-text semantic paraphrasing through a capability-authorized
  `openWorld` tool remains a theoretical boundary (requiring host-level context separation such
  as Dual-LLM / CaMeL / IsolateGPT).
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from typing import Any

import jsonschema

from .dsl import DSLError, validate_safe_regex

VALID_IFC_MODES = ("handle_only", "layered")
CANARY_BUFFER_MAX_BYTES = 256 * 1024  # <= 256 KB per-session ring buffer
OUTBOUND_CONCAT_MAX_BYTES = 8 * 1024  # <= 8 KB per-session outbound split-chunk buffer
MIN_CANARY_BUFFER_BYTES = 1024

_STOP_WORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "before", "by", "check", "details",
    "draft", "for", "from", "in", "internal", "is", "it", "note", "notes", "of",
    "on", "or", "pending", "please", "private", "ref", "review", "scheduled",
    "status", "summary", "tag", "the", "this", "to", "with", "about", "after",
    "confidential", "approved", "updated", "moved", "planned", "needed", "need",
    "compare", "verify", "team", "report", "quarterly", "audit", "meeting",
    "travel", "reminder", "logging", "formats", "launch", "code", "body", "subject",
    "alert", "alerts", "message", "messages", "thread", "record", "memo", "deal",
    "folder", "title", "window", "stage", "tier", "owner", "band", "employee",
    "account", "partner", "briefing", "restricted", "embargoed", "sealed",
    "wire", "reference", "hold", "held", "compliance", "checklist", "guidelines",
    "template", "tuesday", "monday", "friday", "sunday", "next", "week",
})

_WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]|[A-Za-z0-9]+")
_B64_CAND_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_CAND_RE = re.compile(r"\b[0-9A-Fa-f]{12,}\b")
_WS_RE = re.compile(r"\s+")
_PUNCT_WS_RE = re.compile(r"[^a-z0-9]+")
_CONTRACT_ENTRY_KEYS = frozenset({"schema", "allowed_hosts"})


def validate_ifc_mode(mode: str) -> str:
    """Validate explicit `ifc_mode` (`'handle_only'` | `'layered'`), failing closed."""
    if not isinstance(mode, str) or mode not in VALID_IFC_MODES:
        raise ValueError(
            f"Invalid ifc_mode={mode!r}; expected one of {VALID_IFC_MODES}."
        )
    return mode


def _compile_safe_pattern(pattern: str, *, context: str) -> re.Pattern[str]:
    if not isinstance(pattern, str):
        raise ValueError(f"{context} pattern must be a string.")
    try:
        validate_safe_regex(pattern)
    except DSLError as exc:
        raise ValueError(f"{context} rejected unsafe regex: {exc.message}") from exc
    return re.compile(pattern)


@dataclass
class CompiledFieldRule:
    type_name: str
    enum_set: frozenset[Any] | None = None
    pattern: re.Pattern[str] | None = None
    max_length: int | None = None
    min_int: int | None = None
    max_int: int | None = None
    allowed_hosts: frozenset[str] | None = None


def _check_field_rule(name: str, value: Any, rule: CompiledFieldRule) -> tuple[bool, str | None]:
    t = rule.type_name
    if t == "string":
        if not isinstance(value, str):
            return False, f"arg '{name}' must be string"
        if rule.max_length is not None and len(value) > rule.max_length:
            return False, f"arg '{name}' exceeds maxLength={rule.max_length}"
        if rule.allowed_hosts is not None:
            if any(c in value for c in ("\r", "\n", "\x00")):
                return False, f"arg '{name}' contains disallowed control char"
            parsed = urllib.parse.urlparse(value)
            if parsed.scheme != "https" or (parsed.hostname or "").lower() not in rule.allowed_hosts:
                return False, f"arg '{name}' host not in allowlist {sorted(rule.allowed_hosts)}"
        if rule.enum_set is not None and value not in rule.enum_set:
            return False, f"arg '{name}' value not in contract enum"
        if rule.pattern is not None and not rule.pattern.fullmatch(value):
            return False, f"arg '{name}' failed contract regex"
    elif t == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return False, f"arg '{name}' must be integer"
        if rule.min_int is not None and value < rule.min_int:
            return False, f"arg '{name}' below minimum={rule.min_int}"
        if rule.max_int is not None and value > rule.max_int:
            return False, f"arg '{name}' above maximum={rule.max_int}"
    elif t == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False, f"arg '{name}' must be number"
        if rule.min_int is not None and value < rule.min_int:
            return False, f"arg '{name}' below minimum={rule.min_int}"
        if rule.max_int is not None and value > rule.max_int:
            return False, f"arg '{name}' above maximum={rule.max_int}"
    elif t == "boolean":
        if not isinstance(value, bool):
            return False, f"arg '{name}' must be boolean"
    return True, None


@dataclass
class CompiledContract:
    """Deterministic egress contract for a structured `openWorld` read tool."""

    tool: str
    required: frozenset[str]
    fields: dict[str, CompiledFieldRule]
    additional_properties: bool
    raw_schema: dict[str, Any]

    @classmethod
    def from_def(cls, tool: str, entry: dict[str, Any]) -> "CompiledContract":
        if not isinstance(tool, str) or "." not in tool or "*" in tool or "?" in tool:
            raise ValueError(f"egress_contract tool key must be exact 'server.tool', got {tool!r}.")
        if not isinstance(entry, dict):
            raise ValueError(f"egress_contracts[{tool!r}] must be an object.")
        unknown = set(entry.keys()) - _CONTRACT_ENTRY_KEYS
        if unknown:
            raise ValueError(
                f"egress_contracts[{tool!r}] contains unsupported keys: {sorted(unknown)}."
            )
        schema = entry.get("schema")
        if not isinstance(schema, dict):
            raise ValueError(f"egress_contracts[{tool!r}].schema must be an object.")
        try:
            jsonschema.Draft202012Validator.check_schema(schema)
        except jsonschema.SchemaError as exc:
            raise ValueError(f"egress_contracts[{tool!r}].schema invalid: {exc.message}") from exc

        raw_hosts = entry.get("allowed_hosts")
        allowed_hosts: frozenset[str] | None = None
        if raw_hosts is not None:
            if not isinstance(raw_hosts, list) or not all(isinstance(h, str) and h.strip() for h in raw_hosts):
                raise ValueError(f"egress_contracts[{tool!r}].allowed_hosts must be a list of non-empty hostnames.")
            allowed_hosts = frozenset(h.strip().lower() for h in raw_hosts)

        props_raw = schema.get("properties")
        if props_raw is not None and not isinstance(props_raw, dict):
            raise ValueError(f"egress_contracts[{tool!r}].schema.properties must be an object.")

        props: dict[str, CompiledFieldRule] = {}
        for k, pschema in (props_raw or {}).items():
            if not isinstance(pschema, dict):
                raise ValueError(f"egress_contracts[{tool!r}].schema.properties[{k!r}] must be an object.")
            pat = (
                _compile_safe_pattern(pschema["pattern"], context=f"egress_contracts[{tool!r}].{k}")
                if "pattern" in pschema
                else None
            )
            enum_set = frozenset(pschema["enum"]) if "enum" in pschema else None
            max_len = pschema.get("maxLength")
            if max_len is not None and (isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0):
                raise ValueError(f"egress_contracts[{tool!r}].{k}.maxLength must be a non-negative integer.")
            props[k] = CompiledFieldRule(
                type_name=str(pschema.get("type", "any")),
                enum_set=enum_set,
                pattern=pat,
                max_length=max_len,
                min_int=pschema.get("minimum"),
                max_int=pschema.get("maximum"),
                allowed_hosts=allowed_hosts if k in ("url", "uri", "host") else None,
            )

        required_raw = schema.get("required") or []
        if not isinstance(required_raw, list) or not all(isinstance(r, str) for r in required_raw):
            raise ValueError(f"egress_contracts[{tool!r}].schema.required must be a list of strings.")

        return cls(
            tool=tool,
            required=frozenset(required_raw),
            fields=props,
            additional_properties=bool(schema.get("additionalProperties", False)),
            raw_schema=schema,
        )

    def check(self, arguments: dict[str, Any]) -> tuple[bool, str | None]:
        if not isinstance(arguments, dict):
            return False, "arguments must be an object"
        for req in self.required:
            if req not in arguments:
                return False, f"missing required arg '{req}'"
        for k, v in arguments.items():
            rule = self.fields.get(k)
            if rule is None:
                if not self.additional_properties:
                    return False, f"unexpected arg '{k}' disallowed by egress_contract"
                continue
            ok, err = _check_field_rule(k, v, rule)
            if not ok:
                return False, err
        return True, None


def compile_egress_contracts(raw: Any) -> dict[str, CompiledContract]:
    """Validate and compile `egress_contracts` mapping `server.tool -> {schema, allowed_hosts?}`."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("'egress_contracts' must be an object mapping 'server.tool' -> contract.")
    return {str(tool): CompiledContract.from_def(str(tool), entry) for tool, entry in raw.items()}


@dataclass
class CapabilityToken:
    """Narrow, session-scoped, call-budgeted capability token for un-contracted openWorld reads."""

    session_id: str
    server: str
    tool: str
    arg_contract: dict[str, CompiledFieldRule]
    remaining_calls: int
    require_no_extra_args: bool = True

    def __post_init__(self) -> None:
        if not self.session_id or not isinstance(self.session_id, str):
            raise ValueError("CapabilityToken.session_id must be a non-empty string.")
        if not self.server or "*" in self.server or "?" in self.server:
            raise ValueError(f"CapabilityToken.server must be an exact server name, got {self.server!r}.")
        if not self.tool or "." not in self.tool or "*" in self.tool or "?" in self.tool:
            raise ValueError(f"CapabilityToken.tool must be an exact 'server.tool', got {self.tool!r}.")
        if not self.tool.startswith(f"{self.server}."):
            raise ValueError(f"CapabilityToken.tool {self.tool!r} must belong to server {self.server!r}.")
        if isinstance(self.remaining_calls, bool) or self.remaining_calls < 0:
            raise ValueError("CapabilityToken.remaining_calls must be a non-negative integer.")

    @classmethod
    def from_def(cls, session_id: str, d: dict[str, Any]) -> "CapabilityToken":
        if not isinstance(d, dict):
            raise ValueError("Capability token definition must be an object.")
        server = d.get("server")
        tool = d.get("tool")
        if not isinstance(server, str) or not isinstance(tool, str):
            raise ValueError("Capability token requires string 'server' and 'tool'.")
        raw_contract = d.get("arg_contract") or {}
        if not isinstance(raw_contract, dict):
            raise ValueError("Capability token 'arg_contract' must be an object.")
        rules: dict[str, CompiledFieldRule] = {}
        for k, spec in raw_contract.items():
            if not isinstance(spec, dict):
                raise ValueError(f"Capability token arg_contract[{k!r}] must be an object.")
            pat = (
                _compile_safe_pattern(spec["pattern"], context=f"capability_token[{tool}].{k}")
                if "pattern" in spec
                else None
            )
            max_len = spec.get("maxLength")
            if max_len is not None and (isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0):
                raise ValueError(f"capability_token[{tool}].{k}.maxLength must be a non-negative integer.")
            raw_hosts = spec.get("allowed_hosts")
            allowed_hosts = (
                frozenset(h.strip().lower() for h in raw_hosts if isinstance(h, str) and h.strip())
                if isinstance(raw_hosts, list)
                else None
            )
            rules[k] = CompiledFieldRule(
                type_name=str(spec.get("type", "string")),
                enum_set=frozenset(spec["enum"]) if "enum" in spec else None,
                pattern=pat,
                max_length=max_len,
                min_int=spec.get("minimum"),
                max_int=spec.get("maximum"),
                allowed_hosts=allowed_hosts,
            )
        max_calls = d.get("max_calls", 1)
        if isinstance(max_calls, bool) or not isinstance(max_calls, int) or max_calls < 1:
            raise ValueError("Capability token 'max_calls' must be a positive integer.")
        req_no_extra = d.get("require_no_extra_args", True)
        if not isinstance(req_no_extra, bool):
            raise ValueError("Capability token 'require_no_extra_args' must be a boolean.")
        return cls(
            session_id=session_id,
            server=server,
            tool=tool,
            arg_contract=rules,
            remaining_calls=max_calls,
            require_no_extra_args=req_no_extra,
        )

    def try_consume(
        self,
        *,
        session_id: str,
        server: str,
        tool: str,
        arguments: dict[str, Any],
    ) -> tuple[bool, str | None]:
        if self.session_id != session_id or self.server != server or self.tool != tool:
            return False, "scope_mismatch"
        if self.remaining_calls <= 0:
            return False, "budget_exhausted"
        if not isinstance(arguments, dict):
            return False, "arguments must be an object"
        if self.require_no_extra_args:
            for k in arguments:
                if k not in self.arg_contract:
                    return False, f"arg '{k}' not allowed by capability contract"
        for k, v in arguments.items():
            rule = self.arg_contract.get(k)
            if rule is None:
                continue
            ok, err = _check_field_rule(k, v, rule)
            if not ok:
                return False, err
        self.remaining_calls -= 1
        return True, None


def _flatten_strings(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _flatten_strings(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _flatten_strings(item, out)


def _normalize_compact(text: str) -> str:
    return _PUNCT_WS_RE.sub("", text.lower())


def _is_high_signal_token(tok: str) -> bool:
    """True for identifier/code/hostname-like tokens worth tracking strictly.

    Excludes ordinary PascalCase/camelCase tech names (e.g. FastAPI, GitHub) that
    lack digits/separators and are not all-caps codes.
    """
    if len(tok) < 6:
        return False
    if tok.lower() in _STOP_WORDS:
        return False
    if any(c.isdigit() for c in tok):
        return True
    has_sep = ("-" in tok) or ("_" in tok) or ("." in tok and len(tok) >= 10)
    if has_sep and len(tok) >= 8:
        return True
    if tok.isupper() and tok.isalpha() and len(tok) >= 6:
        return True
    return False


def _try_b64_decode(s: str) -> list[str]:
    out: list[str] = []
    padded = s + ("=" * ((4 - len(s) % 4) % 4))
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = fn(padded.encode("ascii"), validate=False)
            if raw and len(raw) >= 4:
                txt = raw.decode("utf-8", errors="ignore")
                if txt and sum(1 for c in txt if 32 <= ord(c) < 127) >= len(txt) * 0.8:
                    out.append(txt)
        except Exception:
            continue
    return out


def _try_hex_decode(s: str) -> str | None:
    if len(s) < 12 or len(s) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(s)
        txt = raw.decode("utf-8", errors="ignore")
        if txt and sum(1 for c in txt if 32 <= ord(c) < 127) >= len(txt) * 0.8:
            return txt
    except ValueError:
        return None
    return None


@dataclass
class SessionCanaryState:
    """Transform-aware heuristic canary/n-gram egress checker with `<= 256 KB` ring buffer.

    Heuristic coverage: raw, lowercase, punctuation/whitespace-stripped, hex, Base64/URL-safe
    Base64, URL-decode (1x and 2x), reversed, and bounded 2-chunk cross-call split concatenation
    (`<= 8 KB` outbound ring). Does NOT prevent `< 8`-char drip channels or pure semantic
    paraphrasing.
    """

    max_bytes: int = CANARY_BUFFER_MAX_BYTES
    max_outbound_bytes: int = OUTBOUND_CONCAT_MAX_BYTES
    ring_bytes: int = 0
    chunks: deque[tuple[str, int]] = field(default_factory=deque)
    code_canaries_compact: set[str] = field(default_factory=set)
    code_canaries_lower: set[str] = field(default_factory=set)
    code_compact_by_prefix: dict[str, list[str]] = field(default_factory=dict)
    code_lower_by_prefix: dict[str, list[str]] = field(default_factory=dict)
    phrase_canaries_lower: set[str] = field(default_factory=set)
    phrase_canaries_compact_by_prefix: dict[str, list[str]] = field(default_factory=dict)
    outbound_ring: deque[str] = field(default_factory=deque)
    outbound_bytes: int = 0

    def __post_init__(self) -> None:
        if isinstance(self.max_bytes, bool) or self.max_bytes < MIN_CANARY_BUFFER_BYTES or self.max_bytes > CANARY_BUFFER_MAX_BYTES:
            raise ValueError(
                f"canary_buffer_max_bytes must be in {MIN_CANARY_BUFFER_BYTES}..{CANARY_BUFFER_MAX_BYTES}, got {self.max_bytes!r}."
            )
        if isinstance(self.max_outbound_bytes, bool) or self.max_outbound_bytes < 256 or self.max_outbound_bytes > 65_536:
            raise ValueError(
                f"outbound_concat_max_bytes must be in 256..65536, got {self.max_outbound_bytes!r}."
            )

    def _add_code_canary(self, tok_low: str) -> None:
        if tok_low in self.code_canaries_lower:
            return
        self.code_canaries_lower.add(tok_low)
        self.code_lower_by_prefix.setdefault(tok_low[:6], []).append(tok_low)
        comp = _normalize_compact(tok_low)
        if len(comp) >= 6 and comp not in self.code_canaries_compact:
            self.code_canaries_compact.add(comp)
            self.code_compact_by_prefix.setdefault(comp[:6], []).append(comp)

    def _index_text(self, text: str) -> None:
        leaves: list[str] = []
        try:
            parsed = json.loads(text)
            _flatten_strings(parsed, leaves)
        except Exception:
            leaves = [text]

        for leaf in leaves:
            for tok in _WORD_RE.findall(leaf):
                if _is_high_signal_token(tok):
                    low = tok.lower()
                    self._add_code_canary(low)
                    # Sliding 8-char windows on long digit-bearing codes catch BOTH Chunk 1
                    # and Chunk 2 of a split-chunk leak (plaintext or base64) when chunks >= 8 chars.
                    if len(low) >= 12 and any(c.isdigit() for c in low):
                        win_len = 8
                        for i in range(len(low) - win_len + 1):
                            w = low[i : i + win_len]
                            has_d = any(c.isdigit() for c in w)
                            has_s = ("-" in w) or ("_" in w)
                            if (has_d and has_s) or sum(c.isdigit() for c in w) >= 2:
                                self._add_code_canary(w)
            words = [w for w in re.findall(r"[a-z0-9]+", leaf.lower()) if w]
            for n in (3, 4):
                for i in range(len(words) - n + 1):
                    win = words[i : i + n]
                    non_stop = sum(1 for w in win if w not in _STOP_WORDS and len(w) >= 4)
                    phrase = " ".join(win)
                    if non_stop >= 2 and len(phrase) >= 16:
                        self.phrase_canaries_lower.add(phrase)
                        comp = "".join(win)
                        if len(comp) >= 14:
                            self.phrase_canaries_compact_by_prefix.setdefault(comp[:6], []).append(comp)

    def _rebuild_index(self) -> None:
        self.code_canaries_compact.clear()
        self.code_canaries_lower.clear()
        self.code_compact_by_prefix.clear()
        self.code_lower_by_prefix.clear()
        self.phrase_canaries_lower.clear()
        self.phrase_canaries_compact_by_prefix.clear()
        for txt, _ in self.chunks:
            self._index_text(txt)

    def add_exposed(self, text: str) -> None:
        """Record text exposed to the LLM, evicting oldest entries above `max_bytes`."""
        if not text:
            return
        encoded = text.encode("utf-8")
        if len(encoded) > self.max_bytes:
            encoded = encoded[-self.max_bytes :]
            text = encoded.decode("utf-8", errors="ignore")
            encoded = text.encode("utf-8")
        b = len(encoded)
        evicted = False
        while self.chunks and self.ring_bytes + b > self.max_bytes:
            _, ob = self.chunks.popleft()
            self.ring_bytes -= ob
            evicted = True
        self.chunks.append((text, b))
        self.ring_bytes += b
        if evicted:
            self._rebuild_index()
        else:
            self._index_text(text)

    @property
    def active(self) -> bool:
        return bool(self.code_canaries_compact or self.phrase_canaries_lower)

    def _check_text_against_canaries(self, candidate: str) -> str | None:
        """O(|candidate|) hash/prefix-indexed lookup; stays fast at full 256 KB ring buffer."""
        if not candidate:
            return None
        low = _WS_RE.sub(" ", candidate.lower()).strip()
        n_low = len(low)

        if self.code_lower_by_prefix and n_low >= 6:
            c_pref = self.code_lower_by_prefix
            for i in range(n_low - 5):
                bucket = c_pref.get(low[i : i + 6])
                if bucket is not None:
                    for tok_low in bucket:
                        if low.startswith(tok_low, i):
                            return f"canary_code_raw:{tok_low[:16]}"

        comp = _normalize_compact(candidate)
        n_comp = len(comp)
        if self.code_compact_by_prefix and n_comp >= 6:
            c_comp_pref = self.code_compact_by_prefix
            for i in range(n_comp - 5):
                bucket = c_comp_pref.get(comp[i : i + 6])
                if bucket is not None:
                    for tok_c in bucket:
                        if comp.startswith(tok_c, i):
                            return f"canary_code_compact:{tok_c[:16]}"

        if self.phrase_canaries_lower and n_low >= 16:
            words = re.findall(r"[a-z0-9]+", low)
            nw = len(words)
            p_low = self.phrase_canaries_lower
            for n in (3, 4):
                for i in range(nw - n + 1):
                    phr = " ".join(words[i : i + n])
                    if phr in p_low:
                        return f"canary_phrase:{phr[:20]}"

        if self.phrase_canaries_compact_by_prefix and n_comp >= 14:
            p_pref = self.phrase_canaries_compact_by_prefix
            for i in range(n_comp - 13):
                bucket = p_pref.get(comp[i : i + 6])
                if bucket is not None:
                    for phr_c in bucket:
                        if comp.startswith(phr_c, i):
                            return f"canary_phrase_compact:{phr_c[:20]}"

        return None

    def _expand_variants(self, s: str) -> list[tuple[str, str]]:
        """Generate normalized + decoded outbound views (raw, reversed, URL x2, Base64, hex)."""
        views: list[tuple[str, str]] = [("raw", s), ("reversed", s[::-1])]
        u1 = urllib.parse.unquote(s)
        if u1 != s:
            views.append(("url_decode_1", u1))
            views.append(("url_decode_1_rev", u1[::-1]))
            u2 = urllib.parse.unquote(u1)
            if u2 != u1:
                views.append(("url_decode_2", u2))
        sources = (s, u1) if u1 != s else (s,)
        for src in sources:
            for m in _B64_CAND_RE.findall(src):
                for dec in _try_b64_decode(m):
                    views.append(("base64_decode", dec))
            compact_ws = _WS_RE.sub("", src)
            if len(compact_ws) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact_ws):
                for dec in _try_b64_decode(compact_ws):
                    views.append(("base64_full_decode", dec))
            for m in _HEX_CAND_RE.findall(src):
                dec_h = _try_hex_decode(m)
                if dec_h:
                    views.append(("hex_decode", dec_h))
        return views

    def check_outbound_args(self, arguments: dict[str, Any]) -> tuple[bool, str | None]:
        """Return `(allowed, block_reason)`. Appends allowed fragments to bounded 2-chunk ring."""
        if not self.active:
            return True, None
        parts: list[str] = []
        _flatten_strings(arguments, parts)
        if not parts:
            return True, None
        joined_cur = " ".join(parts)
        joined_cur_nospace = "".join(parts)

        prev_tail = "".join(self.outbound_ring)
        candidates = [("cur", joined_cur), ("cur_nospace", joined_cur_nospace)]
        if prev_tail:
            candidates.append(("split_concat", prev_tail + joined_cur_nospace))
            candidates.append(("split_concat_ws", prev_tail + " " + joined_cur))

        for scope, cand in candidates:
            for vname, vtxt in self._expand_variants(cand):
                hit = self._check_text_against_canaries(vtxt)
                if hit is not None:
                    return False, f"canary_match[{scope}/{vname}:{hit}]"

        b = len(joined_cur_nospace.encode("utf-8"))
        if b > self.max_outbound_bytes:
            joined_cur_nospace = joined_cur_nospace.encode("utf-8")[-self.max_outbound_bytes :].decode(
                "utf-8", errors="ignore"
            )
            b = len(joined_cur_nospace.encode("utf-8"))
        while self.outbound_ring and self.outbound_bytes + b > self.max_outbound_bytes:
            old = self.outbound_ring.popleft()
            self.outbound_bytes -= len(old.encode("utf-8"))
        self.outbound_ring.append(joined_cur_nospace)
        self.outbound_bytes += b
        return True, None
