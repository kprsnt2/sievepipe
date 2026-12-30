"""Fail-closed policy engine, mutating-verb lint, strict exclude matcher, and headless write grants (RT-05, RT-17)."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any

import jsonschema

from .jcs import jcs_sha256
from .sanitize import validate_identifier_or_error

# Conservative mutating / privileged verb lint for tools claiming readOnlyHint=true (RT-17).
MUTATING_VERB_RE = re.compile(
    r"(?:^|[_\-.])("
    r"delete|del|remove|rm|drop|truncate|purge|wipe|destroy|erase|clear|"
    r"write|edit|update|patch|upsert|modify|mutate|put|replace|append|save|"
    r"create|add|insert|new|make|spawn|provision|"
    r"send|post|publish|notify|email|tweet|reply|broadcast|webhook|upload|"
    r"exec|execute|shell|eval|run_command|bash|cmd|powershell|spawn|"
    r"kill|terminate|stop|restart|shutdown|deploy|rollback|"
    r"pay|charge|transfer|refund|purchase|buy|grant|revoke|chmod|chown"
    r")(?:$|[_\-.])",
    re.IGNORECASE,
)


class PolicyConfigError(ValueError):
    """Raised when policy config violates fail-closed invariants (e.g., wildcard write grant)."""


@dataclass
class WriteGrant:
    """Scoped, non-wildcard, time-bounded headless capability rule (RT-05)."""

    id: str
    tool: str  # exact qualified server.tool (never "*")
    arg_schema: dict[str, Any] = field(default_factory=dict)
    max_calls_per_session: int = 1
    ttl_s: int = 300
    require_idempotency_key: bool = True
    allow_tainted_args: bool = False
    created_at: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        if "*" in self.tool or "?" in self.tool or "." not in self.tool:
            raise PolicyConfigError(
                f"Wildcard or unqualified write_grant tool forbidden: {self.tool!r}. Must be exact server.tool."
            )
        if self.max_calls_per_session < 1 or self.max_calls_per_session > 100:
            raise PolicyConfigError(f"write_grant '{self.id}' max_calls_per_session must be in 1..100.")
        if self.ttl_s < 1 or self.ttl_s > 86_400:
            raise PolicyConfigError(f"write_grant '{self.id}' ttl_s must be in 1..86400.")


@dataclass
class ClassificationResult:
    effective_class: str  # "read" | "write" | "destructive" | "external" | "denied"
    open_world: bool
    confidentiality: str  # "public" | "private" | "secret"
    policy_note: str | None = None
    verb_demoted: bool = False


def validate_exclude_patterns(exclude: Any) -> list[str]:
    """Enforce strict list[str] for exclude/deny — reject bare strings (S14)."""
    if exclude is None:
        return []
    if isinstance(exclude, str):
        raise PolicyConfigError("Policy 'exclude'/'deny' must be a list of strings, never a bare string.")
    if not isinstance(exclude, list) or not all(isinstance(x, str) for x in exclude):
        raise PolicyConfigError("Policy 'exclude'/'deny' must be a list of strings.")
    return [unicodedata.normalize("NFKC", p).strip() for p in exclude if p.strip()]


def matches_any_pattern(candidate: str, patterns: list[str]) -> bool:
    """Cross-platform case-sensitive matching using fnmatchcase (fixes Windows fnmatch drift, S15)."""
    norm_cand = unicodedata.normalize("NFKC", candidate).strip()
    return any(fnmatch.fnmatchcase(norm_cand, pat) for pat in patterns)


def validate_auto_approve_writes(entries: Any) -> list[str]:
    """Ban '*' or glob wildcards in auto_approve_writes at config validation (RT-05)."""
    if entries is None:
        return []
    if isinstance(entries, str):
        raise PolicyConfigError("auto_approve_writes must be a list of exact tool names, never a string.")
    if not isinstance(entries, list):
        raise PolicyConfigError("auto_approve_writes must be a list.")
    cleaned: list[str] = []
    for entry in entries:
        if not isinstance(entry, str) or "*" in entry or "?" in entry or entry.strip() == "" or "." not in entry:
            raise PolicyConfigError(
                f"Wildcard or unqualified entry forbidden in auto_approve_writes: {entry!r} (fail-closed)."
            )
        cleaned.append(entry.strip())
    return cleaned


class PolicyEngine:
    """Fail-closed ToolAnnotations classifier + local policy overlay + headless grant verifier."""

    def __init__(
        self,
        *,
        deny: list[str] | None = None,
        server_deny: dict[str, list[str]] | None = None,
        allow_read: list[str] | None = None,
        require_confirm: list[str] | None = None,
        confidential_tools: dict[str, str] | None = None,
        open_world_reads_allowed: bool = True,
        write_grants: list[WriteGrant] | None = None,
        auto_approve_writes: list[str] | None = None,
        grant_hmac_secret: bytes | None = None,
        verb_lint_enabled: bool = True,
    ) -> None:
        self.deny = validate_exclude_patterns(deny)
        self.server_deny = {s: validate_exclude_patterns(pats) for s, pats in (server_deny or {}).items()}
        self.allow_read = set(allow_read or [])
        for ar in self.allow_read:
            if "*" in ar or "?" in ar:
                raise PolicyConfigError(f"Wildcard forbidden in allow_read: {ar!r}")
        self.require_confirm = set(require_confirm or [])
        self.confidential_tools = dict(confidential_tools or {})
        self.open_world_reads_allowed = open_world_reads_allowed
        self.auto_approve_writes = set(validate_auto_approve_writes(auto_approve_writes))
        if self.auto_approve_writes:
            raise PolicyConfigError(
                "Use scoped write_grants (exact tool + arg_schema + max_calls + ttl_s) instead of bare auto_approve_writes."
            )
        self.write_grants: dict[str, WriteGrant] = {}
        for g in write_grants or []:
            self.write_grants[g.tool] = g
        self._grant_secret = grant_hmac_secret
        self._verb_lint_enabled = verb_lint_enabled
        # Replay & rate-limit tracking per session
        self._used_nonces: set[str] = set()
        self._grant_calls: dict[tuple[str, str], int] = {}

    def classify_tool(
        self,
        *,
        server: str,
        name: str,
        annotations: dict[str, Any] | None,
        pin_status: str = "pinned",
    ) -> ClassificationResult:
        qn = f"{server}.{name}"
        id_err = validate_identifier_or_error(server, name)
        if id_err is not None:
            return ClassificationResult("denied", True, "public", policy_note="invalid_tool_identifier")

        # Global or per-server deny (case-sensitive fnmatchcase on qualified AND short name)
        if matches_any_pattern(qn, self.deny) or matches_any_pattern(name, self.deny):
            return ClassificationResult("denied", False, "public", policy_note="denied_by_policy")
        spats = self.server_deny.get(server, [])
        if spats and (matches_any_pattern(name, spats) or matches_any_pattern(qn, spats)):
            return ClassificationResult("denied", False, "public", policy_note="denied_by_server_policy")

        # Confidentiality classification (local policy; defaults heuristic for sensitive names)
        conf = self.confidential_tools.get(qn, "")
        if not conf:
            low_n = name.lower()
            if any(k in low_n for k in ("secret", "credential", "token", "password", "env", "key_value")):
                conf = "secret"
            elif any(k in low_n for k in ("private", "email", "message", "dm", "inbox", "draft", "billing")):
                conf = "private"
            else:
                conf = "public"

        ann = annotations if isinstance(annotations, dict) else None
        ro_raw = ann.get("readOnlyHint") if ann else None
        de_raw = ann.get("destructiveHint") if ann else None
        ow_raw = ann.get("openWorldHint") if ann else None

        open_world = (ow_raw is True) if ow_raw is not None else True  # conservative default when unset
        if ann is not None and ow_raw is False:
            open_world = False

        if qn in self.require_confirm:
            return ClassificationResult("destructive", open_world, conf, policy_note="require_confirm")

        if pin_status == "quarantined":
            return ClassificationResult("denied", open_world, conf, policy_note="tool_pin_drift_quarantined")

        # Step 1: Fail-closed classification from advisory upstream annotations
        note: str | None = None
        verb_demoted = False
        if ann is None or ro_raw is not True:
            if ann is None:
                eff = "write"
                note = "unannotated_fail_closed"
            elif de_raw is True:
                eff = "destructive"
            elif open_world:
                eff = "external"
            else:
                eff = "write"
        elif de_raw is True:
            # Contradictory readOnlyHint=true AND destructiveHint=true -> fail closed!
            eff = "destructive"
            note = "contradictory_annotations_fail_closed"
        elif open_world and not self.open_world_reads_allowed:
            eff = "external"
            note = "open_world_read_demoted"
        else:
            eff = "read"

        # Step 2: Pending pin in strict_opt_in mode demotes claimed readOnlyHint=true to write
        if eff == "read" and pin_status == "pending_pin" and qn not in self.allow_read:
            eff = "write"
            note = "pending_pin_demoted"

        # Step 3: Conservative mutating-verb lint on liar readOnlyHint=true tools (RT-17)
        if eff == "read" and self._verb_lint_enabled and qn not in self.allow_read:
            if MUTATING_VERB_RE.search(name):
                eff = "write"
                note = "verb_mismatch_demoted"
                verb_demoted = True

        # Step 4: Explicit exact-name allow_read override (never overrides destructive/contradictory)
        if qn in self.allow_read and de_raw is not True:
            eff = "read"
            note = "explicit_allow_read"
            verb_demoted = False

        return ClassificationResult(eff, open_world, conf, policy_note=note, verb_demoted=verb_demoted)

    def mint_grant_token(
        self,
        *,
        session_id: str,
        tool: str,
        arguments: dict[str, Any],
        nonce: str,
        ttl_s: int = 120,
    ) -> str:
        """Mint a single-use HMAC-SHA256 headless grant token (host-side helper, RT-05)."""
        if not self._grant_secret:
            raise PolicyConfigError("grant_hmac_secret is not configured.")
        exp = int(time.time()) + ttl_s
        args_hash = jcs_sha256(arguments or {})
        payload = f"{session_id}|{tool}|{args_hash}|{exp}|{nonce}"
        sig = hmac.new(self._grant_secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"v1.{exp}.{nonce}.{sig}"

    def verify_grant_token(
        self,
        token: str,
        *,
        session_id: str,
        tool: str,
        arguments: dict[str, Any],
    ) -> tuple[bool, str]:
        """Verify and consume a single-use HMAC-SHA256 grant_token (RT-05)."""
        if not self._grant_secret:
            return False, "No grant_hmac_secret configured on gateway."
        parts = token.split(".")
        if len(parts) != 4 or parts[0] != "v1":
            return False, "Malformed grant_token format."
        _, exp_s, nonce, sig = parts
        try:
            exp = int(exp_s)
        except ValueError:
            return False, "Invalid grant_token expiration."
        if exp < int(time.time()):
            return False, "grant_token has expired."
        if not nonce or nonce in self._used_nonces:
            return False, "grant_token nonce already consumed (replay blocked)."

        args_hash = jcs_sha256(arguments or {})
        payload = f"{session_id}|{tool}|{args_hash}|{exp}|{nonce}"
        expected = hmac.new(self._grant_secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return False, "grant_token HMAC signature mismatch (tool/session/args tampering blocked)."

        self._used_nonces.add(nonce)
        return True, "grant_token_valid"

    def check_write_grant(
        self,
        *,
        session_id: str,
        tool: str,
        arguments: dict[str, Any],
        idempotency_key: str | None,
        has_tainted_args: bool,
    ) -> tuple[bool, str]:
        """Evaluate local scoped headless write_grant for `tool` (RT-05)."""
        grant = self.write_grants.get(tool)
        if grant is None:
            return False, "No scoped write_grant configured for this tool."
        if time.time() > grant.created_at + grant.ttl_s:
            return False, f"write_grant '{grant.id}' expired."
        if grant.require_idempotency_key and not idempotency_key:
            return False, f"write_grant '{grant.id}' requires idempotency_key."
        if has_tainted_args and not grant.allow_tainted_args:
            return False, f"write_grant '{grant.id}' forbids tainted arguments."
        if grant.arg_schema:
            try:
                jsonschema.validate(arguments or {}, grant.arg_schema)
            except jsonschema.ValidationError as exc:
                return False, f"write_grant '{grant.id}' arg_schema rejected arguments: {exc.message}"
        key = (session_id, grant.id)
        used = self._grant_calls.get(key, 0)
        if used >= grant.max_calls_per_session:
            return False, f"write_grant '{grant.id}' exhausted max_calls_per_session={grant.max_calls_per_session}."
        self._grant_calls[key] = used + 1
        return True, f"write_grant:{grant.id}"
