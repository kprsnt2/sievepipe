"""4-field orthogonal CaMeL-lite taint lattice (RT-04).

Separates integrity (injection risk) from confidentiality (exfiltration risk) so:
- `private`/`secret` flows are blocked into ANY `openWorld: true` tool (same-server OR cross-server!).
- `untrusted` + `public` flows may pass to `openWorld` read queries (flagged with `tainted_public_flow: true`),
  but are blocked from `call_write` without explicit confirmation.
- `secret` handles default to `shaping: "handle_only"` (suppress raw inline preview).

Residual boundary (documented verbatim): gateway taint tracking CANNOT stop a prompt-injected LLM
from reading a secret in Turn 1 preview and manually re-typing it into a Turn 2 call_read without
referencing a handle. Mitigations: least-privilege upstream scopes + `handle_only` for `secret`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

MAX_SOURCE_TOOLS = 16

_CONF_RANK = {"public": 0, "private": 1, "secret": 2}
_CONF_NAMES = ("public", "private", "secret")


@dataclass(frozen=True)
class TaintLabel:
    integrity: str = "trusted"  # "trusted" | "untrusted"
    confidentiality: str = "public"  # "public" | "private" | "secret"
    open_world: bool = False
    source_tools: tuple[str, ...] = field(default_factory=tuple)
    source_tools_truncated: bool = False

    def __post_init__(self) -> None:
        if self.integrity not in ("trusted", "untrusted"):
            raise ValueError(f"Invalid integrity: {self.integrity!r}")
        if self.confidentiality not in _CONF_RANK:
            raise ValueError(f"Invalid confidentiality: {self.confidentiality!r}")

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "integrity": self.integrity,
            "confidentiality": self.confidentiality,
            "openWorld": self.open_world,
            "sourceTools": list(self.source_tools),
        }
        if self.source_tools_truncated:
            d["sourceToolsTruncated"] = True
        return d

    @property
    def is_confidential(self) -> bool:
        return self.confidentiality in ("private", "secret")

    @property
    def is_secret(self) -> bool:
        return self.confidentiality == "secret"


def join_taint(*labels: TaintLabel) -> TaintLabel:
    """Monotonic lattice join (least upper bound) across zero or more parent labels."""
    if not labels:
        return TaintLabel()
    integrity = "untrusted" if any(lb.integrity == "untrusted" for lb in labels) else "trusted"
    conf_idx = max(_CONF_RANK[lb.confidentiality] for lb in labels)
    open_world = any(lb.open_world for lb in labels)

    seen: list[str] = []
    seen_set: set[str] = set()
    truncated = any(lb.source_tools_truncated for lb in labels)
    for lb in labels:
        for st in lb.source_tools:
            if st not in seen_set:
                if len(seen) >= MAX_SOURCE_TOOLS:
                    truncated = True
                else:
                    seen.append(st)
                    seen_set.add(st)

    return TaintLabel(
        integrity=integrity,
        confidentiality=_CONF_NAMES[conf_idx],
        open_world=open_world,
        source_tools=tuple(seen),
        source_tools_truncated=truncated,
    )


def default_label_for_tool(
    qualified_tool: str,
    *,
    open_world: bool,
    confidentiality: str = "public",
    integrity: str = "untrusted",
) -> TaintLabel:
    """Upstream tool outputs default to integrity='untrusted' unless explicitly marked trusted."""
    return TaintLabel(
        integrity=integrity,
        confidentiality=confidentiality,
        open_world=open_world,
        source_tools=(qualified_tool,),
        source_tools_truncated=False,
    )


@dataclass
class TaintDecision:
    allowed: bool
    code: str | None = None
    reason: str | None = None
    tainted_public_flow: bool = False


def check_taint_flow(
    label: TaintLabel,
    *,
    target_tool: str,
    target_param: str,
    target_open_world: bool,
    target_is_write: bool = False,
    param_value: Any = None,
    taint_safe_params: dict[str, dict[str, str]] | None = None,
    allow_tainted_write: bool = False,
) -> TaintDecision:
    """Evaluate whether data carrying `label` may flow into `target_tool.target_param` (RT-04).

    Blocks `private`/`secret` data into ANY `openWorld: true` tool (same-server OR cross-server!)
    unless `target_param` is explicitly allowlisted in `taint_safe_params[target_tool]` AND
    the stringified value matches the configured strict regex.
    """
    if target_is_write and label.integrity == "untrusted" and not allow_tainted_write:
        return TaintDecision(
            allowed=False,
            code="TAINT_FLOW_BLOCKED",
            reason=f"Untrusted data from {list(label.source_tools)} cannot auto-flow into write tool '{target_tool}'.",
        )

    if not target_open_world:
        return TaintDecision(allowed=True)

    # Check explicit param allowlist (e.g. {"context7.query-docs": {"libraryId": "^[a-z0-9/_-]{1,64}$"}})
    safe_map = (taint_safe_params or {}).get(target_tool, {})
    safe_pat = safe_map.get(target_param)
    if safe_pat and isinstance(param_value, str) and re.fullmatch(safe_pat, param_value):
        return TaintDecision(
            allowed=True,
            tainted_public_flow=(label.integrity == "untrusted" and label.confidentiality == "public"),
        )

    # RT-04 core rule: private/secret -> ANY openWorld tool (same-server OR cross-server!) is BLOCKED.
    if label.is_confidential:
        return TaintDecision(
            allowed=False,
            code="TAINT_FLOW_BLOCKED",
            reason=(
                f"Confidentiality '{label.confidentiality}' data from {list(label.source_tools)} "
                f"blocked from flowing into openWorld tool '{target_tool}' param '{target_param}' "
                f"(same-server and cross-server exfiltration blocked)."
            ),
        )

    # Untrusted + public -> openWorld read tool: allow only if NOT URL override param, flag for audit.
    if label.integrity == "untrusted":
        if target_param.lower() in ("url", "uri", "endpoint", "host", "hostname", "redirect", "webhook", "callback"):
            return TaintDecision(
                allowed=False,
                code="TAINT_FLOW_BLOCKED",
                reason=f"Untrusted public data cannot override network target param '{target_param}' on '{target_tool}'.",
            )
        return TaintDecision(allowed=True, tainted_public_flow=True)

    return TaintDecision(allowed=True)
