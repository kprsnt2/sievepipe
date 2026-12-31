"""Hardened BM25 catalog index & progressive discovery mode selector (SPEC-v0.1 §4.1-4.2, RT-03)."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from .jcs import compact_json
from .pins import PinStore, ToolPinRecord
from .policy import ClassificationResult, PolicyEngine
from .retrieval import BM25FIndex, VALID_RETRIEVAL_MODES, validate_retrieval_mode
from .sanitize import strip_invisible_and_bidi, validate_identifier_or_error
from .tokenizer import estimate_tokens

_CAMEL_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_RE = re.compile(r"[a-z0-9]+")

# Minimal, auditable domain synonym pack covering verified MCP benchmark misses.
_SYNONYMS: dict[str, tuple[str, ...]] = {
    "uncommitted": ("git", "status", "diff", "staged", "changes"),
    "staged": ("git", "status", "diff"),
    "modified": ("status", "diff", "edit"),
    "junk": ("delete", "remove", "clean"),
    "wipe": ("delete", "remove", "clear"),
    "popup": ("dialog", "modal", "alert"),
    "modal": ("dialog", "popup"),
    "folder": ("directory", "dir"),
    "directory": ("folder", "dir"),
    "screenshot": ("snapshot", "capture", "image"),
    "sql": ("database", "query", "sqlite"),
    "database": ("db", "sql", "cosmos", "storage"),
    "cosmos": ("azure", "database", "container"),
    "configuration": ("config", "settings", "show", "get", "list"),
}

_MUTATING_QUERY_VERBS = frozenset({
    "delete", "remove", "drop", "create", "add", "update", "edit", "write",
    "modify", "patch", "send", "post", "publish", "scale", "deploy", "kill",
    "exec", "run", "restart", "stop", "wipe", "purge", "insert", "save",
})

_STOP_WORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "how", "i",
    "in", "is", "it", "me", "my", "of", "on", "or", "the", "this", "to", "what", "with",
})

_EXACT_STEM = {
    "using": "use", "used": "use", "uses": "use",
    "running": "run", "runs": "run",
    "getting": "get", "gets": "get",
    "listing": "list", "lists": "list",
    "editing": "edit", "edits": "edit", "edited": "edit",
    "writing": "write", "writes": "write",
    "reading": "read", "reads": "read",
    "creating": "create", "creates": "create", "created": "create",
    "deleting": "delete", "deletes": "delete", "deleted": "delete",
    "searching": "search", "searches": "search",
    "checking": "check", "checks": "check",
}


def stem_token(tok: str) -> str:
    if tok in _EXACT_STEM:
        return _EXACT_STEM[tok]
    if len(tok) > 4 and tok.endswith("ied"):
        return tok[:-3] + "y"
    if len(tok) > 4 and tok.endswith("ies"):
        return tok[:-3] + "y"
    if len(tok) > 5 and tok.endswith("ing"):
        return tok[:-3]
    if len(tok) > 4 and tok.endswith("ed"):
        return tok[:-2]
    if len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss"):
        return tok[:-1]
    return tok


def tokenize_text(text: str) -> list[str]:
    if not text:
        return []
    s = _CAMEL_ACRONYM_RE.sub(r"\1 \2", text)
    s = _CAMEL_SPLIT_RE.sub(r"\1 \2", s)
    raw = _TOKEN_RE.findall(s.lower())
    return [stem_token(t) for t in raw if t and t not in _STOP_WORDS and len(t) >= 2]


@dataclass
class CatalogEntry:
    server: str
    name: str
    qualified_name: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None
    title: str
    annotations: dict[str, Any] | None
    pin: ToolPinRecord
    classification: ClassificationResult
    est_schema_tokens: int
    quarantined_reason: str | None = None
    doc_tf: Counter[str] = field(default_factory=Counter)
    doc_len: int = 0


class CatalogIndex:
    """Hardened BM25 index with progressive loading (names / hybrid_servers / search_only)."""

    def __init__(
        self,
        *,
        policy: PolicyEngine,
        pins: PinStore,
        names_budget: int = 3_000,
        server_summary_budget: int = 800,
        retrieval_mode: str = "bm25",
    ) -> None:
        self.policy = policy
        self.pins = pins
        self.names_budget = names_budget
        self.server_summary_budget = server_summary_budget
        self.retrieval_mode = validate_retrieval_mode(retrieval_mode)
        self.entries: dict[str, CatalogEntry] = {}
        self.quarantined: dict[str, str] = {}  # qname/raw -> error reason
        self.by_short_name: dict[str, list[str]] = defaultdict(list)
        self.by_server: dict[str, list[str]] = defaultdict(list)
        self._df: Counter[str] = Counter()
        self._avg_dl: float = 1.0
        self._inverted: dict[str, list[tuple[str, int]]] = defaultdict(list)
        self._bm25f_index: BM25FIndex | None = None

    def register(
        self,
        *,
        server: str,
        name: str,
        description: str = "",
        input_schema: dict[str, Any] | None = None,
        output_schema: dict[str, Any] | None = None,
        title: str = "",
        annotations: dict[str, Any] | None = None,
    ) -> CatalogEntry | None:
        """Ingest one upstream tool. Quarantines invalid ASCII identifiers (RT-03) and pin drift (RT-01)."""
        raw_qn = f"{server}.{name}"
        id_err = validate_identifier_or_error(server, name)
        if id_err is not None:
            self.quarantined[raw_qn] = f"INVALID_TOOL_IDENTIFIER: {id_err}"
            return None

        clean_desc = strip_invisible_and_bidi(description or "", preserve_newlines=True)
        clean_title = strip_invisible_and_bidi(title or "", preserve_newlines=False)
        schema = input_schema if isinstance(input_schema, dict) else {}

        pin = self.pins.verify_or_register(
            server=server,
            name=name,
            input_schema=schema,
            output_schema=output_schema,
            title=clean_title,
            description=clean_desc,
            annotations=annotations,
        )
        cls = self.policy.classify_tool(
            server=server,
            name=name,
            annotations=annotations,
            pin_status=pin.pin_status,
        )
        if pin.pin_status == "quarantined":
            self.quarantined[raw_qn] = f"TOOL_PIN_DRIFT: {pin.drift_reason}"

        # Weighted BM25 document fields
        tf: Counter[str] = Counter()
        for t in tokenize_text(server):
            tf[t] += 2  # ~1.5-2x server boost
        for t in tokenize_text(name):
            tf[t] += 3  # 3x tool name boost
        for t in tokenize_text(clean_title):
            tf[t] += 2
        for t in tokenize_text(clean_desc):
            tf[t] += 1

        props = schema.get("properties")
        if isinstance(props, dict):
            for pname, pspec in props.items():
                for t in tokenize_text(str(pname)):
                    tf[t] += 2
                if isinstance(pspec, dict):
                    for t in tokenize_text(str(pspec.get("description") or "")):
                        tf[t] += 1
                    enum_vals = pspec.get("enum")
                    if isinstance(enum_vals, list):
                        for ev in enum_vals[:20]:  # cap enum indexing at 20 per param
                            if isinstance(ev, str):
                                for t in tokenize_text(ev):
                                    tf[t] += 1

        est_toks, _ = estimate_tokens(compact_json(schema))
        entry = CatalogEntry(
            server=server,
            name=name,
            qualified_name=raw_qn,
            description=clean_desc,
            input_schema=schema,
            output_schema=output_schema,
            title=clean_title,
            annotations=annotations,
            pin=pin,
            classification=cls,
            est_schema_tokens=est_toks,
            quarantined_reason=self.quarantined.get(raw_qn),
            doc_tf=tf,
            doc_len=sum(tf.values()) or 1,
        )
        self.entries[raw_qn] = entry
        if raw_qn not in self.by_short_name[name]:
            self.by_short_name[name].append(raw_qn)
        if raw_qn not in self.by_server[server]:
            self.by_server[server].append(raw_qn)
        return entry

    def build_index(self) -> None:
        self._df.clear()
        self._inverted.clear()
        total_len = 0
        for qn, entry in self.entries.items():
            if entry.classification.effective_class == "denied":
                continue
            total_len += entry.doc_len
            for tok, cnt in entry.doc_tf.items():
                self._df[tok] += 1
                self._inverted[tok].append((qn, cnt))
        active = max(1, sum(1 for e in self.entries.values() if e.classification.effective_class != "denied"))
        self._avg_dl = max(1.0, total_len / active)
        if self.retrieval_mode == "bm25f_char_tags":
            self._bm25f_index = BM25FIndex(list(self.entries.values()))
        else:
            self._bm25f_index = None

    def collisions_count(self) -> int:
        return sum(1 for qns in self.by_short_name.values() if len(qns) > 1)

    def resolve_tool(self, name: str) -> tuple[CatalogEntry | None, str | None, str | None]:
        """Strictly require qualified `server.tool` name (fixes S16 cross-server collision fallback)."""
        if not name or not isinstance(name, str):
            return None, "AMBIGUOUS_OR_UNQUALIFIED_TOOL", "Tool name must be a non-empty 'server.tool' string."
        if "." not in name:
            matches = self.by_short_name.get(name, [])
            return None, "AMBIGUOUS_OR_UNQUALIFIED_TOOL", (
                f"Unqualified tool name '{name}' rejected; always use 'server.tool'. Candidates: {matches[:5]}"
            )
        entry = self.entries.get(name)
        if entry is None:
            if name in self.quarantined:
                reason = self.quarantined[name]
                code = reason.split(":", 1)[0]
                return None, code, reason
            return None, "TOOL_NOT_FOUND", f"Unknown tool '{name}'."
        if entry.pin.pin_status == "quarantined":
            return None, "TOOL_PIN_DRIFT", f"Tool '{name}' is quarantined due to pin drift: {entry.pin.drift_reason}."
        if entry.classification.effective_class == "denied":
            return None, "TOOL_DENIED", f"Tool '{name}' is denied by policy ({entry.classification.policy_note})."
        return entry, None, None

    def format_names_grouped(self) -> str:
        parts = []
        for server in sorted(self.by_server):
            names = [
                self.entries[qn].name
                for qn in sorted(self.by_server[server])
                if self.entries[qn].classification.effective_class != "denied"
            ]
            if names:
                parts.append(f"{server}:" + ",".join(names))
        return "\n".join(parts)

    def format_server_summary(self) -> str:
        parts = []
        for server in sorted(self.by_server):
            active = [self.entries[qn] for qn in self.by_server[server] if self.entries[qn].classification.effective_class != "denied"]
            if not active:
                continue
            r_cnt = sum(1 for e in active if e.classification.effective_class == "read")
            w_cnt = len(active) - r_cnt
            # Top 5 domain tokens across tool names in this server
            tok_c: Counter[str] = Counter()
            for e in active:
                tok_c.update(tokenize_text(e.name))
            tags = ",".join(t for t, _ in tok_c.most_common(5))
            parts.append(f"{server}({len(active)}:{r_cnt}R/{w_cnt}W):{tags}")
        return "\n".join(parts)

    def select_discovery_mode(self, exact_counter=None) -> tuple[str, str]:
        """Select names / hybrid_servers / search_only using calibrated or exact tokens."""
        if self.names_budget <= 0:
            return "search_only", ""
        grouped = self.format_names_grouped()
        names_toks, _ = estimate_tokens(grouped, is_names_array=True, exact_counter=exact_counter)
        if names_toks <= self.names_budget:
            return "names", grouped
        summary = self.format_server_summary()
        sum_toks, _ = estimate_tokens(summary, exact_counter=exact_counter)
        if sum_toks <= self.server_summary_budget:
            return "hybrid_servers", summary
        return "search_only", ""

    def search(
        self,
        query: str = "",
        *,
        server: str | None = None,
        side_effect: str = "all",
        limit: int = 8,
        use_synonyms: bool = True,
    ) -> list[CatalogEntry]:
        """BM25 search with synonym expansion & explicit read-only tie-break on read-intent queries."""
        limit = max(1, min(25, limit))
        candidates = [
            e for e in self.entries.values()
            if e.classification.effective_class != "denied"
            and (server is None or e.server == server)
            and (side_effect == "all" or e.classification.effective_class == side_effect)
        ]
        if not query or not query.strip():
            return sorted(candidates, key=lambda e: e.qualified_name)[:limit]

        allowed_set = {e.qualified_name for e in candidates}
        if self.retrieval_mode == "bm25f_char_tags":
            if self._bm25f_index is None:
                self._bm25f_index = BM25FIndex(list(self.entries.values()))
            return self._bm25f_index.search(query, allowed_set=allowed_set, limit=limit)

        q_toks = tokenize_text(query)
        raw_lower = set(_TOKEN_RE.findall(query.lower()))
        has_mutating_verb = bool(raw_lower & _MUTATING_QUERY_VERBS)

        # Expand query tokens with bounded synonyms (0.45x weight so exact terms dominate)
        q_weights: dict[str, float] = {}
        for qt in q_toks:
            q_weights[qt] = q_weights.get(qt, 0.0) + 1.0
        if use_synonyms:
            for raw_t in raw_lower:
                for syn in _SYNONYMS.get(raw_t, ()):
                    st = stem_token(syn)
                    if st not in q_weights:
                        q_weights[st] = 0.45

        n_docs = max(1, len(self.entries))
        k1 = 1.5
        b = 0.75
        scores: dict[str, float] = defaultdict(float)

        for tok, qw in q_weights.items():
            postings = self._inverted.get(tok)
            if not postings:
                continue
            df = self._df[tok]
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            for qn, tf in postings:
                if qn not in allowed_set:
                    continue
                dl = self.entries[qn].doc_len
                denom = tf + k1 * (1.0 - b + b * dl / self._avg_dl)
                scores[qn] += qw * idf * (tf * (k1 + 1.0)) / denom

        if not scores:
            return []

        # Gentle read-only preference on read-intent queries (no mutating verbs)
        if not has_mutating_verb:
            top = max(scores.values())
            for qn in list(scores):
                if self.entries[qn].classification.effective_class == "read" and scores[qn] >= 0.65 * top:
                    scores[qn] *= 1.08

        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        return [self.entries[qn] for qn, _ in ranked[:limit]]
