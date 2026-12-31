"""Optional pure-stdlib BM25F + char 3-5-gram + capability-tag retrieval for SievePipe v0.6.

Ported from `bench/experiments/retrieval_v06/retrieval_models.py` (0 MB disk, zero native `.pyd`,
Windows 11 Smart App Control safe). Static int8 embedding tables (`potion2m_int8.bin`) are
deliberately excluded from `src/` and release wheels.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .catalog import CatalogEntry

VALID_RETRIEVAL_MODES = ("bm25", "bm25f_char_tags")

_CAMEL_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_RE = re.compile(r"[a-z0-9]+")

_STOP_WORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "how", "i",
    "in", "is", "it", "me", "my", "of", "on", "or", "the", "this", "to", "what", "with",
})

_MUTATING_QUERY_VERBS = frozenset({
    "delete", "remove", "drop", "create", "add", "update", "edit", "write",
    "modify", "patch", "send", "post", "publish", "scale", "deploy", "kill",
    "exec", "run", "restart", "stop", "wipe", "purge", "insert", "save",
    "append", "apply", "commit", "copy", "erase", "execute", "fork",
    "install", "invoke", "merge", "move", "overwrite", "push", "record",
    "relocate", "rename", "replace", "reset", "submit", "terminate",
    "uninstall", "upgrade", "upload",
})

_IRREGULAR_STEMS: dict[str, str] = {
    "using": "use", "used": "use", "uses": "use",
    "running": "run", "runs": "run",
    "getting": "get", "gets": "get",
    "listing": "list", "lists": "list",
    "editing": "edit", "edits": "edit", "edited": "edit",
    "writing": "write", "writes": "write", "written": "write",
    "reading": "read", "reads": "read",
    "creating": "create", "creates": "create", "created": "create",
    "deleting": "delete", "deletes": "delete", "deleted": "delete",
    "searching": "search", "searches": "search", "searched": "search",
    "checking": "check", "checks": "check", "checked": "check",
    "moving": "move", "moves": "move", "moved": "move",
    "saving": "save", "saves": "save", "saved": "save",
    "copying": "copy", "copies": "copy", "copied": "copy",
    "managing": "manage", "manages": "manage", "managed": "manage",
    "updating": "update", "updates": "update", "updated": "update",
    "adding": "add", "adds": "add", "added": "add",
    "queries": "query", "queried": "query", "querying": "query",
    "entries": "entry", "repositories": "repo", "repository": "repo",
    "directories": "dir", "directory": "dir",
}

_SUFFIX_RULES: tuple[tuple[str, str, int], ...] = (
    ("ational", "ate", 5),
    ("ization", "ize", 5),
    ("ication", "y", 5),
    ("ation", "ate", 4),
    ("ition", "ite", 4),
    ("fulness", "ful", 4),
    ("iveness", "ive", 4),
    ("ousness", "ous", 4),
    ("ibility", "ible", 4),
    ("ability", "able", 4),
    ("ement", "", 5),
    ("ment", "", 4),
    ("ness", "", 4),
    ("ship", "", 4),
    ("tion", "t", 4),
    ("sion", "s", 4),
    ("ator", "ate", 4),
    ("ical", "ic", 4),
    ("ally", "al", 4),
    ("able", "", 4),
    ("ible", "", 4),
    ("izer", "ize", 4),
    ("ising", "ise", 4),
    ("izing", "ize", 4),
    ("ities", "y", 4),
    ("ity", "", 4),
    ("ies", "y", 3),
    ("ied", "y", 3),
    ("ing", "", 3),
    ("ers", "", 4),
    ("ors", "", 4),
    ("ed", "", 3),
    ("es", "", 4),
    ("ly", "", 4),
)

_CAPABILITY_VERB_GROUPS: dict[str, frozenset[str]] = {
    "cap:read": frozenset({
        "get", "list", "fetch", "retrieve", "read", "show", "view", "inspect",
        "describe", "load", "pull", "open", "print", "cat", "display", "enumerate",
        "summarize", "rundown", "overview", "browse", "catch",
    }),
    "cap:search": frozenset({
        "search", "find", "lookup", "query", "filter", "discover", "locate",
        "grep", "match", "index", "explore", "seek",
    }),
    "cap:create": frozenset({
        "create", "add", "new", "insert", "append", "post", "register", "init",
        "generate", "make", "build", "start", "spawn", "define", "file", "spin",
        "render", "produce",
    }),
    "cap:update": frozenset({
        "update", "edit", "modify", "patch", "set", "put", "change", "replace",
        "rename", "move", "switch", "checkout", "relocate", "upgrade", "bump",
        "toggle", "adjust", "resize", "scale", "overwrite", "apply",
    }),
    "cap:delete": frozenset({
        "delete", "remove", "drop", "destroy", "erase", "clear", "purge", "clean",
        "uninstall", "kill", "stop", "terminate", "cancel", "close", "strip",
        "discard", "tear", "reset",
    }),
    "cap:compare": frozenset({
        "diff", "compare", "delta", "status", "check", "verify", "validate",
        "audit", "lint", "test", "evaluate", "score", "assess", "diagnose",
    }),
    "cap:identity": frozenset({
        "self", "whoami", "current", "auth", "authenticated", "account", "user",
        "users", "bot", "token", "identity", "login", "signed", "permission",
    }),
    "cap:history": frozenset({
        "log", "logs", "history", "timeline", "events", "recent", "commits",
        "revision", "revisions", "changelog", "audit", "trail", "older",
    }),
    "cap:execute": frozenset({
        "run", "exec", "execute", "invoke", "eval", "evaluate", "call", "trigger",
        "deploy", "install", "forward", "tunnel", "shell", "command", "process",
    }),
    "cap:export": frozenset({
        "export", "save", "dump", "download", "capture", "snapshot", "convert",
        "transform", "extract", "scrape", "parse", "encode", "decode", "base64",
    }),
    "cap:visualize": frozenset({
        "chart", "plot", "graph", "diagram", "map", "visualize", "illustrate",
        "boxplot", "histogram", "funnel", "pie", "venn", "waterfall", "area",
        "bar", "line", "scatter", "heatmap", "treemap", "sankey",
    }),
}

_PARAM_SHAPE_SETS: tuple[tuple[str, frozenset[str]], ...] = (
    ("shape:id_lookup", frozenset({"id", "uuid", "slug", "key", "reqid", "issue_number", "pull_number", "page_id", "block_id", "database_id", "data_source_id", "container_id", "node_id", "pid"})),
    ("shape:query_filter", frozenset({"query", "q", "filter", "search", "pattern", "glob", "keyword", "keywords", "topic"})),
    ("shape:path_target", frozenset({"path", "file", "filename", "filepath", "dir", "directory", "uri", "url", "repo", "repo_path", "source", "destination"})),
    ("shape:paginated", frozenset({"limit", "offset", "cursor", "page", "page_size", "per_page", "start_cursor", "max_results"})),
    ("shape:content_write", frozenset({"content", "body", "text", "data", "patch", "edits", "manifest", "value", "markdown", "code"})),
)

FIELDS = ("server", "name", "title", "description", "params")


def validate_retrieval_mode(mode: str) -> str:
    """Validate explicit `retrieval_mode` (`'bm25'` | `'bm25f_char_tags'`), failing closed."""
    if not isinstance(mode, str) or mode not in VALID_RETRIEVAL_MODES:
        raise ValueError(
            f"Invalid retrieval_mode={mode!r}; expected one of {VALID_RETRIEVAL_MODES}."
        )
    return mode


def light_stem(tok: str) -> str:
    if len(tok) <= 3:
        return tok
    if tok in _IRREGULAR_STEMS:
        return _IRREGULAR_STEMS[tok]
    for suf, repl, min_stem in _SUFFIX_RULES:
        if tok.endswith(suf) and len(tok) - len(suf) >= min_stem:
            stem = tok[: -len(suf)] + repl
            if suf in ("ing", "ed"):
                if len(stem) >= 3 and stem[-1] == stem[-2] and stem[-1] not in "lsz":
                    stem = stem[:-1]
            return stem
    if tok.endswith("s") and not tok.endswith("ss") and len(tok) > 3:
        return tok[:-1]
    return tok


_WORD_TO_CAP: dict[str, list[str]] = defaultdict(list)
for _cap, _words in _CAPABILITY_VERB_GROUPS.items():
    for _w in _words:
        _WORD_TO_CAP[_w].append(_cap)
        _WORD_TO_CAP[light_stem(_w)].append(_cap)
_WORD_TO_CAP = {k: sorted(set(v)) for k, v in _WORD_TO_CAP.items()}


def split_ident(text: str) -> list[str]:
    if not text:
        return []
    s = _CAMEL_ACRONYM_RE.sub(r"\1 \2", text)
    s = _CAMEL_SPLIT_RE.sub(r"\1 \2", s)
    return _TOKEN_RE.findall(s.lower())


def tokenize_stem(text: str) -> list[str]:
    return [light_stem(t) for t in split_ident(text) if len(t) >= 2 and t not in _STOP_WORDS]


def extract_char_ngrams(text: str, n_min: int = 3, n_max: int = 5, max_per_token: int = 18) -> list[str]:
    grams: list[str] = []
    for tok in split_ident(text):
        if tok in _STOP_WORDS or len(tok) < n_min:
            continue
        padded = f"<{tok}>"
        count = 0
        for n in range(n_min, n_max + 1):
            if len(padded) < n:
                break
            for i in range(len(padded) - n + 1):
                grams.append(padded[i : i + n])
                count += 1
                if count >= max_per_token:
                    break
            if count >= max_per_token:
                break
    return grams


def extract_tool_capability_tags(entry: CatalogEntry) -> Counter[str]:
    """Derive generic action/schema-shape capability tags from tool metadata."""
    tags: Counter[str] = Counter()
    for tok in split_ident(entry.name):
        for cap in _WORD_TO_CAP.get(tok, _WORD_TO_CAP.get(light_stem(tok), ())):
            tags[cap] += 2
    first_desc = (entry.description or "").split(".", 1)[0][:180]
    for tok in split_ident(first_desc):
        for cap in _WORD_TO_CAP.get(tok, _WORD_TO_CAP.get(light_stem(tok), ())):
            tags[cap] += 1

    ann = entry.annotations or {}
    if ann.get("readOnlyHint") is True:
        tags["shape:ro"] += 2
    if ann.get("destructiveHint") is True:
        tags["shape:destructive"] += 2
    props = (entry.input_schema or {}).get("properties")
    if isinstance(props, dict):
        pnames = {k.lower() for k in props.keys()}
        for stag, vocab in _PARAM_SHAPE_SETS:
            if pnames & vocab:
                tags[stag] += 1
            elif stag == "shape:id_lookup" and any(k.endswith("_id") or (k.endswith("id") and len(k) > 3) for k in pnames):
                tags[stag] += 1
    return tags


def extract_query_capability_tags(query: str) -> Counter[str]:
    tags: Counter[str] = Counter()
    raw_toks = split_ident(query)
    for tok in raw_toks:
        for cap in _WORD_TO_CAP.get(tok, _WORD_TO_CAP.get(light_stem(tok), ())):
            tags[cap] += 1
    tset = set(raw_toks)
    if tset & {"id", "uuid", "pid", "key", "number"}:
        tags["shape:id_lookup"] += 1
    if tset & {"glob", "pattern", "keyword", "filter", "matching"}:
        tags["shape:query_filter"] += 1
    if tset & {"url", "uri", "path", "file", "filename"}:
        tags["shape:path_target"] += 1
    return tags


@dataclass
class BM25FConfig:
    """Frozen tuned hyperparameters from `bench/experiments/retrieval_v06/results.md`."""

    k1: float = 1.6
    w_server: float = 2.2
    w_name: float = 3.2
    w_title: float = 1.8
    w_description: float = 1.0
    w_params: float = 1.2
    b_server: float = 0.2
    b_name: float = 0.6
    b_title: float = 0.5
    b_description: float = 0.85
    b_params: float = 0.6
    use_char_ngrams: bool = True
    w_char: float = 0.25
    k1_char: float = 1.2
    b_char: float = 0.65
    use_tags: bool = True
    w_tag: float = 1.0
    ro_boost: float = 1.08
    ro_threshold: float = 0.65

    def field_weights(self) -> dict[str, float]:
        return {
            "server": self.w_server,
            "name": self.w_name,
            "title": self.w_title,
            "description": self.w_description,
            "params": self.w_params,
        }

    def field_bs(self) -> dict[str, float]:
        return {
            "server": self.b_server,
            "name": self.b_name,
            "title": self.b_title,
            "description": self.b_description,
            "params": self.b_params,
        }


@dataclass
class _BM25FDoc:
    entry: CatalogEntry
    field_tf: dict[str, Counter[str]] = field(default_factory=dict)
    field_len: dict[str, int] = field(default_factory=dict)
    char_tf: Counter[str] = field(default_factory=Counter)
    char_len: int = 0
    tags: Counter[str] = field(default_factory=Counter)


class BM25FIndex:
    """True Robertson-Zaragoza BM25F index + char 3-5-grams + schema-derived capability tags."""

    def __init__(self, entries: list[CatalogEntry], config: BM25FConfig | None = None) -> None:
        self.cfg = config or BM25FConfig()
        self.docs: dict[str, _BM25FDoc] = {}
        self.avg_fl: dict[str, float] = {f: 1.0 for f in FIELDS}
        self._df: Counter[str] = Counter()
        self._inverted: dict[str, list[tuple[str, dict[str, int]]]] = defaultdict(list)

        self._char_df: Counter[str] = Counter()
        self._char_inv: dict[str, list[tuple[str, int]]] = defaultdict(list)
        self._avg_char_len: float = 1.0

        self._tag_df: Counter[str] = Counter()
        self._tag_inv: dict[str, list[tuple[str, int]]] = defaultdict(list)
        self._n_docs = 0

        self._build(entries)

    def _build(self, entries: list[CatalogEntry]) -> None:
        totals = {f: 0 for f in FIELDS}
        total_char = 0
        per_tok_docs: dict[str, dict[str, dict[str, int]]] = defaultdict(lambda: defaultdict(dict))

        for e in entries:
            if e.classification.effective_class == "denied":
                continue
            qn = e.qualified_name
            param_parts: list[str] = []
            props = (e.input_schema or {}).get("properties")
            if isinstance(props, dict):
                for pname, pspec in props.items():
                    param_parts.append(str(pname))
                    if isinstance(pspec, dict):
                        pdesc = pspec.get("description")
                        if pdesc:
                            param_parts.append(str(pdesc))
                        enums = pspec.get("enum")
                        if isinstance(enums, list):
                            for ev in enums[:20]:
                                if isinstance(ev, str):
                                    param_parts.append(ev)

            raw_fields = {
                "server": e.server,
                "name": e.name,
                "title": e.title or "",
                "description": e.description or "",
                "params": " ".join(param_parts),
            }

            ftf: dict[str, Counter[str]] = {}
            flen: dict[str, int] = {}
            for f in FIELDS:
                toks = tokenize_stem(raw_fields[f])
                c = Counter(toks)
                ftf[f] = c
                flen[f] = sum(c.values())
                totals[f] += flen[f]
                for t, cnt in c.items():
                    per_tok_docs[t][qn][f] = cnt

            ctf: Counter[str] = Counter()
            clen = 0
            if self.cfg.use_char_ngrams:
                for g in extract_char_ngrams(e.server, 3, 5, 16):
                    ctf[g] += 2
                for g in extract_char_ngrams(e.name, 3, 5, 24):
                    ctf[g] += 3
                for g in extract_char_ngrams(e.title or "", 3, 5, 16):
                    ctf[g] += 2
                pnames = " ".join(str(k) for k in props.keys()) if isinstance(props, dict) else ""
                for g in extract_char_ngrams(pnames, 3, 5, 16):
                    ctf[g] += 1
                for g in extract_char_ngrams((e.description or "")[:240], 3, 5, 12):
                    ctf[g] += 1
                clen = sum(ctf.values()) or 1
                total_char += clen
                for g, cnt in ctf.items():
                    self._char_df[g] += 1
                    self._char_inv[g].append((qn, cnt))

            tags: Counter[str] = Counter()
            if self.cfg.use_tags:
                tags = extract_tool_capability_tags(e)
                for tg, cnt in tags.items():
                    self._tag_df[tg] += 1
                    self._tag_inv[tg].append((qn, cnt))

            self.docs[qn] = _BM25FDoc(
                entry=e, field_tf=ftf, field_len=flen, char_tf=ctf, char_len=clen, tags=tags
            )

        self._n_docs = max(1, len(self.docs))
        for f in FIELDS:
            self.avg_fl[f] = max(1.0, totals[f] / self._n_docs)
        self._avg_char_len = max(1.0, total_char / self._n_docs)

        for tok, doc_map in per_tok_docs.items():
            self._df[tok] = len(doc_map)
            self._inverted[tok] = list(doc_map.items())

    def _idf(self, df: int) -> float:
        return math.log(1.0 + (self._n_docs - df + 0.5) / (df + 0.5))

    def score_all(self, query: str, allowed_set: set[str] | None = None) -> dict[str, float]:
        c = self.cfg
        if not query or not query.strip():
            return {}
        q_toks = tokenize_stem(query)
        q_counts = Counter(q_toks)
        ws = c.field_weights()
        bs = c.field_bs()
        k1 = c.k1
        avg_fl = self.avg_fl

        scores: dict[str, float] = defaultdict(float)

        for tok, qtf in q_counts.items():
            postings = self._inverted.get(tok)
            if not postings:
                continue
            idf = self._idf(self._df[tok])
            qw = 1.0 + 0.25 * (qtf - 1)
            for qn, fdict in postings:
                if allowed_set is not None and qn not in allowed_set:
                    continue
                doc = self.docs[qn]
                pseudo_tf = 0.0
                for f, tf_f in fdict.items():
                    wf = ws[f]
                    if wf <= 0.0:
                        continue
                    bf = bs[f]
                    dl_f = doc.field_len[f]
                    denom_f = 1.0 - bf + bf * (dl_f / avg_fl[f])
                    pseudo_tf += wf * (tf_f / denom_f)
                if pseudo_tf > 0.0:
                    scores[qn] += qw * idf * (pseudo_tf * (k1 + 1.0)) / (pseudo_tf + k1)

        if c.use_char_ngrams and c.w_char > 0.0 and self._char_inv:
            qg_counts = Counter(extract_char_ngrams(query, 3, 5, 18))
            n_qg = max(1, sum(qg_counts.values()))
            char_scores: dict[str, float] = defaultdict(float)
            k1c = c.k1_char
            bc = c.b_char
            avg_cl = self._avg_char_len
            for g, gtf in qg_counts.items():
                postings = self._char_inv.get(g)
                if not postings:
                    continue
                idf = self._idf(self._char_df[g])
                gw = gtf / math.sqrt(n_qg)
                for qn, cnt in postings:
                    if allowed_set is not None and qn not in allowed_set:
                        continue
                    dl_c = self.docs[qn].char_len
                    denom = cnt + k1c * (1.0 - bc + bc * dl_c / avg_cl)
                    char_scores[qn] += gw * idf * (cnt * (k1c + 1.0)) / denom
            if char_scores:
                wc = c.w_char
                for qn, cs in char_scores.items():
                    scores[qn] += wc * cs

        if c.use_tags and c.w_tag > 0.0 and self._tag_inv:
            qtags = extract_query_capability_tags(query)
            if qtags:
                wt = c.w_tag
                for tg, qcnt in qtags.items():
                    postings = self._tag_inv.get(tg)
                    if not postings:
                        continue
                    idf = self._idf(self._tag_df[tg])
                    for qn, tcnt in postings:
                        if allowed_set is not None and qn not in allowed_set:
                            continue
                        scores[qn] += wt * idf * min(qcnt, 2) * (tcnt / (tcnt + 1.0))

        return scores

    def search(
        self,
        query: str,
        *,
        allowed_set: set[str] | None = None,
        limit: int = 8,
    ) -> list[CatalogEntry]:
        c = self.cfg
        scores = self.score_all(query, allowed_set=allowed_set)
        if not scores:
            return []
        raw_lower = set(split_ident(query))
        has_mutating = bool(raw_lower & _MUTATING_QUERY_VERBS)
        if not has_mutating and c.ro_boost > 1.0:
            top = max(scores.values())
            thr = c.ro_threshold * top
            for qn in list(scores):
                if self.docs[qn].entry.classification.effective_class == "read" and scores[qn] >= thr:
                    scores[qn] *= c.ro_boost
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        return [self.docs[qn].entry for qn, _ in ranked[:limit]]
