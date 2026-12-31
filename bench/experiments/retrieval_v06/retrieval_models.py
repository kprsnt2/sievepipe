"""Pure-stdlib retrieval variants for SievePipe v0.6 Rank 1 ablation.

Zero third-party dependencies (stdlib only: array, collections, math, operator, re, struct,
unicodedata, pathlib). Safe under Windows 11 Smart App Control (zero native .pyd binaries).
"""

from __future__ import annotations

import array
import math
import operator
import re
import struct
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sievepipe.catalog import _MUTATING_QUERY_VERBS, _STOP_WORDS, CatalogEntry

_CAMEL_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_PUNCT_SPLIT_RE = re.compile(r"[\s_\-./:,;!?()\[\]{}'\"`<>+=|\\@#$%^&*~]+")

# Expanded mutating query verbs (generic English only, no benchmark tuning)
MUTATING_VERBS = _MUTATING_QUERY_VERBS | frozenset({
    "append", "apply", "commit", "copy", "erase", "execute", "fork", "insert",
    "install", "invoke", "merge", "move", "overwrite", "push", "record", "relocate",
    "remove", "rename", "replace", "reset", "submit", "terminate", "uninstall",
    "upgrade", "upload",
})

# ==============================================================================
# Pure-Python light English stemmer (Porter/Snowball-inspired, zero deps)
# ==============================================================================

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


def light_stem(tok: str) -> str:
    if len(tok) <= 3:
        return tok
    if tok in _IRREGULAR_STEMS:
        return _IRREGULAR_STEMS[tok]
    for suf, repl, min_stem in _SUFFIX_RULES:
        if tok.endswith(suf) and len(tok) - len(suf) >= min_stem:
            # Guard 'ss' words from stripping 'es'/'s' improperly
            stem = tok[: -len(suf)] + repl
            if suf == "ing" or suf == "ed":
                # Undo doubled trailing consonant (e.g. 'stopping' -> 'stop')
                if len(stem) >= 3 and stem[-1] == stem[-2] and stem[-1] not in "lsz":
                    stem = stem[:-1]
            return stem
    if tok.endswith("s") and not tok.endswith("ss") and len(tok) > 3:
        return tok[:-1]
    return tok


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


# ==============================================================================
# Domain-agnostic capability-tag normalization (generic verb/schema shapes ONLY)
# ==============================================================================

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
        "toggle", "adjust", "resize", "scale", "modify", "overwrite", "apply",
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

_WORD_TO_CAP: dict[str, list[str]] = defaultdict(list)
for _cap, _words in _CAPABILITY_VERB_GROUPS.items():
    for _w in _words:
        _WORD_TO_CAP[_w].append(_cap)
        _WORD_TO_CAP[light_stem(_w)].append(_cap)
_WORD_TO_CAP = {k: sorted(set(v)) for k, v in _WORD_TO_CAP.items()}

_PARAM_SHAPE_SETS: tuple[tuple[str, frozenset[str]], ...] = (
    ("shape:id_lookup", frozenset({"id", "uuid", "slug", "key", "reqid", "issue_number", "pull_number", "page_id", "block_id", "database_id", "data_source_id", "container_id", "node_id", "pid"})),
    ("shape:query_filter", frozenset({"query", "q", "filter", "search", "pattern", "glob", "keyword", "keywords", "topic"})),
    ("shape:path_target", frozenset({"path", "file", "filename", "filepath", "dir", "directory", "uri", "url", "repo", "repo_path", "source", "destination"})),
    ("shape:paginated", frozenset({"limit", "offset", "cursor", "page", "page_size", "per_page", "start_cursor", "max_results"})),
    ("shape:content_write", frozenset({"content", "body", "text", "data", "patch", "edits", "manifest", "value", "markdown", "code"})),
)


def extract_tool_capability_tags(entry: CatalogEntry) -> Counter[str]:
    tags: Counter[str] = Counter()
    # Derive action capability tags strictly from tool name + first sentence of description
    for tok in split_ident(entry.name):
        for cap in _WORD_TO_CAP.get(tok, _WORD_TO_CAP.get(light_stem(tok), ())):
            tags[cap] += 2
    first_desc = (entry.description or "").split(".", 1)[0][:180]
    for tok in split_ident(first_desc):
        for cap in _WORD_TO_CAP.get(tok, _WORD_TO_CAP.get(light_stem(tok), ())):
            tags[cap] += 1

    # Generic schema-shape tags from annotations + inputSchema properties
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
            elif stag == "shape:id_lookup" and any(k.endswith("_id") or k.endswith("id") and len(k) > 3 for k in pnames):
                tags[stag] += 1
    return tags


def extract_query_capability_tags(query: str) -> Counter[str]:
    tags: Counter[str] = Counter()
    raw_toks = split_ident(query)
    for tok in raw_toks:
        for cap in _WORD_TO_CAP.get(tok, _WORD_TO_CAP.get(light_stem(tok), ())):
            tags[cap] += 1
    # Very conservative query-side shape cues
    tset = set(raw_toks)
    if tset & {"id", "uuid", "pid", "key", "number"}:
        tags["shape:id_lookup"] += 1
    if tset & {"glob", "pattern", "keyword", "filter", "matching"}:
        tags["shape:query_filter"] += 1
    if tset & {"url", "uri", "path", "file", "filename"}:
        tags["shape:path_target"] += 1
    return tags


# ==============================================================================
# True BM25F + optional char 3-5-grams + optional domain-agnostic capability tags
# ==============================================================================

FIELDS = ("server", "name", "title", "description", "params")


@dataclass
class BM25FConfig:
    k1: float = 1.2
    w_server: float = 1.8
    w_name: float = 3.0
    w_title: float = 1.8
    w_description: float = 1.0
    w_params: float = 1.4
    b_server: float = 0.2
    b_name: float = 0.5
    b_title: float = 0.5
    b_description: float = 0.75
    b_params: float = 0.6
    use_char_ngrams: bool = True
    w_char: float = 0.35
    k1_char: float = 1.2
    b_char: float = 0.65
    use_tags: bool = False
    w_tag: float = 0.35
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
    """True Robertson-Zaragoza BM25F index with per-field length normalization."""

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
                # High-signal lexical surface for char n-grams (weighted field repeats)
                for g in extract_char_ngrams(e.server, 3, 5, 16):
                    ctf[g] += 2
                for g in extract_char_ngrams(e.name, 3, 5, 24):
                    ctf[g] += 3
                for g in extract_char_ngrams(e.title or "", 3, 5, 16):
                    ctf[g] += 2
                # Include parameter names and description (capped to prevent bloat)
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

    def score_all(self, query: str, cfg: BM25FConfig | None = None) -> dict[str, float]:
        c = cfg or self.cfg
        if not query or not query.strip():
            return {}
        q_toks = tokenize_stem(query)
        q_counts = Counter(q_toks)
        ws = c.field_weights()
        bs = c.field_bs()
        k1 = c.k1
        avg_fl = self.avg_fl

        scores: dict[str, float] = defaultdict(float)

        # True BM25F: combine normalized field TFs BEFORE saturation
        for tok, qtf in q_counts.items():
            postings = self._inverted.get(tok)
            if not postings:
                continue
            idf = self._idf(self._df[tok])
            qw = 1.0 + 0.25 * (qtf - 1)  # mild repeat query boost
            for qn, fdict in postings:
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

        # Character 3-5-gram BM25 component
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
                    dl_c = self.docs[qn].char_len
                    denom = cnt + k1c * (1.0 - bc + bc * dl_c / avg_cl)
                    char_scores[qn] += gw * idf * (cnt * (k1c + 1.0)) / denom
            if char_scores:
                # Normalize char score contribution by sqrt query-length scaling
                wc = c.w_char
                for qn, cs in char_scores.items():
                    scores[qn] += wc * cs

        # Domain-agnostic capability tag boost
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
                        # Bounded saturation on tag frequency
                        scores[qn] += wt * idf * min(qcnt, 2) * (tcnt / (tcnt + 1.0))

        return scores

    def search(self, query: str, *, limit: int = 8, cfg: BM25FConfig | None = None) -> list[CatalogEntry]:
        c = cfg or self.cfg
        scores = self.score_all(query, c)
        if not scores:
            return []
        raw_lower = set(split_ident(query))
        has_mutating = bool(raw_lower & MUTATING_VERBS)
        if not has_mutating and c.ro_boost > 1.0:
            top = max(scores.values())
            thr = c.ro_threshold * top
            for qn in list(scores):
                if self.docs[qn].entry.classification.effective_class == "read" and scores[qn] >= thr:
                    scores[qn] *= c.ro_boost
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        return [self.docs[qn].entry for qn, _ in ranked[:limit]]


# ==============================================================================
# Pure-stdlib int8 Model2Vec (potion-base-2M) loader & WordPiece encoder
# ==============================================================================

_SPV_MAGIC = b"SPV1"


def _strip_accents(text: str) -> str:
    nfd = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")


def _is_cjk(cp: int) -> bool:
    return (
        0x4E00 <= cp <= 0x9FFF
        or 0x3400 <= cp <= 0x4DBF
        or 0x20000 <= cp <= 0x2A6DF
        or 0xF900 <= cp <= 0xFAFF
    )


class PureInt8StaticEmbedder:
    """Pure-stdlib int8 static embedding table (SPV1 format) with WordPiece tokenizer."""

    def __init__(self, asset_path: Path) -> None:
        raw = asset_path.read_bytes()
        if raw[:4] != _SPV_MAGIC:
            raise ValueError(f"Invalid SPV1 magic in {asset_path}")
        vocab_size, dim, special_count, vocab_len = struct.unpack("<IIII", raw[4:20])
        off = 20
        vocab_list = raw[off : off + vocab_len].decode("utf-8").split("\n")
        if len(vocab_list) != vocab_size:
            raise ValueError(f"Vocab len mismatch: {len(vocab_list)} != {vocab_size}")
        off += vocab_len

        scales = array.array("f")
        scales.frombytes(raw[off : off + vocab_size * 4])
        off += vocab_size * 4

        weights = array.array("b")
        weights.frombytes(raw[off : off + vocab_size * dim])
        if len(weights) != vocab_size * dim:
            raise ValueError("Truncated int8 weights")

        self.vocab_size = vocab_size
        self.dim = dim
        self.special_count = special_count
        self.vocab: dict[str, int] = {tok: idx for idx, tok in enumerate(vocab_list)}
        self.scales = scales
        self.weights = weights
        self.asset_bytes = len(raw)

    def _bert_pretokenize(self, text: str) -> list[str]:
        s = _CAMEL_ACRONYM_RE.sub(r"\1 \2", text)
        s = _CAMEL_SPLIT_RE.sub(r"\1 \2", s)
        s = _strip_accents(s.lower())
        out: list[str] = []
        buf: list[str] = []
        for ch in s:
            cp = ord(ch)
            if ch.isspace():
                if buf:
                    out.append("".join(buf))
                    buf.clear()
            elif _is_cjk(cp):
                if buf:
                    out.append("".join(buf))
                    buf.clear()
                out.append(ch)
            elif unicodedata.category(ch).startswith("P") or ch in "_-/\\.:,;!?()[]{}'\"`<>+=|@#$%^&*~":
                if buf:
                    out.append("".join(buf))
                    buf.clear()
                # Skip pure separator punctuation for cleaner tool-doc pooling
            else:
                buf.append(ch)
        if buf:
            out.append("".join(buf))
        return out

    def tokenize_ids(self, text: str) -> list[int]:
        vocab = self.vocab
        special = self.special_count
        ids: list[int] = []
        for word in self._bert_pretokenize(text):
            if len(word) > 100:
                continue
            direct = vocab.get(word)
            if direct is not None:
                if direct >= special:
                    ids.append(direct)
                continue
            # Greedy longest-prefix WordPiece
            start = 0
            sub_ids: list[int] = []
            ok = True
            wlen = len(word)
            while start < wlen:
                end = wlen
                found: int | None = None
                while start < end:
                    piece = word[start:end] if start == 0 else "##" + word[start:end]
                    idx = vocab.get(piece)
                    if idx is not None:
                        found = idx
                        break
                    end -= 1
                if found is None:
                    ok = False
                    break
                if found >= special:
                    sub_ids.append(found)
                start = end
            if ok and sub_ids:
                ids.extend(sub_ids)
        return ids

    def encode(self, text: str) -> list[float]:
        dim = self.dim
        acc = [0.0] * dim
        ids = self.tokenize_ids(text)
        if not ids:
            return acc
        scales = self.scales
        weights = self.weights
        for idx in ids:
            sc = scales[idx]
            if sc == 0.0:
                continue
            base = idx * dim
            for j in range(dim):
                acc[j] += weights[base + j] * sc
        norm_sq = sum(x * x for x in acc)
        if norm_sq <= 0.0:
            return [0.0] * dim
        inv = 1.0 / math.sqrt(norm_sq)
        return [x * inv for x in acc]


class StaticVectorIndex:
    """In-memory normalized 64-d doc matrix over Catalog A tools (pure Python)."""

    def __init__(self, entries: list[CatalogEntry], embedder: PureInt8StaticEmbedder) -> None:
        self.embedder = embedder
        self.entries: dict[str, CatalogEntry] = {}
        self.qnames: list[str] = []
        self.vectors: list[list[float]] = []

        for e in entries:
            if e.classification.effective_class == "denied":
                continue
            props = (e.input_schema or {}).get("properties")
            pnames = " ".join(str(k) for k in props.keys()) if isinstance(props, dict) else ""
            # Field-balanced tool text (repeats name & server lightly so verbose descriptions don't drown identity)
            doc_text = f"{e.server} {e.name} {e.name} {e.title or ''} {(e.description or '')[:360]} {pnames}"
            vec = embedder.encode(doc_text)
            self.entries[e.qualified_name] = e
            self.qnames.append(e.qualified_name)
            self.vectors.append(vec)

    def score_all(self, query: str) -> dict[str, float]:
        qv = self.embedder.encode(query)
        if not any(qv):
            return {}
        mul = operator.mul
        out: dict[str, float] = {}
        for qn, dv in zip(self.qnames, self.vectors):
            out[qn] = sum(map(mul, qv, dv))
        return out

    def search(self, query: str, *, limit: int = 8) -> list[CatalogEntry]:
        scores = self.score_all(query)
        if not scores:
            return []
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        return [self.entries[qn] for qn, _ in ranked[:limit]]


def rrf_fuse(
    lex_scores: dict[str, float],
    vec_scores: dict[str, float],
    entries_map: dict[str, CatalogEntry],
    *,
    query: str,
    rrf_k: float = 40.0,
    w_lex: float = 1.0,
    w_vec: float = 0.65,
    top_pool: int = 40,
    ro_boost: float = 1.08,
    ro_threshold: float = 0.65,
    limit: int = 8,
) -> list[CatalogEntry]:
    """Weighted Reciprocal Rank Fusion over BM25F and static-vector rankings."""
    fused: dict[str, float] = defaultdict(float)

    if lex_scores and w_lex > 0.0:
        lex_ranked = sorted(lex_scores.items(), key=lambda kv: (-kv[1], kv[0]))[:top_pool]
        for rank, (qn, _) in enumerate(lex_ranked, start=1):
            fused[qn] += w_lex / (rrf_k + rank)

    if vec_scores and w_vec > 0.0:
        vec_ranked = sorted(vec_scores.items(), key=lambda kv: (-kv[1], kv[0]))[:top_pool]
        for rank, (qn, _) in enumerate(vec_ranked, start=1):
            fused[qn] += w_vec / (rrf_k + rank)

    if not fused:
        return []

    raw_lower = set(split_ident(query))
    has_mutating = bool(raw_lower & MUTATING_VERBS)
    if not has_mutating and ro_boost > 1.0:
        top = max(fused.values())
        thr = ro_threshold * top
        for qn in list(fused):
            if entries_map[qn].classification.effective_class == "read" and fused[qn] >= thr:
                fused[qn] *= ro_boost

    ranked = sorted(fused.items(), key=lambda kv: (-kv[1], kv[0]))
    return [entries_map[qn] for qn, _ in ranked[:limit]]
