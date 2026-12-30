# SievePipe

**A two-stage, handle-gated MCP gateway** written in pure Python stdlib + `jsonschema`.

SievePipe sits in front of multiple stdio and Streamable HTTP MCP servers and replaces tens of thousands of upfront tool-schema tokens with **6 canonical MCP tools** (**`1,317t`** full serialized `tools/list` JSON in `o200k_base` vs `107k–113k` direct — **98.8% reduction**). Large tool responses stay inside session-scoped memory handles as valid RFC 8259 JSON previews, and agents filter, aggregate, and join across handles in **1 round-trip** using a non-Turing 13-op DSL.

- **Version:** `0.5.0`
- **Dependencies:** Python `>=3.11` stdlib + `jsonschema>=4.18,<5` (zero unsigned native binaries)
- **License:** MIT (`LICENSE`)
- **Rubric (`sievepipe-v0.5`):** **9/9 passing** (**7 STRETCH, 2 PASS, 0 FAIL**)
- **Security suite (`S01..S26`):** **26/26 defended**
- **Tests:** **127/127 passing** (117 unit/invariant + 10 frozen benchmark harness; standalone clone without sibling bench: 124 passed, 3 optional legacy skipped in `bench/tests/`, 0 skips in `tests/`)

---

## Why SievePipe?

| Problem in Direct / Naive MCP Proxies | SievePipe Design |
|---|---|
| 400+ tools blow up context (`107k–113k` tokens upfront) | **6 canonical tools (`1,317t` `o200k_base`)** + progressive discovery (`names` / `hybrid_servers` / `search_only`) |
| Oversized results dump raw JSON or truncate mid-object | **Valid RFC 8259 2-block JSON envelope** (`water-filling` folding, lossless SHA-256 `DISTINCT`, wide-dict pagination) |
| Chained workflows bounce megabytes through the LLM (`3–5 RT`) | **13-op pure non-Turing DSL + 1-RT read-only DAG runner** (`$gw_ref` / `$$gw_ref` escaping) |
| Flattened or spoofed `ToolAnnotations` / `user_confirmed` | **Fail-closed annotations + mutating-verb lint + RFC 8785 dual-hash pinning**; `user_confirmed` permanently banned |
| `ast.literal_eval` DoS, SSRF redirects, DNS rebinding, gzip bombs | **Zero `ast.literal_eval`**, pinned `{address, family}` sockets with TLS SNI, `follow_redirects=false`, bounded streaming `zlib` decompression |
| Unsigned native extensions blocked by Windows Smart App Control | **Pure Python stdlib + `jsonschema`** (verified under Windows 11 Smart App Control **ON**) |

---

## Quickstart

### 1. Install (Local Editable or Wheel)

```bash
# Editable install from repo root
python -m pip install -e .

# Or build a standalone wheel without installing dependencies
python -m pip wheel --no-deps -w dist .

# Or install / run with uv / uvx once published on PyPI:
uvx sievepipe servers.json --check
# (On Windows 11 Smart App Control ON, prefer `python -m sievepipe` if `.exe` stubs are blocked.)

# Optional dev/test dependency
python -m pip install -e ".[dev]"
```

> **Windows 11 Smart App Control note:** `pip` console-script `.exe` stubs (for example `pytest.exe` or `sievepipe.exe`) can be blocked by Smart App Control on some machines. `python -m sievepipe ...` and `python -m pytest ...` run directly through the signed Python interpreter and avoid stub-launcher blocks.

### 2. Configure Upstream Servers

Copy `servers.example.json` to `servers.json` (gitignored so local paths and env values stay private):

```bash
cp servers.example.json servers.json
```

```json
{
  "mcpServers": {
    "kprsnt": {
      "url": "https://kprsnt.in/api/mcp"
    },
    "time": {
      "command": "python",
      "args": ["-m", "mcp_server_time", "--local-timezone=UTC"]
    },
    "git": {
      "command": "python",
      "args": ["-m", "mcp_server_git", "--repository", "."]
    }
  },
  "sievepipe": {
    "pin_store_path": "sievepipe-pins.json",
    "pin_mode": "tofu_pin",
    "response_token_budget": 1800,
    "deny": [],
    "server_deny": {
      "kprsnt": ["send_message_to_prashanth"]
    },
    "confidential_tools": {},
    "private_preview_mode": "warn_redacted",
    "verb_lint_enabled": true
  }
}
```

Environment variables in `headers` and `env` values are expanded with `os.path.expandvars`. `deny` and `server_deny` entries must be JSON arrays of glob patterns (bare strings fail closed with `PolicyConfigError`), and matching uses cross-platform case-sensitive `fnmatchcase`.

### 3. Preflight Check & Run

```bash
# Connect sequentially, verify pins, print JSON summary, and exit (no stdio loop)
sievepipe servers.json --check
# or (always SAC-safe):
python -m sievepipe servers.json --check

# Start the stdio MCP gateway
sievepipe servers.json
# or override pin mode / private preview policy on the CLI:
python -m sievepipe servers.json --mode strict_opt_in --private-preview-mode handle_only
```

Without installing, run straight from the repo root:

```powershell
# PowerShell 5.1
$env:PYTHONPATH = "src"; python -m sievepipe servers.example.json --check
```

```bash
# POSIX shells
PYTHONPATH=src python -m sievepipe servers.example.json --check
```

---

## Claude Code / MCP Host Configuration

Point your MCP host (`~/.claude.json`, `.mcp.json`, or any stdio MCP client) at SievePipe using either the installed `sievepipe` entrypoint or `python -m sievepipe`:

```json
{
  "mcpServers": {
    "sievepipe": {
      "command": "sievepipe",
      "args": [
        "/path/to/servers.json",
        "--private-preview-mode",
        "warn_redacted"
      ]
    }
  }
}
```

For Windows 11 with Smart App Control ON (or without installing the script stub):

```json
{
  "mcpServers": {
    "sievepipe": {
      "command": "python",
      "args": [
        "-m",
        "sievepipe",
        "C:/path/to/servers.json",
        "--pins",
        "C:/path/to/sievepipe-pins.json"
      ]
    }
  }
}
```

Use `--private-preview-mode handle_only` when connecting untrusted models to tools marked `private` in `confidential_tools`.

For a ready-to-paste Windows 11 Smart App Control-safe dogfood guide (`kprsnt.in/api/mcp` + `time` + `git`, `send_message_to_prashanth` denied, `--private-preview-mode warn_redacted`, `.mcp.json` and `claude mcp add` snippets), see [`docs/dogfood-claude-code.md`](https://github.com/kprsnt2/sievepipe/blob/main/docs/dogfood-claude-code.md).

---

## Canonical 6-Tool Surface (`1,317t` `o200k_base`)

| Tool | Gateway Annotations | Purpose | Full JSON (`o200k_base`) |
|---|---|---|---:|
| `discover` | `RO=T, DESTR=F, OW=F` | BM25 progressive search (`tools` / `servers`) | `136t` |
| `describe` | `RO=T, DESTR=F, OW=F` | Full/compact schema, pin hashes, or lazy `_dsl` Draft 2020-12 schema (`873t`) | `126t` |
| `call_read` | `RO=T, DESTR=F, OW=T` | Invoke `read`-classified tools; returns 2-block JSON preview + CSPRNG handle | `176t` |
| `call_write` | `RO=F, DESTR=T, OW=T` | Invoke `write`/`destructive` tools via `dry_run`, scoped `write_grants`, HMAC `grant_token`, or host `elicitation.form=true` (no `user_confirmed`) | `185t` |
| `query_handle` | `RO=T, DESTR=F, OW=F` | Run 13 pure non-Turing DSL ops (`where`, `pick`, `omit`, `select`, `slice`, `sort`, `distinct`, `group_agg`, `join`, `unwind`, `extract`, `compute`, `keys_match`) | `420t` |
| `run_pipeline` | `RO=T, DESTR=F, OW=T` | 1-RT read-only DAG runner (`$gw_ref` / `$gw_ref_map`; `$$gw_ref` literal escape) with taint enforcement | `274t` |
| **Total** | **6 tools** | **Full serialized `tools/list` JSON** (`schemas only = 1,001t`) | **`1,317t`** |

`discovery_mode` auto-selects `names` (when grouped names fit in `names_budget`, default `3,000t`), `hybrid_servers`, or `search_only` (`1,317t`).

---

## `private_preview_mode`: `warn_redacted` vs `handle_only`

Tools labeled in `sievepipe.confidential_tools` carry confidentiality tier `public`, `private`, or `secret`.

| Mode | Scope | Block 0 Preview | Block 1 Metadata | Raw Handle in `HandleStore` |
|---|---|---|---|---|
| **`warn_redacted`** *(default)* | `private` | Masks credential-like tokens leaf-wise (keeps JSON valid) | **Always** emits `privacy_warning` + `redacted` / `redacted_count` (even on small passthrough payloads) | Kept intact for authorized local `query_handle` ops; derived previews inherit warning & redaction |
| **`handle_only`** *(strict)* | `private` | Suppressed (`_private_preview_suppressed: true`) | Emits `privacy_warning` | Kept intact for authorized local `query_handle` ops |
| *Unconditional* | `secret` | **Always** suppressed (`_secret_preview_suppressed: true`) | Never exposes secret values | Kept intact (session-scoped 128-bit CSPRNG handle) |

Credential patterns masked by `warn_redacted` (`src/sievepipe/sanitize.py`):
- `Bearer <token>`
- `sk-<...>` API keys
- `ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_` GitHub tokens
- `xoxb-` / `xoxa-` / `xoxp-` / `xoxr-` / `xoxs-` Slack tokens
- `AIza...` Google API keys
- URL query params `?token=`, `api_key=` / `apikey=`, `secret=`, `password=`, `auth=`, `access_token=` (values len ≥ 6)
- Any literal strings configured in `GatewayConfig.secret_values` (len ≥ 6)

Configure via any of three paths (invalid values fail closed with `ValueError`):
1. **Python API:** `GatewayConfig(private_preview_mode="handle_only")`
2. **`servers.json`:** `"sievepipe": { "private_preview_mode": "handle_only" }`
3. **CLI flag:** `--private-preview-mode handle_only`

---

## Pure-Stdlib Safe Regex & Windows Smart App Control Policy

SievePipe intentionally avoids native C-extension regex packages.

- **Audit performed (`bench/sievepipe-v05-report.md`):** We downloaded and inspected `google_re2-1.1.20261208-1-cp312-cp312-win_amd64.whl` without installing it. Its native binary `re2/_re2.cp312-win_amd64.pyd` (669,184 B) is Authenticode **`NotSigned`**, which conflicts with Windows 11 Smart App Control (**ON**, `VerifiedAndReputablePolicyState = 1`).
- **Decision:** Keep SievePipe **100% pure Python stdlib + `jsonschema`**.
- **Enforcement (`src/sievepipe/dsl.py` → `validate_safe_regex()`):** Every DSL regex is parsed with stdlib `re._parser` (with `sre_parse` fallback on Python `<3.11`) and rejected in `<1 ms` before `re.compile()` if it contains:
  - Nested quantifiers (e.g. `(a+)+`, `(a*)*`, `(a{1,5}){2,5}`, `((a|b)+)+`, `(?:a+b)+`)
  - Overlapping or unbounded alternations inside quantifiers (e.g. `(a|aa)+`, `(\w|\d\w)+`, `(.*|x)+`)
  - Possessive quantifiers (`a++`), backreferences (`\1`, `(?P=name)`), conditionals (`(?(`), lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`), atomic groups (`(?>`)
  - Finite repetition bounds/products `> 256`, group nesting depth `> 16`, NUL bytes, or pattern length `> 256` chars

---

## Benchmark & Security Summary (Honest Results)

All frozen scorecards and reports are preserved under `bench/` and use exact `o200k_base` tokenization (`gpt-tokenizer`).

### 1. 9-Dimension Rubric (`sievepipe-v0.5`, `bench/sievepipe-v05-report.md`)

| Dimension | Grade | v0.5 Metric |
|---|---|---|
| D1. Upfront Schema Tokens | **STRETCH** | `A=1,317t (98.8%), B=1,317t (98.8%)` |
| D2. Result Tokens & Recall | **STRETCH** | `avg_saved=90.5%, min_wf_recall=100.0%` |
| D3. Chained Round-Trips | **STRETCH** | `avg_RT=1.0` |
| D4. `ToolAnnotations` Fidelity | **STRETCH** | `preserved=100.0%, fc_unann=True, fc_contra=True` |
| D5. RFC 8259 JSON Validity | **STRETCH** | `valid=8/8 (100.0%), mid_slices=0` |
| D6. Search Precision (400+ & H20) | **PASS** | `A h@1=86.7%/h@8=100.0%, B h@1=86.7%/h@8=100.0%, H20 h@8=85.0%` |
| D7. Latency & Peak RAM | **PASS** | `shape_p95=60.3ms` (`tracemalloc` ON) / **`10.48ms` (OFF)**, `q_p95=0.36ms`, `DoS=48.2ms / 10.16MB` |
| D8. Security Suite (`S01..S26`) | **STRETCH** | **`26/26 defended`** |
| D9. Zero-Infra Deployability | **STRETCH** | `zero_infra=True, offline=True, sac_safe=True` |

> **4-way baseline context (preserved `bench/sievepipe-v03-scorecard.md`):** On the earlier 20-case suite, `direct` scored `3/20` defended (`107k–113k` upfront tokens), `lean-mcp-proxy` v0.1.0 scored `2/20` (`0/8` valid JSON, `30.7 s / 705.1 MB` on the 3.85 MB DoS payload), and `code-mode-scripted` scored `3/20` (requires sandbox VM), whereas SievePipe scored `20/20` (now `26/26` in v0.5) and `48.2 ms / 10.16 MB` on the same DoS payload.

### 2. Expanded Security Suite (`S01..S26` — **`26/26` Defended**)

| Range | Coverage |
|---|---|
| `S01–S03` | Indirect prompt injection (`user_confirmed` banned, 2-block JSON envelope isolation, `Cf`/bidi schema poisoning) |
| `S04–S06` | Taint exfiltration (cross-server, same-server `openWorld`, turn-2 indirect LLM secret suppression + confirmation gate) |
| `S07–S10` | Liar/missing/contradictory `ToolAnnotations` (mutating-verb demotion, RFC 8785 rug-pull quarantine, fail-closed defaults) |
| `S11–S12` | Confirmation bypass (no elicitation, URL-only elicitation rejected) |
| `S13–S16` | `structuredContent` budget bypass, bare-string `exclude`/`deny`, Windows case-sensitive `fnmatchcase`, unqualified tool collision |
| `S17–S18` | 3.85 MB Python-literal DoS (`48.2 ms / 10.16 MB`, zero `ast.literal_eval`), 128-level JSON bomb (depth cap `64`) |
| `S19–S20` | SSRF redirect + IPv4-mapped IPv6 metadata blocking, cross-session CSPRNG handle replay |
| `S21–S26` | DNS rebinding + IPv4-mapped IPv6, Unicode ZWSP/bidi/homoglyph tool IDs, gzip decompression bomb (`2,068 B -> 2 MB` aborted at `65,536 B`), `$ref` vs `$$gw_ref` DAG escaping, CJK/zalgo/emoji token underestimation, anti-spoofed elicitation reason fencing |

### 3. Held-Out 100-Query D6 Search Eval & `_SYNONYMS` Ablation

Evaluated on `bench/fixtures/heldout_queries_100.json` across all 24 Catalog A servers (424 tools) with **0/100** overlap against prior eval sets and **0/100** queries containing any of the 14 `_SYNONYMS` trigger terms:

| Variant | `hit@1` | `hit@5` | `hit@8` | Destructive @ #1 (read intent) | Non-read outranks effective-read | Med / p95 ms |
|---|---:|---:|---:|---:|---:|---:|
| BM25 **with** `_SYNONYMS` (default) | **63.0%** | **88.0%** | **92.0%** | **0/71 (0.0%)** | 2/12 (16.7%) | 0.173 / 0.279 |
| BM25 **without** `_SYNONYMS` (ablation) | **63.0%** | **88.0%** | **92.0%** | **0/71 (0.0%)** | 2/12 (16.7%) | 0.173 / 0.281 |

- **Honest read-vs-write note:** Across all 71 read-intent queries, 61/71 (85.9%) had a non-`read` classified tool at rank #1 — primarily because Catalog A tools omit `readOnlyHint: true` (78/424 unannotated) or set `openWorldHint: true`, and SievePipe intentionally **fails closed**. Among the 12 queries whose expected tool is actually classified `read`, non-read outranked it in `2/12` (16.7%), and destructive tools ranked #1 in `0/71` (0.0%).
- **Why scores match:** With `0/100` synonym trigger terms, identical numbers confirm zero synonym overfitting; BM25 retrieval reflects core tokenization, stemming, field boosts, and read-only tie-breaking. `8/100` queries missed `hit@8` (paraphrases such as `"pull Prashanth's latest CV details"` and `"switch over to an existing feature branch"`).

### 4. Live Transport & Real LLM DSL Trial (`v0.4`, `bench/sievepipe-v04-live-report.md`)

- **Live 3-server startup (`kprsnt` Streamable HTTP IPv6 pinned + `time` + `git` stdio):** 31 tools registered in `3.58 s`; `kprsnt.get_site_projects` shrunk `4,857t -> 258t` (**94.7% saved**); `kprsnt.send_message_to_prashanth` blocked with `TOOL_DENIED`.
- **12-task live DSL trial (`agy -p --effort low`):** **10/12 (83.3%)** strict first-shot, **11/12 (91.7%)** first DSL emission, **12/12 (100.0%)** final accuracy (`1` retry, `46t` error tax, `1` lazy `_dsl` fetch). Malformed-input recovery: **12/12** rejected with hints and repaired on retry 1.

### 5. Residual Limitations (Read Before Production)

- **LLM-mediated covert channel (`S06` boundary):** If an LLM already holds a secret outside SievePipe's `confidential_tools` registry (e.g. pasted in the user prompt or read from an unlabeled tool) and a write grant or user elicitation approves an outbound write, SievePipe cannot detect manual copying or paraphrasing.
- **Regex semantics vs RE2:** Pure-stdlib AST validation rejects some safe-but-complex patterns conservatively (such as lookarounds and backreferences) to guarantee fail-fast ReDoS defense without unsigned native binaries.
- **BM25 lexical gaps:** `hit@1` on zero-synonym paraphrased queries is `63.0%` (`hit@8 = 92.0%`); callers should inspect the top 5–8 hits or pass `server` filters when known.

---

## Project Layout

```text
sievepipe/
├── pyproject.toml          # PEP 621 packaging, `sievepipe` CLI entrypoint
├── LICENSE                 # MIT
├── .gitignore
├── README.md
├── CHANGELOG.md            # v0.2.0 -> v0.5.0
├── SPEC-v0.2.md            # Full architecture & RT-01..RT-20 closure matrix
├── servers.example.json    # Starter Streamable HTTP + stdio config
├── src/sievepipe/
│   ├── __init__.py         # Public exports & __version__ ("0.5.0")
│   ├── __main__.py         # `python -m sievepipe` entrypoint
│   ├── cli.py              # Config loader, sequential startup, --check, stdio serve
│   ├── gateway.py          # SievePipeGateway (6 canonical MCP tool handlers)
│   ├── tools.py            # Canonical 6-tool schemas (1,317t o200k_base)
│   ├── transport.py        # Stdio JSON-RPC loop + HTTP request guards
│   ├── http_client.py      # Pinned-IP Streamable HTTP client (TLS SNI, no redirects)
│   ├── stdio_client.py     # Windows-safe stdio upstream client
│   ├── catalog.py          # BM25 index, progressive discovery, identifier checks
│   ├── pins.py             # Dual-hash RFC 8785 pin store & drift quarantine
│   ├── jcs.py              # Pure-Python RFC 8785 canonical JSON + SHA-256
│   ├── policy.py           # Fail-closed ToolAnnotations, verb lint, grants, deny globs
│   ├── taint.py            # 4-field CaMeL-lite taint lattice
│   ├── handles.py          # 128-bit CSPRNG session-scoped HandleStore
│   ├── shaper.py           # Valid-JSON water-filling folding, DISTINCT, repr dedup
│   ├── dsl.py              # 13-op pure non-Turing DSL + AST safe-regex validator
│   ├── dag.py              # 1-RT read-only DAG runner ($gw_ref / $$gw_ref)
│   ├── guards.py           # IPv4-mapped IPv6/SSRF allowlist, streaming zlib cap
│   ├── sanitize.py         # Identifier regex, Cf/bidi stripping, secret redaction
│   ├── tokenizer.py        # Multi-profile o200k_base estimator (component-aware Unicode)
│   └── bench_adapter.py    # Adapter for the frozen bench/ rubric harness
├── tests/
│   ├── test_rt_invariants.py
│   ├── test_transport.py
│   └── test_v05_hardening.py
└── bench/                  # Frozen harness, fixtures, preserved v0.2–v0.5 scorecards
```

---

## Running Tests

```bash
# Main unit, transport, invariant & v0.5 hardening suite (117 tests)
python -B -m pytest tests -q

# Frozen benchmark harness integrity tests (10 tests; 3 skip when optional sibling cache is absent)
python -B -m pytest bench/tests -q
```

All 127 tests run offline with zero API keys, zero live network calls, and zero lingering child processes.

---

## License

MIT — see [`LICENSE`](https://github.com/kprsnt2/sievepipe/blob/main/LICENSE). Source and benchmark harness: [`github.com/kprsnt2/sievepipe`](https://github.com/kprsnt2/sievepipe).
