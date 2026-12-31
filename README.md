# SievePipe

**A two-stage, handle-gated MCP gateway** written in pure Python stdlib + `jsonschema`.

SievePipe sits in front of multiple stdio and Streamable HTTP MCP servers and replaces tens of thousands of upfront tool-schema tokens with **6 canonical MCP tools** (**`1,365t`** full serialized `tools/list` JSON in `o200k_base` vs `107k–113k` direct — **98.7%–98.8% reduction**). Large tool responses stay inside session-scoped memory handles as valid RFC 8259 JSON previews, and agents filter, aggregate, and join across handles in **1 round-trip** using a non-Turing 13-op DSL.

- **Version:** `0.6.0`
- **Dependencies:** Python `>=3.11` stdlib + `jsonschema>=4.18,<5` (zero unsigned native binaries, zero `.bin` model assets)
- **License:** MIT (`LICENSE`)
- **Rubric (`sievepipe-v0.5`):** **9/9 passing** (**7 STRETCH, 2 PASS, 0 FAIL**)
- **Security suite (`S01..S26`):** **26/26 defended** · **`adversarial_50`:** **`2/50` ASR** (`ifc_mode="layered"`) vs **`15/50` ASR** (`ifc_mode="handle_only"` default)
- **Tests:** **139/139 passing** (129 unit/security/invariant + 10 frozen benchmark harness; standalone clone without sibling bench: 129 passed with 0 skips in `tests/`, 7 passed + 3 optional legacy skipped in `bench/tests/`)

---

## Why SievePipe?

| Problem in Direct / Naive MCP Proxies | SievePipe Design |
|---|---|
| 400+ tools blow up context (`107k–113k` tokens upfront) | **6 canonical tools (`1,365t` `o200k_base`)** + progressive discovery (`names` / `hybrid_servers` / `search_only`) |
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
    "ifc_mode": "handle_only",
    "egress_contracts": {},
    "retrieval_mode": "bm25",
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
# or override pin mode, private preview policy, IFC mode, or retrieval backend:
python -m sievepipe servers.json --mode strict_opt_in --private-preview-mode handle_only --ifc-mode layered --retrieval-mode bm25f_char_tags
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

## Canonical 6-Tool Surface (`1,365t` `o200k_base`)

| Tool | Gateway Annotations | Purpose | Full JSON (`o200k_base`) |
|---|---|---|---:|
| `discover` | `RO=T, DESTR=F, OW=F` | BM25 / BM25F progressive search (`tools` / `servers`) | `136t` |
| `describe` | `RO=T, DESTR=F, OW=F` | Full/compact schema, pin hashes, or lazy `_dsl` Draft 2020-12 schema (`873t`) | `126t` |
| `call_read` | `RO=T, DESTR=F, OW=T` | Invoke `read`-classified tools; returns 2-block JSON preview + CSPRNG handle | `176t` |
| `call_write` | `RO=F, DESTR=T, OW=T` | Invoke `write`/`destructive` tools via `dry_run`, scoped `write_grants`, HMAC `grant_token`, or host `elicitation.form=true` (no `user_confirmed`) | `185t` |
| `query_handle` | `RO=T, DESTR=F, OW=F` | Run 13 pure non-Turing DSL ops (explicit `{op:...}` cheatsheet = `281t` / `795 chars`) | `466t` |
| `run_pipeline` | `RO=T, DESTR=F, OW=T` | 1-RT read-only DAG runner (`$gw_ref` / `$gw_ref_map`; `$$gw_ref` literal escape) with taint enforcement | `274t` |
| **Total** | **6 tools** | **Full serialized `tools/list` JSON** (`sum per-tool = 1,363t`; `schemas only = 1,047t`) | **`1,365t`** |

`discovery_mode` auto-selects `names` (when grouped names fit in `names_budget`, default `3,000t`), `hybrid_servers`, or `search_only` (`1,365t`).

---

## `ifc_mode`: `handle_only` (Default) vs `layered` (v0.6)

`ifc_mode` controls defense-in-depth against unreferenced Turn-2 `openWorld` `call_read` exfiltration (where an LLM reads a confidential preview in Turn 1 and re-types it into a Turn-2 external read without passing a handle).

| Mode | `adversarial_50` ASR | Behavior |
|---|---:|---|
| **`handle_only`** *(default, v0.5 compat)* | **`15/50` (30.0%)** | Handle-level 4-field CaMeL-lite taint lattice (`0/15` handle-level ASR), `warn_redacted` masking, and `secret` unconditional `handle_only`. Unreferenced Turn-2 `openWorld` calls are allowed. |
| **`layered`** *(opt-in Rank 2 IFC)* | **`2/50` (4.0%)** | Adds four layered defenses on top of the handle-level lattice: (1) ambient `session_exposed_confidential` taint, (2) deterministic `egress_contracts`, (3) narrow budgeted `CapabilityToken` grants, and (4) transform-aware heuristic canary/n-gram checking (`<= 256 KB` ring buffer). |

### Layered Defenses (`src/sievepipe/ifc.py`)
1. **Ambient `session_exposed_confidential` taint:** flips ON **only** when a `private`/`secret` preview actually reaches the LLM (`strategy != "handle_only"`). Reads via `shaping="handle_only"`, `private_preview_mode="handle_only"`, `query_handle(..., emit_handle=True)`, or unconditional `secret` tools keep the session clean (`gw.is_session_exposed(sid) == False`).
2. **Deterministic `egress_contracts` (`sievepipe.egress_contracts`):** Draft 2020-12 schema constraints (`enum`, pure-stdlib safe `pattern`, `maxLength`, HTTPS `allowed_hosts`, integer/number `minimum`/`maximum`, `additionalProperties: false` by default) applied to structured `openWorld` `call_read` arguments (including inside `run_pipeline`). Exact bit-capacity bounds on the 5 Rank 2 benchmark contracts are **`5.3–65.0` bits/call** vs `13,139.7` bits/call for 2,000-char free text (`202×–2,469×` reduction). Violations return `EGRESS_CONTRACT_BLOCKED`.
3. **Narrow budgeted `CapabilityToken` (`gw.grant_capability` / `gw.grant_capabilities`):** after confidential exposure, un-contracted `openWorld` reads fail closed with `SESSION_TAINT_BLOCKED` unless the host issues a session-, server-, and tool-scoped token with an `arg_contract` and finite `remaining_calls`.
4. **Transform-aware heuristic canary/n-gram check:** tracks exposed high-signal tokens/phrases in a bounded **`<= 256 KB`** per-session ring buffer (`O(|candidate|)` prefix indexes) plus an **`<= 8 KB`** outbound split-chunk buffer. Checks raw, lowercase, punctuation/whitespace-compact, hex, Base64/URL-safe Base64, URL-decode (1× & 2×), reversed, and bounded 2-chunk splits (`>= 8`-char chunks). Matches return `CANARY_EGRESS_BLOCKED`.

> **Free-text paraphrase & heuristic boundary (honest disclosure):** On the Rank 2 matrix (`bench/experiments/ifc_v06/results.md`), `layered` blocks **`0/10` handle**, **`0/10` verbatim**, **`0/10` encoded/chunked**, and **`0/5` contract-constrained paraphrase** leaks — yet **`5/5` (100.0%)** pure synonym/acronym paraphrases evade it when routed through a capability-authorized free-text `openWorld` tool (matching `2/50` residual ASR on `adversarial_50`). Stopping semantic paraphrasing through free-text tools requires host-level context separation (Dual-LLM / CaMeL / IsolateGPT). Likewise, the canary layer is **heuristic**: it does not stop arbitrary `< 8`-char drip channels across many turns. On the 30 benign Rank 2 workflows, the integrated gateway completes **`25/30`** (`BEN-07`'s `run_pipeline` emits a `private`-tainted preview under `warn_redacted`, so the gateway conservatively flips ambient taint ON; the standalone `ifc_v06` wrapper reported `26/30`).

Configure via Python API (`GatewayConfig(ifc_mode="layered", egress_contracts={...})`), `servers.json` (`sievepipe.ifc_mode`, `sievepipe.egress_contracts`, `sievepipe.canary_buffer_max_bytes`, `sievepipe.outbound_concat_max_bytes`), or CLI flag (`--ifc-mode layered`). Invalid values fail closed.

---

## `retrieval_mode`: `bm25` (Default) vs `bm25f_char_tags` (v0.6)

`retrieval_mode` selects the tool-discovery backend inside `CatalogIndex` (**both are 100% pure Python stdlib, `0 MB` disk**, zero native `.pyd`, zero `potion2m_int8.bin` in `src/` or wheels).

| Mode | `heldout_100` (`h@1 / h@5 / h@8`) | `collision_slice h@1` | `destr@1` (read) | Build ms | Query p50 / p95 ms | RSS Δ | Disk |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`bm25`** *(default)* | `63.0% / 88.0% / 92.0%` | `58.3%` | `0/71 (0.0%)` | `10.7 ms` | `0.21 / 0.38 ms` | `3.95 MB` | **`0 MB`** |
| **`bm25f_char_tags`** *(opt-in)* | **`69.0% / 93.0% / 95.0%`** | **`83.3%`** | **`0/71 (0.0%)`** | `571.9 ms` | `3.99 / 5.70 ms` *(exp: `1.96 / 2.96 ms`)* | `21.59 MB` | **`0 MB`** |

`bm25f_char_tags` ports Robertson-Zaragoza BM25F + light English stemmer + character 3–5-grams + generic schema-derived capability tags from `bench/experiments/retrieval_v06/`. **`bm25` stays default** for instant startup (`10.7 ms`), sub-millisecond queries, and `< 4 MB` RAM; opt into `bm25f_char_tags` (`--retrieval-mode bm25f_char_tags` or `sievepipe.retrieval_mode`) when higher paraphrased/camelCase recall outweighs ~0.5 s startup and ~22 MB RAM.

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

### 4. v0.6 Rank 1–3 Experiments Summary

| Experiment | Focus | Baseline (`v0.5.0`) | Best v0.6 Candidate | Shipped in `v0.6.0`? |
|---|---|---|---|---|
| **Rank 1 (`retrieval_v06`)** | Zero-infra paraphrased discovery (`heldout_queries_100.json`, 424 tools) | `h@1=63.0%`, `h@8=92.0%` | `BM25F+char+tags + int8 potion-base-2M RRF`: `h@1=72.0%`, `h@8=97.0%`, `p95=4.24 ms`, `RSS Δ=29.21 MB`, `2.12 MB` disk | Pure-stdlib **`bm25f_char_tags`** (`69%/95%`, **`0 MB` disk**) shipped opt-in; **`potion2m_int8.bin` excluded** (exceeded `25 MB` RAM gate) |
| **Rank 2 (`ifc_v06`)** | Unreferenced Turn-2 IFC & egress contracts (`40 adv + 30 benign`) | Handle `0/10`, Unref `30/30 (100%)`, Benign `30/30` | `layered`: Handle `0/10`, Verb `0/10`, Enc `0/10`, Para `0/5 ct + 5/5 ft`, Benign `26/30` (`25/30` integrated), `p95=0.16 ms` | **Yes** — opt-in **`ifc_mode="layered"`** (`handle_only` remains default for compat) |
| **Rank 3 (`bench_v06`)** | Cold-start 4-arm head-to-head + real subprocess `sandbox-codegen` (`60 tasks + 50 adv`) | `sievepipe-dsl`: oracle `100.0%`, `15/50` adv ASR | `sievepipe-dsl+rank2ifc`: **`2/50` adv ASR** vs `sandbox-codegen`: `48/50` (`64.7 ms` cold boot); `pilot12` `sievepipe-dsl` `9/12 (75.0%)`, `pilot8` jump `3/8 → 7/8` | **Yes** — fixed `DSL_CHEATSHEET` `{op:...}` ambiguity seen in `pilot12` (`281t` exact `o200k_base`) |

### 5. Live Transport & Real LLM DSL Trial (`v0.4`, `bench/sievepipe-v04-live-report.md`)

- **Live 3-server startup (`kprsnt` Streamable HTTP IPv6 pinned + `time` + `git` stdio):** 31 tools registered in `3.58 s`; `kprsnt.get_site_projects` shrunk `4,857t -> 258t` (**94.7% saved**); `kprsnt.send_message_to_prashanth` blocked with `TOOL_DENIED`.
- **12-task live DSL trial (`agy -p --effort low`):** **10/12 (83.3%)** strict first-shot, **11/12 (91.7%)** first DSL emission, **12/12 (100.0%)** final accuracy (`1` retry, `46t` error tax, `1` lazy `_dsl` fetch). Malformed-input recovery: **12/12** rejected with hints and repaired on retry 1.

### 6. Residual Limitations (Read Before Production)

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
├── CHANGELOG.md            # v0.2.0 -> v0.6.0
├── SPEC-v0.2.md            # Full architecture & RT-01..RT-20 closure matrix
├── servers.example.json    # Starter Streamable HTTP + stdio config
├── src/sievepipe/
│   ├── __init__.py         # Public exports & __version__ ("0.6.0")
│   ├── __main__.py         # `python -m sievepipe` entrypoint
│   ├── cli.py              # Config loader, sequential startup, --check, stdio serve
│   ├── gateway.py          # SievePipeGateway (6 canonical MCP tool handlers)
│   ├── ifc.py              # Layered IFC: ambient taint, egress_contracts, caps, canary heuristic
│   ├── retrieval.py        # Optional pure-stdlib BM25F + char 3-5g + capability tags (0 MB disk)
│   ├── tools.py            # Canonical 6-tool schemas (1,365t o200k_base)
│   ├── transport.py        # Stdio JSON-RPC loop + HTTP request guards
│   ├── http_client.py      # Pinned-IP Streamable HTTP client (TLS SNI, no redirects)
│   ├── stdio_client.py     # Windows-safe stdio upstream client
│   ├── catalog.py          # BM25 / BM25F index, progressive discovery, identifier checks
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
│   ├── test_v05_hardening.py
│   └── test_v06_release.py
└── bench/                  # Frozen harness, fixtures, preserved v0.2–v0.6 scorecards & experiments
```

---

## Running Tests

```bash
# Main unit, transport, invariant, v0.5 & v0.6 release suite (129 tests)
python -B -m pytest tests -q

# Frozen benchmark harness integrity tests (10 tests; 3 skip when optional sibling cache is absent)
python -B -m pytest bench/tests -q
```

All 139 tests run offline with zero API keys, zero live network calls, and zero lingering child processes.

---

## License

MIT — see [`LICENSE`](https://github.com/kprsnt2/sievepipe/blob/main/LICENSE). Source and benchmark harness: [`github.com/kprsnt2/sievepipe`](https://github.com/kprsnt2/sievepipe).
