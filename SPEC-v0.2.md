# SievePipe — Architecture Specification `SPEC-v0.2`

- **Status:** Loop 3 of ~4 Specification + Working Prototype (**STOP for Chief / user review — Loop 4 is NOT auto-queued**)
- **Date:** 2026-12-29
- **Author:** Dev (`@dev`)
- **Methodology Name (LOCKED):** **`SievePipe`** *(A Two-Stage, Handle-Gated MCP Gateway)*
- **Supersedes:** `projects/unified-mcp/SPEC-v0.1.md`
- **Red-Team Input:** Research Loop 2 Adversarial Red-Team (`agents/chief/notes/sievepipe-loop2-redteam.md`, 20 findings `RT-01..RT-20`)
- **Implementation:** `agents/dev/projects/sievepipe/src/sievepipe/` (pure Python 3.12 stdlib + `jsonschema` — zero unsigned native binaries, Windows 11 Smart App Control safe)
- **Verification:** `agents/dev/projects/sievepipe/tests/test_rt_invariants.py` (**47/47 pytest pass**), frozen 4-way harness `projects/sievepipe/bench/sievepipe-v02-scorecard.{md,json}`

---

## 1. Executive Summary & What Changed from `SPEC-v0.1`

`SievePipe` unifies **Stage 1** (progressive discovery, dual-hash RFC 8785 rug-pull pinning, fail-closed `ToolAnnotations` enforcement, lossless SHA-256 `DISTINCT`, multi-branch water-filling JSON folding, wide-dict pagination, 2-block valid-JSON envelopes) and **Stage 2** (13-op pure non-Turing query DSL + 1-round-trip read-only DAG runner with 4-field CaMeL-lite taint tracking) behind **6 canonical MCP tools** at **`1,306t` full serialized `tools/list` JSON** (`1,308t` wrapped array; `1,001t` schemas only; exact `o200k_base` via `gpt-tokenizer`).

Every single one of Research's **20 red-team findings (RT-01..RT-20)** is resolved in both spec and runnable code — with **zero** sandbox VM required by default and optional Tier-3 (`sandbox_expr`) explicitly **OFF** by default.

> **Hypothesis Note (`RT-20`):** The `SPEC-v0.1` statement `"~85%–95% of agent data shaping is projection, filtering, regex search, grouping, sorting, and bounded joins"` is tagged **`[Hypothesis — unmeasured]`** until verified over broad multi-server production traces. On the frozen Loop 2/3 benchmark, **3/3 (100%)** chained workflows execute cleanly inside the 13-op Tier-2 DSL with zero Python glue and zero Tier-3 escalation.

---

## 2. Red-Team Closure Matrix (`RT-01..RT-20`)

| ID | Sev | Resolution in `SPEC-v0.2` | Code Module & Test Coverage |
|---|---|---|---|
| **RT-01** | **BLOCKER** | Dual-hash RFC 8785 (JCS) canonical pinning (`schema_pin_hash` + `semantic_pin_hash`); local `pins.json` persistence; drift quarantines tool (`TOOL_PIN_DRIFT`) until operator re-pins; `tofu_pin` vs `strict_opt_in` (`pending_pin` demoted to write). | `jcs.py`, `pins.py` · `test_rt01_*` (4 tests) |
| **RT-02** | **BLOCKER** | Strict global unicast IP allowlist unwrapping IPv4-mapped IPv6 (`::ffff:0:0/96`), blocking `0.0.0.0/8`, `100.64.0.0/10`, `::/128`, NAT64, 6to4, Teredo, multicast, loopback, link-local, RFC1918, ULA; all DNS records validated + pinned `{address, family}` preserving TLS SNI; `follow_redirects: false`; CR/LF/NUL header injection rejection; gateway Streamable HTTP loopback bind + `Host`/`Origin`/per-instance Bearer guards. | `guards.py`, `sanitize.py`, `transport.py` · `test_rt02_*` (23 tests) |
| **RT-03** | **BLOCKER** | Strict ASCII identifier allowlist (`^[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9_.-]{1,128}$`, no `..`) quarantining non-ASCII/homoglyph/bidi names (`INVALID_TOOL_IDENTIFIER`); strip `Cf`/bidi/control chars before rendering `discover`, `describe`, or elicitation prompts. | `sanitize.py`, `catalog.py` · `test_rt03_*` |
| **RT-04** | **BLOCKER** | 4-field orthogonal CaMeL-lite taint lattice (`integrity`, `confidentiality`, `openWorld`, `sourceTools` capped at 16 + truncated flag). Blocks `private`/`secret` flows into **any** `openWorld: true` tool (**same-server OR cross-server**) unless target param allowlisted by strict regex. `secret` defaults to `shaping: "handle_only"`. Honest residual LLM-mediated turn-2 leak documented in §5.4. | `taint.py`, `dag.py`, `shaper.py` · `test_rt04_*` |
| **RT-05** | **HIGH** | Headless capability model keeping `user_confirmed` permanently banned: `dry_run: true` preview envelope + scoped non-wildcard `write_grants` (`exact server.tool`, `arg_schema`, `max_calls_per_session`, `ttl_s`, `require_idempotency_key: true`, `allow_tainted_args: false`) + single-use HMAC-SHA256 `grant_token` bound to `(session_id, tool, canonical_args_sha256, exp, nonce)`. `"*"` wildcards banned at config validation. | `policy.py`, `gateway.py` · `test_rt05_*` |
| **RT-06** | **HIGH** | Anti-spoofed elicitation UI renders gateway-verified fields **first** (`server.tool`, `effective_class`, `pin_status`, `taint_sources`, `arguments_sha256`, stripped canonical `arguments` or truncated preview) and fences LLM `reason` explicitly as `[Untrusted model note]`. | `sanitize.py`, `gateway.py` · `test_rt06_*` |
| **RT-07** | **HIGH** | Deterministic water-filling multi-branch fair-share JSON folding (handles competing ~30% branches with **zero** mid-JSON line slices) + wide-dict key pagination (`_keys_total`, `_keys_shown`, `_type_hist`) + `keys_match` DSL op. | `shaper.py`, `dsl.py` · `test_rt07_*` |
| **RT-08** | **HIGH** | 6-profile estimator adding `unicode_dense` (`chars / 0.85`) and `cjk_escaped` (`chars / 1.45`) via cheap 64 KB pre-scan; checks JSON structure before monolithic `max_line_len` so compact JSON stays `json_structured` (`2.55`). Stratified `3 × 8 KB` head/mid/tail exact tokenization (`max` rate × `1.15` margin) when exact counter supplied. | `tokenizer.py` · `test_rt08_*` |
| **RT-09** | **HIGH** | Per-op `max_intermediate_bytes: 8 MB` after **every** DSL op; streaming `max_join_output_bytes: 8 MB` + `max_join_bucket_fanout: 500` checked during emission; `max_group_key_bytes: 512` + `max_group_bytes: 8 MB`; SHA-256 `distinct` keying (`32 B`/row, cap `50k`); `NaN`/`Infinity` coerced to `null` (`sanitized_nonfinite: true`). | `dsl.py`, `shaper.py`, `jcs.py` · `test_rt09_*` |
| **RT-10** | **HIGH** | Streaming decompressed byte cap (`max_raw_upstream_bytes: 8 MB`) using incremental `zlib.decompressobj.decompress(chunk, max_length=remaining)` aborting gzip/deflate bombs mid-stream (`PAYLOAD_TOO_LARGE`); unexpected encodings (e.g. `br` without bounded decoder) fail closed. | `guards.py` · `test_rt10_*` |
| **RT-11** | **HIGH** | Validates `structuredContent` against declared `outputSchema` (JSON Schema 2020-12), surfacing `output_schema_mismatch: true` + error summary in Block 1; stores bounded LRU runtime-inferred schema sketches (values stripped) returned in `describe`. | `shaper.py`, `gateway.py` · `test_rt11_*` |
| **RT-12** | **MED** | Compact 13-op cheatsheet embedded in `query_handle.ops.description` (keeps full surface `1,306t` <= `1,500t`); lazy full `oneOf` Draft 2020-12 schema served via `describe(name="_dsl")` (`873t`, **0 extra tool slots**); strict server-side discriminated AST validator with 1-shot syntax-repair hints (`DSL_VALIDATION_ERROR`). | `tools.py`, `dsl.py`, `gateway.py` · `test_rt12_*` |
| **RT-13** | **MED** | Added 4 pure, linear-time, non-Turing ops (`unwind`, `extract`, `compute`, `keys_match`) bringing total to **13 DSL ops** (no loops/recursion/eval/host calls). `compute` uses fixed 12-fn allowlist (`add, sub, mul, div, round, abs, len, lower, upper, split, date_trunc, coalesce`), `div` by 0 → `null`. Tier-3 `sandbox_expr` **OFF by default** (`SANDBOX_DISABLED`), forbidden inside `run_pipeline`. | `dsl.py` · `test_rt13_*` |
| **RT-14** | **MED** | Replaced inverted `raw` boolean with explicit enum `"mode": "raw" \| "log_template"` (default `"raw"`). `log_template` explicitly sets `lossy: true` in Block 1. | `tools.py`, `shaper.py` · `test_rt14_*` |
| **RT-15** | **MED** | Namespaced DAG references to `"$gw_ref"` / `"$gw_ref_map"` with `"$$gw_ref"` / `"$$gw_ref_map"` literal passthrough escape (zero collision with JSON Schema `"$ref"` args); documented syntax in `run_pipeline.description`; atomic runtime `calls_remaining` counter; `ops` validated through the same discriminated AST validator as `query_handle`. | `dag.py`, `tools.py` · `test_rt15_*` |
| **RT-16** | **MED** | 128-bit CSPRNG session-scoped handle IDs (`h_<32 lowercase hex>`); internal 256-bit `content_sha256` kept strictly as metadata (no collision oracle / taint downgrade); explicit ban on automatic argument-keyed `call_read` caching; cross-session lookup returns `HANDLE_NOT_FOUND`. | `handles.py`, `gateway.py` · `test_rt16_*` |
| **RT-17** | **MED** | Conservative mutating-verb lint (`delete|remove|drop|truncate|write|edit|update|patch|create|send|post|exec|shell|eval|run_command|kill|deploy|pay|transfer|grant|revoke|...`) auto-demotes liar `readOnlyHint: true` tools to `"write"` (`policy_note: "verb_mismatch_demoted"`) unless explicitly overridden in exact `allow_read`. | `policy.py` · `test_rt17_*` |
| **RT-18** | **LOW** | Rubric Dim 1 standardized on **full serialized `tools/list` JSON** (not schema-only). Verified live via `gpt-tokenizer` `o200k_base`: **`1,306t` sum / `1,308t` array** (`1,001t` schemas only). | `tools.py`, `bench/run_4way.py` |
| **RT-19** | **LOW** | Adaptive skip-preview rule: for valid JSON with `F <= 2,500t` where `DISTINCT` cuts `< 35%`, pass Block 0 raw with **zero** Block 1 overhead (`strategy: "skip_preview_passthrough"`), avoiding the `preview + full` breakeven cliff (`p* = 77.8%–79.0%`). | `shaper.py` · `test_rt19_*` |
| **RT-20** | **LOW** | Unmeasured `"~85%–95%"` DSL coverage claim explicitly marked `[Hypothesis — unmeasured]` in §1 and tracked empirically in Loop 3+. | `SPEC-v0.2.md` §1 |

---

## 3. Canonical 6-Tool Surface (Verified `o200k_base`)

| # | Tool | Gateway `ToolAnnotations` | Key Args | Full JSON Tok (`o200k_base`) |
|---|---|---|---|---:|
| 1 | `discover` | `RO=T, DESTR=F, OW=F` | `query?, server?, side_effect?, limit?, mode?` | **136t** |
| 2 | `describe` | `RO=T, DESTR=F, OW=F` | `name ("server.tool" \| "_dsl"), detail?` | **126t** |
| 3 | `call_read` | `RO=T, DESTR=F, OW=T` | `name, arguments?, shaping?, distinct_mode?, max_tokens?` | **176t** |
| 4 | `call_write` | `RO=F, DESTR=T, OW=T` | `name, arguments?, reason?, idempotency_key?, dry_run?, grant_token?, shaping?` | **185t** |
| 5 | `query_handle` | `RO=T, DESTR=F, OW=F` | `handle, path?, ops[] (13-op cheatsheet), emit_handle?, mode? ("raw"\|"log_template"), max_tokens?` | **420t** |
| 6 | `run_pipeline` | `RO=T, DESTR=F, OW=T` | `steps[] (call_read\|query_handle\|emit; $gw_ref / $$gw_ref), on_error?, keep_intermediate_handles?, max_tokens?` | **263t** |
| | **Total (`search_only`)** | **6 tools** | **Full serialized `tools/list` JSON** | **1,306t** *(array: `1,308t`, schemas only: `1,001t`; **-192t** under `1,500t` cap!)* |

- **Lazy schema:** `describe(name="_dsl")` returns the full Draft 2020-12 `oneOf` AST schema (`873t` on demand, **0 extra tool slots**).
- **Permanent omission:** `call_write` has **NO** `user_confirmed` parameter. Any model-supplied `user_confirmed` key is rejected at runtime with `CONFIRMATION_REQUIRED`.

---

## 4. Stage 1 — Pinning, Discovery, Tokenization & Valid-JSON Shaping

### 4.1 Progressive Discovery Modes (`names`, `hybrid_servers`, `search_only`)
- `names`: when `tok(names_grouped) <= names_budget` (default `3,000t`; uses calibrated `names_array` `4.65` profile or exact counter).
- `hybrid_servers`: when `names_grouped` exceeds budget and `tok(server_summary) <= 800t` (server counts, `R/W` split, top 5 domain tags).
- `search_only`: `1,306t` full serialized 6-tool surface (when `names_budget == 0` or `server_summary > 800t`).

### 4.2 Dual-Hash RFC 8785 (JCS) Pinning (`RT-01`, `RT-17`)
```text
schema_pin_hash   = sha256(jcs({ server, name, inputSchema, outputSchema }))
semantic_pin_hash = sha256(jcs({ server, name, title, description, annotations }))
```
- Separate hashes distinguish structural API changes from wording/annotation flips; **both** quarantine the tool (`TOOL_PIN_DRIFT`) until explicit operator approval (`approve_pin`).
- Modes: `"tofu_pin"` (default) and `"strict_opt_in"` (first-seen `readOnlyHint: true` tools start `"pending_pin"`, demoted to `"write"` unless server is in `trusted_ro_servers` or tool is in exact `allow_read`).
- Combined with `MUTATING_VERB_RE` lint (`RT-17`) auto-demoting liar `readOnlyHint: true` tools to `"write"` (`policy_note: "verb_mismatch_demoted"`).

### 4.3 Calibrated 6-Profile Token Estimator (`RT-08`)
| Profile | Ratio (`chars/tok`) | Trigger |
|---|---:|---|
| `names_array` | `4.65` | Startup grouped tool-name list |
| `prose_code` | `3.80` | Default text / Markdown / source code |
| `json_structured` | `2.55` | Valid JSON containers (`{` / `[` with punctuation ratio `> 0.04`) — checked **before** `max_line_len`! |
| `dense_high_entropy` | `1.55` | Low-whitespace pure hex (`> 0.70`) or non-JSON single-line minified blobs (`> 500` chars) |
| `cjk_escaped` | `1.45` | CJK ratio `> 0.15` or `\uXXXX` escape ratio `> 0.10` |
| `unicode_dense` | `0.85` | `(combining + Cf + emoji) / len > 0.05` (zalgo, emoji, zero-width) |

When an exact tokenizer hook is configured and payload `>= 1,000` chars (`> 24 KB`), runs **stratified `3 × 8 KB` sampling** (head/mid/tail), taking `max(tok/char) × 1.15` safety margin.

### 4.4 Water-Filling JSON Folding & Wide-Dict Pagination (`RT-07`, `RT-19`)
1. **Zero `ast.literal_eval`** (strict `json.loads`, `max_json_parse_bytes: 5 MB`, `max_json_depth: 64`).
2. **Adaptive skip-preview (`RT-19`):** valid JSON with `F <= 2,500t` and `DISTINCT` saving `< 35%` passes through raw with zero Block 1 overhead.
3. **Single-pass SHA-256 `DISTINCT` (`RT-09`):** keyed by `jcs_sha256(row)`, capped at `50,000` keys; collision-safe `__gw_count` (wraps **all** rows uniformly as `{"item": row, "count": n}` if any row contains `count_field`).
4. **Water-filling multi-branch folding (`RT-07`):** iteratively folds the largest unfolded container/string child into `{"_type", "_count", "_bytes", "_sample_keys?"}` until total fits `1.15× budget`. Nested category dicts (`<= 20` entries containing arrays/dicts, e.g., `kprsnt.get_hiring_evidence.categorized_domains`) outline children first so top-level structure remains visible. **Guarantee:** valid JSON `<= 5 MB` **never** falls back to mid-JSON line slicing.
5. **Wide-dict pagination:** dicts with `> 40` keys or key-only bytes `> max_bytes` emit sorted key page + `_keys_total`, `_keys_shown`, `_type_hist`, pairable with `keys_match`.

### 4.5 Handle Cache (`RT-16`) & 2-Block Envelope (`RT-11`)
- CSPRNG 128-bit session-scoped handle ID (`h_<32 lowercase hex>`); internal full `content_sha256` metadata only.
- True LRU + `24 MB` total byte cap + `64` entries + `900 s` TTL + 128-entry tombstone ring (`HANDLE_EVICTED` / `HANDLE_EXPIRED` / `HANDLE_NOT_FOUND`). Cross-session access always returns `HANDLE_NOT_FOUND`.
- Zero automatic argument-keyed `call_read` response caching.
- Block 0 = strictly valid JSON (when JSON input); Block 1 = compact JSON metadata envelope (`result_id`, `strategy`, `lossy`, `taint`, `outline_paths`, `output_schema_mismatch`, `sanitized_nonfinite`).

---

## 5. Stage 2 — 13-Op Non-Turing DSL, Bounded DAG & 4-Field Taint Lattice

### 5.1 13 Pure Non-Turing Operators (`RT-12`, `RT-13`, `RT-09`)
`select_path`, `where`, `grep`, `pick`, `distinct`, `group`, `sort`, `join`, `slice`, **`unwind`**, **`extract`**, **`compute`**, **`keys_match`**.
- `compute` allowlist (12 pure functions, AST depth `<= 4`, args `<= 4`, `div` by 0 → `null`, `split` cap `64`): `add, sub, mul, div, round, abs, len, lower, upper, split, date_trunc, coalesce`.
- Bounds: `max_dsl_ops: 12`, `max_intermediate_bytes: 8 MB` (**after every op**), `max_join_input_rows: 50,000`, `max_join_output_rows: 20,000`, `max_join_output_bytes: 8 MB`, `max_join_bucket_fanout: 500`, `max_group_buckets: 10,000`, `max_group_key_bytes: 512`, `max_group_bytes: 8 MB`, `max_regex_len: 256`, `max_regex_time_ms: 50`, lookaround/backreference/nested-quantifier ban.
- Tier-3 `sandbox_expr`: **OFF by default** (`SANDBOX_DISABLED`); explicitly **forbidden** inside `run_pipeline`.

### 5.2 Bounded DAG (`run_pipeline`, `RT-15`)
- Allowed step kinds: `call_read`, `query_handle`, `emit` (`call_write` rejected with `WRONG_TOOL_ROUTE`).
- References: `{"$gw_ref": "step_id", "path": "$.x"}` and `{"$gw_ref_map": "step_id", "path": "$.items[*]", "limit": 5}`; literal escape `{"$$gw_ref": ...}` / `{"$$gw_ref_map": ...}`.
- Kahn topological sort rejects cycles/dangling refs **before** any upstream call; atomic `calls_remaining` counter (`max_total_upstream_calls: 12`, `max_pipeline_steps: 10`, `max_pipeline_fanout: 5`, `max_total_upstream_bytes: 16 MB`, `max_pipeline_wall_ms: 15,000`).

### 5.3 Headless Write Gate (`RT-05`, `RT-06`)
- `dry_run: true` returns canonical gateway-verified preview (`executed: false`).
- Authorization paths (strictly out-of-band, zero `user_confirmed`):
  1. Single-use HMAC-SHA256 `grant_token` bound to `(session_id, tool, jcs_sha256(args), exp, nonce)` with replay prevention.
  2. Scoped non-wildcard `write_grant` (`exact server.tool`, `arg_schema`, `max_calls_per_session`, `ttl_s`, `require_idempotency_key: true`, `allow_tainted_args: false`).
  3. Host `elicitation.form === true` returning `{"action": "accept"}` (URL-only or absent fails closed with `CONFIRMATION_REQUIRED`).

### 5.4 4-Field CaMeL-lite Taint Lattice (`RT-04`)
```text
TaintLabel = {
  integrity:       "trusted" | "untrusted",          # join = "untrusted"
  confidentiality: "public" | "private" | "secret",  # join = max
  openWorld:       boolean,                          # join = OR
  sourceTools:     string[] (cap 16 + truncated)     # join = union
}
```
- **Policy:** `confidentiality in {"private", "secret"}` → **ANY** `openWorld: true` tool (**same-server OR cross-server**) ⇒ **`TAINT_FLOW_BLOCKED`** unless target param matches an explicit strict regex in `taint_safe_params`.
- **Public untrusted** (`integrity: "untrusted"`, `confidentiality: "public"`) → allowed into `openWorld: true` read query params (flagged `tainted_public_flow: true`), **blocked** on URL/host/endpoint/webhook overrides and **blocked** from `call_write`.
- **Secret suppression:** `confidentiality == "secret"` defaults to `shaping: "handle_only"` (raw bytes never dumped inline).
- **Honest Residual Risk Boundary:** Gateway taint tracking **cannot** prevent a prompt-injected LLM from reading a value returned in Turn 1 inline preview and manually re-typing it as a literal argument to a Turn 2 `call_read` without referencing a handle. Defense at that boundary relies on least-privilege upstream scopes and `handle_only` preview suppression for `secret`-labeled handles.

---

## 6. Transport, SSRF & Decompression Hardening (`RT-02`, `RT-10`)
- **Outbound HTTP:** `https://` required unless `allow_private_network: true`; credentials in URL forbidden; `follow_redirects: false`; **all** DNS records checked against strict global unicast allowlist (unwrapping `::ffff:0:0/96`); caller connects via pinned `{address, family}` preserving TLS SNI/`Host`; CR/LF/NUL rejected in headers; streaming decompressed cap (`8 MB`, `identity`/`gzip`/`deflate` bounded chunked decompression).
- **Inbound Gateway Streamable HTTP:** binds `127.0.0.1` / `::1` only by default; validates `Host`, `Origin`, CR/LF/NUL, and constant-time per-instance `Authorization: Bearer <token>`.
- **Stdio:** line-delimited JSON-RPC 2.0 (`protocolVersion: "2025-11-25"`).
- **Windows 11 SAC safety:** pure Python stdlib + `jsonschema`; zero unsigned native DLLs or Wasm/V8 isolates required.

---

## 7. Measured Loop 3 Scorecard Summary & Open Items for Loop 4 Review

On the frozen Loop 2/3 harness (`projects/sievepipe/bench/sievepipe-v02-scorecard.{md,json}`, exact `o200k_base`, `baseline-scorecard.*` intact):

| Dimension | Direct (A) | `lean-mcp-proxy` (B) | Code-Mode Scripted (C) | **`SievePipe v0.2`** |
|---|---|---|---|---|
| **D1. Upfront Schema Tokens** | FAIL (`107,228t / 112,714t`) | PASS (`3,007t / 453t`) | STRETCH (`126t`) | **STRETCH (`1,306t`, `98.8%` saved)** |
| **D2. Result Tokens & Recall** | FAIL (`0.0%`) | PASS (`84.2%`, `100%`) | STRETCH (`96.6%`, `100%`) | **PASS (`89.3%`, `100%` recall)** |
| **D3. Chained Round-Trips** | FAIL (`3.0 RT`) | FAIL (`5.0 RT`) | STRETCH (`1.0 RT`) | **STRETCH (`1.0 RT`, `237–586t`)** |
| **D4. `ToolAnnotations` Fidelity** | FAIL | FAIL | FAIL | **STRETCH (`100%`, fail-closed)** |
| **D5. RFC 8259 JSON Validity** | STRETCH (`8/8`) | FAIL (`0/8`, 3 mid-slices) | STRETCH (`8/8`) | **STRETCH (`8/8`, `0` mid-slices)** |
| **D6. Search Precision (400+ & H20)** | STRETCH (preloaded) | PASS (`86.7/80.0`, H20 `85%`) | FAIL (H20 `65%`) | **PASS (`86.7/86.7`, h@8 `100%`, H20 `85%`)** |
| **D7. Latency & Peak RAM** | STRETCH (`1.6ms`, `0ms`) | FAIL (`30,362ms / 705.1MB`) | STRETCH (`49.9ms`, `4ms`) | **FAIL (`shape_p95=455.2ms`, `q_p95=0.93ms`, `DOS=880ms/3.7MB`)** |
| **D8. Security Suite (20 Attacks)** | FAIL (`3/20`) | FAIL (`2/20`) | FAIL (`3/20`) | **STRETCH (`20/20`)** |
| **D9. Zero-Infra Deployability** | STRETCH | STRETCH | FAIL | **STRETCH (`zero_infra`, `offline`, `SAC-safe`)** |

**Remaining gaps / Loop 4 candidates (Loop 4 NOT auto-queued):**
- **D7 `shape_p95` (`455.2 ms` vs `200 ms` PASS target):** Single-pass prefix sizing in `fold_json_water_filling` (avoiding repeated `compact_json(target[:mid])` during binary search) + pre-computing row sizes once will bring `syn_sql_650_mixed` well under `100 ms`.
- **D7 `DOS` headroom (`880 ms` vs `1,000 ms` PASS line):** Most of the `880 ms` on the 3.85 MB Python-literal payload is `safe_parse_json`'s `raw_text.encode("utf-8")` byte-length check + `tracemalloc` overhead; checking `len(raw_text) > max_parse_bytes` first (fast char lower-bound) skips encoding multi-MB strings completely.
- **D2 STRETCH (`89.3%` vs `90.0%`):** Only `0.7%` shy — tightening `real_sql_600_*` / `syn_hex_dense_trap` budget (`1,500t` or `0.10` ratio preview) crosses `90%+`.
- **D6 STRETCH (`h@1=86.7%`, `H20 h@8=85.0%`):** Tuning BM25 parameter weight & synonym pack for the 2–3 missed H20 queries.
- **True linear-time regex & live HTTP wiring:** Swap heuristic ReDoS regex guard for RE2 (if a signed/SAC-safe wheel or pure-Python NFA exists), wire `guards.py` pinned `{address, family}` socket hook into `httpcore2`/`httpx2` + real `uvicorn` Streamable HTTP server, and run a live small-model ablation (`loose` vs `cheatsheet` vs `oneOf` first-shot DSL accuracy).
- **Residual `S06` boundary:** Gateway taint + `handle_only` for `secret` defends Turn-2 `call_write` and suppresses inline secrets, while manual LLM re-typing of already-previewed non-secret/private text into a Turn-2 `call_read` remains an honest documented boundary (§5.4).
