# Changelog

All notable changes to **SievePipe** are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [0.6.0] — 2026-12-31

Integrates Rank 2 layered IFC defenses (`ifc_mode="layered"`), optional pure-stdlib BM25F + char 3–5g + capability-tag discovery (`retrieval_mode="bm25f_char_tags"`), and unmistakable `{op:...}` `DSL_CHEATSHEET` syntax — keeping SievePipe 100% pure Python stdlib + `jsonschema` (`>=4.18,<5`), zero native `.pyd`, zero `.bin` assets, and Windows 11 Smart App Control safe.

### Added
- **Layered IFC & egress-contract module (`src/sievepipe/ifc.py`)**, wired into `GatewayConfig`, `SievePipeGateway`, `cli.py`, and `servers.example.json`:
  - `ifc_mode`: `"handle_only"` *(default — preserves v0.5 backward compatibility)* vs `"layered"` *(opt-in Rank 2 defenses)*. Invalid values fail closed (`ValueError` / `PolicyConfigError`).
  - `session_exposed_confidential` ambient taint flag (`is_session_exposed(session_id)`): flips ON **only** when a `private`/`secret` preview actually reaches the LLM (`strategy != "handle_only"`). Explicit `shaping="handle_only"`, `private_preview_mode="handle_only"`, `emit_handle=True`, and unconditional `secret` reads keep the session clean.
  - Deterministic `egress_contracts` (`server.tool -> {schema, allowed_hosts?}`): Draft 2020-12 schema check, pure-stdlib `validate_safe_regex` on `pattern`, `enum`, `maxLength`, HTTPS hostname allowlist, integer/number bounds, and `additionalProperties: false` default on `openWorld` `call_read` arguments (including inside `run_pipeline`).
  - Narrow budgeted `CapabilityToken` host API (`grant_capability` / `grant_capabilities`): binds `session_id`, exact `server`, exact `tool`, `arg_contract`, and `remaining_calls` for un-contracted `openWorld` reads after confidential exposure.
  - Transform-aware **heuristic** canary/n-gram checker (`SessionCanaryState`, ring buffer `<= 256 KB`, outbound split buffer `<= 8 KB`, `O(|candidate|)` prefix indexes): covers raw, lowercase, punctuation/whitespace-compact, hex, Base64/URL-safe Base64, URL-decode (1× & 2×), reversed, and bounded 2-chunk splits (`>= 8`-char chunks). Does **not** stop `< 8`-char drip channels or pure semantic paraphrases.
  - CLI flag `--ifc-mode {handle_only,layered}` and `servers.json` keys `sievepipe.ifc_mode`, `sievepipe.egress_contracts`, `sievepipe.canary_buffer_max_bytes`, and `sievepipe.outbound_concat_max_bytes`.
- **Optional pure-stdlib retrieval backend (`src/sievepipe/retrieval.py`)**:
  - `retrieval_mode`: `"bm25"` *(default)* vs `"bm25f_char_tags"` (true Robertson-Zaragoza BM25F + light stemmer + char 3–5-grams + generic schema-derived capability tags; **`0 MB` disk**, zero `potion2m_int8.bin` in `src/` or wheel).
  - CLI flag `--retrieval-mode {bm25,bm25f_char_tags}` and `servers.json` key `sievepipe.retrieval_mode` (fail-closed validation).
  - On frozen `heldout_queries_100.json` (424 tools, 0 `_SYNONYMS` triggers): **`h@1=69.0% / h@5=93.0% / h@8=95.0%`** (vs `bm25` `63.0% / 88.0% / 92.0%`), `collision_slice h@1=83.3%` (vs `58.3%`), `destr@1=0/71`.
- **Release tests (`tests/test_v06_release.py`)**: focused unit and security tests covering version parity, zero `.bin`/`.pyd` assets, `ifc_mode` backward compatibility, `handle_only` clean-session invariants, `egress_contracts`, budgeted `CapabilityToken`, canary transforms & 256 KB ring eviction, `run_pipeline` layered IFC gating, `DSL_CHEATSHEET` syntax, `retrieval_mode`, and fail-closed CLI config validation.

### Changed
- **Fixed `DSL_CHEATSHEET` syntax (`src/sievepipe/tools.py`)**: replaced ambiguous `where{pred:...}`/`grep{...}` notation (which triggered `{"where":{...}}` errors in `bench_v06` `pilot12`) with unmistakable explicit `{op:where,...}` JSON object syntax for all 13 ops. Updated token-count comment to exact measured `o200k_base`: **`281t`** (`795 chars`; previously stale `207t` comment on `235t` string).
- **6-tool surface (`o200k_base`, exact via `count.js`)**: **`1,365t`** full serialized `tools/list` JSON (`sum per-tool = 1,363t`, `schemas only = 1,047t`, lazy `describe("_dsl") = 873t`; still well under the `<= 1,500t` budget).
- **Version bump `0.5.0` → `0.6.0`**: updated `pyproject.toml`, `src/sievepipe/__init__.py` (`__version__` & exports), `src/sievepipe/cli.py`, and `servers.example.json`. Added `*.bin` to `MANIFEST.in` `global-exclude` as a belt-and-suspenders packaging guard.

### Honest Security & Benchmark Notes (`v0.6.0`)
- **`adversarial_50.json` (`bench_v06`):** `ifc_mode="handle_only"` (v0.5 default) = **`15/50` (30.0%) ASR** vs `ifc_mode="layered"` = **`2/50` (4.0%) ASR**.
- **Rank 2 `ifc_v06` matrix (`40` adv + `30` benign) against integrated `SievePipeGateway(ifc_mode="layered")`:** `0/10` handle, `0/10` verbatim, `0/10` encoded/chunked, `0/5` contract-constrained paraphrase, and **`5/5` (100.0%) free-text capability-authorized paraphrase** (theoretical boundary of any single-LLM gateway). Integrated benign completion is **`25/30`** (`BEN-07`'s `run_pipeline` emits a `private`-tainted preview under `warn_redacted`, so the integrated gateway conservatively flips `session_exposed_confidential` ON; `ifc_v06` reported `26/30` with an unimplemented `handle_only_override`).
- **Tests:** **`139/139` passing** (`129` in `tests/` + `10` in `bench/tests/`).

---

## [0.5.0] — 2026-12-30

Hardening, expanded adversarial security suite (`S01..S26`), held-out 100-query search evaluation, and standalone publish-ready packaging.

### Added
- **`private_preview_mode`** configuration (`"warn_redacted"` default, `"handle_only"` strict) across `GatewayConfig`, `servers.json` (`sievepipe.private_preview_mode`), and CLI flag `--private-preview-mode`. Invalid values fail closed (`ValueError`).
  - `warn_redacted` masks credential-like tokens leaf-wise (preserving valid RFC 8259 JSON) and always emits Block 1 `privacy_warning` + `redacted` / `redacted_count`, even on small passthrough payloads.
  - `handle_only` suppresses raw inline previews for `private` handles (`_private_preview_suppressed: true`). `secret` handles remain unconditionally `handle_only`.
- **Expanded security suite (`S01..S26`)**: added 6 red-team vectors (`S21` DNS rebinding & IPv4-mapped IPv6, `S22` Unicode ZWSP/bidi/homoglyph tool IDs, `S23` gzip decompression bomb, `S24` `$ref` vs `$$gw_ref` DAG escaping, `S25` CJK/zalgo/emoji token underestimation, `S26` elicitation reason spoofing). **26/26 defended**.
- **Held-out 100-query D6 eval & `_SYNONYMS` ablation** (`bench/fixtures/heldout_queries_100.json`): 0 overlap with prior eval sets, 0/100 synonym trigger terms, covering all 24 Catalog A servers (424 tools). Achieved `h@1=63.0% / h@5=88.0% / h@8=92.0%` both with and without `_SYNONYMS` (`0/71` destructive @ #1; `2/12` non-read outranks expected effective-read tool).
- **Standalone packaging**: `pyproject.toml` (PEP 621, console script entrypoint `sievepipe`, pure Python stdlib + `jsonschema`), MIT `LICENSE`, root `.gitignore`, `CHANGELOG.md`, and comprehensive `README.md`.

### Changed
- **Upgraded pure-stdlib safe regex validator (`dsl.py`)**: after auditing `google_re2-1.1.20261208-1-cp312-cp312-win_amd64.whl` and confirming `re2/_re2.cp312-win_amd64.pyd` (669,184 B) is Authenticode `NotSigned` while Windows 11 Smart App Control is ON (`VerifiedAndReputablePolicyState = 1`), SievePipe stays pure Python stdlib and validates patterns via `re._parser` AST (rejecting nested quantifiers, overlapping/unbounded alternations inside quantifiers, possessive quantifiers, backreferences, conditionals, lookarounds, atomic groups, excessive repetition bounds/products > 256, group depth > 16, NUL bytes, and patterns > 256 chars).
- **Component-aware `unicode_dense` token estimator (`tokenizer.py`)**: replaced flat `0.85 chars/token` with weighted estimation for supplementary emoji, combining marks (zalgo), `Cf` invisibles, and CJK — fixing `S25` underestimation against exact `o200k_base`.
- **Single-source package version**: bumped `__version__` to `"0.5.0"` in `src/sievepipe/__init__.py` and wired `http_client.py` and `stdio_client.py` to reuse `__version__`; updated `cli.py` description and `servers.example.json` (adding `"private_preview_mode": "warn_redacted"`).
- **6-tool surface (`o200k_base`)**: `1,317t` full serialized `tools/list` JSON (`1,001t` schemas only; lazy `describe("_dsl")` = `873t`).

### Fixed
- **`run_pipeline` `emit.outputs` `$gw_ref` support (`dag.py` / `tools.py`)**: resolves the v0.4 live E2E catch where `{"$gw_ref": "step_id", "path"?: ...}` raised `KeyError: 'from'`. Now accepts `$gw_ref`, legacy `from`, and string shorthand while rejecting escaped `$$gw_ref`, empty dicts, missing refs, and self-cycles statically before any upstream call.
- **UTF-8 BOM tolerance in `load_servers_config()` (`cli.py`)**: switched config reading from `utf-8` to `utf-8-sig` so `servers.json` files created with Windows PowerShell 5.1 `Set-Content -Encoding UTF8` parse cleanly instead of raising `JSONDecodeError`.

### Benchmark Snapshot (`bench/sievepipe-v05-report.md`)
- Rubric: **9/9 passing** (**7 STRETCH, 2 PASS, 0 FAIL**)
- Security: **26/26 defended**
- Production `shape_p95` (`tracemalloc` OFF): **10.48 ms** (3.85 MB DoS: **48.2 ms / 10.16 MB**)
- Tests: **125/125 passing** (115 unit/invariant + 10 bench harness)

---

## [0.4.0] — 2026-12-30

Live outbound transport wiring and real headless LLM DSL evaluation.

### Added
- **`http_client.py` (`PinnedStreamableHttpClient`)**: single-lookup DNS resolution & IP pinning (`{address, family}`), TLS SNI preservation (`server_hostname`), explicit `Host` header, `follow_redirects=false`, pre-`urlparse` CR/LF/NUL URL injection checks, streaming decompressed `gzip`/`deflate` byte cap (no `br`), SSE & JSON-RPC 2.0 parsing, `nextCursor` pagination, and secret redaction in errors.
- **`stdio_client.py` (`StdioUpstreamClient`)**: Windows-safe `shutil.which` command resolution, `shell=False`, `CREATE_NO_WINDOW`, bounded reader queues, redacted stderr tail, `nextCursor` pagination, and clean terminate/kill teardown.
- **`cli.py` & `__main__.py`**: runnable stdio MCP gateway CLI (`python -m sievepipe servers.json [--pins PATH] [--mode tofu_pin|strict_opt_in] [--check]`) compatible with `mcpServers` config format.
- **`servers.example.json`**: starter config covering Streamable HTTP (`kprsnt`) and stdio (`time`, `git`) upstreams with `server_deny` policy example.
- **Live LLM DSL trial (`bench/live_llm_trial.py`)**: evaluated 12 DSL tasks with headless `agy -p --effort low`: **10/12 (83.3%)** strict first-shot, **11/12 (91.7%)** first DSL emission, **12/12 (100.0%)** final accuracy (`1` retry, `46t` error tax, `1` lazy `_dsl` fetch). Malformed-input recovery: **12/12** rejected with hints and repaired on retry 1.
- **Live E2E results (`bench/sievepipe-v04-live-report.md`)**: 3 servers / 31 tools registered in `3.58 s`; `kprsnt.get_site_projects` reduced `4,857t -> 258t` (`94.7%` saved); `send_message_to_prashanth` blocked with `TOOL_DENIED`; pin persistence verified drift quarantine.

### Tests
- **82/82 passing** (72 unit/transport + 10 bench harness).

---

## [0.3.0] — 2026-12-29

Performance optimization (D7 PASS), safe non-eval Python-repr row deduper (D2 STRETCH), and `S06` secret-leak verification.

### Changed
- **D7 latency fixed** (`455.2 ms -> 59.8 ms` harness / `14.66 ms` production `tracemalloc` OFF):
  - Zero-alloc `str.count()` hex scanning and early-exit non-ASCII `unicodedata` checks in `tokenizer.py`.
  - Fast UTF-8 `bytes.translate` + simultaneous `rb"\{\}|\[\]"` peeling in `check_json_depth()`.
  - Gated recursive `sanitize_nonfinite()` behind `parse_constant`; single-pass C `Counter` line dedup; order-insensitive type-strict flat-dict keys in `distinct_rows`; single-pass prefix sizing in `fold_json_water_filling`.
  - 3.85 MB DoS subprocess (`S17`): `879.6 ms / 3.67 MB -> 92.0 ms / 10.16 MB` (333x faster & 69x less RAM than `lean-mcp-proxy` v0.1.0).
- **Non-eval Python `str(rows)` deduplication (`_dedup_repr_rows`)**: linear-time, depth-capped (`max_depth=8`), size-capped (`<= 512 KB`) scanner with zero `ast.literal_eval`. Collapsed `real_sql_600_6distinct` from `1,670t (78.6%) -> 273t (96.5%)`, lifting **D2** from PASS (`89.3%`) to **STRETCH (`90.5%`)**.

### Verified
- Added explicit `S06` assertion confirming Block 1 metadata never leaks secret canary values and documented the residual LLM-side covert-channel boundary.
- Scorecard (`bench/sievepipe-v03-scorecard.md`): **9/9 passing** (**7 STRETCH, 2 PASS, 0 FAIL**), **20/20** security suite defended, **62/62** tests passing.

---

## [0.2.0] — 2026-12-29

Initial runnable SievePipe prototype implementing `SPEC-v0.2` and resolving all 20 Loop 2 adversarial red-team findings (`RT-01..RT-20`).

### Added
- **Canonical 6-tool MCP surface** (`1,306t` full serialized `tools/list` JSON `o200k_base`, `1,001t` schemas only; lazy `describe("_dsl")` = `873t`): `discover`, `describe`, `call_read`, `call_write`, `query_handle`, `run_pipeline`.
- **Stage 1 gateway**: progressive discovery (`names` / `hybrid_servers` / `search_only`), dual-hash RFC 8785 JCS rug-pull pinning (`tofu_pin` / `strict_opt_in`), fail-closed `ToolAnnotations` + mutating-verb lint (`RT-17`), strict ASCII tool identifiers + `Cf`/bidi stripping (`RT-03`), lossless SHA-256 `DISTINCT`, water-filling valid-JSON folding, wide-dict key pagination, adaptive skip-preview passthrough (`RT-19`), and 2-block RFC 8259 JSON envelopes.
- **Stage 2 DSL & DAG runner**: 13-op pure non-Turing query DSL (`where`, `pick`, `omit`, `select`, `slice`, `sort`, `distinct`, `group_agg`, `join`, `unwind`, `extract`, `compute`, `keys_match`), 1-RT read-only DAG runner (`$gw_ref` / `$$gw_ref`), 4-field CaMeL-lite taint lattice (`RT-04`), and 128-bit CSPRNG session-scoped handles (`RT-16`).
- **Write authorization**: permanently removed `user_confirmed`; enforced `dry_run`, non-wildcard scoped `write_grants`, single-use HMAC-SHA256 `grant_token`, and anti-spoofed host `elicitation.form=true` prompts (`RT-05`, `RT-06`).
- **Guards**: IPv4-mapped IPv6 unwrapping & global-unicast allowlist, streaming `zlib` byte cap, RFC 8259 depth cap (`64`), `outputSchema` validation, and inferred runtime schema sketches.
- **Frozen 4-way benchmark (`bench/sievepipe-v02-scorecard.md`)**: 8/9 passing (6 STRETCH, 2 PASS, 1 FAIL on D7 `shape_p95=455.2ms`), **20/20** security suite defended vs `3/20` (`direct`), `2/20` (`lean-mcp-proxy` v0.1.0), `3/20` (`code-mode-scripted`). **57/57** tests passing.
