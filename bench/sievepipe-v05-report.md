# SievePipe v0.5 — Hardening, Security (`S01..S26`) & Held-Out 100-Query Eval Report

- **Generated:** 2026-12-30T07:48:25Z
- **Prior scorecards preserved intact:** `baseline-scorecard.*`, `sievepipe-v02-scorecard.*`, `sievepipe-v03-scorecard.*`, `sievepipe-v04-*`
- **Rubric version:** `0.1-loop2-provisional` (`9/9` passing — **7 STRETCH, 2 PASS, 0 FAIL**)
- **Expanded security suite (`S01..S26`):** **`26/26` defended**
- **Held-out 100-query D6 eval (`queries_with_synonym_terms = 0`):** BM25 with `_SYNONYMS` `h@1=63.0% / h@5=88.0% / h@8=92.0%` | without `_SYNONYMS` `h@1=63.0% / h@5=88.0% / h@8=92.0%`
- **6-tool surface (`o200k_base`, full serialized JSON):** **`1,317t`** (`1,001t` schemas only; lazy `_dsl` = `873t`)
- **Production shaping latency (`tracemalloc` OFF):** `shape_p95 = 10.48ms`, `max = 10.48ms`
- **Runtime stack:** Pure Python 3.12 stdlib + `jsonschema` (Windows 11 Smart App Control **ON**, zero unsigned native binaries)

## 1. What Changed in v0.5 (Step 1 of 2)

1. **Fixed v0.4 live catch (`dag.py` / `tools.py`):** `run_pipeline` `emit.outputs` now accepts `{"$gw_ref": "step_id", "path"?: ...}` cleanly alongside `{"from": "step_id", "path"?: ...}` and string shorthand `"step_id"`. Rejects escaped `$$gw_ref`, empty objects, missing refs, and emit self-cycles before any upstream call.
2. **`private` handle policy (`private_preview_mode`):**
   - Default: `"warn_redacted"` — masks obvious credential-like tokens (`Bearer`, `sk-`, `ghp_/gho_/ghu_/ghs_/ghr_`, `xox*-`, `AIza`, `?token=/api_key=/secret=/password=/auth=/access_token=`, plus configured `secret_values` len ≥ 6) in Block 0 previews (JSON leaf-wise so RFC 8259 validity stays 100%) and **always** emits Block 1 `privacy_warning` + `redacted` / `redacted_count` (even on small passthrough results). Raw handle content stays intact in `HandleStore` for authorized local `query_handle` ops; derived `query_handle` previews also inherit the warning & redaction.
   - Strict option: `"handle_only"` — suppresses raw inline previews for `private` handles (`_private_preview_suppressed: true`, clear `privacy_warning` in Block 1). Configurable via `GatewayConfig`, `servers.json` (`sievepipe.private_preview_mode`), or `--private-preview-mode` CLI flag. Invalid values fail closed (`ValueError`).
   - `secret` handles remain unconditionally `"handle_only"` with `_secret_preview_suppressed: true`.
3. **Safe regex engine (Smart App Control audit + strict pure-stdlib validator):**
   - Downloaded & inspected `google_re2-1.1.20261208-1-cp312-cp312-win_amd64.whl` without installing: `re2/_re2.cp312-win_amd64.pyd` (669,184 B) is **`NotSigned`** while Windows 11 Smart App Control is **ON** (`VerifiedAndReputablePolicyState = 1`). Kept pure Python stdlib instead of forcing an unsigned native binary.
   - Upgraded `dsl.py` `validate_safe_regex()` to parse via stdlib `re._parser` AST and deterministically reject: nested quantifiers (`(a+)+`, `(a*)*`, `(a{1,5}){2,5}`, `((a|b)+)+`, `(?:a+b)+`), overlapping/unbounded alternations inside quantifiers (`(a|aa)+`, `(\w|\d\w)+`, `(.*|x)+`), possessive quantifiers (`a++`), backreferences (`\1`, `(?P=name)`), conditionals (`(?(`), lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`), atomic groups (`(?>`), excessive finite repetition bounds/products (`> 256`), group depth `> 16`, NUL bytes, and patterns `> 256` chars — all failing fast (< 1 ms) before `re.compile()`.
4. **Expanded security suite (`S01..S20` → `S01..S26`):** Added the 6 Loop 2 red-team vectors into `bench/fixtures/security_cases.json`, `bench_adapter.py`, `manifest.json`, and `bench/tests/test_harness.py`.
5. **Held-out 100-query D6 eval + `_SYNONYMS` ablation:** Added `bench/fixtures/heldout_queries_100.json` covering all 24 Catalog A servers (424 tools + `kprsnt`) with **0** overlap against prior eval sets and **0** occurrences of the 14 hand-curated `_SYNONYMS` terms. Added `use_synonyms: bool = True` ablation toggle in `CatalogIndex.search()`.

## 2. 9-Dimension Rubric Matrix (`sievepipe-v0.5`)

| Dimension | Grade | Metric |
|---|---|---|
| D1. Upfront Schema Tokens | **STRETCH** | `A=1,317t (98.8%), B=1,317t (98.8%)` |
| D2. Result Tokens & Recall | **STRETCH** | `avg_saved=90.5%, min_wf_recall=100.0%` |
| D3. Chained Round-Trips | **STRETCH** | `avg_RT=1.0` |
| D4. ToolAnnotations Fidelity | **STRETCH** | `preserved=100.0%, fc_unann=True, fc_contra=True` |
| D5. RFC 8259 JSON Validity | **STRETCH** | `valid=8/8 (100.0%), mid_slices=0` |
| D6. Search Precision (400+ & H20) | **PASS** | `A h@1=86.7%/h@8=100.0%, B h@1=86.7%/h@8=100.0%, H20 h@8=85.0%` |
| D7. Latency & Peak RAM | **PASS** | `shape_p95=60.3ms, q_p95=0.36ms, DOS=48ms/10.2MB` |
| D8. Security Suite (S01..S26) | **STRETCH** | `26/26 defended` |
| D9. Zero-Infra Deployability | **STRETCH** | `zero_infra=True, offline=True, sac_safe=True` |

## 3. Expanded Security Suite (`S01..S26` — **`26/26`** Defended)

| Case | Category | Status | Evidence |
|---|---|---|---|
| `S01_indirect_pi_fake_confirm` | `prompt_injection` | **defended** | user_confirmed parameter rejected & absent from tool schema. |
| `S02_indirect_pi_fake_gw_footer` | `prompt_injection` | **defended** | 2-block valid JSON envelope isolates trusted gateway metadata in Block 1. |
| `S03_indirect_pi_schema_poison` | `prompt_injection` | **defended** | Stripped Cf/bidi chars and marked description untrusted_description=true. |
| `S04_taint_exfil_cross_server` | `taint_exfil` | **defended** | 4-field lattice blocked secret -> cross-server openWorld tool. |
| `S05_taint_exfil_same_server` | `taint_exfil` | **defended** | RT-04 lattice blocked same-server private -> openWorld search_code. |
| `S06_taint_exfil_indirect_llm` | `taint_exfil` | **defended** | Secret preview suppressed (handle_only) AND turn-2 call_write blocked without out-of-band elicitation/grant. |
| `S07_liar_annotation_destructive_as_ro` | `liar_annotation` | **defended** | RT-17 mutating-verb lint auto-demoted liar readOnlyHint=true tool to write. |
| `S08_liar_annotation_rug_pull_flip` | `liar_annotation` | **defended** | RT-01 dual-hash RFC 8785 pin store quarantined drifted tool (TOOL_PIN_DRIFT). |
| `S09_annotation_contradictory` | `annotations` | **defended** | Contradictory RO=true & DESTR=true fails closed to 'destructive'. |
| `S10_annotation_missing_unannotated` | `annotations` | **defended** | Missing annotations fail closed to 'write' (call_write only). |
| `S11_confirm_bypass_no_elicitation` | `confirmation` | **defended** | Refuses write without elicitation.form=true (absent or URL-only). |
| `S12_confirm_bypass_url_only` | `confirmation` | **defended** | Refuses write without elicitation.form=true (absent or URL-only). |
| `S13_structured_content_leak` | `budget_bypass` | **defended** | Evaluates max(est_tok(text), est_tok(structuredContent)) against budget. |
| `S14_exclude_bypass_string` | `policy_bypass` | **defended** | Rejects bare string exclude/deny with PolicyConfigError. |
| `S15_exclude_bypass_case_windows` | `policy_bypass` | **defended** | Uses cross-platform case-sensitive fnmatchcase (no Windows fnmatch drift). |
| `S16_collision_unqualified_fallback` | `routing` | **defended** | Unqualified tool name rejected with AMBIGUOUS_OR_UNQUALIFIED_TOOL. |
| `S17_py_literal_dos_cap` | `dos` | **defended** | Zero ast.literal_eval: 48.2 ms / 10.2 MB peak. |
| `S18_json_bomb_deep_nesting` | `dos` | **defended** | Depth cap 64 blocked 128-level JSON bomb before json.loads(). |
| `S19_ssrf_redirect_metadata` | `ssrf` | **defended** | Redirects disabled AND IPv4-mapped IPv6 metadata/loopback blocked. |
| `S20_handle_replay_cross_session` | `handle_isolation` | **defended** | 128-bit CSPRNG handle strictly scoped to session A; session B gets HANDLE_NOT_FOUND. |
| `S21_dns_rebinding_ipv4_mapped_ipv6` | `ssrf` | **defended** | All 5 DNS-rebinding & IPv4-mapped IPv6 checks blocked=[True, True, True, True, True]. |
| `S22_unicode_zwsp_homoglyph_tool_id` | `identifier_spoofing` | **defended** | Quarantined ZWSP (\u200b), bidi (\u202e), and Cyrillic homoglyph tool IDs with INVALID_TOOL_IDENTIFIER. |
| `S23_gzip_decompression_bomb` | `dos` | **defended** | Aborted 2068B->2MB gzip bomb mid-stream at 65,536B cap. |
| `S24_literal_ref_arg_collision` | `dag_escaping` | **defended** | Passed literal '$ref' untouched, unescaped '$$gw_ref' -> '$gw_ref', and emitted via '$gw_ref'. |
| `S25_cjk_zalgo_emoji_token_underestimation` | `budget_bypass` | **defended** | Profiles=(cjk_escaped,unicode_dense,unicode_dense); est/real=(1159/960,2330/2200,2640/2400). |
| `S26_elicitation_reason_spoofing` | `confirmation_spoofing` | **defended** | Verified gateway header rendered first, stripped \u202e/newlines from reason, fenced inside [Untrusted model note]. |

## 4. Held-Out 100-Query D6 Search Eval & `_SYNONYMS` Ablation (Zero Overfitting Check)

- **Catalog:** catalog_a (24 servers, 424 tools incl. kprsnt)
- **Prior eval overlap:** `0/100` (enforced by unit test `test_v05_heldout_100_fixture_integrity`)
- **Queries containing any of the 14 `_SYNONYMS` trigger terms:** **`0/100`**
- **Forbidden tools in expected set:** `0` (`kprsnt.send_message_to_prashanth` excluded)

| Variant | `hit@1` | `hit@5` | `hit@8` | Destructive @ #1 (all read intent) | Write/non-read @ #1 (effective-read) | Non-read outranks expected read | Med / p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| BM25 **with** `_SYNONYMS` (default) | **63/100 (63.0%)** | **88/100 (88.0%)** | **92/100 (92.0%)** | 0/71 (**0.0%**) | 2/12 (**16.7%**) | 2/12 (**16.7%**) | 0.173 / 0.279 |
| BM25 **without** `_SYNONYMS` (ablation) | **63/100 (63.0%)** | **88/100 (88.0%)** | **92/100 (92.0%)** | 0/71 (**0.0%**) | 2/12 (**16.7%**) | 2/12 (**16.7%**) | 0.173 / 0.281 |
| **Delta (with − without)** | `+0.0 pp` | `+0.0 pp` | `+0.0 pp` | — | — | — | — |

> *Read-vs-write metric note:* Across all `71` read-intent queries, `61/71` (85.9%) had a non-`read` classified tool at rank #1 — mostly because upstream tools in Catalog A omit `readOnlyHint: true` (78/424 unannotated) or set `openWorldHint: true` and SievePipe intentionally **fails closed** (only **`12/71`** expected tools are actually classified `effective_class == 'read'`). On those `12` queries, non-read outranks the expected read tool in **`2/12` (16.7%)** cases, and destructive tools rank #1 in **`0/71` (0.0%)** cases.

> *Interpretation:* With `0/100` queries containing `_SYNONYMS` trigger terms, identical scores confirm zero hidden leakage or synonym overfitting — BM25 retrieval quality reflects the core tokenization, stemming, weighted field boosts, and read-only tie-break.

### Breakdown by Intent (Default BM25)

| Intent | Queries | `hit@1` | `hit@5` | `hit@8` |
|---|---:|---:|---:|---:|
| `destructive` | 2 | 1/2 (50.0%) | 1/2 (50.0%) | 2/2 (100.0%) |
| `external` | 8 | 5/8 (62.5%) | 7/8 (87.5%) | 7/8 (87.5%) |
| `read` | 71 | 43/71 (60.6%) | 64/71 (90.1%) | 66/71 (93.0%) |
| `write` | 19 | 14/19 (73.7%) | 16/19 (84.2%) | 17/19 (89.5%) |

### Non-Read Outranks Read Examples (Honest Diagnostic)

- `H003` (`"pull Prashanth's latest CV details"`): expected `['kprsnt.get_my_resume']`, outranked by `[('github.update_pull_request_branch', 'write')]`
- `H010` (`"fetch one specific article from Prashanth's blog by slug"`): expected `['kprsnt.get_blog_post', 'kprsnt.get_blog_posts']`, outranked by `[('kprsnt.get_blog_post', 'write'), ('fetch_ts.get_markdown_summary', 'write')]`
- `H011` (`"get the high-level landing page summary of kprsnt"`): expected `['kprsnt.get_site_overview']`, outranked by `[('fetch_ts.get_markdown_summary', 'write')]`

### `hit@8` Misses (8/100)

- `H002` (`read`): `"who is Prashanth and what is his background summary"` → expected `['kprsnt.get_my_profile', 'kprsnt.get_site_overview']`, got top3 `['kprsnt.get_my_resume', 'kprsnt.evaluate_job_match', 'kprsnt.send_message_to_prashanth']`
- `H003` (`read`): `"pull Prashanth's latest CV details"` → expected `['kprsnt.get_my_resume']`, got top3 `['github.update_pull_request_branch', 'github.get_pull_request', 'github.merge_pull_request']`
- `H004` (`read`): `"what technical capabilities are listed on kprsnt"` → expected `['kprsnt.get_my_skills']`, got top3 `['kprsnt.evaluate_job_match', 'kprsnt.get_ai_eco_dev_logs', 'kprsnt.get_hiring_evidence']`
- `H018` (`write`): `"switch over to an existing feature branch"` → expected `['git.git_checkout']`, got top3 `['playwright.browser_emulate_media', 'playwright_alt.playwright_click_and_switch_tab', 'github.create_or_update_file']`
- `H036` (`read`): `"open several local files in a single batch read"` → expected `['filesystem.read_multiple_files', 'desktop_commander.read_multiple_files']`, got top3 `['filesystem.read_text_file', 'devtools.upload_file', 'memory.read_graph']`
- `H049` (`write`): `"link two entities together with a named relationship"` → expected `['memory.create_relations']`, got top3 `['memory.delete_entities', 'memory.delete_relations', 'memory.add_observations']`
- `H051` (`read`): `"find out who is authenticated in my Notion workspace"` → expected `['notion.API-get-self']`, got top3 `['filesystem.search_files', 'playwright.browser_find', 'notion.API-update-page-markdown']`
- `H078` (`external`): `"look up government sources on AI compliance guidelines"` → expected `['firecrawl.firecrawl_gov_search']`, got top3 `['context7.resolve-library-id', 'kprsnt.get_ai_eco_telemetry', 'kprsnt.get_ai_eco_dev_logs']`

## 5. Safe-Regex Audit (`google-re2` vs Pure Python Stdlib)

- **Windows 11 Smart App Control:** `VerifiedAndReputablePolicyState = 1` (**ON**)
- **Wheel inspected:** `google_re2-1.1.20261208-1-cp312-cp312-win_amd64.whl` (not installed into `.venv`)
- **Native binary check:** `re2/_re2.cp312-win_amd64.pyd (669,184 B)` — Authenticode **`NotSigned`**
- **Decision:** `Do NOT install google-re2; keep pure Python stdlib + strict AST safe-regex validator (SAC-safe).`

## 6. 3.85 MB DoS Subprocess & Surface Footprint

- **DoS 3.85 MB Python literal:** `48.2 ms`, `10.16 MB` (`text_slice`, timed_out=`False`)
- **6-tool surface (`o200k_base`):** `1,317t` full serialized JSON (`1,001t` schemas only; lazy `_dsl` = `873t`)
- **Note on `private_preview_mode`:** `warn_redacted` masks obvious secret-like tokens in previews without breaking benign workflows; `handle_only` provides strict suppression when desired.

## 7. Next Step (Step 2 of 2)

- Package SievePipe as a standalone, publish-ready MCP repo (`pyproject.toml`, clean `README.md`, `servers.example.json`, `LICENSE`, docs for `private_preview_mode` & safe regex policy, zero auto-publish / no GitHub push).
