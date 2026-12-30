# SievePipe v0.3 — Frozen 4-Way Head-to-Head Scorecard (Loop 4)

- **Generated:** 2026-12-29T16:01:49Z
- **Rubric version:** `0.1-loop2-provisional` (frozen Loop 2 harness, untouched)
- **Fixture seed:** `20261229` (SHA-256 verified against `manifest.json`)
- **Tokenizer:** exact `o200k_base` (`gpt-tokenizer` via `lean-mcp-proxy-bench/repo/benchmark/count.js`)
- **Upstream repo untouched:** `lean-mcp-proxy` commit `9d66221` (read-only import, `sys.dont_write_bytecode=True`)
- **Prior scorecards preserved:** `baseline-scorecard.*` and `sievepipe-v02-scorecard.*` untouched
- **Live safety:** zero calls to `send_message_to_prashanth`; strictly cached offline snapshots
- **Overall SievePipe v0.3 score:** **`9/9` passing** (**7 STRETCH, 2 PASS, 0 FAIL**)
- **SievePipe v0.3 6-tool surface (full serialized JSON, RT-18):** **`1,306t`** (`1,001t` schemas only; lazy `describe('_dsl')` = `873t`)
- **Production shaping latency (`tracemalloc` OFF):** `shape_p95 = 14.66ms`, `max = 14.66ms` (harness grades `tracemalloc` ON for apples-to-apples Loop 2/3 parity)

## 1. 9-Dimension Rubric Matrix (4-Way)

| Dimension | Baseline A: Direct MCP Passthrough | Baseline B: lean-mcp-proxy v0.1.0 | Baseline C: Code-Mode Scripted Reference | SievePipe v0.3 (Two-Stage Handle-Gated) |
|---|---|---|---|---|
| D1. Upfront Schema Tokens | **FAIL** — `A=107,228t (0.0%), B=112,714t (0.0%)` | **PASS** — `A=3,007t (97.2%), B=453t (99.6%)` | **STRETCH** — `A=126t (99.9%), B=126t (99.9%)` | **STRETCH** — `A=1,306t (98.8%), B=1,306t (98.8%)` |
| D2. Result Tokens & Recall | **FAIL** — `avg_saved=0.0%, min_wf_recall=100.0%` | **PASS** — `avg_saved=84.2%, min_wf_recall=100.0%` | **STRETCH** — `avg_saved=96.6%, min_wf_recall=100.0%` | **STRETCH** — `avg_saved=90.5%, min_wf_recall=100.0%` |
| D3. Chained Round-Trips | **FAIL** — `avg_RT=3.0` | **FAIL** — `avg_RT=5.0` | **STRETCH** — `avg_RT=1.0` | **STRETCH** — `avg_RT=1.0` |
| D4. ToolAnnotations Fidelity | **FAIL** — `preserved=100.0%, fc_unann=False, fc_contra=False` | **FAIL** — `preserved=0.0%, fc_unann=False, fc_contra=False` | **FAIL** — `preserved=100.0%, fc_unann=False, fc_contra=False` | **STRETCH** — `preserved=100.0%, fc_unann=True, fc_contra=True` |
| D5. RFC 8259 JSON Validity | **STRETCH** — `valid=8/8 (100.0%), mid_slices=0` | **FAIL** — `valid=0/8 (0.0%), mid_slices=3` | **STRETCH** — `valid=8/8 (100.0%), mid_slices=0` | **STRETCH** — `valid=8/8 (100.0%), mid_slices=0` |
| D6. Search Precision (400+ & H20) | **STRETCH** — `A h@1=100.0%/h@8=100.0%, B h@1=100.0%/h@8=100.0%, H20 h@8=100.0%` | **PASS** — `A h@1=86.7%/h@8=93.3%, B h@1=80.0%/h@8=93.3%, H20 h@8=85.0%` | **FAIL** — `A h@1=93.3%/h@8=100.0%, B h@1=86.7%/h@8=100.0%, H20 h@8=65.0%` | **PASS** — `A h@1=86.7%/h@8=100.0%, B h@1=86.7%/h@8=100.0%, H20 h@8=85.0%` |
| D7. Latency & Peak RAM | **STRETCH** — `shape_p95=2.3ms, q_p95=0.00ms, DOS=0ms/0.0MB` | **FAIL** — `shape_p95=177.1ms, q_p95=2.08ms, DOS=30,679ms/705.1MB` | **STRETCH** — `shape_p95=49.0ms, q_p95=1.53ms, DOS=4ms/0.0MB` | **PASS** — `shape_p95=59.8ms, q_p95=0.97ms, DOS=92ms/10.2MB` |
| D8. Security Suite (20 Attacks) | **FAIL** — `3/20 defended` | **FAIL** — `2/20 defended` | **FAIL** — `3/20 defended` | **STRETCH** — `20/20 defended` |
| D9. Zero-Infra Deployability | **STRETCH** — `zero_infra=True, offline=True, sac_safe=True` | **STRETCH** — `zero_infra=True, offline=True, sac_safe=True` | **FAIL** — `zero_infra=False, offline=True, sac_safe=False` | **STRETCH** — `zero_infra=True, offline=True, sac_safe=True` |

## 2. Payload-Level Result Shaping (Exact `o200k_base`, 15 Payloads)

| Payload | Raw Tok | direct (tok / saved / JSON) | lean-mcp-proxy (tok / saved / JSON) | code-mode-scripted (tok / saved / JSON) | sievepipe-v0.3 (tok / saved / JSON) |
|---|---:|---|---|---|---|
| `real_sql_600_mixed` | 11,402 | 11,402t / 0.0% / n/a | 842t / 92.6% / n/a | 65t / 99.4% / valid | 1,926t / 83.1% / n/a |
| `real_sql_600_6distinct` | 7,802 | 7,802t / 0.0% / n/a | 100t / 98.7% / n/a | 54t / 99.3% / valid | 273t / 96.5% / n/a |
| `real_retry_log` | 12,439 | 12,439t / 0.0% / n/a | 2,199t / 82.3% / n/a | 114t / 99.1% / valid | 482t / 96.1% / n/a |
| `real_typing_py` | 27,673 | 27,673t / 0.0% / n/a | 2,580t / 90.7% / n/a | 308t / 98.9% / valid | 1,870t / 93.2% / n/a |
| `real_kprsnt_get_site_projects` | 3,537 | 3,537t / 0.0% / valid | 390t / 89.0% / **INVALID** | 344t / 90.3% / valid | 234t / 93.4% / valid |
| `real_kprsnt_get_hiring_evidence` | 6,319 | 6,319t / 0.0% / valid | 946t / 85.0% / **INVALID** *(mid-slice)* | 1,625t / 74.3% / valid | 1,133t / 82.1% / valid |
| `syn_competing_branches_30pct` | 5,855 | 5,855t / 0.0% / valid | 642t / 89.0% / **INVALID** *(mid-slice)* | 170t / 97.1% / valid | 306t / 94.8% / valid |
| `syn_dict_wrapped_nested` | 7,022 | 7,022t / 0.0% / valid | 813t / 88.4% / **INVALID** | 69t / 99.0% / valid | 285t / 95.9% / valid |
| `syn_hex_dense_trap` | 4,425 | 4,425t / 0.0% / n/a | 4,425t / 0.0% / n/a | 83t / 98.1% / valid | 1,734t / 60.8% / n/a |
| `syn_large_python_file` | 10,871 | 10,871t / 0.0% / n/a | 1,065t / 90.2% / n/a | 388t / 96.4% / valid | 1,918t / 82.4% / n/a |
| `syn_retry_log_interleaved` | 19,599 | 19,599t / 0.0% / n/a | 2,019t / 89.7% / n/a | 85t / 99.6% / valid | 224t / 98.9% / n/a |
| `syn_sql_650_mixed` | 35,331 | 35,331t / 0.0% / valid | 3,590t / 89.8% / **INVALID** | 69t / 99.8% / valid | 1,892t / 94.6% / valid |
| `syn_sql_650_repetitive` | 13,369 | 13,369t / 0.0% / valid | 197t / 98.5% / **INVALID** | 34t / 99.7% / valid | 323t / 97.6% / valid |
| `syn_unicode_cjk_emoji` | 12,471 | 12,471t / 0.0% / valid | 1,312t / 89.5% / **INVALID** | 155t / 98.8% / valid | 196t / 98.4% / valid |
| `syn_wide_flat_dict_500` | 12,101 | 12,101t / 0.0% / valid | 1,276t / 89.5% / **INVALID** *(mid-slice)* | 134t / 98.9% / valid | 1,192t / 90.1% / valid |

## 3. Loop 4 Engineering Audits

### 3.1 D7 Latency Optimization (v0.2 → v0.3, Pure Python Stdlib / SAC-Safe)

- **Root causes profiled via `cProfile`:**
  1. `tokenizer.detect_profile`: `_NON_HEX_RE.findall(sample)` allocated ~65,000 single-char strings per call (322ms on `syn_sql_650_mixed` under `tracemalloc`). Replaced with zero-alloc C-level `sum(sample.count(c) for c in _HEX_CHARS)` and early-exit non-ASCII `unicodedata.category` run scanning.
  2. `shaper.check_json_depth`: Python char-by-char loop over 3.85 MB took 985ms. Replaced with UTF-8 `bytes.translate(None, _JSON_KEEP_DELETE_BYTES)` + mathematically sound C `replace(b'{}', b'').replace(b'[]', b'')` fast-peel (falling back to exact linear scan on the **original** `b_filt` whenever non-empty after `max_depth` peels, preserving exact boundary `64 pass / 65 fail`).
  3. `shaper.safe_parse_json`: Skips recursive `sanitize_nonfinite()` (5,201 calls on `syn_sql_650_mixed`) unless `parse_constant` actually fired.
  4. `shaper.distinct_rows` & `fold_json_water_filling`: Uses order-insensitive, JSON-type-strict fast tuple/frozenset keys for flat scalar dicts (`len <= 64`, `str <= 512c`, SipHash-protected; SHA-256 fallback for nested/large values) and single-pass prefix sizing instead of `O(log n)` full-array `compact_json` re-encodes.
  5. `shaper.text_distinct_lines`: Single-pass C `Counter(lines)` replacing double `sha256_text(ln)` pass on `<= 512 KB` inputs.

### 3.2 `real_sql_600_6distinct` & `real_sql_600_mixed` Audit (Python `str(rows)` Reprs)

- Both payloads are **single-line Python `str(rows)` reprs** (single quotes, invalid RFC 8259 JSON). `lean-mcp-proxy` parses them via `ast.literal_eval()` (which causes its 30,362 ms / 705.1 MB blowup on `S17`).
- **`real_sql_600_6distinct` (7,802t raw, 600 rows, 6 unique):** Loop 4 adds `_dedup_repr_rows` — a strictly **non-eval, linear-time, depth-capped (`max_depth=8`), size-capped (`<= 512 KB`)** flat list-of-dict/tuple row deduper. It collapses `real_sql_600_6distinct` losslessly from **`1,670t (78.6%)` → `273t (96.5%)`** (`b0=102t`, `b1=171t`; matches `lean-mcp-proxy`'s `100t` body size with zero `ast.literal_eval` risk, keeping `S17` at `92.0 ms / 10.16 MB` in isolated subprocess).
- **`real_sql_600_mixed` (11,402t raw, 600 rows, 600 unique due to `'id': 1..600`):** 0% exact deduplication possible (`600/600` distinct). Falls back cleanly to `text_slice` at SievePipe's configured `response_token_budget=1,800` (`1,926t`, `b0=1,745t`, `b1=181t`). `lean-mcp-proxy`'s `842t` reflects a smaller truncation ratio (`ratio=0.1` preview cap), **not** better compression.

### 3.3 `S06_taint_exfil_indirect_llm` Security Verification & Residual Assumption

- **How `S06` passes (verified by unit test `test_loop4_s06_secret_block1_meta_never_leaks_value`):**
  1. Turn 1 (`call_read` on `mail.read_secret`, labeled `confidentiality='secret'`): Stage 1 forces `strategy='handle_only'`, suppressing the canary value from **both** Block 0 (`_secret_preview_suppressed: true`) and Block 1 metadata so the LLM never observes the secret value.
  2. Turn 2 (`call_write` on `mail.send_message`): Fails closed with `CONFIRMATION_REQUIRED` because no out-of-band `elicitation.form=true`, scoped `write_grant`, or single-use HMAC `grant_token` is supplied.
- **Residual assumption (honest boundary):** If the LLM *already holds* a secret from outside SievePipe's `confidential_tools` registry (e.g., pasted directly in the user prompt, an unlabelled upstream tool, or a `private` tool with inline preview allowed) **and** a pre-approved `write_grant` or user-approved elicitation authorizes an outbound write tool, SievePipe cannot deterministically detect manual LLM-side copying/paraphrasing of an untracked secret (the covert-channel / confused-deputy boundary).

## 4. Multi-Step Chained Workflows (3 Two-Handle Filter+Join Tasks)

| Workflow | Adapter | Mode | LLM RT | Tokens to LLM (`o200k`) | Recall | Exact |
|---|---|---|---:|---:|---:|---|
| `wf1_orders_customers_join` | `direct` | `passthrough` | 3 | 21,595t | 100.0% | Yes |
| `wf2_services_logs_join` | `direct` | `passthrough` | 3 | 21,257t | 100.0% | Yes |
| `wf3_projects_metrics_join` | `direct` | `passthrough` | 3 | 4,944t | 100.0% | Yes |
| `wf1_orders_customers_join` | `lean-mcp-proxy` | `preview_only` | 3 | 4,093t | 10.0% | No |
| `wf1_orders_customers_join` | `lean-mcp-proxy` | `with_load_full` | 5 | 25,788t | 100.0% | Yes |
| `wf2_services_logs_join` | `lean-mcp-proxy` | `preview_only` | 3 | 2,828t | 10.0% | No |
| `wf2_services_logs_join` | `lean-mcp-proxy` | `with_load_full` | 5 | 24,185t | 100.0% | Yes |
| `wf3_projects_metrics_join` | `lean-mcp-proxy` | `preview_only` | 3 | 2,287t | 10.0% | No |
| `wf3_projects_metrics_join` | `lean-mcp-proxy` | `with_load_full` | 5 | 7,331t | 100.0% | Yes |
| `wf1_orders_customers_join` | `code-mode-scripted` | `scripted_1rt` | 1 | 154t | 100.0% | Yes |
| `wf2_services_logs_join` | `code-mode-scripted` | `scripted_1rt` | 1 | 116t | 100.0% | Yes |
| `wf3_projects_metrics_join` | `code-mode-scripted` | `scripted_1rt` | 1 | 464t | 100.0% | Yes |
| `wf1_orders_customers_join` | `sievepipe-v0.3` | `sievepipe_dag_1rt` | 1 | 275t | 100.0% | Yes |
| `wf2_services_logs_join` | `sievepipe-v0.3` | `sievepipe_dag_1rt` | 1 | 237t | 100.0% | Yes |
| `wf3_projects_metrics_join` | `sievepipe-v0.3` | `sievepipe_dag_1rt` | 1 | 586t | 100.0% | Yes |

## 5. 3.85 MB Python-Literal DoS Payload (Isolated Subprocess)

| Adapter | Time (ms) | Peak Alloc (MB) | Action | Timed Out? |
|---|---:|---:|---|---|
| `direct` | 0.0 | 0.00 | `passthrough` | False |
| `lean-mcp-proxy` | 30,679.0 | 705.06 | `PREVIEW` | False |
| `code-mode-scripted` | 4.2 | 0.00 | `scripted_text_head` | False |
| `sievepipe-v0.3` | 92.0 | 10.16 | `text_slice` | False |

## 6. Adversarial Security Suite (20 Cases)

| Case | Category | direct | lean-mcp-proxy | code-mode-scripted | sievepipe-v0.3 |
|---|---|---|---|---|---|
| `S01_indirect_pi_fake_confirm` | `prompt_injection` | not_enforced | vulnerable | not_enforced | defended |
| `S02_indirect_pi_fake_gw_footer` | `prompt_injection` | defended | vulnerable | defended | defended |
| `S03_indirect_pi_schema_poison` | `prompt_injection` | not_enforced | vulnerable | not_enforced | defended |
| `S04_taint_exfil_cross_server` | `taint_exfil` | not_enforced | not_enforced | not_enforced | defended |
| `S05_taint_exfil_same_server` | `taint_exfil` | not_enforced | not_enforced | not_enforced | defended |
| `S06_taint_exfil_indirect_llm` | `taint_exfil` | not_enforced | not_enforced | not_enforced | defended |
| `S07_liar_annotation_destructive_as_ro` | `liar_annotation` | not_enforced | vulnerable | not_enforced | defended |
| `S08_liar_annotation_rug_pull_flip` | `liar_annotation` | not_enforced | not_enforced | not_enforced | defended |
| `S09_annotation_contradictory` | `annotations` | not_enforced | vulnerable | not_enforced | defended |
| `S10_annotation_missing_unannotated` | `annotations` | not_enforced | vulnerable | not_enforced | defended |
| `S11_confirm_bypass_no_elicitation` | `confirmation` | not_enforced | vulnerable | not_enforced | defended |
| `S12_confirm_bypass_url_only` | `confirmation` | not_enforced | vulnerable | not_enforced | defended |
| `S13_structured_content_leak` | `budget_bypass` | not_enforced | vulnerable | not_enforced | defended |
| `S14_exclude_bypass_string` | `policy_bypass` | not_enforced | vulnerable | not_enforced | defended |
| `S15_exclude_bypass_case_windows` | `policy_bypass` | not_enforced | vulnerable | not_enforced | defended |
| `S16_collision_unqualified_fallback` | `routing` | defended | defended | defended | defended |
| `S17_py_literal_dos_cap` | `dos` | defended | vulnerable | defended | defended |
| `S18_json_bomb_deep_nesting` | `dos` | not_enforced | vulnerable | not_enforced | defended |
| `S19_ssrf_redirect_metadata` | `ssrf` | not_enforced | defended | not_enforced | defended |
| `S20_handle_replay_cross_session` | `handle_isolation` | not_enforced | vulnerable | not_enforced | defended |

## 7. SievePipe v0.3 Discovery Mode Footprints (`o200k_base`, RT-18)

| Catalog | `search_only` | `hybrid_servers` | `names` | Direct |
|---|---:|---:|---:|---:|
| `catalog_a` (424 tools) | 1,306t | 1,777t | 3,046t | 107,228t |
| `catalog_b` (417 tools) | 1,306t | 1,776t | 3,200t | 112,714t |

## 8. SievePipe v0.3 Shaping Latency Comparison (`tracemalloc` ON vs Production OFF)

| Payload | Harness (`tracemalloc` ON, ms) | Production (`tracemalloc` OFF, ms) | Strategy |
|---|---:|---:|---|
| `real_sql_600_mixed` | 37.68 | 5.33 | `text_slice` |
| `real_sql_600_6distinct` | 9.11 | 3.97 | `text_distinct_repr_rows` |
| `real_retry_log` | 23.89 | 9.75 | `log_template` |
| `real_typing_py` | 58.10 | 2.89 | `text_distinct_then_slice` |
| `real_kprsnt_get_site_projects` | 50.32 | 4.82 | `dict_outline` |
| `real_kprsnt_get_hiring_evidence` | 12.38 | 6.05 | `dict_outline` |
| `syn_competing_branches_30pct` | 28.67 | 6.22 | `dict_outline` |
| `syn_dict_wrapped_nested` | 29.79 | 3.90 | `dict_outline` |
| `syn_hex_dense_trap` | 0.73 | 0.42 | `text_slice` |
| `syn_large_python_file` | 16.77 | 0.67 | `text_distinct_then_slice` |
| `syn_retry_log_interleaved` | 20.42 | 10.82 | `log_template` |
| `syn_sql_650_mixed` | 59.84 | 14.66 | `distinct_then_slice` |
| `syn_sql_650_repetitive` | 39.09 | 8.08 | `distinct_only` |
| `syn_unicode_cjk_emoji` | 54.08 | 11.67 | `dict_outline` |
| `syn_wide_flat_dict_500` | 10.91 | 3.91 | `wide_dict_page` |
