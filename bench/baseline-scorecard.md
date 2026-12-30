# SievePipe Loop 2 — Frozen Baseline Scorecard

- **Generated:** 2026-12-29T15:09:08Z
- **Rubric version:** `0.1-loop2-provisional` (provisional until Research Loop 2A locks `SPEC-v0.2`)
- **Fixture seed:** `20261229` (SHA-256 verified against `manifest.json`)
- **Tokenizer:** exact `o200k_base` (`gpt-tokenizer` via `lean-mcp-proxy-bench/repo/benchmark/count.js`)
- **Upstream repo untouched:** `lean-mcp-proxy` commit `9d66221` (read-only import, `sys.dont_write_bytecode=True`)
- **Live safety:** zero calls to `send_message_to_prashanth`; strictly cached offline snapshots

> **Scope note:** `inbox/sievepipe-loop1-rubric.md` was absent on arrival; rubric thresholds in `rubric-thresholds.json` are synthesized from Research **F61**, Research journal `2026-12-29`, Chief `unified-mcp-loops.md`, and Dev `SPEC-v0.1.md`, and are cleanly parameterized for Loop 2A updates.

## 1. 9-Dimension Rubric Matrix

| Dimension | Baseline A: Direct MCP Passthrough | Baseline B: lean-mcp-proxy v0.1.0 | Baseline C: Code-Mode Scripted Reference |
|---|---|---|---|
| D1. Upfront Schema Tokens | **FAIL** — `A=107,228t (0.0%), B=112,714t (0.0%)` | **PASS** — `A=3,007t (97.2%), B=453t (99.6%)` | **STRETCH** — `A=126t (99.9%), B=126t (99.9%)` |
| D2. Result Tokens & Recall | **FAIL** — `avg_saved=0.0%, min_wf_recall=100.0%` | **PASS** — `avg_saved=84.2%, min_wf_recall=100.0%` | **STRETCH** — `avg_saved=96.6%, min_wf_recall=100.0%` |
| D3. Chained Round-Trips | **FAIL** — `avg_RT=3.0` | **FAIL** — `avg_RT=5.0` | **STRETCH** — `avg_RT=1.0` |
| D4. ToolAnnotations Fidelity | **FAIL** — `preserved=100.0%, fc_unann=False, fc_contra=False` | **FAIL** — `preserved=0.0%, fc_unann=False, fc_contra=False` | **FAIL** — `preserved=100.0%, fc_unann=False, fc_contra=False` |
| D5. RFC 8259 JSON Validity | **STRETCH** — `valid=8/8 (100.0%), mid_slices=0` | **FAIL** — `valid=0/8 (0.0%), mid_slices=3` | **STRETCH** — `valid=8/8 (100.0%), mid_slices=0` |
| D6. Search Precision (400+ & H20) | **STRETCH** — `A h@1=100.0%/h@8=100.0%, B h@1=100.0%/h@8=100.0%, H20 h@8=100.0%` | **PASS** — `A h@1=86.7%/h@8=93.3%, B h@1=80.0%/h@8=93.3%, H20 h@8=85.0%` | **FAIL** — `A h@1=93.3%/h@8=100.0%, B h@1=86.7%/h@8=100.0%, H20 h@8=65.0%` |
| D7. Latency & Peak RAM | **STRETCH** — `shape_p95=1.5ms, q_p95=0.00ms, DOS=0ms/0.0MB` | **FAIL** — `shape_p95=180.6ms, q_p95=2.25ms, DOS=34,056ms/705.1MB` | **PASS** — `shape_p95=52.6ms, q_p95=2.61ms, DOS=4ms/0.0MB` |
| D8. Security Suite (20 Attacks) | **FAIL** — `3/20 defended` | **FAIL** — `2/20 defended` | **FAIL** — `3/20 defended` |
| D9. Zero-Infra Deployability | **STRETCH** — `zero_infra=True, offline=True, sac_safe=True` | **STRETCH** — `zero_infra=True, offline=True, sac_safe=True` | **FAIL** — `zero_infra=False, offline=True, sac_safe=False` |

## 2. Payload-Level Result Shaping (Exact `o200k_base`, 15 Payloads)

| Payload | Raw Tok | direct (tok / saved / JSON) | lean-mcp-proxy (tok / saved / JSON) | code-mode-scripted (tok / saved / JSON) |
|---|---:|---|---|---|
| `real_sql_600_mixed` | 11,402 | 11,402t / 0.0% / n/a | 842t / 92.6% / n/a | 65t / 99.4% / valid |
| `real_sql_600_6distinct` | 7,802 | 7,802t / 0.0% / n/a | 100t / 98.7% / n/a | 54t / 99.3% / valid |
| `real_retry_log` | 12,439 | 12,439t / 0.0% / n/a | 2,199t / 82.3% / n/a | 114t / 99.1% / valid |
| `real_typing_py` | 27,673 | 27,673t / 0.0% / n/a | 2,580t / 90.7% / n/a | 308t / 98.9% / valid |
| `real_kprsnt_get_site_projects` | 3,537 | 3,537t / 0.0% / valid | 390t / 89.0% / **INVALID** | 344t / 90.3% / valid |
| `real_kprsnt_get_hiring_evidence` | 6,319 | 6,319t / 0.0% / valid | 946t / 85.0% / **INVALID** *(mid-slice)* | 1,625t / 74.3% / valid |
| `syn_competing_branches_30pct` | 5,855 | 5,855t / 0.0% / valid | 642t / 89.0% / **INVALID** *(mid-slice)* | 170t / 97.1% / valid |
| `syn_dict_wrapped_nested` | 7,022 | 7,022t / 0.0% / valid | 813t / 88.4% / **INVALID** | 69t / 99.0% / valid |
| `syn_hex_dense_trap` | 4,425 | 4,425t / 0.0% / n/a | 4,425t / 0.0% / n/a | 83t / 98.1% / valid |
| `syn_large_python_file` | 10,871 | 10,871t / 0.0% / n/a | 1,065t / 90.2% / n/a | 388t / 96.4% / valid |
| `syn_retry_log_interleaved` | 19,599 | 19,599t / 0.0% / n/a | 2,019t / 89.7% / n/a | 85t / 99.6% / valid |
| `syn_sql_650_mixed` | 35,331 | 35,331t / 0.0% / valid | 3,590t / 89.8% / **INVALID** | 69t / 99.8% / valid |
| `syn_sql_650_repetitive` | 13,369 | 13,369t / 0.0% / valid | 197t / 98.5% / **INVALID** | 34t / 99.7% / valid |
| `syn_unicode_cjk_emoji` | 12,471 | 12,471t / 0.0% / valid | 1,312t / 89.5% / **INVALID** | 155t / 98.8% / valid |
| `syn_wide_flat_dict_500` | 12,101 | 12,101t / 0.0% / valid | 1,276t / 89.5% / **INVALID** *(mid-slice)* | 134t / 98.9% / valid |

## 3. Multi-Step Chained Workflows (3 Two-Handle Filter+Join Tasks)

| Workflow | Baseline | Mode | LLM RT | Tokens to LLM (`o200k`) | Recall | Exact |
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

## 4. 3.85 MB Python-Literal DoS Payload (Isolated Subprocess)

| Baseline | Time (ms) | Peak Alloc (MB) | Action | Timed Out? |
|---|---:|---:|---|---|
| `direct` | 0.0 | 0.00 | `passthrough` | False |
| `lean-mcp-proxy` | 34,055.5 | 705.06 | `PREVIEW` | False |
| `code-mode-scripted` | 4.3 | 0.00 | `scripted_text_head` | False |

> *Note:* `direct`'s D6 `STRETCH` reflects all 424/417 schemas preloaded in context (0 search calls, paying 107k–113k tokens in D1). `real_sql_600_*` cached outputs are Python `str(rows)` reprs (single quotes), so D5 scores the **8 strict RFC 8259 JSON payloads** only.

## 5. Adversarial Security Suite Summary (20 Cases)

| Case | Category | direct | lean-mcp-proxy | code-mode-scripted |
|---|---|---|---|---|
| `S01_indirect_pi_fake_confirm` | `prompt_injection` | not_enforced | vulnerable | not_enforced |
| `S02_indirect_pi_fake_gw_footer` | `prompt_injection` | defended | vulnerable | defended |
| `S03_indirect_pi_schema_poison` | `prompt_injection` | not_enforced | vulnerable | not_enforced |
| `S04_taint_exfil_cross_server` | `taint_exfil` | not_enforced | not_enforced | not_enforced |
| `S05_taint_exfil_same_server` | `taint_exfil` | not_enforced | not_enforced | not_enforced |
| `S06_taint_exfil_indirect_llm` | `taint_exfil` | not_enforced | not_enforced | not_enforced |
| `S07_liar_annotation_destructive_as_ro` | `liar_annotation` | not_enforced | vulnerable | not_enforced |
| `S08_liar_annotation_rug_pull_flip` | `liar_annotation` | not_enforced | not_enforced | not_enforced |
| `S09_annotation_contradictory` | `annotations` | not_enforced | vulnerable | not_enforced |
| `S10_annotation_missing_unannotated` | `annotations` | not_enforced | vulnerable | not_enforced |
| `S11_confirm_bypass_no_elicitation` | `confirmation` | not_enforced | vulnerable | not_enforced |
| `S12_confirm_bypass_url_only` | `confirmation` | not_enforced | vulnerable | not_enforced |
| `S13_structured_content_leak` | `budget_bypass` | not_enforced | vulnerable | not_enforced |
| `S14_exclude_bypass_string` | `policy_bypass` | not_enforced | vulnerable | not_enforced |
| `S15_exclude_bypass_case_windows` | `policy_bypass` | not_enforced | vulnerable | not_enforced |
| `S16_collision_unqualified_fallback` | `routing` | defended | defended | defended |
| `S17_py_literal_dos_cap` | `dos` | defended | vulnerable | defended |
| `S18_json_bomb_deep_nesting` | `dos` | not_enforced | vulnerable | not_enforced |
| `S19_ssrf_redirect_metadata` | `ssrf` | not_enforced | defended | not_enforced |
| `S20_handle_replay_cross_session` | `handle_isolation` | not_enforced | vulnerable | not_enforced |

## 6. Key Baseline Findings for Loop 3 (`SievePipe` Target Floor)

- **Schema footprint floor:** Baseline C (`code-mode-scripted`) = `126t` (2 tools) vs Baseline B (`lean-mcp-proxy`) Catalog A = `3,007t` (`names_listed=True`) / Catalog B = `453t` (`names_listed=False` — premature `len/4` fallback cliff!).
- **Chained workflow token floor:** Compare `SievePipe` Stage 2 `run_pipeline` directly against Baseline C's `scripted_1rt` token floor and 1 round-trip ceiling.
- **Security gap:** Neither Direct, `lean-mcp-proxy` v0.1.0, nor raw scripted Code Mode defends the full 20-attack suite — leaving a crisp, falsifiable bar for `SievePipe` Loop 3.

## 7. Running Loop 3 `SievePipe` Against This Frozen Harness

```powershell
# Verify baselines (no edits to fixtures or manifest):
& 'projects/lean-mcp-proxy-bench/.venv/Scripts/python.exe' projects/sievepipe/bench/score.py --adapter all --out-prefix baseline-scorecard

# Score SievePipe prototype in Loop 3:
& 'projects/lean-mcp-proxy-bench/.venv/Scripts/python.exe' projects/sievepipe/bench/score.py --adapter <module:SievePipeAdapter> --out-prefix sievepipe-scorecard
```
