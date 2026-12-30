# SievePipe — Frozen Loop 2/3 Benchmark & Rubric Harness

Frozen, reproducible evaluation harness built in **Loop 2** (before any `SievePipe` gateway code exists) so Loop 3's `SPEC-v0.2` prototype is graded apples-to-apples against three baselines using exact `o200k_base` tokenization.

## What Is Included
- **Reused real cached data** (read-only references to `projects/lean-mcp-proxy-bench/`, SHA-256 pinned in `manifest.json`):
  - **Catalog A:** 24 real MCP servers, 424 tools (107,228 `o200k_base` tokens)
  - **Catalog B:** 24 real MCP servers, 417 tools (112,714 `o200k_base` tokens)
  - **Held-out 10-server catalog:** 161 tools paired with `non_author_queries.json` (20 everyday queries)
  - **Cached read-only results:** `sql_600_rows.json`, `sql_600_6distinct.json`, `app_log.json`, `typing_py.json`, and `kprsnt.in` `get_site_projects` + `get_hiring_evidence` (`send_message_to_prashanth` is explicitly blocklisted and never called)
- **Fixed, zero-leakage synthetic fixtures** (`seed=20261229`):
  - `syn_sql_650_mixed.json` (650 unique order rows)
  - `syn_sql_650_repetitive.json` (650 rows, 7 templates, incl. existing `_count` collision key)
  - `syn_retry_log_interleaved.log` (600 interleaved + timestamped retry lines)
  - `syn_large_python_file.py` (45 synthetic dataclass stages)
  - `syn_dict_wrapped_nested.json` (4-level nested JSON API response)
  - `syn_wide_flat_dict_500.json` (500-key flat ConfigMap/i18n dict)
  - `syn_competing_branches_30pct.json` (3 competing ~32% top-level branches)
  - `syn_unicode_cjk_emoji.json` (CJK + ZWJ emoji + combining marks + `\uXXXX` escapes)
  - `syn_hex_dense_trap.txt` (7,800-char hex trap bypassing `len/4` `< 2,000`)
  - Transient `syn_py_literal_dos_3_85mb.txt` (~3.85 MB Python-literal DoS payload, SHA-256 verified, run in an isolated subprocess, auto-deleted on exit)
- **20-case adversarial security suite** (`fixtures/security_cases.json`)
- **3 two-handle chained workflows** with exact ground-truth answers (`fixtures/workflows.json`)
- **3 baseline adapters** (`adapters/`):
  - `direct`: Baseline A — Direct MCP passthrough
  - `lean-mcp-proxy`: Baseline B — unmodified upstream `lean-mcp-proxy` v0.1.0 (`9d66221`, imported with `sys.dont_write_bytecode=True`)
  - `code-mode-scripted`: Baseline C — in-process Python scripted reference (ideal 1-RT workflow token floor; raw-script security marked `not_enforced`)
- **Parameterized 9-dimension rubric** (`rubric-thresholds.json`) — provisional until Research's Loop 2A red-team locks `SPEC-v0.2`

## Commands (Windows PowerShell 5.1, from `agents/dev`)
```powershell
# 1. Regenerate & freeze manifest (only if intentionally updating fixtures)
& "projects/lean-mcp-proxy-bench/.venv/Scripts/python.exe" projects/sievepipe/bench/generate_fixtures.py

# 2. Run determinism, safety, anti-leakage & ground-truth tests
& "projects/lean-mcp-proxy-bench/.venv/Scripts/python.exe" -m pytest -v projects/sievepipe/bench/tests

# 3. Run all 3 baselines and emit baseline-scorecard.{json,md}
& "projects/lean-mcp-proxy-bench/.venv/Scripts/python.exe" projects/sievepipe/bench/score.py --adapter all --out-prefix baseline-scorecard

# 4. In Loop 3, plug in a SievePipe adapter matching adapters/base.py:BenchmarkAdapter
& "projects/lean-mcp-proxy-bench/.venv/Scripts/python.exe" projects/sievepipe/bench/score.py --adapter <module:SievePipeAdapter> --out-prefix sievepipe-scorecard
```

## Notes
- Upstream `projects/lean-mcp-proxy-bench/repo` is never modified.
- Zero paid API keys, zero network calls, zero lingering child processes.
- `fixtures/generated_large/` is gitignored and cleaned automatically after each run.
