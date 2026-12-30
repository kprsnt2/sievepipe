# SievePipe v0.4 — Live Transport Wiring & Real LLM DSL Trial Report

- **Generated:** 2026-12-30 (UTC)
- **Prior scorecards preserved intact:** `baseline-scorecard.*`, `sievepipe-v02-scorecard.*`, `sievepipe-v03-scorecard.*`
- **Test suites:** **`82/82` passing** (`72/72` `projects/sievepipe/tests`, `10/10` `projects/sievepipe/bench/tests`)
- **Runtime stack:** Pure Python 3.12 stdlib + `jsonschema` (zero unsigned native binaries; Windows 11 Smart App Control safe)
- **Safety boundary:** **`kprsnt.send_message_to_prashanth` was NEVER called** (blocked by `server_deny` -> `TOOL_DENIED` + explicit runtime assertion)
- **Lingering child processes:** `0` verified via `Get-CimInstance Win32_Process`

## 1. Live Outbound Transport Wiring (#1)

New modules under `agents/dev/projects/sievepipe/src/sievepipe/`:
- `http_client.py` — `PinnedHTTPConnection`, `PinnedHTTPSConnection`, `PinnedStreamableHttpClient`:
  - Resolves and validates **all** DNS records once via `resolve_and_pin_target`, opens raw TCP socket directly to `(pinned.address, pinned.port)` with `pinned.family` (zero second DNS lookup — eliminates DNS-rebinding TOCTOU).
  - Wraps TLS with `server_hostname=pinned.hostname` (preserves SNI & cert hostname verification) and sends explicit `Host` header (`skip_host=True`).
  - Strictly `follow_redirects=false` (301/302/303/307/308 raise `SSRFError` and close socket).
  - Rejects CR/LF/NUL in raw URL **before** `urllib.parse.urlparse` (catches Python 3.12 silent WHATWG stripping) and in all outgoing/incoming headers (`mcp-session-id` included).
  - Sends `Accept-Encoding: gzip, deflate, identity` (no `br`), enforces decompressed streaming byte cap via `read_bounded_stream` (aborts gzip bombs mid-stream), fast-rejects oversized `Content-Length`, parses `text/event-stream` SSE & JSON-RPC responses, follows `nextCursor` pagination, and redacts secrets in errors.
- `stdio_client.py` — `StdioUpstreamClient`:
  - Resolves commands via `shutil.which` (Windows-safe), `shell=False`, `CREATE_NO_WINDOW`, daemon reader threads + bounded `queue.Queue` timeouts, bounded redacted stderr tail, `nextCursor` pagination, and clean terminate/kill shutdown.
- `cli.py` + `__main__.py` — runnable stdio MCP server CLI (`python -m sievepipe servers.json [--pins PATH] [--mode tofu_pin|strict_opt_in] [--check]`) compatible with Claude Code / MCP hosts (`mcpServers` format). Example config saved at `projects/sievepipe/servers.example.json`.

### Live End-to-End Results (`bench/run_live_e2e.py` → `bench/sievepipe-v04-live-e2e.json`)

| Check | Target / Tool | Status | Latency | Exact `o200k_base` / Details |
|---|---|---|---:|---|
| Startup (HTTP) | `https://kprsnt.in/api/mcp` (`v3.1.0`, `2025-11-25`) | OK | `1,816.0 ms` | Pinned IPv6 `2606:4700:3031::6815:194e`, TLS SNI preserved, 17/17 tools |
| Startup (stdio) | `mcp-server-time` (`2026.10.10`, `2025-11-25`) | OK | `778.5 ms` | 2/2 tools registered |
| Startup (stdio) | `mcp-server-git` (`2026.10.10`, `2025-11-25`) | OK | `963.2 ms` | 12/12 tools registered |
| Total 3-server startup | 31 tools (0 quarantined) | OK | `3,575.4 ms` | `discovery_mode=names`, 31 pins persisted |
| Write-tool guard | `kprsnt.send_message_to_prashanth` | **BLOCKED** | — | `error_code=TOOL_DENIED` (never called) |
| `discover` | `query="projects hiring"` | OK | `0.1 ms` | 7 hits; #1 `kprsnt.get_hiring_evidence` |
| `describe` | `kprsnt.get_site_projects` + `_dsl` | OK | `0.2 ms` | `pin_status=pinned`, `readOnlyHint=true`, `_dsl=873t` |
| `call_read` | `kprsnt.get_site_projects` | OK (2-block JSON) | `637.7 ms` | `dict_outline`, handle minted, **`4,857t → 258t` (`94.7%` saved)** |
| `call_read` | `kprsnt.get_hiring_evidence` | OK (2-block JSON) | `652.6 ms` | `dict_outline`, handle minted, **`6,319t → 1,157t` (`81.7%` saved)** |
| `call_read` | `time.get_current_time` | OK (1-block JSON) | `2.8 ms` | Passthrough `47t` |
| `call_read` | `git.git_status` | OK (1-block text) | `73.6 ms` | Passthrough `25t` |
| `query_handle` | Warm `get_site_projects` handle (`$.projects`) | OK (`1.0 RT`) | `0.4 ms` | 5 rows, `113t` |
| `run_pipeline` | Multi-server DAG (`kprsnt` + `time`) | OK (`1.0 RT`) | `629.7 ms` | Emitted `top_projects` + `utc_time`, `114t + 127t = 241t` |
| Pin persistence | Reload `pins.json` → inject desc drift | OK | — | Unmodified=`pinned`, mutated=`quarantined` (`semantic_pin_drift`) |
| Subprocess CLI | `python -m sievepipe servers.json` | OK (`exit 0`) | `3,869.3 ms` | 4/4 JSON-RPC replies, 6 tools, `discover` + `time` OK |

### Real Usability Catch Found During Live E2E
- `tools.py` advertises `run_pipeline` references as `{$gw_ref:id,path?}`, whereas `dag.py` `emit` steps require `{"out": {"from": "step_id"}}` (or `"step_id"`). Passing `$gw_ref` in `emit.outputs` triggered `KeyError: 'from'`. Worth aligning `dag.py` `emit` / `tools.py` doc in v0.5.

## 2. Real LLM DSL Trial — 12 Tasks (#2)

Runnable script: `projects/sievepipe/bench/live_llm_trial.py` (modes: `agy`, `claude`, `oracle-golden`, `malformed-recovery`).

- **Live backend availability:**
  - `claude -p --model haiku`: unavailable (`403 oauth_not_allowed_for_organization` — subscription past due). `--mode claude` uses stdin piping so it works cleanly once billing/API key is active.
  - `agy -p --effort low`: **available & executed live** across all 12 tasks (`bench/sievepipe-v04-live-llm-trial.json`).

### Headline Metrics (Exact `o200k_base` SievePipe-Side Tokens)

| Metric | Live `agy` (`--effort low`) | Oracle Golden Baseline | Malformed Recovery (12 Errors) |
|---|---:|---:|---:|
| Tasks / cases | 12 | 12 | 12 |
| Strict first-shot accuracy (attempt 0, no `_dsl`) | **`10/12 (83.3%)`** | `12/12 (100.0%)` | — |
| First DSL emission accuracy (after optional `_dsl`) | **`11/12 (91.7%)`** | `12/12 (100.0%)` | — |
| Final accuracy (≤ 2 retries) | **`12/12 (100.0%)`** | `12/12 (100.0%)` | `12/12` rejected & repaired on retry 1 |
| Total retries (avg/task) | **`1` (`0.08`)** | `0` (`0.00`) | — |
| Error-token tax (`o200k_base`) | **`46t`** (0.5% of total) | `0t` | `553t` total (`46.1t` avg/error) |
| Lazy `describe("_dsl")` fetches (`+873t` each) | **`1/12` (`+873t`, `T06`)** | `4/12` (`+3,492t`) | — |
| Cheatsheet size (`DSL_CHEATSHEET`) | `235t` | `235t` | — |
| Total prompt / call+result / grand total (`o200k`) | `5,717t` / `2,106t` / **`8,742t`** | `385t` / `2,190t` / `6,067t` | — |
| Avg round-trips vs warm-handle `1.0 RT` | **`1.17 RT`** | `1.33 RT` | — |

### Per-Task Live `agy` Results

| Task | Category | Strict 1st | 1st DSL | Final | Retries | RT | `_dsl` (+873t) | Err Tok | CLI Latency |
|---|---|---|---|---|---:|---:|---|---:|---:|
| `T01_where_pick_slice` | `filter_project` | Yes | Yes | Yes | 0 | 1.0 | No | 0 | 10.2 s |
| `T02_distinct_counts` | `dedup` | No | No | Yes | 1 | 2.0 | No | 46 | 25.8 s |
| `T03_group_agg_sum` | `aggregate` | Yes | Yes | Yes | 0 | 1.0 | No | 0 | 10.0 s |
| `T04_nested_select_path` | `nested_path` | Yes | Yes | Yes | 0 | 1.0 | No | 0 | 10.0 s |
| `T05_unwind_group_tags` | `unwind` | Yes | Yes | Yes | 0 | 1.0 | No | 0 | 9.4 s |
| `T06_compute_date_trunc` | `compute` | No | Yes | Yes | 0 | 2.0 | **Yes** | 0 | 22.6 s |
| `T07_keys_match_wide_dict` | `wide_dict` | Yes | Yes | Yes | 0 | 1.0 | No | 0 | 10.2 s |
| `T08_grep_text_log` | `grep_log` | Yes | Yes | Yes | 0 | 1.0 | No | 0 | 10.0 s |
| `T09_competing_branch_select` | `branch_filter` | Yes | Yes | Yes | 0 | 1.0 | No | 0 | 10.2 s |
| `T10_unicode_slice_pick` | `unicode` | Yes | Yes | Yes | 0 | 1.0 | No | 0 | 9.7 s |
| `T11_join_orders_customers` | `cross_handle_join` | Yes | Yes | Yes | 0 | 1.0 | No | 0 | 9.7 s |
| `T12_compute_latency_sec` | `compute_math` | Yes | Yes | Yes | 0 | 1.0 | No | 0 | 10.4 s |

> **CLI overhead note (honesty):** Each headless `agy -p` invocation carries ~16.8k tokens of its own host system prompt (`236,192` total CLI input tokens, `5,410` CLI output tokens across 14 turns). Those wrapper tokens are reported separately in `sievepipe-v04-live-llm-trial.json` and are **not** SievePipe payload tokens.

### Malformed-Input Recovery (`bench/sievepipe-v04-recovery.json`)
- All **12/12** realistic LLM mistakes (`filter`, `select`, `groupby`, `dedup`, `limit`, `flatten`, `regex`, missing `pred`, `sandbox_expr`, `slice.limit=9999`, `$..secret`, unknown predicate op `equals`) were rejected with actionable hints (`12/12`), explicit repair examples on `8/12`, average error tax **`46.1t`**, and repaired cleanly on retry 1 (`12/12`).

## 3. Verification Summary

- `python -B -m pytest projects/sievepipe/tests -q` → **`72 passed`** (52 existing RT-01..RT-19 + Loop 4 tests + 20 new mocked socket/HTTP/TLS-SNI/redirect/CRLF/gzip-bomb/SSE/stdio/CLI/pin-persistence/trial tests).
- `projects/lean-mcp-proxy-bench/.venv/Scripts/python.exe -B -m pytest projects/sievepipe/bench/tests -q` → **`10 passed`**.
- **Total:** **`82/82` passing** (0 failed, 0 skipped).
- Note: `pyproject.toml` was intentionally not added/installed globally to keep site-packages untouched; invoke via `PYTHONPATH=src python -m sievepipe servers.json`.

## 4. Artifacts Generated
- `agents/dev/projects/sievepipe/src/sievepipe/{http_client,stdio_client,cli,__main__}.py`
- `agents/dev/projects/sievepipe/servers.example.json`
- `agents/dev/projects/sievepipe/tests/test_transport.py`
- `agents/dev/projects/sievepipe/bench/run_live_e2e.py` + `sievepipe-v04-live-e2e.json`
- `agents/dev/projects/sievepipe/bench/live_llm_trial.py` + `sievepipe-v04-{live-llm-trial,oracle,recovery}.json`
- `agents/dev/projects/sievepipe/bench/sievepipe-v04-live-report.md` (and copy in `agents/dev/outputs/sievepipe-v04-live-report.md`)
