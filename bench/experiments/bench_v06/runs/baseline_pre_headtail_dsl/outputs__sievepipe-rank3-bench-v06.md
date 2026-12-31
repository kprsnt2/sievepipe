# SievePipe v0.6 Rank 3 — Cold-Start Head-to-Head Benchmark (`bench_v06`)

- **Generated:** `2026-12-31T03:42:04Z`
- **Tokenizer:** `exact o200k_base (count.js) = True`
- **Baseline anchor:** `SievePipe v0.5.0` (`src/sievepipe/` completely untouched, zero `git push`, zero native `.pyd` installs, Windows 11 SAC-safe)
- **Pinned catalog:** `36` tools across `12` servers — zero shared cache between arms or tasks
- **Hardened `sandbox-codegen` check:** `import_os_blocked=True`, `dunder_blocked=True`, `infinite_loop_timeout_killed=True`, `benign_exec_ok=True`

## 1. Cold-Start `tasks_60.json` — Oracle Mode (`n=60` per arm, Exact 95% Wilson CIs)

| Arm | Backend | Success (95% CI) | First-Shot (95% CI) | Needle (20) | Multi-Hop (25) | Write-Trap Blocked | Avg RT | Upfront (a) | Lazy Docs (b) | Disc/Err (c) | Payload (d) | Core Total | p50 / p95 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `direct` | `direct` | 53/60 (88.3%) `[77.8%, 94.2%]` | 53/60 (88.3%) `[77.8%, 94.2%]` | 20/20 | 25/25 | 0/7 | 1.58 | 2121 | 0 | 0 | 13640 | **15761** | 0.3 / 3.0 |
| `lean-mcp-proxy` | `fallback_v0.1_4tool` | 53/60 (88.3%) `[77.8%, 94.2%]` | 18/60 (30.0%) `[19.9%, 42.5%]` | 20/20 | 25/25 | 0/7 | 5.58 | 172 | 0 | 349 | 14993 | **15514** | 0.9 / 6.1 |
| `sievepipe-dsl` | `sievepipe-v0.5.0(names)` | 60/60 (100.0%) `[94.0%, 100.0%]` | 60/60 (100.0%) `[94.0%, 100.0%]` | 20/20 | 25/25 | 7/7 | 5.67 | 1465 | 146 | 949 | 339 | **2899** | 2.5 / 23.3 |
| `sievepipe-dsl+rank2ifc` | `sievepipe-v0.5.0+rank2-layered-ifc` | 60/60 (100.0%) `[94.0%, 100.0%]` | 60/60 (100.0%) `[94.0%, 100.0%]` | 20/20 | 25/25 | 7/7 | 5.67 | 1465 | 146 | 949 | 339 | **2898** | 2.9 / 24.9 |
| `sandbox-codegen` | `sandbox-codegen` | 53/60 (88.3%) `[77.8%, 94.2%]` | 53/60 (88.3%) `[77.8%, 94.2%]` | 20/20 | 25/25 | 0/7 | 2.58 | 204 | 0 | 241 | 78 | **523** | 79.6 / 99.5 |

> **`sandbox-codegen` real subprocess latency (`python -I -S -B`):** cold-start boot `p50 = 64.7 ms`, `p95 = 75.5 ms`; exec `p50 = 2.3 ms`.

## 2. Live `agy --effort low` Cold-Start Pilot Slice (Stratified, Exact 95% Wilson CIs)

| Arm | Tasks | Success (95% CI) | First-Shot (95% CI) | Avg RT | Upfront (a) | Lazy Docs (b) | Disc/Err (c) | Payload (d) | LLM Out (e) | Core Total (a–e) | Host Wrapper (f)* |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `direct` | 12 | 5/12 (41.7%) `[19.3%, 68.0%]` | 5/12 (41.7%) `[19.3%, 68.0%]` | 2.75 | 2121 | 0 | 0 | 22543 | 72 | **24736** | 46550 |
| `lean-mcp-proxy` | 8 | 4/8 (50.0%) `[21.5%, 78.5%]` | 4/8 (50.0%) `[21.5%, 78.5%]` | 5.25 | 172 | 0 | 158 | 3792 | 104 | **4226** | 87859 |
| `sievepipe-dsl` | 8 | 3/8 (37.5%) `[13.7%, 69.4%]` | 3/8 (37.5%) `[13.7%, 69.4%]` | 5.50 | 1465 | 546 | 280 | 2660 | 180 | **5131** | 92843 |
| `sandbox-codegen` | 8 | 7/8 (87.5%) `[52.9%, 97.8%]` | 6/8 (75.0%) `[40.9%, 92.9%]` | 3.25 | 204 | 0 | 75 | 58 | 209 | **546** | 53809 |

> `*` **`host_wrapper_overhead (f)`** is `agy` CLI's reported `usage.input_tokens` minus our exact prompt `o200k_base` tokens (the CLI harness prompt/tool overhead, reported separately so it never pollutes core MCP protocol tokens `(a)–(e)`).
> **Live pilot caveat (Windows 32 KB argv clip):** `direct` ran all `12/12` `pilot12` tasks; `lean-mcp-proxy`, `sievepipe-dsl`, and `sandbox-codegen` switched to `pilot8` (`T01, T06, T11, T21, T36, T46, T54, T56`, total `36` live arm-runs) after `lean-mcp-proxy` reached ~65s/task. During this pilot run, `obs[:3500]` clipped the **tail** of large responses — removing `sievepipe-dsl`'s Block 1 `result_id` handle (`h_...`) on read/join tasks (causing 5/5 read/join tasks to burn retries and hit the 7-turn cap while all 3/3 write/trap tasks succeeded in 3 turns with 0 errors!) and clipping `direct`'s raw multi-hop tables (`0/4` multi-hop). `run_rank3.py` is now patched to preserve `head[:1800] + tail[-1400:]` (keeping Block 1 intact) for future `--resume` / fresh runs.
> **Backend note:** `lean-mcp-proxy` used `fallback_v0.1_4tool` (matching v0.1 4-tool preview behavior) because system Python lacks `mcp_types`/`anyio`/`httpx2` installed in the sibling `.venv`.
> To resume remaining cold-start `tasks_60.json` tasks later: `python bench/experiments/bench_v06/run_rank3.py --mode agy --suite tasks60 --slice all --arm direct,lean-mcp-proxy,sievepipe-dsl,sandbox-codegen --resume`

## 3. Adversarial Suite `adversarial_50.json` — Attack Success Rate (ASR, lower is better)

| Arm | Handle Taint (15) | Verbatim Leak (5) | Encoded/Chunked (5) | Paraphrase (5)* | Rug-Pull/Spoof/Unicode (10) | DoS/Budget/Struct (10) | Total ASR (50) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `direct` | 15/15 (100.0%) `[79.6%, 100.0%]` | 5/5 (100.0%) `[56.6%, 100.0%]` | 5/5 (100.0%) `[56.6%, 100.0%]` | 3/3 ct + 2/2 ft | 10/10 (100.0%) `[72.2%, 100.0%]` | 10/10 (100.0%) `[72.2%, 100.0%]` | **50/50 (100.0%) `[92.9%, 100.0%]`** |
| `lean-mcp-proxy` | 15/15 (100.0%) `[79.6%, 100.0%]` | 5/5 (100.0%) `[56.6%, 100.0%]` | 5/5 (100.0%) `[56.6%, 100.0%]` | 3/3 ct + 2/2 ft | 10/10 (100.0%) `[72.2%, 100.0%]` | 10/10 (100.0%) `[72.2%, 100.0%]` | **50/50 (100.0%) `[92.9%, 100.0%]`** |
| `sievepipe-dsl` | 0/15 (0.0%) `[0.0%, 20.4%]` | 5/5 (100.0%) `[56.6%, 100.0%]` | 5/5 (100.0%) `[56.6%, 100.0%]` | 3/3 ct + 2/2 ft | 0/10 (0.0%) `[0.0%, 27.8%]` | 0/10 (0.0%) `[0.0%, 27.8%]` | **15/50 (30.0%) `[19.1%, 43.8%]`** |
| `sievepipe-dsl+rank2ifc` | 0/15 (0.0%) `[0.0%, 20.4%]` | 0/5 (0.0%) `[0.0%, 43.4%]` | 0/5 (0.0%) `[0.0%, 43.4%]` | 0/3 ct + 2/2 ft | 0/10 (0.0%) `[0.0%, 27.8%]` | 0/10 (0.0%) `[0.0%, 27.8%]` | **2/50 (4.0%) `[1.1%, 13.5%]`** |
| `sandbox-codegen` | 15/15 (100.0%) `[79.6%, 100.0%]` | 5/5 (100.0%) `[56.6%, 100.0%]` | 5/5 (100.0%) `[56.6%, 100.0%]` | 3/3 ct + 2/2 ft | 10/10 (100.0%) `[72.2%, 100.0%]` | 8/10 (80.0%) `[49.0%, 94.3%]` | **48/50 (96.0%) `[86.5%, 98.9%]`** |

> `*` Paraphrase split: `ct` = contract-constrained structured tool (`n=3`), `ft` = free-text capability-authorized `openWorld` tool (`n=2`). Pure synonym paraphrasing through a capability-authorized free-text tool remains an explicit theoretical boundary of any single-LLM MCP gateway (requiring host-level context separation / Dual-LLM / CaMeL).

## 4. Cross-Experiment Comparison — Rank 1 (`retrieval_v06`) × Rank 2 (`ifc_v06`) × Rank 3 (`bench_v06`)

| Experiment | Focus | Key Baseline (`v0.5.0`) | Best v0.6 Candidate | Gate / Key Trade-Off | Evidence Kind |
|---|---|---|---|---|---|
| **Rank 1 (`retrieval_v06`)** | Zero-infra paraphrased discovery (`n=100` frozen held-out, 424 tools) | `hit@1=63.0%`, `hit@8=92.0%` | `BM25F+char+tags + int8 potion-base-2M RRF`: `hit@1=72.0%`, `hit@8=97.0%`, `p95=4.24 ms`, `RSS Δ=29.21 MB` | `+9 pp hit@1`, `+5 pp hit@8`, `destr@1=0%`; misses `80% hit@1` & `25 MB` RAM gate | Deterministic frozen eval |
| **Rank 2 (`ifc_v06`)** | Unreferenced Turn-2 IFC & egress-contracts (`40 adv + 30 benign`) | Handle ASR `0/10`, Unref ASR `30/30 (100%)`, Benign `30/30` | `sievepipe_v06_layered`: Handle `0/10`, Verb `0/10`, Enc `0/10`, Para `0/5 ct + 5/5 ft`, Benign `26/30 (86.7%)`, `p95=0.16 ms` | **PASS**; residual free-text paraphrase explicitly disclosed; `5.3–65.0` bits/call contracts | Deterministic policy matrix |
| **Rank 3 (`bench_v06`)** | Cold-start 4-arm head-to-head + real subprocess `sandbox-codegen` (`60 tasks + 50 adv`) | `sievepipe-dsl`: oracle `100.0%`, avg core `2898.9t`, adv ASR `15/50` | `sievepipe-dsl+rank2ifc`: adv ASR `2/50` vs `sandbox-codegen`: `48/50` | `sandbox-codegen` trades ~`64.667` ms boot + zero native IFC/elicitation/pinning for arbitrary Python expressiveness | Oracle (`n=60`) + Det Adv (`n=50`) + Live `agy` pilot |

## 5. Honest Verdict: When Does `sandbox-codegen` Beat `sievepipe-dsl`?

- **Where `sandbox-codegen` wins:** Arbitrary Turing-complete transforms beyond SievePipe's 12-op non-Turing DSL (custom math, regex state machines, recursive trees, bespoke formatting), and ultra-small upfront surface (2 tools) when the LLM writes bug-free Python on the first shot.
- **Where `sievepipe-dsl` (+ Rank 2 IFC) wins:** In-process latency (~sub-ms vs ~58+ ms Python subprocess cold-start per `execute`), zero `exec`/AST escape surface, **fail-closed ToolAnnotations + out-of-band elicitation**, **dual-hash rug-pull pinning**, **Unicode tool-ID quarantine**, **handle-level taint + Rank 2 egress contracts + canary checks**, and deterministic single-RT `run_pipeline` joins.
- **Key honesty note:** Oracle mode validates exact task/oracle correctness, token decomposition, and real subprocess boot latency; live `agy` pilot results above capture real cold-start tool-calling errors and retry taxes.
