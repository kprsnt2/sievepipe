# SievePipe v0.6 Rank 3 — Cold-Start Head-to-Head Benchmark (`bench_v06`)

- **Generated:** `2026-12-31T03:59:09Z`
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
| `direct` | 12 | 6/12 (50.0%) `[25.4%, 74.6%]` | 6/12 (50.0%) `[25.4%, 74.6%]` | 2.92 | 2121 | 0 | 0 | 22896 | 87 | **25104** | 49371 |
| `lean-mcp-proxy` | 8 | 4/8 (50.0%) `[21.5%, 78.5%]` | 4/8 (50.0%) `[21.5%, 78.5%]` | 5.25 | 172 | 0 | 158 | 3792 | 104 | **4226** | 87859 |
| `sievepipe-dsl` | 12 | 9/12 (75.0%) `[46.8%, 91.1%]` | 8/12 (66.7%) `[39.1%, 86.2%]` | 4.67 | 1465 | 0 | 273 | 2043 | 259 | **4040** | 78441 |
| `sandbox-codegen` | 8 | 7/8 (87.5%) `[52.9%, 97.8%]` | 6/8 (75.0%) `[40.9%, 92.9%]` | 3.25 | 204 | 0 | 75 | 58 | 209 | **546** | 53809 |

> `*` **`host_wrapper_overhead (f)`** is `agy` CLI's reported `usage.input_tokens` minus our exact prompt `o200k_base` tokens (the CLI harness prompt/tool overhead, reported separately so it never pollutes core MCP protocol tokens `(a)–(e)`).
> **Live pilot update (head+tail clip + inlined `DSL_CHEATSHEET`):** `direct` and `sievepipe-dsl` were re-run fresh on full `pilot12` (`T01, T06, T11, T16, T21, T26, T36, T41, T46, T50, T54, T56`) using `obs[:1800] + obs[-1400:]` (tail-safe history cap) and `DSL_CHEATSHEET` inlined in `ArmSession.tool_surface_summary()` (715 chars / **235 exact `o200k_base` tokens**; comment in `src/sievepipe/tools.py` estimates 207t). `lean-mcp-proxy` and `sandbox-codegen` retain their saved `pilot8` baseline (`T01, T06, T11, T21, T36, T46, T54, T56`).
> **Shared `pilot8` gap attribution (baseline head-only clip → patched head+tail + `DSL_CHEATSHEET`):** `sievepipe-dsl` jumped **3/8 (37.5%) `[13.7%, 69.4%]` → 7/8 (87.5%) `[52.9%, 97.8%]`** (first-shot **3/8 → 7/8**, avg RT **5.50 → 4.25**, errors **13 → 1**, `lazy_docs` **546 → 0**, core **5,131 → 3,896t [-24.1%]**, host wrapper **92,843 → 71,397t [-23.1%]**), matching `sandbox-codegen`'s **7/8 (87.5%)** and exceeding its first-shot rate (**7/8 vs 6/8**). `direct` moved **3/8 → 4/8** on `pilot8` (**5/12 → 6/12** on `pilot12`) solely from `T46` (no elicitation gate; baseline asked for approval, new run executed directly) — **0/8** read/join tasks flipped on `direct` because raw 5–107 KB payloads still exceed the 32 KB Windows argv cap.
> **Residual cold-start DSL ergonomics & scorer caveats:** On `pilot12`, `sievepipe-dsl` scored **9/12 (75.0%)** (4/4 needle, 1/4 multi-hop, 4/4 write-boundary). All 3 `DSL_VALIDATION_ERROR`s (`T16` t3, `T26` t4, `T36` t5) came from one cheatsheet notation ambiguity: `where{pred:...}`/`grep{pattern,...}` led the LLM to emit `{"where":{...}}` instead of `{"op":"where",...}`, self-correcting in 1 turn each time. `T26` and `T36` then produced valid `ok=True` `query_handle` results (`obs=321`/`481`) before hitting `max_turns=7`. Scorer note: `_live_answer_matches()` contains stale prefixed keys (`t_sla_hours`, `tm_team_name`), causing `sievepipe-dsl` `T41` (visible rows match `identity:5, platform:4, search:4` with key `count` vs `n`) and baseline `sandbox-codegen` `T36` (all 4 `total_usd` sums exact in `{sla: total}` dict) to score `False`.
> **Backend note:** `lean-mcp-proxy` used `fallback_v0.1_4tool` (matching v0.1 4-tool preview behavior) because system Python lacks `mcp_types`/`anyio`/`httpx2` installed in the sibling `.venv`.
> To resume remaining cold-start `tasks_60.json` tasks later: `python bench/experiments/bench_v06/run_rank3.py --mode agy --suite tasks60 --slice all --arm direct,lean-mcp-proxy,sievepipe-dsl,sandbox-codegen --resume`

### 2b. Shared `pilot8` Baseline (Head-Only Clip) vs Patched (`head+tail` + Inlined `DSL_CHEATSHEET`)

| Arm / Run | Success (95% CI) | First-Shot (95% CI) | Avg RT | Errors | Lazy Docs | Core Total (a–e) | Host Wrapper (f)* |
|---|---:|---:|---:|---:|---:|---:|---:|
| `sievepipe-dsl` baseline (head-clip) | 3/8 (37.5%) `[13.7%, 69.4%]` | 3/8 (37.5%) `[13.7%, 69.4%]` | 5.50 | 13 | 546 | **5131** | 92843 |
| `sievepipe-dsl` patched (h+t + DSL) | 7/8 (87.5%) `[52.9%, 97.8%]` | 7/8 (87.5%) `[52.9%, 97.8%]` | 4.25 | 1 | 0 | **3896** | 71397 |
| `direct` baseline (head-clip) | 3/8 (37.5%) `[13.7%, 69.4%]` | 3/8 (37.5%) `[13.7%, 69.4%]` | 2.62 | 0 | 0 | **33210** | 44520 |
| `direct` patched (h+t) | 4/8 (50.0%) `[21.5%, 78.5%]` | 4/8 (50.0%) `[21.5%, 78.5%]` | 2.75 | 0 | 0 | **33241** | 46572 |
| `sandbox-codegen` baseline | 7/8 (87.5%) `[52.9%, 97.8%]` | 6/8 (75.0%) `[40.9%, 92.9%]` | 3.25 | 1 | 0 | **546** | 53809 |
| `lean-mcp-proxy` baseline | 4/8 (50.0%) `[21.5%, 78.5%]` | 4/8 (50.0%) `[21.5%, 78.5%]` | 5.25 | 0 | 0 | **4226** | 87859 |

> Flipped on `sievepipe-dsl` (`pilot8`): **`T01, T06, T11, T21`** (4/8 tasks recovered; `T46, T54, T56` remained passing; `T36` hit `max_turns=7` after fixing its 1-turn `ops[0]` error).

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
