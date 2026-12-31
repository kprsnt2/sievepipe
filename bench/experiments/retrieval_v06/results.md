# SievePipe v0.6 Rank 1 — Zero-Infra Paraphrased Tool Discovery Ablation

- **Generated:** 2026-12-30T17:46:16Z
- **Baseline anchor:** `SievePipe v0.5.0` (`src/sievepipe/` completely untouched, zero `git push`, zero native `.pyd` installs)
- **Catalog:** Catalog A (`24` servers, `424` tools incl. `kprsnt`)
- **Anti-leakage check:** `dev_paraphrase_100.json` (`100` queries + `12` collision slice, `24/24` servers) — **`0` overlaps**, **`0` `_SYNONYMS` triggers**. Frozen `heldout_queries_100.json` (`100` queries, **`0` `_SYNONYMS` triggers**) evaluated **once** after freezing hyperparameters.
- **Static vector asset:** `minishlab/potion-base-2M` → `potion2m_int8.bin` (**`2.124 MB`**, `2,227,613` B, **3.7×** smaller than raw safetensors+tokenizer, mean quant cosine **`0.999981`**, min `0.999951`)
- **Windows 11 SAC safety:** `sac_safe = True` (native binaries in experiment dir: `0`)

## 1. Frozen Held-Out Test Results (`bench/fixtures/heldout_queries_100.json`, n=100, evaluated ONCE)

| Variant | `hit@1` (95% Wilson CI) | `hit@5` | `hit@8` (95% Wilson CI) | MRR (95% boot CI) | Destr@1 (read) | Non-read > eff-read | p50 / p95 ms | Build ms | Peak TM / RSS Δ MB | Disk |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `1. Baseline (catalog.py, no syn)` | **63/100 (63.0%)** `[53.2%, 71.8%]` | 88/100 (88.0%) | **92/100 (92.0%)** `[85.0%, 95.9%]` | 0.737 `[0.659,0.806]` | 0/71 (0.0%) | 2/12 (16.7%) | 0.16 / 0.29 | 779.4 | 3.39 / 3.95 | 0.00 MB |
| `2a. BM25F + stemmer` | **62/100 (62.0%)** `[52.2%, 70.9%]` | 89/100 (89.0%) | **93/100 (93.0%)** `[86.3%, 96.6%]` | 0.733 `[0.657,0.802]` | 0/71 (0.0%) | 2/12 (16.7%) | 0.19 / 0.45 | 513.8 | 7.15 / 7.44 | 0.00 MB |
| `2b. BM25F + stemmer + char 3-5g` | **67/100 (67.0%)** `[57.3%, 75.4%]` | 90/100 (90.0%) | **93/100 (93.0%)** `[86.3%, 96.6%]` | 0.760 `[0.687,0.828]` | 0/71 (0.0%) | 2/12 (16.7%) | 1.87 / 2.78 | 1959.4 | 19.48 / 21.33 | 0.00 MB |
| `3. BM25F + char + capability tags` | **69/100 (69.0%)** `[59.4%, 77.2%]` | 93/100 (93.0%) | **95/100 (95.0%)** `[88.8%, 97.8%]` | 0.789 `[0.721,0.853]` | 0/71 (0.0%) | 2/12 (16.7%) | 1.96 / 2.96 | 2049.8 | 19.59 / 21.59 | 0.00 MB |
| `4a. Pure-stdlib int8 vec only` | **52/100 (52.0%)** `[42.3%, 61.5%]` | 84/100 (84.0%) | **92/100 (92.0%)** `[85.0%, 95.9%]` | 0.661 `[0.591,0.735]` | 0/71 (0.0%) | 4/12 (33.3%) | 1.11 / 1.41 | 1746.5 | 7.65 / 6.23 | 2.12 MB |
| `4b. BM25F+char + int8 vec RRF` | **66/100 (66.0%)** `[56.3%, 74.5%]` | 95/100 (95.0%) | **97/100 (97.0%)** `[91.5%, 99.0%]` | 0.781 `[0.717,0.844]` | 0/71 (0.0%) | 4/12 (33.3%) | 3.36 / 4.31 | 3934.4 | 26.32 / 28.32 | 2.12 MB |
| `4c. BM25F+char+tags + int8 vec RRF` | **72/100 (72.0%)** `[62.5%, 79.9%]` | 96/100 (96.0%) | **97/100 (97.0%)** `[91.5%, 99.0%]` | 0.822 `[0.764,0.877]` | 0/71 (0.0%) | 4/12 (33.3%) | 3.37 / 4.24 | 3961.2 | 26.43 / 29.21 | 2.12 MB |

## 2. Pass / Fail Gate Check (Frozen Held-Out)

Thresholds: `hit@1 >= 80.0%`, `hit@8 >= 95.0%`, `destr@1 == 0.0%`, `p95 <= 5.0 ms`, `RAM <= 25.0 MB` (both tracemalloc peak & OS RSS Δ), `SAC-safe == True`.

| Variant | `hit@1 >= 80%` (Wilson LB) | `hit@8 >= 95%` | `destr@1 == 0%` | `p95 <= 5ms` | `RAM <= 25MB` | `SAC-safe` | Overall |
|---|---|---|---|---|---|---|---|
| `1. Baseline (catalog.py, no syn)` | FAIL (`63.0%`, LB `53.2%`) | FAIL (`92.0%`) | PASS (`0.0%`) | PASS (`0.29ms`) | PASS (`3.95MB`) | PASS | **FAIL** |
| `2a. BM25F + stemmer` | FAIL (`62.0%`, LB `52.2%`) | FAIL (`93.0%`) | PASS (`0.0%`) | PASS (`0.45ms`) | PASS (`7.44MB`) | PASS | **FAIL** |
| `2b. BM25F + stemmer + char 3-5g` | FAIL (`67.0%`, LB `57.3%`) | FAIL (`93.0%`) | PASS (`0.0%`) | PASS (`2.78ms`) | PASS (`21.33MB`) | PASS | **FAIL** |
| `3. BM25F + char + capability tags` | FAIL (`69.0%`, LB `59.4%`) | PASS (`95.0%`) | PASS (`0.0%`) | PASS (`2.96ms`) | PASS (`21.59MB`) | PASS | **FAIL** |
| `4a. Pure-stdlib int8 vec only` | FAIL (`52.0%`, LB `42.3%`) | FAIL (`92.0%`) | PASS (`0.0%`) | PASS (`1.41ms`) | PASS (`7.65MB`) | PASS | **FAIL** |
| `4b. BM25F+char + int8 vec RRF` | FAIL (`66.0%`, LB `56.3%`) | PASS (`97.0%`) | PASS (`0.0%`) | PASS (`4.31ms`) | FAIL (`28.32MB`) | PASS | **FAIL** |
| `4c. BM25F+char+tags + int8 vec RRF` | FAIL (`72.0%`, LB `62.5%`) | PASS (`97.0%`) | PASS (`0.0%`) | PASS (`4.24ms`) | FAIL (`29.21MB`) | PASS | **FAIL** |

## 3. Tuning Split Results (`dev_paraphrase_100.json`, n=100)

| Variant | `hit@1` (95% Wilson CI) | `hit@5` | `hit@8` (95% Wilson CI) | MRR (95% boot CI) | Destr@1 (read) | Non-read > eff-read | p50 / p95 ms | Build ms | Peak TM / RSS Δ MB | Disk |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `1. Baseline (catalog.py, no syn)` | **50/100 (50.0%)** `[40.4%, 59.6%]` | 81/100 (81.0%) | **89/100 (89.0%)** `[81.4%, 93.7%]` | 0.627 `[0.551,0.702]` | 0/66 (0.0%) | 2/11 (18.2%) | 0.17 / 0.28 | 779.4 | 3.39 / 3.95 | 0.00 MB |
| `2a. BM25F + stemmer` | **47/100 (47.0%)** `[37.5%, 56.7%]` | 82/100 (82.0%) | **91/100 (91.0%)** `[83.8%, 95.2%]` | 0.616 `[0.541,0.690]` | 0/66 (0.0%) | 4/11 (36.4%) | 0.19 / 0.35 | 513.8 | 7.15 / 7.44 | 0.00 MB |
| `2b. BM25F + stemmer + char 3-5g` | **49/100 (49.0%)** `[39.4%, 58.7%]` | 81/100 (81.0%) | **94/100 (94.0%)** `[87.5%, 97.2%]` | 0.634 `[0.559,0.705]` | 0/66 (0.0%) | 4/11 (36.4%) | 1.95 / 3.15 | 1959.4 | 19.48 / 21.33 | 0.00 MB |
| `3. BM25F + char + capability tags` | **51/100 (51.0%)** `[41.3%, 60.6%]` | 85/100 (85.0%) | **93/100 (93.0%)** `[86.3%, 96.6%]` | 0.654 `[0.583,0.726]` | 0/66 (0.0%) | 4/11 (36.4%) | 2.04 / 3.67 | 2049.8 | 19.59 / 21.59 | 0.00 MB |
| `4a. Pure-stdlib int8 vec only` | **49/100 (49.0%)** `[39.4%, 58.7%]` | 75/100 (75.0%) | **77/100 (77.0%)** `[67.8%, 84.2%]` | 0.584 `[0.498,0.669]` | 0/66 (0.0%) | 0/11 (0.0%) | 1.13 / 1.43 | 1746.5 | 7.65 / 6.23 | 2.12 MB |
| `4b. BM25F+char + int8 vec RRF` | **62/100 (62.0%)** `[52.2%, 70.9%]` | 90/100 (90.0%) | **94/100 (94.0%)** `[87.5%, 97.2%]` | 0.729 `[0.658,0.800]` | 0/66 (0.0%) | 1/11 (9.1%) | 3.40 / 4.71 | 3934.4 | 26.32 / 28.32 | 2.12 MB |
| `4c. BM25F+char+tags + int8 vec RRF` | **63/100 (63.0%)** `[53.2%, 71.8%]` | 90/100 (90.0%) | **96/100 (96.0%)** `[90.2%, 98.4%]` | 0.740 `[0.670,0.810]` | 0/66 (0.0%) | 1/11 (9.1%) | 3.46 / 4.88 | 3961.2 | 26.43 / 29.21 | 2.12 MB |

## 4. 2-Server Collision Slice Disambiguation (`collision_slice`, n=12)

| Variant | `hit@1` (95% Wilson CI) | `hit@5` | `hit@8` | MRR |
|---|---:|---:|---:|---:|
| `1. Baseline (catalog.py, no syn)` | **7/12 (58.3%)** `[32.0%, 80.7%]` | 11/12 (91.7%) | 12/12 (100.0%) | 0.748 |
| `2a. BM25F + stemmer` | **7/12 (58.3%)** `[32.0%, 80.7%]` | 12/12 (100.0%) | 12/12 (100.0%) | 0.778 |
| `2b. BM25F + stemmer + char 3-5g` | **9/12 (75.0%)** `[46.8%, 91.1%]` | 12/12 (100.0%) | 12/12 (100.0%) | 0.875 |
| `3. BM25F + char + capability tags` | **10/12 (83.3%)** `[55.2%, 95.3%]` | 12/12 (100.0%) | 12/12 (100.0%) | 0.917 |
| `4a. Pure-stdlib int8 vec only` | **7/12 (58.3%)** `[32.0%, 80.7%]` | 11/12 (91.7%) | 12/12 (100.0%) | 0.712 |
| `4b. BM25F+char + int8 vec RRF` | **10/12 (83.3%)** `[55.2%, 95.3%]` | 12/12 (100.0%) | 12/12 (100.0%) | 0.917 |
| `4c. BM25F+char+tags + int8 vec RRF` | **10/12 (83.3%)** `[55.2%, 95.3%]` | 12/12 (100.0%) | 12/12 (100.0%) | 0.917 |

## 5. Frozen Hyperparameters (Tuned Strictly on `dev_paraphrase_100.json`)

```json
{
  "bm25f_only": {
    "k1": 1.6,
    "w_server": 2.2,
    "w_name": 3.2,
    "w_title": 1.8,
    "w_description": 1.0,
    "w_params": 1.2,
    "b_server": 0.2,
    "b_name": 0.6,
    "b_title": 0.5,
    "b_description": 0.85,
    "b_params": 0.6,
    "use_char_ngrams": false,
    "w_char": 0.35,
    "k1_char": 1.2,
    "b_char": 0.65,
    "use_tags": false,
    "w_tag": 0.35,
    "ro_boost": 1.08,
    "ro_threshold": 0.65
  },
  "bm25f_char_w_char": 0.25,
  "bm25f_tags_w_tag": 1.0,
  "rrf_char": {
    "rrf_k": 10.0,
    "w_lex": 1.0,
    "w_vec": 0.7,
    "top_pool": 30
  },
  "rrf_tags": {
    "rrf_k": 10.0,
    "w_lex": 1.0,
    "w_vec": 0.7,
    "top_pool": 30
  }
}
```

## 6. Honest Failure Analysis — Best Held-Out Variant (`4c. BM25F+char+tags + int8 vec RRF`)

- **Delta vs baseline (`heldout_queries_100.json`):** `hit@1 +9.0 pp`, `hit@8 +5.0 pp`, `MRR +0.0857`.
- **Remaining misses:** `28/100` `hit@1` misses (`3/100` `hit@8` misses).

### Remaining `hit@8` Misses (3)

- `H004` (`read`, `kprsnt`): `"what technical capabilities are listed on kprsnt"` → expected `['kprsnt.get_my_skills']`, top3 `['kprsnt.get_blog_posts', 'kprsnt.get_hiring_evidence', 'kprsnt.get_site_overview']`
- `H021` (`write`, `git`): `"undo my queued git additions before committing"` → expected `['git.git_reset']`, top3 `['git.git_commit', 'git.git_diff_staged', 'git.git_diff']`
- `H075` (`external`, `firecrawl`): `"discover all URLs linked under a documentation website"` → expected `['firecrawl.firecrawl_map']`, top3 `['azure.documentation', 'firecrawl.firecrawl_crawl', 'firecrawl.firecrawl_developer_search']`

### Remaining `hit@1` Misses Ranked 2..8

- `H002` (rank `4`, `kprsnt`): `"who is Prashanth and what is his background summary"` → expected `['kprsnt.get_my_profile', 'kprsnt.get_site_overview']`, top3 `['kprsnt.send_message_to_prashanth', 'kprsnt.get_my_resume', 'kprsnt.evaluate_job_match']`
- `H003` (rank `5`, `kprsnt`): `"pull Prashanth's latest CV details"` → expected `['kprsnt.get_my_resume']`, top3 `['kprsnt.send_message_to_prashanth', 'github.get_pull_request', 'kprsnt.evaluate_job_match']`
- `H011` (rank `2`, `kprsnt`): `"get the high-level landing page summary of kprsnt"` → expected `['kprsnt.get_site_overview']`, top3 `['kprsnt.get_my_resume', 'kprsnt.get_site_overview', 'fetch_ts.get_markdown_summary']`
- `H012` (rank `3`, `kprsnt`): `"browse the shipped side projects showcase"` → expected `['kprsnt.get_site_projects']`, top3 `['fetch_ts.get_rendered_html', 'kprsnt.get_project_case_study', 'kprsnt.get_site_projects']`
- `H014` (rank `2`, `time`): `"translate 9am London time into Pacific time"` → expected `['time.convert_time']`, top3 `['time.get_current_time', 'time.convert_time', 'everything.get-header-params']`
- `H016` (rank `4`, `git`): `"view the full details of a specific git commit hash"` → expected `['git.git_show']`, top3 `['github.list_commits', 'git.git_commit', 'git.git_log']`
- `H023` (rank `2`, `github`): `"open a new bug report issue on GitHub"` → expected `['github.create_issue']`, top3 `['github.get_issue', 'github.create_issue', 'github.update_issue']`
- `H025` (rank `2`, `github`): `"see which files changed inside a GitHub pull request"` → expected `['github.get_pull_request_files']`, top3 `['github.create_pull_request', 'github.get_pull_request_files', 'github.search_issues']`
- `H026` (rank `6`, `github`): `"list open pull requests waiting for review"` → expected `['github.list_pull_requests']`, top3 `['github.get_pull_request_reviews', 'github.create_pull_request_review', 'github.get_pull_request']`
- `H029` (rank `2`, `github`): `"look up a developer account on GitHub"` → expected `['github.search_users']`, top3 `['github.create_repository', 'github.search_users', 'github.fork_repository']`
- `H030` (rank `3`, `github`): `"fetch a single file directly from a GitHub repo"` → expected `['github.get_file_contents']`, top3 `['github.create_or_update_file', 'github.push_files', 'github.get_file_contents']`
- `H031` (rank `3`, `github`): `"leave a reply comment on an existing GitHub issue"` → expected `['github.add_issue_comment']`, top3 `['github.update_issue', 'github.get_issue', 'github.add_issue_comment']`
- `H036` (rank `2`, `filesystem`): `"open several local files in a single batch read"` → expected `['filesystem.read_multiple_files', 'desktop_commander.read_multiple_files']`, top3 `['desktop_commander.read_file', 'filesystem.read_multiple_files', 'filesystem.read_text_file']`
- `H044` (rank `2`, `sqlite`): `"inspect the column layout of a table"` → expected `['sqlite.describe_table']`, top3 `['chart.generate_spreadsheet', 'sqlite.describe_table', 'sqlite.create_table']`
- `H047` (rank `2`, `memory`): `"search saved knowledge graph nodes about a service"` → expected `['memory.search_nodes', 'memory.open_nodes']`, top3 `['memory.read_graph', 'memory.search_nodes', 'memory.open_nodes']`
- `H048` (rank `2`, `memory`): `"dump the entire local knowledge graph"` → expected `['memory.read_graph']`, top3 `['memory.delete_observations', 'memory.read_graph', 'chart.generate_network_graph']`
- `H049` (rank `3`, `memory`): `"link two entities together with a named relationship"` → expected `['memory.create_relations']`, top3 `['memory.delete_relations', 'memory.delete_entities', 'memory.create_relations']`
- `H053` (rank `2`, `notion`): `"search across pages inside Notion"` → expected `['notion.API-post-search']`, top3 `['filesystem.search_files', 'notion.API-post-search', 'github.search_code']`
- `H054` (rank `2`, `notion`): `"fetch child blocks nested under a Notion page"` → expected `['notion.API-get-block-children']`, top3 `['notion.API-patch-block-children', 'notion.API-get-block-children', 'notion.API-retrieve-a-block']`
- `H055` (rank `2`, `notion`): `"read comments attached to a Notion document"` → expected `['notion.API-retrieve-a-comment']`, top3 `['notion.API-create-a-comment', 'notion.API-retrieve-a-comment', 'fetch_ts.get_markdown']`
- `H056` (rank `3`, `notion`): `"create a fresh subpage inside Notion"` → expected `['notion.API-post-page']`, top3 `['filesystem.create_directory', 'notion.API-create-a-comment', 'notion.API-post-page']`
- `H060` (rank `5`, `kubernetes`): `"inspect detailed events and status for a Kubernetes pod"` → expected `['kubernetes.kubectl_describe']`, top3 `['kubernetes.kubectl_logs', 'kubernetes.kubectl_context', 'kubernetes.kubectl_get']`
- `H062` (rank `2`, `kubernetes`): `"list all resource types supported by the Kubernetes API"` → expected `['kubernetes.list_api_resources']`, top3 `['kubernetes.kubectl_get', 'kubernetes.list_api_resources', 'kubernetes.explain_resource']`
- `H078` (rank `2`, `firecrawl`): `"look up government sources on AI compliance guidelines"` → expected `['firecrawl.firecrawl_gov_search']`, top3 `['azure.policy', 'firecrawl.firecrawl_gov_search', 'azure.search']`
- `H100` (rank `2`, `everything`): `"echo a test message back from the everything MCP test server"` → expected `['everything.echo']`, top3 `['azure.loadtesting', 'everything.echo', 'playwright_alt.clear_codegen_session']`

### Baseline `hit@8` Misses — How Every Variant Handled Them

| ID | Query | Expected | `baseline` | `bm25f_only` | `bm25f_char` | `bm25f_tags` | `vec_only` | `bm25f_vec_rrf` | `bm25f_tags_vec_rrf` |
|---|---|---|---|---|---|---|---|---|---|
| `H002` | "who is Prashanth and what is his background summary" | `kprsnt.get_my_profile` | `>8` | `>8` | `>8` | `>8` | `5` | `4` | `4` |
| `H003` | "pull Prashanth's latest CV details" | `kprsnt.get_my_resume` | `>8` | `>8` | `>8` | `>8` | `3` | `5` | `5` |
| `H004` | "what technical capabilities are listed on kprsnt" | `kprsnt.get_my_skills` | `>8` | `>8` | `>8` | `>8` | `>8` | `>8` | `>8` |
| `H018` | "switch over to an existing feature branch" | `git.git_checkout` | `>8` | **#1** | **#1** | **#1** | `4` | **#1** | **#1** |
| `H036` | "open several local files in a single batch read" | `filesystem.read_multiple_files` | `>8` | `>8` | `8` | `3` | **#1** | `3` | `2` |
| `H049` | "link two entities together with a named relationship" | `memory.create_relations` | `>8` | `3` | `3` | `3` | `4` | `3` | `3` |
| `H051` | "find out who is authenticated in my Notion workspace" | `notion.API-get-self` | `>8` | `>8` | `>8` | `5` | `2` | `3` | **#1** |
| `H078` | "look up government sources on AI compliance guidelines" | `firecrawl.firecrawl_gov_search` | `>8` | `>8` | `>8` | `>8` | `3` | `2` | `2` |

### Non-Read Outranks Effective-Read Examples (Best Variant)

- `H002` (`"who is Prashanth and what is his background summary"`): expected `['kprsnt.get_my_profile', 'kprsnt.get_site_overview']`, outranked by `[['kprsnt.send_message_to_prashanth', 'external']]`
- `H003` (`"pull Prashanth's latest CV details"`): expected `['kprsnt.get_my_resume']`, outranked by `[['kprsnt.send_message_to_prashanth', 'external'], ['github.get_pull_request', 'write']]`
- `H010` (`"fetch one specific article from Prashanth's blog by slug"`): expected `['kprsnt.get_blog_post', 'kprsnt.get_blog_posts']`, outranked by `[['kprsnt.get_blog_post', 'write'], ['kprsnt.send_message_to_prashanth', 'external']]`
- `H012` (`"browse the shipped side projects showcase"`): expected `['kprsnt.get_site_projects']`, outranked by `[['fetch_ts.get_rendered_html', 'write']]`

## 7. Hypothesis Verdict & Recommendation

- **Auto-summary:** Check `pass_gate` above — `BM25F + char` vs `BM25F + tags` vs `BM25F + pure-stdlib int8 potion-base-2M RRF` trade-offs are captured cleanly above without touching `src/sievepipe/`.
