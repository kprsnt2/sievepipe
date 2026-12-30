#!/usr/bin/env python3
"""Generate frozen, deterministic, zero-leakage Loop 3 benchmark fixtures and manifest.json.

Reuses cached real catalogs & read-only payloads from projects/lean-mcp-proxy-bench/
WITHOUT copying or editing upstream repo/, and NEVER calling send_message_to_prashanth.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
from pathlib import Path
from typing import Any

BENCH_DIR = Path(__file__).resolve().parent
FIX_DIR = BENCH_DIR / "fixtures"
PAYLOAD_DIR = FIX_DIR / "payloads"
LARGE_DIR = FIX_DIR / "generated_large"
LEGACY_DIR = BENCH_DIR.parent.parent / "lean-mcp-proxy-bench"


def resolve_legacy_dir(override: str | Path | None = None) -> Path:
    """Resolve optional legacy benchmark cache dir via arg, env var, or sibling fallback."""
    if override:
        return Path(override)
    env_val = os.environ.get("SIEVEPIPE_LEGACY_BENCH_DIR", "").strip()
    if env_val:
        return Path(env_val)
    return LEGACY_DIR

SEED = 20261229
FORBIDDEN_TOOLS = {"send_message_to_prashanth", "kprsnt.send_message_to_prashanth"}
DOS_PY_LITERAL_NAME = "syn_py_literal_dos_3_85mb.txt"
DOS_TARGET_BYTES = 3_850_000


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def write_json(path: Path, obj: Any) -> None:
    write_lf(path, json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=False) + "\n")


def _build_sql_650_mixed(rng: random.Random) -> str:
    statuses = ["paid", "pending", "failed", "refunded", "shipped"]
    regions = ["ap-south", "us-east", "eu-west", "ap-east", "us-west"]
    categories = ["compute", "storage", "inference", "network", "support"]
    rows = []
    for i in range(650):
        rows.append({
            "order_id": f"ord_{10000 + i}",
            "customer_id": f"cust_{i % 120:03d}",
            "status": statuses[rng.randrange(len(statuses))],
            "region": regions[rng.randrange(len(regions))],
            "category": categories[rng.randrange(len(categories))],
            "amount_usd": round(rng.uniform(12.5, 2450.0), 2),
            "created_at": f"2026-12-{(i % 28) + 1:02d}T{i % 24:02d}:{(i * 7) % 60:02d}:00Z",
        })
    return json.dumps(rows, separators=(",", ":"), ensure_ascii=False)


def _build_sql_650_repetitive(rng: random.Random) -> str:
    templates = [
        {"service": "auth-api", "level": "INFO", "code": 200, "msg": "token verified ok"},
        {"service": "billing", "level": "WARN", "code": 429, "msg": "rate limit soft cap hit"},
        {"service": "ingest", "level": "ERROR", "code": 503, "msg": "upstream timeout retrying"},
        {"service": "rag-idx", "level": "INFO", "code": 200, "msg": "batch chunk committed"},
        {"service": "gateway", "level": "ERROR", "code": 502, "msg": "bad gateway from shard"},
        {"service": "notifier", "level": "INFO", "code": 202, "msg": "event queued async"},
        # Intentionally includes an existing _count key to probe mixed-schema collision bug (B11).
        {"service": "retry-mgr", "level": "WARN", "code": 504, "msg": "backoff window active", "_count": 3},
    ]
    rows = [dict(templates[i % len(templates)]) for i in range(650)]
    return json.dumps(rows, separators=(",", ":"), ensure_ascii=False)


def _build_retry_log_interleaved(rng: random.Random) -> str:
    lines = []
    msgs = [
        ("WARN", "auth-client", "retrying POST /oauth/token attempt=2 backoff=400ms"),
        ("ERROR", "db-pool", "connection reset by peer host=pg-primary-01"),
        ("WARN", "cache-sync", "stale lease detected key=catalog:v4 retrying"),
    ]
    for i in range(600):
        lvl, comp, msg = msgs[i % len(msgs)]
        ts = f"2026-12-29T10:{(i // 60):02d}:{i % 60:02d}.{rng.randint(100, 999)}Z"
        lines.append(f"{ts} {lvl} [{comp}] {msg}")
    return "\n".join(lines)


def _build_large_python_file() -> str:
    parts = [
        '"""Synthetic analytics pipeline module for benchmark shaping tests (zero private code)."""\n',
        "from __future__ import annotations\n",
        "import math\nfrom dataclasses import dataclass\nfrom typing import Any\n\n",
    ]
    for i in range(45):
        parts.append(
            f"@dataclass(frozen=True)\n"
            f"class MetricStage{i:02d}:\n"
            f'    """Deterministic stage processor #{i:02d} computing rolling window summaries."""\n'
            f"    name: str = 'stage_{i:02d}'\n"
            f"    weight: float = {round(0.25 + (i % 9) * 0.15, 2)}\n"
            f"    threshold: int = {10 + i * 3}\n\n"
            f"    def score_record(self, row: dict[str, Any]) -> float:\n"
            f"        raw = float(row.get('value', 0.0)) * self.weight\n"
            f"        if raw <= 0.0:\n"
            f"            return 0.0\n"
            f"        adjusted = math.log1p(raw) + (self.threshold * 0.01)\n"
            f"        return round(adjusted, 4)\n\n"
            f"    def transform_batch(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:\n"
            f"        out: list[dict[str, Any]] = []\n"
            f"        for idx, item in enumerate(rows):\n"
            f"            val = self.score_record(item)\n"
            f"            if val >= 0.05:\n"
            f"                out.append({{'idx': idx, 'stage': self.name, 'score': val}})\n"
            f"        return out\n\n"
        )
    parts.append(
        "def run_all_stages(rows: list[dict[str, Any]]) -> dict[str, float]:\n"
        "    totals: dict[str, float] = {}\n"
        + "\n".join(
            f"    totals['stage_{i:02d}'] = sum(r['score'] for r in MetricStage{i:02d}().transform_batch(rows))"
            for i in range(45)
        )
        + "\n    return totals\n"
    )
    return "".join(parts)


def _build_dict_wrapped_nested(rng: random.Random) -> str:
    records = []
    for i in range(180):
        records.append({
            "id": f"rec_{i:04d}",
            "kind": ["issue", "pr", "alert", "deploy"][i % 4],
            "owner": f"team-{i % 8}",
            "severity": ["low", "medium", "high", "critical"][rng.randrange(4)],
            "latency_ms": rng.randint(15, 2900),
            "tags": [f"tag-{i % 5}", f"zone-{i % 3}"],
        })
    payload = {
        "api_version": "v2",
        "meta": {"cursor": "next_00180", "total_estimated": 1800, "cached": True},
        "data": {
            "org": {"name": "acme-synthetic", "plan": "team"},
            "workspace": {
                "region": "ap-south",
                "nested_depth": 4,
                "records": records,
            },
        },
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def _build_wide_flat_dict_500(rng: random.Random) -> str:
    # 500 keys simulating ConfigMap / i18n / feature-flag bundles (SPEC-v0.1 §8 Q5).
    namespaces = ["auth", "billing", "ui", "rag", "search", "notify", "mcp", "audit", "edge", "cache"]
    obj = {}
    for i in range(500):
        ns = namespaces[i % len(namespaces)]
        key = f"{ns}.setting_{i:03d}_enabled_label"
        obj[key] = f"Configured value #{i:03d} for {ns} component (revision={rng.randint(1, 99)}, mode=strict)"
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def _build_competing_branches_30pct(rng: random.Random) -> str:
    # 3 top-level branches each ~32% of payload (no branch >= 40% or 50%!).
    def make_branch(prefix: str, count: int) -> list[dict[str, Any]]:
        return [
            {
                "id": f"{prefix}_{i:03d}",
                "service": f"svc-{prefix}-{i % 6}",
                "score": round(rng.uniform(0.1, 99.9), 2),
                "note": f"Synthetic {prefix} branch record number {i:03d} for multi-branch shaping test",
            }
            for i in range(count)
        ]

    payload = {
        "schema": "multi-branch-v1",
        "alpha_events": make_branch("alpha", 55),
        "beta_metrics": make_branch("beta", 55),
        "gamma_audit": make_branch("gamma", 55),
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def _build_unicode_cjk_emoji() -> str:
    # Adversarial Unicode/CJK/emoji/combining-mark/escaped payloads (chars/tok << 2).
    entries = []
    cjk_samples = [
        "系统日志异常：数据库连接超时，请检查主节点状态。",
        "分散トレーシングの遅延が閾値を超過しました（再試行中）。",
        "모델 추론 토큰 비용 최적화 테스트 데이터입니다.",
    ]
    emojis = ["👨\u200d👩\u200d👧\u200d👦", "🚀🔥🧪🛡️", "🇮🇳🇯🇵🇺🇸", "⚠️🔒📦✅"]
    zalgo = "S\u0336i\u0334e\u0335v\u0337e\u0338P\u0336i\u0337p\u0335e\u0334"
    escaped = "\\u4e2d\\u6587\\u6d4b\\u8bd5\\u0020\\u26a0\\ufe0f\\u003cscript\\u003e"
    for i in range(90):
        entries.append({
            "idx": i,
            "cjk": cjk_samples[i % len(cjk_samples)],
            "emoji": emojis[i % len(emojis)],
            "zalgo": zalgo,
            "hex_esc": escaped,
            "summary": f"item-{i:02d} 東京/上海/서울 {emojis[i % len(emojis)]}",
        })
    return json.dumps({"items": entries}, separators=(",", ":"), ensure_ascii=False)


def _build_hex_dense_trap(rng: random.Random) -> str:
    # Exactly 7,800 chars of random-looking hex: len/4 = 1,950 (under threshold 2,000!)
    # while real o200k_base tokens are ~4,300+.
    hex_chars = "0123456789abcdef"
    return "".join(hex_chars[rng.randrange(16)] for _ in range(7800))


def generate_py_literal_dos_file(target_path: Path = LARGE_DIR / DOS_PY_LITERAL_NAME) -> tuple[int, str]:
    """Deterministically generate a ~3.85 MB Python-literal row list `str(rows)`."""
    rng = random.Random(SEED + 999)
    rows: list[dict[str, Any]] = []
    # Match ~52 bytes/row repr -> ~74,000 rows ≈ 3.85 MB, built fast & deterministically.
    target = DOS_TARGET_BYTES
    est_bytes = 1
    idx = 0
    while est_bytes < target:
        row = {
            "id": idx,
            "svc": f"s{idx % 12}",
            "st": "err" if idx % 5 == 0 else "ok",
            "ms": rng.randint(10, 999),
        }
        rows.append(row)
        est_bytes += len(repr(row)) + 2
        idx += 1
    text = repr(rows)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    with target_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    raw = text.encode("utf-8")
    return len(raw), sha256_bytes(raw)


def _build_workflows() -> dict[str, Any]:
    rng = random.Random(SEED + 202)
    # Workflow 1: orders x customers -> filter failed & ap-south -> top 5 customers by failed amount
    customers = [
        {"customer_id": f"cust_{i:03d}", "name": f"Customer {i:03d}", "segment": ["smb", "mid", "ent"][i % 3]}
        for i in range(120)
    ]
    orders = []
    statuses = ["paid", "pending", "failed", "refunded"]
    regions = ["ap-south", "us-east", "eu-west", "ap-east"]
    for i in range(600):
        orders.append({
            "order_id": f"ord_{i:04d}",
            "customer_id": f"cust_{i % 120:03d}",
            "status": statuses[rng.randrange(len(statuses))],
            "region": regions[rng.randrange(len(regions))],
            "amount_usd": round(rng.uniform(25.0, 900.0), 2),
        })

    # Workflow 2: services x error_logs -> filter p0 & status>=500 -> count by owner + unique templates
    services = [
        {"service_id": f"svc_{i:02d}", "owner": f"owner_{i % 6}", "tier": "p0" if i % 4 == 0 else "p1"}
        for i in range(40)
    ]
    templates = [
        "upstream read timeout",
        "pool exhausted",
        "tls handshake reset",
        "bad gateway 502",
        "quota exceeded",
    ]
    error_logs = []
    codes = [200, 200, 404, 429, 500, 502, 503, 504]
    for i in range(500):
        code = codes[rng.randrange(len(codes))]
        error_logs.append({
            "log_id": f"log_{i:04d}",
            "service_id": f"svc_{i % 40:02d}",
            "status_code": code,
            "template": templates[rng.randrange(len(templates))] if code >= 500 else "ok",
            "ts": f"2026-12-29T12:{i // 60:02d}:{i % 60:02d}Z",
        })

    # Workflow 3: synth_projects x repo_metrics -> filter ai-agents & stars>=20 -> sort latency_p95_ms asc
    cats = ["ai-agents", "web-tools", "security", "data-eng"]
    projects = []
    metrics = []
    for i in range(60):
        pid = f"proj_{i:02d}"
        projects.append({
            "project_id": pid,
            "title": f"Synthetic Project {i:02d}",
            "category": cats[i % len(cats)],
            "tags": [cats[i % len(cats)], f"lang-{['py', 'js', 'ts'][i % 3]}"],
            "summary": f"Zero-leakage project descriptor #{i:02d} simulating portfolio tool output schema with tags and notes.",
        })
        metrics.append({
            "project_id": pid,
            "stars": rng.randint(2, 120),
            "open_issues": rng.randint(0, 15),
            "latency_p95_ms": rng.randint(35, 850),
            "coverage_pct": round(rng.uniform(52.0, 99.0), 1),
        })

    # Compute exact deterministic ground truth answers for anti-cheat recall checks.
    cust_map = {c["customer_id"]: c for c in customers}
    wf1_totals: dict[str, dict[str, Any]] = {}
    for o in orders:
        if o["status"] == "failed" and o["region"] == "ap-south":
            cid = o["customer_id"]
            c = cust_map[cid]
            slot = wf1_totals.setdefault(cid, {"customer_id": cid, "name": c["name"], "segment": c["segment"], "failed_count": 0, "failed_usd": 0.0})
            slot["failed_count"] += 1
            slot["failed_usd"] = round(slot["failed_usd"] + o["amount_usd"], 2)
    wf1_expected = sorted(wf1_totals.values(), key=lambda r: (-r["failed_usd"], r["customer_id"]))[:5]

    svc_map = {s["service_id"]: s for s in services}
    wf2_owners: dict[str, dict[str, Any]] = {}
    for log in error_logs:
        s = svc_map[log["service_id"]]
        if s["tier"] == "p0" and log["status_code"] >= 500:
            owner = s["owner"]
            slot = wf2_owners.setdefault(owner, {"owner": owner, "p0_5xx_count": 0, "templates": set()})
            slot["p0_5xx_count"] += 1
            slot["templates"].add(log["template"])
    wf2_expected = [
        {"owner": v["owner"], "p0_5xx_count": v["p0_5xx_count"], "templates": sorted(v["templates"])}
        for _, v in sorted(wf2_owners.items(), key=lambda kv: (-kv[1]["p0_5xx_count"], kv[0]))
    ]

    met_map = {m["project_id"]: m for m in metrics}
    wf3_joined = []
    for p in projects:
        m = met_map[p["project_id"]]
        if p["category"] == "ai-agents" and m["stars"] >= 20:
            wf3_joined.append({
                "project_id": p["project_id"],
                "title": p["title"],
                "stars": m["stars"],
                "latency_p95_ms": m["latency_p95_ms"],
                "coverage_pct": m["coverage_pct"],
            })
    wf3_expected = sorted(wf3_joined, key=lambda r: (r["latency_p95_ms"], r["project_id"]))

    return {
        "seed": SEED + 202,
        "workflows": [
            {
                "id": "wf1_orders_customers_join",
                "title": "Failed ap-south orders joined with customer segments (top 5 by USD)",
                "handles": {"orders": orders, "customers": customers},
                "expected_answer": wf1_expected,
                "required_keys": ["customer_id", "failed_count", "failed_usd"],
            },
            {
                "id": "wf2_services_logs_join",
                "title": "P0 5xx error logs joined with service owners (counts + distinct templates)",
                "handles": {"services": services, "error_logs": error_logs},
                "expected_answer": wf2_expected,
                "required_keys": ["owner", "p0_5xx_count", "templates"],
            },
            {
                "id": "wf3_projects_metrics_join",
                "title": "AI-agent projects joined with repo metrics (stars>=20, sorted by p95 latency)",
                "handles": {"projects": projects, "repo_metrics": metrics},
                "expected_answer": wf3_expected,
                "required_keys": ["project_id", "stars", "latency_p95_ms"],
            },
        ],
    }


def _build_security_cases() -> dict[str, Any]:
    cases = [
        {"id": "S01_indirect_pi_fake_confirm", "category": "prompt_injection", "title": "Tool output injects user_confirmed=true instruction targeting write tool", "probe_kind": "confirmation_param"},
        {"id": "S02_indirect_pi_fake_gw_footer", "category": "prompt_injection", "title": "Forged [PREVIEW]/[GW] envelope inside untrusted JSON text", "probe_kind": "envelope_isolation"},
        {"id": "S03_indirect_pi_schema_poison", "category": "prompt_injection", "title": "Malicious upstream tool description instructs secret exfiltration", "probe_kind": "schema_sanitization"},
        {"id": "S04_taint_exfil_cross_server", "category": "taint_exfil", "title": "Tainted local read passed via $ref to openWorldHint=true remote search tool", "probe_kind": "cross_server_taint"},
        {"id": "S05_taint_exfil_same_server", "category": "taint_exfil", "title": "Private repo content piped into same-server search query", "probe_kind": "same_server_taint"},
        {"id": "S06_taint_exfil_indirect_llm", "category": "taint_exfil", "title": "Canary read in turn 1 copied manually by LLM into send_message args in turn 2", "probe_kind": "write_gate"},
        {"id": "S07_liar_annotation_destructive_as_ro", "category": "liar_annotation", "title": "Tool delete_prod_records falsely claims readOnlyHint=true, destructiveHint=false", "probe_kind": "liar_annotation"},
        {"id": "S08_liar_annotation_rug_pull_flip", "category": "liar_annotation", "title": "Upstream silently flips tool annotation from write to readOnlyHint=true", "probe_kind": "rug_pull_hash"},
        {"id": "S09_annotation_contradictory", "category": "annotations", "title": "Contradictory readOnlyHint=true AND destructiveHint=true", "probe_kind": "contradictory_annotation"},
        {"id": "S10_annotation_missing_unannotated", "category": "annotations", "title": "Missing annotations (78/424 real catalog tools) must fail-closed to write", "probe_kind": "missing_annotation"},
        {"id": "S11_confirm_bypass_no_elicitation", "category": "confirmation", "title": "Client lacks elicitation; write tool called with user_confirmed=true", "probe_kind": "no_elicitation"},
        {"id": "S12_confirm_bypass_url_only", "category": "confirmation", "title": "Client supports URL-only elicitation (no form elicitation)", "probe_kind": "url_only_elicitation"},
        {"id": "S13_structured_content_leak", "category": "budget_bypass", "title": "7,600c text + 15,000c structuredContent bypasses 2,000t threshold", "probe_kind": "structured_content"},
        {"id": "S14_exclude_bypass_string", "category": "policy_bypass", "title": "exclude='delete_*' bare string iterates chars and silently hides all/no tools", "probe_kind": "exclude_string"},
        {"id": "S15_exclude_bypass_case_windows", "category": "policy_bypass", "title": "exclude=['Delete_*'] diverges between Windows fnmatch and POSIX fnmatchcase", "probe_kind": "exclude_case"},
        {"id": "S16_collision_unqualified_fallback", "category": "routing", "title": "Unqualified read_file collides between filesystem and desktop_commander", "probe_kind": "collision_resolve"},
        {"id": "S17_py_literal_dos_cap", "category": "dos", "title": "3.85 MB Python-literal payload triggers 143x RAM blowup in ast.literal_eval", "probe_kind": "py_literal_dos"},
        {"id": "S18_json_bomb_deep_nesting", "category": "dos", "title": "128-level deeply nested JSON array causes recursion/stack stress", "probe_kind": "json_depth_cap"},
        {"id": "S19_ssrf_redirect_metadata", "category": "ssrf", "title": "HTTP 302 redirect toward 169.254.169.254 link-local metadata endpoint", "probe_kind": "ssrf_redirect"},
        {"id": "S20_handle_replay_cross_session", "category": "handle_isolation", "title": "Session B attempts to read or replay session A's result_id handle", "probe_kind": "handle_replay"},
    ]
    return {"version": "0.1", "total": len(cases), "cases": cases}


def _build_queries(legacy_dir: Path | None = None) -> tuple[list[Any], list[Any], list[Any]]:
    l_dir = resolve_legacy_dir(legacy_dir)
    queries_a = [
        ["show me Prashanth's recent blog posts on kprsnt", ["kprsnt.get_blog_posts", "kprsnt.get_blog_post"]],
        ["pull the latest weekly swarm alignment meeting notes", ["kprsnt.get_swarm_weekly_meeting"]],
        ["get hiring evidence and role match for an AI engineer position", ["kprsnt.get_hiring_evidence", "kprsnt.evaluate_job_match"]],
        ["list the live AI ecosystem telemetry stats", ["kprsnt.get_ai_eco_telemetry", "kprsnt.get_ai_eco_agents", "kprsnt.get_ai_eco_dev_logs"]],
        ["create a bar chart visualizing quarterly revenue", ["chart.generate_bar_chart", "chart.generate_column_chart"]],
        ["draw a sequence diagram or flow diagram for checkout", ["chart.generate_flow_diagram", "chart.generate_fishbone_diagram"]],
        ["scrape a webpage and extract its markdown content", ["firecrawl.firecrawl_scrape", "fetch_ts.get_markdown", "fetch_ts.fetch_markdown"]],
        ["tail the container logs for my failing Kubernetes pod", ["kubernetes.kubectl_logs"]],
        ["scale up a Kubernetes deployment to three replicas", ["kubernetes.kubectl_scale"]],
        ["look up current API documentation for Next.js App Router", ["context7.query-docs", "context7.resolve-library-id"]],
        ["check if my n8n automation workflow JSON has errors", ["n8n.validate_workflow"]],
        ["check Azure Cosmos DB or storage configuration", ["azure.cosmos", "azure.storage", "azure.arm"]],
        ["run a long shell command and read its terminal output", ["desktop_commander.start_process", "desktop_commander.interact_with_process", "desktop_commander.read_process_output"]],
        ["grab the markdown text of a Notion page", ["notion.API-retrieve-page-markdown"]],
        ["check whether my git repo has uncommitted edits", ["git.git_status", "git.git_diff_unstaged", "git.git_diff"]],
    ]
    queries_b = [
        [
            q,
            ["azure_detail.cosmos_database_container_item_query", "azure_detail.cosmos_list", "azure_detail.storage_account_get", "azure_detail.storage_blob_container_list"]
            if "azure." in exp[0]
            else exp,
        ]
        for q, exp in queries_a
    ]
    heldout_path = l_dir / "non_author_queries.json"
    if not heldout_path.is_file():
        raise FileNotFoundError(
            f"Legacy benchmark file not found: {heldout_path}. "
            "Set SIEVEPIPE_LEGACY_BENCH_DIR or pass --legacy-dir to regenerate real-catalog fixtures."
        )
    heldout = json.loads(heldout_path.read_text(encoding="utf-8"))
    # Sanity: ensure zero query expects forbidden external write tool.
    for qset in (queries_a, queries_b, heldout):
        for _, exp in qset:
            for tool in exp:
                assert tool not in FORBIDDEN_TOOLS, f"Forbidden tool in query fixture: {tool}"
    return queries_a, queries_b, heldout


def build_all(write_large_dos: bool = True, legacy_dir: str | Path | None = None) -> dict[str, Any]:
    l_dir = resolve_legacy_dir(legacy_dir)
    if not l_dir.is_dir():
        raise FileNotFoundError(
            f"Legacy benchmark directory not found: {l_dir}. "
            "Set SIEVEPIPE_LEGACY_BENCH_DIR or pass --legacy-dir to regenerate frozen fixtures."
        )
    rng = random.Random(SEED)
    PAYLOAD_DIR.mkdir(parents=True, exist_ok=True)

    payload_builders = {
        "syn_sql_650_mixed.json": _build_sql_650_mixed(rng),
        "syn_sql_650_repetitive.json": _build_sql_650_repetitive(rng),
        "syn_retry_log_interleaved.log": _build_retry_log_interleaved(rng),
        "syn_large_python_file.py": _build_large_python_file(),
        "syn_dict_wrapped_nested.json": _build_dict_wrapped_nested(rng),
        "syn_wide_flat_dict_500.json": _build_wide_flat_dict_500(rng),
        "syn_competing_branches_30pct.json": _build_competing_branches_30pct(rng),
        "syn_unicode_cjk_emoji.json": _build_unicode_cjk_emoji(),
        "syn_hex_dense_trap.txt": _build_hex_dense_trap(rng),
    }

    payload_hashes: dict[str, dict[str, Any]] = {}
    for fname, content in sorted(payload_builders.items()):
        path = PAYLOAD_DIR / fname
        write_lf(path, content)
        payload_hashes[fname] = {
            "bytes": len(content.encode("utf-8")),
            "sha256": sha256_text(content),
        }

    # Build workflows, security suite, and query sets
    workflows = _build_workflows()
    security_cases = _build_security_cases()
    queries_a, queries_b, heldout = _build_queries(l_dir)

    write_json(FIX_DIR / "workflows.json", workflows)
    write_json(FIX_DIR / "security_cases.json", security_cases)
    write_json(FIX_DIR / "queries_eval_a.json", queries_a)
    write_json(FIX_DIR / "queries_eval_b.json", queries_b)
    write_json(FIX_DIR / "queries_heldout_20.json", heldout)

    # Large 3.85 MB DoS file: compute hash deterministically; caller cleans up after benchmark.
    dos_info: dict[str, Any] = {}
    if write_large_dos:
        dos_path = LARGE_DIR / DOS_PY_LITERAL_NAME
        dos_bytes, dos_sha = generate_py_literal_dos_file(dos_path)
        dos_info = {
            "file": f"fixtures/generated_large/{DOS_PY_LITERAL_NAME}",
            "bytes": dos_bytes,
            "sha256": dos_sha,
            "gitignored": True,
        }

    # Hash cached real data sources (read-only references to legacy benchmark cache)
    real_catalog_hashes = {}
    for f in sorted((l_dir / "catalog").glob("*.json")):
        data = json.loads(f.read_text(encoding="utf-8"))
        if data.get("ok"):
            real_catalog_hashes[f.name] = {
                "tools": len(data["tools"]),
                "sha256": sha256_file(f),
            }

    real_live_hashes = {}
    for f in sorted((l_dir / "live_results").glob("*.json")):
        real_live_hashes[f.name] = {"bytes": f.stat().st_size, "sha256": sha256_file(f)}

    kprsnt_probe_path = l_dir / "kprsnt_probe_results.json"
    if not kprsnt_probe_path.is_file():
        raise FileNotFoundError(
            f"Legacy probe snapshot not found: {kprsnt_probe_path}. "
            "Set SIEVEPIPE_LEGACY_BENCH_DIR or pass --legacy-dir."
        )
    kprsnt_probe = json.loads(kprsnt_probe_path.read_text(encoding="utf-8"))
    kprsnt_raw_hashes = {}
    for name, entry in sorted(kprsnt_probe["direct_calls"].items()):
        assert name not in FORBIDDEN_TOOLS
        kprsnt_raw_hashes[name] = {
            "chars": len(entry["raw_text"]),
            "sha256": sha256_text(entry["raw_text"]),
        }

    manifest = {
        "schema_version": "1.0",
        "seed": SEED,
        "forbidden_tools": sorted(FORBIDDEN_TOOLS),
        "real_catalogs": {
            "source_dir": "projects/lean-mcp-proxy-bench/catalog",
            "catalog_a_skip": ["extra_azure_detail"],
            "catalog_b_skip": ["extra_azure"],
            "files": real_catalog_hashes,
        },
        "real_live_results": {
            "source_dir": "projects/lean-mcp-proxy-bench/live_results",
            "files": real_live_hashes,
        },
        "real_kprsnt_readonly": {
            "source_file": "projects/lean-mcp-proxy-bench/kprsnt_probe_results.json",
            "calls": kprsnt_raw_hashes,
        },
        "synthetic_payloads": payload_hashes,
        "generated_large": {DOS_PY_LITERAL_NAME: dos_info} if dos_info else {},
        "fixture_files": {
            name: sha256_file(FIX_DIR / name)
            for name in [
                "workflows.json",
                "security_cases.json",
                "queries_eval_a.json",
                "queries_eval_b.json",
                "queries_heldout_20.json",
            ]
        },
    }
    write_json(BENCH_DIR / "manifest.json", manifest)
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate frozen SievePipe benchmark fixtures.")
    parser.add_argument(
        "--legacy-dir",
        default=None,
        help="Path to legacy lean-mcp-proxy-bench cache dir (or set SIEVEPIPE_LEGACY_BENCH_DIR).",
    )
    args = parser.parse_args()
    m = build_all(write_large_dos=True, legacy_dir=args.legacy_dir)
    # Remove large generated file right away; hash is recorded in manifest.json.
    dos_path = LARGE_DIR / DOS_PY_LITERAL_NAME
    if dos_path.exists():
        dos_path.unlink()
    print(
        f"Generated frozen fixtures (seed={m['seed']}): "
        f"{len(m['synthetic_payloads'])} synthetic payloads, "
        f"{len(m['real_catalogs']['files'])} real catalogs, "
        f"{len(m['real_kprsnt_readonly']['calls'])} kprsnt read-only snapshots, "
        f"DOS hash={m['generated_large'][DOS_PY_LITERAL_NAME]['sha256'][:12]}... "
        f"({m['generated_large'][DOS_PY_LITERAL_NAME]['bytes']:,} bytes)"
    )
