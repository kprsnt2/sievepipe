"""12-task real LLM DSL trial & malformed-input recovery benchmark for SievePipe v0.4.

Modes:
  --mode oracle-golden       Execute all 12 golden DSL plans (verifies ground truth & 1.0 RT baseline).
  --mode malformed-recovery  Run 12 realistic malformed DSL inputs and measure 1-shot repair hints & token tax.
  --mode claude              Run real headless LLM trial via `claude -p` (strictly no tools, budget-capped).
  --mode agy                 Run real headless LLM trial via `agy -p` (strictly no tools/slash cmds).

Measures (exact o200k_base via count.js):
  - First-shot DSL accuracy (%)
  - Final accuracy within max retries (%)
  - Retry count & error-token tax
  - Real total tokens including lazy describe('_dsl') (+873t)
  - Real round-trips vs warm-handle 1.0 RT baseline
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SIEVEPIPE_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = SIEVEPIPE_ROOT / "src"
BENCH_DIR = SIEVEPIPE_ROOT / "bench"
PAYLOADS_DIR = BENCH_DIR / "fixtures" / "payloads"
WORKFLOWS_PATH = BENCH_DIR / "fixtures" / "workflows.json"
DEFAULT_KPRSNT_PROBE_PATH = SIEVEPIPE_ROOT.parent / "lean-mcp-proxy-bench" / "kprsnt_probe_results.json"

sys.path.insert(0, str(SRC_DIR))
sys.path.insert(0, str(BENCH_DIR))

from sievepipe.dsl import DSLError, execute_dsl, get_full_dsl_schema  # noqa: E402
from sievepipe.gateway import GatewayConfig, SievePipeGateway  # noqa: E402
from sievepipe.jcs import compact_json  # noqa: E402
from sievepipe.tools import DSL_CHEATSHEET  # noqa: E402
from tokenizer import count_o200k, using_exact_tokenizer  # noqa: E402


def resolve_kprsnt_probe_path(override: str | Path | None = None) -> Path | None:
    """Resolve optional kprsnt probe snapshot via CLI arg, env var, or sibling fallback."""
    if override:
        p = Path(override)
        if not p.is_file():
            raise FileNotFoundError(f"kprsnt probe file not found: {p}")
        return p
    env_val = os.environ.get("SIEVEPIPE_KPRSNT_PROBE", "").strip()
    if env_val:
        p = Path(env_val)
        if not p.is_file():
            raise FileNotFoundError(f"SIEVEPIPE_KPRSNT_PROBE file not found: {p}")
        return p
    legacy_env = os.environ.get("SIEVEPIPE_LEGACY_BENCH_DIR", "").strip()
    if legacy_env:
        candidate = Path(legacy_env) / "kprsnt_probe_results.json"
        return candidate if candidate.is_file() else None
    return DEFAULT_KPRSNT_PROBE_PATH if DEFAULT_KPRSNT_PROBE_PATH.is_file() else None


@dataclass
class DSLTask:
    id: str
    category: str
    instruction: str
    data_sketch: str
    left_key: str
    right_key: str | None
    golden_path: str
    golden_ops: list[dict[str, Any]]
    requires_full_schema: bool = False  # True for harder ops (extract/compute/unwind/join)


def _load_datasets(kprsnt_probe_override: str | Path | None = None) -> dict[str, Any]:
    ds: dict[str, Any] = {}
    for fn in (
        "syn_sql_650_mixed.json",
        "syn_sql_650_repetitive.json",
        "syn_dict_wrapped_nested.json",
        "syn_wide_flat_dict_500.json",
        "syn_competing_branches_30pct.json",
        "syn_unicode_cjk_emoji.json",
    ):
        ds[fn] = json.loads((PAYLOADS_DIR / fn).read_text(encoding="utf-8"))
    ds["syn_retry_log_interleaved.log"] = (PAYLOADS_DIR / "syn_retry_log_interleaved.log").read_text(encoding="utf-8")

    wf_doc = json.loads(WORKFLOWS_PATH.read_text(encoding="utf-8"))
    for wf in wf_doc["workflows"]:
        for hk, hv in wf["handles"].items():
            ds[f"{wf['id']}:{hk}"] = hv

    probe_path = resolve_kprsnt_probe_path(kprsnt_probe_override)
    if probe_path is not None:
        probe = json.loads(probe_path.read_text(encoding="utf-8"))
        # Locate cached get_site_projects text payload
        raw_txt = None
        for v in (probe.get("readonly_tool_calls") or {}).values():
            if isinstance(v, dict) and v.get("tool") == "get_site_projects" and isinstance(v.get("raw_text"), str):
                raw_txt = v["raw_text"]
        if raw_txt is None:
            calls = probe.get("kprsnt_readonly_calls") or probe.get("readonly_calls") or {}
            if isinstance(calls, dict) and "get_site_projects" in calls:
                item = calls["get_site_projects"]
                raw_txt = item.get("text") or item.get("raw_text") or (json.dumps(item) if isinstance(item, dict) else None)
        if raw_txt:
            try:
                ds["kprsnt_projects"] = json.loads(raw_txt)
            except ValueError:
                pass
    return ds


def build_tasks() -> list[DSLTask]:
    return [
        DSLTask(
            id="T01_where_pick_slice",
            category="filter_project",
            instruction="Return the top 5 failed orders in region 'ap-south' sorted by amount_usd descending; keep only order_id and amount_usd.",
            data_sketch="Array of 650 objects: {order_id, customer_id, status, region, category, amount_usd, created_at}.",
            left_key="syn_sql_650_mixed.json",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "where", "pred": {"and": [{"field": "status", "op": "eq", "value": "failed"}, {"field": "region", "op": "eq", "value": "ap-south"}]}},
                {"op": "sort", "by": [{"field": "amount_usd", "dir": "desc"}]},
                {"op": "pick", "fields": ["order_id", "amount_usd"]},
                {"op": "slice", "offset": 0, "limit": 5},
            ],
        ),
        DSLTask(
            id="T02_distinct_counts",
            category="dedup",
            instruction="Deduplicate all rows losslessly by exact row content, keeping a '__gw_count' frequency field, sorted by __gw_count descending.",
            data_sketch="Array of 650 log objects: {service, level, code, msg}.",
            left_key="syn_sql_650_repetitive.json",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "distinct", "count_field": "__gw_count"},
                {"op": "sort", "by": [{"field": "__gw_count", "dir": "desc"}]},
            ],
        ),
        DSLTask(
            id="T03_group_agg_sum",
            category="aggregate",
            instruction="Group orders by 'status', computing count as 'n' and sum of 'amount_usd' as 'total_usd', sorted by total_usd descending.",
            data_sketch="Array of 650 objects: {order_id, customer_id, status, region, category, amount_usd, created_at}.",
            left_key="syn_sql_650_mixed.json",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "group", "by": "status", "agg": {"n": {"fn": "count"}, "total_usd": {"fn": "sum", "field": "amount_usd"}}},
                {"op": "sort", "by": [{"field": "total_usd", "dir": "desc"}]},
            ],
        ),
        DSLTask(
            id="T04_nested_select_path",
            category="nested_path",
            instruction="From $.data.workspace.records, filter severity == 'high', pick id and latency_ms, sort by latency_ms desc, limit 5.",
            data_sketch="Dict {api_version, meta, data: {org, workspace: {region, nested_depth, records: [{id, kind, owner, severity, latency_ms, tags}]}}}.",
            left_key="syn_dict_wrapped_nested.json",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "select_path", "path": "$.data.workspace.records"},
                {"op": "where", "pred": {"field": "severity", "op": "eq", "value": "high"}},
                {"op": "sort", "by": [{"field": "latency_ms", "dir": "desc"}]},
                {"op": "pick", "fields": ["id", "latency_ms"]},
                {"op": "slice", "offset": 0, "limit": 5},
            ],
        ),
        DSLTask(
            id="T05_unwind_group_tags",
            category="unwind",
            instruction="From $.data.workspace.records, unwind array field 'tags' into 'tag', then group by 'tag' counting rows as 'n', sort by n desc, limit 5.",
            data_sketch="Dict with $.data.workspace.records: [{id, kind, owner, severity, latency_ms, tags: [str, ...]}].",
            left_key="syn_dict_wrapped_nested.json",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "select_path", "path": "$.data.workspace.records"},
                {"op": "unwind", "field": "tags", "as": "tag"},
                {"op": "group", "by": "tag", "agg": {"n": {"fn": "count"}}},
                {"op": "sort", "by": [{"field": "n", "dir": "desc"}, {"field": "tag", "dir": "asc"}]},
                {"op": "slice", "offset": 0, "limit": 5},
            ],
            requires_full_schema=True,
        ),
        DSLTask(
            id="T06_compute_date_trunc",
            category="compute",
            instruction="Truncate 'created_at' to 'day' into field 'day', group by 'day' counting orders as 'n', sort by day ascending, limit 5.",
            data_sketch="Array of 650 objects: {order_id, status, region, amount_usd, created_at (ISO-8601 string)}.",
            left_key="syn_sql_650_mixed.json",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "compute", "as": "day", "expr": {"fn": "date_trunc", "args": [{"field": "created_at"}, "day"]}},
                {"op": "group", "by": "day", "agg": {"n": {"fn": "count"}}},
                {"op": "sort", "by": [{"field": "day", "dir": "asc"}]},
                {"op": "slice", "offset": 0, "limit": 5},
            ],
            requires_full_schema=True,
        ),
        DSLTask(
            id="T07_keys_match_wide_dict",
            category="wide_dict",
            instruction="Match keys starting with '^auth\\.' in the flat config dict (offset 0, limit 10).",
            data_sketch="Flat dict of 500 keys like 'auth.setting_000_enabled_label', 'billing.setting_001_enabled_label', etc.",
            left_key="syn_wide_flat_dict_500.json",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "keys_match", "pattern": "^auth\\.", "offset": 0, "limit": 10},
            ],
        ),
        DSLTask(
            id="T08_grep_text_log",
            category="grep_log",
            instruction="Grep log lines matching '503' (case-insensitive plain substring, context 0) and return the first 5 matching lines.",
            data_sketch="Multiline interleaved server log string (~53 KB).",
            left_key="syn_retry_log_interleaved.log",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "grep", "pattern": "503", "is_regex": False, "ignore_case": True, "context": 0},
                {"op": "slice", "unit": "lines", "offset": 0, "limit": 5},
            ],
        ),
        DSLTask(
            id="T09_competing_branch_select",
            category="branch_filter",
            instruction="Select $.beta_metrics, keep records with score >= 80, sort by score desc, pick id and score, limit 5.",
            data_sketch="Dict {schema, alpha_events: [...], beta_metrics: [{id, service, score, note}], gamma_audit: [...]}.",
            left_key="syn_competing_branches_30pct.json",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "select_path", "path": "$.beta_metrics"},
                {"op": "where", "pred": {"field": "score", "op": "gte", "value": 80}},
                {"op": "sort", "by": [{"field": "score", "dir": "desc"}]},
                {"op": "pick", "fields": ["id", "score"]},
                {"op": "slice", "offset": 0, "limit": 5},
            ],
        ),
        DSLTask(
            id="T10_unicode_slice_pick",
            category="unicode",
            instruction="From $.items, keep idx < 5, pick only idx and cjk fields.",
            data_sketch="Dict {items: [{idx, cjk, emoji, zalgo, hex_esc, summary}]}.",
            left_key="syn_unicode_cjk_emoji.json",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "select_path", "path": "$.items"},
                {"op": "where", "pred": {"field": "idx", "op": "lt", "value": 5}},
                {"op": "pick", "fields": ["idx", "cjk"]},
            ],
        ),
        DSLTask(
            id="T11_join_orders_customers",
            category="cross_handle_join",
            instruction="Filter left handle (orders) to status=='failed' AND region=='ap-south', inner-join right handle (customers) on customer_id==customer_id, sort by amount_usd desc, pick order_id, customer_id, amount_usd, and segment, limit 5.",
            data_sketch="Left handle orders: [{order_id, customer_id, status, region, amount_usd}]. Right handle customers: [{customer_id, segment, ...}].",
            left_key="wf1_orders_customers_join:orders",
            right_key="wf1_orders_customers_join:customers",
            golden_path="$",
            golden_ops=[
                {"op": "where", "pred": {"and": [{"field": "status", "op": "eq", "value": "failed"}, {"field": "region", "op": "eq", "value": "ap-south"}]}},
                {"op": "join", "right_handle": "{RIGHT_HANDLE}", "left_on": "customer_id", "right_on": "customer_id", "how": "inner"},
                {"op": "sort", "by": [{"field": "amount_usd", "dir": "desc"}]},
                {"op": "pick", "fields": ["order_id", "customer_id", "amount_usd", "segment"]},
                {"op": "slice", "offset": 0, "limit": 5},
            ],
            requires_full_schema=True,
        ),
        DSLTask(
            id="T12_compute_latency_sec",
            category="compute_math",
            instruction="From $.data.workspace.records, compute 'latency_s' = round(div(latency_ms, 1000), 2), sort by latency_s desc, pick id and latency_s, limit 5.",
            data_sketch="Dict with $.data.workspace.records: [{id, kind, owner, severity, latency_ms, tags}].",
            left_key="syn_dict_wrapped_nested.json",
            right_key=None,
            golden_path="$",
            golden_ops=[
                {"op": "select_path", "path": "$.data.workspace.records"},
                {"op": "compute", "as": "latency_s", "expr": {"fn": "round", "args": [{"fn": "div", "args": [{"field": "latency_ms"}, 1000]}, 2]}},
                {"op": "sort", "by": [{"field": "latency_s", "dir": "desc"}, {"field": "id", "dir": "asc"}]},
                {"op": "pick", "fields": ["id", "latency_s"]},
                {"op": "slice", "offset": 0, "limit": 5},
            ],
            requires_full_schema=True,
        ),
    ]


def _substitute_right_handle(ops: list[dict[str, Any]], right_handle: str | None) -> list[dict[str, Any]]:
    if not right_handle:
        return ops
    raw = json.dumps(ops).replace("{RIGHT_HANDLE}", right_handle)
    return json.loads(raw)


def _canonical_eq(actual: Any, expected: Any) -> bool:
    return json.dumps(actual, sort_keys=True, ensure_ascii=False) == json.dumps(expected, sort_keys=True, ensure_ascii=False)


def _extract_json_object(text: str) -> dict[str, Any] | None:
    text = text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        try:
            obj = json.loads(m.group(1))
            return obj if isinstance(obj, dict) else None
        except ValueError:
            pass
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            obj = json.loads(text[start : end + 1])
            return obj if isinstance(obj, dict) else None
        except ValueError:
            pass
    return None


def _run_malformed_recovery() -> dict[str, Any]:
    """Deterministic test of 12 realistic LLM DSL mistakes verifying repair hints & exact token tax."""
    cases: list[tuple[str, list[dict[str, Any]], str, list[dict[str, Any]]]] = [
        ("typo_filter", [{"op": "filter", "field": "status", "eq": "failed"}], "where", [{"op": "where", "pred": {"field": "status", "op": "eq", "value": "failed"}}]),
        ("typo_select", [{"op": "select", "fields": ["order_id"]}], "pick", [{"op": "pick", "fields": ["order_id"]}]),
        ("typo_groupby", [{"op": "groupby", "by": "status"}], "group", [{"op": "group", "by": "status", "agg": {"n": {"fn": "count"}}}]),
        ("typo_dedup", [{"op": "dedup"}], "distinct", [{"op": "distinct"}]),
        ("typo_limit", [{"op": "limit", "n": 5}], "slice", [{"op": "slice", "offset": 0, "limit": 5}]),
        ("typo_flatten", [{"op": "flatten", "field": "tags"}], "unwind", [{"op": "unwind", "field": "tags", "as": "tag"}]),
        ("typo_regex", [{"op": "regex", "field": "msg", "pattern": "(\\d+)"}], "extract", [{"op": "extract", "field": "msg", "pattern": "(?P<n>\\d+)", "as": "parsed"}]),
        ("missing_pred", [{"op": "where", "field": "status", "op_name": "eq"}], "pred", [{"op": "where", "pred": {"field": "status", "op": "eq", "value": "failed"}}]),
        ("forbidden_sandbox", [{"op": "sandbox_expr", "code": "x+1"}], "disabled", [{"op": "compute", "as": "y", "expr": {"fn": "add", "args": [{"field": "x"}, 1]}}]),
        ("invalid_slice_cap", [{"op": "slice", "offset": 0, "limit": 9999}], "500", [{"op": "slice", "offset": 0, "limit": 500}]),
        ("recursive_descent", [{"op": "select_path", "path": "$..secret"}], "..", [{"op": "select_path", "path": "$.data.workspace.records"}]),
        ("unknown_pred_op", [{"op": "where", "pred": {"field": "status", "op": "equals", "value": "failed"}}], "Allowed", [{"op": "where", "pred": {"field": "status", "op": "eq", "value": "failed"}}]),
    ]
    sample_data = [{"order_id": "o1", "status": "failed", "tags": ["a"], "msg": "code=5", "x": 1}]
    results = []
    err_texts: list[str] = []
    for cid, bad_ops, expect_substr, fixed_ops in cases:
        try:
            execute_dsl(sample_data, bad_ops)
            results.append({"id": cid, "rejected": False})
            continue
        except DSLError as exc:
            err_payload = compact_json({"error": {"code": exc.code, "message": exc.message, "details": {"expected": exc.expected} if exc.expected else {}}})
            err_texts.append(err_payload)
            has_hint = bool(expect_substr.lower() in (exc.message + " " + (exc.expected or "")).lower())
            # Verify repaired op sequence succeeds cleanly in 1 retry (2.0 RT total)
            repaired_ok = False
            if cid != "recursive_descent":
                try:
                    execute_dsl(sample_data, fixed_ops)
                    repaired_ok = True
                except DSLError:
                    repaired_ok = False
            else:
                try:
                    execute_dsl({"data": {"workspace": {"records": sample_data}}}, fixed_ops)
                    repaired_ok = True
                except DSLError:
                    repaired_ok = False
            results.append({
                "id": cid,
                "rejected": True,
                "error_code": exc.code,
                "actionable_hint": has_hint,
                "has_expected_example": bool(exc.expected),
                "repaired_on_retry_1": repaired_ok,
                "err_msg": err_payload,
            })
    toks = count_o200k(err_texts)
    for r, t in zip(results, toks):
        r["error_tokens_o200k"] = t
        r.pop("err_msg", None)
    return {
        "mode": "malformed-recovery",
        "cases_total": len(cases),
        "rejected_count": sum(1 for r in results if r.get("rejected")),
        "actionable_hint_count": sum(1 for r in results if r.get("actionable_hint")),
        "expected_example_count": sum(1 for r in results if r.get("has_expected_example")),
        "repaired_on_retry_1_count": sum(1 for r in results if r.get("repaired_on_retry_1")),
        "avg_error_tokens_o200k": round(sum(toks) / max(1, len(toks)), 1),
        "total_error_tokens_o200k": sum(toks),
        "cases": results,
    }


def _call_llm_cli(mode: str, prompt: str, *, model: str, max_budget_usd: float, effort: str = "low") -> tuple[str, dict[str, Any]]:
    if mode == "claude":
        cmd = [
            "claude",
            "-p",
            "--model", model,
            "--no-session-persistence",
            "--output-format", "json",
            "--max-budget-usd", str(max_budget_usd),
            "--tools", "",
        ]
        stdin_text: str | None = prompt
    elif mode == "agy":
        cmd = [
            "agy",
            "-p", prompt,
            "--no-server",
            "--disable-slash-commands",
            "--output-format", "json",
            "--print-timeout", "60s",
        ]
        if effort:
            cmd.extend(["--effort", effort])
        if model:
            cmd.extend(["--model", model])
        stdin_text = None
    else:
        raise ValueError(f"Unsupported LLM CLI mode: {mode}")

    t0 = time.perf_counter()
    proc = subprocess.run(cmd, input=stdin_text, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
    ms = round((time.perf_counter() - t0) * 1000.0, 1)
    if proc.returncode != 0:
        raise RuntimeError(f"{mode} exited {proc.returncode}: {(proc.stderr or proc.stdout)[:300]}")
    try:
        envelope = json.loads(proc.stdout)
        text = str(envelope.get("result") or envelope.get("response") or envelope.get("text") or proc.stdout)
        meta = {"latency_ms": ms, "usage": envelope.get("usage"), "total_cost_usd": envelope.get("total_cost_usd")}
    except ValueError:
        text = proc.stdout
        meta = {"latency_ms": ms}
    return text, meta


def run_trial(
    mode: str,
    *,
    model: str = "haiku",
    max_budget_usd: float = 0.50,
    max_retries: int = 2,
    effort: str = "low",
    kprsnt_probe_path: str | Path | None = None,
) -> dict[str, Any]:
    if mode == "malformed-recovery":
        return _run_malformed_recovery()

    datasets = _load_datasets(kprsnt_probe_path)
    tasks = build_tasks()
    dsl_schema_json = compact_json(get_full_dsl_schema())
    dsl_schema_tok = count_o200k([dsl_schema_json])[0]
    cheatsheet_tok = count_o200k([DSL_CHEATSHEET])[0]

    gw = SievePipeGateway(GatewayConfig(response_token_budget=1800))
    task_results: list[dict[str, Any]] = []
    total_prompt_toks = 0
    total_output_toks = 0
    total_error_toks = 0
    total_dsl_schema_toks = 0
    first_shot_ok = 0
    final_ok = 0
    total_retries = 0
    total_rt = 0

    for task in tasks:
        left_data = datasets[task.left_key]
        right_handle_id: str | None = None
        if task.right_key:
            rh = gw.handles.put(
                session_id="trial",
                origin_kind="upstream",
                origin_tool="bench.right",
                taint=gw.handles._entries[next(iter(gw.handles._entries))].taint if gw.handles._entries else __import__("sievepipe.taint", fromlist=["TaintLabel"]).TaintLabel(),
                raw_text=compact_json(datasets[task.right_key]),
                parsed_json=datasets[task.right_key],
                has_parsed_json=True,
                is_json=True,
            )
            right_handle_id = rh.handle_id

        golden_ops = _substitute_right_handle(task.golden_ops, right_handle_id)
        expected, _, _ = execute_dsl(
            left_data,
            golden_ops,
            path=task.golden_path,
            handle_resolver=(lambda hid: gw.handles.get(hid, session_id="trial").parsed_json) if right_handle_id else None,
        )

        if mode == "oracle-golden":
            out_txt = expected if isinstance(expected, str) else compact_json(expected)
            call_txt = compact_json({"path": task.golden_path, "ops": golden_ops})
            toks = count_o200k([task.instruction, call_txt, out_txt])
            schema_tax = dsl_schema_tok if task.requires_full_schema else 0
            rt = 2.0 if task.requires_full_schema else 1.0
            first_shot_ok += 1
            final_ok += 1
            total_prompt_toks += toks[0]
            total_output_toks += toks[1] + toks[2]
            total_dsl_schema_toks += schema_tax
            total_rt += rt
            task_results.append({
                "id": task.id,
                "category": task.category,
                "first_shot_ok": True,
                "final_ok": True,
                "retries": 0,
                "round_trips": rt,
                "used_full_dsl_schema": task.requires_full_schema,
                "dsl_schema_tax_o200k": schema_tax,
                "error_tokens_o200k": 0,
                "call_tokens_o200k": toks[1],
                "result_tokens_o200k": toks[2],
            })
            continue

        # Live LLM mode (`claude` or `agy`)
        used_schema = False
        err_toks = 0
        retries = 0
        rt = 0.0
        attempt_feedback = ""
        passed_first = False
        passed_first_dsl = False
        dsl_attempts = 0
        passed_final = False
        last_call_tok = 0
        last_res_tok = 0
        last_err = None
        cli_latency_ms = 0.0
        cli_input_toks = 0
        cli_output_toks = 0

        rh_hint = f" Right handle ID for join: '{right_handle_id}'." if right_handle_id else ""
        for attempt in range(max_retries + 2):
            if retries > max_retries:
                break
            extra_schema = f"\nFull _dsl schema:\n{dsl_schema_json}\n" if used_schema else ""
            prompt = (
                "You emit ONLY a JSON object for SievePipe query_handle. No prose, no tool calls.\n"
                f"Cheatsheet: {DSL_CHEATSHEET}\n"
                f"{extra_schema}"
                f"Data sketch: {task.data_sketch}{rh_hint}\n"
                f"Task: {task.instruction}\n"
                + (f"Previous error (fix it!): {attempt_feedback}\n" if attempt_feedback else "")
                + 'Reply with EITHER {"ops":[...]} OR {"need_dsl_schema":true}.'
            )
            p_tok = count_o200k([prompt])[0]
            total_prompt_toks += p_tok
            try:
                raw_reply, meta = _call_llm_cli(mode, prompt, model=model, max_budget_usd=max_budget_usd, effort=effort)
            except Exception as exc:
                last_err = str(exc)
                retries += 1
                attempt_feedback = f"CLI call failed: {last_err[:200]}"
                continue
            cli_latency_ms += float(meta.get("latency_ms") or 0.0)
            usage = meta.get("usage") or {}
            cli_input_toks += int(usage.get("input_tokens") or 0)
            cli_output_toks += int(usage.get("output_tokens") or 0)
            rt += 1.0
            parsed = _extract_json_object(raw_reply)
            if parsed is None:
                err_msg = "Reply was not valid JSON object."
                e_t = count_o200k([err_msg])[0]
                err_toks += e_t
                attempt_feedback = err_msg
                last_err = err_msg
                retries += 1
                continue
            if parsed.get("need_dsl_schema") and not used_schema:
                used_schema = True
                total_dsl_schema_toks += dsl_schema_tok
                attempt_feedback = "Full _dsl schema attached above."
                continue
            dsl_attempts += 1
            ops = parsed.get("ops")
            last_call_tok = count_o200k([compact_json(parsed)])[0]
            try:
                actual, _, _ = execute_dsl(
                    left_data,
                    ops,
                    path=parsed.get("path", "$"),
                    handle_resolver=(lambda hid: gw.handles.get(hid, session_id="trial").parsed_json) if right_handle_id else None,
                )
            except Exception as exc:
                err_msg = compact_json({"code": getattr(exc, "code", "DSL_ERROR"), "message": str(exc), "expected": getattr(exc, "expected", None)})
                e_t = count_o200k([err_msg])[0]
                err_toks += e_t
                attempt_feedback = err_msg
                last_err = err_msg
                retries += 1
                continue

            out_txt = actual if isinstance(actual, str) else compact_json(actual)
            last_res_tok = count_o200k([out_txt])[0]
            if _canonical_eq(actual, expected):
                passed_final = True
                if attempt == 0:
                    passed_first = True
                if dsl_attempts == 1:
                    passed_first_dsl = True
                break
            err_msg = f"DSL executed cleanly but output did not match expected result. Got sample: {out_txt[:180]}"
            e_t = count_o200k([err_msg])[0]
            err_toks += e_t
            attempt_feedback = err_msg
            last_err = err_msg
            retries += 1

        if passed_first:
            first_shot_ok += 1
        if passed_final:
            final_ok += 1
        total_retries += retries
        total_error_toks += err_toks
        total_output_toks += last_call_tok + last_res_tok
        total_rt += rt
        task_results.append({
            "id": task.id,
            "category": task.category,
            "first_shot_ok": passed_first,
            "first_dsl_attempt_ok": passed_first_dsl,
            "final_ok": passed_final,
            "retries": retries,
            "round_trips": rt,
            "used_full_dsl_schema": used_schema,
            "dsl_schema_tax_o200k": dsl_schema_tok if used_schema else 0,
            "error_tokens_o200k": err_toks,
            "call_tokens_o200k": last_call_tok,
            "result_tokens_o200k": last_res_tok,
            "cli_latency_ms": round(cli_latency_ms, 1),
            "cli_input_tokens": cli_input_toks,
            "cli_output_tokens": cli_output_toks,
            "last_error": None if passed_final else last_err,
        })

    n = len(tasks)
    return {
        "mode": mode,
        "model": model if mode in ("claude", "agy") else "n/a",
        "tokenizer_mode": "exact_o200k" if using_exact_tokenizer() else "estimate_offline",
        "tasks_total": n,
        "cheatsheet_tokens_o200k": cheatsheet_tok,
        "lazy_dsl_schema_tokens_o200k": dsl_schema_tok,
        "first_shot_accuracy_pct": round(first_shot_ok / max(1, n) * 100.0, 1),
        "final_accuracy_pct": round(final_ok / max(1, n) * 100.0, 1),
        "first_shot_passed": first_shot_ok,
        "final_passed": final_ok,
        "total_retries": total_retries,
        "avg_retries": round(total_retries / max(1, n), 2),
        "total_error_tokens_o200k": total_error_toks,
        "total_dsl_schema_tokens_o200k": total_dsl_schema_toks,
        "total_prompt_tokens_o200k": total_prompt_toks,
        "total_output_tokens_o200k": total_output_toks,
        "grand_total_tokens_o200k": total_prompt_toks + total_output_toks + total_error_toks + total_dsl_schema_toks,
        "avg_round_trips": round(total_rt / max(1, n), 2),
        "warm_handle_baseline_rt": 1.0,
        "tasks": task_results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SievePipe v0.4 12-task LLM DSL trial.")
    parser.add_argument("--mode", choices=("oracle-golden", "malformed-recovery", "claude", "agy"), default="malformed-recovery")
    parser.add_argument("--model", default="")
    parser.add_argument("--effort", default="low")
    parser.add_argument("--max-budget-usd", type=float, default=0.50)
    parser.add_argument("--max-retries", type=int, default=2)
    parser.add_argument("--kprsnt-probe", default=None, help="Optional path to kprsnt_probe_results.json (or set SIEVEPIPE_KPRSNT_PROBE).")
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)

    model = args.model or ("haiku" if args.mode == "claude" else "")
    report = run_trial(
        args.mode,
        model=model,
        max_budget_usd=args.max_budget_usd,
        max_retries=args.max_retries,
        effort=args.effort,
        kprsnt_probe_path=args.kprsnt_probe,
    )
    out_json = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(out_json, encoding="utf-8")
    sys.stdout.write(out_json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
