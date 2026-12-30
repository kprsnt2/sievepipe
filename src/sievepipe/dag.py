"""Bounded read-only DAG runner (`run_pipeline`) with $gw_ref / $gw_ref_map / $$gw_ref escaping
and 4-field CaMeL-lite taint enforcement on every edge (RT-04, RT-15).
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

from .dsl import DSLError, eval_safe_path, execute_dsl, validate_dsl_ops
from .jcs import compact_json
from .taint import TaintLabel, check_taint_flow, join_taint

MAX_PIPELINE_STEPS = 10
MAX_PIPELINE_FANOUT = 5
MAX_TOTAL_UPSTREAM_CALLS = 12
MAX_TOTAL_UPSTREAM_BYTES = 16 * 1024 * 1024
MAX_PIPELINE_WALL_MS = 15_000


class PipelineError(ValueError):
    def __init__(self, code: str, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}


@dataclass
class StepOutcome:
    step_id: str
    kind: str
    status: str  # "ok" | "error" | "skipped"
    data: Any = None
    taint: TaintLabel = field(default_factory=TaintLabel)
    handle_id: str | None = None
    bytes: int = 0
    error: str | None = None
    error_code: str | None = None


def _collect_refs(value: Any, out: list[str]) -> None:
    """Recursively find all $gw_ref / $gw_ref_map step dependencies (ignoring escaped $$gw_ref)."""
    if isinstance(value, dict):
        if "$gw_ref" in value and isinstance(value["$gw_ref"], str):
            out.append(value["$gw_ref"])
            return
        if "$gw_ref_map" in value and isinstance(value["$gw_ref_map"], str):
            out.append(value["$gw_ref_map"])
            return
        for k, v in value.items():
            if k in ("$$gw_ref", "$$gw_ref_map"):
                continue
            _collect_refs(v, out)
    elif isinstance(value, list):
        for item in value:
            _collect_refs(item, out)


def resolve_gw_refs(
    value: Any,
    outcomes: dict[str, StepOutcome],
    *,
    target_tool: str,
    target_param: str,
    target_open_world: bool,
    taint_safe_params: dict[str, dict[str, str]] | None,
) -> tuple[Any, list[TaintLabel], bool]:
    """Resolve $gw_ref / $gw_ref_map and unescape literal $$gw_ref (RT-15).

    Enforces RT-04 taint checks on every substituted reference!
    Returns (resolved_value, parent_taints, tainted_public_flow).
    """
    taints: list[TaintLabel] = []
    pub_flow = False

    def _walk(v: Any, param_name: str) -> Any:
        nonlocal pub_flow
        if isinstance(v, dict):
            # Literal escape: {"$$gw_ref": ...} -> {"$gw_ref": ...} (passthrough untouched, e.g., JSON Schema $ref!)
            if len(v) == 1 and "$$gw_ref" in v:
                return {"$gw_ref": v["$$gw_ref"]}
            if len(v) == 1 and "$$gw_ref_map" in v:
                return {"$gw_ref_map": v["$$gw_ref_map"]}
            if "$gw_ref" in v and isinstance(v["$gw_ref"], str):
                ref_id = v["$gw_ref"]
                src = outcomes.get(ref_id)
                if src is None or src.status != "ok":
                    raise PipelineError("PIPELINE_VALIDATION_ERROR", f"Dangling or failed $gw_ref '{ref_id}'.")
                resolved = eval_safe_path(src.data, v.get("path", "$"))
                dec = check_taint_flow(
                    src.taint,
                    target_tool=target_tool,
                    target_param=param_name,
                    target_open_world=target_open_world,
                    param_value=resolved,
                    taint_safe_params=taint_safe_params,
                )
                if not dec.allowed:
                    raise PipelineError(dec.code or "TAINT_FLOW_BLOCKED", dec.reason or "Taint flow blocked.")
                pub_flow = pub_flow or dec.tainted_public_flow
                taints.append(src.taint)
                return resolved
            return {k: _walk(sv, k) for k, sv in v.items()}
        if isinstance(v, list):
            return [_walk(item, param_name) for item in v]
        return v

    res = _walk(value, target_param)
    return res, taints, pub_flow


def _parse_emit_spec(spec: Any, out_name: str, step_id: str) -> tuple[str, str | None]:
    """Parse emit.outputs value supporting {'$gw_ref': id, 'path'?}, {'from': id, 'path'?}, or 'id'."""
    if isinstance(spec, str):
        if not spec:
            raise PipelineError("PIPELINE_VALIDATION_ERROR", f"emit step '{step_id}' output '{out_name}' cannot be empty string.")
        return spec, None
    if isinstance(spec, dict):
        if "$$gw_ref" in spec or "$$gw_ref_map" in spec:
            raise PipelineError(
                "PIPELINE_VALIDATION_ERROR",
                f"emit step '{step_id}' output '{out_name}' cannot use escaped $$gw_ref; use '$gw_ref', 'from', or a step id string.",
            )
        if "$gw_ref" in spec:
            ref_id = spec["$gw_ref"]
            if not isinstance(ref_id, str) or not ref_id:
                raise PipelineError(
                    "PIPELINE_VALIDATION_ERROR",
                    f"emit step '{step_id}' output '{out_name}' '$gw_ref' must be a non-empty step id string.",
                )
            path = spec.get("path")
            if path is not None and not isinstance(path, str):
                raise PipelineError(
                    "PIPELINE_VALIDATION_ERROR",
                    f"emit step '{step_id}' output '{out_name}' 'path' must be a string.",
                )
            return ref_id, path
        if "from" in spec:
            ref_id = spec["from"]
            if not isinstance(ref_id, str) or not ref_id:
                raise PipelineError(
                    "PIPELINE_VALIDATION_ERROR",
                    f"emit step '{step_id}' output '{out_name}' 'from' must be a non-empty step id string.",
                )
            path = spec.get("path")
            if path is not None and not isinstance(path, str):
                raise PipelineError(
                    "PIPELINE_VALIDATION_ERROR",
                    f"emit step '{step_id}' output '{out_name}' 'path' must be a string.",
                )
            return ref_id, path
        raise PipelineError(
            "PIPELINE_VALIDATION_ERROR",
            f"emit step '{step_id}' output '{out_name}' must contain '$gw_ref' or 'from' (or be a step id string).",
        )
    raise PipelineError(
        "PIPELINE_VALIDATION_ERROR",
        f"emit step '{step_id}' output '{out_name}' must be a step id string or object with '$gw_ref'/'from'.",
    )


def validate_and_sort_dag(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate DAG schema, reject cycles & forbidden kinds, return topological execution order."""
    if not isinstance(steps, list) or not steps:
        raise PipelineError("PIPELINE_VALIDATION_ERROR", "'steps' must be a non-empty array.")
    if len(steps) > MAX_PIPELINE_STEPS:
        raise PipelineError("PIPELINE_LIMIT_EXCEEDED", f"Pipeline exceeds max {MAX_PIPELINE_STEPS} steps.")

    by_id: dict[str, dict[str, Any]] = {}
    deps: dict[str, list[str]] = {}
    for s in steps:
        if not isinstance(s, dict) or "id" not in s or "kind" not in s:
            raise PipelineError("PIPELINE_VALIDATION_ERROR", "Each step requires 'id' and 'kind'.")
        sid = s["id"]
        kind = s["kind"]
        if sid in by_id:
            raise PipelineError("PIPELINE_VALIDATION_ERROR", f"Duplicate step id '{sid}'.")
        if kind == "call_write":
            raise PipelineError("WRONG_TOOL_ROUTE", "ZERO WRITE INVARIANT: 'call_write' is forbidden inside run_pipeline.")
        if kind not in ("call_read", "query_handle", "emit"):
            raise PipelineError("PIPELINE_VALIDATION_ERROR", f"Unknown step kind '{kind}'.")
        by_id[sid] = s
        dlist: list[str] = []
        if kind == "call_read":
            if "tool" not in s:
                raise PipelineError("PIPELINE_VALIDATION_ERROR", f"call_read step '{sid}' requires 'tool'.")
            _collect_refs(s.get("arguments", {}), dlist)
        elif kind == "query_handle":
            if "source_step" in s:
                dlist.append(s["source_step"])
            elif "handle" not in s:
                raise PipelineError("PIPELINE_VALIDATION_ERROR", f"query_handle step '{sid}' requires 'handle' or 'source_step'.")
            if "ops" in s:
                # RT-15: Validate ops through the SAME discriminated AST validator as query_handle!
                try:
                    validate_dsl_ops(s["ops"])
                except DSLError as exc:
                    raise PipelineError(exc.code, f"Step '{sid}': {exc.message}") from exc
        elif kind == "emit":
            outs = s.get("outputs", {})
            if not isinstance(outs, dict):
                raise PipelineError("PIPELINE_VALIDATION_ERROR", f"emit step '{sid}' requires dict 'outputs'.")
            for out_name, spec in outs.items():
                from_id, _path = _parse_emit_spec(spec, out_name, sid)
                dlist.append(from_id)
        deps[sid] = list(dict.fromkeys(dlist))

    # Validate all refs exist
    for sid, dlist in deps.items():
        for d in dlist:
            if d not in by_id:
                raise PipelineError("PIPELINE_VALIDATION_ERROR", f"Step '{sid}' references unknown step '{d}'.")

    # Kahn's topological sort (detects cycles before ANY upstream call!)
    indeg = {sid: len(dlist) for sid, dlist in deps.items()}
    rev: dict[str, list[str]] = {sid: [] for sid in by_id}
    for sid, dlist in deps.items():
        for d in dlist:
            rev[d].append(sid)

    q = deque([sid for sid, deg in indeg.items() if deg == 0])
    order: list[dict[str, Any]] = []
    while q:
        cur = q.popleft()
        order.append(by_id[cur])
        for nxt in rev[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q.append(nxt)

    if len(order) != len(by_id):
        raise PipelineError("PIPELINE_VALIDATION_ERROR", "Cycle detected in run_pipeline DAG (0 upstream calls made).")
    return order


def run_dag(
    steps: list[dict[str, Any]],
    *,
    call_read_fn: Callable[[str, dict[str, Any]], tuple[Any, TaintLabel, str | None]],
    tool_open_world_fn: Callable[[str], bool],
    handle_get_fn: Callable[[str], tuple[Any, TaintLabel]],
    store_derived_fn: Callable[[str, Any, TaintLabel], str] | None = None,
    taint_safe_params: dict[str, dict[str, str]] | None = None,
    on_error: str = "fail_fast",
    max_total_calls: int = MAX_TOTAL_UPSTREAM_CALLS,
    max_total_bytes: int = MAX_TOTAL_UPSTREAM_BYTES,
    max_wall_ms: int = MAX_PIPELINE_WALL_MS,
) -> tuple[dict[str, Any], dict[str, StepOutcome], TaintLabel, dict[str, Any]]:
    """Execute a validated read-only DAG with atomic calls_remaining counter and taint tracking."""
    ordered = validate_and_sort_dag(steps)
    outcomes: dict[str, StepOutcome] = {}
    emitted: dict[str, Any] = {}
    all_taints: list[TaintLabel] = []
    tainted_pub_flow = False
    partial = False

    calls_remaining = max_total_calls
    bytes_used = 0
    t_start = time.monotonic()

    for step in ordered:
        if (time.monotonic() - t_start) * 1000 > max_wall_ms:
            raise PipelineError("PIPELINE_LIMIT_EXCEEDED", f"Pipeline wall time exceeded {max_wall_ms} ms.")

        sid = step["id"]
        kind = step["kind"]
        try:
            if kind == "call_read":
                tool = step["tool"]
                is_ow = tool_open_world_fn(tool)
                raw_args = step.get("arguments", {})

                # Check for $gw_ref_map fan-out (top-level arg)
                map_arg_key = None
                for ak, av in raw_args.items():
                    if isinstance(av, dict) and "$gw_ref_map" in av:
                        map_arg_key = ak
                        break

                if map_arg_key is not None:
                    map_spec = raw_args[map_arg_key]
                    src_id = map_spec["$gw_ref_map"]
                    src = outcomes.get(src_id)
                    if src is None or src.status != "ok":
                        raise PipelineError("PIPELINE_VALIDATION_ERROR", f"Dangling or failed $gw_ref_map '{src_id}'.")
                    items = eval_safe_path(src.data, map_spec.get("path", "$"))
                    if not isinstance(items, list):
                        raise PipelineError("PIPELINE_VALIDATION_ERROR", "$gw_ref_map must resolve to an array.")
                    lim = min(int(map_spec.get("limit", MAX_PIPELINE_FANOUT)), MAX_PIPELINE_FANOUT)
                    fan_items = items[:lim]
                    results_list = []
                    step_taints = [src.taint]
                    for item in fan_items:
                        if calls_remaining <= 0:
                            raise PipelineError("PIPELINE_LIMIT_EXCEEDED", "Pipeline exceeded max_total_upstream_calls.")
                        dec = check_taint_flow(
                            src.taint,
                            target_tool=tool,
                            target_param=map_arg_key,
                            target_open_world=is_ow,
                            param_value=item,
                            taint_safe_params=taint_safe_params,
                        )
                        if not dec.allowed:
                            raise PipelineError(dec.code or "TAINT_FLOW_BLOCKED", dec.reason or "Taint flow blocked.")
                        tainted_pub_flow = tainted_pub_flow or dec.tainted_public_flow
                        base_args = {k: v for k, v in raw_args.items() if k != map_arg_key}
                        resolved_rest, extra_t, pf = resolve_gw_refs(
                            base_args, outcomes,
                            target_tool=tool, target_param="", target_open_world=is_ow,
                            taint_safe_params=taint_safe_params,
                        )
                        tainted_pub_flow = tainted_pub_flow or pf
                        step_taints.extend(extra_t)
                        resolved_rest[map_arg_key] = item
                        calls_remaining -= 1
                        val, vt, _hid = call_read_fn(tool, resolved_rest)
                        results_list.append(val)
                        step_taints.append(vt)
                        bytes_used += len(compact_json(val).encode("utf-8"))
                        if bytes_used > max_total_bytes:
                            raise PipelineError("PIPELINE_LIMIT_EXCEEDED", "Pipeline exceeded max_total_upstream_bytes.")
                    j_taint = join_taint(*step_taints)
                    outcomes[sid] = StepOutcome(sid, kind, "ok", data=results_list, taint=j_taint, bytes=len(compact_json(results_list).encode("utf-8")))
                else:
                    if calls_remaining <= 0:
                        raise PipelineError("PIPELINE_LIMIT_EXCEEDED", "Pipeline exceeded max_total_upstream_calls.")
                    resolved_args, ref_taints, pf = resolve_gw_refs(
                        raw_args, outcomes,
                        target_tool=tool, target_param="", target_open_world=is_ow,
                        taint_safe_params=taint_safe_params,
                    )
                    tainted_pub_flow = tainted_pub_flow or pf
                    calls_remaining -= 1
                    val, vt, hid = call_read_fn(tool, resolved_args)
                    b = len(compact_json(val).encode("utf-8"))
                    bytes_used += b
                    if bytes_used > max_total_bytes:
                        raise PipelineError("PIPELINE_LIMIT_EXCEEDED", "Pipeline exceeded max_total_upstream_bytes.")
                    j_taint = join_taint(vt, *ref_taints)
                    outcomes[sid] = StepOutcome(sid, kind, "ok", data=val, taint=j_taint, handle_id=hid, bytes=b)

            elif kind == "query_handle":
                if "source_step" in step:
                    src = outcomes.get(step["source_step"])
                    if src is None or src.status != "ok":
                        raise PipelineError("PIPELINE_VALIDATION_ERROR", f"source_step '{step['source_step']}' failed or missing.")
                    base_data, base_taint = src.data, src.taint
                else:
                    base_data, base_taint = handle_get_fn(step["handle"])

                ref_taints = [base_taint]

                def _resolve_right(rh: str) -> Any:
                    rdata, rt = handle_get_fn(rh)
                    ref_taints.append(rt)
                    return rdata

                res_data, _used_rhs, _nf = execute_dsl(
                    base_data,
                    step["ops"],
                    path=step.get("path", "$"),
                    handle_resolver=_resolve_right,
                )
                j_taint = join_taint(*ref_taints)
                hid = store_derived_fn(f"pipeline.{sid}", res_data, j_taint) if store_derived_fn else None
                b = len(compact_json(res_data).encode("utf-8"))
                outcomes[sid] = StepOutcome(sid, kind, "ok", data=res_data, taint=j_taint, handle_id=hid, bytes=b)

            elif kind == "emit":
                for out_name, spec in step.get("outputs", {}).items():
                    from_id, out_path = _parse_emit_spec(spec, out_name, sid)
                    src = outcomes.get(from_id)
                    if src is None or src.status != "ok":
                        raise PipelineError("PIPELINE_VALIDATION_ERROR", f"emit target '{from_id}' failed or missing.")
                    val = eval_safe_path(src.data, out_path) if (out_path and out_path != "$") else src.data
                    emitted[out_name] = val
                    all_taints.append(src.taint)
                outcomes[sid] = StepOutcome(sid, kind, "ok", data=emitted, taint=join_taint(*all_taints))

        except (PipelineError, DSLError) as exc:
            err_code = getattr(exc, "code", "PIPELINE_ERROR")
            err_msg = getattr(exc, "message", str(exc))
            outcomes[sid] = StepOutcome(sid, kind, "error", error=err_msg, error_code=err_code)
            if on_error == "fail_fast":
                raise PipelineError(err_code, err_msg, details={"step": sid}) from exc
            partial = True

    if not emitted and ordered:
        last_ok = [outcomes[s["id"]] for s in ordered if outcomes.get(s["id"]) and outcomes[s["id"]].status == "ok"]
        if last_ok:
            emitted = {"result": last_ok[-1].data}
            all_taints.append(last_ok[-1].taint)

    final_taint = join_taint(*all_taints)
    stats = {
        "steps_executed": len(outcomes),
        "upstream_calls_used": max_total_calls - calls_remaining,
        "upstream_bytes": bytes_used,
        "partial": partial,
        "tainted_public_flow": tainted_pub_flow,
    }
    return emitted, outcomes, final_taint, stats
