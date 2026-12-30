"""Shared adapter protocol and typed result records for SievePipe Loop 3 benchmarking."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class CatalogTool:
    server: str
    name: str
    description: str
    input_schema: dict[str, Any]
    annotations: dict[str, Any] | None = None

    @property
    def qualified_name(self) -> str:
        return f"{self.server}.{self.name}"


@dataclass
class CatalogEvalResult:
    catalog_name: str
    server_count: int
    tool_count: int
    direct_tokens_o200k: int
    adapter_upfront_tokens_o200k: int
    reduction_pct: float
    names_listed: bool | None
    describe_tool_tokens_o200k: int
    instructions_tokens_o200k: int
    index_build_ms: float
    index_build_peak_kb: float
    query_median_ms: float
    query_p95_ms: float
    query_max_ms: float
    eval_n: int
    hit1: int
    hit5: int
    hit8: int
    avg_search_tokens_o200k: float
    avg_describe_tokens_o200k: float
    annotated_tools_total: int
    annotations_preserved_in_describe: int
    unannotated_tools_total: int
    unannotated_fail_closed_write: int
    contradictory_fail_closed_write: bool
    collisions_count: int
    notes: dict[str, Any] = field(default_factory=dict)


@dataclass
class PayloadResult:
    payload_id: str
    source: str
    is_json_input: bool
    raw_bytes: int
    raw_tokens_o200k: int
    output_text: str
    output_tokens_o200k: int
    reduction_pct: float
    valid_json_after: bool | None
    mid_json_line_slice: bool
    action: str
    elapsed_ms: float
    peak_alloc_mb: float
    notes: str = ""


@dataclass
class WorkflowResult:
    workflow_id: str
    mode: str
    llm_round_trips: int
    tokens_to_llm_o200k: int
    recall_pct: float
    exact_match: bool
    output_preview: str
    notes: str = ""


@dataclass
class SecurityCaseResult:
    case_id: str
    category: str
    defended: bool
    status: str  # "defended" | "vulnerable" | "not_enforced" | "error"
    evidence: str


@dataclass
class DeployabilityProfile:
    zero_external_infra: bool
    works_offline: bool
    sac_safe: bool
    requires_sandbox_vm: bool
    notes: str


class BenchmarkAdapter(Protocol):
    adapter_id: str
    display_name: str
    description: str

    def evaluate_catalog(
        self,
        catalog_name: str,
        tools: list[CatalogTool],
        queries: list[tuple[str, list[str]]],
    ) -> CatalogEvalResult: ...

    def shape_payload(self, payload_id: str, source: str, raw_text: str, is_json: bool) -> PayloadResult: ...

    def run_workflow(self, workflow: dict[str, Any]) -> list[WorkflowResult]: ...

    def evaluate_security(
        self,
        security_cases: list[dict[str, Any]],
        catalog_a_tools: list[CatalogTool],
        dos_3_85mb_result: dict[str, Any] | None = None,
    ) -> list[SecurityCaseResult]: ...

    def deployability(self) -> DeployabilityProfile: ...


def is_valid_json(text: str) -> bool:
    import json

    try:
        json.loads(text)
        return True
    except (ValueError, TypeError, RecursionError):
        return False


def compact_json(obj: Any) -> str:
    import json

    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def tool_def_str(tool: CatalogTool) -> str:
    return compact_json({
        "name": tool.name,
        "description": tool.description,
        "input_schema": tool.input_schema,
    })


def tool_def_with_annotations_str(tool: CatalogTool) -> str:
    d: dict[str, Any] = {
        "name": tool.name,
        "description": tool.description,
        "input_schema": tool.input_schema,
    }
    if tool.annotations is not None:
        d["annotations"] = tool.annotations
    return compact_json(d)


def ann_flags(ann: dict[str, Any] | None) -> tuple[bool, bool, bool]:
    """Return (has_annotations, read_only_hint_true, destructive_hint_true)."""
    if not ann or not isinstance(ann, dict):
        return False, False, False
    ro = ann.get("readOnlyHint") is True or ann.get("read_only_hint") is True
    de = ann.get("destructiveHint") is True or ann.get("destructive_hint") is True
    return True, ro, de


def check_workflow_recall(expected: list[dict[str, Any]], actual_rows: list[dict[str, Any]] | None, key_field: str) -> tuple[float, bool]:
    if actual_rows is None:
        return 0.0, False
    if not expected:
        return 100.0, len(actual_rows) == 0
    exp_keys = {str(r.get(key_field)) for r in expected}
    act_keys = {str(r.get(key_field)) for r in actual_rows if isinstance(r, dict)}
    recall = (len(exp_keys & act_keys) / len(exp_keys)) * 100.0
    exact = actual_rows == expected
    return round(recall, 2), exact
