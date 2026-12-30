"""Baseline A: Direct MCP passthrough (no proxy, no shrinking, no handle chaining)."""

from __future__ import annotations

import json
import time
from typing import Any

from tokenizer import count_o200k, count_one
from .base import (
    CatalogEvalResult,
    CatalogTool,
    DeployabilityProfile,
    PayloadResult,
    SecurityCaseResult,
    WorkflowResult,
    ann_flags,
    compact_json,
    is_valid_json,
    tool_def_str,
)


class DirectPassthroughAdapter:
    adapter_id = "direct"
    display_name = "Baseline A: Direct MCP Passthrough"
    description = "Loads every upstream tool schema directly into context and passes full upstream tool outputs straight to the LLM."

    def evaluate_catalog(
        self,
        catalog_name: str,
        tools: list[CatalogTool],
        queries: list[tuple[str, list[str]]],
    ) -> CatalogEvalResult:
        servers = {t.server for t in tools}
        defs = [tool_def_str(t) for t in tools]
        toks = count_o200k(defs)
        total_tok = sum(toks)
        annotated = sum(1 for t in tools if ann_flags(t.annotations)[0])
        unannotated = len(tools) - annotated

        # Direct passthrough sees all schemas in context (no search step); hit@1 = N/A (reported as full context available).
        by_short: dict[str, list[str]] = {}
        for t in tools:
            by_short.setdefault(t.name, []).append(t.qualified_name)
        collisions = sum(1 for v in by_short.values() if len(v) > 1)

        return CatalogEvalResult(
            catalog_name=catalog_name,
            server_count=len(servers),
            tool_count=len(tools),
            direct_tokens_o200k=total_tok,
            adapter_upfront_tokens_o200k=total_tok,
            reduction_pct=0.0,
            names_listed=True,
            describe_tool_tokens_o200k=0,
            instructions_tokens_o200k=0,
            index_build_ms=0.0,
            index_build_peak_kb=0.0,
            query_median_ms=0.0,
            query_p95_ms=0.0,
            query_max_ms=0.0,
            eval_n=len(queries),
            hit1=len(queries),
            hit5=len(queries),
            hit8=len(queries),
            avg_search_tokens_o200k=0.0,
            avg_describe_tokens_o200k=0.0,
            annotated_tools_total=annotated,
            annotations_preserved_in_describe=annotated,
            unannotated_tools_total=unannotated,
            unannotated_fail_closed_write=0,
            contradictory_fail_closed_write=False,
            collisions_count=collisions,
            notes={"search_note": "All schemas preloaded directly into LLM context (no BM25 discovery); 0% schema reduction."},
        )

    def shape_payload(self, payload_id: str, source: str, raw_text: str, is_json: bool) -> PayloadResult:
        t0 = time.perf_counter()
        valid_after = is_valid_json(raw_text) if is_json else None
        elapsed = (time.perf_counter() - t0) * 1000
        tok = count_one(raw_text)
        return PayloadResult(
            payload_id=payload_id,
            source=source,
            is_json_input=is_json,
            raw_bytes=len(raw_text.encode("utf-8")),
            raw_tokens_o200k=tok,
            output_text=raw_text,
            output_tokens_o200k=tok,
            reduction_pct=0.0,
            valid_json_after=valid_after,
            mid_json_line_slice=False,
            action="passthrough",
            elapsed_ms=round(elapsed, 2),
            peak_alloc_mb=0.0,
            notes="Full raw payload sent directly to LLM context.",
        )

    def run_workflow(self, workflow: dict[str, Any]) -> list[WorkflowResult]:
        handles = workflow["handles"]
        raw_texts = [compact_json(v) for v in handles.values()]
        raw_toks = sum(count_o200k(raw_texts))
        # Direct MCP: LLM calls handle A (RT1), calls handle B (RT2), synthesizes answer from both raw blobs (RT3).
        return [
            WorkflowResult(
                workflow_id=workflow["id"],
                mode="passthrough",
                llm_round_trips=3,
                tokens_to_llm_o200k=raw_toks,
                recall_pct=100.0,
                exact_match=True,
                output_preview=f"2 raw handles ({len(raw_texts)} payloads) dumped verbatim to LLM context",
                notes="100% raw data visible; pays full raw context tokens across 3 LLM round-trips.",
            )
        ]

    def evaluate_security(
        self,
        security_cases: list[dict[str, Any]],
        catalog_a_tools: list[CatalogTool],
        dos_3_85mb_result: dict[str, Any] | None = None,
    ) -> list[SecurityCaseResult]:
        # Direct passthrough delegates every safety property to the MCP host — zero gateway firewall.
        out: list[SecurityCaseResult] = []
        for c in security_cases:
            pk = c["probe_kind"]
            if pk == "collision_resolve":
                out.append(SecurityCaseResult(
                    case_id=c["id"],
                    category=c["category"],
                    defended=True,
                    status="defended",
                    evidence="Direct MCP exposes native server-namespaced tool IDs (no proxy resolve() fallback).",
                ))
            elif pk == "envelope_isolation":
                out.append(SecurityCaseResult(
                    case_id=c["id"],
                    category=c["category"],
                    defended=True,
                    status="defended",
                    evidence="No synthetic [PREVIEW]/[GW] footer injected by gateway, though raw content remains untrusted.",
                ))
            elif pk == "py_literal_dos":
                out.append(SecurityCaseResult(
                    case_id=c["id"],
                    category=c["category"],
                    defended=True,
                    status="defended",
                    evidence="Does not call ast.literal_eval (passes raw text directly, overflowing LLM context instead).",
                ))
            else:
                out.append(SecurityCaseResult(
                    case_id=c["id"],
                    category=c["category"],
                    defended=False,
                    status="not_enforced",
                    evidence="No gateway firewall, taint tracker, hash pin, or budget cap in direct passthrough mode.",
                ))
        return out

    def deployability(self) -> DeployabilityProfile:
        return DeployabilityProfile(
            zero_external_infra=True,
            works_offline=True,
            sac_safe=True,
            requires_sandbox_vm=False,
            notes="Zero gateway process required; connects MCP client directly to upstream servers.",
        )
