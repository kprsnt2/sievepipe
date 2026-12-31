"""Canonical SievePipe v0.6 6-tool surface (measured <= 1,500t full serialized JSON, RT-12, RT-14, RT-15, RT-18)."""

from __future__ import annotations

from typing import Any

# Exact 281t o200k_base (795 chars) cheatsheet embedded in query_handle.ops.description (explicit {op:...} syntax fixes pilot12 ambiguity).
DSL_CHEATSHEET = (
    "Ops(max 12, each JSON obj with 'op' key): "
    "{op:select_path,path}|"
    "{op:where,pred:{field,op(eq|ne|lt|lte|gt|gte|in|contains|starts_with|ends_with|exists|is_null|matches),value}|and|or|not}|"
    "{op:grep,pattern,is_regex?,ignore_case?,context?,fields?}|"
    "{op:pick,fields,omit_missing?}|"
    "{op:distinct,by?,count_field?}|"
    "{op:group,by,agg:{k:{fn(count|sum|min|max|avg|distinct_count|distinct_values),field?}}}|"
    "{op:sort,by:[{field,dir(asc|desc)}]}|"
    "{op:join,right_handle,right_path?,left_on,right_on,how(inner|left),right_prefix?}|"
    "{op:slice,unit?,offset?,limit(1..500)}|"
    "{op:unwind,field,as?,preserve_empty?}|"
    "{op:extract,field,pattern,as}|"
    "{op:compute,as,expr:{fn(add|sub|mul|div|round|abs|len|lower|upper|split|date_trunc|coalesce),args}}|"
    "{op:keys_match,pattern,offset?,limit?}. "
    "Full schema: describe(name='_dsl')."
)

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "discover",
        "description": "Search or browse tools with side_effect and policy metadata.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "query": {"type": "string", "maxLength": 256},
                "server": {"type": "string", "maxLength": 64},
                "side_effect": {"type": "string", "enum": ["all", "read", "write", "destructive", "external"], "default": "all"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 25, "default": 8},
                "mode": {"type": "string", "enum": ["tools", "servers"], "default": "tools"},
            },
        },
    },
    {
        "name": "describe",
        "description": "Fetch tool schema, annotations, pin status, or '_dsl' for full DSL schema.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name"],
            "properties": {
                "name": {"type": "string", "pattern": r"^(_dsl|[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9_.-]{1,128})$"},
                "detail": {"type": "string", "enum": ["auto", "compact", "full"], "default": "auto"},
            },
        },
    },
    {
        "name": "call_read",
        "description": "Invoke a read-classified tool; shapes output into valid JSON and caches raw handle.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name"],
            "properties": {
                "name": {"type": "string", "pattern": r"^[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9_.-]{1,128}$"},
                "arguments": {"type": "object", "default": {}},
                "shaping": {"type": "string", "enum": ["auto", "distinct_only", "outline", "handle_only"], "default": "auto"},
                "distinct_mode": {"type": "string", "enum": ["exact", "contiguous", "none"], "default": "exact"},
                "max_tokens": {"type": "integer", "minimum": 128, "maximum": 8000},
            },
        },
    },
    {
        "name": "call_write",
        "description": "Invoke write/destructive/external tool under out-of-band elicitation, dry_run, or scoped grant_token.",
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name"],
            "properties": {
                "name": {"type": "string", "pattern": r"^[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9_.-]{1,128}$"},
                "arguments": {"type": "object", "default": {}},
                "reason": {"type": "string", "maxLength": 240},
                "idempotency_key": {"type": "string", "maxLength": 64},
                "dry_run": {"type": "boolean", "default": False},
                "grant_token": {"type": "string", "maxLength": 256},
                "shaping": {"type": "string", "enum": ["auto", "handle_only"], "default": "auto"},
            },
        },
    },
    {
        "name": "query_handle",
        "description": "Run pure non-Turing DSL (incl. cross-handle join) over a session handle.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["handle", "ops"],
            "properties": {
                "handle": {"type": "string", "pattern": r"^h_[a-f0-9]{20,32}$"},
                "path": {"type": "string", "maxLength": 256, "default": "$"},
                "ops": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 12,
                    "description": DSL_CHEATSHEET,
                    "items": {"type": "object", "required": ["op"]},
                },
                "emit_handle": {"type": "boolean", "default": False},
                "mode": {"type": "string", "enum": ["raw", "log_template"], "default": "raw"},
                "max_tokens": {"type": "integer", "minimum": 128, "maximum": 8000},
            },
        },
    },
    {
        "name": "run_pipeline",
        "description": "Run bounded read-only DAG (call_read|query_handle|emit). Refs & emit: {$gw_ref:id,path?}, {$gw_ref_map:id,path?,limit?}; emit also accepts {from:id}|id; escape literal $$gw_ref.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["steps"],
            "properties": {
                "steps": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 10,
                    "items": {
                        "type": "object",
                        "required": ["id", "kind"],
                        "properties": {
                            "id": {"type": "string", "pattern": r"^[a-z][a-z0-9_]{0,31}$"},
                            "kind": {"type": "string", "enum": ["call_read", "query_handle", "emit"]},
                            "tool": {"type": "string"},
                            "arguments": {"type": "object"},
                            "handle": {"type": "string"},
                            "source_step": {"type": "string"},
                            "path": {"type": "string"},
                            "ops": {"type": "array"},
                            "outputs": {"type": "object"},
                        },
                    },
                },
                "on_error": {"type": "string", "enum": ["fail_fast", "collect_partial"], "default": "fail_fast"},
                "keep_intermediate_handles": {"type": "boolean", "default": True},
                "max_tokens": {"type": "integer", "minimum": 128, "maximum": 8000},
            },
        },
    },
]
