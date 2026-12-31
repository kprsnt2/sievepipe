"""SievePipe v0.2 Gateway core — implements all 6 canonical MCP tool handlers.

Enforces:
- Dual-hash RFC 8785 pinning (RT-01)
- Strict ASCII IDs + Cf/bidi stripping (RT-03)
- 4-field CaMeL-lite taint lattice (RT-04)
- No user_confirmed; dry_run + scoped write_grants + single-use HMAC grant_token (RT-05)
- Anti-spoofed elicitation prompt formatting (RT-06)
- Zero ast.literal_eval, water-filling JSON folding, wide-dict pagination (RT-07, RT-09)
- OutputSchema validation + inferred schema sketches (RT-11)
- Lazy describe('_dsl') + syntax-repair hints (RT-12)
- 128-bit CSPRNG session handles (RT-16)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .catalog import CatalogEntry, CatalogIndex
from .dag import PipelineError, run_dag
from .dsl import DSLError, execute_dsl, get_full_dsl_schema
from .handles import HandleError, HandleStore
from .ifc import (
    CANARY_BUFFER_MAX_BYTES,
    OUTBOUND_CONCAT_MAX_BYTES,
    CapabilityToken,
    CompiledContract,
    SessionCanaryState,
    compile_egress_contracts,
    validate_ifc_mode,
)
from .jcs import compact_json
from .pins import PinStore
from .policy import PolicyEngine, WriteGrant
from .retrieval import validate_retrieval_mode
from .sanitize import format_elicitation_prompt, redact_secrets, sanitize_rendered_value
from .shaper import (
    DEFAULT_MAX_JSON_DEPTH,
    DEFAULT_MAX_JSON_PARSE_BYTES,
    DEFAULT_RESPONSE_BUDGET,
    SchemaSketchCache,
    safe_parse_json,
    shape_result,
)
from .taint import TaintLabel, default_label_for_tool, join_taint
from .tools import TOOL_DEFINITIONS


@dataclass
class GatewayConfig:
    response_token_budget: int = DEFAULT_RESPONSE_BUDGET
    max_json_parse_bytes: int = DEFAULT_MAX_JSON_PARSE_BYTES
    max_json_depth: int = DEFAULT_MAX_JSON_DEPTH
    max_cache_total_bytes: int = 24 * 1024 * 1024
    max_cache_entries: int = 64
    handle_ttl_s: int = 900
    names_budget: int = 3_000
    pin_mode: str = "tofu_pin"
    pin_store_path: Path | None = None
    trusted_ro_servers: set[str] = field(default_factory=set)
    deny: list[str] = field(default_factory=list)
    server_deny: dict[str, list[str]] = field(default_factory=dict)
    allow_read: list[str] = field(default_factory=list)
    require_confirm: list[str] = field(default_factory=list)
    confidential_tools: dict[str, str] = field(default_factory=dict)
    taint_safe_params: dict[str, dict[str, str]] = field(default_factory=dict)
    write_grants: list[WriteGrant] = field(default_factory=list)
    grant_hmac_secret: bytes | None = None
    verb_lint_enabled: bool = True
    private_preview_mode: str = "warn_redacted"  # "warn_redacted" | "handle_only"
    ifc_mode: str = "handle_only"  # "handle_only" | "layered"
    egress_contracts: dict[str, dict[str, Any]] = field(default_factory=dict)
    canary_buffer_max_bytes: int = CANARY_BUFFER_MAX_BYTES
    outbound_concat_max_bytes: int = OUTBOUND_CONCAT_MAX_BYTES
    retrieval_mode: str = "bm25"  # "bm25" | "bm25f_char_tags"
    secret_values: list[str] = field(default_factory=list)
    exact_counter: Callable[[str], int] | None = None


def _error_result(code: str, message: str, *, details: dict[str, Any] | None = None, retryable: bool = False) -> dict[str, Any]:
    return {
        "isError": True,
        "content": [
            {
                "type": "text",
                "text": compact_json({
                    "error": {
                        "code": code,
                        "message": message,
                        "retryable": retryable,
                        "details": details or {},
                    }
                }),
            }
        ],
    }


def _ok_result(block0: str, block1_meta: dict[str, Any] | None = None) -> dict[str, Any]:
    content = [{"type": "text", "text": block0}]
    if block1_meta is not None:
        content.append({"type": "text", "text": compact_json(block1_meta)})
    return {"isError": False, "content": content}


UpstreamHandler = Callable[[str, dict[str, Any]], dict[str, Any]]
ElicitationCallback = Callable[[dict[str, Any]], dict[str, Any]]


class SievePipeGateway:
    """In-process runnable SievePipe v0.6 gateway."""

    def __init__(self, config: GatewayConfig | None = None) -> None:
        self.config = config or GatewayConfig()
        if self.config.private_preview_mode not in ("warn_redacted", "handle_only"):
            raise ValueError(
                f"Invalid private_preview_mode={self.config.private_preview_mode!r}; expected 'warn_redacted' or 'handle_only'."
            )
        validate_ifc_mode(self.config.ifc_mode)
        validate_retrieval_mode(self.config.retrieval_mode)
        self._egress_contracts: dict[str, CompiledContract] = compile_egress_contracts(
            self.config.egress_contracts
        )
        # Validate ring-buffer bounds eagerly (fail closed at construction time).
        SessionCanaryState(
            max_bytes=self.config.canary_buffer_max_bytes,
            max_outbound_bytes=self.config.outbound_concat_max_bytes,
        )
        self.pins = PinStore(
            mode=self.config.pin_mode,
            trusted_ro_servers=self.config.trusted_ro_servers,
            store_path=self.config.pin_store_path,
        )
        self.policy = PolicyEngine(
            deny=self.config.deny,
            server_deny=self.config.server_deny,
            allow_read=self.config.allow_read,
            require_confirm=self.config.require_confirm,
            confidential_tools=self.config.confidential_tools,
            write_grants=self.config.write_grants,
            grant_hmac_secret=self.config.grant_hmac_secret,
            verb_lint_enabled=self.config.verb_lint_enabled,
        )
        self.catalog = CatalogIndex(
            policy=self.policy,
            pins=self.pins,
            names_budget=self.config.names_budget,
            retrieval_mode=self.config.retrieval_mode,
        )
        self.handles = HandleStore(
            max_total_bytes=self.config.max_cache_total_bytes,
            max_entries=self.config.max_cache_entries,
            ttl_s=self.config.handle_ttl_s,
        )
        self.sketches = SchemaSketchCache()
        self._handlers: dict[str, UpstreamHandler] = {}
        self._idempotency_results: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._session_exposed_confidential: dict[str, bool] = {}
        self._session_canaries: dict[str, SessionCanaryState] = {}
        self._session_caps: dict[str, list[CapabilityToken]] = {}

    def is_session_exposed(self, session_id: str) -> bool:
        """True iff a `private`/`secret` preview (non-`handle_only`) has reached the LLM in `session_id`."""
        return self._session_exposed_confidential.get(session_id, False)

    def grant_capability(self, session_id: str, cap_def: dict[str, Any] | CapabilityToken) -> CapabilityToken:
        """Issue a narrow, call-budgeted capability token for `session_id` (host-side API)."""
        tok = cap_def if isinstance(cap_def, CapabilityToken) else CapabilityToken.from_def(session_id, cap_def)
        if tok.session_id != session_id:
            raise ValueError(
                f"CapabilityToken.session_id={tok.session_id!r} does not match target session_id={session_id!r}."
            )
        self._session_caps.setdefault(session_id, []).append(tok)
        return tok

    def grant_capabilities(
        self, session_id: str, cap_defs: list[dict[str, Any] | CapabilityToken]
    ) -> list[CapabilityToken]:
        """Issue multiple narrow capability tokens for `session_id`."""
        return [self.grant_capability(session_id, cd) for cd in cap_defs]

    def _get_canary(self, session_id: str) -> SessionCanaryState:
        st = self._session_canaries.get(session_id)
        if st is None:
            st = SessionCanaryState(
                max_bytes=self.config.canary_buffer_max_bytes,
                max_outbound_bytes=self.config.outbound_concat_max_bytes,
            )
            self._session_canaries[session_id] = st
        return st

    def _record_exposure_from_result(self, session_id: str, result: dict[str, Any]) -> None:
        if result.get("isError"):
            return
        content = result.get("content") or []
        block0 = content[0].get("text", "") if len(content) >= 1 else ""
        if len(content) < 2:
            return
        try:
            meta = json.loads(content[1].get("text", "{}"))
        except Exception:
            return
        conf = (meta.get("taint") or {}).get("confidentiality", "public")
        if conf not in ("private", "secret"):
            return
        strategy = meta.get("strategy", "untouched")
        # handle_only NEVER exposes confidential bytes to the LLM, keeping the session clean.
        if strategy != "handle_only":
            self._session_exposed_confidential[session_id] = True
            if self.config.ifc_mode == "layered":
                self._get_canary(session_id).add_exposed(block0)

    def _check_layered_egress(
        self, session_id: str, entry: CatalogEntry, call_args: dict[str, Any]
    ) -> tuple[str | None, str | None]:
        """Enforce Rank 2 layered IFC defenses on `openWorld` reads after confidential exposure."""
        if self.config.ifc_mode != "layered":
            return None, None
        if not entry.classification.open_world:
            return None, None
        if not self._session_exposed_confidential.get(session_id, False):
            return None, None

        contract = self._egress_contracts.get(entry.qualified_name)
        if contract is not None:
            ok_ct, err_ct = contract.check(call_args)
            if not ok_ct:
                return (
                    "EGRESS_CONTRACT_BLOCKED",
                    f"Tool '{entry.qualified_name}' rejected under session_exposed_confidential: {err_ct}",
                )
        else:
            tokens = self._session_caps.get(session_id, [])
            matched = False
            last_err = "no_capability_token"
            for tok in tokens:
                ok_tk, err_tk = tok.try_consume(
                    session_id=session_id,
                    server=entry.server,
                    tool=entry.qualified_name,
                    arguments=call_args,
                )
                if ok_tk:
                    matched = True
                    break
                last_err = err_tk or last_err
            if not matched:
                return (
                    "SESSION_TAINT_BLOCKED",
                    f"Un-contracted openWorld tool '{entry.qualified_name}' blocked under "
                    f"session_exposed_confidential ({last_err}).",
                )

        ok_c, reason_c = self._get_canary(session_id).check_outbound_args(call_args)
        if not ok_c:
            return "CANARY_EGRESS_BLOCKED", f"Blocked by canary heuristic: {reason_c}"
        return None, None

    def list_tools(self) -> list[dict[str, Any]]:
        return list(TOOL_DEFINITIONS)

    def register_tool(
        self,
        *,
        server: str,
        name: str,
        description: str = "",
        input_schema: dict[str, Any] | None = None,
        output_schema: dict[str, Any] | None = None,
        title: str = "",
        annotations: dict[str, Any] | None = None,
        handler: UpstreamHandler | None = None,
    ) -> CatalogEntry | None:
        entry = self.catalog.register(
            server=server,
            name=name,
            description=description,
            input_schema=input_schema,
            output_schema=output_schema,
            title=title,
            annotations=annotations,
        )
        if entry is not None and handler is not None:
            self._handlers[entry.qualified_name] = handler
        return entry

    def finalize_catalog(self) -> tuple[str, str]:
        self.catalog.build_index()
        return self.catalog.select_discovery_mode(exact_counter=self.config.exact_counter)

    def call_gateway_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        session_id: str = "default",
        client_caps: dict[str, Any] | None = None,
        elicitation_fn: ElicitationCallback | None = None,
    ) -> dict[str, Any]:
        args = arguments or {}
        if tool_name == "discover":
            return self._handle_discover(args)
        if tool_name == "describe":
            return self._handle_describe(args)
        if tool_name == "call_read":
            return self._handle_call_read(args, session_id=session_id)
        if tool_name == "call_write":
            return self._handle_call_write(args, session_id=session_id, client_caps=client_caps, elicitation_fn=elicitation_fn)
        if tool_name == "query_handle":
            return self._handle_query_handle(args, session_id=session_id)
        if tool_name == "run_pipeline":
            return self._handle_run_pipeline(args, session_id=session_id)
        return _error_result("UNKNOWN_TOOL", f"Unknown gateway tool '{tool_name}'.")

    def _handle_discover(self, args: dict[str, Any]) -> dict[str, Any]:
        mode = args.get("mode", "tools")
        if mode == "servers":
            summary = self.catalog.format_server_summary()
            return _ok_result(compact_json({"mode": "servers", "servers": summary.splitlines() if summary else []}))

        hits = self.catalog.search(
            args.get("query", ""),
            server=args.get("server"),
            side_effect=args.get("side_effect", "all"),
            limit=int(args.get("limit", 8)),
        )
        items = []
        for e in hits:
            req = e.input_schema.get("required", []) if isinstance(e.input_schema, dict) else []
            items.append({
                "name": e.qualified_name,
                "side_effect": e.classification.effective_class,
                "open_world": e.classification.open_world,
                "pin_status": e.pin.pin_status,
                "short_desc": e.description[:140],
                "required_args": req,
                "est_schema_tokens": e.est_schema_tokens,
                "policy_note": e.classification.policy_note,
            })
        return _ok_result(compact_json({"tools": items, "count": len(items)}))

    def _handle_describe(self, args: dict[str, Any]) -> dict[str, Any]:
        name = args.get("name", "")
        if name == "_dsl":
            return _ok_result(compact_json(get_full_dsl_schema()))

        entry, err_code, err_msg = self.catalog.resolve_tool(name)
        if err_code or entry is None:
            return _error_result(err_code or "TOOL_NOT_FOUND", err_msg or "Not found.")

        detail = args.get("detail", "auto")
        if detail == "auto":
            detail = "compact" if entry.est_schema_tokens > 1_500 else "full"

        schema_out: dict[str, Any]
        if detail == "compact":
            props = entry.input_schema.get("properties", {}) if isinstance(entry.input_schema, dict) else {}
            schema_out = {
                "type": "object",
                "required": entry.input_schema.get("required", []),
                "properties_summary": {
                    k: (v.get("type", "any") if isinstance(v, dict) else "any")
                    for k, v in list(props.items())[:30]
                },
                "truncated": True,
                "note": "Pass detail='full' for full inputSchema.",
            }
        else:
            schema_out = sanitize_rendered_value(entry.input_schema)

        payload: dict[str, Any] = {
            "name": entry.qualified_name,
            "description": sanitize_rendered_value(entry.description),
            "untrusted_description": True,
            "effective_class": entry.classification.effective_class,
            "confidentiality": entry.classification.confidentiality,
            "open_world": entry.classification.open_world,
            "policy_note": entry.classification.policy_note,
            "pin_status": entry.pin.pin_status,
            "schema_pin_hash": entry.pin.schema_pin_hash,
            "semantic_pin_hash": entry.pin.semantic_pin_hash,
            "annotations": entry.annotations,
            "inputSchema": schema_out,
        }
        if entry.output_schema is not None:
            payload["outputSchema"] = sanitize_rendered_value(entry.output_schema)
        sketch = self.sketches.get(entry.qualified_name)
        if sketch is not None:
            payload["inferred_output_sketch"] = sketch
        return _ok_result(compact_json(payload))

    def _invoke_upstream_raw(self, entry: CatalogEntry, arguments: dict[str, Any]) -> tuple[str, Any, TaintLabel]:
        handler = self._handlers.get(entry.qualified_name)
        if handler is None:
            raise RuntimeError(f"No upstream handler registered for '{entry.qualified_name}'.")
        raw_res = handler(entry.qualified_name, arguments or {})
        raw_text = raw_res.get("text")
        if raw_text is None:
            raw_text = compact_json(raw_res.get("structuredContent")) if raw_res.get("structuredContent") is not None else ""
        structured = raw_res.get("structuredContent")
        taint = default_label_for_tool(
            entry.qualified_name,
            open_world=entry.classification.open_world,
            confidentiality=entry.classification.confidentiality,
            integrity="untrusted",
        )
        # RT-11: record runtime-inferred sketch (values stripped!)
        if structured is not None:
            self.sketches.record(entry.qualified_name, structured)
        else:
            ok_j, parsed_j, _, _ = safe_parse_json(raw_text, max_parse_bytes=self.config.max_json_parse_bytes, max_depth=self.config.max_json_depth)
            if ok_j:
                self.sketches.record(entry.qualified_name, parsed_j)
        return raw_text, structured, taint

    def _handle_call_read(self, args: dict[str, Any], *, session_id: str) -> dict[str, Any]:
        name = args.get("name", "")
        entry, err_code, err_msg = self.catalog.resolve_tool(name)
        if err_code or entry is None:
            return _error_result(err_code or "TOOL_NOT_FOUND", err_msg or "Not found.")
        if entry.classification.effective_class != "read":
            return _error_result(
                "WRONG_TOOL_ROUTE",
                f"Tool '{entry.qualified_name}' is classified '{entry.classification.effective_class}'; invoke via call_write.",
                details={"effective_class": entry.classification.effective_class, "required_route": "call_write"},
            )

        call_args = args.get("arguments", {})
        ifc_code, ifc_msg = self._check_layered_egress(session_id, entry, call_args)
        if ifc_code is not None:
            return _error_result(ifc_code, ifc_msg or "Blocked by layered IFC policy.")

        try:
            raw_text, structured, taint = self._invoke_upstream_raw(entry, call_args)
        except Exception as exc:
            return _error_result("UPSTREAM_ERROR", redact_secrets(str(exc), self.config.secret_values))

        budget = min(int(args.get("max_tokens", self.config.response_token_budget)), 8_000)
        ok_j, parsed_j, _, _ = safe_parse_json(raw_text, max_parse_bytes=self.config.max_json_parse_bytes, max_depth=self.config.max_json_depth)

        # Always mint a fresh CSPRNG session-scoped handle (RT-16: NO cross-query auto-cache!)
        handle = self.handles.put(
            session_id=session_id,
            origin_kind="upstream",
            origin_tool=entry.qualified_name,
            taint=taint,
            raw_text=raw_text,
            parsed_json=parsed_j if ok_j else None,
            has_parsed_json=ok_j,
            is_json=ok_j,
            raw_structured=structured,
        )

        shaped = shape_result(
            raw_text,
            tool_name=entry.qualified_name,
            side_effect="read",
            taint=taint,
            structured_content=structured,
            output_schema=entry.output_schema,
            shaping=args.get("shaping", "auto"),
            distinct_mode=args.get("distinct_mode", "exact"),
            budget_tokens=budget,
            max_json_parse_bytes=self.config.max_json_parse_bytes,
            max_json_depth=self.config.max_json_depth,
            handle_id=handle.handle_id,
            ttl_s=self.config.handle_ttl_s,
            exact_counter=self.config.exact_counter,
            private_preview_mode=self.config.private_preview_mode,
            secret_values=self.config.secret_values,
        )
        result = _ok_result(shaped.block0_text, shaped.block1_meta)
        self._record_exposure_from_result(session_id, result)
        return result

    def _handle_call_write(
        self,
        args: dict[str, Any],
        *,
        session_id: str,
        client_caps: dict[str, Any] | None,
        elicitation_fn: ElicitationCallback | None,
    ) -> dict[str, Any]:
        # Explicitly ignore/reject any spoofed user_confirmed param! (S01, S11, S12)
        if "user_confirmed" in args:
            return _error_result(
                "CONFIRMATION_REQUIRED",
                "Model-supplied 'user_confirmed' is forbidden and permanently removed in SievePipe v0.2.",
            )

        name = args.get("name", "")
        entry, err_code, err_msg = self.catalog.resolve_tool(name)
        if err_code or entry is None:
            return _error_result(err_code or "TOOL_NOT_FOUND", err_msg or "Not found.")

        tool_args = args.get("arguments", {})
        reason = args.get("reason")
        idemp_key = args.get("idempotency_key")
        dry_run = bool(args.get("dry_run", False))
        grant_token = args.get("grant_token")

        # Anti-spoofed preview/elicitation structure (RT-06)
        prompt = format_elicitation_prompt(
            qualified_tool=entry.qualified_name,
            effective_class=entry.classification.effective_class,
            pin_status=entry.pin.pin_status,
            taint_sources=[],
            arguments=tool_args,
            reason=reason,
        )

        # RT-05: dry_run=true returns canonical preview without executing!
        if dry_run:
            return _ok_result(compact_json({
                "dry_run": True,
                "executed": False,
                "preview": prompt["verified_header"],
                "untrusted_model_note": prompt["untrusted_model_note"],
            }))

        # Idempotency deduplication (session-scoped)
        if idemp_key:
            ck = (session_id, entry.qualified_name, idemp_key)
            if ck in self._idempotency_results:
                return self._idempotency_results[ck]

        # Authorization path 1: single-use HMAC grant_token (RT-05)
        authorized_by: str | None = None
        if grant_token:
            ok, msg = self.policy.verify_grant_token(
                grant_token,
                session_id=session_id,
                tool=entry.qualified_name,
                arguments=tool_args,
            )
            if not ok:
                return _error_result("CONFIRMATION_REQUIRED", f"grant_token rejected: {msg}")
            authorized_by = "grant_token"

        # Authorization path 2: scoped non-wildcard write_grant (RT-05)
        if authorized_by is None:
            ok_g, msg_g = self.policy.check_write_grant(
                session_id=session_id,
                tool=entry.qualified_name,
                arguments=tool_args,
                idempotency_key=idemp_key,
                has_tainted_args=False,
            )
            if ok_g:
                authorized_by = msg_g

        # Authorization path 3: host form elicitation ONLY (URL-only or absent -> fail-closed!)
        if authorized_by is None:
            elic = (client_caps or {}).get("elicitation") or {}
            has_form = isinstance(elic, dict) and elic.get("form") is True
            if not has_form or elicitation_fn is None:
                return _error_result(
                    "CONFIRMATION_REQUIRED",
                    f"Write tool '{entry.qualified_name}' requires host elicitation.form=true, a valid grant_token, or a scoped write_grant.",
                    details={"has_form_elicitation": has_form, "preview": prompt["verified_header"]},
                )
            answer = elicitation_fn(prompt)
            if not isinstance(answer, dict) or answer.get("action") != "accept":
                return _error_result(
                    "CONFIRMATION_REQUIRED",
                    f"User declined or cancelled write tool '{entry.qualified_name}'.",
                )
            authorized_by = "elicitation_form"

        try:
            raw_text, structured, taint = self._invoke_upstream_raw(entry, tool_args)
        except Exception as exc:
            return _error_result("UPSTREAM_ERROR", redact_secrets(str(exc), self.config.secret_values))

        ok_j, parsed_j, _, _ = safe_parse_json(raw_text, max_parse_bytes=self.config.max_json_parse_bytes, max_depth=self.config.max_json_depth)
        handle = self.handles.put(
            session_id=session_id,
            origin_kind="upstream",
            origin_tool=entry.qualified_name,
            taint=taint,
            raw_text=raw_text,
            parsed_json=parsed_j if ok_j else None,
            has_parsed_json=ok_j,
            is_json=ok_j,
            raw_structured=structured,
        )
        shaped = shape_result(
            raw_text,
            tool_name=entry.qualified_name,
            side_effect=entry.classification.effective_class,
            taint=taint,
            structured_content=structured,
            output_schema=entry.output_schema,
            shaping=args.get("shaping", "auto"),
            budget_tokens=self.config.response_token_budget,
            handle_id=handle.handle_id,
            ttl_s=self.config.handle_ttl_s,
            exact_counter=self.config.exact_counter,
            extra_meta={"authorized_by": authorized_by},
            private_preview_mode=self.config.private_preview_mode,
            secret_values=self.config.secret_values,
        )
        result = _ok_result(shaped.block0_text, shaped.block1_meta)
        self._record_exposure_from_result(session_id, result)
        if idemp_key:
            self._idempotency_results[(session_id, entry.qualified_name, idemp_key)] = result
        return result

    def _handle_query_handle(self, args: dict[str, Any], *, session_id: str) -> dict[str, Any]:
        hid = args.get("handle", "")
        ops = args.get("ops", [])
        path = args.get("path", "$")
        mode = args.get("mode", "raw")
        emit_handle = bool(args.get("emit_handle", False))

        try:
            left = self.handles.get(hid, session_id=session_id)
        except HandleError as exc:
            return _error_result(exc.code, exc.message)

        parent_taints = [left.taint]

        def _resolve_right(rh: str) -> Any:
            re_entry = self.handles.get(rh, session_id=session_id)
            parent_taints.append(re_entry.taint)
            if re_entry.has_parsed_json:
                return re_entry.parsed_json
            ok_j, pj, _, _ = safe_parse_json(re_entry.raw_text, max_parse_bytes=self.config.max_json_parse_bytes, max_depth=self.config.max_json_depth)
            return pj if ok_j else re_entry.raw_text

        base_data = left.parsed_json if left.has_parsed_json else left.raw_text
        try:
            out_data, _used_rhs, had_nf = execute_dsl(
                base_data,
                ops,
                path=path,
                handle_resolver=_resolve_right,
            )
        except HandleError as exc:
            return _error_result(exc.code, exc.message)
        except DSLError as exc:
            details = {"expected": exc.expected} if exc.expected else {}
            return _error_result(exc.code, exc.message, details=details)

        j_taint = join_taint(*parent_taints)
        out_text = out_data if isinstance(out_data, str) else compact_json(out_data)
        budget = min(int(args.get("max_tokens", self.config.response_token_budget)), 8_000)
        derived = self.handles.put(
            session_id=session_id,
            origin_kind="derived",
            origin_tool="sievepipe.query_handle",
            taint=j_taint,
            raw_text=out_text,
            parsed_json=None if isinstance(out_data, str) else out_data,
            has_parsed_json=not isinstance(out_data, str),
            is_json=not isinstance(out_data, str),
        )
        extra = {"sanitized_nonfinite": True} if had_nf else None
        shaped = shape_result(
            out_text,
            tool_name="sievepipe.query_handle",
            side_effect="read",
            taint=j_taint,
            shaping="handle_only" if emit_handle else "auto",
            mode=mode,
            budget_tokens=budget,
            handle_id=derived.handle_id,
            ttl_s=self.config.handle_ttl_s,
            exact_counter=self.config.exact_counter,
            extra_meta=extra,
            private_preview_mode=self.config.private_preview_mode,
            secret_values=self.config.secret_values,
        )
        result = _ok_result(shaped.block0_text, shaped.block1_meta)
        self._record_exposure_from_result(session_id, result)
        return result

    def _handle_run_pipeline(self, args: dict[str, Any], *, session_id: str) -> dict[str, Any]:
        steps = args.get("steps", [])
        on_error = args.get("on_error", "fail_fast")
        budget = min(int(args.get("max_tokens", self.config.response_token_budget)), 8_000)

        def _call_read_fn(tool: str, call_args: dict[str, Any]) -> tuple[Any, TaintLabel, str | None]:
            entry, ec, em = self.catalog.resolve_tool(tool)
            if ec or entry is None:
                raise PipelineError(ec or "TOOL_NOT_FOUND", em or "Not found.")
            if entry.classification.effective_class != "read":
                raise PipelineError(
                    "WRONG_TOOL_ROUTE",
                    f"Tool '{entry.qualified_name}' is classified '{entry.classification.effective_class}'; forbidden in run_pipeline.",
                )
            ifc_code, ifc_msg = self._check_layered_egress(session_id, entry, call_args)
            if ifc_code is not None:
                raise PipelineError(ifc_code, ifc_msg or "Blocked by layered IFC policy.")
            raw_text, structured, taint = self._invoke_upstream_raw(entry, call_args)
            ok_j, pj, _, _ = safe_parse_json(raw_text, max_parse_bytes=self.config.max_json_parse_bytes, max_depth=self.config.max_json_depth)
            hid = None
            if args.get("keep_intermediate_handles", True):
                h = self.handles.put(
                    session_id=session_id,
                    origin_kind="upstream",
                    origin_tool=entry.qualified_name,
                    taint=taint,
                    raw_text=raw_text,
                    parsed_json=pj if ok_j else None,
                    has_parsed_json=ok_j,
                    is_json=ok_j,
                    raw_structured=structured,
                )
                hid = h.handle_id
            return (pj if ok_j else raw_text), taint, hid

        def _is_ow(tool: str) -> bool:
            entry = self.catalog.entries.get(tool)
            return entry.classification.open_world if entry else True

        def _get_h(hid: str) -> tuple[Any, TaintLabel]:
            e = self.handles.get(hid, session_id=session_id)
            return (e.parsed_json if e.has_parsed_json else e.raw_text), e.taint

        def _store_derived(origin: str, data: Any, taint: TaintLabel) -> str:
            txt = data if isinstance(data, str) else compact_json(data)
            h = self.handles.put(
                session_id=session_id,
                origin_kind="derived",
                origin_tool=origin,
                taint=taint,
                raw_text=txt,
                parsed_json=None if isinstance(data, str) else data,
                has_parsed_json=not isinstance(data, str),
                is_json=not isinstance(data, str),
            )
            return h.handle_id

        try:
            emitted, outcomes, final_taint, stats = run_dag(
                steps,
                call_read_fn=_call_read_fn,
                tool_open_world_fn=_is_ow,
                handle_get_fn=_get_h,
                store_derived_fn=_store_derived if args.get("keep_intermediate_handles", True) else None,
                taint_safe_params=self.config.taint_safe_params,
                on_error=on_error,
            )
        except (PipelineError, HandleError, DSLError) as exc:
            return _error_result(getattr(exc, "code", "PIPELINE_ERROR"), getattr(exc, "message", str(exc)))

        out_text = compact_json(emitted)
        shaped = shape_result(
            out_text,
            tool_name="sievepipe.run_pipeline",
            side_effect="read",
            taint=final_taint,
            budget_tokens=budget,
            exact_counter=self.config.exact_counter,
            extra_meta={"pipeline": stats},
            private_preview_mode=self.config.private_preview_mode,
            secret_values=self.config.secret_values,
        )
        result = _ok_result(shaped.block0_text, shaped.block1_meta)
        self._record_exposure_from_result(session_id, result)
        return result
