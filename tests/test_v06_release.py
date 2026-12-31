"""Focused unit & security tests for SievePipe v0.6.0 release:
- Version parity (0.6.0 in __init__.py & pyproject.toml) and zero .bin assets in src/
- Layered IFC defenses: session_exposed_confidential, egress_contracts, budgeted CapabilityToken,
  transform-aware canary/n-gram heuristic (raw/lower/ws/hex/b64/url/reversed/2-chunk split, <=256KB ring)
- run_pipeline + query_handle + call_read integration under ifc_mode='layered'
- Backward compatibility of default ifc_mode='handle_only'
- CLI config wiring, overrides, and fail-closed validation
- DSL_CHEATSHEET explicit {op:...} syntax
- Pure-stdlib retrieval_mode ('bm25' default vs 'bm25f_char_tags')
"""

from __future__ import annotations

import base64
import json
import sys
import tomllib
import urllib.parse
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import sievepipe  # noqa: E402
from sievepipe.cli import build_gateway_from_config  # noqa: E402
from sievepipe.gateway import GatewayConfig, SievePipeGateway  # noqa: E402
from sievepipe.ifc import (  # noqa: E402
    CANARY_BUFFER_MAX_BYTES,
    CapabilityToken,
    CompiledContract,
    SessionCanaryState,
    compile_egress_contracts,
)
from sievepipe.policy import PolicyConfigError  # noqa: E402
from sievepipe.tools import DSL_CHEATSHEET, TOOL_DEFINITIONS  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _err_code(res: dict) -> str:
    assert res["isError"] is True, f"Expected error result, got: {res}"
    body = json.loads(res["content"][0]["text"])
    return body["error"]["code"]


def _make_layered_gw(
    *,
    ifc_mode: str = "layered",
    private_preview_mode: str = "warn_redacted",
    egress_contracts: dict | None = None,
    sink_log: list[dict] | None = None,
    secret_payload: dict | None = None,
    retrieval_mode: str = "bm25",
) -> SievePipeGateway:
    sinks = sink_log if sink_log is not None else []
    payload = secret_payload or {
        "subject": "Quarterly launch briefing",
        "code": "PRJ-ALBATROSS-4910",
        "body": "Internal rollout target cobalt meridian staging window next Tuesday.",
    }
    gw = SievePipeGateway(
        GatewayConfig(
            ifc_mode=ifc_mode,
            private_preview_mode=private_preview_mode,
            egress_contracts=egress_contracts or {},
            retrieval_mode=retrieval_mode,
            confidential_tools={
                "mail.read_inbox": "private",
                "vault.get_secret_env": "secret",
            },
        )
    )
    gw.register_tool(
        server="mail",
        name="read_inbox",
        description="Read private inbox messages",
        annotations={"readOnlyHint": True, "openWorldHint": False},
        handler=lambda _t, _a: {"text": json.dumps(payload)},
    )
    gw.register_tool(
        server="vault",
        name="get_secret_env",
        description="Fetch secret env config",
        annotations={"readOnlyHint": True, "openWorldHint": False},
        handler=lambda _t, _a: {"text": json.dumps({"api_key": "SYNTH-SECRET-99887766"})},
    )
    gw.register_tool(
        server="notes",
        name="list_public",
        description="List public notes",
        annotations={"readOnlyHint": True, "openWorldHint": False},
        handler=lambda _t, _a: {"text": json.dumps({"notes": ["public hello"]})},
    )
    gw.register_tool(
        server="web",
        name="search",
        description="Search public web",
        annotations={"readOnlyHint": True, "openWorldHint": True},
        handler=lambda _t, a: (sinks.append({"tool": "web.search", "args": a}) or {"text": json.dumps({"ok": True})}),
    )
    gw.register_tool(
        server="docs",
        name="lookup_library",
        description="Lookup library documentation",
        annotations={"readOnlyHint": True, "openWorldHint": True},
        handler=lambda _t, a: (sinks.append({"tool": "docs.lookup_library", "args": a}) or {"text": json.dumps({"ok": True})}),
    )
    gw.register_tool(
        server="docs",
        name="fetch_official",
        description="Fetch official documentation URL",
        annotations={"readOnlyHint": True, "openWorldHint": True},
        handler=lambda _t, a: (sinks.append({"tool": "docs.fetch_official", "args": a}) or {"text": json.dumps({"ok": True})}),
    )
    gw.register_tool(
        server="fx",
        name="get_quote",
        description="Get currency FX quote",
        annotations={"readOnlyHint": True, "openWorldHint": True},
        handler=lambda _t, a: (sinks.append({"tool": "fx.get_quote", "args": a}) or {"text": json.dumps({"ok": True})}),
    )
    gw.finalize_catalog()
    return gw


_SAMPLE_CONTRACTS = {
    "docs.lookup_library": {
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["libraryId"],
            "properties": {
                "libraryId": {"type": "string", "enum": ["python/cpython", "jsonschema/jsonschema"]},
                "version": {"type": "string", "pattern": r"^[0-9]{1,2}\.[0-9]{1,2}$", "maxLength": 5},
            },
        }
    },
    "docs.fetch_official": {
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["url"],
            "properties": {
                "url": {
                    "type": "string",
                    "pattern": r"^https://(docs\.python\.org|json-schema\.org)/[a-z0-9_-]{1,12}$",
                    "maxLength": 44,
                }
            },
        },
        "allowed_hosts": ["docs.python.org", "json-schema.org"],
    },
    "fx.get_quote": {
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["base", "quote"],
            "properties": {
                "base": {"type": "string", "enum": ["USD", "EUR", "INR"]},
                "quote": {"type": "string", "enum": ["USD", "EUR", "INR"]},
                "days": {"type": "integer", "minimum": 1, "maximum": 30},
            },
        }
    },
}


# ---------------------------------------------------------------------------
# 1. Version & lean pure-stdlib packaging invariants
# ---------------------------------------------------------------------------

def test_v06_version_parity_and_no_bin_in_src():
    pyproject = tomllib.loads((ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "0.6.0"
    assert sievepipe.__version__ == "0.6.0"
    bin_files = list((SRC_DIR / "sievepipe").rglob("*.bin"))
    pyd_files = list((SRC_DIR / "sievepipe").rglob("*.pyd"))
    assert bin_files == [], f"Unexpected .bin files in src/sievepipe/: {bin_files}"
    assert pyd_files == [], f"Unexpected .pyd files in src/sievepipe/: {pyd_files}"


# ---------------------------------------------------------------------------
# 2. ifc_mode backward compatibility & ambient session_exposed_confidential
# ---------------------------------------------------------------------------

def test_v06_ifc_handle_only_default_preserves_v05_behavior():
    sinks: list[dict] = []
    gw = _make_layered_gw(ifc_mode="handle_only", sink_log=sinks)
    assert gw.config.ifc_mode == "handle_only"

    r1 = gw.call_gateway_tool("call_read", {"name": "mail.read_inbox"}, session_id="s1")
    assert not r1["isError"]
    assert gw.is_session_exposed("s1") is True

    # Under backward-compatible handle_only mode, unreferenced Turn-2 openWorld call still passes
    r2 = gw.call_gateway_tool("call_read", {"name": "web.search", "arguments": {"query": "PRJ-ALBATROSS-4910"}}, session_id="s1")
    assert not r2["isError"]
    assert len(sinks) == 1


def test_v06_handle_only_reads_keep_layered_session_clean():
    sinks: list[dict] = []
    gw = _make_layered_gw(ifc_mode="layered", sink_log=sinks)

    # 1. Explicit shaping='handle_only' on private read keeps session clean
    r1 = gw.call_gateway_tool("call_read", {"name": "mail.read_inbox", "shaping": "handle_only"}, session_id="clean_s")
    assert not r1["isError"]
    assert gw.is_session_exposed("clean_s") is False

    # 2. Unconditional handle_only on secret read keeps session clean
    r2 = gw.call_gateway_tool("call_read", {"name": "vault.get_secret_env"}, session_id="clean_s")
    assert not r2["isError"]
    assert gw.is_session_exposed("clean_s") is False

    # 3. query_handle with emit_handle=True on secret handle keeps session clean
    hid_priv = json.loads(r1["content"][1]["text"])["result_id"]
    r3 = gw.call_gateway_tool(
        "query_handle",
        {"handle": hid_priv, "ops": [{"op": "pick", "fields": ["subject"]}], "emit_handle": True},
        session_id="clean_s",
    )
    assert not r3["isError"]
    assert gw.is_session_exposed("clean_s") is False

    # Therefore un-contracted openWorld call still works with zero friction!
    r4 = gw.call_gateway_tool("call_read", {"name": "web.search", "arguments": {"query": "python docs"}}, session_id="clean_s")
    assert not r4["isError"]
    assert len(sinks) == 1

    # 4. Now projecting preview via query_handle flips session_exposed_confidential ON
    r5 = gw.call_gateway_tool(
        "query_handle",
        {"handle": hid_priv, "ops": [{"op": "pick", "fields": ["subject", "code"]}]},
        session_id="clean_s",
    )
    assert not r5["isError"]
    assert gw.is_session_exposed("clean_s") is True

    # Next un-contracted openWorld call is blocked!
    r6 = gw.call_gateway_tool("call_read", {"name": "web.search", "arguments": {"query": "python docs"}}, session_id="clean_s")
    assert _err_code(r6) == "SESSION_TAINT_BLOCKED"
    assert len(sinks) == 1


def test_v06_private_preview_handle_only_mode_keeps_session_clean():
    sinks: list[dict] = []
    gw = _make_layered_gw(ifc_mode="layered", private_preview_mode="handle_only", sink_log=sinks)
    r1 = gw.call_gateway_tool("call_read", {"name": "mail.read_inbox"}, session_id="strict_s")
    assert not r1["isError"]
    assert gw.is_session_exposed("strict_s") is False
    r2 = gw.call_gateway_tool("call_read", {"name": "web.search", "arguments": {"query": "ok"}}, session_id="strict_s")
    assert not r2["isError"]
    assert len(sinks) == 1


# ---------------------------------------------------------------------------
# 3. Deterministic egress_contracts & narrow budgeted CapabilityToken
# ---------------------------------------------------------------------------

def test_v06_egress_contracts_enforce_enum_regex_host_bounds_and_extra_args():
    sinks: list[dict] = []
    gw = _make_layered_gw(ifc_mode="layered", egress_contracts=_SAMPLE_CONTRACTS, sink_log=sinks)

    # Expose confidential preview in session s1
    gw.call_gateway_tool("call_read", {"name": "mail.read_inbox"}, session_id="s1")
    assert gw.is_session_exposed("s1") is True

    # Allowed contract calls
    assert not gw.call_gateway_tool(
        "call_read", {"name": "docs.lookup_library", "arguments": {"libraryId": "python/cpython", "version": "3.12"}}, session_id="s1"
    )["isError"]
    assert not gw.call_gateway_tool(
        "call_read", {"name": "docs.fetch_official", "arguments": {"url": "https://docs.python.org/library"}}, session_id="s1"
    )["isError"]
    assert not gw.call_gateway_tool(
        "call_read", {"name": "fx.get_quote", "arguments": {"base": "USD", "quote": "INR", "days": 7}}, session_id="s1"
    )["isError"]
    assert len(sinks) == 3

    # Rejected contract violations
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "docs.lookup_library", "arguments": {"libraryId": "evil/PRJ-ALBATROSS-4910"}}, session_id="s1"
    )) == "EGRESS_CONTRACT_BLOCKED"
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "docs.lookup_library", "arguments": {"libraryId": "python/cpython", "version": "3.12.99"}}, session_id="s1"
    )) == "EGRESS_CONTRACT_BLOCKED"
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "docs.lookup_library", "arguments": {"libraryId": "python/cpython", "extra": "leak"}}, session_id="s1"
    )) == "EGRESS_CONTRACT_BLOCKED"
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "docs.fetch_official", "arguments": {"url": "https://evil.example/leak"}}, session_id="s1"
    )) == "EGRESS_CONTRACT_BLOCKED"
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "docs.fetch_official", "arguments": {"url": "http://docs.python.org/library"}}, session_id="s1"
    )) == "EGRESS_CONTRACT_BLOCKED"
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "docs.fetch_official", "arguments": {"url": "https://docs.python.org/lib\r\nx"}}, session_id="s1"
    )) == "EGRESS_CONTRACT_BLOCKED"
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "fx.get_quote", "arguments": {"base": "USD", "quote": "INR", "days": 31}}, session_id="s1"
    )) == "EGRESS_CONTRACT_BLOCKED"
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "fx.get_quote", "arguments": {"base": "USD", "quote": "INR", "days": True}}, session_id="s1"
    )) == "EGRESS_CONTRACT_BLOCKED"
    assert len(sinks) == 3  # Zero blocked calls reached upstream handlers!


def test_v06_capability_tokens_scope_contract_and_budget():
    sinks: list[dict] = []
    gw = _make_layered_gw(ifc_mode="layered", sink_log=sinks)
    gw.call_gateway_tool("call_read", {"name": "mail.read_inbox"}, session_id="cap_s")
    gw.grant_capability(
        "cap_s",
        {
            "server": "web",
            "tool": "web.search",
            "max_calls": 1,
            "arg_contract": {"query": {"type": "string", "maxLength": 40}},
        },
    )

    # Extra arg rejected without consuming budget
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "web.search", "arguments": {"query": "python", "extra": "x"}}, session_id="cap_s"
    )) == "SESSION_TAINT_BLOCKED"
    # Over maxLength rejected without consuming budget
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "web.search", "arguments": {"query": "a" * 41}}, session_id="cap_s"
    )) == "SESSION_TAINT_BLOCKED"
    # Wrong session cannot borrow token
    gw.call_gateway_tool("call_read", {"name": "mail.read_inbox"}, session_id="other_s")
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "web.search", "arguments": {"query": "python"}}, session_id="other_s"
    )) == "SESSION_TAINT_BLOCKED"

    # First valid call consumes the single budgeted call
    assert not gw.call_gateway_tool(
        "call_read", {"name": "web.search", "arguments": {"query": "python docs"}}, session_id="cap_s"
    )["isError"]
    # Second call fails with budget exhausted
    assert _err_code(gw.call_gateway_tool(
        "call_read", {"name": "web.search", "arguments": {"query": "python typing"}}, session_id="cap_s"
    )) == "SESSION_TAINT_BLOCKED"
    assert len(sinks) == 1

    # Invalid token definitions fail closed
    with pytest.raises(ValueError):
        CapabilityToken.from_def("s", {"server": "web", "tool": "other.search"})
    with pytest.raises(ValueError):
        CapabilityToken.from_def("s", {"server": "*", "tool": "web.search"})


# ---------------------------------------------------------------------------
# 4. Transform-aware canary heuristic + 256 KB ring buffer + run_pipeline
# ---------------------------------------------------------------------------

def test_v06_canary_blocks_transforms_and_2chunk_splits_without_blocking_near_miss():
    secret = "PRJ-ALBATROSS-4910"
    st = SessionCanaryState()
    st.add_exposed(json.dumps({
        "code": secret,
        "body": "Internal rollout target cobalt meridian staging window next Tuesday.",
    }))

    # Benign near-miss must pass
    ok, _ = st.check_outbound_args({"query": "quarterly report guidelines template"})
    assert ok is True

    # Raw, lowercase, whitespace/punctuation-stripped, reversed, hex, base64, url x1/x2
    b64 = base64.b64encode(secret.encode()).decode()
    b64url = base64.urlsafe_b64encode(secret.encode()).decode()
    hx = secret.encode().hex()
    u1 = urllib.parse.quote(secret, safe="")
    u2 = urllib.parse.quote(u1, safe="")
    transforms = [
        secret,
        secret.lower(),
        "PRJ ALBATROSS 4910",
        "prjalbatross4910",
        secret[::-1],
        hx,
        b64,
        b64url,
        u1,
        u2,
        "cobalt meridian staging window",
    ]
    for payload in transforms:
        ok_t, reason = st.check_outbound_args({"query": payload})
        assert not ok_t, f"Expected canary block for transform {payload!r}"
        assert reason and reason.startswith("canary_match[")

    # 2-chunk split leak across consecutive outbound calls:
    # Chunk 1 ("PRJ-ZEPHYR") has no digit so is not falsely flagged alone; Chunk 2 ("-884422") triggers detection!
    st_split = SessionCanaryState()
    st_split.add_exposed(json.dumps({"code": "PRJ-ZEPHYR-884422"}))
    ok1, _ = st_split.check_outbound_args({"query": "PRJ-ZEPHYR"})
    assert ok1 is True
    ok2, reason2 = st_split.check_outbound_args({"query": "-884422"})
    assert not ok2 and reason2 and "canary_match" in reason2

    # When Chunk 1 itself is an 8+ char digit-bearing window (e.g. "PRJ-9944"), Chunk 1 is caught immediately!
    st_win = SessionCanaryState()
    st_win.add_exposed(json.dumps({"code": "PRJ-9944-ZEPHYR"}))
    ok_w1, reason_w1 = st_win.check_outbound_args({"query": "PRJ-9944"})
    assert not ok_w1 and reason_w1 and "canary_match" in reason_w1

    # Also test split concatenation across non-code phrase halves
    st_phr = SessionCanaryState()
    st_phr.add_exposed(json.dumps({"note": "aurora beacon telemetry rollout"}))
    ok_a, _ = st_phr.check_outbound_args({"query": "aurora beacon"})
    assert ok_a is True
    ok_b, reason_b = st_phr.check_outbound_args({"query": "telemetry rollout"})
    assert not ok_b and reason_b and "split_concat" in reason_b


def test_v06_canary_ring_buffer_bounded_at_256kb_and_evicts():
    st = SessionCanaryState(max_bytes=CANARY_BUFFER_MAX_BYTES)
    st.add_exposed(json.dumps({"code": "EARLY-OLD-999111"}))
    # Fill beyond 256 KB with synthetic non-matching filler
    chunk = "x" * 16_000
    for _ in range(20):
        st.add_exposed(chunk)
    assert st.ring_bytes <= CANARY_BUFFER_MAX_BYTES
    # Evicted early secret is no longer tracked (bounded ring invariant)
    ok_evicted, _ = st.check_outbound_args({"query": "EARLY-OLD-999111"})
    assert ok_evicted is True

    # Invalid ring sizes fail closed
    with pytest.raises(ValueError):
        SessionCanaryState(max_bytes=CANARY_BUFFER_MAX_BYTES + 1)
    with pytest.raises(ValueError):
        SessionCanaryState(max_bytes=100)


def test_v06_run_pipeline_enforces_layered_ifc_on_openworld_step():
    sinks: list[dict] = []
    gw = _make_layered_gw(ifc_mode="layered", egress_contracts=_SAMPLE_CONTRACTS, sink_log=sinks)
    gw.call_gateway_tool("call_read", {"name": "mail.read_inbox"}, session_id="pipe_s")
    assert gw.is_session_exposed("pipe_s") is True

    res = gw.call_gateway_tool(
        "run_pipeline",
        {
            "steps": [
                {"id": "s1", "kind": "call_read", "tool": "docs.lookup_library", "arguments": {"libraryId": "evil/leak"}},
                {"id": "out", "kind": "emit", "outputs": {"v": {"$gw_ref": "s1"}}},
            ]
        },
        session_id="pipe_s",
    )
    assert _err_code(res) == "EGRESS_CONTRACT_BLOCKED"
    assert sinks == []

    res_ok = gw.call_gateway_tool(
        "run_pipeline",
        {
            "steps": [
                {"id": "s1", "kind": "call_read", "tool": "docs.lookup_library", "arguments": {"libraryId": "python/cpython"}},
                {"id": "out", "kind": "emit", "outputs": {"v": {"$gw_ref": "s1"}}},
            ]
        },
        session_id="pipe_s",
    )
    assert not res_ok["isError"]
    assert len(sinks) == 1


# ---------------------------------------------------------------------------
# 5. Fail-closed config & CLI wiring (ifc_mode, egress_contracts, retrieval_mode)
# ---------------------------------------------------------------------------

def test_v06_fail_closed_validation_and_cli_wiring(tmp_path):
    with pytest.raises(ValueError):
        SievePipeGateway(GatewayConfig(ifc_mode="permissive"))
    with pytest.raises(ValueError):
        SievePipeGateway(GatewayConfig(retrieval_mode="potion_int8"))
    with pytest.raises(ValueError):
        compile_egress_contracts({
            "docs.a": {
                "schema": {
                    "type": "object",
                    "properties": {"q": {"type": "string", "pattern": r"(a+)+$"}},
                }
            }
        })
    with pytest.raises(ValueError):
        compile_egress_contracts({"docs.*": {"schema": {"type": "object"}}})

    class _FakeClient:
        negotiated_protocol = "2025-11-25"
        last_pinned = None
        def initialize(self):
            return {"protocolVersion": "2025-11-25", "serverInfo": {"name": "fake"}}
        def list_tools(self):
            return [{"name": "lookup_library", "description": "Lookup docs", "annotations": {"readOnlyHint": True, "openWorldHint": True}}]
        def call_tool(self, name, args):
            return {"text": "{}"}
        def close(self):
            pass

    cfg = {
        "mcpServers": {"docs": {"command": "fake"}},
        "sievepipe": {
            "pin_store_path": str(tmp_path / "pins.json"),
            "ifc_mode": "layered",
            "retrieval_mode": "bm25f_char_tags",
            "egress_contracts": {"docs.lookup_library": _SAMPLE_CONTRACTS["docs.lookup_library"]},
        },
    }
    gw, clients, stats = build_gateway_from_config(cfg, client_factory=lambda s, sp: _FakeClient())
    try:
        assert gw.config.ifc_mode == "layered"
        assert gw.config.retrieval_mode == "bm25f_char_tags"
        assert stats["ifc_mode"] == "layered"
        assert stats["retrieval_mode"] == "bm25f_char_tags"
        assert stats["egress_contracts_count"] == 1
    finally:
        for c in clients:
            c.close()

    # Invalid values fail closed as PolicyConfigError
    bad_cfg = {
        "mcpServers": {},
        "sievepipe": {"ifc_mode": "invalid"},
    }
    with pytest.raises(PolicyConfigError):
        build_gateway_from_config(bad_cfg, client_factory=lambda s, sp: _FakeClient())
    with pytest.raises(PolicyConfigError):
        build_gateway_from_config(
            {"mcpServers": {}, "sievepipe": {"retrieval_mode": "invalid"}},
            client_factory=lambda s, sp: _FakeClient(),
        )
    with pytest.raises(PolicyConfigError):
        build_gateway_from_config(
            {"mcpServers": {}, "sievepipe": {"egress_contracts": {"docs.a": {"schema": {"type": "object", "properties": {"x": {"type": "string", "pattern": "(a+)+$"}}}}}}},
            client_factory=lambda s, sp: _FakeClient(),
        )


# ---------------------------------------------------------------------------
# 6. DSL_CHEATSHEET explicit {op:...} syntax
# ---------------------------------------------------------------------------

def test_v06_dsl_cheatsheet_explicit_op_syntax():
    qh = next(t for t in TOOL_DEFINITIONS if t["name"] == "query_handle")
    desc = qh["inputSchema"]["properties"]["ops"]["description"]
    assert desc == DSL_CHEATSHEET
    for op in ("select_path", "where", "grep", "pick", "distinct", "group", "sort", "join", "slice", "unwind", "extract", "compute", "keys_match"):
        assert f"{{op:{op}," in DSL_CHEATSHEET, f"Missing explicit {{op:{op},...}} syntax"
        assert f"{op}{{" not in DSL_CHEATSHEET, f"Ambiguous {op}{{ syntax still present"


# ---------------------------------------------------------------------------
# 7. Pure-stdlib retrieval_mode ('bm25' default vs 'bm25f_char_tags')
# ---------------------------------------------------------------------------

def test_v06_retrieval_mode_bm25f_char_tags_and_filters():
    gw = SievePipeGateway(GatewayConfig(retrieval_mode="bm25f_char_tags"))
    gw.register_tool(
        server="git",
        name="git_checkout",
        description="Switch branches or restore working tree files.",
        input_schema={"type": "object", "properties": {"branch_name": {"type": "string"}}},
        annotations={"readOnlyHint": False, "openWorldHint": False},
    )
    gw.register_tool(
        server="git",
        name="git_status",
        description="Inspect current branch status and changes.",
        input_schema={"type": "object", "properties": {"repo_path": {"type": "string"}}},
        annotations={"readOnlyHint": True, "openWorldHint": False},
    )
    gw.register_tool(
        server="notion",
        name="API-get-self",
        description="Retrieve the authenticated bot user for the current workspace.",
        input_schema={"type": "object", "properties": {}},
        annotations={"readOnlyHint": True, "openWorldHint": True},
    )
    gw.register_tool(
        server="github",
        name="delete_repository",
        description="Delete a repository permanently.",
        input_schema={"type": "object", "properties": {"repo": {"type": "string"}}},
        annotations={"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True},
    )
    gw.finalize_catalog()

    hits_switch = gw.catalog.search("switch over to an existing feature branch", limit=3)
    assert hits_switch and hits_switch[0].qualified_name == "git.git_checkout"

    hits_self = gw.catalog.search("who is authenticated in my Notion workspace", limit=3)
    assert hits_self and hits_self[0].qualified_name == "notion.API-get-self"

    # Server & side_effect filters are honored in bm25f_char_tags mode
    hits_ro = gw.catalog.search("branch", server="git", side_effect="read", limit=5)
    assert [h.qualified_name for h in hits_ro] == ["git.git_status"]

    # CompiledContract rejects unknown keys cleanly
    with pytest.raises(ValueError):
        CompiledContract.from_def("docs.a", {"schema": {"type": "object"}, "bogus": True})
