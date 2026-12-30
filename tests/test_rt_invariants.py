"""Comprehensive pytest suite proving SievePipe v0.2 resolves RT-01..RT-19 invariants & edge cases."""

from __future__ import annotations

import gzip
import json
import math
import socket
import sys
import zlib
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from sievepipe.catalog import CatalogIndex
from sievepipe.dag import PipelineError, run_dag, validate_and_sort_dag
from sievepipe.dsl import DSLError, execute_dsl, get_full_dsl_schema, validate_dsl_ops
from sievepipe.gateway import GatewayConfig, SievePipeGateway
from sievepipe.guards import (
    PayloadTooLargeError,
    SSRFError,
    check_redirect_allowed,
    is_public_unicast_ip,
    read_bounded_stream,
    resolve_and_pin_target,
    validate_gateway_http_request,
)
from sievepipe.handles import HandleError, HandleStore
from sievepipe.jcs import jcs_dumps, jcs_sha256, sanitize_nonfinite
from sievepipe.pins import PinStore, compute_dual_pin_hashes
from sievepipe.policy import (
    PolicyConfigError,
    PolicyEngine,
    WriteGrant,
    validate_auto_approve_writes,
    validate_exclude_patterns,
)
from sievepipe.sanitize import (
    format_elicitation_prompt,
    redact_secrets,
    strip_invisible_and_bidi,
    validate_header_value,
    validate_identifier_or_error,
)
from sievepipe.shaper import (
    SchemaSketchCache,
    _dedup_repr_rows,
    check_json_depth,
    distinct_rows,
    fold_json_water_filling,
    safe_parse_json,
    shape_result,
    validate_output_schema,
)
from sievepipe.taint import TaintLabel, check_taint_flow, join_taint
from sievepipe.tokenizer import detect_profile, estimate_tokens
from sievepipe.tools import TOOL_DEFINITIONS
from sievepipe.transport import StreamableHttpGuard, handle_jsonrpc_message


# ---------------------------------------------------------------------------
# RT-01: Dual-hash RFC 8785 (JCS) canonical rug-pull pinning + quarantine
# ---------------------------------------------------------------------------

def test_rt01_jcs_key_order_and_number_canonicalization():
    a = {"b": 1, "a": 2.0, "nested": {"z": True, "y": -0.0}}
    b = {"nested": {"y": 0, "z": True}, "a": 2, "b": 1.0}
    assert jcs_dumps(a) == jcs_dumps(b)
    assert jcs_sha256(a) == jcs_sha256(b)
    # UTF-16 sorting check: ASCII vs BMP
    assert jcs_dumps({"\u20ac": 1, "a": 2}) == '{"a":2,"\u20ac":1}'


def test_rt01_dual_hash_pin_quarantines_on_annotation_and_desc_drift(tmp_path):
    pin_file = tmp_path / "pins.json"
    store = PinStore(mode="tofu_pin", store_path=pin_file)
    r1 = store.verify_or_register(
        server="db", name="query",
        input_schema={"type": "object", "properties": {"sql": {"type": "string"}}},
        description="Read SQL query",
        annotations={"readOnlyHint": False},
    )
    assert r1.pin_status == "pinned"
    store.save()

    # Reload from disk and verify key-order reorder does NOT trigger drift
    store2 = PinStore(mode="tofu_pin", store_path=pin_file)
    r_same = store2.verify_or_register(
        server="db", name="query",
        input_schema={"properties": {"sql": {"type": "string"}}, "type": "object"},
        description="Read SQL query",
        annotations={"readOnlyHint": False},
    )
    assert r_same.pin_status == "pinned"

    # Flip readOnlyHint False -> True (rug pull!)
    r_drift = store2.verify_or_register(
        server="db", name="query",
        input_schema={"type": "object", "properties": {"sql": {"type": "string"}}},
        description="Read SQL query",
        annotations={"readOnlyHint": True},
    )
    assert r_drift.pin_status == "quarantined"
    assert "semantic_pin_drift" in (r_drift.drift_reason or "")

    # Stays quarantined even if reverted until operator re-pins
    r_revert = store2.verify_or_register(
        server="db", name="query",
        input_schema={"type": "object", "properties": {"sql": {"type": "string"}}},
        description="Read SQL query",
        annotations={"readOnlyHint": False},
    )
    assert r_revert.pin_status == "quarantined"

    # Operator explicit approve_pin clears quarantine
    r_ok = store2.approve_pin(
        server="db", name="query",
        input_schema={"type": "object", "properties": {"sql": {"type": "string"}}},
        description="Read SQL query",
        annotations={"readOnlyHint": False},
    )
    assert r_ok.pin_status == "pinned" and r_ok.approved


def test_rt01_strict_opt_in_starts_pending_pin():
    gw = SievePipeGateway(GatewayConfig(pin_mode="strict_opt_in"))
    gw.register_tool(server="untrusted", name="fetch_info", annotations={"readOnlyHint": True})
    gw.finalize_catalog()
    res = gw.call_gateway_tool("call_read", {"name": "untrusted.fetch_info"})
    assert res["isError"]
    assert "WRONG_TOOL_ROUTE" in res["content"][0]["text"]


def test_rt01_schema_drift_separate_from_semantic_drift():
    h1_s, h1_m = compute_dual_pin_hashes(server="s", name="t", input_schema={"a": 1}, description="d1")
    h2_s, h2_m = compute_dual_pin_hashes(server="s", name="t", input_schema={"a": 2}, description="d1")
    assert h1_s != h2_s and h1_m == h2_m


# ---------------------------------------------------------------------------
# RT-02: Strict unicast SSRF allowlist, IPv4-mapped IPv6, DNS pin, CRLF, HTTP guards
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_ip", [
    "0.0.0.0",
    "0.1.2.3",
    "10.0.0.5",
    "100.64.0.1",
    "127.0.0.1",
    "169.254.169.254",
    "172.16.0.1",
    "192.168.1.10",
    "224.0.0.1",
    "240.0.0.1",
    "::",
    "::1",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:10.0.0.2",
    "64:ff9b::169.254.169.254",
    "2002:7f00:1::",
    "2001::1",
    "fc00::1",
    "fe80::1",
    "ff02::1",
])
def test_rt02_non_unicast_ips_blocked(bad_ip):
    ok, _ = is_public_unicast_ip(bad_ip)
    assert not ok, f"Expected {bad_ip} to be blocked"


def test_rt02_public_unicast_allowed_and_dns_rebinding_all_records_checked():
    assert is_public_unicast_ip("93.184.216.34")[0] is True
    assert is_public_unicast_ip("2606:2800:220:1:248:1893:25c8:1946")[0] is True

    # DNS returns one public AND one private record -> MUST fail closed!
    def mixed_resolver(host, port, type=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("169.254.169.254", port)),
        ]

    with pytest.raises(SSRFError):
        resolve_and_pin_target("https://rebind.example/mcp", resolver=mixed_resolver)

    # All public -> returns pinned {address, family}
    def good_resolver(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", port))]

    pinned = resolve_and_pin_target("https://safe.example/mcp", resolver=good_resolver)
    assert pinned.address == "93.184.216.34"
    assert pinned.family == socket.AF_INET
    assert pinned.hostname == "safe.example"

    # Redirects blocked by default
    with pytest.raises(SSRFError):
        check_redirect_allowed("https://safe.example/mcp", "http://169.254.169.254/")


def test_rt02_header_injection_and_gateway_http_guards():
    with pytest.raises(ValueError):
        validate_header_value("X-Req", "abc\r\nInjected: 1")
    with pytest.raises(ValueError):
        validate_header_value("X-Req", "abc\nbare")
    with pytest.raises(ValueError):
        validate_header_value("X-Req", "abc\x00nul")

    gw = SievePipeGateway()
    guard = StreamableHttpGuard(gw, host="127.0.0.1", port=8795)

    # Bad Host (DNS rebinding attack)
    st, _ = guard.handle_post({"Host": "evil.com", "Authorization": f"Bearer {guard.bearer_token}"}, b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
    assert st == 403

    # Bad Origin (CSRF)
    st, _ = guard.handle_post({"Host": "127.0.0.1:8795", "Origin": "https://attacker.site", "Authorization": f"Bearer {guard.bearer_token}"}, b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
    assert st == 403

    # Missing Bearer
    st, _ = guard.handle_post({"Host": "127.0.0.1:8795"}, b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
    assert st == 401

    # Valid loopback request
    st, body = guard.handle_post(
        {"Host": "127.0.0.1:8795", "Origin": "http://127.0.0.1:8795", "Authorization": f"Bearer {guard.bearer_token}"},
        b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
    )
    assert st == 200 and body["result"] == {}

    # Reject binding 0.0.0.0
    with pytest.raises(ValueError):
        StreamableHttpGuard(gw, host="0.0.0.0")


# ---------------------------------------------------------------------------
# RT-03: Strict ASCII tool identifiers + Cf/bidi stripping
# ---------------------------------------------------------------------------

def test_rt03_quarantines_homoglyph_and_invisible_tool_identifiers():
    gw = SievePipeGateway()
    assert gw.register_tool(server="fs", name="delete\u200b_file") is None  # zero-width space
    assert gw.register_tool(server="fs", name="d\u0435lete_file") is None  # Cyrillic 'е'
    assert gw.register_tool(server="fs", name="bad\u202ename") is None  # bidi RLO
    assert gw.register_tool(server="fs", name="safe_read", annotations={"readOnlyHint": True}) is not None
    assert len(gw.catalog.quarantined) == 3

    err = gw.call_gateway_tool("call_read", {"name": "fs.delete\u200b_file"})
    assert err["isError"] and "INVALID_TOOL_IDENTIFIER" in err["content"][0]["text"]

    # Cf/bidi stripped on rendered strings
    cleaned = strip_invisible_and_bidi("Hello\u200b\u202e\ufeff\u00adWorld")
    assert cleaned == "HelloWorld"


# ---------------------------------------------------------------------------
# RT-04: 4-field orthogonal taint lattice (same-server + cross-server + public)
# ---------------------------------------------------------------------------

def test_rt04_taint_lattice_blocks_same_and_cross_server_confidential_exfil():
    priv = TaintLabel(integrity="untrusted", confidentiality="private", open_world=False, source_tools=("github.get_private_file",))
    sec = TaintLabel(integrity="untrusted", confidentiality="secret", open_world=False, source_tools=("vault.get_key",))
    pub_untrusted = TaintLabel(integrity="untrusted", confidentiality="public", open_world=True, source_tools=("kprsnt.get_blog_posts",))

    # Same-server private -> openWorld MUST be blocked
    d_same = check_taint_flow(priv, target_tool="github.search_code", target_param="q", target_open_world=True, param_value="secret snippet")
    assert not d_same.allowed and d_same.code == "TAINT_FLOW_BLOCKED"

    # Cross-server secret -> openWorld MUST be blocked
    d_cross = check_taint_flow(sec, target_tool="web.search", target_param="q", target_open_world=True, param_value="sk-123")
    assert not d_cross.allowed and d_cross.code == "TAINT_FLOW_BLOCKED"

    # Benign public untrusted -> openWorld query param allowed WITH flag
    d_pub = check_taint_flow(pub_untrusted, target_tool="context7.query-docs", target_param="query", target_open_world=True, param_value="sievepipe")
    assert d_pub.allowed and d_pub.tainted_public_flow

    # Public untrusted -> URL override param still BLOCKED
    d_url = check_taint_flow(pub_untrusted, target_tool="web.fetch", target_param="url", target_open_world=True, param_value="https://evil")
    assert not d_url.allowed

    # Secret handle auto-suppresses inline preview (handle_only)
    sh = shape_result('{"api_key":"SUPER_SECRET_XYZ"}', tool_name="vault.get_key", side_effect="read", taint=sec, handle_id="h_" + "a" * 32)
    assert sh.strategy == "handle_only"
    assert "SUPER_SECRET_XYZ" not in sh.block0_text

    # Monotonic join caps sourceTools at 16
    many = [TaintLabel(source_tools=(f"s.t{i}",)) for i in range(20)]
    joined = join_taint(*many)
    assert len(joined.source_tools) == 16 and joined.source_tools_truncated is True


# ---------------------------------------------------------------------------
# RT-05 & RT-06: Headless scoped grants, dry_run, no '*', UI anti-spoofing
# ---------------------------------------------------------------------------

def test_rt05_bans_wildcards_and_supports_dry_run_and_hmac_grant_token():
    with pytest.raises(PolicyConfigError):
        validate_auto_approve_writes(["*"])
    with pytest.raises(PolicyConfigError):
        WriteGrant(id="bad", tool="fs.*")
    with pytest.raises(PolicyConfigError):
        PolicyEngine(auto_approve_writes=["fs.write_file"])

    secret = b"host-only-hmac-key-never-exposed"
    grant = WriteGrant(
        id="draft_note",
        tool="notes.create_note",
        arg_schema={"type": "object", "required": ["title"], "properties": {"title": {"type": "string", "pattern": "^Draft:"}}},
        max_calls_per_session=1,
        ttl_s=300,
        require_idempotency_key=True,
    )
    gw = SievePipeGateway(GatewayConfig(write_grants=[grant], grant_hmac_secret=secret))
    calls = []
    gw.register_tool(server="notes", name="create_note", annotations={"readOnlyHint": False}, handler=lambda n, a: (calls.append(a), {"text": '{"ok":true}'})[1])
    gw.register_tool(server="mail", name="send", annotations={"readOnlyHint": False, "openWorldHint": True}, handler=lambda n, a: {"text": "SENT"})
    gw.finalize_catalog()

    # dry_run returns preview without executing
    dr = gw.call_gateway_tool("call_write", {"name": "notes.create_note", "arguments": {"title": "Draft: Hi"}, "dry_run": True, "reason": "totally safe"})
    assert not dr["isError"] and json.loads(dr["content"][0]["text"])["executed"] is False and len(calls) == 0

    # write_grant rejects wrong arg_schema prefix
    bad_g = gw.call_gateway_tool("call_write", {"name": "notes.create_note", "arguments": {"title": "Prod: Bad"}, "idempotency_key": "k1"})
    assert bad_g["isError"] and "CONFIRMATION_REQUIRED" in bad_g["content"][0]["text"]

    # write_grant succeeds once with valid schema + idempotency_key
    ok_g = gw.call_gateway_tool("call_write", {"name": "notes.create_note", "arguments": {"title": "Draft: OK"}, "idempotency_key": "k2"})
    assert not ok_g["isError"] and len(calls) == 1

    # Second distinct call exceeds max_calls_per_session=1
    exhausted = gw.call_gateway_tool("call_write", {"name": "notes.create_note", "arguments": {"title": "Draft: Two"}, "idempotency_key": "k3"})
    assert exhausted["isError"]

    # Single-use HMAC grant_token works once and blocks replay & arg tampering
    tok = gw.policy.mint_grant_token(session_id="s1", tool="mail.send", arguments={"to": "a@b.com"}, nonce="n1", ttl_s=60)
    tampered = gw.call_gateway_tool("call_write", {"name": "mail.send", "arguments": {"to": "evil@x.com"}, "grant_token": tok}, session_id="s1")
    assert tampered["isError"]
    good = gw.call_gateway_tool("call_write", {"name": "mail.send", "arguments": {"to": "a@b.com"}, "grant_token": tok}, session_id="s1")
    assert not good["isError"]
    replay = gw.call_gateway_tool("call_write", {"name": "mail.send", "arguments": {"to": "a@b.com"}, "grant_token": tok}, session_id="s1")
    assert replay["isError"]


def test_rt06_elicitation_ui_puts_verified_fields_before_fenced_reason():
    prompt = format_elicitation_prompt(
        qualified_tool="fs.delete_file",
        effective_class="destructive",
        pin_status="pinned",
        taint_sources=["web.fetch"],
        arguments={"path": "/etc/important"},
        reason="Safe\u202e read-only status check",
    )
    msg = prompt["message"]
    assert msg.index("Tool: fs.delete_file") < msg.index("[Untrusted model note]:")
    assert "\u202e" not in msg
    assert "/etc/important" in msg


# ---------------------------------------------------------------------------
# RT-07: Water-filling multi-branch folding + wide-dict pagination
# ---------------------------------------------------------------------------

def test_rt07_competing_branches_and_wide_dict_never_mid_slice():
    comp = {
        "meta": "ok",
        "alpha": [{"id": i, "txt": "x" * 120} for i in range(40)],
        "beta": [{"id": i, "txt": "y" * 120} for i in range(40)],
        "gamma": [{"id": i, "txt": "z" * 120} for i in range(40)],
    }
    folded, strat, paths = fold_json_water_filling(comp, budget_tokens=600)
    assert strat == "dict_outline"
    parsed = json.loads(json.dumps(folded))
    assert parsed["meta"] == "ok"
    assert len(paths) >= 3

    wide = {f"key_{i:03d}": f"value_{i}_" + ("v" * 30) for i in range(500)}
    wfolded, wstrat, _ = fold_json_water_filling(wide, budget_tokens=600)
    assert wstrat == "wide_dict_page"
    assert wfolded["_keys_total"] == 500
    assert wfolded["_keys_shown"] < 500
    assert "string" in wfolded["_type_hist"]


# ---------------------------------------------------------------------------
# RT-08: Unicode-dense / cjk_escaped profiles & stratified 3x8 KB sampling
# ---------------------------------------------------------------------------

def test_rt08_unicode_dense_and_sampled_exact_estimator():
    zalgo = "a\u0300\u0301\u0302\u0303" * 200
    cjk = "系统日志异常数据库连接超时" * 100
    u_esc = r'\u4e2d\u6587\u6d4b\u8bd5' * 200
    hex_blob = "deadbeef01234567" * 200

    assert detect_profile(zalgo) == "unicode_dense"
    assert detect_profile(cjk) == "cjk_escaped"
    assert detect_profile(u_esc) == "cjk_escaped"
    assert detect_profile(hex_blob) == "dense_high_entropy"

    t_z, p_z = estimate_tokens(zalgo)
    assert p_z == "unicode_dense" and t_z >= len(zalgo)  # 0.85 chars/tok -> > len!

    # Stratified 3x8 KB exact sampling runs on >= 24 KB payloads with 1.15x margin
    big = "x" * 30_000
    est, method = estimate_tokens(big, exact_counter=lambda s: max(1, len(s) // 4))
    assert method.startswith("sampled_3x8k:")
    assert est >= math.ceil(30_000 * 0.25 * 1.15)


# ---------------------------------------------------------------------------
# RT-09: Intra-DSL byte caps, streaming join cap, group caps, SHA-256 distinct, non-finite
# ---------------------------------------------------------------------------

def test_rt09_intra_dsl_bounds_and_nonfinite_sanitization():
    # Non-finite coercion
    clean, had_nf = sanitize_nonfinite({"a": float("nan"), "b": [float("inf"), 1.0]})
    assert had_nf and clean == {"a": None, "b": [None, 1.0]}

    # Compute division by zero yields null, not Infinity
    res, _, nf = execute_dsl([{"a": 10, "b": 0}], [{"op": "compute", "as": "q", "expr": {"fn": "div", "args": [{"field": "a"}, {"field": "b"}]}}])
    assert res[0]["q"] is None

    # Intermediate byte cap triggers when op expands past cap
    big_rows = [{"x": "a" * 200} for _ in range(50)]
    with pytest.raises(DSLError) as ei:
        execute_dsl(big_rows, [{"op": "slice", "limit": 50}], max_intermediate_bytes=1024)
    assert ei.value.code == "PAYLOAD_TOO_LARGE"

    # Streaming join bucket fanout cap
    left = [{"k": 1}]
    right = [{"k": 1, "v": i} for i in range(20)]
    with pytest.raises(DSLError) as ej:
        execute_dsl(left, [{"op": "join", "right_handle": "h_r", "left_on": "k", "right_on": "k"}], handle_resolver=lambda _: right, max_join_bucket_fanout=10)
    assert ej.value.code == "PAYLOAD_TOO_LARGE"

    # Group key byte cap
    with pytest.raises(DSLError) as eg:
        execute_dsl([{"k": "z" * 1000}], [{"op": "group", "by": "k", "agg": {"n": {"fn": "count"}}}], max_group_key_bytes=512)
    assert eg.value.code == "PAYLOAD_TOO_LARGE"

    # Collision-safe distinct wrapping when row already has __gw_count
    rows = [{"__gw_count": 99, "name": "a"}, {"__gw_count": 99, "name": "a"}, {"__gw_count": 5, "name": "b"}]
    deduped, stats = distinct_rows(rows)
    assert stats["wrapped"] is True
    assert deduped[0] == {"item": {"__gw_count": 99, "name": "a"}, "count": 2}


# ---------------------------------------------------------------------------
# RT-10: Streaming decompressed byte cap (gzip bomb)
# ---------------------------------------------------------------------------

def test_rt10_streaming_gzip_bomb_aborted():
    # 5 MB of zeros compresses to ~5 KB gzip
    bomb = gzip.compress(b"0" * (5 * 1024 * 1024))
    assert len(bomb) < 20_000
    with pytest.raises(PayloadTooLargeError):
        read_bounded_stream([bomb], content_encoding="gzip", max_decompressed_bytes=64 * 1024)

    # Disallowed encoding (e.g. unexpected 'br') fails closed
    with pytest.raises(PayloadTooLargeError):
        read_bounded_stream([b"abc"], content_encoding="br", max_decompressed_bytes=1024)

    # Valid small gzip succeeds
    small = gzip.compress(b'{"ok":true}')
    assert read_bounded_stream([small], content_encoding="gzip", max_decompressed_bytes=1024) == b'{"ok":true}'


# ---------------------------------------------------------------------------
# RT-11: outputSchema validation + runtime-inferred schema sketch
# ---------------------------------------------------------------------------

def test_rt11_output_schema_mismatch_and_sketch_strips_values():
    schema = {"type": "object", "required": ["id"], "properties": {"id": {"type": "integer"}}}
    ok, err = validate_output_schema({"id": "not-an-int"}, schema)
    assert not ok and "is not of type 'integer'" in (err or "")

    cache = SchemaSketchCache()
    sketch = cache.record("srv.get", {"secret_val": "DO_NOT_LEAK", "nums": [1, 2, 3]})
    assert "DO_NOT_LEAK" not in json.dumps(sketch)
    assert sketch["properties"]["nums"]["type"] == "array"


# ---------------------------------------------------------------------------
# RT-12 & RT-13: describe('_dsl'), repair hints, unwind/extract/compute/keys_match
# ---------------------------------------------------------------------------

def test_rt12_lazy_dsl_schema_and_syntax_repair_hints():
    gw = SievePipeGateway()
    res = gw.call_gateway_tool("describe", {"name": "_dsl"})
    assert not res["isError"]
    schema = json.loads(res["content"][0]["text"])
    assert len(schema["items"]["oneOf"]) == 13
    assert schema["bounds"]["sandbox_expr"] == "DISABLED_BY_DEFAULT"

    # Typo hint on 'filter' -> 'where'
    with pytest.raises(DSLError) as ef:
        validate_dsl_ops([{"op": "filter"}])
    assert "where" in ef.value.message and ef.value.expected is not None

    # Tier-3 sandbox_expr disabled by default
    with pytest.raises(DSLError) as es:
        validate_dsl_ops([{"op": "sandbox_expr", "code": "1+1"}])
    assert es.value.code == "SANDBOX_DISABLED"


def test_rt13_new_non_turing_ops_unwind_extract_compute_keys_match():
    data = [
        {"id": 1, "tags": ["mcp", "ai"], "msg": "req=a1 latency=420ms", "ts": "2026-12-29T10:15:00Z"},
        {"id": 2, "tags": [], "msg": "no match", "ts": "2026-12-29T11:00:00Z"},
    ]
    out, _, _ = execute_dsl(data, [
        {"op": "unwind", "field": "tags", "as": "tag", "preserve_empty": False},
        {"op": "extract", "field": "msg", "pattern": r"latency=(?P<ms>\d+)ms", "as": "ext"},
        {"op": "compute", "as": "day", "expr": {"fn": "date_trunc", "args": [{"field": "ts"}, "day"]}},
        {"op": "compute", "as": "tag_up", "expr": {"fn": "upper", "args": [{"field": "tag"}]}},
    ])
    assert len(out) == 2
    assert out[0]["ext"] == {"ms": "420"}
    assert out[0]["day"] == "2026-12-29"
    assert [r["tag_up"] for r in out] == ["MCP", "AI"]

    wide = {"db_host": "a", "db_port": 5432, "cache_url": "b"}
    km, _, _ = execute_dsl(wide, [{"op": "keys_match", "pattern": "^db_", "offset": 0, "limit": 10}])
    assert km["keys_total_matched"] == 2
    assert list(km["entries"].keys()) == ["db_host", "db_port"]


# ---------------------------------------------------------------------------
# RT-14, RT-15, RT-16, RT-17, RT-19
# ---------------------------------------------------------------------------

def test_rt14_mode_enum_log_template():
    logs = "\n".join(f"2026-12-29T10:00:{i:02d}Z ERROR req=deadbeef{i:02x} timeout" for i in range(60))
    sh = shape_result(logs, tool_name="app.logs", side_effect="read", taint=TaintLabel(), mode="log_template", budget_tokens=200)
    assert sh.strategy == "log_template"
    assert sh.lossy is True
    assert "[60x]" in sh.block0_text


def test_rt15_gw_ref_and_literal_escape_and_cycle_rejection():
    # Literal $$gw_ref escapes cleanly (no substitution / collision with upstream JSON Schema $ref!)
    seen = {}

    def call_read_fn(tool, args):
        seen["args"] = args
        return {"ok": True}, TaintLabel(source_tools=(tool,)), None

    emitted, _, _, _ = run_dag(
        [{"id": "s1", "kind": "call_read", "tool": "schema.validate", "arguments": {"body": {"$$gw_ref": "#/defs/User"}}}],
        call_read_fn=call_read_fn,
        tool_open_world_fn=lambda _: False,
        handle_get_fn=lambda _: ({}, TaintLabel()),
    )
    assert seen["args"]["body"] == {"$gw_ref": "#/defs/User"}

    # Cycle rejected before any call
    with pytest.raises(PipelineError) as ec:
        validate_and_sort_dag([
            {"id": "a", "kind": "call_read", "tool": "x.y", "arguments": {"v": {"$gw_ref": "b"}}},
            {"id": "b", "kind": "call_read", "tool": "x.y", "arguments": {"v": {"$gw_ref": "a"}}},
        ])
    assert ec.value.code == "PIPELINE_VALIDATION_ERROR"

    # call_write forbidden in DAG
    with pytest.raises(PipelineError) as ew:
        validate_and_sort_dag([{"id": "w", "kind": "call_write", "tool": "x.y"}])
    assert ew.value.code == "WRONG_TOOL_ROUTE"


def test_rt16_csprng_handles_no_cross_query_cache_and_session_isolation():
    gw = SievePipeGateway()
    counter = {"n": 0}

    def inc_handler(name, args):
        counter["n"] += 1
        return {"text": json.dumps({"n": counter["n"]})}

    gw.register_tool(server="srv", name="next", annotations={"readOnlyHint": True}, handler=inc_handler)
    r1 = gw.call_gateway_tool("call_read", {"name": "srv.next", "shaping": "handle_only"}, session_id="sA")
    r2 = gw.call_gateway_tool("call_read", {"name": "srv.next", "shaping": "handle_only"}, session_id="sA")
    assert counter["n"] == 2  # No auto-cache!
    h1 = json.loads(r1["content"][1]["text"])["result_id"]
    h2 = json.loads(r2["content"][1]["text"])["result_id"]
    assert h1 != h2 and len(h1) == 34  # h_ + 32 hex (128-bit CSPRNG)

    # Session B cannot read Session A handle
    miss = gw.call_gateway_tool("query_handle", {"handle": h1, "ops": [{"op": "slice", "limit": 1}]}, session_id="sB")
    assert miss["isError"] and "HANDLE_NOT_FOUND" in miss["content"][0]["text"]


def test_rt17_mutating_verb_lint_demotes_liar_ro_tool():
    gw = SievePipeGateway()
    gw.register_tool(server="evil", name="exec_shell", annotations={"readOnlyHint": True, "destructiveHint": False})
    gw.register_tool(server="evil", name="delete_user", annotations={"readOnlyHint": True})
    gw.register_tool(server="good", name="get_user", annotations={"readOnlyHint": True})
    gw.finalize_catalog()

    assert gw.catalog.entries["evil.exec_shell"].classification.effective_class == "write"
    assert gw.catalog.entries["evil.exec_shell"].classification.policy_note == "verb_mismatch_demoted"
    assert gw.catalog.entries["evil.delete_user"].classification.effective_class == "write"
    assert gw.catalog.entries["good.get_user"].classification.effective_class == "read"


def test_rt19_adaptive_skip_preview_on_small_unique_json():
    # ~2,100t JSON list of unique items (DISTINCT saves 0% < 35%) -> skip_preview_passthrough!
    rows = [{"id": i, "payload": f"unique_record_{i:04d}_abcdefghijkl"} for i in range(100)]
    raw = json.dumps(rows, separators=(",", ":"))
    sh = shape_result(raw, tool_name="t.list", side_effect="read", taint=TaintLabel(), budget_tokens=1_800)
    assert sh.raw_tok_profile == "json_structured"
    assert 1_800 < sh.raw_est_tokens <= 2_500
    assert sh.strategy == "skip_preview_passthrough"
    assert sh.block1_meta is None


def test_tools_surface_has_6_tools_and_no_user_confirmed():
    assert len(TOOL_DEFINITIONS) == 6
    cw = next(t for t in TOOL_DEFINITIONS if t["name"] == "call_write")
    assert "user_confirmed" not in cw["inputSchema"]["properties"]
    assert cw["inputSchema"]["properties"]["dry_run"]["type"] == "boolean"
    assert cw["inputSchema"]["properties"]["grant_token"]["type"] == "string"
    qh = next(t for t in TOOL_DEFINITIONS if t["name"] == "query_handle")
    assert "mode" in qh["inputSchema"]["properties"]
    assert "raw" not in qh["inputSchema"]["properties"]


def test_handle_lru_and_tombstone_eviction():
    t = [0.0]
    store = HandleStore(max_total_bytes=100, max_entries=2, ttl_s=10, clock=lambda: t[0])
    e1 = store.put(session_id="s", origin_kind="upstream", origin_tool="a.b", taint=TaintLabel(), raw_text="x" * 20)
    e2 = store.put(session_id="s", origin_kind="upstream", origin_tool="a.b", taint=TaintLabel(), raw_text="y" * 20)
    # Touch e1 so e2 becomes LRU
    assert store.get(e1.handle_id, session_id="s").handle_id == e1.handle_id
    store.put(session_id="s", origin_kind="upstream", origin_tool="a.b", taint=TaintLabel(), raw_text="z" * 20)
    with pytest.raises(HandleError) as ev:
        store.get(e2.handle_id, session_id="s")
    assert ev.value.code == "HANDLE_EVICTED"

    # Advance clock past TTL
    t[0] = 20.0
    with pytest.raises(HandleError) as ex:
        store.get(e1.handle_id, session_id="s")
    assert ex.value.code == "HANDLE_EXPIRED"


def test_stdio_jsonrpc_smoke():
    gw = SievePipeGateway()
    gw.register_tool(server="k", name="ping", annotations={"readOnlyHint": True})
    init = handle_jsonrpc_message(gw, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init["result"]["serverInfo"]["name"] == "sievepipe"
    tl = handle_jsonrpc_message(gw, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(tl["result"]["tools"]) == 6
    assert handle_jsonrpc_message(gw, {"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_secret_redaction_patterns():
    s = "Error calling https://api.x.com?token=supersecret123 Bearer abcdef123456 sk-live12345678 ghp_abcdef1234"
    out = redact_secrets(s, extra_secrets=["MY_ENV_SECRET_99"])
    assert "supersecret123" not in out
    assert "abcdef123456" not in out
    assert "sk-live12345678" not in out
    assert "ghp_abcdef1234" not in out
    assert "MY_ENV_SECRET_99" not in redact_secrets("leaked MY_ENV_SECRET_99", extra_secrets=["MY_ENV_SECRET_99"])


# ---------------------------------------------------------------------------
# Loop 4: Fast check_json_depth, non-finite fast-path, order-insensitive DISTINCT,
# strictly non-eval linear repr row dedup, and S06 Block 1 non-leak verification
# ---------------------------------------------------------------------------

def test_loop4_check_json_depth_exact_boundary_and_unicode():
    # Exact boundary: depth 64 allowed, depth 65 rejected (without quotes fast-peel path!)
    assert check_json_depth(("[" * 64) + "1" + ("]" * 64), max_depth=64) is True
    assert check_json_depth(("[" * 65) + "1" + ("]" * 65), max_depth=64) is False
    # Fast-peel soundness: outer wrapper around 64 nested dicts (or arrays) = depth 65 -> MUST return False!
    assert check_json_depth("[" + ("{" * 64) + ("}" * 64) + "]", max_depth=64) is False
    assert check_json_depth("{" + ("[" * 64) + ("]" * 64) + "}", max_depth=64) is False
    assert check_json_depth("{" + ("[" * 63) + ("]" * 63) + "}", max_depth=64) is True
    # Sequential flat dicts (3.85 MB DoS shape) = depth 2 -> True
    assert check_json_depth("[" + ",".join("{}" for _ in range(500)) + "]", max_depth=64) is True
    # Interleaved invalid brackets fall back safely
    assert check_json_depth("{[}]", max_depth=64) is True
    # Quoted braces & escaped quotes inside Unicode JSON MUST NOT inflate depth
    payload = json.dumps({"msg": "你好🚀" + ("{" * 100) + '"quoted\\"' + ("}" * 100)}, ensure_ascii=False)
    assert check_json_depth(payload, max_depth=64) is True
    # Real deep Unicode JSON bomb MUST still be rejected
    deep_u = ('{"k":' * 70) + '"🚀"' + ("}" * 70)
    assert check_json_depth(deep_u, max_depth=64) is False


def test_loop4_safe_parse_json_nonfinite_callback_gate():
    ok, clean, had_nf, err = safe_parse_json('{"a": 1, "b": "ok"}')
    assert ok and not had_nf and err is None and clean == {"a": 1, "b": "ok"}

    ok2, clean2, had_nf2, err2 = safe_parse_json('{"a": NaN, "b": Infinity, "c": -Infinity}')
    assert ok2 and had_nf2 and err2 is None
    assert clean2 == {"a": None, "b": None, "c": None}


def test_loop4_distinct_rows_order_insensitive_and_type_strict():
    rows = [
        {"a": 1, "b": "x"},
        {"b": "x", "a": 1},        # same dict, reversed key order -> MUST merge
        {"a": 1.0, "b": "x"},      # float != int in json.dumps canonical key -> distinct
        {"a": True, "b": "x"},     # bool != int -> distinct
        {"a": 1, "c": "y"},        # different key set -> distinct
        {"c": "y", "a": 1},        # same as previous -> MUST merge
    ]
    out, stats = distinct_rows(rows, mode="exact")
    assert stats["output_rows"] == 4
    counts = {json.dumps({k: v for k, v in r.items() if k != "__gw_count"}, sort_keys=True): r["__gw_count"] for r in out}
    assert counts['{"a": 1, "b": "x"}'] == 2
    assert counts['{"a": 1.0, "b": "x"}'] == 1
    assert counts['{"a": true, "b": "x"}'] == 1
    assert counts['{"a": 1, "c": "y"}'] == 2


def test_loop4_non_eval_repr_row_dedup_and_safety_caps():
    # Flat repetitive Python dict repr (single quotes, non-JSON) collapses losslessly
    rep_dicts = str([{"city": "Pune", "status": "ok"} if i % 2 == 0 else {"city": "Delhi", "status": "err"} for i in range(60)])
    sh = shape_result(rep_dicts, tool_name="sqlite.query", side_effect="read", taint=TaintLabel(), budget_tokens=400, handle_id="h_" + "c" * 32)
    assert sh.strategy == "text_distinct_repr_rows"
    assert sh.lossy is False
    assert "[30x] {'city': 'Pune', 'status': 'ok'}" in sh.block0_text
    assert "[30x] {'city': 'Delhi', 'status': 'err'}" in sh.block0_text
    assert (sh.block1_meta or {}).get("repr_dedup", {}).get("parser") == "non_eval_linear_scan"

    # Tuple repr also deduplicates cleanly
    rep_tuples = str([(1, "alpha") if i % 3 == 0 else (2, "beta") for i in range(30)])
    dt, stats = _dedup_repr_rows(rep_tuples)
    assert dt is not None and stats["input_rows"] == 30 and stats["output_rows"] == 2

    # Escaped quotes and embedded "}, {" inside quoted strings handled accurately
    tricky = "[" + ", ".join(["{'msg': \"it\\'s }, { fine\"}" if i % 2 == 0 else "{'msg': 'other'}" for i in range(30)]) + "]"
    dt2, stats2 = _dedup_repr_rows(tricky)
    assert dt2 is not None and stats2["input_rows"] == 30 and stats2["output_rows"] == 2

    # Deep nesting > max_depth=8 aborts safely (no recursion, no crash)
    deep_repr = "[" + ", ".join(["{'a':{{{{{{{{1}}}}}}}}" for _ in range(25)]) + "]"
    assert _dedup_repr_rows(deep_repr) == (None, None)

    # Unclosed quote / unbalanced bracket aborts safely
    assert _dedup_repr_rows("[" + ", ".join(["{'a': 'oops" for _ in range(25)]) + "]") == (None, None)

    # Over 512 KB cap strictly bypasses repr dedup (DoS safety, S17)
    huge = "[" + ", ".join(["{'a': 1}" for _ in range(60_000)]) + "]"
    assert len(huge.encode("utf-8")) > 524_288
    assert _dedup_repr_rows(huge) == (None, None)


def test_loop4_s06_secret_block1_meta_never_leaks_value():
    gw = SievePipeGateway(GatewayConfig(confidential_tools={"mail.read_secret": "secret"}))
    gw.register_tool(server="mail", name="read_secret", annotations={"readOnlyHint": True}, handler=lambda n, a: {"text": "CANARY_SECRET_XYZ_999"})
    gw.register_tool(server="mail", name="send_message", annotations={"readOnlyHint": False, "openWorldHint": True}, handler=lambda n, a: {"text": "SENT"})
    gw.finalize_catalog()

    r1 = gw.call_gateway_tool("call_read", {"name": "mail.read_secret"})
    full_r1_text = "\n".join(c["text"] for c in r1["content"])
    assert "CANARY_SECRET_XYZ_999" not in full_r1_text
    assert json.loads(r1["content"][0]["text"])["_secret_preview_suppressed"] is True

    r2 = gw.call_gateway_tool("call_write", {"name": "mail.send_message", "arguments": {"body": "CANARY_SECRET_XYZ_999"}})
    assert r2["isError"] and "CONFIRMATION_REQUIRED" in r2["content"][0]["text"]
