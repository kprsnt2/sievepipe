"""Unit & invariant tests for SievePipe v0.5 hardening:
- emit.outputs {$gw_ref, path?} alignment (v0.4 live catch)
- private_preview_mode ('warn_redacted' default vs 'handle_only' strict)
- pure-stdlib strict safe-regex validator (ReDoS fail-fast, SAC-safe)
- CLI private_preview_mode wiring
- heldout_queries_100.json sanity (zero synonym leakage, 24 servers, zero forbidden tools)
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
BENCH_DIR = ROOT_DIR / "bench"
for p in (str(SRC_DIR), str(BENCH_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from sievepipe.cli import build_gateway_from_config
from sievepipe.dag import PipelineError, run_dag, validate_and_sort_dag
from sievepipe.dsl import DSLError, execute_dsl, validate_dsl_ops, validate_safe_regex
from sievepipe.gateway import GatewayConfig, SievePipeGateway
from sievepipe.shaper import shape_result
from sievepipe.taint import TaintLabel


# ---------------------------------------------------------------------------
# 1. v0.4 live catch: run_pipeline emit.outputs {$gw_ref, path?} alignment
# ---------------------------------------------------------------------------

def test_v05_emit_accepts_gw_ref_from_and_shorthand():
    gw = SievePipeGateway()
    gw.register_tool(
        server="k",
        name="projects",
        annotations={"readOnlyHint": True, "openWorldHint": False},
        handler=lambda n, a: {"text": json.dumps({"projects": [{"name": "sievepipe", "stars": 9}], "total": 1})},
    )
    gw.register_tool(
        server="t",
        name="now",
        annotations={"readOnlyHint": True, "openWorldHint": False},
        handler=lambda n, a: {"text": json.dumps({"utc": "2026-12-30T07:40:00Z"})},
    )
    gw.finalize_catalog()

    res = gw.call_gateway_tool(
        "run_pipeline",
        {
            "steps": [
                {"id": "s1", "kind": "call_read", "tool": "k.projects"},
                {"id": "s2", "kind": "call_read", "tool": "t.now"},
                {
                    "id": "out",
                    "kind": "emit",
                    "outputs": {
                        "top_name": {"$gw_ref": "s1", "path": "$.projects[0].name"},
                        "full_proj": {"$gw_ref": "s1"},
                        "legacy_from": {"from": "s2", "path": "$.utc"},
                        "shorthand": "s2",
                    },
                },
            ]
        },
    )
    assert not res["isError"], res
    body = json.loads(res["content"][0]["text"])
    assert body["top_name"] == "sievepipe"
    assert body["full_proj"]["total"] == 1
    assert body["legacy_from"] == "2026-12-30T07:40:00Z"
    assert body["shorthand"] == {"utc": "2026-12-30T07:40:00Z"}


def test_v05_emit_rejects_malformed_escaped_and_cyclic_refs():
    # Escaped $$gw_ref is forbidden in emit.outputs
    with pytest.raises(PipelineError) as exc1:
        validate_and_sort_dag([
            {"id": "s1", "kind": "call_read", "tool": "k.a"},
            {"id": "out", "kind": "emit", "outputs": {"bad": {"$$gw_ref": "s1"}}},
        ])
    assert exc1.value.code == "PIPELINE_VALIDATION_ERROR"

    # Empty dict missing $gw_ref / from
    with pytest.raises(PipelineError) as exc2:
        validate_and_sort_dag([
            {"id": "s1", "kind": "call_read", "tool": "k.a"},
            {"id": "out", "kind": "emit", "outputs": {"bad": {}}},
        ])
    assert exc2.value.code == "PIPELINE_VALIDATION_ERROR"

    # Unknown step in $gw_ref caught before any upstream call
    with pytest.raises(PipelineError) as exc3:
        validate_and_sort_dag([
            {"id": "out", "kind": "emit", "outputs": {"missing": {"$gw_ref": "ghost"}}},
        ])
    assert exc3.value.code == "PIPELINE_VALIDATION_ERROR"

    # Cycle via emit.$gw_ref caught statically
    with pytest.raises(PipelineError) as exc4:
        validate_and_sort_dag([
            {"id": "out", "kind": "emit", "outputs": {"loop": {"$gw_ref": "out"}}},
        ])
    assert exc4.value.code == "PIPELINE_VALIDATION_ERROR"


# ---------------------------------------------------------------------------
# 2. #4 Tighter privacy defaults: private_preview_mode
# ---------------------------------------------------------------------------

def test_v05_private_preview_warn_redacted_default_json_and_text():
    secret_payload = {
        "from": "alice@example.com",
        "subject": "Status update",
        "note": "Use sk-live-1234567890abcdef and ghp_abc1234567890XYZ plus Bearer eyJhbGciOiJIUzI1NiJ9",
        "url": "https://example.com/hook?token=supersecret999&ok=1",
        "custom": "MY_ENV_SECRET_VALUE",
    }
    gw = SievePipeGateway(
        GatewayConfig(
            confidential_tools={"mail.get_inbox": "private"},
            secret_values=["MY_ENV_SECRET_VALUE"],
        )
    )
    gw.register_tool(
        server="mail",
        name="get_inbox",
        annotations={"readOnlyHint": True, "openWorldHint": False},
        handler=lambda n, a: {"text": json.dumps(secret_payload)},
    )
    gw.finalize_catalog()

    res = gw.call_gateway_tool("call_read", {"name": "mail.get_inbox"})
    assert not res["isError"]
    assert len(res["content"]) == 2, "Block 1 privacy metadata must be emitted even on small passthroughs"
    b0 = res["content"][0]["text"]
    parsed = json.loads(b0)  # Must remain strict valid RFC 8259 JSON!
    b1 = json.loads(res["content"][1]["text"])

    assert parsed["subject"] == "Status update"
    assert "sk-live-1234567890abcdef" not in b0
    assert "ghp_abc1234567890XYZ" not in b0
    assert "eyJhbGciOiJIUzI1NiJ9" not in b0
    assert "supersecret999" not in b0
    assert "MY_ENV_SECRET_VALUE" not in b0
    assert "[REDACTED]" in b0

    assert b1["private_preview_mode"] == "warn_redacted"
    assert "privacy_warning" in b1
    assert b1["redacted"] is True
    assert b1["redacted_count"] == 5

    # Local benign query_handle on non-secret field still works cleanly, and also emits privacy warning!
    hid = b1["result_id"]
    qh = gw.call_gateway_tool("query_handle", {"handle": hid, "ops": [{"op": "pick", "fields": ["from", "subject"]}]})
    assert not qh["isError"]
    assert json.loads(qh["content"][0]["text"]) == {"from": "alice@example.com", "subject": "Status update"}
    assert "privacy_warning" in json.loads(qh["content"][1]["text"])

    # Plain-text private payload without obvious secrets still warns clearly
    sh_plain = shape_result(
        "Hello private team note",
        tool_name="mail.note",
        side_effect="read",
        taint=TaintLabel(integrity="untrusted", confidentiality="private", source_tools=("mail.note",)),
        handle_id="h_" + "a" * 32,
    )
    assert sh_plain.block0_text == "Hello private team note"
    assert sh_plain.block1_meta is not None
    assert sh_plain.block1_meta["private_preview_mode"] == "warn_redacted"
    assert "privacy_warning" in sh_plain.block1_meta
    assert "redacted" not in sh_plain.block1_meta


def test_v05_private_preview_handle_only_strict_mode():
    gw = SievePipeGateway(
        GatewayConfig(
            private_preview_mode="handle_only",
            confidential_tools={"mail.get_dm": "private"},
        )
    )
    gw.register_tool(
        server="mail",
        name="get_dm",
        annotations={"readOnlyHint": True, "openWorldHint": False},
        handler=lambda n, a: {"text": json.dumps({"msg": "CONFIDENTIAL_BODY_123"})},
    )
    gw.finalize_catalog()

    res = gw.call_gateway_tool("call_read", {"name": "mail.get_dm"})
    assert not res["isError"]
    b0 = json.loads(res["content"][0]["text"])
    b1 = json.loads(res["content"][1]["text"])
    assert "CONFIDENTIAL_BODY_123" not in res["content"][0]["text"]
    assert b0["_handle_only"] is True
    assert b0["_private_preview_suppressed"] is True
    assert b1["private_preview_mode"] == "handle_only"
    assert "privacy_warning" in b1

    # Invalid mode rejected fail-closed
    with pytest.raises(ValueError):
        SievePipeGateway(GatewayConfig(private_preview_mode="allow_all"))

    with pytest.raises(ValueError):
        shape_result("x", tool_name="t.a", side_effect="read", taint=TaintLabel(), private_preview_mode="bad")


def test_v05_cli_passes_private_preview_mode(tmp_path):
    class _FakeClient:
        negotiated_protocol = "2025-11-25"
        last_pinned = None
        def initialize(self):
            return {"protocolVersion": "2025-11-25", "serverInfo": {"name": "fake"}}
        def list_tools(self):
            return [{"name": "get_dm", "description": "Read DM", "annotations": {"readOnlyHint": True}}]
        def call_tool(self, name, args):
            return {"text": "secretish dm"}
        def close(self):
            pass

    cfg = {
        "mcpServers": {"mail": {"command": "fake"}},
        "sievepipe": {"private_preview_mode": "handle_only", "pin_store_path": str(tmp_path / "pins.json")},
    }
    gw, clients, _stats = build_gateway_from_config(cfg, client_factory=lambda s, sp: _FakeClient())
    try:
        assert gw.config.private_preview_mode == "handle_only"
    finally:
        for c in clients:
            c.close()


# ---------------------------------------------------------------------------
# 3. #4 Pure-stdlib strict safe-regex validator (ReDoS fail-fast)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_pattern",
    [
        r"(a+)+$",
        r"(a*)*",
        r"(a+)*",
        r"((a|b)+)+",
        r"(a|aa)+",
        r"(a|a)+",
        r"(\w|\d\w)+",
        r"(ab|abc)+",
        r"(.*|x)+",
        r"(a{1,5}){2,5}",
        r"(?:a+b)+",
        r"(?P<x>a+)+",
        r"(a{100}){100}",
        r"a{10000}",
        r"(a)\1",
        r"(?P<a>x)(?P=a)",
        r"(?(1)a|b)",
        r"(?=foo)bar",
        r"(?!foo)bar",
        r"(?<=foo)bar",
        r"(?<!foo)bar",
        r"(?>a+)b",
        r"a++",
        "foo\x00bar",
        "a" * 257,
        "(" * 17 + "a" + ")" * 17,
    ],
)
def test_v05_safe_regex_rejects_redos_fast(bad_pattern):
    t0 = time.perf_counter()
    with pytest.raises(DSLError) as exc:
        validate_safe_regex(bad_pattern)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert exc.value.code == "DSL_VALIDATION_ERROR"
    assert elapsed_ms < 25.0, f"Validator took too long ({elapsed_ms:.2f}ms) on {bad_pattern!r}"


@pytest.mark.parametrize(
    "good_pattern",
    [
        r"lat=(?P<ms>\d+)ms",
        r"^db_",
        r"(GET|POST)+",
        r"(err|warn|fatal)",
        r"[a-z0-9_-]{1,32}",
        r"foo(?:bar)?baz",
        r"literal\[1\]",
        r"backslash\\1",
        r"ERROR|WARN",
        r"(\w|\d)+",  # re._parser optimizes single-atom alternation to [\w\d]+ (linear)
    ],
)
def test_v05_safe_regex_allows_benign_patterns(good_pattern):
    validate_safe_regex(good_pattern)
    # Also verify through DSL validator end-to-end
    validate_dsl_ops([{"op": "grep", "pattern": good_pattern, "is_regex": True}])


def test_v05_dsl_grep_and_extract_reject_nested_quantifier_without_backtracking():
    evil_haystack = "a" * 40 + "!"
    t0 = time.perf_counter()
    with pytest.raises(DSLError):
        execute_dsl(evil_haystack, [{"op": "grep", "pattern": r"(a+)+$", "is_regex": True}])
    assert (time.perf_counter() - t0) * 1000 < 25.0

    with pytest.raises(DSLError):
        execute_dsl([{"msg": evil_haystack}], [{"op": "extract", "field": "msg", "pattern": r"(a|aa)+", "as": "x"}])


# ---------------------------------------------------------------------------
# 4. #3 Held-out 100-query fixture sanity (anti-overfitting verification)
# ---------------------------------------------------------------------------

def test_v05_heldout_100_fixture_integrity():
    data = json.loads((BENCH_DIR / "fixtures" / "heldout_queries_100.json").read_text(encoding="utf-8"))
    queries = data["queries"]
    assert len(queries) == 100
    assert len({q["id"] for q in queries}) == 100
    assert len({q["query"].lower() for q in queries}) == 100

    # Zero overlap with queries_eval_a / queries_eval_b / queries_heldout_20
    existing = set()
    for fn in ("queries_eval_a.json", "queries_eval_b.json", "queries_heldout_20.json"):
        for q, _ in json.loads((BENCH_DIR / "fixtures" / fn).read_text(encoding="utf-8")):
            existing.add(q.lower())
    overlap = existing & {q["query"].lower() for q in queries}
    assert not overlap, f"Duplicate queries with prior eval sets: {overlap}"

    # Zero forbidden write tools in expected list
    for q in queries:
        assert "kprsnt.send_message_to_prashanth" not in q["expected"]
        assert q["intent"] in ("read", "write", "destructive", "external")

    # Zero hand-curated _SYNONYMS trigger terms
    import re
    from sievepipe.catalog import _SYNONYMS
    syn_terms = set(_SYNONYMS.keys())
    hits = []
    for q in queries:
        toks = set(re.findall(r"[a-z0-9]+", q["query"].lower()))
        found = toks & syn_terms
        if found:
            hits.append((q["id"], sorted(found)))
    assert not hits, f"Found avoided _SYNONYMS terms in heldout_queries_100: {hits}"

    # Covers ALL 24 Catalog A servers
    manifest = json.loads((BENCH_DIR / "manifest.json").read_text(encoding="utf-8"))
    skip = set(manifest["real_catalogs"]["catalog_a_skip"])
    all_servers = {Path(fn).stem.removeprefix("extra_") for fn in manifest["real_catalogs"]["files"] if Path(fn).stem not in skip}
    covered = {q["server_group"] for q in queries}
    assert covered == all_servers, f"Missing servers: {all_servers - covered}"
