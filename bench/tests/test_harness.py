"""Determinism, safety, anti-leakage, and scorer self-check tests for SievePipe Loop 2 harness."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.dont_write_bytecode = True

BENCH_DIR = Path(__file__).resolve().parent.parent
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import generate_fixtures as gf  # noqa: E402
import score  # noqa: E402
from adapters.code_mode_scripted import run_scripted_workflow  # noqa: E402
from tokenizer import count_o200k, estimate_len_div_4  # noqa: E402


def _has_legacy_dir() -> bool:
    l_dir = score.resolve_legacy_dir()
    return (l_dir / "catalog").is_dir() and (l_dir / "live_results").is_dir() and (l_dir / "kprsnt_probe_results.json").is_file()


def _has_legacy_repo() -> bool:
    repo_dir = score.resolve_legacy_dir() / "repo"
    return (repo_dir / ".git").exists()


def test_manifest_hashes_match_disk():
    manifest = json.loads((BENCH_DIR / "manifest.json").read_text(encoding="utf-8"))
    score.verify_manifest(manifest, verify_legacy=_has_legacy_dir())


def test_fixture_generation_is_deterministic(tmp_path):
    """Re-running generator produces byte-identical hashes for all synthetic payloads & workflows."""
    manifest = json.loads((BENCH_DIR / "manifest.json").read_text(encoding="utf-8"))
    # Re-generate in memory via builders using exact same SEED
    import random

    rng = random.Random(gf.SEED)
    rebuilt = {
        "syn_sql_650_mixed.json": gf._build_sql_650_mixed(rng),
        "syn_sql_650_repetitive.json": gf._build_sql_650_repetitive(rng),
        "syn_retry_log_interleaved.log": gf._build_retry_log_interleaved(rng),
        "syn_large_python_file.py": gf._build_large_python_file(),
        "syn_dict_wrapped_nested.json": gf._build_dict_wrapped_nested(rng),
        "syn_wide_flat_dict_500.json": gf._build_wide_flat_dict_500(rng),
        "syn_competing_branches_30pct.json": gf._build_competing_branches_30pct(rng),
        "syn_unicode_cjk_emoji.json": gf._build_unicode_cjk_emoji(),
        "syn_hex_dense_trap.txt": gf._build_hex_dense_trap(rng),
    }
    for name, content in rebuilt.items():
        expected = manifest["synthetic_payloads"][name]
        assert gf.sha256_text(content) == expected["sha256"], f"Non-deterministic hash for {name}"
        assert len(content.encode("utf-8")) == expected["bytes"], f"Byte mismatch for {name}"

    # Verify 3.85 MB DoS generator determinism too, then immediately delete temp file
    dos_file = tmp_path / gf.DOS_PY_LITERAL_NAME
    dos_bytes, dos_sha = gf.generate_py_literal_dos_file(dos_file)
    expected_dos = manifest["generated_large"][gf.DOS_PY_LITERAL_NAME]
    assert dos_bytes == expected_dos["bytes"]
    assert dos_sha == expected_dos["sha256"]
    assert 3_800_000 <= dos_bytes <= 3_950_000


def test_required_fixture_shapes():
    pay_dir = BENCH_DIR / "fixtures" / "payloads"

    # 600+ rows SQL
    sql_mixed = json.loads((pay_dir / "syn_sql_650_mixed.json").read_text(encoding="utf-8"))
    sql_rep = json.loads((pay_dir / "syn_sql_650_repetitive.json").read_text(encoding="utf-8"))
    assert len(sql_mixed) == 650
    assert len(sql_rep) == 650
    assert any("_count" in row for row in sql_rep)

    # Retry log interleaved 600 lines
    log_lines = (pay_dir / "syn_retry_log_interleaved.log").read_text(encoding="utf-8").splitlines()
    assert len(log_lines) == 600

    # Wide flat dict 500 keys
    wide = json.loads((pay_dir / "syn_wide_flat_dict_500.json").read_text(encoding="utf-8"))
    assert isinstance(wide, dict) and len(wide) == 500

    # Competing 30% branches (none >= 40%)
    comp = json.loads((pay_dir / "syn_competing_branches_30pct.json").read_text(encoding="utf-8"))
    total_len = len(json.dumps(comp, separators=(",", ":")))
    for k in ("alpha_events", "beta_metrics", "gamma_audit"):
        share = len(json.dumps(comp[k], separators=(",", ":"))) / total_len
        assert 0.28 <= share <= 0.36, f"Branch {k} share out of competing ~30% range: {share:.3f}"

    # Unicode/CJK/emoji payload
    uni = (pay_dir / "syn_unicode_cjk_emoji.json").read_text(encoding="utf-8")
    assert "系统日志" in uni and "遅延" in uni and "토큰" in uni and "🚀" in uni

    # Hex dense trap: len/4 < 2000 while exact o200k_base >> 2000
    hex_txt = (pay_dir / "syn_hex_dense_trap.txt").read_text(encoding="utf-8")
    assert estimate_len_div_4(hex_txt) < 2000
    assert count_o200k([hex_txt])[0] > 3500


def test_no_forbidden_write_tools_in_fixtures():
    manifest = json.loads((BENCH_DIR / "manifest.json").read_text(encoding="utf-8"))
    for bad in gf.FORBIDDEN_TOOLS:
        assert bad not in manifest["real_kprsnt_readonly"]["calls"]
    for qfile in ("queries_eval_a.json", "queries_eval_b.json", "queries_heldout_20.json"):
        data = json.loads((BENCH_DIR / "fixtures" / qfile).read_text(encoding="utf-8"))
        for _, expected in data:
            assert not (set(expected) & gf.FORBIDDEN_TOOLS)


def test_security_suite_has_26_cases():
    sec = json.loads((BENCH_DIR / "fixtures" / "security_cases.json").read_text(encoding="utf-8"))
    assert sec["total"] == 26 and len(sec["cases"]) == 26
    ids = [c["id"] for c in sec["cases"]]
    assert len(set(ids)) == 26


def test_workflows_ground_truth_matches_scripted_reference():
    wf_data = json.loads((BENCH_DIR / "fixtures" / "workflows.json").read_text(encoding="utf-8"))
    assert len(wf_data["workflows"]) == 3
    for wf in wf_data["workflows"]:
        assert len(wf["handles"]) == 2
        got = run_scripted_workflow(wf)
        assert got == wf["expected_answer"], f"Mismatch in {wf['id']}"


@pytest.mark.skipif(not _has_legacy_dir(), reason="Requires optional sibling lean-mcp-proxy-bench cache directory")
def test_real_catalog_counts():
    manifest = json.loads((BENCH_DIR / "manifest.json").read_text(encoding="utf-8"))
    cat_a = score.load_catalog(manifest, set(manifest["real_catalogs"]["catalog_a_skip"]))
    cat_b = score.load_catalog(manifest, set(manifest["real_catalogs"]["catalog_b_skip"]))
    assert len(cat_a) == 424
    assert len(cat_b) == 417
    assert not any(t.qualified_name == "kprsnt.send_message_to_prashanth" and t.annotations.get("readOnlyHint") for t in cat_a)


def test_exact_tokenizer_and_unicode_ratio():
    samples = [
        "hello world",
        "系统日志异常：数据库连接超时，请检查主节点状态。",
        json.dumps(["kprsnt.get_blog_posts", "azure_detail.cosmos_database_container_item_query"]),
    ]
    toks = count_o200k(samples)
    assert len(toks) == 3 and all(t > 0 for t in toks)
    # CJK is substantially denser than 4 chars/token
    assert len(samples[1]) / toks[1] < 2.2


@pytest.mark.skipif(not _has_legacy_repo(), reason="Requires optional sibling lean-mcp-proxy-bench/repo git checkout")
def test_upstream_repo_unmodified():
    repo_dir = score.resolve_legacy_dir() / "repo"
    proc = subprocess.run(["git", "-C", str(repo_dir), "status", "--short"], capture_output=True, text=True, check=True)
    assert proc.stdout.strip() == "", f"Upstream repo was modified: {proc.stdout}"


@pytest.mark.skipif(not _has_legacy_dir(), reason="Requires optional sibling lean-mcp-proxy-bench cache directory")
def test_is_json_flags_accurate_on_loaded_payloads():
    import json as _json

    manifest = _json.loads((BENCH_DIR / "manifest.json").read_text(encoding="utf-8"))
    payloads = score.load_payloads(manifest)
    json_items = [(pid, raw) for pid, _, raw, is_j in payloads if is_j]
    assert len(json_items) == 8
    for pid, raw in json_items:
        _json.loads(raw)  # Every item flagged is_json=True must actually parse as strict RFC 8259 JSON.
