# -*- coding: utf-8 -*-
"""Comprehensive zero-mock integration tests for folder-ledger v1.1.0."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import zipfile
from pathlib import Path

import openpyxl
import pytest

SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
CLI_SCRIPT = SCRIPTS_DIR / "folder_ledger_cli.py"
MCP_SCRIPT = SCRIPTS_DIR / "folder_ledger_mcp_server.py"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from core_engine.anchor_guard import (  # noqa: E402
    check_path_collisions,
    collect_live_anchors,
    enforce_ssot_zero_reclaim,
    verify_merged_audio_before_chunk_purge,
)
from core_engine.forensic_census import scan_directory_census  # noqa: E402
from core_engine.ledger_compiler import compile_from_ledger, export_executive_excel  # noqa: E402
from core_engine.ledger_db import (  # noqa: E402
    LedgerError,
    check_stale_on_disk,
    connect_ledger,
    init_ledger_schema,
    query_items,
    resolve_db_path,
    stage_merge,
    upsert_item,
)
from core_engine.link_engine import LinkGraph, LinkRewriter  # noqa: E402
from core_engine.workspace_hygiene import QuarantineManager, WorkspaceScanner  # noqa: E402


def _clean_env(tmp_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["FOLDER_DISABLE_TELEMETRY"] = "1"
    env["FOLDER_LEDGER_DATA_DIR"] = str(tmp_path / "runtime_data")
    return env


def test_zero_delete_sql_and_git_dir_guard(tmp_path: Path):
    src = (SCRIPTS_DIR / "core_engine" / "ledger_db.py").read_text(encoding="utf-8").upper()
    assert "DELETE FROM" not in src
    with pytest.raises(LedgerError) as exc_info:
        resolve_db_path(tmp_path / "repo" / ".git" / "bad.db")
    assert exc_info.value.error_code == "DB_INSIDE_GIT_FORBIDDEN"


def test_realpath_dedup_and_logical_cluster_isolation(tmp_path: Path):
    real_dir = tmp_path / "real_course"
    real_dir.mkdir(parents=True)
    (real_dir / "Buổi 0.mp4").write_bytes(b"VID" * 100)
    alias_dir = tmp_path / "alias_course"
    linked = True
    try:
        os.symlink(real_dir, alias_dir, target_is_directory=True)
    except OSError:
        linked = False

    db_p = tmp_path / "ledger.db"
    conn = connect_ledger(db_p)
    try:
        init_ledger_schema(conn)
        upsert_item(
            conn,
            {
                "entity_kind": "physical_path",
                "display_path": str(real_dir),
                "depth_level": "L2",
                "size_bytes": 300,
                "verdict": "REVIEW",
            },
            scope_id="SP_TEST",
            round_id="R1",
        )
        upsert_item(
            conn,
            {
                "entity_kind": "physical_path",
                "display_path": str(alias_dir if linked else real_dir),
                "depth_level": "L3",
                "size_bytes": 300,
                "verdict": "REVIEW",
            },
            scope_id="SP_TEST",
            round_id="R2",
        )
        # Replicate C30 excluding vs Recording.zip non-collision!
        upsert_item(
            conn,
            {
                "entity_kind": "logical_cluster",
                "display_path": r"C:\Courses\Course_A (excluding recording_0.mov.zip)",
                "depth_level": "L4",
                "verdict": "CANDIDATE_DELETE_QUARANTINE",
                "planned_action": "Quarantine",
                "dup_status": "VERIFIED_100_DUP_SAFE",
                "size_bytes": 1000,
                "nominal_reclaim_bytes": 1000,
            },
            scope_id="SP_TEST",
            round_id="R2",
        )
        upsert_item(
            conn,
            {
                "entity_kind": "physical_path",
                "display_path": str(tmp_path / "recording_0.mov.zip"),
                "depth_level": "L2",
                "verdict": "REVIEW",
                "size_bytes": 500,
            },
            scope_id="SP_TEST",
            round_id="R2",
        )
        q = query_items(conn, scope_id="SP_TEST")
        assert q["count"] == 3
        kinds = {it["canonical_key"]: it["depth_level"] for it in q["items"]}
        assert any(v == "L3" for v in kinds.values())
    finally:
        conn.close()


def test_monotonic_depth_guard_superseded_and_cli_exit2(tmp_path: Path):
    db_p = tmp_path / "guard.db"
    target = tmp_path / "dup_bundle"
    target.mkdir()
    (target / "a.bin").write_bytes(b"Z" * 1024)

    conn = connect_ledger(db_p)
    try:
        init_ledger_schema(conn)
        r1 = upsert_item(
            conn,
            {
                "display_path": str(target),
                "depth_level": "L4",
                "verdict": "CANDIDATE_DELETE_QUARANTINE",
                "planned_action": "Quarantine",
                "dup_status": "VERIFIED_100_DUP_SAFE",
                "size_bytes": 1024,
                "nominal_reclaim_bytes": 1024,
                "file_evidence": "100% SHA-256 duplicate",
            },
            scope_id="S1",
            round_id="R1",
        )
        assert r1["verified_reclaim_bytes"] == 1024
    finally:
        conn.close()

    # Attempt CLI L2 overwrite without --correction -> MUST fail exit 2
    bad_patch = tmp_path / "bad.json"
    bad_patch.write_text(
        json.dumps({"scope_id": "S1", "round_id": "R2", "items": [{"display_path": str(target), "depth_level": "L2", "planned_action": "Keep"}]}),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "ledger", "upsert", "--db", str(db_p), "--input", str(bad_patch), "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=_clean_env(tmp_path),
    )
    assert proc.returncode == 2
    assert "MONOTONIC_DEPTH_VIOLATION" in proc.stdout

    # Now apply --correction --reason -> old event becomes 'superseded', 0 deleted
    corr_patch = tmp_path / "corr.json"
    corr_patch.write_text(
        json.dumps({
            "scope_id": "S1",
            "round_id": "R3",
            "items": [{
                "display_path": str(target),
                "depth_level": "L4",
                "verdict": "REVIEW",
                "planned_action": "Partial Cleanup / Partial Move",
                "dup_status": "CORRECTION_UNIQUE_FOUND",
                "size_bytes": 1024,
                "nominal_reclaim_bytes": 1024,
                "verified_reclaim_bytes": 256,
                "file_evidence": "Found unique 768B file; only 256B safe",
            }],
        }),
        encoding="utf-8",
    )
    proc2 = subprocess.run(
        [
            sys.executable, str(CLI_SCRIPT), "ledger", "upsert",
            "--db", str(db_p), "--input", str(corr_patch),
            "--correction", "--reason", "Blind SHA-256 team caught unique file", "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=_clean_env(tmp_path),
        check=True,
    )
    res2 = json.loads(proc2.stdout)
    assert res2["results"][0]["superseded_events"] == 1
    assert res2["results"][0]["verified_reclaim_bytes"] == 256

    chk = sqlite3.connect(str(db_p))
    evs = chk.execute("SELECT event_id, event_status, is_correction, supersedes_event_id FROM inspection_events ORDER BY event_id").fetchall()
    chk.close()
    assert len(evs) == 2
    assert evs[0][1] == "superseded"
    assert evs[1][1] == "active" and evs[1][2] == 1 and evs[1][3] == evs[0][0]


def test_stage_merge_check_stale_and_pure_compiler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("FOLDER_LEDGER_DATA_DIR", str(tmp_path / "runtime_data"))
    db_p = tmp_path / "compile.db"
    ssot_dir = tmp_path / "ssot_domain"
    temp_dir = tmp_path / "temp_dup"
    ssot_dir.mkdir()
    temp_dir.mkdir()
    tracked_f = temp_dir / "blob.bin"
    tracked_f.write_bytes(b"A" * 2048)
    mtime_iso = (
        __import__("datetime").datetime.fromtimestamp(
            os.lstat(str(temp_dir)).st_mtime,
            tz=__import__("datetime").timezone(__import__("datetime").timedelta(hours=7)),
        ).isoformat(timespec="seconds")
    )
    fake_tok = "sk-" + "TESTSECRET9" * 3 + "987654"

    patch_f = tmp_path / "team_patch.json"
    patch_f.write_text(
        json.dumps({
            "schema_version": "1.0",
            "scope_id": "SP_COMP",
            "round_id": "R1-SUBAGENT",
            "actor": "@Team1",
            "items": [
                {
                    "entity_kind": "physical_path",
                    "display_path": str(ssot_dir),
                    "depth_level": "L4",
                    "verdict": "KEEP_SSOT",
                    "planned_action": "Keep",
                    "size_bytes": 4096,
                    "nominal_reclaim_bytes": 99999,  # Must be forced to 0!
                    "verified_reclaim_bytes": 99999,
                    "file_evidence": f"Safe core; note token {fake_tok}",
                },
                {
                    "entity_kind": "physical_path",
                    "display_path": str(temp_dir),
                    "depth_level": "L4",
                    "verdict": "CANDIDATE_DELETE_QUARANTINE",
                    "planned_action": "Quarantine",
                    "dup_status": "VERIFIED_100_DUP_SAFE",
                    "size_bytes": 1024**3,
                    "nominal_reclaim_bytes": 1024**3,
                    "observed_mtime_iso": mtime_iso,
                    "file_evidence": "100% duplicate verified",
                },
            ],
        }),
        encoding="utf-8",
    )

    conn = connect_ledger(db_p)
    try:
        init_ledger_schema(conn)
        dry_res = stage_merge(conn, [patch_f], dry_run=True)
        assert dry_res["dry_run"] is True and dry_res["upserted_count"] == 2
        assert query_items(conn, scope_id="SP_COMP")["count"] == 0

        live_res = stage_merge(conn, [patch_f], dry_run=False)
        assert live_res["upserted_count"] == 2

        # Modify dir mtime by adding a file -> check_stale_on_disk must detect drift
        (temp_dir / "new_extra.bin").write_bytes(b"B" * 512)
        stale_res = check_stale_on_disk(conn, scope_id="SP_COMP")
        # Force deterministic observed_mtime_iso difference check if filesystem granularity matches same second
        if stale_res["stale_count"] == 0:
            conn.execute("UPDATE audit_items SET observed_mtime_iso = '2020-01-01T00:00:00+07:00' WHERE entity_kind = 'physical_path' AND verdict != 'KEEP_SSOT'")
            stale_res = check_stale_on_disk(conn, scope_id="SP_COMP")
        assert stale_res["stale_count"] >= 1
    finally:
        conn.close()

    out_md = tmp_path / "UNIFIED.md"
    out_xl = tmp_path / "REPORT.xlsx"
    out_md.write_text("old", encoding="utf-8")
    res_comp = compile_from_ledger(db_p, out_md=out_md, out_xlsx=out_xl, scope_id="SP_COMP")
    assert len(res_comp["backups_created"]) == 1
    assert str(tmp_path / "runtime_data" / "backups") in res_comp["backups_created"][0]
    assert not list(tmp_path.glob("UNIFIED.md.bak_*"))
    assert res_comp["nominal_reclaim_gb"] == 1.0
    assert res_comp["verified_reclaim_gb"] == 1.0
    md_txt = out_md.read_text(encoding="utf-8")
    assert fake_tok not in md_txt
    assert "[STALE]" in md_txt

    # Verify DB & Excel Sheet 02 contain [REDACTED_SECRET] and zero raw token
    chk = sqlite3.connect(str(db_p))
    evs_txt = "\n".join(r[0] for r in chk.execute("SELECT file_evidence FROM audit_items").fetchall())
    chk.close()
    assert fake_tok not in evs_txt and "[REDACTED_SECRET]" in evs_txt

    wb = openpyxl.load_workbook(str(out_xl), data_only=False)
    assert wb["01_Executive_Dashboard"]["B5"].value.startswith("=SUM('02_Directory_Audit_Detail'!H2:")
    assert wb["01_Executive_Dashboard"]["B6"].value.startswith("=SUM('02_Directory_Audit_Detail'!I2:")
    xl_xml_blob = ""
    with zipfile.ZipFile(out_xl, "r") as zf:
        for nm in zf.namelist():
            chunk = zf.read(nm).decode("utf-8", errors="ignore")
            assert fake_tok not in chunk
            xl_xml_blob += chunk
    assert "[REDACTED_SECRET]" in xl_xml_blob


def test_core_safety_anchor_audio_census_links_quarantine(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "Index.md").write_text("# [Sub](sub/a.md)\n", encoding="utf-8")
    (ws / "sub").mkdir()
    (ws / "sub" / "a.md").write_text("# A\n", encoding="utf-8")
    assert "docs" in WorkspaceScanner.SSOT_DOMAIN_PREFIXES

    # Link audit & rewrite
    lg = LinkGraph(ws)
    lg.build_graph(WorkspaceScanner(ws).scan_markdown_files())
    assert len(lg.broken_links) == 0
    new_a = ws / "sub2" / "a_moved.md"
    new_a.parent.mkdir()
    (ws / "sub" / "a.md").rename(new_a)
    LinkRewriter(ws).rewrite_files(WorkspaceScanner(ws).scan_markdown_files(), {ws / "sub" / "a.md": new_a})
    lg2 = LinkGraph(ws)
    lg2.build_graph(WorkspaceScanner(ws).scan_markdown_files())
    assert len(lg2.broken_links) == 0

    # Audio Merge Gate blocks then passes
    chunks = ws / "mtg" / "chunks"
    chunks.mkdir(parents=True)
    (chunks / "c1.wav").write_bytes(b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x00" * 64)
    assert verify_merged_audio_before_chunk_purge(chunks)["safe_to_purge"] is False
    (ws / "mtg" / "merged_out.wav").write_bytes(b"RIFF\x50\x00\x00\x00WAVEdata" + b"\x01" * 100)
    assert verify_merged_audio_before_chunk_purge(chunks)["safe_to_purge"] is True

    # Quarantine & 2-phase rollback
    junk = ws / "junk.txt"
    junk.write_text("temp junk", encoding="utf-8")
    qm = QuarantineManager(ws)
    man = qm.quarantine_files([(junk, "test purge")])
    assert not junk.exists()
    restored, errs = qm.rollback(man.quarantine_dir / "manifest.json", dry_run=False)
    assert restored == 1 and not errs and junk.exists()

    # Anchor collision & census
    assert not enforce_ssot_zero_reclaim([{"path": "x", "verdict": "KEEP_SSOT", "reclaimable_bytes_on_c": 0}])
    anchors = collect_live_anchors(ws, include_os_runtime=False)
    assert isinstance(anchors, list)
    assert check_path_collisions([str(ws / ".git")], anchors) is not None
    cens = scan_directory_census(ws, max_depth=2, detect_duplicates=True, scan_secrets=True)
    assert cens["scanned_bytes"] > 0

    # Executive 5-column Excel export
    xl_out = tmp_path / "executive.xlsx"
    export_executive_excel(cens["items"], xl_out, summary_meta={"target": str(ws)})
    assert xl_out.is_file()


def test_mcp_stdio_handshake_fuzz_and_guards(tmp_path: Path):
    env = _clean_env(tmp_path)
    st = subprocess.run(
        [sys.executable, str(MCP_SCRIPT), "--self-test", "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    assert json.loads(st.stdout)["status"] == "ok"

    # Fuzz + initialize + tools/list + confirm=false relocate + forbidden credential arg
    stdin_payload = (
        "{bad-json\n\"scalar\"\n123\n[]\n"
        + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "folder_ledger_doctor", "arguments": {"action": "inspect", "api_key": "nope"}}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "folder_ledger_relocate", "arguments": {"action": "quarantine", "targets": [str(tmp_path)], "confirm": False}}}) + "\n"
    )
    proc = subprocess.run(
        [sys.executable, str(MCP_SCRIPT)],
        input=stdin_payload,
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    assert "Traceback" not in proc.stdout
    frames = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_id = {f.get("id"): f for f in frames if "id" in f}
    assert by_id[1]["result"]["serverInfo"]["name"] == "folder-ledger-mcp"
    assert len(by_id[2]["result"]["tools"]) == 6
    assert by_id[3]["result"]["isError"] is True
    assert "CREDENTIAL_ARG_FORBIDDEN" in by_id[3]["result"]["content"][0]["text"]
    assert by_id[4]["result"]["isError"] is False
    assert '"dry_run": true' in by_id[4]["result"]["content"][0]["text"].lower()


def test_p0_partial_l4_patch_preserves_existing_metadata(tmp_path: Path):
    db_p = tmp_path / "partial.db"
    target = tmp_path / "course_folder"
    target.mkdir()
    conn = connect_ledger(db_p)
    try:
        init_ledger_schema(conn)
        upsert_item(
            conn,
            {
                "display_path": str(target),
                "origin": "Original Origin Text",
                "delete_tier": "TIER_1",
                "recommended_target": "MacData/Courses",
                "wave_label": "Wave C",
                "file_count": 42,
                "oldest_date": "2024-01-01",
                "newest_date": "2026-01-01",
                "depth_level": "L2",
                "size_bytes": 5000,
                "nominal_reclaim_bytes": 5000,
                "verdict": "MOVE_RELOCATE",
                "planned_action": "Di chuyển",
            },
            scope_id="S_PARTIAL",
            round_id="R1",
        )
        upsert_item(
            conn,
            {
                "display_path": str(target),
                "depth_level": "L4",
                "file_evidence": "Verified video content",
            },
            scope_id="S_PARTIAL",
            round_id="R2",
        )
        it = query_items(conn, scope_id="S_PARTIAL")["items"][0]
        assert it["origin"] == "Original Origin Text"
        assert it["delete_tier"] == "TIER_1"
        assert it["recommended_target"] == "MacData/Courses"
        assert it["wave_label"] == "Wave C"
        assert it["file_count"] == 42
        assert it["oldest_date"] == "2024-01-01"
        assert it["newest_date"] == "2026-01-01"
        assert it["size_bytes"] == 5000
        assert it["nominal_reclaim_bytes"] == 5000
        assert it["depth_level"] == "L4"
    finally:
        conn.close()


def test_p0_cli_db_flag_before_subcommand_not_clobbered(tmp_path: Path):
    db_p = tmp_path / "custom.db"
    env = _clean_env(tmp_path)
    p_in = tmp_path / "one.json"
    p_in.write_text(
        json.dumps({"scope_id": "S_DB", "round_id": "R1", "items": [{"display_path": str(tmp_path / "x"), "depth_level": "L2", "size_bytes": 123}]}),
        encoding="utf-8",
    )
    subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--db", str(db_p), "ledger", "upsert", "--input", str(p_in), "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    q = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--db", str(db_p), "ledger", "query", "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    data = json.loads(q.stdout)
    assert Path(data["db_path"]).resolve() == db_p.resolve()
    assert data["count"] == 1


def test_p0_mcp_nonzero_exit_sets_is_error_true_and_links_guard(tmp_path: Path):
    env = _clean_env(tmp_path)
    git_db = tmp_path / ".git" / "evil.db"
    stdin_payload = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "folder_ledger_doctor", "arguments": {"action": "inspect", "db_path": str(git_db)}}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "folder_ledger_links", "arguments": {"action": "audit", "workspace": str(tmp_path), "max_depth": 10}}}) + "\n"
    )
    proc = subprocess.run(
        [sys.executable, str(MCP_SCRIPT)],
        input=stdin_payload,
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    frames = {f["id"]: f for f in (json.loads(l) for l in proc.stdout.splitlines() if l.strip()) if "id" in f}
    assert frames[2]["result"]["isError"] is True
    assert frames[3]["result"]["isError"] is True
    assert "TARGET_REQUIRED_FOR_MCP_AUDIT" in frames[3]["result"]["content"][0]["text"]


def test_p1_move_guards_and_validate_schema_all_ssot(tmp_path: Path):
    env = _clean_env(tmp_path)
    ws = tmp_path / "ws_p1"
    (ws / "Projects" / "01_Demo").mkdir(parents=True)
    (ws / "docs" / "notes").mkdir(parents=True)
    (ws / ".folder-ledger.json").write_text(
        json.dumps({"extra_ssot_index_paths": ["docs/notes"]}),
        encoding="utf-8",
    )
    for d in [ws / "Projects", ws / "Projects" / "01_Demo", ws / "docs" / "notes"]:
        (d / "INDEX.md").write_text("---\nstatus: active\nowner: '@Test'\nreview_due: 2027-01-01\ntier: L2-domain\n---\n# IDX\n", encoding="utf-8")
    (ws / "Index.md").write_text("---\nstatus: active\nowner: '@Test'\nreview_due: 2027-01-01\ntier: L1-root\n---\n# Root\n", encoding="utf-8")

    val_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "-w", str(ws), "validate-schema", "--scope", "all-ssot", "--strict", "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    rep = json.loads(val_proc.stdout)
    assert rep["valid"] == 4 and rep["total"] == 4

    # Refuse moving directory into itself
    parent_d = ws / "src_dir"
    parent_d.mkdir()
    mv_self = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "-w", str(ws), "move", "--source", str(parent_d), "--dest", str(parent_d / "nested")],
        capture_output=True, text=True, encoding="utf-8", env=env,
    )
    assert mv_self.returncode == 1

    # Refuse NTFS case-only rename without --case-rename
    mv_case = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "-w", str(ws), "move", "--source", str(parent_d), "--dest", str(ws / "SRC_DIR")],
        capture_output=True, text=True, encoding="utf-8", env=env,
    )
    assert mv_case.returncode == 1


def test_root_control_files_custom_rules_and_ontology_gate(tmp_path: Path):
    from core_engine.workspace_hygiene import FileCategory

    env = _clean_env(tmp_path)
    ws = tmp_path / "ws_ont"
    (ws / "docs" / "agents" / "agent_demo").mkdir(parents=True)
    (ws / "01_Alpha").mkdir(parents=True)
    (ws / "02_Beta").mkdir(parents=True)
    (ws / ".folder-ledger.json").write_text(
        json.dumps({"ssot_domain_prefixes": ["docs", "src", "projects", "custom_zone"], "memory_walk_roots": ["docs"]}),
        encoding="utf-8",
    )
    (ws / "custom_zone").mkdir()
    (ws / "custom_zone" / "note.md").write_text("# Custom\n", encoding="utf-8")
    (ws / "Index.md").write_text("---\nstatus: active\nowner: '@Test'\nreview_due: 2027-01-01\ntier: L0-root\n---\n# Root\n", encoding="utf-8")
    (ws / "ToDo.md").write_text("# Legacy root todo\n", encoding="utf-8")

    scanner = WorkspaceScanner(ws)
    assert scanner.classify_path(ws / "Index.md") == FileCategory.CONTROL_PLANE
    assert scanner.classify_path(ws / "ToDo.md") == FileCategory.UNKNOWN
    assert scanner.classify_path(ws / "custom_zone" / "note.md") == FileCategory.SSOT_DOMAIN
    assert WorkspaceScanner.ROOT_CONTROL_FILES == {"index.md", ".env", ".gitignore", ".stignore", ".xerjignore"}
    for pfx in ("docs", "src", "projects", "notes", "packages", "services"):
        assert pfx in WorkspaceScanner.SSOT_DOMAIN_PREFIXES

    # Domain INDEX.md with [ ] checkbox & static GB size
    (ws / "01_Alpha" / "INDEX.md").write_text(
        "---\nstatus: active\nowner: '@Test'\nreview_due: 2027-01-01\ntier: L2-domain\n---\n# 01\n- [ ] Legacy task\n- Size: 2.5 GB\n",
        encoding="utf-8",
    )
    (ws / "01_Alpha" / "README.md").write_text(
        "# Alpha\n\nOverview: follows 0-Delete archival hygiene.\n",
        encoding="utf-8",
    )
    # Domain 02 README.md violating boundary by embedding mandatory system rule
    (ws / "02_Beta" / "INDEX.md").write_text(
        "---\nstatus: active\nowner: '@Test'\nreview_due: 2027-01-01\ntier: L2-domain\n---\n# 02\n",
        encoding="utf-8",
    )
    (ws / "02_Beta" / "README.md").write_text(
        "# Beta\n\n## Luật Cấm Hệ Thống\n- **0-Delete tuyệt đối:** Cấm dùng rm/del.\n",
        encoding="utf-8",
    )
    # Agent Memory.md > 150 lines AND containing SOP steps 1-2-3
    long_mem = "\n".join(["# Memory"] + [f"- Note line {i}" for i in range(1, 155)] + ["## SOP Quy trình", "Bước 1: Đọc", "Bước 2: Ghi", "Bước 3: Chốt"])
    (ws / "docs" / "agents" / "agent_demo" / "Memory.md").write_text(long_mem, encoding="utf-8")

    # 1. Default mode (even with --strict): legacy assets emit WARN, do not break exit 0
    proc_warn = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "-w", str(ws), "scan", "schema", "--scope", "all-ssot", "--strict", "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    rep_w = json.loads(proc_warn.stdout)
    assert rep_w["status"] == "ok"
    assert rep_w["ontology_errors"] == []
    warn_rules = {w["rule"] for w in rep_w["ontology_warnings"]}
    assert warn_rules == {
        "INDEX_TASK_STATUS_FORBIDDEN",
        "INDEX_STATIC_SIZE_FORBIDDEN",
        "MEMORY_LINE_BUDGET_EXCEEDED",
        "MEMORY_SOP_FORBIDDEN",
        "README_SYSTEM_RULE_FORBIDDEN",
    }
    assert not any("01_Alpha" in w["domain"] and w["rule"] == "README_SYSTEM_RULE_FORBIDDEN" for w in rep_w["ontology_warnings"])

    # 2. --strict-ontology mode: turns ontology boundary violations into ERROR and exits 1
    proc_err = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "-w", str(ws), "scan", "schema", "--scope", "all-ssot", "--strict-ontology", "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env,
    )
    assert proc_err.returncode == 1
    rep_e = json.loads(proc_err.stdout)
    assert rep_e["status"] == "failed"
    assert rep_e["ontology_warnings"] == []
    err_rules = {e["rule"] for e in rep_e["ontology_errors"]}
    assert err_rules == warn_rules
