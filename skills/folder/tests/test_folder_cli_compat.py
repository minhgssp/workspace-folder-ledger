# -*- coding: utf-8 -*-
"""CLI compatibility & safety tests for folder skill via hygiene_runner.py shim."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import openpyxl

SKILL_ROOT = Path(__file__).resolve().parents[1]
RUNNER = SKILL_ROOT / "scripts" / "hygiene_runner.py"


def _make_fake_workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "Index.md").write_text("---\ntitle: Root\n---\n", encoding="utf-8")
    (ws / ".agents").mkdir()
    (ws / "SPRINTS").mkdir()
    (ws / "02_projects" / "sprints" / "SP_ACTIVE_01").mkdir(parents=True)
    return ws


def test_schema_validation_recognizes_numbered_domain(tmp_path: Path):
    ws = tmp_path / "ws_schema"
    ws.mkdir()
    (ws / "Index.md").write_text("---\ntitle: Root\n---\n", encoding="utf-8")
    (ws / "01_alpha").mkdir()
    (ws / "01_alpha" / "INDEX.md").write_text(
        "---\nstatus: active\nowner: '@Test'\nreview_due: 2027-01-01\ntier: L2-domain\n---\n# 01 Alpha\n\n## Coordinate System\n- Organized by module.\n",
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["FOLDER_DISABLE_TELEMETRY"] = "1"
    proc = subprocess.run(
        [sys.executable, str(RUNNER), "-w", str(ws), "validate-schema", "--require-coordinates", "--strict", "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    rep = json.loads(proc.stdout)
    assert rep["valid"] == 1 and rep["total"] == 1


def test_anchor_guard_sprint_db_and_reparse_collision_via_cli(tmp_path: Path):
    ws = _make_fake_workspace(tmp_path)
    real_sprint = ws / "02_projects" / "sprints" / "SP_ACTIVE_01"
    (real_sprint / "README.md").write_text("# Active Sprint", encoding="utf-8")

    junc_alias = ws / "02_projects" / "SPRINTS"
    linked_via_junction = True
    try:
        os.symlink(ws / "02_projects" / "sprints", junc_alias, target_is_directory=True)
    except OSError:
        linked_via_junction = False

    db_path = ws / "SPRINTS" / "sprint_log.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE sprints (sprint_id TEXT, status TEXT, folder_path TEXT)")
    registered_path = str(junc_alias / "SP_ACTIVE_01") if linked_via_junction else str(real_sprint)
    conn.execute("INSERT INTO sprints VALUES ('SP_ACTIVE_01', 'active', ?)", (registered_path,))
    conn.commit()
    conn.close()

    env = os.environ.copy()
    env["FOLDER_DISABLE_TELEMETRY"] = "1"
    proc = subprocess.run(
        [sys.executable, str(RUNNER), "-w", str(ws), "check-anchors", str(real_sprint), "--no-os-runtime", "--strict", "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env,
    )
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert data["blocking_count"] >= 1
    assert any(c["anchor_label"] == "SP_ACTIVE_01" for c in data["blocking_collisions"])


def test_merged_audio_gate_blocks_then_allows_via_cli(tmp_path: Path):
    ws = _make_fake_workspace(tmp_path)
    mtg = ws / "Meeting_Memory" / "MTG_01"
    chunks = mtg / "chunks"
    chunks.mkdir(parents=True)
    (chunks / "chunk_0001.wav").write_bytes(b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x00" * 64)

    env = os.environ.copy()
    env["FOLDER_DISABLE_TELEMETRY"] = "1"
    proc = subprocess.run(
        [sys.executable, str(RUNNER), "-w", str(ws), "quarantine", str(chunks), "--no-os-runtime", "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env,
    )
    assert proc.returncode == 2
    assert "PREFLIGHT_SAFETY_GATE_BLOCKED" in proc.stdout
    assert chunks.exists()

    (mtg / "merged_stereo_16k.wav").write_bytes(b"RIFF\x50\x00\x00\x00WAVEdata" + b"\x01" * 100)
    proc2 = subprocess.run(
        [sys.executable, str(RUNNER), "-w", str(ws), "quarantine", str(chunks), "--no-os-runtime", "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    assert json.loads(proc2.stdout)["status"] == "ok"
    assert not chunks.exists()


def test_export_excel_ssot_zero_reclaim_and_redaction_via_cli(tmp_path: Path):
    out_xlsx = tmp_path / "executive_report.xlsx"
    in_json = tmp_path / "map.json"
    fake_secret = "ghp_" + "TESTSECRET1234567890" * 2
    in_json.write_text(
        json.dumps({
            "target": r"C:\tmp",
            "items": [
                {
                    "path": r"C:\tmp\ssot_keep",
                    "size_bytes": 1024**3,
                    "reclaimable_bytes_on_c": 500,
                    "file_count": 10,
                    "verdict": "KEEP_SSOT",
                    "content": "Canonical domain",
                    "notes": f"bad token {fake_secret}",
                    "depth_level": "L4",
                }
            ],
            "secret_alerts": [{"path": r"C:\tmp\.env", "risk_type": "Plaintext", "detail": f"leaked {fake_secret}"}],
        }),
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["FOLDER_DISABLE_TELEMETRY"] = "1"
    proc = subprocess.run(
        [sys.executable, str(RUNNER), "export-excel", "--input", str(in_json), "--output", str(out_xlsx), "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    rep = json.loads(proc.stdout)
    assert rep["ssot_sanitized_count"] == 1
    wb = openpyxl.load_workbook(str(out_xlsx), data_only=False)
    ws2 = wb["02_Directory_Audit_Detail"]
    assert ws2.cell(row=2, column=8).value == 0


def test_cli_runner_audit_machine_and_telemetry(tmp_path: Path):
    target_dir = tmp_path / "mini_target"
    (target_dir / "cache").mkdir(parents=True)
    (target_dir / "cache" / "blob.bin").write_bytes(b"X" * 4096)
    out_xlsx = tmp_path / "out.xlsx"
    telem_file = tmp_path / "cli_telemetry.jsonl"

    env = os.environ.copy()
    env.pop("FOLDER_DISABLE_TELEMETRY", None)
    env["FOLDER_TELEMETRY_LOG"] = str(telem_file)

    proc = subprocess.run(
        [
            sys.executable, str(RUNNER),
            "audit-machine", "--target", str(target_dir),
            "--export-xlsx", str(out_xlsx), "--json",
        ],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    data = json.loads(proc.stdout)
    assert data["status"] == "ok"
    assert out_xlsx.is_file()
    assert telem_file.is_file()
    rec = json.loads(telem_file.read_text(encoding="utf-8").strip().splitlines()[-1])
    assert rec["cmd"] == "audit-machine"
    assert rec["exit_code"] == 0
