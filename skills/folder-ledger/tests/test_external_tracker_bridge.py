# -*- coding: utf-8 -*-
"""Unit tests for external tracker <-> folder-ledger bridge (anchor_guard & selective path_ref sync)."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import folder_ledger_cli as cli_mod  # noqa: E402
from core_engine.anchor_guard import collect_live_anchors  # noqa: E402


def _make_sprint_db(ws: Path, sprint_id: str, folder_rel: str, status: str = "active") -> Path:
    db_p = ws / "SPRINTS" / "sprint_log.db"
    db_p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_p))
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS sprints (sprint_id TEXT PRIMARY KEY, status TEXT, folder_path TEXT, updated_at TEXT)"
        )
        conn.execute(
            "INSERT INTO sprints (sprint_id, status, folder_path, updated_at) VALUES (?, ?, ?, ?)",
            (sprint_id, status, folder_rel, "2026-12-18T00:00:00Z"),
        )
        conn.commit()
    finally:
        conn.close()
    return db_p


def test_anchor_guard_skips_real_tracker_in_temp_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("FOLDER_LEDGER_TRACKER_DB", raising=False)
    ws = tmp_path / "ws_isolated"
    (ws / "SPRINTS" / "Local_SP01").mkdir(parents=True)
    db_p = _make_sprint_db(ws, "SP01", "SPRINTS/Local_SP01")

    diags: list[dict] = []
    anchors = collect_live_anchors(ws, db_path=db_p, include_os_runtime=False, diagnostics=diags)
    labels = {a["anchor_label"] if "anchor_label" in a else a["label"] for a in anchors}
    assert "SP01" in labels
    assert any(d["code"] == "TRACKER_SKIPPED_ISOLATED_TEST" for d in diags)


def test_anchor_guard_degrades_on_tracker_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ws = tmp_path / "ws_timeout"
    (ws / "SPRINTS" / "Local_SP02").mkdir(parents=True)
    db_p = _make_sprint_db(ws, "SP02", "SPRINTS/Local_SP02")

    slow_cli = tmp_path / "slow_tracker_cli.py"
    slow_cli.write_text("import time\ntime.sleep(5)\n", encoding="utf-8")

    monkeypatch.setenv("FOLDER_LEDGER_TRACKER_DB", str(tmp_path / "isolated_tracker.db.enc"))
    diags: list[dict] = []
    anchors = collect_live_anchors(
        ws,
        db_path=db_p,
        include_os_runtime=False,
        diagnostics=diags,
        tracker_cli=slow_cli,
    )

    assert any(a["kind"] == "active_sprint" and a["label"] == "SP02" for a in anchors)
    assert any(d["code"] == "TRACKER_TIMEOUT" and d["level"] == "warning" for d in diags)


def test_anchor_guard_degrades_on_db_key_missing_and_missing_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ws = tmp_path / "ws_nokey"
    (ws / "SPRINTS" / "Local_SP03").mkdir(parents=True)
    db_p = _make_sprint_db(ws, "SP03", "SPRINTS/Local_SP03")

    nokey_cli = tmp_path / "nokey_tracker_cli.py"
    nokey_cli.write_text(
        "import json, os, sys\n"
        "assert os.environ.get('FOLDER_LEDGER_TRACKER_NO_CREATE_KEY') == '1'\n"
        "print(json.dumps({'ok': False, 'error_code': 'DB_KEY_MISSING', 'message': 'Missing TRACKER_DB_KEY'}), file=sys.stderr)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("FOLDER_LEDGER_TRACKER_DB", str(tmp_path / "isolated_tracker.db.enc"))
    diags: list[dict] = []
    anchors = collect_live_anchors(
        ws,
        db_path=db_p,
        include_os_runtime=False,
        diagnostics=diags,
        tracker_cli=nokey_cli,
    )
    assert any(a["kind"] == "active_sprint" and a["label"] == "SP03" for a in anchors)
    assert any(d["code"] == "DB_KEY_MISSING" and d["level"] == "warning" for d in diags)

    diags_missing: list[dict] = []
    anchors2 = collect_live_anchors(
        ws,
        db_path=db_p,
        include_os_runtime=False,
        diagnostics=diags_missing,
        tracker_cli=tmp_path / "does_not_exist_tracker_cli.py",
    )
    assert any(a["kind"] == "active_sprint" and a["label"] == "SP03" for a in anchors2)
    assert any(d["code"] == "TRACKER_CLI_NOT_FOUND" for d in diags_missing)


def test_anchor_guard_collects_active_tracker_sprints_and_skips_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ws = tmp_path / "ws_active"
    active_dir = ws / "SPRINTS" / "Bridge_SP_DEMO_99"
    active_dir.mkdir(parents=True)
    (active_dir / "README.md").write_text("# Active\n", encoding="utf-8")

    closed_dir = ws / "SPRINTS" / "Old_SP_DEMO_00"
    closed_dir.mkdir(parents=True)

    stub_cli = tmp_path / "stub_tracker_cli.py"
    payload = {
        "ok": True,
        "count": 2,
        "items": [
            {
                "id": "SP_DEMO_99",
                "item_type": "sprint",
                "status": "in_progress",
                "path_ref": json.dumps([
                    {"role": "plan", "path": "SPRINTS/Bridge_SP_DEMO_99/README.md", "summary": "Root"},
                    {"role": "spec", "path": "https://example.com/spec", "summary": "External URL"},
                ]),
            },
            {
                "id": "SP_DEMO_00",
                "item_type": "sprint",
                "status": "done",
                "path_ref": json.dumps([
                    {"role": "plan", "path": "SPRINTS/Old_SP_DEMO_00/README.md", "summary": "Closed"},
                ]),
            },
        ],
    }
    stub_cli.write_text(
        f"import json, os\nassert os.environ.get('FOLDER_LEDGER_TRACKER_NO_CREATE_KEY') == '1'\nprint({json.dumps(json.dumps(payload))})\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("FOLDER_LEDGER_TRACKER_DB", str(tmp_path / "isolated_tracker.db.enc"))
    diags: list[dict] = []
    anchors = collect_live_anchors(
        ws,
        db_path=ws / "SPRINTS" / "missing.db",
        include_os_runtime=False,
        diagnostics=diags,
        tracker_cli=stub_cli,
    )
    assert not diags
    active_labels = {a["label"] for a in anchors if a["kind"] == "active_sprint"}
    assert "SP_DEMO_99" in active_labels
    assert "SP_DEMO_00" not in active_labels


def test_rewrite_tracker_path_refs_selective_preserves_non_matching_entries(tmp_path: Path):
    ws = tmp_path / "ws_rw"
    old_dir = ws / "SPRINTS" / "Demo_SP_DEMO_99"
    new_dir = ws / "Archive" / "Sprints" / "Demo_SP_DEMO_99"

    abs_old_posix = old_dir.as_posix()
    abs_new_posix = new_dir.as_posix()

    original = [
        {"role": "plan", "path": "SPRINTS/Demo_SP_DEMO_99", "summary": "Sprint root"},
        {"role": "plan", "path": "SPRINTS/Demo_SP_DEMO_99/README.md", "summary": "README"},
        {"role": "spec", "path": "SPRINTS\\Demo_SP_DEMO_99\\specs\\01.md", "summary": "Backslash spec"},
        {"role": "output", "path": f"{abs_old_posix}/report.md", "summary": "Abs report"},
        {"role": "spec", "path": "docs/specs/spec.md", "summary": "Promoted SSOT spec"},
        {"role": "output", "path": "Notes/CrossSprint_Output.md", "summary": "External output"},
        {"role": "plan", "path": "SPRINTS/Demo_SP_DEMO_99_V2/README.md", "summary": "Sibling prefix trap"},
        {"role": "output", "path": "https://example.com/SPRINTS/Demo_SP_DEMO_99", "summary": "URL"},
    ]

    updated, changed = cli_mod.rewrite_tracker_path_refs(original, old_dir, new_dir, workspace_root=ws)
    assert changed == 4
    assert updated[0]["path"] == "Archive/Sprints/Demo_SP_DEMO_99"
    assert updated[1]["path"] == "Archive/Sprints/Demo_SP_DEMO_99/README.md"
    assert updated[2]["path"] == "Archive\\Sprints\\Demo_SP_DEMO_99\\specs\\01.md"
    assert updated[3]["path"] == f"{abs_new_posix}/report.md"
    # Non-matching entries must remain untouched
    assert updated[4] == original[4]
    assert updated[5] == original[5]
    assert updated[6] == original[6]
    assert updated[7] == original[7]


def test_sync_tracker_sprint_paths_updates_only_matching_and_degrades_on_not_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    ws = tmp_path / "ws_sync"
    old_dir = ws / "SPRINTS" / "Demo_SP_DEMO_99"
    new_dir = ws / "Archive" / "Sprints" / "Demo_SP_DEMO_99"
    new_dir.mkdir(parents=True)

    calls_log = tmp_path / "calls.jsonl"
    fake_cli = tmp_path / "fake_tracker_cli.py"
    fake_cli.write_text(
        "import json, os, sys\n"
        f"log_p = {json.dumps(str(calls_log))}\n"
        "assert os.environ.get('FOLDER_LEDGER_TRACKER_NO_CREATE_KEY') == '1'\n"
        "argv = sys.argv[1:]\n"
        "with open(log_p, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(argv) + '\\n')\n"
        "cmd = argv[0]\n"
        "sid = argv[argv.index('--id') + 1]\n"
        "if cmd == 'show':\n"
        "    if sid == 'SP_MISSING':\n"
        "        print(json.dumps({'ok': False, 'error_code': 'ITEM_NOT_FOUND', 'message': 'not found'}), file=sys.stderr)\n"
        "        sys.exit(2)\n"
        "    refs = [\n"
        "        {'role': 'plan', 'path': 'SPRINTS/Demo_SP_DEMO_99/README.md', 'summary': 'README'},\n"
        "        {'role': 'spec', 'path': 'docs/external/spec.md', 'summary': 'Keep external spec'},\n"
        "        {'role': 'output', 'path': 'Notes/External_Report.md', 'summary': 'Keep external output'},\n"
        "    ]\n"
        "    print(json.dumps({'ok': True, 'item': {'id': sid, 'path_ref': json.dumps(refs)}}))\n"
        "elif cmd == 'update':\n"
        "    print(json.dumps({'ok': True, 'action': 'update_status', 'id': sid}))\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("FOLDER_LEDGER_TRACKER_DB", str(tmp_path / "isolated_tracker.db.enc"))
    res_ok = cli_mod._sync_tracker_sprint_paths(ws, "SP_DEMO_99", old_dir, new_dir, tracker_cli=fake_cli)
    assert res_ok["status"] == "updated"
    assert res_ok["changed"] == 1

    recorded = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert recorded[0][:3] == ["show", "--id", "SP_DEMO_99"]
    upd_argv = recorded[1]
    assert upd_argv[:3] == ["update", "--id", "SP_DEMO_99"]
    updated_refs = json.loads(upd_argv[upd_argv.index("--path-ref") + 1])
    assert updated_refs[0]["path"] == "Archive/Sprints/Demo_SP_DEMO_99/README.md"
    assert updated_refs[1]["path"] == "docs/external/spec.md"
    assert updated_refs[2]["path"] == "Notes/External_Report.md"

    res_missing = cli_mod._sync_tracker_sprint_paths(ws, "SP_MISSING", old_dir, new_dir, tracker_cli=fake_cli)
    assert res_missing["status"] == "not_found"
    assert res_missing["code"] == "ITEM_NOT_FOUND"


def test_cmd_move_and_archive_sprint_wire_tracker_sync(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ws = tmp_path / "ws_e2e"
    sp1 = ws / "SPRINTS" / "MoveDemo_SP-2026-91"
    sp1.mkdir(parents=True)
    (sp1 / "README.md").write_text("# MoveDemo\n", encoding="utf-8")
    db_p = _make_sprint_db(ws, "SP-2026-91", "SPRINTS/MoveDemo_SP-2026-91")

    calls_log = tmp_path / "e2e_calls.jsonl"
    fake_cli = tmp_path / "e2e_tracker_cli.py"
    fake_cli.write_text(
        "import json, os, sys\n"
        f"log_p = {json.dumps(str(calls_log))}\n"
        "assert os.environ.get('FOLDER_LEDGER_TRACKER_NO_CREATE_KEY') == '1'\n"
        "argv = sys.argv[1:]\n"
        "with open(log_p, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(argv) + '\\n')\n"
        "cmd = argv[0]\n"
        "sid = argv[argv.index('--id') + 1]\n"
        "if cmd == 'show':\n"
        "    refs = [\n"
        "        {'role': 'plan', 'path': 'SPRINTS/MoveDemo_SP-2026-91/README.md', 'summary': 'README'},\n"
        "        {'role': 'output', 'path': 'Notes/KeepMe.md', 'summary': 'Keep'},\n"
        "    ]\n"
        "    print(json.dumps({'ok': True, 'item': {'id': sid, 'path_ref': json.dumps(refs)}}))\n"
        "elif cmd == 'update':\n"
        "    print(json.dumps({'ok': True, 'action': 'update_status', 'id': sid}))\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("FOLDER_LEDGER_TRACKER_DB", str(tmp_path / "isolated_tracker.db.enc"))
    monkeypatch.setenv("FOLDER_DISABLE_TELEMETRY", "1")
    monkeypatch.setattr(cli_mod, "default_tracker_cli_path", lambda: fake_cli)

    dst_moved = ws / "SPRINTS" / "Renamed_SP-2026-91"
    cli_mod.main([
        "-w", str(ws), "move",
        "--source", str(sp1),
        "--dest", str(dst_moved),
        "--db", str(db_p),
        "--json", "--no-telemetry",
    ])
    assert dst_moved.is_dir()

    cli_mod.main([
        "-w", str(ws), "archive-sprint",
        "--source", str(dst_moved),
        "--db", str(db_p),
        "--json", "--no-telemetry",
    ])
    assert (ws / "Archive" / "Sprints" / "Renamed_SP-2026-91").is_dir()

    recorded = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    # Expect show+update from move, then show+update (--status archived) from archive-sprint
    assert len(recorded) == 4
    assert recorded[0][:3] == ["show", "--id", "SP-2026-91"]
    assert recorded[1][:3] == ["update", "--id", "SP-2026-91"]
    upd_refs = json.loads(recorded[1][recorded[1].index("--path-ref") + 1])
    assert upd_refs[0]["path"] == "SPRINTS/Renamed_SP-2026-91/README.md"
    assert upd_refs[1]["path"] == "Notes/KeepMe.md"
    assert recorded[2][:3] == ["show", "--id", "SP-2026-91"]
    assert recorded[3][:3] == ["update", "--id", "SP-2026-91"]
    assert recorded[3][recorded[3].index("--status") + 1] == "archived"
    assert "--path-ref" not in recorded[3]


def test_cmd_archive_sprint_syncs_status_archived_and_rewrites_path_ref(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    ws = tmp_path / "ws_archive_sync"
    sp_dir = ws / "SPRINTS" / "ArchDemo_SP_DEMO_95"
    sp_dir.mkdir(parents=True)
    (sp_dir / "README.md").write_text("# ArchDemo\n", encoding="utf-8")
    db_p = _make_sprint_db(ws, "SP_DEMO_95", "SPRINTS/ArchDemo_SP_DEMO_95")

    calls_log = tmp_path / "archive_calls.jsonl"
    fake_cli = tmp_path / "archive_tracker_cli.py"
    fake_cli.write_text(
        "import json, os, sys\n"
        f"log_p = {json.dumps(str(calls_log))}\n"
        "assert os.environ.get('FOLDER_LEDGER_TRACKER_NO_CREATE_KEY') == '1'\n"
        "argv = sys.argv[1:]\n"
        "with open(log_p, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(argv) + '\\n')\n"
        "cmd = argv[0]\n"
        "sid = argv[argv.index('--id') + 1]\n"
        "if cmd == 'show':\n"
        "    refs = [\n"
        "        {'role': 'plan', 'path': 'SPRINTS/ArchDemo_SP_DEMO_95/README.md', 'summary': 'README'},\n"
        "        {'role': 'spec', 'path': 'SPRINTS/ArchDemo_SP_DEMO_95/specs/01.md', 'summary': 'Spec'},\n"
        "        {'role': 'output', 'path': 'Notes/Promoted_SSOT.md', 'summary': 'Keep external'},\n"
        "    ]\n"
        "    print(json.dumps({'ok': True, 'item': {'id': sid, 'path_ref': json.dumps(refs)}}))\n"
        "elif cmd == 'update':\n"
        "    print(json.dumps({'ok': True, 'action': 'update_status', 'id': sid}))\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("FOLDER_LEDGER_TRACKER_DB", str(tmp_path / "isolated_tracker.db.enc"))
    monkeypatch.setenv("FOLDER_DISABLE_TELEMETRY", "1")
    monkeypatch.setattr(cli_mod, "default_tracker_cli_path", lambda: fake_cli)

    cli_mod.main([
        "-w", str(ws), "archive-sprint",
        "--source", str(sp_dir),
        "--db", str(db_p),
        "--json", "--no-telemetry",
    ])
    assert (ws / "Archive" / "Sprints" / "ArchDemo_SP_DEMO_95").is_dir()

    recorded = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(recorded) == 2
    assert recorded[0][:3] == ["show", "--id", "SP_DEMO_95"]
    upd_argv = recorded[1]
    assert upd_argv[:3] == ["update", "--id", "SP_DEMO_95"]
    assert upd_argv[upd_argv.index("--status") + 1] == "archived"
    upd_refs = json.loads(upd_argv[upd_argv.index("--path-ref") + 1])
    assert upd_refs[0]["path"] == "Archive/Sprints/ArchDemo_SP_DEMO_95/README.md"
    assert upd_refs[1]["path"] == "Archive/Sprints/ArchDemo_SP_DEMO_95/specs/01.md"
    assert upd_refs[2]["path"] == "Notes/Promoted_SSOT.md"


