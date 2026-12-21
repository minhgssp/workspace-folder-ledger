# -*- coding: utf-8 -*-
"""Tests for relocate move default link rewrite, batch-move (1 final pass), quarantine inbound_links, and SprintFolderSanitizer integration."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
CLI_SCRIPT = SCRIPTS_DIR / "folder_ledger_cli.py"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import folder_ledger_cli as cli_mod  # noqa: E402
from core_engine.link_engine import LinkGraph, LinkRewriter  # noqa: E402
from core_engine.workspace_hygiene import WorkspaceScanner  # noqa: E402


def _clean_env(tmp_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["FOLDER_DISABLE_TELEMETRY"] = "1"
    env["FOLDER_LEDGER_DATA_DIR"] = str(tmp_path / "runtime_data")
    return env


def test_relocate_move_defaults_to_rewrite_links_and_supports_no_flag(tmp_path: Path):
    env = _clean_env(tmp_path)
    ws = tmp_path / "ws_move"
    ws.mkdir()
    (ws / "Index.md").write_text("# Root\n- [Guide](guide.md)\n- [Keep](keep.md)\n", encoding="utf-8")
    (ws / "guide.md").write_text("# Guide\nBack to [Index](Index.md)\n", encoding="utf-8")
    (ws / "keep.md").write_text("# Keep\n", encoding="utf-8")

    # 1. Default move WITHOUT --rewrite-links must rewrite links automatically
    proc = subprocess.run(
        [
            sys.executable, str(CLI_SCRIPT), "-w", str(ws),
            "relocate", "move", "--source", "guide.md", "--dest", "docs/guide.md", "--json",
        ],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    res = json.loads(proc.stdout)
    assert res["status"] == "ok"
    assert res["rewritten_links"] >= 2
    assert "docs/guide.md" in (ws / "Index.md").read_text(encoding="utf-8")
    assert "../Index.md" in (ws / "docs" / "guide.md").read_text(encoding="utf-8")

    # 2. Move with --no-rewrite-links must skip rewriting
    proc2 = subprocess.run(
        [
            sys.executable, str(CLI_SCRIPT), "-w", str(ws),
            "relocate", "move", "--source", "keep.md", "--dest", "docs/keep.md", "--no-rewrite-links", "--json",
        ],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    res2 = json.loads(proc2.stdout)
    assert res2["status"] == "ok"
    assert res2["rewritten_links"] == 0
    assert "(keep.md)" in (ws / "Index.md").read_text(encoding="utf-8")


def test_relocate_batch_move_dry_run_single_final_pass_and_zero_broken_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    ws = tmp_path / "ws_batch"
    ws.mkdir()
    (ws / "Index.md").write_text(
        "# Index\n- [Spec A](spec_a.md)\n- [Spec B](spec_b.md)\n- [Tool](tool.py)\n",
        encoding="utf-8",
    )
    (ws / "spec_a.md").write_text(
        "# Spec A\nSee [Spec B](spec_b.md) and [Tool](tool.py) and [Index](Index.md)\n",
        encoding="utf-8",
    )
    (ws / "spec_b.md").write_text(
        "# Spec B\nSee [Spec A](spec_a.md)\n",
        encoding="utf-8",
    )
    (ws / "tool.py").write_text("print('ok')\n", encoding="utf-8")

    moves = [
        {"src": "spec_a.md", "dst": "specs/spec_a.md"},
        {"src": "spec_b.md", "dst": "specs/spec_b.md"},
        {"src": "tool.py", "dst": "scripts/tool.py"},
    ]
    moves_file = tmp_path / "moves.json"
    moves_file.write_text(json.dumps(moves), encoding="utf-8")

    # 1. Without --confirm -> defaults to dry-run
    env = _clean_env(tmp_path)
    dry_proc = subprocess.run(
        [
            sys.executable, str(CLI_SCRIPT), "-w", str(ws),
            "relocate", "batch-move", "--moves-json", str(moves_file), "--json",
        ],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    dry_res = json.loads(dry_proc.stdout)
    assert dry_res["dry_run"] is True
    assert dry_res["move_count"] == 3
    assert (ws / "spec_a.md").exists()

    # 2. Live execution via cli_mod.main with call-count spy on WorkspaceScanner & LinkRewriter
    monkeypatch.setenv("FOLDER_DISABLE_TELEMETRY", "1")
    scan_calls = 0
    rewrite_calls = 0
    orig_scan = WorkspaceScanner.scan_markdown_files
    orig_rewrite = LinkRewriter.rewrite_files

    def spy_scan(self, *args, **kwargs):
        nonlocal scan_calls
        scan_calls += 1
        return orig_scan(self, *args, **kwargs)

    def spy_rewrite(self, *args, **kwargs):
        nonlocal rewrite_calls
        rewrite_calls += 1
        return orig_rewrite(self, *args, **kwargs)

    monkeypatch.setattr(WorkspaceScanner, "scan_markdown_files", spy_scan)
    monkeypatch.setattr(LinkRewriter, "rewrite_files", spy_rewrite)

    cli_mod.main([
        "-w", str(ws),
        "relocate", "batch-move",
        "--moves-json", str(moves_file),
        "--confirm", "--rewrite-links", "--json", "--no-telemetry",
    ])

    assert scan_calls == 1
    assert rewrite_calls == 1
    assert (ws / "specs" / "spec_a.md").is_file()
    assert (ws / "specs" / "spec_b.md").is_file()
    assert (ws / "scripts" / "tool.py").is_file()
    assert not (ws / "spec_a.md").exists()

    idx_txt = (ws / "Index.md").read_text(encoding="utf-8")
    assert "(specs/spec_a.md)" in idx_txt
    assert "(specs/spec_b.md)" in idx_txt
    assert "(scripts/tool.py)" in idx_txt

    spec_a_txt = (ws / "specs" / "spec_a.md").read_text(encoding="utf-8")
    assert "(spec_b.md)" in spec_a_txt
    assert "(../scripts/tool.py)" in spec_a_txt
    assert "(../Index.md)" in spec_a_txt

    # Verify zero broken links across whole workspace
    lg = LinkGraph(ws)
    lg.build_graph(orig_scan(WorkspaceScanner(ws), max_depth=10, skip_quarantine=True))
    assert len(lg.broken_links) == 0


def test_relocate_batch_move_inline_json_and_preflight_atomicity(tmp_path: Path):
    env = _clean_env(tmp_path)
    ws = tmp_path / "ws_inline"
    ws.mkdir()
    (ws / "a.md").write_text("# A\n[B](b.md)\n", encoding="utf-8")
    (ws / "b.md").write_text("# B\n", encoding="utf-8")
    (ws / "existing.md").write_text("# Exists\n", encoding="utf-8")

    # Pre-flight must reject batch BEFORE moving a.md if b.md destination collides
    bad_json = json.dumps([
        {"src": "a.md", "dst": "dir1/a.md"},
        {"src": "b.md", "dst": "existing.md"},
    ])
    bad_proc = subprocess.run(
        [
            sys.executable, str(CLI_SCRIPT), "-w", str(ws),
            "relocate", "batch-move", "--moves-json", bad_json, "--confirm",
        ],
        capture_output=True, text=True, encoding="utf-8", env=env,
    )
    assert bad_proc.returncode == 1
    assert (ws / "a.md").exists() and not (ws / "dir1" / "a.md").exists()

    # Valid inline JSON with --no-rewrite-links
    good_json = json.dumps([
        {"src": "a.md", "dst": "dir1/a.md"},
        {"src": "b.md", "dst": "dir1/b.md"},
    ])
    ok_proc = subprocess.run(
        [
            sys.executable, str(CLI_SCRIPT), "-w", str(ws),
            "relocate", "batch-move", "--moves-json", good_json, "--confirm", "--no-rewrite-links", "--json",
        ],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    ok_res = json.loads(ok_proc.stdout)
    assert ok_res["moved_count"] == 2
    assert ok_res["rewritten_links"] == 0
    assert (ws / "dir1" / "a.md").is_file() and (ws / "dir1" / "b.md").is_file()


def test_relocate_quarantine_reports_inbound_links_before_quarantine(tmp_path: Path):
    env = _clean_env(tmp_path)
    ws = tmp_path / "ws_quar"
    (ws / "notes").mkdir(parents=True)
    (ws / "bundle").mkdir(parents=True)
    target_f = ws / "notes" / "deprecated.md"
    target_f.write_text("# Old\n", encoding="utf-8")
    (ws / "Index.md").write_text("# Root\n- [Old Note](notes/deprecated.md)\n- [Bundle](bundle/sub.md)\n", encoding="utf-8")
    (ws / "bundle" / "sub.md").write_text("# Sub\n[Internal](inner.md)\n", encoding="utf-8")
    (ws / "bundle" / "inner.md").write_text("# Inner\n", encoding="utf-8")

    # 1. Dry-run quarantine reports inbound_links
    dry_proc = subprocess.run(
        [
            sys.executable, str(CLI_SCRIPT), "-w", str(ws),
            "relocate", "quarantine", str(target_f), "--dry-run", "--no-os-runtime", "--json",
        ],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    dry_res = json.loads(dry_proc.stdout)
    assert dry_res["inbound_link_count"] == 1
    assert dry_res["inbound_links"][0]["raw_target"] == "notes/deprecated.md"
    assert "warning" in dry_res
    assert target_f.exists()

    # 2. Live quarantine on file + directory records external inbound links (excluding internal bundle->inner self-link)
    live_proc = subprocess.run(
        [
            sys.executable, str(CLI_SCRIPT), "-w", str(ws),
            "relocate", "quarantine", str(target_f), str(ws / "bundle"), "--no-os-runtime", "--json",
        ],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    live_res = json.loads(live_proc.stdout)
    assert live_res["status"] == "ok"
    assert live_res["total_files"] == 2
    assert live_res["inbound_link_count"] == 2
    raw_targets = {item["raw_target"] for item in live_res["inbound_links"]}
    assert raw_targets == {"notes/deprecated.md", "bundle/sub.md"}
    assert not target_f.exists()


def test_batch_move_reorganizes_workspace_subdirs_and_rewrites_links(
    tmp_path: Path,
):
    sp1 = tmp_path / "SP_Reorg_1"
    sp1.mkdir()
    (sp1 / "README.md").write_text("# Sprint\n- [Spec](spec_core.md)\n", encoding="utf-8")
    (sp1 / "spec_core.md").write_text("# Spec\n- [Script](helper_task.py)\n- [Home](README.md)\n", encoding="utf-8")
    (sp1 / "helper_task.py").write_text("print('hi')\n", encoding="utf-8")

    moves_json = json.dumps([
        {"src": "spec_core.md", "dst": "specs/spec_core.md"},
        {"src": "helper_task.py", "dst": "scripts/helper_task.py"},
    ])
    env = os.environ.copy()
    env["FOLDER_DISABLE_TELEMETRY"] = "1"
    env["FOLDER_LEDGER_DATA_DIR"] = str(tmp_path / "runtime_data")

    proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "-w", str(sp1), "batch-move", "--moves-json", moves_json, "--confirm", "--json"],
        capture_output=True, text=True, encoding="utf-8", env=env, check=True,
    )
    res = json.loads(proc.stdout)
    assert res["status"] == "ok"
    assert res["moved_count"] == 2
    assert res["rewritten_links"] >= 3
    assert (sp1 / "specs" / "spec_core.md").is_file()
    assert (sp1 / "scripts" / "helper_task.py").is_file()
    assert "(specs/spec_core.md)" in (sp1 / "README.md").read_text(encoding="utf-8")
    spec_txt = (sp1 / "specs" / "spec_core.md").read_text(encoding="utf-8")
    assert "(../scripts/helper_task.py)" in spec_txt
    assert "(../README.md)" in spec_txt
