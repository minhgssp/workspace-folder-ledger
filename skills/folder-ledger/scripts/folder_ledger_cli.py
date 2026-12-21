#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
folder_ledger_cli.py - Unified Layer 2A CLI for folder-ledger (v1.1.0).

Supports 2-level Verb Families (`doctor`, `scan`, `links`, `ledger`, `index`, `relocate`)
AND backward-compatible flat aliases for legacy automation workflows.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

if sys.platform == "win32":
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8")
        except Exception:
            pass

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from core_engine.anchor_guard import (  # noqa: E402
    check_path_collisions,
    collect_live_anchors,
    default_tracker_cli_path,
    enforce_ssot_zero_reclaim,
    is_temp_or_isolated_workspace,
    redact_secrets,
    verify_merged_audio_before_chunk_purge,
)
from core_engine.forensic_census import scan_directory_census  # noqa: E402
from core_engine.ledger_compiler import compile_from_ledger, export_executive_excel  # noqa: E402
from core_engine.ledger_db import (  # noqa: E402
    LedgerError,
    check_stale_on_disk,
    connect_ledger,
    get_default_data_dir,
    init_ledger_schema,
    query_items,
    resolve_db_path,
    stage_merge,
    upsert_item,
)
from core_engine.link_engine import LinkGraph, LinkRewriter  # noqa: E402
from core_engine.workspace_hygiene import (  # noqa: E402
    IndexGenerator,
    QuarantineManager,
    WorkspaceScanner,
    audit_12_containers_ontology,
)

VALID_STATUSES = {"draft", "active", "archived", "deprecated"}
DATE_YYYY_MM_DD = re.compile(r"^\d{4}-\d{2}-\d{2}$")
PROTECTED_TEMP_IPC_DIRS = {"server_bridge", "supervisor_dispatches"}
CORE_8_SPRINT_FILES_LOWER = {
    "readme.md",
    "index.md",
    "research.md",
    "report.md",
    "decision_log.md",
    "lesson_learned.md",
    "todo.md",
    "sop.md",
}

VERB_ALIAS_MAP: Dict[Tuple[str, str], str] = {
    ("doctor", "check-anchors"): "check-anchors",
    ("doctor", "audit-junctions"): "audit-junctions",
    ("scan", "workspace"): "scan",
    ("scan", "temp"): "scan-temp",
    ("scan", "stale-sprints"): "check-stale",
    ("scan", "stray-dirs"): "audit-stray-dirs",
    ("scan", "unindexed"): "find-unindexed",
    ("scan", "schema"): "validate-schema",
    ("scan", "machine"): "audit-machine",
    ("links", "audit"): "audit-links",
    ("links", "rewrite"): "rewrite-links",
    ("index", "generate"): "generate-index",
    ("relocate", "plan-clean"): "plan-clean",
    ("relocate", "move"): "move",
    ("relocate", "batch-move"): "batch-move",
    ("relocate", "quarantine"): "quarantine",
    ("relocate", "archive-sprint"): "archive-sprint",
    ("relocate", "rollback"): "rollback",
}


def get_default_workspace() -> Path:
    curr = Path.cwd().resolve()
    for p in [curr] + list(curr.parents):
        if ((p / "Index.md").exists() or (p / "INDEX.md").exists()) and ((p / ".git").exists() or (p / ".agents").exists()):
            return p
    return curr


def _ws(args: argparse.Namespace) -> Path:
    val = getattr(args, "sub_workspace", None) or getattr(args, "workspace", None)
    return Path(val or get_default_workspace()).resolve()


def _db_arg(args: argparse.Namespace) -> Optional[str]:
    return getattr(args, "sub_db", None) or getattr(args, "db", None)


def _emit(payload: Dict[str, Any], as_json: bool, text_fallback: str = "") -> None:
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    elif text_fallback:
        print(text_fallback)


def _record_telemetry(cmd: str, exit_code: int, duration_ms: int, error_code: Optional[str]) -> None:
    if os.environ.get("FOLDER_DISABLE_TELEMETRY") == "1":
        return
    env_log = (os.environ.get("FOLDER_TELEMETRY_LOG") or "").strip()
    log_path = Path(env_log) if env_log else (get_default_data_dir() / "cli_telemetry.jsonl")
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "skill": "folder-ledger",
            "version": "1.0.1",
            "cmd": cmd,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "error_code": error_code,
        }
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Workspace Hygiene, Scan, Links, Index & Relocate Commands
# ---------------------------------------------------------------------------

def cmd_doctor_inspect(args: argparse.Namespace) -> None:
    root = _ws(args)
    try:
        db_p = resolve_db_path(_db_arg(args))
        db_err = None
    except LedgerError as exc:
        db_p = None
        db_err = exc.message

    cfg_candidates = [
        root / ".agents" / "skills" / "folder" / "config" / "external_ref_rules.json",
        _SCRIPTS_DIR.parent / "config" / "external_ref_rules.json",
    ]
    cfg_found = next((str(p) for p in cfg_candidates if p.is_file()), None)
    payload = {
        "status": "ok" if not db_err else "error",
        "plugin": "folder-ledger",
        "version": "1.0.1",
        "workspace": str(root),
        "runtime_data_dir": str(get_default_data_dir()),
        "default_db": str(db_p) if db_p else None,
        "db_exists": bool(db_p and db_p.is_file()),
        "external_ref_config": cfg_found,
        "error": db_err,
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"🩺 folder-ledger v1.0.0 | workspace={root} | runtime_data={get_default_data_dir()} | db_exists={payload['db_exists']}")
    if db_err:
        sys.exit(2)


def _parse_frontmatter(text: str) -> Dict[str, Any]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    end_idx = next((idx for idx in range(1, len(lines)) if lines[idx].strip() == "---"), None)
    if end_idx is None:
        return {}
    block = "\n".join(lines[1:end_idx])
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(block)
        if isinstance(loaded, dict):
            return loaded
    except Exception:
        pass
    res: Dict[str, Any] = {}
    for ln in lines[1:end_idx]:
        st = ln.strip()
        if not st or st.startswith("#") or ":" not in st:
            continue
        k, v = st.split(":", 1)
        val = v.strip().strip('"').strip("'")
        res[k.strip()] = None if val.lower() in ("null", "none", "~") else val
    return res


def _is_reparse(p: Path) -> bool:
    return p.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(str(p)))


def _collect_stray_dirs(root: Path, max_depth: int = 3, deep: bool = False) -> List[str]:
    from core_engine.workspace_hygiene import load_workspace_rules

    rules = load_workspace_rules(root)
    target_names = {"plans", "plan", "scratch", "temp", "tmp", "out", "drafts"}
    skip_dirs = set(rules.get("stray_skip_dirs") or [])
    if not deep:
        whitelisted_rel = set(rules.get("stray_whitelisted_rel") or [])
    else:
        max_depth = max(max_depth, 6)
        whitelisted_rel = set()

    stray_dirs: List[str] = []
    for dirpath, dirnames, _ in os.walk(root):
        rel = Path(dirpath).relative_to(root)
        depth = 0 if str(rel) == "." else len(rel.parts)
        if depth >= max_depth:
            dirnames[:] = []
            continue
        kept = []
        for d in sorted(dirnames):
            if d in skip_dirs or d.lower() in ("sprints", "archive", "archived", "_archive"):
                continue
            cand_path = Path(dirpath) / d
            if _is_reparse(cand_path):
                continue
            cand_rel = (rel / d).as_posix() if str(rel) != "." else d
            if d.lower() in target_names:
                if cand_rel in whitelisted_rel:
                    continue
                stray_dirs.append(cand_rel)
                continue
            kept.append(d)
        dirnames[:] = kept
    return stray_dirs


def _collect_deep_hygiene_extras(root: Path) -> Dict[str, List[str]]:
    nonstd_arch: List[str] = []
    run_once: List[str] = []
    std_arch = {"Archive", "Archived"}
    nonstd_pat = re.compile(r"^(_*archive.*|archived_temp|z_archive|backup_.*|old_.*)$", re.I)
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache"}

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_root = Path(dirpath).relative_to(root)
        parts_low = [p.lower() for p in rel_root.parts]
        in_sa = any(p in ("sprints", "archive", "archived", "_temp") for p in parts_low)
        kept = []
        for d in sorted(dirnames):
            if d in skip_dirs or _is_reparse(Path(dirpath) / d):
                continue
            cand_rel = (rel_root / d).as_posix() if str(rel_root) != "." else d
            if not in_sa and d not in std_arch and nonstd_pat.match(d):
                nonstd_arch.append(cand_rel)
            if d.lower() not in ("sprints", "archive", "quarantine", "_temp"):
                kept.append(d)
        dirnames[:] = kept
        if not in_sa:
            for fn in sorted(filenames):
                low = fn.lower()
                if low.startswith("run_once_") or low.startswith("temp_script_"):
                    run_once.append((rel_root / fn).as_posix() if str(rel_root) != "." else fn)
    return {"nonstd_archive_dirs": nonstd_arch, "run_once_scripts": run_once}


def cmd_scan(args: argparse.Namespace) -> None:
    root = _ws(args)
    scanner = WorkspaceScanner(root)
    records = scanner.scan(max_depth=args.max_depth)
    summary = scanner.get_summary(records)
    if getattr(args, "json", False):
        print(json.dumps({"status": "ok", "workspace": str(root), **summary}, ensure_ascii=False, indent=2))
    else:
        print(f"🔍 Scan [{root}]: {summary['total_files']} files | {summary['total_size_mb']} MB | cruft={len(summary['cruft_files'])}")
    if getattr(args, "json_out", None):
        op = Path(args.json_out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")


def cmd_audit_links(args: argparse.Namespace) -> None:
    root = _ws(args)
    target_dir = root
    if getattr(args, "target", None):
        cand = Path(args.target)
        target_dir = cand.resolve() if cand.is_absolute() else (root / cand).resolve()

    md_files = [target_dir] if target_dir.is_file() else WorkspaceScanner(target_dir).scan_markdown_files(max_depth=args.max_depth)
    src_globs: List[str] = []
    tgt_globs: List[str] = []
    if not getattr(args, "include_external_refs", False):
        cfg_arg = getattr(args, "external_ref_config", None)
        if cfg_arg:
            raw_cfg = Path(cfg_arg)
            cands = [raw_cfg.resolve()] if raw_cfg.is_absolute() else [
                (root / raw_cfg).resolve(),
                raw_cfg.resolve(),
                (_SCRIPTS_DIR.parent / raw_cfg).resolve(),
                (root / ".agents" / "skills" / "folder" / raw_cfg).resolve(),
            ]
            cfg_p = next((p for p in cands if p.is_file()), cands[0])
            if not cfg_p.is_file():
                print(f"❌ External-ref config not found: {cfg_arg}")
                sys.exit(1)
            src_globs, tgt_globs = LinkGraph.load_external_ref_rules(cfg_p, strict=True)
        else:
            def_cands = [
                root / ".agents" / "skills" / "folder" / "config" / "external_ref_rules.json",
                _SCRIPTS_DIR.parent / "config" / "external_ref_rules.json",
            ]
            cfg_p = next((p for p in def_cands if p.is_file()), None)
            if cfg_p is not None:
                src_globs, tgt_globs = LinkGraph.load_external_ref_rules(cfg_p)

    graph = LinkGraph(root, external_ref_source_globs=src_globs, external_ref_target_globs=tgt_globs)
    graph.build_graph(md_files)
    total_edges = sum(len(edges) for edges in graph.out_edges.values())
    payload = {
        "status": "failed" if (graph.broken_links and getattr(args, "strict", False)) else "ok",
        "target": str(target_dir).replace("\\", "/"),
        "nodes": len(graph.nodes),
        "edges": total_edges,
        "broken_count": len(graph.broken_links),
        "external_ref_count": len(graph.external_ref_links),
        "broken_links": [bl.to_dict() for bl in graph.broken_links],
        "external_ref_links": [el.to_dict() for el in graph.external_ref_links],
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"🔗 Link Graph [{target_dir}]: {len(graph.nodes)} nodes | {total_edges} edges | broken={len(graph.broken_links)} | ext_ref={len(graph.external_ref_links)}")
        for bl in graph.broken_links[: args.limit]:
            print(f"  ❌ [{bl.source_file}:{bl.line_number}] -> '{bl.raw_target}' ({bl.broken_reason})")
        if not graph.broken_links:
            print("🎉 100% PASS: Toàn bộ liên kết nội bộ hợp lệ!")
    if getattr(args, "json_out", None):
        op = Path(args.json_out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    if graph.broken_links and getattr(args, "strict", False):
        sys.exit(1)


def cmd_find_unindexed(args: argparse.Namespace) -> None:
    root = _ws(args)
    md_files = WorkspaceScanner(root).scan_markdown_files(max_depth=args.max_depth)
    graph = LinkGraph(root)
    graph.build_graph(md_files)
    orphans = graph.find_orphan_files(md_files)
    if getattr(args, "json", False):
        print(json.dumps({"status": "ok", "total_md": len(md_files), "orphan_count": len(orphans), "orphans": [str(p) for p in orphans[: args.limit]]}, ensure_ascii=False, indent=2))
    else:
        print(f"🧭 Unindexed Markdown [{root}]: {len(orphans)}/{len(md_files)} files")
        for p in orphans[: args.limit]:
            print(f"  - {p}")


def cmd_plan_clean(args: argparse.Namespace) -> None:
    root = _ws(args)
    scanner = WorkspaceScanner(root)
    summary = scanner.get_summary(scanner.scan(max_depth=args.max_depth))
    stray_dirs = _collect_stray_dirs(root, max_depth=min(args.max_depth, 4))
    diags: List[Dict[str, Any]] = []
    anchors = collect_live_anchors(root, include_os_runtime=not getattr(args, "no_os_runtime", False), diagnostics=diags)
    candidates = [str(root / c) for c in summary["cruft_files"]] + [str(root / s) for s in stray_dirs]
    anchor_check = check_path_collisions(candidates, anchors)
    plan = {
        "status": "ok",
        "workspace": str(root).replace("\\", "/"),
        "dry_run": True,
        "cruft_count": len(summary["cruft_files"]),
        "cruft_files": summary["cruft_files"],
        "stray_dir_count": len(stray_dirs),
        "stray_dirs": stray_dirs,
        "live_anchors_count": len(anchors),
        "anchor_collisions": anchor_check["blocking_collisions"],
        "diagnostics": diags,
    }
    _emit(plan, getattr(args, "json", False), f"📋 [DRY-RUN] cruft={plan['cruft_count']} | stray={plan['stray_dir_count']} | blocking_anchors={len(plan['anchor_collisions'])}")
    if getattr(args, "json_out", None):
        op = Path(args.json_out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")


def _is_inside_dir(path: Path, base: Path) -> bool:
    try:
        p_n = os.path.normcase(os.path.abspath(str(path)))
        b_n = os.path.normcase(os.path.abspath(str(base)))
        return os.path.commonpath([p_n, b_n]) == b_n
    except ValueError:
        return False


def _find_inbound_links_for_targets(root: Path, targets: List[Path], max_depth: int = 10) -> List[Dict[str, Any]]:
    """Find non-quarantined .md links inside root pointing to any target (or file inside target dir)."""
    if not targets or not any(_is_inside_dir(t, root) for t in targets):
        return []
    md_files = WorkspaceScanner(root).scan_markdown_files(max_depth=max_depth, skip_quarantine=True)
    if not md_files:
        return []
    graph = LinkGraph(root)
    graph.build_graph(md_files)
    target_norms = [os.path.normcase(os.path.abspath(str(t))) for t in targets]

    def _matches_target(cand: Path) -> bool:
        c_norm = os.path.normcase(os.path.abspath(str(cand)))
        for tn in target_norms:
            if c_norm == tn:
                return True
            try:
                if os.path.commonpath([c_norm, tn]) == tn:
                    return True
            except ValueError:
                continue
        return False

    inbound: List[Dict[str, Any]] = []
    for resolved_tgt, edges in graph.in_edges.items():
        if not _matches_target(resolved_tgt):
            continue
        for edge in edges:
            if _matches_target(edge.source_file):
                continue
            inbound.append(
                {
                    "source_file": str(edge.source_file).replace("\\", "/"),
                    "line_number": edge.line_number,
                    "raw_target": edge.raw_target,
                    "target_file": str(resolved_tgt).replace("\\", "/"),
                    "link_text": edge.link_text,
                }
            )
    inbound.sort(key=lambda item: (item["source_file"], item["line_number"], item["raw_target"]))
    return inbound


def cmd_quarantine(args: argparse.Namespace) -> None:
    root = _ws(args)
    items_to_q = []
    target_strs = []
    for fs in args.files:
        raw_p = Path(fs)
        if raw_p.is_absolute():
            f = raw_p.resolve()
        else:
            ws_cand = (root / raw_p).resolve()
            cwd_cand = raw_p.resolve()
            f = ws_cand if ws_cand.exists() else cwd_cand
        if f.exists():
            items_to_q.append((f, args.reason or "Directory hygiene cleanup"))
            target_strs.append(str(f))
    if not items_to_q:
        _emit({"status": "error", "error": "NO_VALID_TARGETS"}, getattr(args, "json", False), "❌ Không có tệp nào hợp lệ để cách ly.")
        return
    diags: List[Dict[str, Any]] = []
    if not getattr(args, "force", False):
        anchors = collect_live_anchors(root, include_os_runtime=not getattr(args, "no_os_runtime", False), diagnostics=diags)
        collisions = check_path_collisions(target_strs, anchors)
        audio_blocks = []
        for f, _ in items_to_q:
            ares = verify_merged_audio_before_chunk_purge(f)
            if not ares.get("safe_to_purge", True):
                audio_blocks.append(ares)
        if collisions["blocking_collisions"] or audio_blocks:
            _emit(
                {
                    "status": "blocked",
                    "error": "PREFLIGHT_SAFETY_GATE_BLOCKED",
                    "blocking_collisions": collisions["blocking_collisions"],
                    "audio_merge_blocks": audio_blocks,
                    "diagnostics": diags,
                },
                getattr(args, "json", False),
                "🛑 [P0 GATE BLOCKED] Hủy cách ly do chạm Neo Sống hoặc chunks/ thiếu merged*.wav.",
            )
            sys.exit(2)
    inbound_links = _find_inbound_links_for_targets(
        root,
        [f for f, _ in items_to_q],
        max_depth=getattr(args, "max_depth", 10),
    )
    warn_msg = (
        f"Found {len(inbound_links)} inbound markdown link(s) pointing to quarantined target(s)."
        if inbound_links
        else ""
    )
    if getattr(args, "dry_run", False):
        dry_payload: Dict[str, Any] = {
            "status": "ok",
            "dry_run": True,
            "targets": target_strs,
            "inbound_links": inbound_links,
            "inbound_link_count": len(inbound_links),
        }
        if warn_msg:
            dry_payload["warning"] = warn_msg
        dry_txt = f"🔎 [DRY-RUN] Sẽ cách ly {len(items_to_q)} mục."
        if inbound_links:
            dry_txt += f" ⚠️ Cảnh báo: {len(inbound_links)} inbound link(s) từ .md trỏ tới mục sắp cách ly."
        _emit(dry_payload, getattr(args, "json", False), dry_txt)
        return
    if inbound_links and not getattr(args, "json", False):
        print(f"⚠️ [WARNING] Phát hiện {len(inbound_links)} inbound link(s) từ .md trỏ tới mục sắp cách ly:")
        for il in inbound_links[:10]:
            print(f"  - {il['source_file']}:{il['line_number']} -> {il['raw_target']}")
    manifest = QuarantineManager(root).quarantine_files(items_to_q)
    mdict = manifest.to_dict()
    q_payload: Dict[str, Any] = {
        "status": "ok",
        "total_files": mdict["total_files"],
        "quarantine_dir": str(manifest.quarantine_dir),
        "manifest_path": str(manifest.quarantine_dir / "manifest.json"),
        "inbound_links": inbound_links,
        "inbound_link_count": len(inbound_links),
    }
    if warn_msg:
        q_payload["warning"] = warn_msg
    _emit(
        q_payload,
        getattr(args, "json", False),
        f"🛡️ Đã cách ly {mdict['total_files']} mục -> {manifest.quarantine_dir}",
    )


def cmd_rewrite_links(args: argparse.Namespace) -> None:
    root = _ws(args)
    map_p = Path(args.map).resolve()
    if not map_p.is_file():
        print(f"❌ Không tìm thấy map JSON: {map_p}")
        sys.exit(1)
    raw_data = json.loads(map_p.read_text(encoding="utf-8"))
    raw_map = raw_data[args.wave] if getattr(args, "wave", None) else raw_data
    move_map = {}
    for old_s, new_s in raw_map.items():
        if str(old_s).startswith("_") or not isinstance(old_s, str) or not isinstance(new_s, str):
            continue
        old_p = Path(old_s) if Path(old_s).is_absolute() else (root / old_s)
        new_p = Path(new_s) if Path(new_s).is_absolute() else (root / new_s)
        move_map[Path(os.path.abspath(os.path.normpath(str(old_p))))] = Path(os.path.abspath(os.path.normpath(str(new_p))))
    md_files = WorkspaceScanner(root).scan_markdown_files(max_depth=args.max_depth, skip_quarantine=True)
    rewriter = LinkRewriter(root)
    moved_sources = rewriter.infer_moved_sources(md_files, move_map)
    if args.dry_run:
        results: Dict[str, int] = {}
        tokens = rewriter.candidate_tokens(move_map)
        for mdf in md_files:
            md_abs = rewriter._lexical_abs(mdf)
            txt = mdf.read_text(encoding="utf-8", errors="ignore")
            if "](" not in txt:
                continue
            old_src = moved_sources.get(md_abs)
            if old_src is None and tokens and not any(tok in txt.lower() for tok in tokens):
                continue
            _, cnt = rewriter.rewrite_links_in_content(txt, md_abs, move_map, old_source_file=old_src)
            if cnt > 0:
                results[str(md_abs).replace("\\", "/")] = cnt
        _emit({"status": "ok", "dry_run": True, "files": results}, getattr(args, "json", False), f"🔎 [DRY-RUN] Dự kiến sửa {sum(results.values())} liên kết / {len(results)} tệp.")
    else:
        results = rewriter.rewrite_files(md_files, move_map, moved_sources=moved_sources)
        _emit({"status": "ok", "dry_run": False, "files": results}, getattr(args, "json", False), f"✅ Đã sửa {sum(results.values())} liên kết / {len(results)} tệp.")


def _resolve_index_candidate(dir_path: Path, allow_lowercase_root: bool = False) -> Tuple[Path, Optional[str]]:
    exact_name = None
    try:
        with os.scandir(dir_path) as it:
            for e in it:
                if e.is_file(follow_symlinks=False) and e.name.lower() == "index.md":
                    exact_name = e.name
                    if e.name == "INDEX.md":
                        return Path(e.path), None
                    break
    except OSError:
        pass
    if exact_name is None:
        return dir_path / "INDEX.md", None
    warn = f"filename case '{exact_name}' (expected 'INDEX.md')" if (not allow_lowercase_root and exact_name != "INDEX.md") else None
    return dir_path / exact_name, warn


def _collect_memory_targets(
    root: Path,
    domain_indexes: List[Tuple[str, Path, Optional[str]]],
    scope: str,
) -> List[Tuple[str, Path]]:
    seen: Set[str] = set()
    targets: List[Tuple[str, Path]] = []

    def _add(label: str, path: Path) -> None:
        if not path.is_file() or _is_reparse(path):
            return
        key = os.path.normcase(os.path.abspath(str(path)))
        if key not in seen:
            seen.add(key)
            targets.append((label, path))

    if scope == "all-ssot":
        _add("ROOT", root / "Memory.md")
    for dom, idx_f, _ in domain_indexes:
        if dom != "ROOT":
            _add(dom, idx_f.parent / "Memory.md")

    from core_engine.workspace_hygiene import load_workspace_rules

    rules = load_workspace_rules(root)
    skip_walk = {".git", "Archive", "_TEMP", "SPRINTS", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache"}
    walk_roots = [root / rel for rel in (rules.get("memory_walk_roots") or ["docs", "projects"])]
    for base in walk_roots:
        if not base.is_dir() or _is_reparse(base):
            continue
        for dp_s, dns, fns in os.walk(base, followlinks=False):
            dp = Path(dp_s)
            dns[:] = [d for d in sorted(dns) if d not in skip_walk and not _is_reparse(dp / d)]
            for fn in sorted(fns):
                if fn.lower() == "memory.md":
                    cand = dp / fn
                    try:
                        lbl = cand.relative_to(root).as_posix()
                    except ValueError:
                        lbl = str(cand)
                    _add(lbl, cand)
    return targets


def cmd_validate_schema(args: argparse.Namespace) -> None:
    root = _ws(args)
    scope = getattr(args, "scope", "domains")
    strict_ontology = bool(getattr(args, "strict_ontology", False))
    domain_indexes: List[Tuple[str, Path, Optional[str]]] = []
    if scope == "all-ssot":
        domain_indexes.append(("ROOT", *_resolve_index_candidate(root, allow_lowercase_root=True)))
    for entry in sorted(os.scandir(root), key=lambda e: e.name):
        if _is_reparse(Path(entry.path)) or not entry.is_dir(follow_symlinks=False):
            continue
        if re.match(r"^\d{2}_", entry.name):
            domain_indexes.append((entry.name, *_resolve_index_candidate(Path(entry.path))))
        elif scope == "all-ssot" and entry.name in ("Notes", "SPRINTS", "Archive", "_TEMP"):
            domain_indexes.append((entry.name, *_resolve_index_candidate(Path(entry.path))))
        elif scope == "all-ssot" and entry.name == "Projects":
            domain_indexes.append(("Projects", *_resolve_index_candidate(Path(entry.path))))
            for sub in sorted(os.scandir(entry.path), key=lambda e: e.name):
                if not sub.is_dir(follow_symlinks=False) or _is_reparse(Path(sub.path)):
                    continue
                if re.match(r"^\d{2}_", sub.name):
                    domain_indexes.append((f"Projects/{sub.name}", *_resolve_index_candidate(Path(sub.path))))
                elif sub.name == "Archived":
                    arch_idx, arch_warn = _resolve_index_candidate(Path(sub.path))
                    if arch_idx.exists():
                        domain_indexes.append(("Projects/Archived", arch_idx, arch_warn))
                    for arch_sub in sorted(os.scandir(sub.path), key=lambda e: e.name):
                        if arch_sub.is_dir(follow_symlinks=False) and not _is_reparse(Path(arch_sub.path)) and re.match(r"^\d{2}_", arch_sub.name):
                            domain_indexes.append((f"Projects/Archived/{arch_sub.name}", *_resolve_index_candidate(Path(arch_sub.path))))
    if scope == "all-ssot":
        from core_engine.workspace_hygiene import load_workspace_rules

        for extra_rel in load_workspace_rules(root).get("extra_ssot_index_paths") or []:
            extra_p = root / extra_rel
            if extra_p.is_dir():
                domain_indexes.append((extra_p.relative_to(root).as_posix(), *_resolve_index_candidate(extra_p)))

    failures = []
    valid = 0
    ontology_warnings: List[Dict[str, str]] = []
    ontology_errors: List[Dict[str, str]] = []
    ontology_checked = 0
    sev = "ERROR" if strict_ontology else "WARN"
    sink = ontology_errors if strict_ontology else ontology_warnings

    for dom, idx_f, cwarn in domain_indexes:
        if not idx_f.exists():
            failures.append({"domain": dom, "error": "Missing INDEX.md"})
            continue
        raw_t = idx_f.read_text(encoding="utf-8", errors="ignore")
        fm = _parse_frontmatter(raw_t)
        errs = ([cwarn] if cwarn else [])
        st = str(fm.get("status") or "").strip().lower()
        if st not in VALID_STATUSES:
            errs.append(f"invalid status '{st}'")
        if not str(fm.get("owner") or "").strip():
            errs.append("missing owner")
        if st in ("active", "draft") and not DATE_YYYY_MM_DD.match(str(fm.get("review_due") or "").strip()):
            errs.append("invalid review_due")
        if not str(fm.get("tier") or "").strip():
            errs.append("missing tier")
        if getattr(args, "require_coordinates", False) and not any(k in raw_t.lower() for k in ("coordinate system", "coordinate_system", "hệ tọa độ", "triết lý phân", "cơ chế phân cấp")):
            errs.append("missing coordinate-system section")
        if errs:
            failures.append({"domain": dom, "file": str(idx_f), "errors": errs})
        else:
            valid += 1
        ontology_checked += 1
        for finding in audit_12_containers_ontology(idx_f, "INDEX"):
            sink.append({"domain": dom, "file": str(idx_f), "severity": sev, **finding})

    # Audit README.md & Memory.md for Zero-Overlap 12-container boundaries
    seen_readmes: Set[str] = set()
    readme_targets: List[Tuple[str, Path]] = []
    if scope == "all-ssot" and (root / "README.md").is_file():
        rp = root / "README.md"
        seen_readmes.add(os.path.normcase(os.path.abspath(str(rp))))
        readme_targets.append(("ROOT", rp))
    for dom, idx_f, _ in domain_indexes:
        if dom == "ROOT":
            continue
        rp = idx_f.parent / "README.md"
        if rp.is_file() and not _is_reparse(rp):
            rk = os.path.normcase(os.path.abspath(str(rp)))
            if rk not in seen_readmes:
                seen_readmes.add(rk)
                readme_targets.append((dom, rp))
    for dom, rp in readme_targets:
        ontology_checked += 1
        for finding in audit_12_containers_ontology(rp, "README"):
            sink.append({"domain": dom, "file": str(rp), "severity": sev, **finding})

    for dom, mp in _collect_memory_targets(root, domain_indexes, scope):
        ontology_checked += 1
        for finding in audit_12_containers_ontology(mp, "MEMORY"):
            sink.append({"domain": dom, "file": str(mp), "severity": sev, **finding})

    has_error = bool(failures or ontology_errors)
    rep = {
        "status": "ok" if not has_error else "failed",
        "scope": scope,
        "strict_ontology": strict_ontology,
        "total": len(domain_indexes),
        "valid": valid,
        "failures": failures,
        "ontology_checked": ontology_checked,
        "ontology_warnings": ontology_warnings,
        "ontology_errors": ontology_errors,
    }
    _emit(
        rep,
        getattr(args, "json", False),
        f"📑 Schema [{scope}]: {valid}/{len(domain_indexes)} PASS | ontology(checked={ontology_checked}, warn={len(ontology_warnings)}, err={len(ontology_errors)})",
    )
    if getattr(args, "json_out", None):
        op = Path(args.json_out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    if ontology_errors or (getattr(args, "strict", False) and failures):
        sys.exit(1)


def cmd_rollback(args: argparse.Namespace) -> None:
    mp = Path(args.manifest).resolve()
    if not mp.exists():
        print(f"❌ Không tìm thấy manifest: {mp}")
        sys.exit(1)
    dry = getattr(args, "dry_run", False)
    count, errs = QuarantineManager(_ws(args)).rollback(mp, dry_run=dry)
    _emit({"status": "ok" if not errs else "error", "dry_run": dry, "restored_count": count, "errors": errs}, getattr(args, "json", False), f"⚡ Rollback ({'dry-run' if dry else 'live'}): {count} mục | errors={len(errs)}")
    if errs:
        sys.exit(1)


def cmd_generate_index(args: argparse.Namespace) -> None:
    idx_p = IndexGenerator(_ws(args)).generate_index(Path(args.target).resolve(), title=args.title, summary=args.summary)
    _emit({"status": "ok", "index_path": str(idx_p)}, getattr(args, "json", False), f"✅ Đã tạo INDEX.md -> {idx_p}")


def cmd_audit_stray_dirs(args: argparse.Namespace) -> None:
    root = _ws(args)
    deep = getattr(args, "deep", False)
    stray = _collect_stray_dirs(root, max_depth=getattr(args, "max_depth", 3), deep=deep)
    extras = _collect_deep_hygiene_extras(root) if deep else {"nonstd_archive_dirs": [], "run_once_scripts": []}
    payload = {"status": "ok", "deep": deep, "stray_dirs": stray, "count": len(stray), **extras}
    _emit(payload, getattr(args, "json", False), f"🧹 Stray dirs ({root}): {len(stray)}")
    if getattr(args, "json_out", None):
        op = Path(args.json_out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    if getattr(args, "strict", False) and (stray or (deep and (extras["nonstd_archive_dirs"] or extras["run_once_scripts"]))):
        sys.exit(1)


_SPRINT_ID_PATTERNS = (
    re.compile(r"(?:^|[_-])(SP\d{6,})(?:$|[_-])", re.IGNORECASE),
    re.compile(r"^(SP[_-]\d{6}[_-]\d{2})(?:[_-]|$)", re.IGNORECASE),
    re.compile(r"(?:^|[_-])(SP-\d{4}-\d+)(?:$|[_-])", re.IGNORECASE),
)


def _rel_if_inside(target: Path, base: Path) -> Optional[str]:
    try:
        rel = os.path.relpath(os.path.abspath(str(target)), os.path.abspath(str(base)))
    except ValueError:
        return None
    if rel == "." or rel == ".." or rel.startswith(".." + os.sep):
        return None
    return rel.replace("\\", "/").strip("/")


def _match_and_replace_prefix(
    raw_path: str,
    old_prefix: str,
    new_prefix: str,
    *,
    is_abs: bool,
) -> Optional[str]:
    """Replace old_prefix in raw_path with new_prefix at path boundaries, keeping separator style."""
    if not old_prefix:
        return None
    uses_backslash = "\\" in raw_path and "/" not in raw_path
    use_posix = "/" in raw_path or not uses_backslash
    norm_raw = os.path.normpath(raw_path.strip()) if is_abs else raw_path.strip().replace("\\", "/")
    if not is_abs:
        while norm_raw.startswith("./"):
            norm_raw = norm_raw[2:]
        norm_raw = norm_raw.rstrip("/")

    norm_old = os.path.normpath(old_prefix) if is_abs else old_prefix.replace("\\", "/").strip("/")
    sep = os.sep if is_abs else "/"

    cmp_raw = os.path.normcase(norm_raw) if is_abs else os.path.normcase(norm_raw).replace("\\", "/")
    cmp_old = os.path.normcase(norm_old) if is_abs else os.path.normcase(norm_old).replace("\\", "/")

    if cmp_raw == cmp_old:
        replaced = new_prefix
    elif cmp_raw.startswith(cmp_old + sep):
        suffix = norm_raw[len(norm_old):]
        replaced = new_prefix + suffix
    else:
        return None

    return replaced.replace("\\", "/") if use_posix else replaced.replace("/", "\\")


def rewrite_tracker_path_refs(
    path_refs: Any,
    old_dir: Path,
    new_dir: Path,
    workspace_root: Optional[Path] = None,
) -> Tuple[List[Dict[str, Any]], int]:
    """Selectively rewrite path_ref entries whose path matches old_dir prefix; keep others intact."""
    if isinstance(path_refs, str):
        try:
            parsed = json.loads(path_refs or "[]")
        except ValueError:
            return [], 0
    elif isinstance(path_refs, list):
        parsed = path_refs
    else:
        return [], 0

    if not isinstance(parsed, list):
        return [], 0

    old_abs = os.path.abspath(os.path.normpath(str(old_dir)))
    new_abs = os.path.abspath(os.path.normpath(str(new_dir)))
    old_rel = _rel_if_inside(old_dir, workspace_root) if workspace_root is not None else None
    new_rel = _rel_if_inside(new_dir, workspace_root) if workspace_root is not None else None
    new_rel_or_abs = new_rel if new_rel is not None else new_abs.replace("\\", "/")

    updated: List[Dict[str, Any]] = []
    changed = 0
    for entry in parsed:
        if not isinstance(entry, dict):
            updated.append(entry)
            continue
        item = dict(entry)
        raw_p = item.get("path")
        if not isinstance(raw_p, str) or not raw_p.strip() or raw_p.strip().startswith(("http://", "https://")):
            updated.append(item)
            continue

        is_abs = Path(raw_p.strip()).is_absolute()
        new_val: Optional[str] = None
        if is_abs:
            new_val = _match_and_replace_prefix(raw_p, old_abs, new_abs, is_abs=True)
        elif old_rel:
            new_val = _match_and_replace_prefix(raw_p, old_rel, new_rel_or_abs, is_abs=False)

        if new_val is not None and new_val != raw_p:
            item["path"] = new_val
            changed += 1
        updated.append(item)

    return updated, changed


def _infer_sprint_id(
    root: Path,
    src: Path,
    dst: Path,
    db_path: Path,
    explicit_id: Optional[str] = None,
) -> Optional[str]:
    if explicit_id and str(explicit_id).strip():
        return str(explicit_id).strip()

    # 1. Lookup in sprint_log.db by old/new folder_path
    if db_path.is_file():
        old_n = os.path.normcase(os.path.normpath(str(src)))
        new_n = os.path.normcase(os.path.normpath(str(dst)))
        old_rel = _rel_if_inside(src, root)
        new_rel = _rel_if_inside(dst, root)
        rel_norms = {os.path.normcase(os.path.normpath(r)) for r in (old_rel, new_rel) if r}
        try:
            conn = sqlite3.connect(str(db_path), timeout=2.0)
            try:
                rows = conn.execute("SELECT sprint_id, folder_path FROM sprints").fetchall()
                for sid, fp in rows:
                    if not sid or not fp:
                        continue
                    fp_n = os.path.normcase(os.path.normpath(str(fp)))
                    if fp_n in (old_n, new_n) or fp_n in rel_norms:
                        return str(sid).strip()
            except sqlite3.OperationalError:
                pass
            finally:
                conn.close()
        except sqlite3.Error:
            pass

    # 2. Frontmatter metadata in README.md / INDEX.md
    for base_dir in (dst, src):
        if not base_dir.is_dir():
            continue
        for md_name in ("README.md", "INDEX.md", "Index.md"):
            cand = base_dir / md_name
            if cand.is_file():
                try:
                    fm = _parse_frontmatter(cand.read_text(encoding="utf-8", errors="ignore"))
                except OSError:
                    fm = {}
                for key in ("sprint_id", "tracker_id"):
                    val = str(fm.get(key) or "").strip()
                    if val:
                        return val

    # 3. Folder name pattern
    for pat in _SPRINT_ID_PATTERNS:
        m = pat.search(src.name)
        if m:
            return m.group(1)
    return None


def _parse_tracker_error(proc: subprocess.CompletedProcess[str]) -> Tuple[str, str]:
    err_code = f"TRACKER_EXIT_{proc.returncode}"
    err_msg = (proc.stderr or proc.stdout or "").strip()
    for blob in (proc.stderr, proc.stdout):
        if blob and blob.strip():
            try:
                parsed = json.loads(blob)
                if isinstance(parsed, dict):
                    err_code = str(parsed.get("error_code") or err_code)
                    err_msg = str(parsed.get("message") or err_msg)
                    break
            except ValueError:
                pass
    return err_code, redact_secrets(err_msg)


def _sync_tracker_sprint_paths(
    root: Path,
    sprint_id: str,
    old_dir: Path,
    new_dir: Path,
    new_status: Optional[str] = None,
    tracker_cli: Optional[Path] = None,
) -> Dict[str, Any]:
    """Selectively sync moved Sprint path_ref entries to optional external tracker CLI with safe degradation."""
    skip, skip_reason = is_temp_or_isolated_workspace(root)
    if skip:
        return {"status": "skipped", "reason": skip_reason, "sprint_id": sprint_id}

    cli_path = Path(tracker_cli) if tracker_cli is not None else default_tracker_cli_path()
    if cli_path is None:
        return {"status": "skipped", "reason": "tracker_cli_not_configured", "sprint_id": sprint_id}
    if not cli_path.is_file():
        return {"status": "degraded", "code": "TRACKER_CLI_NOT_FOUND", "sprint_id": sprint_id}

    env = os.environ.copy()
    env["FOLDER_LEDGER_TRACKER_NO_CREATE_KEY"] = "1"

    try:
        show_proc = subprocess.run(
            [sys.executable, str(cli_path), "show", "--id", sprint_id],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=3,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return {"status": "degraded", "code": "TRACKER_TIMEOUT", "sprint_id": sprint_id}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"status": "degraded", "code": "TRACKER_EXEC_ERROR", "sprint_id": sprint_id, "message": redact_secrets(exc)}

    if show_proc.returncode != 0:
        err_code, err_msg = _parse_tracker_error(show_proc)
        return {
            "status": "not_found" if err_code == "ITEM_NOT_FOUND" else "degraded",
            "code": err_code,
            "sprint_id": sprint_id,
            "message": err_msg,
        }

    try:
        show_data = json.loads(show_proc.stdout or "")
    except ValueError as exc:
        return {"status": "degraded", "code": "TRACKER_INVALID_JSON", "sprint_id": sprint_id, "message": str(exc)}

    item = show_data.get("item") if isinstance(show_data, dict) else None
    if not isinstance(item, dict):
        return {"status": "degraded", "code": "TRACKER_INVALID_PAYLOAD", "sprint_id": sprint_id}

    updated_refs, changed = rewrite_tracker_path_refs(item.get("path_ref"), old_dir, new_dir, workspace_root=root)
    if changed == 0 and not new_status:
        return {"status": "no_matching_paths", "sprint_id": sprint_id, "changed": 0}

    upd_cmd = [
        sys.executable,
        str(cli_path),
        "update",
        "--id",
        sprint_id,
    ]
    if changed > 0:
        upd_cmd.extend(["--path-ref", json.dumps(updated_refs, ensure_ascii=False)])
    if new_status:
        upd_cmd.extend(["--status", new_status])
    upd_cmd.extend([
        "--actor",
        "folder-ledger",
        "--reason",
        f"Archive Sprint ({new_status}) -> {new_dir.name}" if new_status else f"Sync moved Sprint path -> {new_dir.name}",
    ])

    try:
        upd_proc = subprocess.run(
            upd_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=3,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return {"status": "degraded", "code": "TRACKER_UPDATE_TIMEOUT", "sprint_id": sprint_id}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"status": "degraded", "code": "TRACKER_UPDATE_ERROR", "sprint_id": sprint_id, "message": redact_secrets(exc)}

    if upd_proc.returncode != 0:
        err_code, err_msg = _parse_tracker_error(upd_proc)
        return {"status": "degraded", "code": err_code, "sprint_id": sprint_id, "message": err_msg}

    res: Dict[str, Any] = {"status": "updated", "sprint_id": sprint_id, "changed": changed}
    if new_status:
        res["new_status"] = new_status
    return res


def _sync_db_paths(db_path: Path, src: Path, dst: Path) -> None:
    if not db_path.is_file():
        return
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    old_w, new_w = os.path.normpath(str(src)), os.path.normpath(str(dst))
    new_pos = new_w.replace("\\", "/")
    conn = sqlite3.connect(str(db_path))
    try:
        for tbl in ("sprints", "projects"):
            try:
                rows = conn.execute(f"SELECT rowid, folder_path FROM {tbl}").fetchall()
            except sqlite3.OperationalError:
                continue
            for rowid, fp in rows:
                if not fp:
                    continue
                fp_s = str(fp)
                is_pos = "/" in fp_s and "\\" not in fp_s
                fp_n = os.path.normpath(fp_s)
                upd = None
                if fp_n.lower() == old_w.lower():
                    upd = new_pos if is_pos else new_w
                elif fp_n.lower().startswith(old_w.lower() + os.sep):
                    suf = fp_n[len(old_w):]
                    upd = (new_pos + suf.replace("\\", "/")) if is_pos else (new_w + suf)
                if upd is not None:
                    conn.execute(f"UPDATE {tbl} SET folder_path = ?, updated_at = ? WHERE rowid = ?", (upd, now, rowid))
        conn.commit()
    finally:
        conn.close()


def _resolve_ws_path(root: Path, raw_path: str) -> Path:
    p = Path(raw_path)
    return Path(os.path.abspath(os.path.normpath(str(p if p.is_absolute() else (root / p)))))


def _validate_move_pair(src: Path, dst: Path, *, case_rename: bool) -> Tuple[bool, Optional[str]]:
    is_ntfs_case = os.path.normcase(str(src)) == os.path.normcase(str(dst)) and src.name != dst.name
    if _is_reparse(src) or not src.exists():
        return is_ntfs_case, f"❌ Nguồn không hợp lệ hoặc là symlink/junction: {src}"
    if dst.exists() and not (case_rename and is_ntfs_case):
        return is_ntfs_case, f"❌ Đích đã tồn tại (từ chối ghi đè): {dst}"
    if is_ntfs_case and not case_rename:
        return is_ntfs_case, f"❌ Trùng đường dẫn không phân biệt hoa/thường trên NTFS; truyền --case-rename để đổi 2 nhịp: {dst}"
    if not is_ntfs_case and src.is_dir():
        src_norm = os.path.normcase(str(src))
        dst_norm = os.path.normcase(str(dst))
        try:
            if os.path.commonpath([src_norm, dst_norm]) == src_norm:
                return is_ntfs_case, f"❌ Từ chối di chuyển thư mục vào chính bên trong nó: {src} -> {dst}"
        except ValueError:
            pass
    return is_ntfs_case, None


def _collect_move_mapping(
    src: Path,
    dst: Path,
    move_map: Dict[Path, Path],
    moved_sources: Dict[Path, Path],
) -> None:
    move_map[src] = dst
    if src.is_file() and src.suffix.lower() == ".md":
        moved_sources[dst] = src
    elif src.is_dir():
        for dp_s, dns, fns in os.walk(src, followlinks=False):
            dp = Path(dp_s)
            dns[:] = [d for d in sorted(dns) if d not in (".git", "node_modules", ".venv", "__pycache__") and not _is_reparse(dp / d)]
            rel_d = dp.relative_to(src)
            if str(rel_d) != ".":
                move_map[dp] = dst / rel_d
            for fn in sorted(fns):
                fp = dp / fn
                if _is_reparse(fp):
                    continue
                nfp = dst / fp.relative_to(src)
                move_map[fp] = nfp
                if fp.suffix.lower() == ".md":
                    moved_sources[nfp] = fp


def _execute_atomic_move(src: Path, dst: Path, *, is_ntfs_case: bool) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if is_ntfs_case:
        tmp_step = src.parent / f"._ntfs_case_tmp_{src.name}"
        bump = 0
        while tmp_step.exists():
            bump += 1
            tmp_step = src.parent / f"._ntfs_case_tmp_{src.name}_{bump}"
        shutil.move(str(src), str(tmp_step))
        try:
            shutil.move(str(tmp_step), str(dst))
        except OSError as exc:
            try:
                if tmp_step.exists() and not src.exists():
                    shutil.move(str(tmp_step), str(src))
            except OSError:
                pass
            print(f"❌ Lỗi bước 2 khi đổi tên hoa/thường NTFS ({exc}); đã hoàn tác về {src}")
            sys.exit(1)
    else:
        shutil.move(str(src), str(dst))


def cmd_move(args: argparse.Namespace) -> None:
    root = _ws(args)
    src = _resolve_ws_path(root, args.source)
    dst = _resolve_ws_path(root, args.dest)
    case_rename = getattr(args, "case_rename", False)
    is_ntfs_case, err_msg = _validate_move_pair(src, dst, case_rename=case_rename)
    if err_msg:
        print(err_msg)
        sys.exit(1)
    move_map: Dict[Path, Path] = {}
    moved_sources: Dict[Path, Path] = {}
    _collect_move_mapping(src, dst, move_map, moved_sources)
    if getattr(args, "dry_run", False):
        _emit({"status": "ok", "dry_run": True, "source": str(src), "dest": str(dst), "items": len(move_map)}, getattr(args, "json", False), f"🔎 [DRY-RUN] Sẽ di chuyển {src} -> {dst} ({len(move_map)} mục)")
        return
    _execute_atomic_move(src, dst, is_ntfs_case=is_ntfs_case)
    db_p = Path(args.db) if getattr(args, "db", None) else (root / "SPRINTS" / "sprint_log.db")
    db_p = db_p.resolve() if db_p.is_absolute() else (root / db_p).resolve()
    sprint_id = _infer_sprint_id(root, src, dst, db_p, explicit_id=getattr(args, "sprint_id", None)) if dst.is_dir() else None
    _sync_db_paths(db_p, src, dst)
    tracker_sync = _sync_tracker_sprint_paths(root, sprint_id, src, dst) if (sprint_id and dst.is_dir()) else None
    rew_cnt = 0
    if getattr(args, "rewrite_links", True) and move_map:
        mds = WorkspaceScanner(root).scan_markdown_files(max_depth=args.max_depth, skip_quarantine=True)
        res = LinkRewriter(root).rewrite_files(mds, move_map, moved_sources=moved_sources)
        rew_cnt = sum(res.values())
    move_payload: Dict[str, Any] = {"status": "ok", "source": str(src), "dest": str(dst), "rewritten_links": rew_cnt}
    if tracker_sync is not None:
        move_payload["tracker_sync"] = tracker_sync
    _emit(move_payload, getattr(args, "json", False), f"✅ Đã di chuyển {src} -> {dst} (links={rew_cnt})")


def _load_moves_spec(root: Path, raw_spec: str) -> List[Tuple[Path, Path]]:
    text = (raw_spec or "").strip()
    if not text:
        raise LedgerError("INVALID_MOVES_JSON", "Empty --moves-json argument", exit_code=1)
    if text.startswith("[") or text.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise LedgerError("INVALID_MOVES_JSON", f"Invalid JSON string in --moves-json: {exc}", exit_code=1) from exc
    else:
        cand = Path(text)
        if not cand.is_absolute():
            ws_cand = (root / cand).resolve()
            cwd_cand = cand.resolve()
            cand = ws_cand if ws_cand.is_file() else cwd_cand
        else:
            cand = cand.resolve()
        if not cand.is_file():
            raise LedgerError("MOVES_JSON_NOT_FOUND", f"Moves JSON file not found: {cand}", exit_code=1)
        try:
            data = json.loads(cand.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise LedgerError("INVALID_MOVES_JSON", f"Invalid JSON in {cand}: {exc}", exit_code=1) from exc

    if isinstance(data, dict) and "moves" in data:
        data = data["moves"]
    if not isinstance(data, list):
        raise LedgerError("INVALID_MOVES_JSON", "--moves-json must decode to a JSON list of {src, dst} objects", exit_code=1)

    pairs: List[Tuple[Path, Path]] = []
    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            raise LedgerError("INVALID_MOVES_JSON", f"Move entry #{idx} must be an object", exit_code=1)
        raw_src = item.get("src") if item.get("src") is not None else item.get("source")
        raw_dst = item.get("dst") if item.get("dst") is not None else item.get("dest")
        if not isinstance(raw_src, str) or not raw_src.strip() or not isinstance(raw_dst, str) or not raw_dst.strip():
            raise LedgerError("INVALID_MOVES_JSON", f"Move entry #{idx} must have non-empty string 'src' and 'dst'", exit_code=1)
        pairs.append((_resolve_ws_path(root, raw_src), _resolve_ws_path(root, raw_dst)))
    return pairs


def cmd_batch_move(args: argparse.Namespace) -> None:
    root = _ws(args)
    pairs = _load_moves_spec(root, args.moves_json)
    is_dry = bool(getattr(args, "dry_run", False)) or (not bool(getattr(args, "confirm", False)))
    want_rewrite = bool(getattr(args, "rewrite_links", True))
    if not pairs:
        _emit(
            {
                "status": "ok",
                "dry_run": is_dry,
                "moved_count": 0,
                "moved": [],
                "rewritten_links": 0,
                "rewritten_files": {},
            },
            getattr(args, "json", False),
            "ℹ️ Không có mục nào cần di chuyển trong batch-move.",
        )
        return

    case_rename = getattr(args, "case_rename", False)
    seen_src: set[str] = set()
    seen_dst: set[str] = set()
    validated: List[Tuple[Path, Path, bool]] = []
    move_map: Dict[Path, Path] = {}
    moved_sources: Dict[Path, Path] = {}

    for src, dst in pairs:
        src_k = os.path.normcase(str(src))
        dst_k = os.path.normcase(str(dst))
        if src_k in seen_src:
            print(f"❌ Trùng nguồn trong danh sách batch-move: {src}")
            sys.exit(1)
        if dst_k in seen_dst:
            print(f"❌ Trùng đích trong danh sách batch-move: {dst}")
            sys.exit(1)
        seen_src.add(src_k)
        seen_dst.add(dst_k)
        is_ntfs_case, err_msg = _validate_move_pair(src, dst, case_rename=case_rename)
        if err_msg:
            print(err_msg)
            sys.exit(1)
        validated.append((src, dst, is_ntfs_case))
        _collect_move_mapping(src, dst, move_map, moved_sources)

    if is_dry:
        _emit(
            {
                "status": "ok",
                "dry_run": True,
                "move_count": len(validated),
                "items": len(move_map),
                "rewrite_links": want_rewrite,
                "planned_moves": [{"src": str(s), "dst": str(d)} for s, d, _ in validated],
            },
            getattr(args, "json", False),
            f"🔎 [DRY-RUN] Dự kiến batch-move {len(validated)} mục ({len(move_map)} đối tượng, rewrite_links={want_rewrite})",
        )
        return

    db_p = Path(args.db) if getattr(args, "db", None) else (root / "SPRINTS" / "sprint_log.db")
    db_p = db_p.resolve() if db_p.is_absolute() else (root / db_p).resolve()
    moved_records: List[Dict[str, str]] = []
    tracker_syncs: List[Dict[str, Any]] = []
    for src, dst, is_ntfs_case in validated:
        _execute_atomic_move(src, dst, is_ntfs_case=is_ntfs_case)
        if dst.is_dir():
            sprint_id = _infer_sprint_id(root, src, dst, db_p)
            _sync_db_paths(db_p, src, dst)
            if sprint_id:
                tracker_syncs.append(_sync_tracker_sprint_paths(root, sprint_id, src, dst))
        moved_records.append({"src": str(src), "dst": str(dst)})

    rew_cnt = 0
    rew_files: Dict[str, int] = {}
    if want_rewrite and move_map:
        mds = WorkspaceScanner(root).scan_markdown_files(max_depth=args.max_depth, skip_quarantine=True)
        rew_files = LinkRewriter(root).rewrite_files(mds, move_map, moved_sources=moved_sources)
        rew_cnt = sum(rew_files.values())

    batch_payload: Dict[str, Any] = {
        "status": "ok",
        "dry_run": False,
        "moved_count": len(moved_records),
        "moved": moved_records,
        "rewritten_links": rew_cnt,
        "rewritten_files": rew_files,
    }
    if tracker_syncs:
        batch_payload["tracker_syncs"] = tracker_syncs
    _emit(batch_payload, getattr(args, "json", False), f"✅ Đã batch-move {len(moved_records)} mục (links={rew_cnt})")


def cmd_scan_temp(args: argparse.Namespace) -> None:
    root = _ws(args)
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "Archive"}
    root_temp_norm = os.path.normcase(os.path.abspath(str(root / "_TEMP")))
    found = []
    now = time.time()
    for dp_s, dns, _ in os.walk(root, followlinks=False):
        dns[:] = [d for d in sorted(dns) if d not in skip and not _is_reparse(Path(dp_s) / d)]
        if Path(dp_s).name == "_TEMP":
            temp_root = Path(dp_s)
            is_rt = os.path.normcase(os.path.abspath(str(temp_root))) == root_temp_norm
            for td, tdns, tfiles in os.walk(temp_root, followlinks=False):
                tdp = Path(td)
                tdns[:] = [sd for sd in sorted(tdns) if sd not in skip and not _is_reparse(tdp / sd)]
                for fn in sorted(tfiles):
                    f = tdp / fn
                    if _is_reparse(f) or not f.is_file():
                        continue
                    age_days = int((now - f.stat(follow_symlinks=False).st_mtime) / 86400)
                    rel_in = f.relative_to(temp_root).parts
                    found.append({"path": str(f.relative_to(root)).replace("\\", "/"), "age_days": age_days, "protected_ipc": bool(is_rt and rel_in and rel_in[0] in PROTECTED_TEMP_IPC_DIRS)})
            dns[:] = []
    ipc_c = sum(1 for it in found if it["protected_ipc"])
    _emit({"status": "ok", "count": len(found), "protected_ipc_count": ipc_c, "files": found}, getattr(args, "json", False), f"📦 _TEMP/ scan: {len(found)} tệp (IPC bảo vệ: {ipc_c})")


def _latest_disk_mtime(folder: Path) -> Optional[float]:
    if not folder.is_dir():
        return None
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__"}
    latest = folder.stat().st_mtime
    for dp, dns, fns in os.walk(folder, followlinks=False):
        dpp = Path(dp)
        dns[:] = [d for d in dns if d not in skip and not _is_reparse(dpp / d)]
        for fn in fns:
            try:
                latest = max(latest, (dpp / fn).stat(follow_symlinks=False).st_mtime)
            except OSError:
                pass
    return latest


def cmd_check_stale(args: argparse.Namespace) -> None:
    root = _ws(args)
    db_p = Path(args.db)
    db_p = db_p.resolve() if db_p.is_absolute() else (root / db_p).resolve()
    if not db_p.is_file():
        print(f"❌ Không tìm thấy {db_p}")
        sys.exit(1)
    conn = sqlite3.connect(str(db_p))
    try:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT sprint_id, name, project_id, folder_path, updated_at FROM sprints WHERE status = 'active'").fetchall()
    finally:
        conn.close()
    now_dt, now_ts = datetime.datetime.now(datetime.timezone.utc), time.time()
    stale = []
    for r in rows:
        try:
            db_d = (now_dt - datetime.datetime.strptime(r["updated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)).days
        except ValueError:
            db_d = 0
        fp = Path(r["folder_path"]) if r["folder_path"] else None
        disk_mt = _latest_disk_mtime(fp) if fp else None
        disk_d = int((now_ts - disk_mt) / 86400) if disk_mt is not None else None
        eff = disk_d if disk_d is not None else db_d
        if eff >= args.days:
            stale.append({**dict(r), "inactive_days": eff, "db_inactive_days": db_d, "disk_inactive_days": disk_d})
    _emit({"status": "ok", "threshold_days": args.days, "stale_count": len(stale), "stale_sprints": stale}, getattr(args, "json", False), f"⏰ Stale Sprints (>= {args.days}d): {len(stale)}")


def _detect_unpromoted_deliverables(src: Path) -> List[str]:
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache"}
    flagged: List[str] = []
    for dp_s, dns, fns in os.walk(src, followlinks=False):
        dp = Path(dp_s)
        kept = []
        for d in sorted(dns):
            if d in skip or _is_reparse(dp / d):
                continue
            cand = dp / d
            rel_p = cand.relative_to(src).as_posix()
            if d.lower().startswith("webapp_") or d.lower() == "prototype" or rel_p.lower().endswith(("landing/site",)):
                flagged.append(rel_p + "/")
                continue
            kept.append(d)
        dns[:] = kept
        in_specs = "specs" in [p.lower() for p in dp.relative_to(src).parts]
        for fn in sorted(fns):
            fp = dp / fn
            if _is_reparse(fp):
                continue
            rel_p = fp.relative_to(src).as_posix()
            if (fn.lower().startswith("serve_") and fn.lower().endswith(".py")) or (in_specs and "audit" in fn.lower() and fn.lower().endswith(".md")):
                flagged.append(rel_p)
    return flagged


def cmd_archive_sprint(args: argparse.Namespace) -> None:
    root = _ws(args)
    src = Path(os.path.abspath(os.path.normpath(str(Path(args.source) if Path(args.source).is_absolute() else (root / args.source)))))
    if not src.is_dir():
        print(f"❌ Thư mục Sprint không tồn tại: {src}")
        sys.exit(1)
    if not getattr(args, "force", False):
        unp = _detect_unpromoted_deliverables(src)
        if unp:
            print(f"❌ Promote-to-SSOT gate blocked: {unp}")
            sys.exit(1)
    arch_r = Path(os.path.abspath(os.path.normpath(str(Path(args.archive_root) if Path(args.archive_root).is_absolute() else (root / args.archive_root)))))
    quar_r = Path(os.path.abspath(os.path.normpath(str(Path(args.quarantine_root) if Path(args.quarantine_root).is_absolute() else (root / args.quarantine_root)))))
    arch_dest = arch_r / src.name
    if arch_dest.exists():
        print(f"❌ Đích lưu trữ đã tồn tại: {arch_dest}")
        sys.exit(1)
    non_core = [p for p in sorted(src.iterdir()) if p.name.lower() not in CORE_8_SPRINT_FILES_LOWER]
    if getattr(args, "dry_run", False):
        _emit({"status": "ok", "dry_run": True, "archive_dest": str(arch_dest), "quarantine_items": len(non_core)}, getattr(args, "json", False), f"🔎 [DRY-RUN] Archive {src.name} -> {arch_dest} (quarantine {len(non_core)} non-core)")
        return
    q_mp = None
    mgr = QuarantineManager(root, quarantine_base=quar_r)
    if non_core:
        qm = mgr.quarantine_files([(it, f"Archive sprint non-core: {src.name}") for it in non_core], batch_name=src.name)
        q_mp = qm.quarantine_dir / "manifest.json"
    arch_r.mkdir(parents=True, exist_ok=True)
    try:
        shutil.move(str(src), str(arch_dest))
    except Exception as exc:
        if q_mp and q_mp.is_file():
            mgr.rollback(q_mp)
        print(f"❌ Lỗi archive ({exc}); đã hoàn tác.")
        sys.exit(1)
    db_p = Path(args.db)
    db_p = db_p.resolve() if db_p.is_absolute() else (root / db_p).resolve()
    sprint_id = _infer_sprint_id(root, src, arch_dest, db_p, explicit_id=getattr(args, "sprint_id", None))
    if db_p.is_file() and sprint_id:
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        c = sqlite3.connect(str(db_p))
        try:
            c.execute("UPDATE sprints SET status='archived', folder_path=?, updated_at=? WHERE sprint_id=?", (str(arch_dest), now, sprint_id))
            c.commit()
        finally:
            c.close()
    tracker_sync = _sync_tracker_sprint_paths(root, sprint_id, src, arch_dest, new_status="archived") if sprint_id else None
    arch_payload: Dict[str, Any] = {"status": "ok", "archive_dest": str(arch_dest), "manifest_path": str(q_mp) if q_mp else None}
    if tracker_sync is not None:
        arch_payload["tracker_sync"] = tracker_sync
    _emit(arch_payload, getattr(args, "json", False), f"✅ Đã lưu trữ Sprint -> {arch_dest}")


def _clean_reparse_target(raw_tgt: str) -> str:
    if raw_tgt.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw_tgt[8:]
    if raw_tgt.startswith("\\\\?\\") or raw_tgt.startswith("\\??\\"):
        return raw_tgt[4:]
    return raw_tgt


def cmd_audit_junctions(args: argparse.Namespace) -> None:
    root = _ws(args)
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache"}
    root_n = os.path.normcase(os.path.abspath(str(root)))
    quar_n = os.path.normcase(os.path.abspath(str(root / "Archive" / "Quarantine")))
    juncs: List[Dict[str, Any]] = []

    def _inspect(cand: Path, kind: str) -> Dict[str, Any]:
        try:
            tgt = os.readlink(str(cand))
        except OSError:
            tgt = ""
        tc = _clean_reparse_target(tgt)
        texists = False
        rtgt: Optional[Path] = None
        if tc:
            tp = Path(tc)
            rtgt = Path(os.path.abspath(os.path.normpath(str(tp if tp.is_absolute() else (cand.parent / tp)))))
            texists = rtgt.exists()
        rel = cand.relative_to(root).as_posix()
        in_q = rel.lower().startswith("archive/quarantine/")
        q_to_p = False
        if in_q and texists and rtgt is not None:
            rn = os.path.normcase(os.path.abspath(os.path.normpath(str(rtgt.resolve()))))
            try:
                in_root = os.path.commonpath([rn, root_n]) == root_n
                in_quar = os.path.commonpath([rn, quar_n]) == quar_n
                q_to_p = in_root and not in_quar
            except ValueError:
                pass
        return {"rel": rel, "kind": kind, "depth": len(cand.relative_to(root).parts), "target": tgt, "broken": not texists, "in_quarantine": in_q, "quarantine_to_prod": q_to_p}

    for dp_s, dns, fns in os.walk(root, followlinks=False):
        dp = Path(dp_s)
        kept = []
        for d in sorted(dns):
            if d in skip:
                continue
            c = dp / d
            if _is_reparse(c):
                juncs.append(_inspect(c, "dir"))
                continue
            kept.append(d)
        dns[:] = kept
        for fn in sorted(fns):
            fc = dp / fn
            if fc.is_symlink():
                juncs.append(_inspect(fc, "file"))

    broken = [j for j in juncs if j["broken"]]
    q2p = [j for j in juncs if j["quarantine_to_prod"]]
    _emit(
        {"status": "ok", "total_junctions": len(juncs), "broken_count": len(broken), "in_quarantine_count": sum(1 for j in juncs if j["in_quarantine"]), "quarantine_to_prod_count": len(q2p), "junctions": juncs},
        getattr(args, "json", False),
        f"🔗 Junction Audit [{root}]: total={len(juncs)} | broken={len(broken)} | quar->prod={len(q2p)}",
    )
    if getattr(args, "strict", False) and (broken or q2p):
        sys.exit(1)


def cmd_check_anchors(args: argparse.Namespace) -> None:
    root = _ws(args)
    db_p = Path(args.db) if getattr(args, "db", None) else (root / "SPRINTS" / "sprint_log.db")
    if not db_p.is_absolute():
        db_p = root / db_p
    diags: List[Dict[str, Any]] = []
    anchors = collect_live_anchors(root, db_path=db_p, include_os_runtime=not getattr(args, "no_os_runtime", False), diagnostics=diags)
    targets = list(getattr(args, "targets", None) or [])
    collisions = check_path_collisions(targets, anchors) if targets else {"blocking_collisions": [], "informational_matches": []}
    audio_blocks = [ares for t in targets if Path(t).exists() and not (ares := verify_merged_audio_before_chunk_purge(Path(t))).get("safe_to_purge", True)]
    payload = {
        "status": "blocked" if (collisions["blocking_collisions"] or audio_blocks) else "ok",
        "workspace": str(root),
        "anchor_count": len(anchors),
        "blocking_count": len(collisions["blocking_collisions"]),
        "informational_count": len(collisions["informational_matches"]),
        "audio_merge_blocks": audio_blocks,
        "blocking_collisions": collisions["blocking_collisions"],
        "informational_matches": collisions["informational_matches"],
        "diagnostics": diags,
    }
    _emit(payload, getattr(args, "json", False), f"🛡️ Anchors={len(anchors)} | blocking={payload['blocking_count']} | audio_blocks={len(audio_blocks)}")
    if getattr(args, "strict", False) and (collisions["blocking_collisions"] or audio_blocks):
        sys.exit(1)


def cmd_audit_machine(args: argparse.Namespace) -> None:
    target = Path(args.target).resolve()
    if not target.exists():
        _emit({"status": "error", "error": f"Target not found: {target}"}, getattr(args, "json", False), f"❌ Không tìm thấy: {target}")
        sys.exit(1)
    res = scan_directory_census(
        target=target,
        max_depth=args.max_depth,
        min_large_file_mb=args.min_large_mb,
        min_dup_mb=args.min_dup_mb,
        scan_secrets=not getattr(args, "no_secrets", False),
    )
    if getattr(args, "json_out", None):
        op = Path(args.json_out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    excel_info = None
    if getattr(args, "export_xlsx", None):
        fe = [
            {"path": lf["path"], "content": f"Large file ({lf['mtime']})", "action": "Keep", "notes": "Review", "size_mb": lf["size_mb"], "depth_level": "L3"}
            for lf in res.get("large_files", [])
        ]
        for cl in res.get("duplicate_clusters", []):
            if cl.get("copies"):
                fe.append({"path": cl["copies"][0]["path"], "content": f"Duplicate x{cl['count']} ({cl['wasted_gb']} GB)", "action": "Partial Cleanup / Partial Move", "notes": "Keep 1 canonical copy", "size_mb": cl["size_mb"], "depth_level": "L3"})
        excel_info = export_executive_excel(res["items"], Path(args.export_xlsx), summary_meta={"target": str(target)}, file_entries=fe, secret_alerts=res.get("secret_alerts", []))
    out_summary = {
        "status": "ok",
        "target": res["target"],
        "scanned_bytes": res["scanned_bytes"],
        "file_count": res["file_count"],
        "junction_count": res["junction_count"],
        "hardlink_illusion_count": res["hardlink_illusion_count"],
        "cloud_on_demand_count": res["cloud_on_demand_count"],
        "duplicate_cluster_count": len(res["duplicate_clusters"]),
        "secret_alert_count": len(res["secret_alerts"]),
        "item_count": len(res["items"]),
        "excel_export": excel_info,
    }
    _emit(out_summary, getattr(args, "json", False), f"📊 Audit [{target}]: {res['file_count']} files | Junctions={res['junction_count']} | Secrets={len(res['secret_alerts'])}")


def cmd_export_excel(args: argparse.Namespace) -> None:
    inp = Path(args.input).resolve()
    if not inp.is_file():
        _emit({"status": "error", "error": f"Input JSON not found: {inp}"}, getattr(args, "json", False), f"❌ Không tìm thấy {inp}")
        sys.exit(1)
    data = json.loads(inp.read_text(encoding="utf-8"))
    items = data.get("items", data if isinstance(data, list) else [])
    violations = enforce_ssot_zero_reclaim(items)
    xinfo = export_executive_excel(items, Path(args.output), summary_meta={"target": data.get("target") or data.get("sprint_id") or inp.name}, file_entries=data.get("file_entries"), secret_alerts=data.get("secret_alerts"))
    _emit({"status": "ok", "ssot_sanitized_count": len(violations), **xinfo}, getattr(args, "json", False), f"Exported Executive Excel: {xinfo['xlsx_path']}")


# ---------------------------------------------------------------------------
# Living SQLite WAL Ledger Commands (`ledger <subcmd>`)
# ---------------------------------------------------------------------------

def cmd_ledger_init(args: argparse.Namespace) -> None:
    db_p = resolve_db_path(_db_arg(args))
    conn = connect_ledger(db_p)
    try:
        init_ledger_schema(conn)
    finally:
        conn.close()
    _emit({"status": "ok", "db_path": str(db_p)}, getattr(args, "json", False), f"✅ Initialized SQLite WAL ledger: {db_p}")


def cmd_ledger_upsert(args: argparse.Namespace) -> None:
    db_p = resolve_db_path(_db_arg(args))
    inp = Path(args.input).resolve()
    if not inp.is_file():
        raise LedgerError("INPUT_NOT_FOUND", f"Input JSON not found: {inp}", exit_code=1)
    raw = json.loads(inp.read_text(encoding="utf-8"))
    items = raw.get("items", [raw] if isinstance(raw, dict) else raw)
    scope = str(getattr(args, "scope", None) or (raw.get("scope_id") if isinstance(raw, dict) else "") or "DEFAULT")
    rnd = str(getattr(args, "round", None) or (raw.get("round_id") if isinstance(raw, dict) else "") or "ROUND-MANUAL")
    corr = bool(getattr(args, "correction", False))
    reason = str(getattr(args, "reason", "") or "")
    actor = str(getattr(args, "actor", "@maintainer"))
    conn = connect_ledger(db_p)
    try:
        init_ledger_schema(conn)
        results = [upsert_item(conn, it, scope_id=scope, round_id=rnd, actor=actor, is_correction=corr, correction_reason=reason) for it in items]
    finally:
        conn.close()
    _emit({"status": "ok", "db_path": str(db_p), "upserted": len(results), "results": results}, getattr(args, "json", False), f"✅ Upserted {len(results)} item(s) -> {db_p}")


def cmd_ledger_stage_merge(args: argparse.Namespace) -> None:
    db_p = resolve_db_path(_db_arg(args))
    files: List[Path] = []
    for t in args.inputs:
        tp = Path(t).resolve()
        if tp.is_dir():
            files.extend(sorted(tp.glob("*.json")))
        else:
            files.append(tp)
    if not files:
        raise LedgerError("NO_PATCH_FILES", "No JSON patch files found in --input", exit_code=1)
    dry = not getattr(args, "confirm", False)
    conn = connect_ledger(db_p)
    try:
        init_ledger_schema(conn)
        res = stage_merge(conn, files, dry_run=dry)
    finally:
        conn.close()
    _emit({"db_path": str(db_p), **res}, getattr(args, "json", False), f"📥 stage-merge ({'DRY-RUN' if dry else 'APPLIED'}): {res['upserted_count']} items from {res['patch_count']} patch(es)")


def cmd_ledger_query(args: argparse.Namespace) -> None:
    db_p = resolve_db_path(_db_arg(args))
    conn = connect_ledger(db_p)
    try:
        init_ledger_schema(conn)
        res = query_items(conn, scope_id=getattr(args, "scope", None), depth_level=getattr(args, "depth", None), stale_only=getattr(args, "stale_only", False), limit=getattr(args, "limit", 200))
    finally:
        conn.close()
    _emit({"db_path": str(db_p), **res}, getattr(args, "json", False), f"📊 Ledger Query: {res['count']} items | nominal={round(res['nominal_reclaim_bytes']/(1024**3),2)} GB | verified={round(res['verified_reclaim_bytes']/(1024**3),2)} GB")


def cmd_ledger_check_stale(args: argparse.Namespace) -> None:
    db_p = resolve_db_path(_db_arg(args))
    conn = connect_ledger(db_p)
    try:
        init_ledger_schema(conn)
        res = check_stale_on_disk(conn, scope_id=getattr(args, "scope", None))
    finally:
        conn.close()
    _emit({"db_path": str(db_p), **res}, getattr(args, "json", False), f"🔍 Stale Check: {res['stale_count']}/{res['checked_l4_physical']} L4 physical paths drifted")


def cmd_ledger_compile(args: argparse.Namespace) -> None:
    db_p = resolve_db_path(_db_arg(args))
    out_md = Path(args.out_md).resolve() if getattr(args, "out_md", None) else None
    out_xlsx = Path(args.out_xlsx).resolve() if getattr(args, "out_xlsx", None) else None
    if out_md is None and out_xlsx is None:
        raise LedgerError("MISSING_COMPILE_OUTPUT", "Provide --out-md and/or --out-xlsx", exit_code=1)
    res = compile_from_ledger(db_p, out_md=out_md, out_xlsx=out_xlsx, scope_id=getattr(args, "scope", None), backup=not getattr(args, "no_backup", False))
    _emit({"db_path": str(db_p), **res}, getattr(args, "json", False), f"📑 Compiled ledger -> items={res['total_items']} | nominal={res['nominal_reclaim_gb']} GB | verified={res['verified_reclaim_gb']} GB")


# ---------------------------------------------------------------------------
# Argument Normalization (Verb Families + Legacy Flat Aliases) & Main
# ---------------------------------------------------------------------------

FAMILY_HELP: Dict[str, str] = {
    "doctor": "doctor {inspect | check-anchors | audit-junctions} [-w WS] [--db PATH] [--strict] [--json]",
    "scan": "scan {workspace | temp | stale-sprints | stray-dirs | unindexed | schema | machine} [-w WS] [--json]",
    "links": "links {audit | rewrite} [-w WS] [--strict | --map JSON --dry-run] [--json]",
    "ledger": "ledger {init | upsert | stage-merge | query | check-stale | compile} [--db PATH] [--json]",
    "index": "index generate <target> [-w WS] [--title T] [--summary S] [--json]",
    "relocate": "relocate {plan-clean | move | batch-move | quarantine | archive-sprint | rollback} [-w WS] [--dry-run] [--json]",
}


def _normalize_argv(argv: List[str]) -> Tuple[List[str], str]:
    """Rewrite 2-level verb families onto parsers cleanly while preserving flags & telemetry cmd."""
    pos_idxs = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok in ("-w", "--workspace", "--db"):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos_idxs.append(i)
        if len(pos_idxs) == 2:
            break
        i += 1

    if not pos_idxs:
        return argv, "help"

    first_i = pos_idxs[0]
    first_tok = argv[first_i]
    second_tok = argv[pos_idxs[1]] if len(pos_idxs) > 1 else ""

    if first_tok in FAMILY_HELP and ("--help" in argv or "-h" in argv) and not second_tok and first_tok != "ledger":
        print(f"usage: folder_ledger_cli.py {FAMILY_HELP[first_tok]}")
        sys.exit(0)

    if first_tok == "doctor" and second_tok == "inspect":
        new_argv = argv[:first_i] + ["doctor-inspect"] + argv[pos_idxs[1] + 1 :]
        return new_argv, "doctor inspect"
    if (first_tok, second_tok) in VERB_ALIAS_MAP:
        mapped = VERB_ALIAS_MAP[(first_tok, second_tok)]
        new_argv = argv[:first_i] + [mapped] + argv[pos_idxs[1] + 1 :]
        return new_argv, f"{first_tok} {second_tok}"
    if first_tok == "ledger":
        return argv, f"ledger {second_tok}" if second_tok else "ledger"
    return argv, first_tok


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="folder_ledger_cli.py",
        description="folder-ledger v1.0.1 — 4-Layer Disk Census, Junction Guard, Quarantine & Living SQLite SSOT CLI.",
        epilog=(
            "6 Verb Families: doctor (inspect, check-anchors, audit-junctions) | "
            "scan (workspace, temp, stale-sprints, stray-dirs, unindexed, schema, machine) | "
            "links (audit, rewrite) | ledger (init, upsert, stage-merge, query, check-stale, compile) | "
            "index (generate) | relocate (plan-clean, move, batch-move, quarantine, archive-sprint, rollback). "
            "Legacy aliases also supported: scan-temp, audit-junctions, check-anchors, audit-machine, export-excel, quarantine, archive-sprint."
        ),
    )
    parser.add_argument("--workspace", "-w", help="Workspace root directory")
    parser.add_argument("--db", help="Optional runtime SQLite DB path (must be outside .git)")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--no-telemetry", action="store_true", help="Disable telemetry JSONL for this run")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor-inspect", aliases=["doctor"], help="Inspect plugin, DB & config health")
    p_doc.set_defaults(func=cmd_doctor_inspect)

    p_scan = sub.add_parser("scan", help="Scan workspace or run scan subcommands (temp, machine, schema, ...)")
    p_scan.add_argument("--max-depth", type=int, default=10)
    p_scan.add_argument("--limit", type=int, default=30)
    p_scan.add_argument("--json-out")
    p_scan.set_defaults(func=cmd_scan)

    p_links = sub.add_parser("audit-links", help="Audit markdown link graph")
    p_links.add_argument("--target")
    p_links.add_argument("--max-depth", type=int, default=10)
    p_links.add_argument("--limit", type=int, default=30)
    p_links.add_argument("--external-ref-config")
    p_links.add_argument("--include-external-refs", action="store_true")
    p_links.add_argument("--json-out")
    p_links.add_argument("--strict", action="store_true")
    p_links.set_defaults(func=cmd_audit_links)

    p_un = sub.add_parser("find-unindexed", help="Find unindexed markdown files")
    p_un.add_argument("--max-depth", type=int, default=10)
    p_un.add_argument("--limit", type=int, default=50)
    p_un.set_defaults(func=cmd_find_unindexed)

    p_pl = sub.add_parser("plan-clean", help="Dry-run cleanup & anchor collision plan")
    p_pl.add_argument("--max-depth", type=int, default=3)
    p_pl.add_argument("--json-out")
    p_pl.add_argument("--no-os-runtime", action="store_true")
    p_pl.set_defaults(func=cmd_plan_clean)

    p_q = sub.add_parser("quarantine", help="Safely move files to quarantine (0-delete)")
    p_q.add_argument("files", nargs="+")
    p_q.add_argument("--reason", default="Directory hygiene cleanup")
    p_q.add_argument("--force", action="store_true")
    p_q.add_argument("--no-os-runtime", action="store_true")
    p_q.add_argument("--max-depth", type=int, default=10)
    p_q.add_argument("--dry-run", action="store_true")
    p_q.set_defaults(func=cmd_quarantine)

    p_rw = sub.add_parser("rewrite-links", help="Rewrite Markdown links using move map JSON")
    p_rw.add_argument("--map", required=True)
    p_rw.add_argument("--wave")
    p_rw.add_argument("--max-depth", type=int, default=10)
    p_rw.add_argument("--dry-run", action="store_true")
    p_rw.set_defaults(func=cmd_rewrite_links)

    p_vs = sub.add_parser("validate-schema", help="Validate 4-field YAML frontmatter & 12-container Zero-Overlap ontology")
    p_vs.add_argument("--scope", choices=["domains", "all-ssot"], default="domains")
    p_vs.add_argument("--strict", action="store_true")
    p_vs.add_argument("--strict-ontology", action="store_true", help="Treat 12-container ontology boundary violations as ERROR (exit 1)")
    p_vs.add_argument("--require-coordinates", action="store_true")
    p_vs.add_argument("--json-out")
    p_vs.set_defaults(func=cmd_validate_schema)

    p_rb = sub.add_parser("rollback", help="Restore files from a quarantine manifest")
    p_rb.add_argument("--manifest", "-m", required=True)
    p_rb.add_argument("--dry-run", action="store_true")
    p_rb.set_defaults(func=cmd_rollback)

    p_gi = sub.add_parser("generate-index", help="Generate standard INDEX.md")
    p_gi.add_argument("target")
    p_gi.add_argument("--title")
    p_gi.add_argument("--summary")
    p_gi.set_defaults(func=cmd_generate_index)

    p_sd = sub.add_parser("audit-stray-dirs", help="Detect stray plans/scratch/temp/out dirs")
    p_sd.add_argument("--max-depth", type=int, default=3)
    p_sd.add_argument("--deep", action="store_true")
    p_sd.add_argument("--json-out")
    p_sd.add_argument("--strict", action="store_true")
    p_sd.set_defaults(func=cmd_audit_stray_dirs)

    p_mv = sub.add_parser("move", help="Move file/dir atomically with link rewriting (default on)")
    p_mv.add_argument("--source", required=True)
    p_mv.add_argument("--dest", required=True)
    p_mv.add_argument("--sprint-id")
    p_mv.add_argument("--rewrite-links", dest="rewrite_links", action="store_true", default=True)
    p_mv.add_argument("--no-rewrite-links", dest="rewrite_links", action="store_false")
    p_mv.add_argument("--case-rename", action="store_true")
    p_mv.add_argument("--db", default="SPRINTS/sprint_log.db")
    p_mv.add_argument("--max-depth", type=int, default=10)
    p_mv.add_argument("--dry-run", action="store_true")
    p_mv.set_defaults(func=cmd_move)

    p_bm = sub.add_parser("batch-move", help="Move multiple files/dirs atomically and rewrite links in 1 final pass")
    p_bm.add_argument("--moves-json", required=True, help="JSON file path or JSON string of [{src, dst}] moves")
    p_bm.add_argument("--rewrite-links", dest="rewrite_links", action="store_true", default=True)
    p_bm.add_argument("--no-rewrite-links", dest="rewrite_links", action="store_false")
    p_bm.add_argument("--case-rename", action="store_true")
    p_bm.add_argument("--db", default="SPRINTS/sprint_log.db")
    p_bm.add_argument("--max-depth", type=int, default=10)
    p_bm.add_argument("--dry-run", action="store_true")
    p_bm.add_argument("--confirm", action="store_true")
    p_bm.set_defaults(func=cmd_batch_move)

    p_ar = sub.add_parser("archive-sprint", help="Archive clean 8-file Sprint + quarantine extras")
    p_ar.add_argument("--source", required=True)
    p_ar.add_argument("--sprint-id")
    p_ar.add_argument("--archive-root", default="Archive/Sprints")
    p_ar.add_argument("--quarantine-root", default="Archive/Quarantine")
    p_ar.add_argument("--db", default="SPRINTS/sprint_log.db")
    p_ar.add_argument("--force", action="store_true")
    p_ar.add_argument("--dry-run", action="store_true")
    p_ar.set_defaults(func=cmd_archive_sprint)

    p_st = sub.add_parser("scan-temp", help="List files inside _TEMP/ folders")
    p_st.set_defaults(func=cmd_scan_temp)

    p_cs = sub.add_parser("check-stale", help="Check sprint_log.db for inactive Sprints")
    p_cs.add_argument("--days", type=int, default=14)
    p_cs.add_argument("--db", default="SPRINTS/sprint_log.db")
    p_cs.set_defaults(func=cmd_check_stale)

    p_aj = sub.add_parser("audit-junctions", help="Audit NTFS Junctions / symlinks")
    p_aj.add_argument("--strict", action="store_true")
    p_aj.set_defaults(func=cmd_audit_junctions)

    p_ca = sub.add_parser("check-anchors", help="Verify targets against live anchors & audio gate")
    p_ca.add_argument("targets", nargs="*")
    p_ca.add_argument("--db", default="SPRINTS/sprint_log.db")
    p_ca.add_argument("--no-os-runtime", action="store_true")
    p_ca.add_argument("--strict", action="store_true")
    p_ca.set_defaults(func=cmd_check_anchors)

    p_am = sub.add_parser("audit-machine", help="Read-only forensic census & optional Excel export")
    p_am.add_argument("--target", required=True)
    p_am.add_argument("--max-depth", type=int, default=3)
    p_am.add_argument("--min-large-mb", type=float, default=100)
    p_am.add_argument("--min-dup-mb", type=float, default=10)
    p_am.add_argument("--no-secrets", action="store_true")
    p_am.add_argument("--json-out")
    p_am.add_argument("--export-xlsx")
    p_am.set_defaults(func=cmd_audit_machine)

    p_ee = sub.add_parser("export-excel", help="Export JSON items to Executive 5-column Excel")
    p_ee.add_argument("--input", required=True)
    p_ee.add_argument("--output", required=True)
    p_ee.set_defaults(func=cmd_export_excel)

    # Living Ledger Subcommand Family
    p_led = sub.add_parser("ledger", help="Living SQLite WAL audit ledger operations")
    led_sub = p_led.add_subparsers(dest="ledger_cmd", required=True)

    p_li = led_sub.add_parser("init", help="Initialize WAL ledger DB")
    p_li.set_defaults(func=cmd_ledger_init)

    p_lu = led_sub.add_parser("upsert", help="Upsert items with Monotonic Depth Guard")
    p_lu.add_argument("--input", required=True)
    p_lu.add_argument("--scope")
    p_lu.add_argument("--round")
    p_lu.add_argument("--actor", default="@maintainer")
    p_lu.add_argument("--correction", action="store_true")
    p_lu.add_argument("--reason", default="")
    p_lu.set_defaults(func=cmd_ledger_upsert)

    p_lm = led_sub.add_parser("stage-merge", help="Merge staged sub-agent patch JSONs (--confirm to commit)")
    p_lm.add_argument("--input", dest="inputs", nargs="+", required=True)
    p_lm.add_argument("--confirm", action="store_true")
    p_lm.set_defaults(func=cmd_ledger_stage_merge)

    p_lq = led_sub.add_parser("query", help="Query audit items and dual reclaim totals")
    p_lq.add_argument("--scope")
    p_lq.add_argument("--depth")
    p_lq.add_argument("--stale-only", action="store_true")
    p_lq.add_argument("--limit", type=int, default=200)
    p_lq.set_defaults(func=cmd_ledger_query)

    p_ls = led_sub.add_parser("check-stale", help="Check verified L4 physical paths for disk drift")
    p_ls.add_argument("--scope")
    p_ls.set_defaults(func=cmd_ledger_check_stale)

    p_lc = led_sub.add_parser("compile", help="Compile Markdown SSOT & Excel 100%% from SQLite")
    p_lc.add_argument("--scope")
    p_lc.add_argument("--out-md")
    p_lc.add_argument("--out-xlsx")
    p_lc.add_argument("--no-backup", action="store_true")
    p_lc.set_defaults(func=cmd_ledger_compile)

    all_leaves = [p_doc, p_scan, p_links, p_un, p_pl, p_q, p_rw, p_vs, p_rb, p_gi, p_sd, p_mv, p_bm, p_ar, p_st, p_cs, p_aj, p_ca, p_am, p_ee, p_li, p_lu, p_lm, p_lq, p_ls, p_lc]
    for leaf in all_leaves:
        existing_opts = {opt for act in leaf._actions for opt in act.option_strings}
        if "-w" not in existing_opts:
            leaf.add_argument("--workspace", "-w", dest="sub_workspace", help="Workspace root")
        if "--db" not in existing_opts:
            leaf.add_argument("--db", dest="sub_db", help="Ledger DB path")
        if "--json" not in existing_opts:
            leaf.add_argument("--json", action="store_true", help="Emit JSON output")
    return parser


def main(argv: Optional[List[str]] = None) -> None:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    no_tel = "--no-telemetry" in raw_argv
    clean_argv = [a for a in raw_argv if a != "--no-telemetry"]
    norm_argv, cmd_label = _normalize_argv(clean_argv)
    want_json = "--json" in norm_argv
    parser = _build_parser()

    t0 = time.perf_counter()
    exit_code = 0
    err_code: Optional[str] = None
    try:
        args = parser.parse_args(norm_argv)
        args.json = bool(getattr(args, "json", False) or want_json)
        args.func(args)
    except SystemExit as exc:
        exit_code = int(exc.code) if isinstance(exc.code, int) else 1
        if exit_code == 2:
            err_code = "SAFETY_OR_USAGE_BLOCKED"
        elif exit_code != 0:
            err_code = f"EXIT_{exit_code}"
        raise
    except LedgerError as exc:
        exit_code = exc.exit_code
        err_code = exc.error_code
        _emit({"status": "error", "error": exc.error_code, "message": exc.message, "details": exc.details}, want_json, f"❌ [{exc.error_code}] {exc.message}")
        sys.exit(exc.exit_code)
    except Exception as exc:
        exit_code = 1
        err_code = type(exc).__name__
        _emit({"status": "error", "error": err_code, "message": redact_secrets(str(exc))}, want_json, f"❌ [{err_code}] {redact_secrets(str(exc))}")
        sys.exit(1)
    finally:
        if not no_tel and cmd_label != "help":
            _record_telemetry(cmd_label, exit_code, int((time.perf_counter() - t0) * 1000), err_code)


if __name__ == "__main__":
    main()
