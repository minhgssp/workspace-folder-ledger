#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
anchor_guard.py - Live System Anchor & Safety Invariant Guard (folder-ledger v1.1.0).

Enforces preflight safety gates before quarantine, cleanup, or reclaim estimation:
- Resolves real paths across NTFS Junctions & symlinks (`realpath`).
- Collects active anchors (protected cores, active Sprints in sprint_log.db,
  optional external tracker CLI, launch.json, mcp_config.json, recent _TEMP/, Win32_Process).
- Enforces `KEEP_SSOT => reclaimable_bytes_on_c == 0`.
- Verifies sibling `merged*.wav` RIFF/WAVE integrity before purging `chunks/`.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("OpenAI/API sk-", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("Google AIza", re.compile(r"AIza[0-9A-Za-z_-]{30,}")),
    ("GitHub ghp_", re.compile(r"ghp_[A-Za-z0-9]{30,}")),
    ("Slack xox", re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}")),
    ("Private Key PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

PROTECTED_CORE_RELS = [
    ".agents",
    ".claude",
    ".git",
    ".stfolder",
    "SPRINTS/sprint_log.db",
    "_TEMP/server_bridge",
    "_TEMP/supervisor_dispatches",
]

CLOSED_SPRINT_STATUSES = {"archived", "closed", "completed", "done", "cancelled"}
CLOSED_TRACKER_STATUSES = CLOSED_SPRINT_STATUSES | {"superseded"}


def default_tracker_cli_path() -> Optional[Path]:
    """Resolve optional external tracker CLI path from FOLDER_LEDGER_TRACKER_CLI env var."""
    raw = (os.environ.get("FOLDER_LEDGER_TRACKER_CLI") or "").strip()
    if not raw:
        return None
    return Path(raw).expanduser()


def is_temp_or_isolated_workspace(root: Path) -> Tuple[bool, str]:
    """Return (should_skip, reason) to protect real tracker DB during isolated/temp tests."""
    if (os.environ.get("FOLDER_LEDGER_TRACKER_DB") or "").strip():
        return False, ""
    if os.environ.get("PYTEST_CURRENT_TEST") or ("pytest" in sys.modules):
        return True, "pytest_without_explicit_TRACKER_DB"
    tmp_rn = real_norm(tempfile.gettempdir())
    root_rn = real_norm(str(root))
    if tmp_rn and root_rn:
        try:
            if os.path.commonpath([root_rn, tmp_rn]) == tmp_rn:
                return True, "temp_workspace_without_explicit_TRACKER_DB"
        except ValueError:
            pass
    if not ((root / "Index.md").exists() or (root / "INDEX.md").exists() or (root / ".agents").exists() or (root / "SPRINTS").exists()):
        return True, "non_primary_workspace_without_explicit_TRACKER_DB"
    return False, ""


def _record_diag(
    diagnostics: Optional[List[Dict[str, Any]]],
    *,
    level: str,
    code: str,
    message: str,
    source: str = "tracker",
) -> None:
    if diagnostics is not None:
        diagnostics.append(
            {
                "source": source,
                "level": level,
                "code": code,
                "message": redact_secrets(message),
            }
        )


def redact_secrets(text: Any) -> str:
    """Mask known raw credential tokens in log/report strings."""
    s = str(text if text is not None else "")
    for _, pat in SECRET_PATTERNS:
        s = pat.sub("[REDACTED_SECRET]", s)
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", s)


def real_norm(path_str: str) -> str:
    """Resolve NTFS Junctions/symlinks via os.path.realpath and normalize case/slashes."""
    clean = (path_str or "").strip().rstrip("\\/")
    for sep in (" (", " + ", "\\__", "\\*", "\\**"):
        if sep in clean:
            clean = clean.split(sep, 1)[0].rstrip("\\/ ")
    if not clean:
        return ""
    try:
        resolved = os.path.realpath(clean) if os.path.lexists(clean) else os.path.abspath(clean)
    except OSError:
        resolved = os.path.abspath(clean)
    return os.path.normcase(resolved).rstrip("\\/")


def _add_anchor(
    anchors: List[Dict[str, str]],
    seen: set[Tuple[str, str, str]],
    kind: str,
    label: str,
    raw_path: str,
    severity: str = "blocking",
) -> None:
    rn = real_norm(raw_path)
    if not rn:
        return
    key = (severity, kind, rn)
    if key in seen:
        return
    seen.add(key)
    anchors.append(
        {
            "severity": severity,
            "kind": kind,
            "label": label,
            "raw_path": raw_path,
            "real_path": rn,
        }
    )


def _norm_compact_id(item_id: str) -> str:
    return item_id.strip().replace("_", "").replace("-", "").lower()


def _extract_sprint_dir_from_path(root: Path, candidate: Path, sprint_id: str) -> Optional[Path]:
    """Return the sprint directory under root when a directory segment matches sprint_id."""
    sid_low = sprint_id.strip().lower()
    sid_compact = _norm_compact_id(sprint_id)
    if not sid_low:
        return None
    try:
        rel = candidate.relative_to(root)
    except ValueError:
        return None
    parts = rel.parts
    if not parts:
        return None
    dir_count = len(parts) - 1 if "." in parts[-1] else len(parts)
    for idx in range(dir_count):
        seg = parts[idx]
        if sid_low in seg.lower() or (len(sid_compact) >= 6 and sid_compact in _norm_compact_id(seg)):
            return root.joinpath(*parts[: idx + 1])
    return None


def _collect_sprint_db_anchors(
    root: Path, db_path: Path, anchors: List[Dict[str, str]], seen: set[Tuple[str, str, str]]
) -> None:
    if not db_path.is_file():
        return
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    except sqlite3.Error:
        try:
            conn = sqlite3.connect(str(db_path), timeout=2.0)
        except sqlite3.Error:
            return
    try:
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='sprints'")
        if not cur.fetchone():
            return
        cur.execute("PRAGMA table_info(sprints)")
        cols = {row[1] for row in cur.fetchall()}
        path_col = "folder_path" if "folder_path" in cols else ("path" if "path" in cols else None)
        status_col = "status" if "status" in cols else None
        id_col = "sprint_id" if "sprint_id" in cols else ("id" if "id" in cols else None)
        if not path_col:
            return
        st_expr = status_col or "'active'"
        sel = f"{id_col or 'rowid'}, {st_expr}, {path_col}"
        for sid, st, fpath in cur.execute(f"SELECT {sel} FROM sprints"):
            if not fpath:
                continue
            if str(st or "").strip().lower() in CLOSED_SPRINT_STATUSES:
                continue
            p_obj = Path(str(fpath))
            if not p_obj.is_absolute():
                p_obj = root / p_obj
            _add_anchor(anchors, seen, "active_sprint", str(sid), str(p_obj), severity="blocking")
    except sqlite3.Error:
        return
    finally:
        conn.close()


def _collect_tracker_sprint_anchors(
    root: Path,
    anchors: List[Dict[str, str]],
    seen: set[Tuple[str, str, str]],
    diagnostics: Optional[List[Dict[str, Any]]] = None,
    tracker_cli: Optional[Path] = None,
) -> None:
    """Supplement active sprint anchors from optional external tracker CLI with fail-safe degradation."""
    skip, skip_reason = is_temp_or_isolated_workspace(root)
    if skip:
        _record_diag(
            diagnostics,
            level="info",
            code="TRACKER_SKIPPED_ISOLATED_TEST",
            message=f"Skipped external tracker query ({skip_reason}); using sprint_log.db only.",
        )
        return

    cli_path = Path(tracker_cli) if tracker_cli is not None else default_tracker_cli_path()
    if cli_path is None:
        return
    if not cli_path.is_file():
        _record_diag(
            diagnostics,
            level="warning",
            code="TRACKER_CLI_NOT_FOUND",
            message=f"External tracker CLI not found at {cli_path}; degraded to sprint_log.db.",
        )
        return

    env = os.environ.copy()
    env["FOLDER_LEDGER_TRACKER_NO_CREATE_KEY"] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, str(cli_path), "list", "--type", "sprint", "--limit", "200"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=3,
            env=env,
        )
    except subprocess.TimeoutExpired:
        _record_diag(
            diagnostics,
            level="warning",
            code="TRACKER_TIMEOUT",
            message="Tracker CLI list timed out after 3s; degraded to sprint_log.db.",
        )
        return
    except (OSError, subprocess.SubprocessError) as exc:
        _record_diag(
            diagnostics,
            level="warning",
            code="TRACKER_EXEC_ERROR",
            message=f"Tracker CLI execution failed ({exc}); degraded to sprint_log.db.",
        )
        return

    if proc.returncode != 0:
        err_code = f"TRACKER_EXIT_{proc.returncode}"
        err_msg = (proc.stderr or proc.stdout or "").strip()
        for blob in (proc.stderr, proc.stdout):
            if blob and blob.strip():
                try:
                    err_json = json.loads(blob)
                    if isinstance(err_json, dict):
                        err_code = str(err_json.get("error_code") or err_code)
                        err_msg = str(err_json.get("message") or err_msg)
                        break
                except ValueError:
                    pass
        _record_diag(
            diagnostics,
            level="warning",
            code=err_code,
            message=f"Tracker CLI returned error ({err_code}): {err_msg or 'unknown'}; degraded to sprint_log.db.",
        )
        return

    try:
        payload = json.loads(proc.stdout or "")
    except ValueError as exc:
        _record_diag(
            diagnostics,
            level="warning",
            code="TRACKER_INVALID_JSON",
            message=f"Tracker CLI returned invalid JSON ({exc}); degraded to sprint_log.db.",
        )
        return

    if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
        _record_diag(
            diagnostics,
            level="warning",
            code="TRACKER_INVALID_PAYLOAD",
            message="Tracker CLI payload missing 'items' list; degraded to sprint_log.db.",
        )
        return

    for item in payload["items"]:
        if not isinstance(item, dict):
            continue
        sid = str(item.get("id") or "").strip()
        st = str(item.get("status") or "").strip().lower()
        if not sid or st in CLOSED_TRACKER_STATUSES:
            continue
        raw_refs = item.get("path_ref")
        if isinstance(raw_refs, str):
            try:
                refs = json.loads(raw_refs or "[]")
            except ValueError:
                refs = []
        elif isinstance(raw_refs, list):
            refs = raw_refs
        else:
            refs = []
        for entry in refs:
            if not isinstance(entry, dict):
                continue
            raw_p = str(entry.get("path") or "").strip()
            if not raw_p or raw_p.startswith(("http://", "https://")):
                continue
            p_obj = Path(raw_p)
            if not p_obj.is_absolute():
                p_obj = root / p_obj
            _add_anchor(anchors, seen, "active_sprint", sid, str(p_obj), severity="blocking")
            sprint_dir = _extract_sprint_dir_from_path(root, p_obj, sid)
            if sprint_dir is not None:
                _add_anchor(anchors, seen, "active_sprint", sid, str(sprint_dir), severity="blocking")


def _collect_sprint_anchors(
    root: Path,
    db_path: Path,
    anchors: List[Dict[str, str]],
    seen: set[Tuple[str, str, str]],
    diagnostics: Optional[List[Dict[str, Any]]] = None,
    tracker_cli: Optional[Path] = None,
) -> None:
    _collect_sprint_db_anchors(root, db_path, anchors, seen)
    _collect_tracker_sprint_anchors(root, anchors, seen, diagnostics=diagnostics, tracker_cli=tracker_cli)


def _extract_paths_from_json_file(fp: Path) -> List[str]:
    if not fp.is_file():
        return []
    try:
        raw = fp.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    candidates: List[str] = []
    for match in re.findall(r'[A-Za-z]:[/\\][^"\'\r\n,;<>|]+', raw):
        candidates.append(match.strip())
    return candidates


def _collect_windows_runtime_anchors(
    root: Path, anchors: List[Dict[str, str]], seen: set[Tuple[str, str, str]]
) -> None:
    if sys.platform != "win32":
        return
    root_rn = real_norm(str(root))
    home_rn = real_norm(str(Path.home()))

    # 1. Running Win32 processes via PowerShell CIM (read-only, short timeout)
    ps_cmd = (
        "Get-CimInstance Win32_Process | Select-Object Name,ExecutablePath,CommandLine "
        "| ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=6,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            rows = data if isinstance(data, list) else [data]
            for row in rows:
                if not isinstance(row, dict):
                    continue
                name = str(row.get("Name") or "")
                exe = str(row.get("ExecutablePath") or "")
                cmdl = str(row.get("CommandLine") or "")
                for raw_cand in [exe] + re.findall(r'[A-Za-z]:[/\\][^"\'\s]+', cmdl):
                    rn = real_norm(raw_cand)
                    if rn and (rn.startswith(root_rn + "\\") or rn.startswith(home_rn + "\\")):
                        _add_anchor(anchors, seen, "running_process", name, raw_cand, severity="blocking")
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    # 2. Scheduled tasks via PowerShell Get-ScheduledTask (read-only)
    ps_task = (
        "Get-ScheduledTask | ForEach-Object { "
        "$a = ($_.Actions | Select-Object -First 1); "
        "[PSCustomObject]@{Name=$_.TaskName; State=[string]$_.State; Exec=$a.Execute; Args=$a.Arguments} "
        "} | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_task],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=6,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            rows = data if isinstance(data, list) else [data]
            for row in rows:
                if not isinstance(row, dict):
                    continue
                tname = str(row.get("Name") or "")
                state = str(row.get("State") or "").lower()
                sev = "blocking" if state == "ready" or state == "running" else "informational"
                blob = f"{row.get('Exec') or ''} {row.get('Args') or ''}"
                for raw_cand in re.findall(r'[A-Za-z]:[/\\][^"\'\s]+', blob):
                    rn = real_norm(raw_cand)
                    if rn and (rn.startswith(root_rn + "\\") or rn.startswith(home_rn + "\\")):
                        _add_anchor(anchors, seen, f"schtask_{state}", tname, raw_cand, severity=sev)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass


def collect_live_anchors(
    workspace_root: Path,
    db_path: Optional[Path] = None,
    include_os_runtime: bool = True,
    recent_temp_hours: int = 72,
    diagnostics: Optional[List[Dict[str, Any]]] = None,
    tracker_cli: Optional[Path] = None,
) -> List[Dict[str, str]]:
    """Collect active workspace and OS runtime anchors resolved through NTFS Junctions."""
    root = Path(workspace_root).resolve()
    anchors: List[Dict[str, str]] = []
    seen: set[Tuple[str, str, str]] = set()

    for rel in PROTECTED_CORE_RELS:
        p = root / rel
        if p.exists():
            _add_anchor(anchors, seen, "core_protected", rel, str(p), severity="blocking")

    s_db = db_path or (root / "SPRINTS" / "sprint_log.db")
    _collect_sprint_anchors(root, s_db, anchors, seen, diagnostics=diagnostics, tracker_cli=tracker_cli)

    # Config-referenced paths (launch.json, mcp_config.json)
    for cfg in [
        root / ".claude" / "launch.json",
        Path.home() / ".gemini" / "antigravity" / "mcp_config.json",
    ]:
        for cand in _extract_paths_from_json_file(cfg):
            if Path(cand).exists():
                _add_anchor(anchors, seen, "config_ref", cfg.name, cand, severity="blocking")

    # Recent active _TEMP/ top-level dirs
    temp_root = root / "_TEMP"
    if temp_root.is_dir():
        cutoff = time.time() - recent_temp_hours * 3600
        try:
            for child in temp_root.iterdir():
                try:
                    mtime = child.stat(follow_symlinks=False).st_mtime
                except OSError:
                    continue
                if mtime >= cutoff:
                    _add_anchor(
                        anchors,
                        seen,
                        "recent_temp",
                        child.name,
                        str(child),
                        severity="informational",
                    )
        except OSError:
            pass

    if include_os_runtime:
        _collect_windows_runtime_anchors(root, anchors, seen)

    return anchors


def check_path_collisions(
    targets: Iterable[str],
    anchors: List[Dict[str, str]],
) -> Dict[str, List[Dict[str, str]]]:
    """Compare target paths against live anchors using realpath containment rules."""
    blocking: List[Dict[str, str]] = []
    informational: List[Dict[str, str]] = []

    for tgt in targets:
        t_rn = real_norm(str(tgt))
        if not t_rn:
            continue
        for anc in anchors:
            a_rn = anc["real_path"]
            if t_rn == a_rn or t_rn.startswith(a_rn + "\\") or a_rn.startswith(t_rn + "\\"):
                hit = {
                    "target": str(tgt),
                    "target_real": t_rn,
                    "anchor_kind": anc["kind"],
                    "anchor_label": anc["label"],
                    "anchor_real": a_rn,
                    "severity": anc["severity"],
                }
                if anc["severity"] == "blocking":
                    blocking.append(hit)
                else:
                    informational.append(hit)
    return {
        "blocking_collisions": blocking,
        "informational_matches": informational,
    }


def enforce_ssot_zero_reclaim(items: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return violations where KEEP_SSOT items carry non-zero reclaimable bytes."""
    violations: List[Dict[str, Any]] = []
    for it in items:
        verdict = str(it.get("verdict") or "")
        rec = int(it.get("reclaimable_bytes_on_c") or it.get("reclaimable_bytes") or 0)
        if verdict == "KEEP_SSOT" and rec > 0:
            violations.append({"path": it.get("path", ""), "reclaimable_bytes_on_c": rec})
    return violations


def sanitize_ssot_reclaim(items: List[Dict[str, Any]]) -> int:
    """Force reclaimable_bytes_on_c = 0 on KEEP_SSOT items; returns count fixed."""
    fixed = 0
    for it in items:
        if str(it.get("verdict") or "") == "KEEP_SSOT" and int(it.get("reclaimable_bytes_on_c") or 0) != 0:
            it["reclaimable_bytes_on_c"] = 0
            fixed += 1
    return fixed


def _is_valid_riff_wave(wav_path: Path) -> bool:
    try:
        if not wav_path.is_file() or wav_path.stat().st_size <= 44:
            return False
        with wav_path.open("rb") as fh:
            hdr = fh.read(12)
        return len(hdr) == 12 and hdr[:4] == b"RIFF" and hdr[8:12] == b"WAVE"
    except OSError:
        return False


def verify_merged_audio_before_chunk_purge(target_path: Path) -> Dict[str, Any]:
    """Ensure chunks/ folders are never purged unless a valid sibling merged*.wav exists."""
    p = Path(target_path)
    chunk_dirs: List[Path] = []
    if p.name.lower() == "chunks" and p.is_dir():
        chunk_dirs.append(p)
    elif p.is_dir():
        for dp, dns, _ in os.walk(p, followlinks=False):
            dpp = Path(dp)
            dns[:] = [
                d
                for d in dns
                if not (dpp / d).is_symlink()
                and not (hasattr(os.path, "isjunction") and os.path.isjunction(str(dpp / d)))
            ]
            for d in dns:
                if d.lower() == "chunks":
                    chunk_dirs.append(dpp / d)

    if not chunk_dirs:
        return {"checked": False, "safe_to_purge": True, "merged_files": [], "reason": "No chunks/ target."}

    verified_merged: List[str] = []
    missing_for: List[str] = []
    for cdir in chunk_dirs:
        parent = cdir.parent
        candidates = list(parent.glob("merged*.wav")) + list(parent.glob("*merged*.wav"))
        valid = [str(m) for m in candidates if _is_valid_riff_wave(m)]
        if valid:
            verified_merged.extend(valid)
        else:
            missing_for.append(str(cdir))

    if missing_for:
        return {
            "checked": True,
            "safe_to_purge": False,
            "merged_files": verified_merged,
            "missing_merged_for": missing_for,
            "reason": f"Missing valid RIFF/WAVE merged*.wav sibling for chunks/: {', '.join(missing_for)}",
        }
    return {
        "checked": True,
        "safe_to_purge": True,
        "merged_files": verified_merged,
        "missing_merged_for": [],
        "reason": "Verified valid RIFF/WAVE merged*.wav exists before chunks/ cleanup.",
    }
