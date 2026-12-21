#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
forensic_census.py - Read-Only Forensic Disk Census (folder-ledger v1.1.0).

Features:
- Iterative parent_frame non-overlapping directory size aggregation (Junction = 0 B).
- Windows NTFS hardlink (nlink > 1) & Cloud On-Demand placeholder flags (no hydration).
- Fast head+tail SHA-256 duplicate file detection.
- Secret path-only risk scan (`[REDACTED_SECRET]`).
- Standardized output schema compatible with Executive 5-column Excel reporter (`L4..L1`).
"""

from __future__ import annotations

import datetime
import hashlib
import os
import stat
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .anchor_guard import SECRET_PATTERNS, enforce_ssot_zero_reclaim

FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000

SENSITIVE_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    ".env.prod",
    "_netrc",
    ".netrc",
    ".agentos_secrets.json",
    "oauth_creds.json",
    "cookies.sqlite",
    "fb_cookies.json",
}
SENSITIVE_EXTENSIONS = {".pem", ".key", ".p12"}


def _is_reparse_or_junction(p: Path) -> bool:
    if p.is_symlink():
        return True
    if hasattr(os.path, "isjunction"):
        try:
            if os.path.isjunction(str(p)):
                return True
        except OSError:
            return True
    try:
        st = os.lstat(str(p))
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return True
    except OSError:
        return True
    return False


def is_cloud_on_demand(st: os.stat_result) -> bool:
    """Detect OneDrive/iCloud On-Demand placeholders without triggering hydration."""
    attrs = getattr(st, "st_file_attributes", 0)
    mask = (
        FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    )
    return bool(attrs & mask)


def fast_head_tail_sha256(fpath: Path, chunk_size: int = 65536) -> Optional[str]:
    """Hash first and last chunk + size for rapid duplicate clustering."""
    try:
        st = os.lstat(str(fpath))
        if is_cloud_on_demand(st):
            return None
        fsize = st.st_size
        h = hashlib.sha256()
        h.update(fsize.to_bytes(8, "little"))
        with fpath.open("rb") as fh:
            h.update(fh.read(chunk_size))
            if fsize > chunk_size * 2:
                fh.seek(-chunk_size, os.SEEK_END)
                h.update(fh.read(chunk_size))
            elif fsize > chunk_size:
                h.update(fh.read())
        return h.hexdigest()[:16]
    except OSError:
        return None


def _suggest_verdict_and_action(path_obj: Path, size_bytes: int, is_junction: bool) -> Tuple[str, str, int, str]:
    low = path_obj.name.lower()
    full_low = str(path_obj).lower()
    if is_junction:
        return "KEEP_SSOT", "Keep", 0, "NTFS Junction/Symlink (0 B counted); verify target integrity only."
    if low in {".git", ".agents", ".claude", "sprints", "archive"} or "ssot" in low:
        return "KEEP_SSOT", "Keep", 0, "Core system directory."
    if low in {"__pycache__", ".pytest_cache", "node_modules", ".venv", "venv", "dist", "build", ".next"}:
        return "CANDIDATE_DELETE_QUARANTINE", "Quarantine", size_bytes, "Rebuildable artifact (pip/npm/build)."
    if low in {"_temp", "temp", "tmp"} or "\\_temp\\" in full_low:
        return "CANDIDATE_DELETE_QUARANTINE", "Partial Cleanup / Partial Move", size_bytes, "Review contents before 0-Delete quarantine."
    return "KEEP_SSOT", "Keep", 0, "Default keep pending review."


def scan_directory_census(
    target: Path,
    max_depth: int = 3,
    min_large_file_mb: float = 100,
    min_dup_mb: float = 10,
    detect_duplicates: bool = True,
    scan_secrets: bool = True,
) -> Dict[str, Any]:
    """Perform iterative parent-frame census of target without following Junctions or hydrating cloud files."""
    root = Path(target).resolve()
    min_large_bytes = max(1, int(float(min_large_file_mb) * 1024 * 1024))
    min_dup_bytes = max(1, int(float(min_dup_mb) * 1024 * 1024))

    # Track frame metrics iteratively (post-order aggregation)
    dir_stats: Dict[Path, Dict[str, Any]] = {}
    junctions: List[Dict[str, Any]] = []
    hardlink_files: List[Dict[str, Any]] = []
    cloud_files: List[Dict[str, Any]] = []
    large_files: List[Dict[str, Any]] = []
    dup_size_buckets: Dict[int, List[Tuple[Path, str]]] = defaultdict(list)
    secret_alerts: List[Dict[str, str]] = []
    seen_secrets: set[str] = set()
    permission_errors = 0

    def _init_stat(d: Path, depth: int) -> Dict[str, Any]:
        return {
            "path": str(d),
            "depth": depth,
            "size_bytes": 0,
            "file_count": 0,
            "min_mtime": None,
            "max_mtime": None,
            "is_junction": False,
        }

    # Stack entries: (dir_path, depth, visited_children_bool, parent_path)
    stack: List[Tuple[Path, int, bool, Optional[Path]]] = [(root, 0, False, None)]
    dir_stats[root] = _init_stat(root, 0)

    while stack:
        cur, depth, expanded, parent = stack.pop()
        if expanded:
            if parent is not None and parent in dir_stats and cur in dir_stats:
                cs = dir_stats[cur]
                ps = dir_stats[parent]
                ps["size_bytes"] += cs["size_bytes"]
                ps["file_count"] += cs["file_count"]
                if cs["min_mtime"] is not None:
                    ps["min_mtime"] = cs["min_mtime"] if ps["min_mtime"] is None else min(ps["min_mtime"], cs["min_mtime"])
                if cs["max_mtime"] is not None:
                    ps["max_mtime"] = cs["max_mtime"] if ps["max_mtime"] is None else max(ps["max_mtime"], cs["max_mtime"])
            continue

        stack.append((cur, depth, True, parent))
        try:
            with os.scandir(str(cur)) as it:
                entries = list(it)
        except OSError:
            permission_errors += 1
            continue

        for ent in entries:
            ep = Path(ent.path)
            if _is_reparse_or_junction(ep):
                junc_info = {"path": str(ep), "depth": depth + 1, "size_bytes": 0}
                junctions.append(junc_info)
                if depth + 1 <= max_depth:
                    js = _init_stat(ep, depth + 1)
                    js["is_junction"] = True
                    dir_stats[ep] = js
                continue
            try:
                is_dir = ent.is_dir(follow_symlinks=False)
            except OSError:
                permission_errors += 1
                continue

            if is_dir:
                dir_stats[ep] = _init_stat(ep, depth + 1)
                stack.append((ep, depth + 1, False, cur))
            else:
                try:
                    st = ent.stat(follow_symlinks=False)
                except OSError:
                    permission_errors += 1
                    continue
                fsize = int(st.st_size)
                mtime = float(st.st_mtime)
                is_cloud = is_cloud_on_demand(st)

                cs = dir_stats[cur]
                # Cloud On-Demand files have logical st_size but zero local disk footprint
                local_bytes = 0 if is_cloud else fsize
                cs["size_bytes"] += local_bytes
                cs["file_count"] += 1
                cs["min_mtime"] = mtime if cs["min_mtime"] is None else min(cs["min_mtime"], mtime)
                cs["max_mtime"] = mtime if cs["max_mtime"] is None else max(cs["max_mtime"], mtime)

                mtime_str = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")

                if getattr(st, "st_nlink", 1) > 1:
                    hardlink_files.append({"path": str(ep), "size_bytes": fsize, "nlink": st.st_nlink})
                if is_cloud:
                    cloud_files.append({"path": str(ep), "logical_size_bytes": fsize})
                if local_bytes >= min_large_bytes:
                    large_files.append({"path": str(ep), "size_bytes": local_bytes, "size_mb": round(local_bytes / (1024**2), 2), "mtime": mtime_str})
                if detect_duplicates and not is_cloud and fsize >= min_dup_bytes:
                    dup_size_buckets[fsize].append((ep, mtime_str))

                if scan_secrets and not is_cloud:
                    name_low = ep.name.lower()
                    ext_low = ep.suffix.lower()
                    is_sens_name = name_low in SENSITIVE_FILENAMES or ext_low in SENSITIVE_EXTENSIONS or name_low.startswith(".env.")
                    if is_sens_name:
                        seen_secrets.add(str(ep))
                        secret_alerts.append(
                            {
                                "path": str(ep),
                                "risk_type": "Sensitive credential file",
                                "detail": f"Phát hiện tệp nhạy cảm ({ep.name}, {fsize} B) — [REDACTED_SECRET].",
                            }
                        )
                    elif fsize <= 512 * 1024 and ext_low in {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".txt", ".py", ".ts", ".js", ".config"}:
                        try:
                            txt = ep.read_text(encoding="utf-8", errors="ignore")
                        except OSError:
                            txt = ""
                        for pat_name, pat in SECRET_PATTERNS:
                            if pat.search(txt):
                                if str(ep) not in seen_secrets:
                                    seen_secrets.add(str(ep))
                                    secret_alerts.append(
                                        {
                                            "path": str(ep),
                                            "risk_type": f"Plaintext {pat_name}",
                                            "detail": f"Phát hiện chuỗi {pat_name} văn bản thuần ([REDACTED_SECRET]).",
                                        }
                                    )
                                break

    dup_clusters: List[Dict[str, Any]] = []
    if detect_duplicates:
        for fsize, plist in dup_size_buckets.items():
            if len(plist) < 2:
                continue
            by_hash: Dict[str, List[Tuple[Path, str]]] = defaultdict(list)
            for ep, ms in plist:
                fp_hash = fast_head_tail_sha256(ep)
                if fp_hash:
                    by_hash[fp_hash].append((ep, ms))
            for fp_hash, copies in by_hash.items():
                if len(copies) >= 2:
                    dup_clusters.append(
                        {
                            "fingerprint": fp_hash,
                            "size_bytes": fsize,
                            "size_mb": round(fsize / (1024**2), 2),
                            "count": len(copies),
                            "wasted_bytes": fsize * (len(copies) - 1),
                            "wasted_gb": round((fsize * (len(copies) - 1)) / (1024**3), 3),
                            "copies": [{"path": str(c[0]), "mtime": c[1]} for c in copies],
                        }
                    )
        dup_clusters.sort(key=lambda x: -x["wasted_bytes"])

    large_files.sort(key=lambda x: -x["size_bytes"])

    # Build top-level + depth<=max_depth non-overlapping items table (depth == 1 or max_depth leaf focus)
    items: List[Dict[str, Any]] = []
    # Emit direct children of root cleanly so sum of non-overlapping items matches root census
    child_dirs = sorted(
        [d for d, st in dir_stats.items() if st["depth"] == 1],
        key=lambda d: -dir_stats[d]["size_bytes"],
    )
    if not child_dirs:
        child_dirs = [root]

    for d in child_dirs:
        st = dir_stats[d]
        verdict, action, rec_b, note = _suggest_verdict_and_action(d, st["size_bytes"], st["is_junction"])
        o_dt = datetime.datetime.fromtimestamp(st["min_mtime"]).strftime("%Y-%m-%d") if st["min_mtime"] else "N/A"
        n_dt = datetime.datetime.fromtimestamp(st["max_mtime"]).strftime("%Y-%m-%d") if st["max_mtime"] else "N/A"
        has_dup = any(any(cp["path"].startswith(str(d)) for cp in cl["copies"]) for cl in dup_clusters)
        has_sec = any(sa["path"].startswith(str(d)) for sa in secret_alerts)
        if has_sec:
            depth_lvl = "L4 - Đã đọc & kiểm chứng cấp tệp (Spot-check / Zero-Secret)"
        elif has_dup or any(lf["path"].startswith(str(d)) for lf in large_files):
            depth_lvl = "L3 - Đã đối chiếu cấp tệp (Hash/Top-file >= threshold)"
        else:
            depth_lvl = "L2 - Đã kiểm tra cấu trúc thư mục con & metadata"
        items.append(
            {
                "path": str(d),
                "size_bytes": st["size_bytes"],
                "reclaimable_bytes_on_c": rec_b,
                "file_count": st["file_count"],
                "oldest_date": o_dt,
                "newest_date": n_dt,
                "is_junction": st["is_junction"],
                "verdict": verdict,
                "action": action,
                "depth_level": depth_lvl,
                "content": f"Thư mục con cấp 1 ({st['file_count']:,} tệp, {o_dt}..{n_dt})",
                "notes": note,
            }
        )

    assert not enforce_ssot_zero_reclaim(items)
    root_st = dir_stats[root]
    return {
        "target": str(root),
        "scanned_bytes": root_st["size_bytes"],
        "file_count": root_st["file_count"],
        "junction_count": len(junctions),
        "junctions": junctions,
        "hardlink_illusion_count": len(hardlink_files),
        "hardlink_illusion_files": hardlink_files[:50],
        "cloud_on_demand_count": len(cloud_files),
        "cloud_on_demand_files": cloud_files[:50],
        "large_files": large_files[:100],
        "duplicate_clusters": dup_clusters[:100],
        "secret_alerts": secret_alerts,
        "permission_errors": permission_errors,
        "items": items,
    }
