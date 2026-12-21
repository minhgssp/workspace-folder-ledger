#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""workspace_hygiene.py - Consolidated Layer 1 WorkspaceScanner, IndexGenerator & QuarantineManager (0-Delete)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import sys
import time
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

DEFAULT_WORKSPACE_RULES: Dict[str, Any] = {
    "schema_version": "1.0.0",
    "ssot_domain_prefixes": ["docs", "src", "projects", "notes", "packages", "services"],
    "operational_prefixes": ["sprints", "archive", "_temp", "temp", "raw", "plans", "scratch"],
    "stray_skip_dirs": [
        ".git",
        ".agents",
        ".claude",
        ".pytest_cache",
        ".ruff_cache",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "SPRINTS",
        "Archive",
        "_ARCHIVE",
        "_TEMP",
    ],
    "stray_whitelisted_rel": [],
    "memory_walk_roots": ["docs", "projects"],
    "extra_ssot_index_paths": [],
}


def load_workspace_rules(workspace_root: Optional[Path] = None) -> Dict[str, Any]:
    """Load default workspace rules merged with optional <workspace>/.folder-ledger.json or FOLDER_LEDGER_RULES."""
    rules: Dict[str, Any] = {k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULT_WORKSPACE_RULES.items()}
    candidates: List[Path] = [
        Path(__file__).resolve().parents[2] / "config" / "workspace_rules.json",
    ]
    env_rules = (os.environ.get("FOLDER_LEDGER_RULES") or "").strip()
    if env_rules:
        candidates.append(Path(env_rules).expanduser())
    if workspace_root is not None:
        candidates.append(Path(workspace_root).resolve() / ".folder-ledger.json")
    for cfg in candidates:
        if not cfg.is_file():
            continue
        try:
            loaded = json.loads(cfg.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(loaded, dict):
            for k, v in loaded.items():
                if k in rules and isinstance(v, list):
                    rules[k] = [str(x) for x in v]
                else:
                    rules[k] = v
    return rules


class FileCategory(str, Enum):
    CONTROL_PLANE = "CONTROL_PLANE"
    SSOT_DOMAIN = "SSOT_DOMAIN"
    OPERATIONAL = "OPERATIONAL"
    CRUFT = "CRUFT"
    UNKNOWN = "UNKNOWN"


class FileRecord:
    def __init__(self, path: Path, category: FileCategory, size_bytes: int, is_dir: bool = False, ext: str = ""):
        self.path = path
        self.category = category
        self.size_bytes = size_bytes
        self.is_dir = is_dir
        self.ext = ext.lower()

    def to_dict(self) -> dict:
        return {
            "path": str(self.path).replace("\\", "/"),
            "category": self.category.value,
            "size_bytes": self.size_bytes,
            "is_dir": self.is_dir,
            "ext": self.ext,
        }


class WorkspaceScanner:
    DEFAULT_PRUNE_DIRS = {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".idea",
        ".vscode",
        ".trae",
        ".continue",
        ".pytest_cache",
    }

    # Charter v5.0: Root maintains only Index.md (+ hidden sync/env/git config dotfiles)
    ROOT_CONTROL_FILES = {
        "index.md",
        ".env",
        ".gitignore",
        ".stignore",
        ".xerjignore",
    }

    LEGACY_ROOT_CONTROL_FILES = {
        "todo.md",
        "onboarding.md",
        "changelog.md",
        "00_agent_index.md",
        "03_workflow_index.md",
    }

    SSOT_DOMAIN_PREFIXES = [
        "docs",
        "src",
        "projects",
        "notes",
        "packages",
        "services",
    ]

    OPERATIONAL_PREFIXES = [
        "sprints",
        "archive",
        "_temp",
        "temp",
        "raw",
        "plans",
        "scratch",
    ]

    CRUFT_EXTENSIONS = {
        ".zip",
        ".tar",
        ".gz",
        ".tmp",
        ".bak",
        ".log",
        ".cache",
    }

    def __init__(self, root_dir: Path, prune_dirs: Optional[Set[str]] = None):
        self.root_dir = Path(root_dir).resolve()
        self.prune_dirs = set(prune_dirs) if prune_dirs else set(self.DEFAULT_PRUNE_DIRS)
        rules = load_workspace_rules(self.root_dir)
        self.ssot_domain_prefixes = [p.lower() for p in rules.get("ssot_domain_prefixes", self.SSOT_DOMAIN_PREFIXES)]
        self.operational_prefixes = [p.lower() for p in rules.get("operational_prefixes", self.OPERATIONAL_PREFIXES)]

    def classify_path(self, path: Path) -> FileCategory:
        try:
            rel = path.relative_to(self.root_dir)
        except ValueError:
            return FileCategory.UNKNOWN

        parts = rel.parts
        if not parts:
            return FileCategory.CONTROL_PLANE

        first_part_lower = parts[0].lower()

        # 1. Root-level items
        if len(parts) == 1:
            if first_part_lower in self.ROOT_CONTROL_FILES:
                return FileCategory.CONTROL_PLANE
            if path.suffix.lower() in self.CRUFT_EXTENSIONS or first_part_lower == ".pytest_cache":
                return FileCategory.CRUFT
            if first_part_lower in (".agents", ".claude"):
                return FileCategory.CONTROL_PLANE

        # 2. Control plane (.agents, .claude)
        if first_part_lower in (".agents", ".claude"):
            return FileCategory.CONTROL_PLANE

        # 3. SSOT Domains
        if first_part_lower in self.ssot_domain_prefixes or re.match(r"^\d{2}_", first_part_lower):
            if path.suffix.lower() in self.CRUFT_EXTENSIONS:
                return FileCategory.CRUFT
            return FileCategory.SSOT_DOMAIN

        # 4. Operational plane
        for prefix in self.operational_prefixes:
            if first_part_lower == prefix:
                return FileCategory.OPERATIONAL

        # 5. Root cruft or unknown
        if path.suffix.lower() in self.CRUFT_EXTENSIONS:
            return FileCategory.CRUFT

        return FileCategory.UNKNOWN

    def scan(self, max_depth: int = 10, include_dirs: bool = False) -> List[FileRecord]:
        records: List[FileRecord] = []
        stack: List[Tuple[Path, int]] = [(self.root_dir, 0)]

        while stack:
            current_dir, depth = stack.pop()
            if depth > max_depth:
                continue

            try:
                with os.scandir(current_dir) as it:
                    for entry in it:
                        if entry.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(entry.path)):
                            continue
                        name_lower = entry.name.lower()
                        entry_path = Path(entry.path)

                        # Check pruning
                        if entry.is_dir(follow_symlinks=False):
                            if name_lower in self.prune_dirs:
                                continue
                            if include_dirs:
                                category = self.classify_path(entry_path)
                                records.append(FileRecord(entry_path, category, 0, is_dir=True))
                            stack.append((entry_path, depth + 1))
                        else:
                            try:
                                stat = entry.stat(follow_symlinks=False)
                                size = stat.st_size
                            except Exception:
                                size = 0
                            category = self.classify_path(entry_path)
                            records.append(FileRecord(entry_path, category, size, is_dir=False, ext=entry_path.suffix))
            except PermissionError:
                continue
            except FileNotFoundError:
                continue

        return records

    def scan_markdown_files(self, max_depth: int = 10, skip_quarantine: bool = False) -> List[Path]:
        """Fast path-only scan for .md files without stat'ing non-Markdown files."""
        md_files: List[Path] = []
        quarantine_norm = os.path.normcase(os.path.abspath(str(self.root_dir / "Archive" / "Quarantine")))
        stack: List[Tuple[Path, int]] = [(self.root_dir, 0)]

        while stack:
            current_dir, depth = stack.pop()
            if depth > max_depth:
                continue
            try:
                with os.scandir(current_dir) as it:
                    for entry in it:
                        if entry.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(entry.path)):
                            continue
                        name_lower = entry.name.lower()
                        if entry.is_dir(follow_symlinks=False):
                            if name_lower in self.prune_dirs:
                                continue
                            if skip_quarantine:
                                entry_norm = os.path.normcase(os.path.abspath(entry.path))
                                if entry_norm == quarantine_norm:
                                    continue
                            stack.append((Path(entry.path), depth + 1))
                        elif name_lower.endswith(".md"):
                            md_files.append(Path(entry.path))
            except (PermissionError, FileNotFoundError, OSError):
                continue

        return md_files

    def get_summary(self, records: List[FileRecord]) -> dict:
        total_files = 0
        total_size = 0
        category_counts: Dict[str, int] = {c.value: 0 for c in FileCategory}
        category_sizes: Dict[str, int] = {c.value: 0 for c in FileCategory}
        cruft_files: List[str] = []

        for r in records:
            if not r.is_dir:
                total_files += 1
                total_size += r.size_bytes
                category_counts[r.category.value] += 1
                category_sizes[r.category.value] += r.size_bytes
                if r.category == FileCategory.CRUFT:
                    cruft_files.append(str(r.path).replace("\\", "/"))

        return {
            "total_files": total_files,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
            "category_counts": category_counts,
            "category_sizes_mb": {k: round(v / (1024 * 1024), 2) for k, v in category_sizes.items()},
            "cruft_files": cruft_files,
        }


class IndexGenerator:
    DEFAULT_PRUNE = {".git", "node_modules", "__pycache__", ".pytest_cache", ".venv", "venv"}

    def __init__(self, root_dir: Path, prune_dirs: Optional[Set[str]] = None):
        self.root_dir = Path(root_dir).resolve()
        self.prune_dirs = set(prune_dirs) if prune_dirs else set(self.DEFAULT_PRUNE)

    def build_breadcrumb(self, target_dir: Path) -> str:
        """
        Xây dựng chuỗi breadcrumb liên kết ngược từ target_dir về root_dir.
        """
        try:
            rel = target_dir.resolve().relative_to(self.root_dir)
            parts = rel.parts
        except ValueError:
            return f"🏠 [Root Index](file:///{self.root_dir.as_posix()}/Index.md)"

        crumbs = [f"🏠 [Root Index](file:///{self.root_dir.as_posix()}/Index.md)"]
        accum = self.root_dir

        for part in parts:
            accum = accum / part
            idx_file = accum / "INDEX.md"
            if not idx_file.exists():
                idx_file = accum / "Index.md"

            if idx_file.exists() and accum != target_dir:
                crumbs.append(f"📁 [{part}](file:///{idx_file.as_posix()})")
            elif accum != target_dir:
                crumbs.append(f"📁 [{part}](file:///{accum.as_posix()})")

        crumbs.append(f"📂 [{target_dir.name}]")
        return " ➔ ".join(crumbs)

    def generate_index(
        self,
        target_dir: Path,
        title: Optional[str] = None,
        summary: Optional[str] = None,
        tags: Optional[List[str]] = None,
        filename: str = "INDEX.md",
        owner: str = "@maintainer",
        tier: str = "L2-domain",
        review_due: Optional[str] = None,
        coordinate_system: Optional[str] = None,
    ) -> Path:
        target = Path(target_dir).resolve()
        target.mkdir(parents=True, exist_ok=True)
        out_file = target / filename

        dir_title = title or f"Index: {target.name}"
        dir_summary = summary or f"Navigation index for assets, documents, and workflows under {target.name}."
        dir_tags = tags or ["index", target.name.lower(), "workspace"]

        breadcrumb_str = self.build_breadcrumb(target)
        date_str = time.strftime("%Y-%m-%d")
        due_str = review_due or (datetime.now() + timedelta(days=90)).strftime("%Y-%m-%d")
        coord_desc = coordinate_system or (
            f"Organized by functional area under `{target.name}/`: "
            "production assets live in standard subdirectories; temporary files go in `_TEMP/` (TTL 7-14 days); "
            "long-term frozen assets move to `Archive/`."
        )

        # Scan immediate children
        subdirs: List[Path] = []
        files: List[Path] = []

        with os.scandir(target) as it:
            for entry in it:
                if entry.name.lower() in self.prune_dirs:
                    continue
                if entry.name.lower() in ("index.md", "index.html", ".git"):
                    continue

                p = Path(entry.path)
                if entry.is_dir(follow_symlinks=False):
                    subdirs.append(p)
                else:
                    files.append(p)

        subdirs.sort(key=lambda x: x.name.lower())
        files.sort(key=lambda x: x.name.lower())

        lines = [
            "---",
            f"id: DOC-{target.name.upper()}-INDEX",
            f'title: "{dir_title}"',
            f'domain: "{target.parent.name if target != self.root_dir else "Root"}"',
            f'sub_domain: "{target.name}"',
            'type: "index"',
            'status: "active"',
            f'owner: "{owner}"',
            f'review_due: "{due_str}"',
            f'tier: "{tier}"',
            f'created_at: "{date_str}"',
            f'updated_at: "{date_str}"',
            f"tags: [{', '.join(dir_tags)}]",
            f'summary: "{dir_summary}"',
            "---",
            "",
            f"# 🧭 {dir_title.upper()}",
            "",
            f"> **Điều hướng Cấp trên:** {breadcrumb_str}  ",
            f"> **Vị trí Thư mục:** [`{target.name}/`](file:///{target.as_posix()}/)  ",
            f"> **Cập nhật lần cuối:** {date_str}  ",
            "",
        ]

        toc_items = ["- [Coordinate System](#coordinate-system)"]
        if subdirs:
            toc_items.append("- [1. Subdirectories](#1-subdirectories)")
        if files:
            sec_num = 2 if subdirs else 1
            toc_items.append(f"- [{sec_num}. Files](#{sec_num}-files)")
        if toc_items:
            lines.extend(["## Table of Contents", *toc_items, ""])

        lines.extend([
            "---",
            "",
            "## Coordinate System",
            "",
            f"- **Hierarchy rule:** {coord_desc}",
            "",
            "---",
            "",
        ])

        if subdirs:
            lines.extend([
                "## 1. Subdirectories",
                "",
                "| # | Directory | Role | Path |",
                "| :---: | :--- | :--- | :--- |",
            ])
            for idx, d in enumerate(subdirs, start=1):
                idx_sub = d / "INDEX.md"
                if not idx_sub.exists():
                    idx_sub = d / "Index.md"
                link_path = idx_sub.as_posix() if idx_sub.exists() else d.as_posix()
                lines.append(f"| {idx} | **{d.name}** | Functional subdirectory | [{d.name}/](file:///{link_path}) |")
            lines.extend(["", "---", ""])

        if files:
            sec_num = 2 if subdirs else 1
            lines.extend([
                f"## {sec_num}. Files",
                "",
                "| # | File | Format | Direct Link |",
                "| :---: | :--- | :---: | :--- |",
            ])
            for idx, f in enumerate(files, start=1):
                ext = f.suffix.upper() or "FILE"
                lines.append(f"| {idx} | **{f.name}** | `{ext}` | [{f.name}](file:///{f.as_posix()}) |")
            lines.extend(["", "---", ""])

        out_file.write_text("\n".join(lines), encoding="utf-8")
        return out_file


_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _is_reparse_or_link(path: Path) -> bool:
    """Trả về True nếu path là symlink, Windows NTFS junction hoặc reparse point (kể cả khi đứt đích)."""
    raw = str(path)
    try:
        if path.is_symlink():
            return True
    except OSError:
        pass
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if is_junc(raw):
                return True
        except OSError:
            pass
    try:
        st = os.lstat(raw)
        if stat.S_ISLNK(st.st_mode):
            return True
        if sys.platform == "win32" and (getattr(st, "st_file_attributes", 0) & 0x400):
            return True
    except OSError:
        return False
    return False


def _lexical_abs(raw_val: str, base_dir: Optional[Path] = None) -> Path:
    """Chuẩn hóa đường dẫn tuyệt đối thuần từ vựng (KHÔNG theo liên kết hệ điều hành)."""
    s = str(raw_val).strip()
    if os.path.isabs(s):
        return Path(os.path.abspath(os.path.normpath(s)))
    if base_dir is not None:
        base_abs = os.path.abspath(os.path.normpath(str(base_dir)))
        return Path(os.path.abspath(os.path.join(base_abs, s)))
    return Path(os.path.abspath(os.path.normpath(s)))


def _is_within(child: Path, parent: Path) -> bool:
    """Kiểm tra child nằm trong parent theo đường dẫn từ vựng."""
    c = os.path.normcase(os.path.abspath(os.path.normpath(str(child))))
    p = os.path.normcase(os.path.abspath(os.path.normpath(str(parent))))
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:
        return False


def _is_valid_sha256_hex(val: str) -> bool:
    s = str(val or "").strip()
    return len(s) == 64 and all(ch in _HEX_CHARS for ch in s)


def _unlink_reparse_stub(path: Path) -> None:
    """Gỡ liên kết / junction mà tuyệt đối không chạm vào thư mục hoặc tệp đích."""
    raw = str(path)
    try:
        if path.is_symlink():
            try:
                os.unlink(raw)
                return
            except OSError:
                pass
        os.rmdir(raw)
    except OSError:
        os.unlink(raw)


class QuarantineRecord:
    def __init__(
        self,
        original_path: Path,
        quarantine_path: Path,
        sha256: str = "",
        size_bytes: int = 0,
        reason: str = "",
        kind: str = "file",
        files_checksums: Optional[List[Dict[str, Any]]] = None,
    ):
        self.original_path = Path(original_path)
        self.quarantine_path = Path(quarantine_path)
        self.sha256 = sha256 or ""
        self.size_bytes = int(size_bytes or 0)
        self.reason = reason or ""
        self.kind = kind or "file"
        self.files_checksums = files_checksums

    def to_dict(self) -> dict:
        data = {
            "original_path": str(self.original_path).replace("\\", "/"),
            "quarantine_path": str(self.quarantine_path).replace("\\", "/"),
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "reason": self.reason,
            "kind": self.kind,
        }
        if self.files_checksums is not None:
            data["files_checksums"] = self.files_checksums
        return data

    @classmethod
    def _resolve_field_path(cls, raw_val: str, base_dir: Optional[Path]) -> Path:
        return _lexical_abs(str(raw_val), base_dir)

    @classmethod
    def from_dict(
        cls,
        d: Any,
        quarantine_dir: Optional[Path] = None,
        workspace_root: Optional[Path] = None,
    ) -> Optional["QuarantineRecord"]:
        if not isinstance(d, dict):
            return None

        orig_raw = (
            d.get("original_path")
            or d.get("original")
            or d.get("original_dir")
            or d.get("from")
            or d.get("rel")
            or d.get("original_rel")
            or (d.get("name") if (d.get("quarantined_to") or d.get("target")) else None)
        )
        q_raw = (
            d.get("quarantine_path")
            or d.get("quarantined_path")
            or d.get("quarantine_dir")
            or d.get("quarantined")
            or d.get("quarantine")
            or d.get("to")
            or d.get("quarantined_to")
        )

        if orig_raw and not q_raw and quarantine_dir is not None:
            cand_rel = _lexical_abs(str(orig_raw), quarantine_dir)
            cand_name = _lexical_abs(Path(str(orig_raw)).name, quarantine_dir)
            q_raw = str(cand_rel if cand_rel.exists() else cand_name)

        if not orig_raw or not q_raw:
            return None

        orig_path = cls._resolve_field_path(str(orig_raw), workspace_root or quarantine_dir)
        q_path = cls._resolve_field_path(str(q_raw), quarantine_dir or workspace_root)

        has_junction_target = ("target" in d) and not d.get("original_path")
        raw_kind = str(d.get("kind") or "").strip().lower()
        if has_junction_target or raw_kind == "junction" or _is_reparse_or_link(q_path):
            kind = "junction"
        elif raw_kind in ("dir", "directory"):
            kind = "dir"
        elif raw_kind:
            kind = raw_kind
        else:
            kind = "dir" if q_path.exists() and q_path.is_dir() else "file"

        sha = str(d.get("sha256") or d.get("sha256_or_tree_hash") or "")
        size_val = d.get("size_bytes") if d.get("size_bytes") is not None else d.get("bytes", 0)
        try:
            size_bytes = int(size_val or 0)
        except (TypeError, ValueError):
            size_bytes = 0
        checksums = d.get("files_checksums") if isinstance(d.get("files_checksums"), list) else None

        return cls(
            original_path=orig_path,
            quarantine_path=q_path,
            sha256=sha,
            size_bytes=size_bytes,
            reason=str(d.get("reason", "")),
            kind=kind,
            files_checksums=checksums,
        )


class QuarantineManifest:
    CONTAINER_KEYS = (
        "files",
        "items",
        "records",
        "entries",
        "directories",
        "moved_sprints",
        "moved_projects",
        "moved_side_scratch",
    )

    def __init__(self, timestamp: str, quarantine_dir: Path, records: List[QuarantineRecord]):
        self.timestamp = timestamp
        self.quarantine_dir = Path(quarantine_dir)
        self.records = records

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "quarantine_dir": str(self.quarantine_dir).replace("\\", "/"),
            "total_files": len(self.records),
            "files": [r.to_dict() for r in self.records],
        }

    def save(self, target_path: Optional[Path] = None):
        out_file = target_path or (self.quarantine_dir / "manifest.json")
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")

    @staticmethod
    def _infer_workspace_root(manifest_path: Path) -> Path:
        for parent in manifest_path.parents:
            if (parent / "Archive").is_dir() and ((parent / "Index.md").exists() or (parent / ".agents").exists()):
                return parent
        if (
            manifest_path.parent.parent.name.lower() == "quarantine"
            and manifest_path.parent.parent.parent.name.lower() == "archive"
        ):
            return manifest_path.parent.parent.parent.parent
        return manifest_path.parent

    @classmethod
    def load(cls, manifest_path: Path, workspace_root: Optional[Path] = None) -> "QuarantineManifest":
        mp = _lexical_abs(str(manifest_path))
        data = json.loads(mp.read_text(encoding="utf-8"))
        qdir_raw = str(data.get("quarantine_dir") or "").strip()
        quarantine_dir = _lexical_abs(qdir_raw, mp.parent) if qdir_raw else _lexical_abs(str(mp.parent))
        ws_root = _lexical_abs(str(workspace_root)) if workspace_root else cls._infer_workspace_root(mp)

        records: List[QuarantineRecord] = []
        seen_pairs = set()
        for key in cls.CONTAINER_KEYS:
            container = data.get(key)
            if not isinstance(container, list):
                continue
            for entry in container:
                rec = QuarantineRecord.from_dict(
                    entry,
                    quarantine_dir=quarantine_dir,
                    workspace_root=ws_root,
                )
                if rec is None:
                    continue
                pair = (str(rec.original_path), str(rec.quarantine_path))
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    records.append(rec)

        ts = str(data.get("timestamp") or data.get("created_at") or data.get("created_at_utc") or data.get("quarantined_at") or "")
        return cls(
            timestamp=ts,
            quarantine_dir=quarantine_dir,
            records=records,
        )


class QuarantineManager:
    def __init__(self, root_dir: Path, quarantine_base: Optional[Path] = None):
        self.root_dir = _lexical_abs(str(root_dir))
        self.quarantine_base = (
            _lexical_abs(str(quarantine_base), self.root_dir)
            if quarantine_base
            else (self.root_dir / "Archive" / "Quarantine")
        )

    @staticmethod
    def _iter_regular_files_lexical(dir_path: Path) -> List[Path]:
        files: List[Path] = []
        for dp, dns, fns in os.walk(str(dir_path), followlinks=False):
            dp_path = Path(dp)
            dns[:] = sorted(d for d in dns if not _is_reparse_or_link(dp_path / d))
            for fn in sorted(fns):
                fp = dp_path / fn
                if not _is_reparse_or_link(fp) and fp.is_file():
                    files.append(fp)
        files.sort(key=lambda x: x.relative_to(dir_path).as_posix())
        return files

    @classmethod
    def compute_sha256(cls, file_path: Path) -> str:
        hasher = hashlib.sha256()
        if _is_reparse_or_link(file_path):
            try:
                target = os.readlink(str(file_path))
            except OSError:
                target = ""
            hasher.update(f"link:{target}".encode("utf-8"))
            return hasher.hexdigest()

        if file_path.is_dir():
            for child in cls._iter_regular_files_lexical(file_path):
                rel = child.relative_to(file_path).as_posix()
                ch = hashlib.sha256()
                with open(child, "rb") as cf:
                    for chunk in iter(lambda: cf.read(65536), b""):
                        ch.update(chunk)
                hasher.update(f"{rel}:{ch.hexdigest()}\n".encode("utf-8"))
            return hasher.hexdigest()

        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                hasher.update(chunk)
        return hasher.hexdigest()

    def _unique_quarantine_dir(self, batch_name: Optional[str] = None) -> Tuple[str, Path]:
        base_ts = time.strftime("%Y%m%d_%H%M%S")
        if batch_name:
            safe_name = "".join(ch if (ch.isalnum() or ch in ("-", "_", ".")) else "_" for ch in str(batch_name)).strip("._")
            if safe_name:
                cand = self.quarantine_base / safe_name
                if not cand.exists():
                    return base_ts, cand
                idx = 1
                while True:
                    cand = self.quarantine_base / f"{safe_name}_{idx:02d}"
                    if not cand.exists():
                        return base_ts, cand
                    idx += 1

        cand = self.quarantine_base / base_ts
        if not cand.exists():
            return base_ts, cand
        idx = 1
        while True:
            ts = f"{base_ts}_{idx:02d}"
            cand = self.quarantine_base / ts
            if not cand.exists():
                return ts, cand
            idx += 1

    def quarantine_files(
        self,
        items: List[Tuple[Path, str]],
        batch_name: Optional[str] = None,
    ) -> QuarantineManifest:
        """Di chuyển tệp/thư mục thường hoặc gỡ an toàn liên kết/junction vào vùng cách ly có cấu trúc."""
        timestamp_str, target_quarantine_dir = self._unique_quarantine_dir(batch_name=batch_name)
        target_quarantine_dir.mkdir(parents=True, exist_ok=True)

        records: List[QuarantineRecord] = []
        manifest = QuarantineManifest(
            timestamp=timestamp_str,
            quarantine_dir=target_quarantine_dir,
            records=records,
        )

        for file_path, reason in items:
            f = _lexical_abs(str(file_path), self.root_dir)
            is_link = _is_reparse_or_link(f)

            if not is_link and not f.exists():
                raise FileNotFoundError(f"Cannot quarantine missing path: {f}")

            try:
                rel = f.relative_to(self.root_dir)
                dest = target_quarantine_dir / rel
            except ValueError:
                dest = target_quarantine_dir / f.name

            if is_link:
                try:
                    link_target = os.readlink(str(f))
                except OSError:
                    link_target = ""
                stub_dest = Path(f"{dest}.junction_stub.json")
                stub_dest.parent.mkdir(parents=True, exist_ok=True)
                stub_payload = {
                    "kind": "junction",
                    "original_path": str(f).replace("\\", "/"),
                    "link_target": link_target,
                    "reason": reason,
                }
                stub_bytes = json.dumps(stub_payload, indent=2, ensure_ascii=False).encode("utf-8")
                stub_dest.write_bytes(stub_bytes)
                stub_sha = self.compute_sha256(stub_dest)
                _unlink_reparse_stub(f)
                records.append(
                    QuarantineRecord(
                        original_path=f,
                        quarantine_path=stub_dest,
                        sha256=stub_sha,
                        size_bytes=len(stub_bytes),
                        reason=f"{reason} [link_target={link_target}]".strip(),
                        kind="junction",
                    )
                )
                manifest.save()
                continue

            is_dir = f.is_dir()
            sha256 = self.compute_sha256(f)
            checksums: Optional[List[Dict[str, Any]]] = None
            if is_dir:
                child_files = self._iter_regular_files_lexical(f)
                size = sum(p.stat().st_size for p in child_files)
                checksums = [
                    {
                        "relpath": p.relative_to(f).as_posix(),
                        "size_bytes": p.stat().st_size,
                        "sha256": self.compute_sha256(p),
                    }
                    for p in child_files
                ]
            else:
                size = f.stat().st_size

            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(f), str(dest))

            dest_sha256 = self.compute_sha256(dest)
            if dest_sha256 != sha256:
                raise IOError(f"Integrity check failed during quarantine: {f} -> {dest}")

            records.append(
                QuarantineRecord(
                    original_path=f,
                    quarantine_path=dest,
                    sha256=sha256,
                    size_bytes=size,
                    reason=reason,
                    kind="dir" if is_dir else "file",
                    files_checksums=checksums,
                )
            )
            manifest.save()

        manifest.save()
        return manifest

    def _verify_record_integrity(self, record: QuarantineRecord) -> Optional[str]:
        q_file = record.quarantine_path
        if record.files_checksums:
            for item in record.files_checksums:
                relp = item.get("relpath") or item.get("path")
                exp_sha = str(item.get("sha256") or "").strip()
                if not relp:
                    continue
                child = _lexical_abs(str(relp), q_file) if q_file.is_dir() else q_file
                if not _is_within(child, q_file):
                    return f"Unsafe child path outside quarantine record: {child}"
                if _is_reparse_or_link(child):
                    return f"Refusing reparse/symlink inside quarantined payload: {child}"
                if not child.exists():
                    return f"Missing quarantined item child: {child}"
                if exp_sha:
                    if not _is_valid_sha256_hex(exp_sha):
                        return f"Legacy or non-SHA256 child hash (fail-closed): {exp_sha}"
                    got = self.compute_sha256(child)
                    if got != exp_sha:
                        return f"Hash mismatch in item {child} (expected {exp_sha}, got {got})"
            if not record.sha256:
                return None

        if record.sha256:
            if not _is_valid_sha256_hex(record.sha256):
                return f"Unsupported or legacy non-SHA256 checksum (fail-closed): {record.sha256}"
            current_sha = self.compute_sha256(q_file)
            if current_sha != record.sha256:
                return f"Hash mismatch on quarantined item: {q_file} (expected {record.sha256}, got {current_sha})"
        return None

    def rollback(self, manifest_path: Path, dry_run: bool = False) -> Tuple[int, List[str]]:
        """
        Khôi phục nguyên tử hai pha: kiểm tra toàn bộ danh sách đạt 100% trước khi di dời 1 byte nào.
        Chặn tuyệt đối junction/symlink, đường dẫn thoát ngoài vùng cách ly, manifest rỗng và mã hash cũ.
        """
        manifest = QuarantineManifest.load(manifest_path, workspace_root=self.root_dir)
        if not manifest.records:
            return 0, ["Empty or unparseable quarantine manifest (refusing rollback)"]

        errors: List[str] = []
        valid_plan: List[QuarantineRecord] = []
        seen_origs: set[str] = set()
        dir_orig_roots: List[Path] = []

        for record in manifest.records:
            q_file = record.quarantine_path
            orig_file = record.original_path

            # Bỏ qua mục con đã nằm trọn trong một thư mục cha được khôi phục nguyên khối
            if any(_is_within(orig_file, d_root) and orig_file != d_root for d_root in dir_orig_roots):
                continue

            if record.kind == "junction" or _is_reparse_or_link(q_file) or _is_reparse_or_link(orig_file):
                errors.append(f"Refusing junction/symlink rollback for safety: {orig_file}")
                continue

            if not (_is_within(q_file, manifest.quarantine_dir) or _is_within(q_file, self.quarantine_base)):
                errors.append(f"Refusing rollback source outside quarantine base: {q_file}")
                continue

            if not _is_within(orig_file, self.root_dir):
                errors.append(f"Refusing rollback destination outside workspace root: {orig_file}")
                continue

            if not q_file.exists():
                errors.append(f"Quarantined file missing: {q_file}")
                continue

            integrity_err = self._verify_record_integrity(record)
            if integrity_err:
                errors.append(integrity_err)
                continue

            if orig_file.exists():
                errors.append(f"Destination already exists (refusing overwrite): {orig_file}")
                continue

            orig_key = os.path.normcase(str(orig_file))
            if orig_key in seen_origs:
                errors.append(f"Duplicate destination in rollback batch: {orig_file}")
                continue
            seen_origs.add(orig_key)

            if record.kind == "dir" or q_file.is_dir():
                dir_orig_roots.append(orig_file)
            valid_plan.append(record)

        if errors:
            return 0, errors

        if dry_run:
            return len(valid_plan), []

        restored_count = 0
        for record in valid_plan:
            record.original_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(record.quarantine_path), str(record.original_path))
            restored_count += 1

        return restored_count, []


_FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
_INDEX_CHECKBOX_RE = re.compile(r"(?m)(?:^\s*(?:[-*]|\d+\.)\s*\[[ xX]\]|\[\s\]|\[[xX]\](?!\())")
_INDEX_STATIC_SIZE_RE = re.compile(r"\b\d+(?:[.,]\d+)?\s*(?:MB|GB|MiB|GiB|TB)\b")
_MEMORY_SOP_HEADING_RE = re.compile(r"(?im)^#{1,4}\s+.*\b(?:SOP|mục\s+lục\s+sop)\b")
_MEMORY_STEP_123_RE = re.compile(r"(?is)\b(?:bước|step)\s*1\b.*\b(?:bước|step)\s*2\b.*\b(?:bước|step)\s*3\b")
_README_RULE_HEADING_RE = re.compile(
    r"(?im)^#{1,4}\s+.*(?:luật\s+cấm|quy\s+tắc\s+bắt\s+buộc|bất\s+biến\s+tầng\s+0|system\s+rules?|mandatory\s+rules?)"
)
_README_RULE_KEYWORD_RE = re.compile(r"(?i)\b(?:0-delete|zero-secret|spec-before-code)\b")
_README_RULE_DIRECTIVE_RE = re.compile(
    r"(?i)(?:\bcấm\b|\bnghiêm\s+cấm\b|\btuyệt\s+đối\b|\bbắt\s+buộc\b|\bmust\s+not\b|\bnever\b|\bforbidden\b|\bprohibited\b|\brule\s*:|\blaw\s*:)"
)


def audit_12_containers_ontology(file_path: Path, container_kind: str) -> List[Dict[str, str]]:
    """Audit Zero-Overlap 12-container boundaries for INDEX.md, Memory.md, and README.md."""
    if not file_path.is_file():
        return []
    raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
    body = _FENCED_CODE_RE.sub("", raw_text)
    kind = container_kind.strip().upper()
    findings: List[Dict[str, str]] = []

    if kind == "INDEX":
        if _INDEX_CHECKBOX_RE.search(body):
            findings.append({
                "container": "INDEX.md",
                "rule": "INDEX_TASK_STATUS_FORBIDDEN",
                "message": "INDEX.md contains task status checkboxes ([ ]/[x]); keep live tasks in task_registry.db.enc/ToDo.md",
            })
        size_hits = _INDEX_STATIC_SIZE_RE.findall(body)
        if size_hits:
            findings.append({
                "container": "INDEX.md",
                "rule": "INDEX_STATIC_SIZE_FORBIDDEN",
                "message": f"INDEX.md contains static storage size stats ({size_hits[0]}); avoid volatile MB/GB metrics in catalog",
            })
    elif kind == "MEMORY":
        line_count = len(raw_text.splitlines())
        if line_count > 150:
            findings.append({
                "container": "Memory.md",
                "rule": "MEMORY_LINE_BUDGET_EXCEEDED",
                "message": f"Memory.md has {line_count} lines (> 150); promote stable rules to AGENTS.md/SOP.md or lessons to LESSON_EFFECTIVENESS_LEDGER.md",
            })
        if _MEMORY_SOP_HEADING_RE.search(body) or _MEMORY_STEP_123_RE.search(body):
            findings.append({
                "container": "Memory.md",
                "rule": "MEMORY_SOP_FORBIDDEN",
                "message": "Memory.md contains SOP/step-by-step procedure (1-2-3); move fixed procedures to SOP.md",
            })
    elif kind == "README":
        has_rule_heading = bool(_README_RULE_HEADING_RE.search(body)) and bool(_README_RULE_KEYWORD_RE.search(body))
        has_rule_line = any(
            _README_RULE_KEYWORD_RE.search(ln) and _README_RULE_DIRECTIVE_RE.search(ln)
            for ln in body.splitlines()
        )
        if has_rule_heading or has_rule_line:
            findings.append({
                "container": "README.md",
                "rule": "README_SYSTEM_RULE_FORBIDDEN",
                "message": "README.md embeds mandatory system rules (0-Delete/Zero-Secret); keep rules in AGENTS.md and use README.md for overview only",
            })

    return findings
