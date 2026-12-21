#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""link_engine.py - Consolidated Layer 1 Markdown LinkGraph & LinkRewriter."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import urllib.parse
from collections import defaultdict, deque
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


class MarkdownLink:
    def __init__(
        self,
        source_file: Path,
        raw_target: str,
        link_text: str,
        line_number: int,
        resolved_target: Optional[Path] = None,
        anchor: Optional[str] = None,
        is_broken: bool = False,
        broken_reason: str = "",
    ):
        self.source_file = source_file
        self.raw_target = raw_target
        self.link_text = link_text
        self.line_number = line_number
        self.resolved_target = resolved_target
        self.anchor = anchor
        self.is_broken = is_broken
        self.broken_reason = broken_reason

    def to_dict(self) -> dict:
        return {
            "source_file": str(self.source_file).replace("\\", "/"),
            "raw_target": self.raw_target,
            "link_text": self.link_text,
            "line_number": self.line_number,
            "resolved_target": str(self.resolved_target).replace("\\", "/") if self.resolved_target else None,
            "anchor": self.anchor,
            "is_broken": self.is_broken,
            "broken_reason": self.broken_reason,
        }


class LinkGraph:
    # Pattern for markdown links: [text](target) and ![alt](target)
    LINK_PATTERN = re.compile(r'!?\[([^\]]*)\]\(([^)]+)\)')
    EXTERNAL_SCHEMES = (
        "http://",
        "https://",
        "mailto:",
        "ftp://",
        "ssh://",
        "//",
        "data:",
        "javascript:",
        "tel:",
        "conversation://",
    )

    def __init__(
        self,
        root_dir: Path,
        external_ref_source_globs: Optional[List[str]] = None,
        external_ref_target_globs: Optional[List[str]] = None,
    ):
        self.root_dir = Path(root_dir).resolve()
        self.nodes: Set[Path] = set()
        self.out_edges: Dict[Path, List[MarkdownLink]] = defaultdict(list)
        self.in_edges: Dict[Path, List[MarkdownLink]] = defaultdict(list)
        self.broken_links: List[MarkdownLink] = []
        self.external_ref_links: List[MarkdownLink] = []
        self.external_ref_source_globs: List[str] = [
            g.strip().replace("\\", "/").lower()
            for g in (external_ref_source_globs or [])
            if str(g).strip()
        ]
        self.external_ref_target_globs: List[str] = [
            g.strip().replace("\\", "/").lower()
            for g in (external_ref_target_globs or [])
            if str(g).strip()
        ]

    @staticmethod
    def load_external_ref_rules(config_path: Path, strict: bool = False) -> Tuple[List[str], List[str]]:
        if not config_path.is_file():
            if strict:
                raise ValueError(f"Config file not found: {config_path}")
            return [], []
        try:
            data = json.loads(config_path.read_text(encoding="utf-8"))
        except Exception as exc:
            if strict:
                raise ValueError(f"Invalid JSON syntax: {exc}") from exc
            return [], []
        if not isinstance(data, dict):
            if strict:
                raise ValueError("Top-level JSON value must be an object.")
            return [], []
        raw_src = data.get("source_path_globs", [])
        raw_tgt = data.get("target_path_globs", [])
        if strict and (not isinstance(raw_src, list) or not isinstance(raw_tgt, list)):
            raise ValueError("'source_path_globs' and 'target_path_globs' must be JSON arrays.")
        src_globs = [str(g) for g in raw_src if isinstance(g, str) and g.strip()]
        tgt_globs = [str(g) for g in raw_tgt if isinstance(g, str) and g.strip()]
        return src_globs, tgt_globs

    def _is_external_ref(self, source_file: Path, raw_target: str) -> bool:
        if not self.external_ref_source_globs and not self.external_ref_target_globs:
            return False
        src_abs = source_file.resolve()
        full_posix = src_abs.as_posix().lower()
        try:
            rel_posix = src_abs.relative_to(self.root_dir).as_posix().lower()
        except ValueError:
            rel_posix = full_posix

        for pat in self.external_ref_source_globs:
            if fnmatch.fnmatchcase(rel_posix, pat) or fnmatch.fnmatchcase(full_posix, pat):
                return True

        tgt_low = raw_target.strip().replace("\\", "/").lower()
        tgt_dec = urllib.parse.unquote(tgt_low)
        for pat in self.external_ref_target_globs:
            if fnmatch.fnmatchcase(tgt_low, pat) or fnmatch.fnmatchcase(tgt_dec, pat):
                return True
        return False

    @staticmethod
    def _find_inline_code_ranges(line: str) -> List[Tuple[int, int]]:
        """Return (start, end) character intervals of closed backtick inline code spans on a line."""
        ranges: List[Tuple[int, int]] = []
        i = 0
        n = len(line)
        while i < n:
            if line[i] == "`":
                tick_start = i
                while i < n and line[i] == "`":
                    i += 1
                tick_len = i - tick_start
                close_seq = "`" * tick_len
                search_from = i
                found_close = -1
                while search_from < n:
                    idx = line.find(close_seq, search_from)
                    if idx == -1:
                        break
                    after = idx + tick_len
                    if after < n and line[after] == "`":
                        while after < n and line[after] == "`":
                            after += 1
                        search_from = after
                        continue
                    found_close = idx
                    break
                if found_close != -1:
                    ranges.append((tick_start, found_close + tick_len))
                    i = found_close + tick_len
            else:
                i += 1
        return ranges

    @classmethod
    def is_ignored_target(cls, raw_target: str) -> bool:
        raw_clean = raw_target.strip()
        if not raw_clean:
            return True
        low = raw_clean.lower()
        if any(low.startswith(s) for s in cls.EXTERNAL_SCHEMES):
            return True
        if raw_clean.startswith("\\\\"):
            return True
        decoded = urllib.parse.unquote(raw_clean)
        if decoded.startswith("\\\\") or decoded.startswith("//"):
            return True
        path_part = raw_clean.split("#", 1)[0].split("?", 1)[0].strip()
        if any(ch in path_part for ch in ("<", ">", "{", "}", "*")):
            return True
        if low.startswith("file://") and not low.startswith("file:///"):
            rest = path_part[7:]
            if not re.match(r"^[a-zA-Z]:", rest):
                return True
        return False

    def normalize_link_target(self, source_file: Path, raw_target: str) -> Tuple[Optional[Path], Optional[str]]:
        raw_clean = raw_target.strip()
        if self.is_ignored_target(raw_clean):
            return None, None

        # Split anchor
        anchor = None
        if "#" in raw_clean:
            parts = raw_clean.split("#", 1)
            raw_path_part = parts[0].strip()
            anchor = parts[1].strip()
        else:
            raw_path_part = raw_clean

        if not raw_path_part:
            # Self-reference anchor
            return source_file.resolve(), anchor

        # Handle file:/// URLs
        if raw_path_part.lower().startswith("file:///"):
            clean_str = urllib.parse.unquote(raw_path_part[8:])
            if clean_str.startswith("//") or clean_str.startswith("\\\\"):
                return None, None
            target_path = Path(os.path.abspath(os.path.normpath(clean_str)))
            return target_path, anchor

        if raw_path_part.lower().startswith("file://"):
            clean_str = urllib.parse.unquote(raw_path_part[7:])
            target_path = Path(os.path.abspath(os.path.normpath(clean_str)))
            return target_path, anchor

        # Handle relative path lexically without triggering UNC SMB stalls
        decoded_path = urllib.parse.unquote(raw_path_part)
        if decoded_path.startswith("//") or decoded_path.startswith("\\\\"):
            return None, None
        try:
            joined = os.path.abspath(os.path.normpath(os.path.join(str(source_file.parent), decoded_path)))
            if joined.startswith("\\\\"):
                return None, None
            return Path(joined), anchor
        except Exception:
            return None, anchor

    def parse_markdown_file(self, file_path: Path):
        self.nodes.add(file_path.resolve())

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return

        lines = content.splitlines()
        fence_char: Optional[str] = None
        fence_len = 0
        fence_re = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")

        for line_idx, line in enumerate(lines, start=1):
            fence_m = fence_re.match(line)
            if fence_m:
                seq = fence_m.group(1)
                rest = fence_m.group(2).strip()
                if fence_char is None:
                    if not (seq[0] == "`" and "`" in rest):
                        fence_char = seq[0]
                        fence_len = len(seq)
                        continue
                elif seq[0] == fence_char and len(seq) >= fence_len and not rest:
                    fence_char = None
                    fence_len = 0
                    continue

            if fence_char is not None:
                continue

            code_ranges = self._find_inline_code_ranges(line)
            for m in self.LINK_PATTERN.finditer(line):
                m_start = m.start()
                t_start = m.start(2)
                if any((cs <= m_start < ce) or (cs <= t_start < ce) for cs, ce in code_ranges):
                    continue
                link_text, raw_target = m.group(1), m.group(2)
                if self.is_ignored_target(raw_target):
                    continue
                resolved, anchor = self.normalize_link_target(file_path, raw_target)
                if resolved is None:
                    is_ext_ref = self._is_external_ref(file_path, raw_target)
                    reason = "Unresolvable path format"
                    link_obj = MarkdownLink(
                        source_file=file_path,
                        raw_target=raw_target,
                        link_text=link_text,
                        line_number=line_idx,
                        is_broken=True,
                        broken_reason=f"[EXTERNAL_REF] {reason}" if is_ext_ref else reason,
                    )
                    if is_ext_ref:
                        self.external_ref_links.append(link_obj)
                    else:
                        self.broken_links.append(link_obj)
                    self.out_edges[file_path.resolve()].append(link_obj)
                    continue

                if str(resolved).startswith("\\\\"):
                    continue

                is_broken = False
                broken_reason = ""

                # Check existence on disk
                if not resolved.exists():
                    is_broken = True
                    broken_reason = f"Target file does not exist: {resolved}"

                is_ext_ref = is_broken and self._is_external_ref(file_path, raw_target)
                if is_ext_ref:
                    broken_reason = f"[EXTERNAL_REF] {broken_reason}"

                link_obj = MarkdownLink(
                    source_file=file_path,
                    raw_target=raw_target,
                    link_text=link_text,
                    line_number=line_idx,
                    resolved_target=resolved,
                    anchor=anchor,
                    is_broken=is_broken,
                    broken_reason=broken_reason,
                )

                self.nodes.add(resolved)
                self.out_edges[file_path.resolve()].append(link_obj)
                self.in_edges[resolved].append(link_obj)

                if is_broken:
                    if is_ext_ref:
                        self.external_ref_links.append(link_obj)
                    else:
                        self.broken_links.append(link_obj)

    def build_graph(self, markdown_files: List[Path]):
        for f in markdown_files:
            if f.suffix.lower() == ".md" and f.is_file():
                self.parse_markdown_file(f)

    def find_orphan_files(self, all_markdown_files: List[Path], entrypoints: Optional[List[Path]] = None) -> List[Path]:
        """
        Tìm các tệp Markdown không thể đi tới (unreachable) từ các tệp Index entrypoints
        hoặc có In-degree = 0 (ngoại trừ các entrypoints).
        """
        all_resolved = {p.resolve() for p in all_markdown_files if p.suffix.lower() == ".md"}

        # Auto-detect entrypoints if not given
        if not entrypoints:
            entrypoint_set = {
                p for p in all_resolved
                if p.name.lower() in ("index.md", "readme.md")
            }
        else:
            entrypoint_set = {p.resolve() for p in entrypoints}

        # BFS Traversal from entrypoints
        visited: Set[Path] = set()
        queue = deque(entrypoint_set)

        while queue:
            curr = queue.popleft()
            if curr in visited:
                continue
            visited.add(curr)

            for link in self.out_edges.get(curr, []):
                if link.resolved_target and link.resolved_target in all_resolved:
                    if link.resolved_target not in visited:
                        queue.append(link.resolved_target)

        # Orphans: Markdown files that were never visited and not entrypoints themselves
        orphans = [p for p in all_resolved if p not in visited and p not in entrypoint_set]
        return sorted(orphans)


class LinkRewriter:
    # Pattern to match [text](target) and ![alt](target)
    LINK_REGEX = re.compile(r'(!?\[[^\]]*\]\()([^)]+)(\))')
    EXTERNAL_SCHEMES = (
        "http://",
        "https://",
        "mailto:",
        "ftp://",
        "ssh://",
        "//",
        "data:",
        "javascript:",
        "tel:",
        "conversation://",
    )

    def __init__(self, root_dir: Path):
        self.root_dir = Path(os.path.abspath(os.path.normpath(str(root_dir))))

    @staticmethod
    def _lexical_abs(p: Path) -> Path:
        return Path(os.path.abspath(os.path.normpath(str(p))))

    @staticmethod
    def _norm_key(p: Path) -> str:
        return os.path.normcase(os.path.abspath(os.path.normpath(str(p))))

    @staticmethod
    def _is_dir_mapping(old_abs: Path, new_abs: Path) -> bool:
        return old_abs.is_dir() or new_abs.is_dir() or (not old_abs.is_file() and not new_abs.is_file())

    @staticmethod
    def _find_inline_code_ranges(line: str) -> List[Tuple[int, int]]:
        """Return (start, end) character intervals of closed backtick inline code spans on a line."""
        ranges: List[Tuple[int, int]] = []
        i = 0
        n = len(line)
        while i < n:
            if line[i] == "`":
                tick_start = i
                while i < n and line[i] == "`":
                    i += 1
                tick_len = i - tick_start
                close_seq = "`" * tick_len
                search_from = i
                found_close = -1
                while search_from < n:
                    idx = line.find(close_seq, search_from)
                    if idx == -1:
                        break
                    after = idx + tick_len
                    if after < n and line[after] == "`":
                        while after < n and line[after] == "`":
                            after += 1
                        search_from = after
                        continue
                    found_close = idx
                    break
                if found_close != -1:
                    ranges.append((tick_start, found_close + tick_len))
                    i = found_close + tick_len
            else:
                i += 1
        return ranges

    @staticmethod
    def _match_in_code(match: re.Match, code_ranges: List[Tuple[int, int]]) -> bool:
        if not code_ranges:
            return False
        m_start = match.start()
        t_start = match.start(2)
        return any((cs <= m_start < ce) or (cs <= t_start < ce) for cs, ce in code_ranges)

    @staticmethod
    def candidate_tokens(move_map: Dict[Path, Path]) -> Set[str]:
        tokens: Set[str] = set()
        for k in move_map:
            name = Path(os.path.abspath(os.path.normpath(str(k)))).name
            if not name:
                return set()
            tokens.add(name.lower())
            tokens.add(urllib.parse.quote(name).lower())
        return tokens

    def resolve_target(self, source_file: Path, raw_target: str) -> Tuple[Optional[Path], Optional[str]]:
        raw_clean = raw_target.strip()
        low = raw_clean.lower()
        if not raw_clean or any(low.startswith(s) for s in self.EXTERNAL_SCHEMES) or raw_clean.startswith("\\\\"):
            return None, None
        decoded_full = urllib.parse.unquote(raw_clean)
        if decoded_full.startswith("\\\\") or decoded_full.startswith("//"):
            return None, None

        anchor = None
        if "#" in raw_clean:
            parts = raw_clean.split("#", 1)
            raw_path_part = parts[0].strip()
            anchor = parts[1].strip()
        else:
            raw_path_part = raw_clean

        if any(ch in raw_path_part for ch in ("<", ">", "{", "}", "*")):
            return None, None

        if not raw_path_part:
            return self._lexical_abs(source_file), anchor

        path_low = raw_path_part.lower()
        if path_low.startswith("file:///"):
            clean_str = urllib.parse.unquote(raw_path_part[8:])
            if clean_str.startswith("//") or clean_str.startswith("\\\\"):
                return None, None
            return self._lexical_abs(Path(clean_str)), anchor

        if path_low.startswith("file://"):
            clean_str = urllib.parse.unquote(raw_path_part[7:])
            if not re.match(r"^[a-zA-Z]:", clean_str):
                return None, None
            return self._lexical_abs(Path(clean_str)), anchor

        decoded_path = urllib.parse.unquote(raw_path_part)
        if decoded_path.startswith("//") or decoded_path.startswith("\\\\"):
            return None, None
        try:
            joined = os.path.abspath(os.path.normpath(os.path.join(str(self._lexical_abs(source_file).parent), decoded_path)))
            if joined.startswith("\\\\"):
                return None, None
            return Path(joined), anchor
        except Exception:
            return None, anchor

    def _map_destination(
        self,
        resolved_path: Path,
        exact_map: Dict[str, Path],
        dir_prefixes: List[Tuple[str, Path, Path]],
    ) -> Optional[Path]:
        key = self._norm_key(resolved_path)
        if key in exact_map:
            return exact_map[key]
        for prefix_key, old_dir, new_dir in dir_prefixes:
            try:
                if os.path.commonpath([key, prefix_key]) == prefix_key:
                    rel_child = os.path.relpath(os.path.abspath(os.path.normpath(str(resolved_path))), str(old_dir))
                    return new_dir if rel_child == "." else self._lexical_abs(new_dir / rel_child)
            except ValueError:
                continue
        return None

    def rewrite_links_in_content(
        self,
        content: str,
        source_file: Path,
        move_map: Dict[Path, Path],
        old_source_file: Optional[Path] = None,
    ) -> Tuple[str, int]:
        """
        Viết lại các liên kết trong nội dung của source_file dựa trên move_map {old_path: new_path}.
        Hỗ trợ di chuyển cả thư mục và tái tính liên kết tương đối ../ từ old_source_file -> source_file.
        Chỉ thay đổi link target, không can thiệp code block.
        """
        lines = content.splitlines(keepends=True)
        new_lines: List[str] = []
        fence_char: Optional[str] = None
        fence_len = 0
        fence_re = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
        replacements_count = 0

        cur_source = self._lexical_abs(source_file)
        eval_source = self._lexical_abs(old_source_file) if old_source_file is not None else cur_source
        source_moved = old_source_file is not None and self._norm_key(cur_source.parent) != self._norm_key(eval_source.parent)

        exact_map: Dict[str, Path] = {}
        dir_prefixes: List[Tuple[str, Path, Path]] = []
        for k, v in move_map.items():
            old_abs = self._lexical_abs(k)
            new_abs = self._lexical_abs(v)
            k_norm = self._norm_key(old_abs)
            exact_map[k_norm] = new_abs
            if self._is_dir_mapping(old_abs, new_abs):
                dir_prefixes.append((k_norm, old_abs, new_abs))
        dir_prefixes.sort(key=lambda item: len(item[0]), reverse=True)

        for line in lines:
            fence_m = fence_re.match(line.rstrip("\r\n"))
            if fence_m:
                seq = fence_m.group(1)
                rest = fence_m.group(2).strip()
                if fence_char is None:
                    if not (seq[0] == "`" and "`" in rest):
                        fence_char = seq[0]
                        fence_len = len(seq)
                        new_lines.append(line)
                        continue
                elif seq[0] == fence_char and len(seq) >= fence_len and not rest:
                    fence_char = None
                    fence_len = 0
                    new_lines.append(line)
                    continue

            if fence_char is not None:
                new_lines.append(line)
                continue

            code_ranges = self._find_inline_code_ranges(line)

            def replace_match(match: re.Match) -> str:
                nonlocal replacements_count
                if self._match_in_code(match, code_ranges):
                    return match.group(0)
                prefix = match.group(1)   # e.g. "[Label]("
                target = match.group(2)   # e.g. "../old_dir/foo.md#heading"
                suffix = match.group(3)   # ")"

                target_stripped = target.strip()
                if target_stripped.startswith("#"):
                    return match.group(0)

                resolved_path, anchor = self.resolve_target(eval_source, target)
                if resolved_path is None:
                    return match.group(0)

                mapped_dest = self._map_destination(resolved_path, exact_map, dir_prefixes)
                target_moved = mapped_dest is not None
                final_dest = mapped_dest if target_moved else resolved_path

                is_file_uri = target_stripped.lower().startswith("file://")
                should_rewrite = target_moved or (source_moved and not is_file_uri)
                if not should_rewrite:
                    return match.group(0)

                path_before_hash = target_stripped.split("#", 1)[0].strip()
                had_trailing_slash = path_before_hash.endswith("/") or path_before_hash.endswith("\\")

                if is_file_uri:
                    new_target_path = "file:///" + str(final_dest).replace("\\", "/")
                else:
                    try:
                        rel = os.path.relpath(final_dest, start=cur_source.parent)
                        new_target_path = rel.replace("\\", "/")
                    except ValueError:
                        new_target_path = "file:///" + str(final_dest).replace("\\", "/")

                if had_trailing_slash and not new_target_path.endswith("/"):
                    new_target_path += "/"

                new_target_path = new_target_path.replace(" ", "%20")

                if anchor:
                    new_target_path += f"#{anchor}"

                if new_target_path == target_stripped:
                    return match.group(0)

                replacements_count += 1
                return f"{prefix}{new_target_path}{suffix}"

            updated_line = self.LINK_REGEX.sub(replace_match, line)
            new_lines.append(updated_line)

        return "".join(new_lines), replacements_count

    def infer_moved_sources(self, markdown_files: List[Path], move_map: Dict[Path, Path]) -> Dict[Path, Path]:
        """Infer {new_source_file: old_source_file} for markdown files located at mapped destinations."""
        rev_exact: Dict[str, Path] = {}
        rev_dir_prefixes: List[Tuple[str, Path, Path]] = []
        for k, v in move_map.items():
            old_abs = self._lexical_abs(k)
            new_abs = self._lexical_abs(v)
            new_norm = self._norm_key(new_abs)
            rev_exact[new_norm] = old_abs
            if self._is_dir_mapping(old_abs, new_abs):
                rev_dir_prefixes.append((new_norm, new_abs, old_abs))
        rev_dir_prefixes.sort(key=lambda item: len(item[0]), reverse=True)

        moved_sources: Dict[Path, Path] = {}
        for md_file in markdown_files:
            md_abs = self._lexical_abs(md_file)
            md_norm = self._norm_key(md_abs)
            if md_norm in rev_exact:
                moved_sources[md_abs] = rev_exact[md_norm]
                continue
            for prefix_key, new_dir, old_dir in rev_dir_prefixes:
                try:
                    if os.path.commonpath([md_norm, prefix_key]) == prefix_key:
                        rel_child = os.path.relpath(str(md_abs), str(new_dir))
                        old_src = old_dir if rel_child == "." else self._lexical_abs(old_dir / rel_child)
                        moved_sources[md_abs] = old_src
                        break
                except ValueError:
                    continue
        return moved_sources

    def rewrite_files(
        self,
        markdown_files: List[Path],
        move_map: Dict[Path, Path],
        moved_sources: Optional[Dict[Path, Path]] = None,
    ) -> Dict[str, int]:
        """
        Quét và viết lại liên kết trong toàn bộ danh sách markdown_files.
        Trả về dict {file_path: count_of_rewrites}.
        """
        moved_lookup: Dict[str, Path] = {}
        if moved_sources:
            for new_p, old_p in moved_sources.items():
                moved_lookup[self._norm_key(new_p)] = self._lexical_abs(old_p)

        tokens = self.candidate_tokens(move_map)
        results: Dict[str, int] = {}
        for md_file in markdown_files:
            f = self._lexical_abs(md_file)
            if not f.exists() or not f.is_file():
                continue

            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            if "](" not in content:
                continue

            old_src = moved_lookup.get(self._norm_key(f))
            if old_src is None and tokens:
                low_content = content.lower()
                if not any(tok in low_content for tok in tokens):
                    continue

            new_content, count = self.rewrite_links_in_content(
                content, f, move_map, old_source_file=old_src
            )
            if count > 0:
                f.write_text(new_content, encoding="utf-8")
                results[str(f).replace("\\", "/")] = count

        return results
