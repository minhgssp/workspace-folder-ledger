#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ledger_compiler.py - Pure SQLite WAL Compiler & Executive 5-Column Excel Exporter.

Compiles synchronized Markdown (`UNIFIED_MACHINE_AUDIT_SSOT.md`) and 4-sheet Excel
(`*.xlsx`) 100% from `ledger_db.py` SQLite WAL state (zero external JSON monkey-patching):
- Separates `Nominal Reclaimable (GB)` from `Verified L4 Safe Reclaimable (GB)`.
- Creates `.bak_<timestamp>` backup before overwriting existing output files (0-Delete).
- Enforces `KEEP_SSOT => 0` and `[REDACTED_SECRET]` scrubbing.
- Exposes `export_executive_excel()` for standalone census/mapping JSON exports.
"""

from __future__ import annotations

import datetime
import shutil
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from .anchor_guard import redact_secrets, sanitize_ssot_reclaim
from .ledger_db import VERIFIED_SAFE_STATUSES, connect_ledger, get_default_data_dir, init_ledger_schema

ALL_ACTIONS = [
    "Keep",
    "Quarantine",
    "Move",
    "Rename",
    "Partial Cleanup / Partial Move",
]

LEGACY_ACTION_MAP = {
    "Giữ nguyên": "Keep",
    "Xóa": "Quarantine",
    "Di chuyển": "Move",
    "Đổi tên": "Rename",
    "Xóa 1 phần / Di chuyển 1 phần": "Partial Cleanup / Partial Move",
}

NAVY_FILL = PatternFill("solid", fgColor="1F4E78")
SUB_FILL = PatternFill("solid", fgColor="D9E1F2")
GREEN_FILL = PatternFill("solid", fgColor="E2EFDA")
AMBER_FILL = PatternFill("solid", fgColor="FFF2CC")
RED_FILL = PatternFill("solid", fgColor="FCE4D6")
HEADER_FONT = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
BOLD_FONT = Font(name="Calibri", size=10, bold=True, color="000000")
BODY_FONT = Font(name="Calibri", size=10, color="000000")
THIN_BORDER = Border(
    left=Side(style="thin", color="D9D9D9"),
    right=Side(style="thin", color="D9D9D9"),
    top=Side(style="thin", color="D9D9D9"),
    bottom=Side(style="thin", color="D9D9D9"),
)


def _infer_action(it: Dict[str, Any]) -> str:
    pa = it.get("planned_action")
    if pa in ALL_ACTIONS:
        return str(pa)
    if pa in LEGACY_ACTION_MAP:
        return LEGACY_ACTION_MAP[str(pa)]
    act = it.get("action")
    if act in ALL_ACTIONS:
        return str(act)
    if act in LEGACY_ACTION_MAP:
        return LEGACY_ACTION_MAP[str(act)]
    verdict = str(it.get("verdict") or "")
    size_b = int(it.get("size_bytes") or 0)
    rec_b = int(it.get("nominal_reclaim_bytes") or it.get("reclaimable_bytes_on_c") or 0)
    if verdict == "KEEP_SSOT":
        return "Keep"
    if rec_b > 0 and size_b > 0 and rec_b < size_b * 0.92:
        return "Partial Cleanup / Partial Move"
    if verdict in {"MOVE_RELOCATE", "MISPLACED"}:
        return "Move"
    if verdict in {"CANDIDATE_DELETE_QUARANTINE", "OUTDATED_ARCHIVE"}:
        return "Quarantine"
    return "Keep"


def _style_sheet(ws, col_widths: List[int], numeric_cols: Optional[Dict[int, str]] = None) -> None:
    ws.views.sheetView[0].showGridLines = True
    ws.freeze_panes = "A2"
    max_r = ws.max_row
    max_c = len(col_widths)
    if max_r >= 1:
        ws.auto_filter.ref = f"A1:{get_column_letter(max_c)}{max_r}"
    for ci, w in enumerate(col_widths, 1):
        ws.column_dimensions[get_column_letter(ci)].width = w
    for ci in range(1, max_c + 1):
        c = ws.cell(row=1, column=ci)
        c.fill = NAVY_FILL
        c.font = HEADER_FONT
        c.border = THIN_BORDER
        c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    num_map = numeric_cols or {}
    for ri in range(2, max_r + 1):
        for ci in range(1, max_c + 1):
            c = ws.cell(row=ri, column=ci)
            c.font = BODY_FONT
            c.border = THIN_BORDER
            if ci in num_map:
                c.number_format = num_map[ci]
                c.alignment = Alignment(horizontal="right", vertical="top")
            else:
                c.alignment = Alignment(horizontal="left", vertical="top", wrap_text=True)


def _backup_if_exists(path_obj: Path) -> Optional[Path]:
    if not path_obj.exists():
        return None
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = get_default_data_dir() / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    bak = backup_dir / f"{path_obj.name}.bak_{ts}"
    idx = 1
    while bak.exists():
        bak = backup_dir / f"{path_obj.name}.bak_{ts}_{idx:02d}"
        idx += 1
    shutil.copy2(str(path_obj), str(bak))
    return bak


def _write_executive_workbook(
    sorted_items: List[Dict[str, Any]],
    out_xlsx: Path,
    *,
    title: str,
    target_label: str,
    file_entries: List[Dict[str, Any]],
    secret_alerts: List[Dict[str, Any]],
) -> Dict[str, Any]:
    wb = openpyxl.Workbook()
    ws_dash = wb.active
    ws_dash.title = "01_Executive_Dashboard"
    ws_dirs = wb.create_sheet("02_Directory_Audit_Detail")
    ws_files = wb.create_sheet("03_File_Level_Detail")
    ws_sec = wb.create_sheet("04_Security_Alerts_P0")

    dir_headers = [
        "#",
        "Folder / File",
        "Path",
        "Contents",
        "Planned Action",
        "Notes",
        "Size (GB)",
        "Nominal Reclaim (GB)",
        "Verified L4 Reclaim (GB)",
        "File Count",
        "Depth Level",
        "Verification Evidence",
        "Scope / Kind",
    ]
    ws_dirs.append(dir_headers)
    for idx, it in enumerate(sorted_items, 1):
        p = str(it.get("display_path") or it.get("path") or "")
        base = p.rstrip("\\/").split("\\")[-1].split("/")[-1] or p
        tag = "[Junction]" if it.get("is_junction") else ("[Cluster]" if it.get("entity_kind") == "logical_cluster" else "[Folder/File]")
        action = _infer_action(it)
        content = it.get("content") or it.get("origin") or f"{int(it.get('file_count') or 0)} files"
        note = it.get("notes") or it.get("recommended_target") or ""
        size_gb = round(int(it.get("size_bytes") or 0) / (1024**3), 4)
        nom_b = 0 if str(it.get("verdict") or "") == "KEEP_SSOT" else int(it.get("nominal_reclaim_bytes") or it.get("reclaimable_bytes_on_c") or 0)
        ver_b = 0 if str(it.get("verdict") or "") == "KEEP_SSOT" else int(it.get("verified_reclaim_bytes") or 0)
        nom_gb = round(nom_b / (1024**3), 4)
        ver_gb = round(ver_b / (1024**3), 4)
        depth_lvl = str(it.get("depth_level") or "L2")
        ev = str(it.get("file_evidence") or "")
        scope_tag = f"{it.get('scope_id') or ''} | {it.get('entity_kind') or 'physical_path'}"
        ws_dirs.append(
            [
                idx,
                redact_secrets(f"{base} {tag}"),
                redact_secrets(p),
                redact_secrets(content),
                action,
                redact_secrets(note),
                size_gb,
                nom_gb,
                ver_gb,
                int(it.get("file_count") or 0),
                redact_secrets(depth_lvl),
                redact_secrets(ev),
                redact_secrets(scope_tag),
            ]
        )
    _style_sheet(
        ws_dirs,
        [6, 30, 48, 38, 28, 40, 15, 20, 22, 11, 14, 44, 24],
        {7: "#,##0.00", 8: "#,##0.00", 9: "#,##0.00", 10: "#,##0"},
    )

    file_headers = [
        "#",
        "Folder / File",
        "Path",
        "Contents",
        "Planned Action",
        "Notes",
        "Size (MB)",
        "Depth Level",
        "Source / Status",
    ]
    ws_files.append(file_headers)
    for idx, fe in enumerate(file_entries, 1):
        fp = str(fe.get("path") or "")
        base = fp.rstrip("\\/").split("\\")[-1].split("/")[-1] or fp
        raw_act = fe.get("action")
        fe_action = raw_act if raw_act in ALL_ACTIONS else LEGACY_ACTION_MAP.get(str(raw_act), "Keep")
        ws_files.append(
            [
                idx,
                redact_secrets(base),
                redact_secrets(fp),
                redact_secrets(fe.get("content") or fe.get("detail") or "File-level inspection"),
                fe_action,
                redact_secrets(fe.get("notes") or fe.get("source") or ""),
                round(float(fe.get("size_mb") or 0), 2),
                str(fe.get("depth_level") or "L4"),
                redact_secrets(str(fe.get("event_status") or fe.get("round_id") or "active")),
            ]
        )
    _style_sheet(ws_files, [6, 28, 50, 46, 26, 38, 15, 14, 22], {7: "#,##0.00"})

    sec_headers = [
        "#",
        "Folder / File",
        "Path",
        "Contents",
        "Planned Action",
        "Notes",
        "Risk Level",
    ]
    ws_sec.append(sec_headers)
    for idx, sa in enumerate(secret_alerts, 1):
        sp = str(sa.get("path") or "")
        base = sp.rstrip("\\/").split("\\")[-1].split("/")[-1] or sp
        ws_sec.append(
            [
                idx,
                redact_secrets(base),
                redact_secrets(sp),
                redact_secrets(sa.get("detail") or sa.get("risk_type") or "[REDACTED_SECRET]"),
                "Partial Cleanup / Partial Move",
                "Rotate secret and move to .env / OS keychain / secret vault before archiving or moving.",
                redact_secrets(sa.get("risk_type") or "P0 Secret Hygiene"),
            ]
        )
    _style_sheet(ws_sec, [6, 28, 52, 50, 28, 44, 24])

    # Sheet 1: Dashboard with separated Nominal vs Verified L4 formulas
    last_r = max(2, 1 + len(sorted_items))
    for col_let, w in [("A", 40), ("B", 14), ("C", 22), ("D", 24), ("E", 24)]:
        ws_dash.column_dimensions[col_let].width = w
    ws_dash["A1"] = title
    ws_dash["A1"].font = Font(name="Calibri", size=13, bold=True, color="FFFFFF")
    ws_dash["A1"].fill = NAVY_FILL
    ws_dash.merge_cells("A1:E1")

    ws_dash["A3"] = "Target / Ledger Scope"
    ws_dash["B3"] = redact_secrets(target_label)
    ws_dash["A4"] = "Total Audit Items (Sheet 02)"
    ws_dash["B4"] = len(sorted_items)
    ws_dash["A5"] = "Nominal Reclaim Estimate (GB)"
    ws_dash["B5"] = f"=SUM('02_Directory_Audit_Detail'!H2:H{last_r})"
    ws_dash["B5"].number_format = "#,##0.00"
    ws_dash["A6"] = "Verified L4 Safe Reclaim (GB)"
    ws_dash["B6"] = f"=SUM('02_Directory_Audit_Detail'!I2:I{last_r})"
    ws_dash["B6"].number_format = "#,##0.00"
    ws_dash["B6"].fill = GREEN_FILL
    ws_dash["B6"].font = BOLD_FONT

    start_tbl = 8
    tbl_headers = [
        "Planned Action",
        "Item Count",
        "Cumulative Size (GB)*",
        "Nominal Reclaim / Move (GB)",
        "Verified L4 Safe Reclaim (GB)",
    ]
    for ci, h in enumerate(tbl_headers, 1):
        c = ws_dash.cell(row=start_tbl, column=ci, value=h)
        c.fill = NAVY_FILL
        c.font = HEADER_FONT
        c.border = THIN_BORDER
    for idx_a, act in enumerate(ALL_ACTIONS):
        rr = start_tbl + 1 + idx_a
        ws_dash.cell(row=rr, column=1, value=act).border = THIN_BORDER
        for ci, src_col, fmt in [
            (2, None, "#,##0"),
            (3, "G", "#,##0.00"),
            (4, "H", "#,##0.00"),
            (5, "I", "#,##0.00"),
        ]:
            if ci == 2:
                val = f"=COUNTIF('02_Directory_Audit_Detail'!E$2:E${last_r}, A{rr})"
            else:
                val = f"=SUMIF('02_Directory_Audit_Detail'!E$2:E${last_r}, A{rr}, '02_Directory_Audit_Detail'!{src_col}$2:{src_col}${last_r})"
            c = ws_dash.cell(row=rr, column=ci, value=val)
            c.border = THIN_BORDER
            c.number_format = fmt

    tot_r = start_tbl + 1 + len(ALL_ACTIONS)
    ws_dash.cell(row=tot_r, column=1, value="TOTAL").font = BOLD_FONT
    for ci, col_let, fmt in [(2, "B", "#,##0"), (3, "C", "#,##0.00"), (4, "D", "#,##0.00"), (5, "E", "#,##0.00")]:
        c = ws_dash.cell(row=tot_r, column=ci, value=f"=SUM({col_let}{start_tbl+1}:{col_let}{tot_r-1})")
        c.font = BOLD_FONT
        c.fill = SUB_FILL
        c.border = THIN_BORDER
        c.number_format = fmt
    ws_dash.cell(
        row=tot_r + 2,
        column=1,
        value="*Note: Cumulative Size may include both parent and child entries; refer to the raw census for physical disk totals. Only 'Verified L4 Safe Reclaim' is verified ready for quarantine.",
    ).font = Font(name="Calibri", size=9, italic=True, color="595959")

    out_xlsx.parent.mkdir(parents=True, exist_ok=True)
    wb.save(str(out_xlsx))
    return {
        "xlsx_path": str(out_xlsx),
        "dir_rows": len(sorted_items),
        "file_rows": len(file_entries),
        "secret_rows": len(secret_alerts),
    }


def export_executive_excel(
    items: List[Dict[str, Any]],
    out_xlsx: Path,
    summary_meta: Optional[Dict[str, Any]] = None,
    file_entries: Optional[List[Dict[str, Any]]] = None,
    secret_alerts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Executive 5-column 4-sheet Excel export from census/mapping items."""
    safe_items = [dict(x) for x in items]
    sanitize_ssot_reclaim(safe_items)
    for it in safe_items:
        if "nominal_reclaim_bytes" not in it:
            it["nominal_reclaim_bytes"] = int(it.get("reclaimable_bytes_on_c") or 0)
        if "verified_reclaim_bytes" not in it:
            depth = str(it.get("depth_level") or "")
            dstat = str(it.get("dup_status") or "")
            it["verified_reclaim_bytes"] = (
                it["nominal_reclaim_bytes"] if (depth.startswith("L4") and dstat in VERIFIED_SAFE_STATUSES) else 0
            )
    sorted_items = sorted(safe_items, key=lambda x: -int(x.get("size_bytes") or 0))
    meta = summary_meta or {}
    return _write_executive_workbook(
        sorted_items,
        Path(out_xlsx),
        title="WORKSPACE FOLDER & FILE AUDIT REPORT (folder-ledger v1.1.0)",
        target_label=str(meta.get("target") or meta.get("sprint_id") or "Workspace"),
        file_entries=list(file_entries or []),
        secret_alerts=list(secret_alerts or []),
    )


def compile_from_ledger(
    db_path: Path,
    *,
    out_md: Optional[Path] = None,
    out_xlsx: Optional[Path] = None,
    scope_id: Optional[str] = None,
    backup: bool = True,
    secret_alerts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Compile synchronized Markdown summary + Executive 5-column Excel 100% from SQLite WAL ledger."""
    conn = connect_ledger(db_path)
    try:
        init_ledger_schema(conn)
        where = "WHERE archived_at IS NULL"
        params: List[Any] = []
        if scope_id:
            where += " AND scope_id = ?"
            params.append(scope_id)

        rows = [
            dict(r)
            for r in conn.execute(
                f"SELECT * FROM audit_items {where} ORDER BY size_bytes DESC, item_id ASC",
                params,
            ).fetchall()
        ]
        rounds_sql = "SELECT * FROM inspection_rounds"
        r_params: List[Any] = []
        if scope_id:
            rounds_sql += " WHERE scope_id = ?"
            r_params.append(scope_id)
        rounds = [dict(r) for r in conn.execute(rounds_sql + " ORDER BY recorded_at ASC", r_params).fetchall()]

        events = [
            dict(e)
            for e in conn.execute(
                """
                SELECT e.*, a.scope_id, a.display_path, a.planned_action, a.size_bytes, a.dup_status
                FROM inspection_events e
                JOIN audit_items a ON a.item_id = e.item_id
                WHERE a.archived_at IS NULL
                """
                + (" AND a.scope_id = ?" if scope_id else "")
                + " ORDER BY e.event_id DESC",
                params,
            ).fetchall()
        ]
    finally:
        conn.close()

    depth_counts = Counter(r["depth_level"] for r in rows)
    action_counts = Counter(r["planned_action"] for r in rows)
    total_size_gb = round(sum(int(r["size_bytes"]) for r in rows) / (1024**3), 2)
    nominal_gb = round(sum(int(r["nominal_reclaim_bytes"]) for r in rows) / (1024**3), 2)
    verified_gb = round(sum(int(r["verified_reclaim_bytes"]) for r in rows) / (1024**3), 2)

    verified_safe = [r for r in rows if r["depth_level"] == "L4" and r["dup_status"] in VERIFIED_SAFE_STATUSES]
    corrections = [r for r in rows if str(r["dup_status"]).startswith("CORRECTION_")]
    stale_rows = [r for r in rows if int(r.get("stale_on_disk") or 0) == 1]
    superseded_events = sum(1 for e in events if e["event_status"] == "superseded")
    active_events = sum(1 for e in events if e["event_status"] == "active")

    backups: List[str] = []
    scope_label = scope_id or "ALL_SCOPES"

    if out_md is not None:
        out_md_p = Path(out_md)
        if backup:
            b = _backup_if_exists(out_md_p)
            if b:
                backups.append(str(b))
        md_lines = [
            f"# UNIFIED WORKSPACE AUDIT LEDGER ({scope_label})",
            "",
            "> **Single source of truth compiled from SQLite WAL** (generated automatically by `folder-ledger v1.1.0`).",
            "",
            "## Table of Contents",
            "- [1. Overview & Dual Reclaim Metrics](#1-overview--dual-reclaim-metrics)",
            "- [2. Merged Inspection Rounds](#2-merged-inspection-rounds)",
            "- [3. Verified L4 Safe-to-Quarantine Items](#3-verified-l4-safe-to-quarantine-items)",
            "- [4. Audited Corrections & Overrides](#4-audited-corrections--overrides)",
            "- [5. On-Disk Drift Warnings](#5-on-disk-drift-warnings)",
            "",
            "## 1. Overview & Dual Reclaim Metrics",
            f"- **Total tracked entities:** `{len(rows)}` (`physical_path`: `{sum(1 for r in rows if r['entity_kind'] == 'physical_path')}`, `logical_cluster`: `{sum(1 for r in rows if r['entity_kind'] == 'logical_cluster')}`).",
            f"- **Verification depth (`L4..L1`):** `L4={depth_counts.get('L4', 0)}` · `L3={depth_counts.get('L3', 0)}` · `L2={depth_counts.get('L2', 0)}` · `L1={depth_counts.get('L1', 0)}`.",
            f"- **Nominal Reclaim Estimate:** `{nominal_gb:,.2f} GB` *(includes planned relocations and pending reviews; note parent+child rows may overlap in cumulative size totals)*.",
            f"- **Verified L4 Safe Reclaim:** `{verified_gb:,.2f} GB` *(only verified-safe L4 items; all `KEEP_SSOT` items = `0 GB`)*.",
            f"- **Append-only `0-Delete` history:** `{active_events}` active event(s) · `{superseded_events}` superseded event(s) (`0` SQL `DELETE` statements).",
            "",
            "| Planned Action | Count |",
            "| :--- | ---: |",
        ]
        for act, cnt in action_counts.most_common():
            md_lines.append(f"| {act} | {cnt} |")

        md_lines += [
            "",
            "## 2. Merged Inspection Rounds",
            "| Round ID | Actor | Timestamp | Description |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for rnd in rounds:
            desc = redact_secrets(rnd["description"]).replace("|", "/")
            md_lines.append(f"| `{rnd['round_id']}` | `{rnd['actor']}` | {rnd['recorded_at']} | {desc} |")

        md_lines += [
            "",
            "## 3. Verified L4 Safe-to-Quarantine Items",
            "| Scope | Path / Cluster | Verified Safe (GB) | Status | Verification Evidence |",
            "| :--- | :--- | ---: | :--- | :--- |",
        ]
        for r in verified_safe:
            vgb = int(r["verified_reclaim_bytes"]) / (1024**3)
            ev = redact_secrets(r["file_evidence"]).replace("|", "/")
            md_lines.append(f"| {r['scope_id']} | `{redact_secrets(r['display_path'])}` | {vgb:.2f} | `{r['dup_status']}` | {ev} |")

        md_lines += [
            "",
            "## 4. Audited Corrections & Overrides",
            "| Scope | Path / Cluster | Nominal (GB) | Verified L4 (GB) | Correction Summary |",
            "| :--- | :--- | ---: | ---: | :--- |",
        ]
        for r in corrections:
            ngb = int(r["nominal_reclaim_bytes"]) / (1024**3)
            vgb = int(r["verified_reclaim_bytes"]) / (1024**3)
            ev = redact_secrets(r["file_evidence"]).replace("|", "/")
            md_lines.append(f"| {r['scope_id']} | `{redact_secrets(r['display_path'])}` | {ngb:.2f} | {vgb:.2f} | {ev} |")

        md_lines += ["", "## 5. On-Disk Drift Warnings"]
        if stale_rows:
            for r in stale_rows:
                md_lines.append(f"- `[STALE]` `{redact_secrets(r['display_path'])}` (DB updated: {r['updated_at']})")
        else:
            md_lines.append("- No drifted `L4` physical paths detected (or `ledger check-stale` has not been run yet).")

        out_md_p.parent.mkdir(parents=True, exist_ok=True)
        out_md_p.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    xl_info = None
    if out_xlsx is not None:
        out_xl_p = Path(out_xlsx)
        if backup:
            b = _backup_if_exists(out_xl_p)
            if b:
                backups.append(str(b))
        file_entries: List[Dict[str, Any]] = []
        for e in events:
            file_entries.append(
                {
                    "path": e["display_path"],
                    "content": e["finding_summary"],
                    "action": e["planned_action"],
                    "notes": e["correction_reason"] or f"Round {e['round_id']}",
                    "size_mb": int(e["size_bytes"]) / (1024**2),
                    "depth_level": e["depth_level"],
                    "event_status": f"{e['event_status']} ({e['round_id']})",
                }
            )
        xl_info = _write_executive_workbook(
            rows,
            out_xl_p,
            title=f"UNIFIED WORKSPACE AUDIT LEDGER ({scope_label} · folder-ledger v1.1.0)",
            target_label=scope_label,
            file_entries=file_entries,
            secret_alerts=list(secret_alerts or []),
        )

    return {
        "status": "ok",
        "scope_id": scope_label,
        "total_items": len(rows),
        "total_size_gb": total_size_gb,
        "nominal_reclaim_gb": nominal_gb,
        "verified_reclaim_gb": verified_gb,
        "depth_counts": dict(depth_counts),
        "verified_safe_count": len(verified_safe),
        "correction_count": len(corrections),
        "stale_count": len(stale_rows),
        "active_events": active_events,
        "superseded_events": superseded_events,
        "out_md": str(out_md) if out_md else None,
        "out_xlsx": str(out_xlsx) if out_xlsx else None,
        "excel_stats": xl_info,
        "backups_created": backups,
    }
