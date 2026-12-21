#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ledger_db.py - Append-Only SQLite WAL Disk Audit Ledger (Layer 1, deterministic).

Core invariants:
1. Strict entity_kind separation: 'physical_path' (os.path.realpath normalized) vs 'logical_cluster' (deterministic slug). Zero LIKE substring updates.
2. Absolute 0-Delete invariant: zero DELETE SQL statements anywhere in module; corrections supersede prior active events via event_status='superseded' & supersedes_event_id.
3. Layer-1 Monotonic Depth Guard: rejects shallow L1/L2/L3 overwrites of verified L4 items or L4 action/dup mutations unless explicit is_correction=True + correction_reason.
4. Dual reclaim invariant: KEEP_SSOT => nominal=0 & verified=0; verified_reclaim_bytes > 0 strictly requires L4 + VERIFIED_SAFE status allowlist (or audited correction override).
5. Sub-agent staged patch ingestion (`stage_merge`) under BEGIN IMMEDIATE + busy_timeout=15000 + secret redaction + disk staleness verification (`check_stale_on_disk`).
6. Runtime DB separated outside .git repositories (default ~/.gemini/runtime_data/folder_ledger/folder_ledger.db).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .anchor_guard import redact_secrets

DEPTH_L1 = "L1"
DEPTH_L2 = "L2"
DEPTH_L3 = "L3"
DEPTH_L4 = "L4"

DEPTH_RANK: Dict[str, int] = {
    DEPTH_L1: 1,
    DEPTH_L2: 2,
    DEPTH_L3: 3,
    DEPTH_L4: 4,
}

VERIFIED_SAFE_STATUSES = {
    "VERIFIED_100_DUP_SAFE",
    "VERIFIED_SUBDIRS_SAFE_KEEP_PARENT_MDS",
    "VERIFIED_SAFE_CACHE_OR_BUILD",
}

ENTITY_KINDS = {"physical_path", "logical_cluster"}
DEFAULT_BUSY_TIMEOUT_MS = 15000


class LedgerError(Exception):
    """Structured domain error carrying a stable error_code for CLI/MCP."""

    def __init__(self, error_code: str, message: str, exit_code: int = 2, details: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.exit_code = exit_code
        self.details = details or {}


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def get_default_data_dir() -> Path:
    env_dir = (
        os.environ.get("FOLDER_LEDGER_DATA_DIR")
        or os.environ.get("PLUGIN_DATA")
        or ""
    ).strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".gemini" / "runtime_data" / "folder_ledger"


def _is_inside_git_dir(db_path: Path) -> bool:
    parts = [p.lower() for p in Path(os.path.abspath(str(db_path))).parts]
    return ".git" in parts


def resolve_db_path(db_arg: Optional[str | Path] = None) -> Path:
    """Resolve runtime SQLite DB path outside .git directories."""
    raw = str(db_arg).strip() if db_arg else (os.environ.get("FOLDER_LEDGER_DB") or "").strip()
    p = Path(raw).expanduser() if raw else (get_default_data_dir() / "folder_ledger.db")
    if not p.is_absolute():
        p = (Path.cwd() / p).resolve()
    else:
        p = Path(os.path.abspath(os.path.normpath(str(p))))
    if _is_inside_git_dir(p):
        raise LedgerError(
            "DB_INSIDE_GIT_FORBIDDEN",
            f"Refusing to place live SQLite WAL ledger inside .git directory: {p}",
            exit_code=2,
        )
    return p


def normalize_depth(raw_depth: Optional[str]) -> str:
    s = str(raw_depth or DEPTH_L2).strip()
    prefix = s[:2].upper()
    if prefix in DEPTH_RANK:
        return prefix
    raise LedgerError("INVALID_DEPTH_LEVEL", f"Invalid depth_level '{raw_depth}' (expected L1..L4)", exit_code=1)


def slugify_cluster(raw_label: str) -> str:
    s = re.sub(r"[^a-z0-9._-]+", "-", str(raw_label or "").strip().lower()).strip("-._")
    digest = hashlib.sha256(str(raw_label or "").encode("utf-8")).hexdigest()[:8]
    head = s[:48] if s else "cluster"
    return f"cluster://{head}-{digest}"


def canonicalize_key(entity_kind: str, display_path: str, canonical_key: Optional[str] = None) -> str:
    kind = str(entity_kind or "").strip()
    if kind not in ENTITY_KINDS:
        raise LedgerError("INVALID_ENTITY_KIND", f"Invalid entity_kind '{kind}' (expected physical_path|logical_cluster)", exit_code=1)
    if kind == "logical_cluster":
        if canonical_key and str(canonical_key).strip():
            return str(canonical_key).strip().lower()
        return slugify_cluster(display_path)
    raw = str(canonical_key or display_path or "").strip()
    if not raw:
        raise LedgerError("EMPTY_CANONICAL_PATH", "physical_path entry requires non-empty display_path", exit_code=1)
    try:
        resolved = os.path.realpath(raw) if os.path.lexists(raw) else os.path.abspath(os.path.normpath(raw))
    except OSError:
        resolved = os.path.abspath(os.path.normpath(raw))
    normed = os.path.normcase(resolved).rstrip("\\/")
    return normed.replace("\\", "/") if os.name != "nt" else normed


def is_synthetic_cluster_label(raw_path: str) -> bool:
    s = str(raw_path or "").strip()
    if not s:
        return True
    if any(tok in s for tok in ("*", "__internal_", " + ", " (")) and not os.path.lexists(s):
        return True
    return False


def connect_ledger(db_path: Path) -> sqlite3.Connection:
    resolved = resolve_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved), timeout=DEFAULT_BUSY_TIMEOUT_MS / 1000.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute(f"PRAGMA busy_timeout = {DEFAULT_BUSY_TIMEOUT_MS};")
    return conn


def init_ledger_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS audit_items (
            item_id                INTEGER PRIMARY KEY AUTOINCREMENT,
            scope_id               TEXT NOT NULL,
            entity_kind            TEXT NOT NULL CHECK (entity_kind IN ('physical_path', 'logical_cluster')),
            canonical_key          TEXT NOT NULL,
            display_path           TEXT NOT NULL,
            origin                 TEXT NOT NULL DEFAULT '',
            verdict                TEXT NOT NULL DEFAULT 'REVIEW',
            delete_tier            TEXT NOT NULL DEFAULT '',
            planned_action         TEXT NOT NULL DEFAULT 'Keep',
            recommended_target     TEXT NOT NULL DEFAULT '',
            size_bytes             INTEGER NOT NULL DEFAULT 0,
            nominal_reclaim_bytes  INTEGER NOT NULL DEFAULT 0,
            verified_reclaim_bytes INTEGER NOT NULL DEFAULT 0,
            file_count             INTEGER NOT NULL DEFAULT 0,
            oldest_date            TEXT NOT NULL DEFAULT '',
            newest_date            TEXT NOT NULL DEFAULT '',
            observed_mtime_iso     TEXT NOT NULL DEFAULT '',
            stale_on_disk          INTEGER NOT NULL DEFAULT 0,
            is_junction            INTEGER NOT NULL DEFAULT 0,
            risk_level             TEXT NOT NULL DEFAULT 'LOW',
            depth_level            TEXT NOT NULL CHECK (depth_level IN ('L1','L2','L3','L4')),
            file_evidence          TEXT NOT NULL DEFAULT '',
            dup_status             TEXT NOT NULL DEFAULT 'UNVERIFIED',
            wave_label             TEXT NOT NULL DEFAULT '',
            notes                  TEXT NOT NULL DEFAULT '',
            source_round           TEXT NOT NULL DEFAULT '',
            archived_at            TEXT,
            updated_at             TEXT NOT NULL,
            UNIQUE(scope_id, entity_kind, canonical_key)
        );

        CREATE TABLE IF NOT EXISTS audit_item_members (
            cluster_item_id        INTEGER NOT NULL REFERENCES audit_items(item_id),
            member_realpath        TEXT NOT NULL,
            member_size_bytes      INTEGER NOT NULL DEFAULT 0,
            sha256_prefix          TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (cluster_item_id, member_realpath)
        );

        CREATE TABLE IF NOT EXISTS inspection_rounds (
            round_id               TEXT PRIMARY KEY,
            scope_id               TEXT NOT NULL,
            actor                  TEXT NOT NULL,
            description            TEXT NOT NULL,
            recorded_at            TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS inspection_events (
            event_id               INTEGER PRIMARY KEY AUTOINCREMENT,
            round_id               TEXT NOT NULL REFERENCES inspection_rounds(round_id),
            item_id                INTEGER NOT NULL REFERENCES audit_items(item_id),
            depth_level            TEXT NOT NULL CHECK (depth_level IN ('L1','L2','L3','L4')),
            finding_summary        TEXT NOT NULL,
            is_correction          INTEGER NOT NULL DEFAULT 0,
            correction_reason      TEXT NOT NULL DEFAULT '',
            event_status           TEXT NOT NULL DEFAULT 'active' CHECK (event_status IN ('active', 'superseded')),
            supersedes_event_id    INTEGER REFERENCES inspection_events(event_id),
            patch_sha256           TEXT NOT NULL DEFAULT '',
            recorded_at            TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_audit_items_scope_depth ON audit_items(scope_id, depth_level);
        CREATE INDEX IF NOT EXISTS idx_audit_events_item_status ON inspection_events(item_id, event_status);
        """
    )


def register_round(
    conn: sqlite3.Connection,
    round_id: str,
    scope_id: str,
    actor: str = "@maintainer",
    description: str = "",
    recorded_at: Optional[str] = None,
) -> None:
    ts = recorded_at or _now_iso()
    safe_desc = redact_secrets(description)
    conn.execute(
        """
        INSERT INTO inspection_rounds (round_id, scope_id, actor, description, recorded_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(round_id) DO NOTHING
        """,
        (round_id, scope_id, actor, safe_desc, ts),
    )


def _compute_dual_reclaim(
    verdict: str,
    depth_level: str,
    dup_status: str,
    size_bytes: int,
    nominal_req: Optional[int],
    verified_req: Optional[int],
    is_correction: bool,
) -> Tuple[int, int]:
    v = str(verdict or "").strip().upper()
    if v == "KEEP_SSOT":
        return 0, 0
    nom = max(0, int(nominal_req if nominal_req is not None else 0))
    if verified_req is not None and int(verified_req) >= 0:
        ver_cand = int(verified_req)
        if depth_level == DEPTH_L4 and (dup_status in VERIFIED_SAFE_STATUSES or is_correction):
            ver = min(ver_cand, max(size_bytes, ver_cand) if size_bytes > 0 else ver_cand)
        else:
            ver = 0
    else:
        if depth_level == DEPTH_L4 and dup_status in VERIFIED_SAFE_STATUSES:
            ver = nom if nom > 0 else max(0, int(size_bytes))
        else:
            ver = 0
    return nom, ver


def upsert_item(
    conn: sqlite3.Connection,
    item: Dict[str, Any],
    *,
    scope_id: str,
    round_id: str,
    actor: str = "@maintainer",
    is_correction: bool = False,
    correction_reason: str = "",
    patch_sha256: str = "",
    manage_tx: bool = True,
) -> Dict[str, Any]:
    """Upsert 1 item into audit_items + append inspection_events atomically without DELETE SQL."""
    raw_display = str(item.get("display_path") or item.get("path") or item.get("raw_path") or "").strip()
    if not raw_display:
        raise LedgerError("MISSING_DISPLAY_PATH", "Item missing display_path/path", exit_code=1)

    ent_kind = str(item.get("entity_kind") or ("logical_cluster" if is_synthetic_cluster_label(raw_display) else "physical_path"))
    ckey = canonicalize_key(ent_kind, raw_display, item.get("canonical_key"))
    depth_lvl = normalize_depth(item.get("depth_level"))
    dup_status = str(item.get("dup_status") or "UNVERIFIED").strip()
    verdict = str(item.get("verdict") or "REVIEW").strip()
    planned_action = str(item.get("planned_action") or item.get("action") or "Keep").strip()
    size_bytes = max(0, int(item.get("size_bytes") or 0))
    nom_req = item.get("nominal_reclaim_bytes")
    if nom_req is None:
        nom_req = item.get("reclaimable_bytes_on_c")
    ver_req = item.get("verified_reclaim_bytes")

    nom_b, ver_b = _compute_dual_reclaim(
        verdict, depth_lvl, dup_status, size_bytes,
        int(nom_req) if nom_req is not None else None,
        int(ver_req) if ver_req is not None else None,
        is_correction,
    )

    safe_ev = redact_secrets(item.get("file_evidence") or item.get("evidence") or "")
    safe_notes = redact_secrets(item.get("notes") or "")
    safe_reason = redact_secrets(correction_reason)
    now_iso = _now_iso()

    if manage_tx:
        conn.execute("BEGIN IMMEDIATE;")
    try:
        register_round(
            conn,
            round_id=round_id,
            scope_id=scope_id,
            actor=actor,
            description=str(item.get("round_description") or f"Ingested round {round_id}"),
            recorded_at=now_iso,
        )

        existing = conn.execute(
            """
            SELECT item_id, depth_level, origin, delete_tier, recommended_target, file_count,
                   oldest_date, newest_date, observed_mtime_iso, is_junction, risk_level,
                   wave_label, planned_action, dup_status, verdict, nominal_reclaim_bytes,
                   verified_reclaim_bytes, file_evidence, notes, size_bytes
            FROM audit_items
            WHERE scope_id = ? AND entity_kind = ? AND canonical_key = ?
            """,
            (scope_id, ent_kind, ckey),
        ).fetchone()

        superseded_count = 0
        prior_active_id: Optional[int] = None

        if existing is not None:
            item_id = int(existing["item_id"])
            old_depth = existing["depth_level"]
            old_rank = DEPTH_RANK[old_depth]
            new_rank = DEPTH_RANK[depth_lvl]

            eff_verdict = verdict if ("verdict" in item and item["verdict"]) else existing["verdict"]
            eff_action = planned_action if ("planned_action" in item or "action" in item) else existing["planned_action"]
            eff_dup = dup_status if ("dup_status" in item and item["dup_status"]) else existing["dup_status"]
            eff_size = size_bytes if ("size_bytes" in item and item["size_bytes"] is not None) else int(existing["size_bytes"])

            # Monotonic Depth Guard: block depth regression or unapproved L4 mutation
            if new_rank < old_rank:
                if not (is_correction and safe_reason.strip()):
                    raise LedgerError(
                        "MONOTONIC_DEPTH_VIOLATION",
                        f"Blocked depth downgrade {old_depth} -> {depth_lvl} on '{raw_display}' without --correction + reason.",
                        exit_code=2,
                        details={"canonical_key": ckey, "old_depth": old_depth, "new_depth": depth_lvl},
                    )
            elif old_depth == DEPTH_L4 and not (is_correction and safe_reason.strip()):
                mutated_action = ("planned_action" in item or "action" in item) and eff_action != existing["planned_action"]
                mutated_dup = "dup_status" in item and eff_dup != existing["dup_status"]
                if mutated_action or mutated_dup:
                    raise LedgerError(
                        "MONOTONIC_DEPTH_VIOLATION",
                        f"Blocked L4 finding mutation on '{raw_display}' without --correction + reason.",
                        exit_code=2,
                        details={"canonical_key": ckey, "old_action": existing["planned_action"], "new_action": eff_action},
                    )

            eff_nom_req = int(nom_req) if nom_req is not None else int(existing["nominal_reclaim_bytes"])
            eff_ver_req = int(ver_req) if ver_req is not None else (
                int(existing["verified_reclaim_bytes"]) if not (is_correction or eff_dup in VERIFIED_SAFE_STATUSES or eff_verdict == "KEEP_SSOT") else None
            )
            nom_b, ver_b = _compute_dual_reclaim(
                eff_verdict, depth_lvl, eff_dup, eff_size,
                eff_nom_req,
                eff_ver_req,
                is_correction,
            )

            eff_origin = redact_secrets(item["origin"]) if ("origin" in item and item["origin"] is not None) else existing["origin"]
            eff_tier = str(item["delete_tier"]) if ("delete_tier" in item and item["delete_tier"] is not None) else existing["delete_tier"]
            eff_target = redact_secrets(item["recommended_target"]) if ("recommended_target" in item and item["recommended_target"] is not None) else existing["recommended_target"]
            eff_fcount = max(0, int(item["file_count"])) if ("file_count" in item and item["file_count"] is not None) else int(existing["file_count"])
            eff_oldest = str(item["oldest_date"]) if ("oldest_date" in item and item["oldest_date"] is not None) else existing["oldest_date"]
            eff_newest = str(item["newest_date"]) if ("newest_date" in item and item["newest_date"] is not None) else existing["newest_date"]
            eff_junc = (1 if item["is_junction"] else 0) if ("is_junction" in item and item["is_junction"] is not None) else int(existing["is_junction"])
            eff_risk = str(item["risk_level"]) if ("risk_level" in item and item["risk_level"] is not None) else existing["risk_level"]
            eff_wave = str(item["wave_label"]) if ("wave_label" in item and item["wave_label"] is not None) else existing["wave_label"]

            merged_notes = existing["notes"] or ""
            add_n = redact_secrets(item.get("notes_append") or "")
            if safe_notes and safe_notes not in merged_notes:
                merged_notes = (merged_notes + " | " + safe_notes).strip(" |") if not item.get("replace_notes") else safe_notes
            elif add_n and add_n not in merged_notes:
                merged_notes = (merged_notes + " | " + add_n).strip(" |")

            obs_mtime = str(item.get("observed_mtime_iso") or "")
            conn.execute(
                """
                UPDATE audit_items
                SET display_path = ?, origin = ?, verdict = ?, delete_tier = ?,
                    planned_action = ?, recommended_target = ?, size_bytes = ?,
                    nominal_reclaim_bytes = ?, verified_reclaim_bytes = ?, file_count = ?,
                    oldest_date = ?, newest_date = ?, observed_mtime_iso = COALESCE(NULLIF(?, ''), observed_mtime_iso),
                    stale_on_disk = CASE WHEN ? != '' THEN 0 ELSE stale_on_disk END,
                    is_junction = ?, risk_level = ?, depth_level = ?, file_evidence = ?,
                    dup_status = ?, wave_label = ?, notes = ?, source_round = ?, updated_at = ?
                WHERE item_id = ?
                """,
                (
                    redact_secrets(raw_display),
                    eff_origin,
                    eff_verdict,
                    eff_tier,
                    eff_action,
                    eff_target,
                    eff_size,
                    nom_b,
                    ver_b,
                    eff_fcount,
                    eff_oldest,
                    eff_newest,
                    obs_mtime,
                    obs_mtime,
                    eff_junc,
                    eff_risk,
                    depth_lvl,
                    safe_ev or existing["file_evidence"],
                    eff_dup,
                    eff_wave,
                    merged_notes,
                    round_id,
                    now_iso,
                    item_id,
                ),
            )
            if is_correction:
                prev_row = conn.execute(
                    "SELECT event_id FROM inspection_events WHERE item_id = ? AND event_status = 'active' ORDER BY event_id DESC LIMIT 1",
                    (item_id,),
                ).fetchone()
                if prev_row is not None:
                    prior_active_id = int(prev_row["event_id"])
                cur_sup = conn.execute(
                    "UPDATE inspection_events SET event_status = 'superseded' WHERE item_id = ? AND event_status = 'active'",
                    (item_id,),
                )
                superseded_count = cur_sup.rowcount
        else:
            cur_ins = conn.execute(
                """
                INSERT INTO audit_items (
                    scope_id, entity_kind, canonical_key, display_path, origin, verdict,
                    delete_tier, planned_action, recommended_target, size_bytes,
                    nominal_reclaim_bytes, verified_reclaim_bytes, file_count,
                    oldest_date, newest_date, observed_mtime_iso, stale_on_disk,
                    is_junction, risk_level, depth_level, file_evidence, dup_status,
                    wave_label, notes, source_round, archived_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    scope_id,
                    ent_kind,
                    ckey,
                    redact_secrets(raw_display),
                    redact_secrets(item.get("origin") or ""),
                    verdict,
                    str(item.get("delete_tier") or ""),
                    planned_action,
                    redact_secrets(item.get("recommended_target") or ""),
                    size_bytes,
                    nom_b,
                    ver_b,
                    max(0, int(item.get("file_count") or 0)),
                    str(item.get("oldest_date") or ""),
                    str(item.get("newest_date") or ""),
                    str(item.get("observed_mtime_iso") or ""),
                    1 if item.get("is_junction") else 0,
                    str(item.get("risk_level") or "LOW"),
                    depth_lvl,
                    safe_ev,
                    dup_status,
                    str(item.get("wave_label") or ""),
                    safe_notes,
                    round_id,
                    now_iso,
                ),
            )
            item_id = int(cur_ins.lastrowid)

        # Optional member physical paths for logical_cluster
        members = item.get("members") or []
        if isinstance(members, list):
            for mem in members:
                if isinstance(mem, str):
                    m_real = canonicalize_key("physical_path", mem)
                    m_sz = 0
                    m_sha = ""
                elif isinstance(mem, dict) and mem.get("path"):
                    m_real = canonicalize_key("physical_path", str(mem["path"]))
                    m_sz = max(0, int(mem.get("size_bytes") or 0))
                    m_sha = str(mem.get("sha256_prefix") or "")
                else:
                    continue
                conn.execute(
                    """
                    INSERT INTO audit_item_members (cluster_item_id, member_realpath, member_size_bytes, sha256_prefix)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(cluster_item_id, member_realpath) DO UPDATE SET
                        member_size_bytes = excluded.member_size_bytes,
                        sha256_prefix = excluded.sha256_prefix
                    """,
                    (item_id, m_real, m_sz, m_sha),
                )

        summary_txt = safe_ev or f"{depth_lvl} | {planned_action} | {dup_status}"
        cur_ev = conn.execute(
            """
            INSERT INTO inspection_events (
                round_id, item_id, depth_level, finding_summary, is_correction,
                correction_reason, event_status, supersedes_event_id, patch_sha256, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
            """,
            (
                round_id,
                item_id,
                depth_lvl,
                summary_txt,
                1 if is_correction else 0,
                safe_reason,
                prior_active_id,
                patch_sha256,
                now_iso,
            ),
        )
        if manage_tx:
            conn.execute("COMMIT;")
        return {
            "item_id": item_id,
            "canonical_key": ckey,
            "entity_kind": ent_kind,
            "depth_level": depth_lvl,
            "nominal_reclaim_bytes": nom_b,
            "verified_reclaim_bytes": ver_b,
            "superseded_events": superseded_count,
            "event_id": int(cur_ev.lastrowid),
        }
    except Exception:
        if manage_tx:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
        raise


def validate_patch_payload(payload: Any) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise LedgerError("INVALID_PATCH_SCHEMA", "Patch JSON must be an object", exit_code=1)
    if str(payload.get("schema_version") or "") != "1.0":
        raise LedgerError("INVALID_PATCH_SCHEMA", "Patch JSON must declare schema_version='1.0'", exit_code=1)
    for req in ("round_id", "scope_id", "items"):
        if req not in payload or not payload[req]:
            raise LedgerError("INVALID_PATCH_SCHEMA", f"Patch JSON missing required '{req}'", exit_code=1)
    if not isinstance(payload["items"], list):
        raise LedgerError("INVALID_PATCH_SCHEMA", "'items' must be a list", exit_code=1)
    return payload


def stage_merge(
    conn: sqlite3.Connection,
    patch_paths: Iterable[Path],
    dry_run: bool = True,
) -> Dict[str, Any]:
    """Validate and merge staged sub-agent JSON patch files atomically under BEGIN IMMEDIATE."""
    loaded_patches: List[Tuple[Path, str, Dict[str, Any]]] = []
    for pp in patch_paths:
        p = Path(pp)
        if not p.is_file():
            raise LedgerError("PATCH_NOT_FOUND", f"Patch file not found: {p}", exit_code=1)
        raw_bytes = p.read_bytes()
        sha = hashlib.sha256(raw_bytes).hexdigest()
        data = validate_patch_payload(json.loads(raw_bytes.decode("utf-8")))
        loaded_patches.append((p, sha, data))

    results: List[Dict[str, Any]] = []
    conn.execute("BEGIN IMMEDIATE;")
    try:
        for p, sha, data in loaded_patches:
            rid = str(data["round_id"])
            sid = str(data["scope_id"])
            actor = str(data.get("actor") or "@SubAgent")
            default_corr = bool(data.get("is_correction", False))
            default_reason = str(data.get("correction_reason") or "")
            for it in data["items"]:
                if not isinstance(it, dict):
                    raise LedgerError("INVALID_PATCH_SCHEMA", f"Item entry in {p.name} must be dict", exit_code=1)
                it_corr = bool(it.get("is_correction", default_corr))
                it_reason = str(it.get("correction_reason") or default_reason)
                res = upsert_item(
                    conn,
                    it,
                    scope_id=sid,
                    round_id=rid,
                    actor=actor,
                    is_correction=it_corr,
                    correction_reason=it_reason,
                    patch_sha256=sha,
                    manage_tx=False,
                )
                results.append({"patch_file": p.name, "patch_sha256": sha, **res})
        if dry_run:
            conn.execute("ROLLBACK;")
        else:
            conn.execute("COMMIT;")
    except Exception:
        try:
            conn.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise

    return {
        "status": "ok",
        "dry_run": dry_run,
        "patch_count": len(loaded_patches),
        "upserted_count": len(results),
        "results": results,
    }


def _stat_mtime_iso(path_obj: Path) -> Tuple[bool, str, int]:
    try:
        st = os.lstat(str(path_obj))
        dt = datetime.datetime.fromtimestamp(st.st_mtime, tz=datetime.timezone(datetime.timedelta(hours=7))).isoformat(timespec="seconds")
        return True, dt, int(st.st_size)
    except OSError:
        return False, "", 0


def check_stale_on_disk(conn: sqlite3.Connection, scope_id: Optional[str] = None) -> Dict[str, Any]:
    """Compare verified L4 physical paths against current filesystem mtime/existence."""
    sql = (
        "SELECT item_id, scope_id, display_path, observed_mtime_iso, size_bytes, depth_level "
        "FROM audit_items WHERE archived_at IS NULL AND entity_kind = 'physical_path' AND depth_level = 'L4'"
    )
    params: List[Any] = []
    if scope_id:
        sql += " AND scope_id = ?"
        params.append(scope_id)

    rows = conn.execute(sql, params).fetchall()
    stale_items: List[Dict[str, Any]] = []
    now_iso = _now_iso()

    conn.execute("BEGIN IMMEDIATE;")
    try:
        for r in rows:
            obs = str(r["observed_mtime_iso"] or "").strip()
            if not obs:
                continue
            p = Path(r["display_path"])
            exists, cur_mtime, cur_size = _stat_mtime_iso(p)
            is_stale = False
            reason = ""
            if not exists:
                is_stale = True
                reason = "missing_on_disk"
            elif cur_mtime != obs:
                is_stale = True
                reason = f"mtime_changed ({obs} -> {cur_mtime})"
            elif p.is_file() and int(r["size_bytes"] or 0) != cur_size:
                is_stale = True
                reason = f"size_changed ({r['size_bytes']} -> {cur_size})"

            if is_stale:
                conn.execute(
                    "UPDATE audit_items SET stale_on_disk = 1, updated_at = ? WHERE item_id = ?",
                    (now_iso, int(r["item_id"])),
                )
                stale_items.append(
                    {
                        "item_id": int(r["item_id"]),
                        "scope_id": r["scope_id"],
                        "display_path": r["display_path"],
                        "observed_mtime_iso": obs,
                        "current_mtime_iso": cur_mtime,
                        "reason": reason,
                    }
                )
        conn.execute("COMMIT;")
    except Exception:
        try:
            conn.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise

    return {
        "status": "ok",
        "checked_l4_physical": len(rows),
        "stale_count": len(stale_items),
        "stale_items": stale_items,
    }


def query_items(
    conn: sqlite3.Connection,
    scope_id: Optional[str] = None,
    depth_level: Optional[str] = None,
    stale_only: bool = False,
    limit: int = 200,
) -> Dict[str, Any]:
    clauses = ["archived_at IS NULL"]
    params: List[Any] = []
    if scope_id:
        clauses.append("scope_id = ?")
        params.append(scope_id)
    if depth_level:
        clauses.append("depth_level = ?")
        params.append(normalize_depth(depth_level))
    if stale_only:
        clauses.append("stale_on_disk = 1")

    where_sql = " WHERE " + " AND ".join(clauses)
    rows = conn.execute(
        f"SELECT * FROM audit_items{where_sql} ORDER BY size_bytes DESC, item_id ASC LIMIT ?",
        params + [max(1, int(limit))],
    ).fetchall()
    totals = conn.execute(
        f"""
        SELECT COUNT(*) AS cnt,
               COALESCE(SUM(size_bytes), 0) AS total_size,
               COALESCE(SUM(nominal_reclaim_bytes), 0) AS total_nominal,
               COALESCE(SUM(verified_reclaim_bytes), 0) AS total_verified
        FROM audit_items{where_sql}
        """,
        params,
    ).fetchone()
    return {
        "status": "ok",
        "count": int(totals["cnt"]),
        "total_size_bytes": int(totals["total_size"]),
        "nominal_reclaim_bytes": int(totals["total_nominal"]),
        "verified_reclaim_bytes": int(totals["total_verified"]),
        "items": [dict(r) for r in rows],
    }
