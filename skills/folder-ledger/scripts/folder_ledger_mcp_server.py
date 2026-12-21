#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
folder_ledger_mcp_server.py - Layer 2A JSON-RPC 2.0 Stdio MCP Server (0 external SDK).

Exposes 6 Zero-Overlap Verb-Family tools with strict allowlist schemas:
- folder_ledger_doctor
- folder_ledger_scan
- folder_ledger_links
- folder_ledger_ledger
- folder_ledger_index
- folder_ledger_relocate (confirm=false default -> dry-run only)

Supports `--self-test --json` and fuzz-resilient NDJSON stdio framing.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List, Optional

if sys.platform == "win32":
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8")
        except Exception:
            pass

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from core_engine.anchor_guard import check_path_collisions, collect_live_anchors, redact_secrets, verify_merged_audio_before_chunk_purge  # noqa: E402
from core_engine.forensic_census import scan_directory_census  # noqa: E402
from core_engine.ledger_compiler import compile_from_ledger  # noqa: E402
from core_engine.ledger_db import (  # noqa: E402
    LedgerError,
    check_stale_on_disk,
    connect_ledger,
    init_ledger_schema,
    query_items,
    resolve_db_path,
    stage_merge,
    upsert_item,
)
import folder_ledger_cli as cli_mod  # noqa: E402

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "folder-ledger-mcp", "version": "1.0.1"}

FORBIDDEN_CREDENTIAL_KEYS = {
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "client_secret",
    "secret",
    "secret_key",
    "password",
    "passwd",
    "cookie",
    "cookies",
    "private_key",
    "session_cookie",
    "auth_token",
}

TOOLS_SPEC: List[Dict[str, Any]] = [
    {
        "name": "folder_ledger_doctor",
        "description": "Read-only diagnostics: inspect runtime DB, check live anchors/Junctions/media-chunk gate, or audit Junction integrity.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "action": {"type": "string", "enum": ["inspect", "check_anchors", "audit_junctions"], "default": "inspect"},
                "workspace": {"type": "string"},
                "db_path": {"type": "string"},
                "targets": {"type": "array", "items": {"type": "string"}},
                "no_os_runtime": {"type": "boolean", "default": True},
                "strict": {"type": "boolean", "default": False},
            },
            "required": ["action"],
        },
    },
    {
        "name": "folder_ledger_scan",
        "description": "Read-only workspace & disk scans: workspace SoC census, _TEMP/ list, stale Sprints, stray dirs, unindexed MDs, schema, or forensic disk census.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["workspace", "temp", "stale_sprints", "stray_dirs", "unindexed", "schema", "machine"],
                },
                "workspace": {"type": "string"},
                "target": {"type": "string"},
                "max_depth": {"type": "integer", "default": 3},
                "days": {"type": "integer", "default": 14},
                "scope": {"type": "string", "enum": ["domains", "all-ssot"], "default": "domains"},
                "strict_ontology": {"type": "boolean", "default": False},
                "min_large_mb": {"type": "number", "default": 100},
                "min_dup_mb": {"type": "number", "default": 10},
                "no_secrets": {"type": "boolean", "default": False},
                "export_xlsx": {"type": "string"},
                "json_out": {"type": "string"},
                "deep": {"type": "boolean", "default": False},
            },
            "required": ["action"],
        },
    },
    {
        "name": "folder_ledger_links",
        "description": "Audit Markdown link graph or rewrite links from move-map JSON (rewrite defaults to confirm=false dry-run).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "action": {"type": "string", "enum": ["audit", "rewrite"]},
                "workspace": {"type": "string"},
                "target": {"type": "string"},
                "map_path": {"type": "string"},
                "wave": {"type": "string"},
                "max_depth": {"type": "integer", "default": 10},
                "strict": {"type": "boolean", "default": False},
                "confirm": {"type": "boolean", "default": False},
            },
            "required": ["action"],
        },
    },
    {
        "name": "folder_ledger_ledger",
        "description": "Operate living SQLite WAL audit ledger: init, query, upsert (with Monotonic Depth Guard), stage_merge, check_stale, compile MD/Excel.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "action": {"type": "string", "enum": ["init", "query", "upsert", "stage_merge", "check_stale", "compile"]},
                "db_path": {"type": "string"},
                "scope_id": {"type": "string"},
                "round_id": {"type": "string"},
                "actor": {"type": "string", "default": "@maintainer"},
                "depth_level": {"type": "string", "enum": ["L1", "L2", "L3", "L4"]},
                "item": {"type": "object"},
                "patch_paths": {"type": "array", "items": {"type": "string"}},
                "is_correction": {"type": "boolean", "default": False},
                "correction_reason": {"type": "string", "default": ""},
                "out_md": {"type": "string"},
                "out_xlsx": {"type": "string"},
                "stale_only": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "default": 200},
                "confirm": {"type": "boolean", "default": False},
            },
            "required": ["action"],
        },
    },
    {
        "name": "folder_ledger_index",
        "description": "Generate standard INDEX.md with YAML frontmatter and coordinate system.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "workspace": {"type": "string"},
                "target": {"type": "string"},
                "title": {"type": "string"},
                "summary": {"type": "string"},
                "confirm": {"type": "boolean", "default": False},
            },
            "required": ["target"],
        },
    },
    {
        "name": "folder_ledger_relocate",
        "description": "Plan cleanup, move, quarantine (0-Delete), archive Sprint, or rollback. Always defaults to confirm=false (dry-run preview).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "action": {"type": "string", "enum": ["plan_clean", "move", "quarantine", "archive_sprint", "rollback"]},
                "workspace": {"type": "string"},
                "targets": {"type": "array", "items": {"type": "string"}},
                "source": {"type": "string"},
                "dest": {"type": "string"},
                "manifest_path": {"type": "string"},
                "sprint_id": {"type": "string"},
                "reason": {"type": "string", "default": "Directory hygiene cleanup"},
                "rewrite_links": {"type": "boolean", "default": False},
                "case_rename": {"type": "boolean", "default": False},
                "no_os_runtime": {"type": "boolean", "default": True},
                "confirm": {"type": "boolean", "default": False},
            },
            "required": ["action"],
        },
    },
]


def _run_cli_capture(argv: List[str]) -> Dict[str, Any]:
    buf = io.StringIO()
    exit_code = 0
    try:
        with redirect_stdout(buf):
            cli_mod.main(argv + ["--no-telemetry"])
    except SystemExit as exc:
        exit_code = int(exc.code) if isinstance(exc.code, int) else 1
    raw = buf.getvalue().strip()
    try:
        parsed = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        parsed = {"raw_output": redact_secrets(raw)}
    return {"exit_code": exit_code, "data": parsed}


def _dispatch_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(args, dict):
        raise LedgerError("INVALID_ARGUMENTS", "Tool arguments must be an object", exit_code=1)
    bad_keys = sorted(k for k in args if str(k).lower() in FORBIDDEN_CREDENTIAL_KEYS)
    if bad_keys:
        raise LedgerError("CREDENTIAL_ARG_FORBIDDEN", f"Credential-like argument rejected: {bad_keys}", exit_code=2)

    ws = args.get("workspace")
    ws_flags = ["-w", str(ws)] if ws else []

    if name == "folder_ledger_doctor":
        act = str(args.get("action") or "inspect")
        if act == "inspect":
            argv = [*ws_flags, "doctor", "inspect", "--json"]
            if args.get("db_path"):
                argv += ["--db", str(args["db_path"])]
            return _run_cli_capture(argv)
        if act == "check_anchors":
            argv = [*ws_flags, "check-anchors", "--json"]
            if args.get("db_path"):
                argv += ["--db", str(args["db_path"])]
            if args.get("no_os_runtime", True):
                argv.append("--no-os-runtime")
            if args.get("strict"):
                argv.append("--strict")
            argv.extend(str(t) for t in (args.get("targets") or []))
            return _run_cli_capture(argv)
        if act == "audit_junctions":
            argv = [*ws_flags, "audit-junctions", "--json"]
            if args.get("strict"):
                argv.append("--strict")
            return _run_cli_capture(argv)
        raise LedgerError("UNKNOWN_ACTION", f"Unsupported doctor action: {act}", exit_code=1)

    if name == "folder_ledger_scan":
        act = str(args.get("action") or "")
        mapping = {
            "workspace": "scan",
            "temp": "scan-temp",
            "stale_sprints": "check-stale",
            "stray_dirs": "audit-stray-dirs",
            "unindexed": "find-unindexed",
            "schema": "validate-schema",
            "machine": "audit-machine",
        }
        if act not in mapping:
            raise LedgerError("UNKNOWN_ACTION", f"Unsupported scan action: {act}", exit_code=1)
        argv = [*ws_flags, mapping[act], "--json"]
        if act in ("workspace", "unindexed", "machine"):
            argv += ["--max-depth", str(int(args.get("max_depth", 3)))]
        if act == "stray_dirs":
            argv += ["--max-depth", str(int(args.get("max_depth", 3)))]
            if args.get("deep"):
                argv.append("--deep")
        if act == "stale_sprints":
            argv += ["--days", str(int(args.get("days", 14)))]
        if act == "schema":
            argv += ["--scope", str(args.get("scope", "domains"))]
            if args.get("strict_ontology"):
                argv.append("--strict-ontology")
        if act == "machine":
            if not args.get("target"):
                raise LedgerError("MISSING_TARGET", "scan(action='machine') requires 'target'", exit_code=1)
            argv += [
                "--target", str(args["target"]),
                "--min-large-mb", str(float(args.get("min_large_mb", 100))),
                "--min-dup-mb", str(float(args.get("min_dup_mb", 10))),
            ]
            if args.get("no_secrets"):
                argv.append("--no-secrets")
            if args.get("export_xlsx"):
                argv += ["--export-xlsx", str(args["export_xlsx"])]
        if args.get("json_out"):
            argv += ["--json-out", str(args["json_out"])]
        return _run_cli_capture(argv)

    if name == "folder_ledger_links":
        act = str(args.get("action") or "")
        if act == "audit":
            max_d = int(args.get("max_depth", 10))
            if not args.get("target") and max_d > 2:
                raise LedgerError(
                    "TARGET_REQUIRED_FOR_MCP_AUDIT",
                    "Provide 'target' subdir/file (or set max_depth <= 2) to prevent blocking stdio MCP on large workspaces.",
                    exit_code=1,
                )
            argv = [*ws_flags, "audit-links", "--max-depth", str(max_d), "--json"]
            if args.get("target"):
                argv += ["--target", str(args["target"])]
            if args.get("strict"):
                argv.append("--strict")
            return _run_cli_capture(argv)
        if act == "rewrite":
            if not args.get("map_path"):
                raise LedgerError("MISSING_MAP", "links(action='rewrite') requires 'map_path'", exit_code=1)
            confirm = bool(args.get("confirm", False))
            argv = [*ws_flags, "rewrite-links", "--map", str(args["map_path"]), "--max-depth", str(int(args.get("max_depth", 10))), "--json"]
            if args.get("wave"):
                argv += ["--wave", str(args["wave"])]
            if not confirm:
                argv.append("--dry-run")
            return _run_cli_capture(argv)
        raise LedgerError("UNKNOWN_ACTION", f"Unsupported links action: {act}", exit_code=1)

    if name == "folder_ledger_ledger":
        act = str(args.get("action") or "")
        db_p = resolve_db_path(args.get("db_path"))
        conn = connect_ledger(db_p)
        try:
            init_ledger_schema(conn)
            if act == "init":
                return {"status": "ok", "db_path": str(db_p)}
            if act == "query":
                return {"db_path": str(db_p), **query_items(conn, scope_id=args.get("scope_id"), depth_level=args.get("depth_level"), stale_only=bool(args.get("stale_only", False)), limit=int(args.get("limit", 200)))}
            if act == "upsert":
                it = args.get("item")
                if not isinstance(it, dict):
                    raise LedgerError("MISSING_ITEM", "ledger(action='upsert') requires 'item' object", exit_code=1)
                res = upsert_item(
                    conn,
                    it,
                    scope_id=str(args.get("scope_id") or "DEFAULT"),
                    round_id=str(args.get("round_id") or "ROUND-MCP"),
                    actor=str(args.get("actor") or "@maintainer"),
                    is_correction=bool(args.get("is_correction", False)),
                    correction_reason=str(args.get("correction_reason") or ""),
                )
                return {"status": "ok", "db_path": str(db_p), **res}
            if act == "stage_merge":
                patches = [Path(p) for p in (args.get("patch_paths") or [])]
                if not patches:
                    raise LedgerError("MISSING_PATCHES", "ledger(action='stage_merge') requires 'patch_paths'", exit_code=1)
                dry = not bool(args.get("confirm", False))
                return {"db_path": str(db_p), **stage_merge(conn, patches, dry_run=dry)}
            if act == "check_stale":
                return {"db_path": str(db_p), **check_stale_on_disk(conn, scope_id=args.get("scope_id"))}
            if act == "compile":
                out_md = Path(args["out_md"]) if args.get("out_md") else None
                out_xl = Path(args["out_xlsx"]) if args.get("out_xlsx") else None
                if out_md is None and out_xl is None:
                    raise LedgerError("MISSING_COMPILE_OUTPUT", "Provide out_md and/or out_xlsx", exit_code=1)
                return compile_from_ledger(db_p, out_md=out_md, out_xlsx=out_xl, scope_id=args.get("scope_id"))
        finally:
            conn.close()
        raise LedgerError("UNKNOWN_ACTION", f"Unsupported ledger action: {act}", exit_code=1)

    if name == "folder_ledger_index":
        target = args.get("target")
        if not target:
            raise LedgerError("MISSING_TARGET", "index requires 'target'", exit_code=1)
        if not bool(args.get("confirm", False)):
            return {"status": "ok", "dry_run": True, "target": str(target), "message": "Set confirm=true to write INDEX.md"}
        argv = [*ws_flags, "generate-index", str(target), "--json"]
        if args.get("title"):
            argv += ["--title", str(args["title"])]
        if args.get("summary"):
            argv += ["--summary", str(args["summary"])]
        return _run_cli_capture(argv)

    if name == "folder_ledger_relocate":
        act = str(args.get("action") or "")
        confirm = bool(args.get("confirm", False))
        if act == "plan_clean":
            argv = [*ws_flags, "plan-clean", "--json"]
            if args.get("no_os_runtime", True):
                argv.append("--no-os-runtime")
            return _run_cli_capture(argv)
        if act == "quarantine":
            tgts = [str(t) for t in (args.get("targets") or [])]
            if not tgts:
                raise LedgerError("MISSING_TARGETS", "relocate(action='quarantine') requires 'targets'", exit_code=1)
            argv = [*ws_flags, "quarantine", *tgts, "--reason", str(args.get("reason") or "MCP quarantine"), "--json"]
            if args.get("no_os_runtime", True):
                argv.append("--no-os-runtime")
            if not confirm:
                argv.append("--dry-run")
            return _run_cli_capture(argv)
        if act == "move":
            if not args.get("source") or not args.get("dest"):
                raise LedgerError("MISSING_SOURCE_DEST", "relocate(action='move') requires 'source' and 'dest'", exit_code=1)
            argv = [*ws_flags, "move", "--source", str(args["source"]), "--dest", str(args["dest"]), "--json"]
            if args.get("rewrite_links"):
                argv.append("--rewrite-links")
            if args.get("case_rename"):
                argv.append("--case-rename")
            if not confirm:
                argv.append("--dry-run")
            return _run_cli_capture(argv)
        if act == "archive_sprint":
            if not args.get("source"):
                raise LedgerError("MISSING_SOURCE", "relocate(action='archive_sprint') requires 'source'", exit_code=1)
            argv = [*ws_flags, "archive-sprint", "--source", str(args["source"]), "--json"]
            if args.get("sprint_id"):
                argv += ["--sprint-id", str(args["sprint_id"])]
            if not confirm:
                argv.append("--dry-run")
            return _run_cli_capture(argv)
        if act == "rollback":
            if not args.get("manifest_path"):
                raise LedgerError("MISSING_MANIFEST", "relocate(action='rollback') requires 'manifest_path'", exit_code=1)
            argv = [*ws_flags, "rollback", "--manifest", str(args["manifest_path"]), "--json"]
            if not confirm:
                argv.append("--dry-run")
            return _run_cli_capture(argv)
        raise LedgerError("UNKNOWN_ACTION", f"Unsupported relocate action: {act}", exit_code=1)

    raise LedgerError("UNKNOWN_TOOL", f"Unknown MCP tool: {name}", exit_code=1)


def _jsonrpc_ok(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": redact_secrets(message)}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _handle_jsonrpc_message(msg: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(msg, dict):
        return _jsonrpc_err(None, -32600, "Invalid Request: top-level JSON value must be an object")

    req_id = msg.get("id")
    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _jsonrpc_err(req_id, -32600, "Invalid Request: missing string method") if req_id is not None else None

    if method == "notifications/initialized" or method.startswith("notifications/"):
        return None
    if method == "initialize":
        return _jsonrpc_ok(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            },
        )
    if method == "ping":
        return _jsonrpc_ok(req_id, {})
    if method == "tools/list":
        return _jsonrpc_ok(req_id, {"tools": TOOLS_SPEC})
    if method == "tools/call":
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            return _jsonrpc_err(req_id, -32602, "Invalid params")
        tname = params.get("name")
        targs = params.get("arguments") or {}
        if not isinstance(tname, str):
            return _jsonrpc_err(req_id, -32602, "Missing tool name")
        try:
            out = _dispatch_tool(tname, targs)
            is_err = isinstance(out, dict) and (
                int(out.get("exit_code", 0)) != 0
                or out.get("status") in ("error", "blocked", "failed")
                or (isinstance(out.get("data"), dict) and out["data"].get("status") in ("error", "blocked", "failed"))
            )
            return _jsonrpc_ok(
                req_id,
                {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}], "isError": bool(is_err)},
            )
        except LedgerError as exc:
            return _jsonrpc_ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps({"status": "error", "error": exc.error_code, "message": exc.message, "details": exc.details}, ensure_ascii=False)}],
                    "isError": True,
                },
            )
        except Exception as exc:
            return _jsonrpc_ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps({"status": "error", "error": type(exc).__name__, "message": redact_secrets(str(exc))}, ensure_ascii=False)}],
                    "isError": True,
                },
            )

    if req_id is None:
        return None
    return _jsonrpc_err(req_id, -32601, f"Method not found: {method}")


def run_self_test() -> Dict[str, Any]:
    """Run deterministic 0-mock self-test inside TemporaryDirectory."""
    with tempfile.TemporaryDirectory(prefix="folder_ledger_selftest_") as td:
        tmp = Path(td)
        db_p = tmp / "test_ledger.db"
        conn = connect_ledger(db_p)
        try:
            init_ledger_schema(conn)
            target_dir = tmp / "sample_assets"
            target_dir.mkdir(parents=True)
            (target_dir / "demo.txt").write_text("hello", encoding="utf-8")

            r1 = upsert_item(
                conn,
                {
                    "display_path": str(target_dir),
                    "verdict": "CANDIDATE_DELETE_QUARANTINE",
                    "planned_action": "Xóa",
                    "size_bytes": 1000,
                    "nominal_reclaim_bytes": 1000,
                    "depth_level": "L4",
                    "dup_status": "VERIFIED_100_DUP_SAFE",
                    "file_evidence": "Verified 100% duplicate",
                },
                scope_id="SELF_TEST",
                round_id="R1",
            )
            blocked = False
            try:
                upsert_item(
                    conn,
                    {
                        "display_path": str(target_dir),
                        "verdict": "CANDIDATE_DELETE_QUARANTINE",
                        "planned_action": "Keep",
                        "size_bytes": 1000,
                        "depth_level": "L2",
                    },
                    scope_id="SELF_TEST",
                    round_id="R2",
                )
            except LedgerError as exc:
                blocked = exc.error_code == "MONOTONIC_DEPTH_VIOLATION"
            if not blocked:
                raise RuntimeError("MonotonicDepthViolation failed to block L2 overwrite of L4")

            r_corr = upsert_item(
                conn,
                {
                    "display_path": str(target_dir),
                    "verdict": "REVIEW",
                    "planned_action": "Keep",
                    "size_bytes": 1000,
                    "nominal_reclaim_bytes": 0,
                    "verified_reclaim_bytes": 0,
                    "depth_level": "L4",
                    "dup_status": "CORRECTION_UNIQUE_FOUND",
                    "file_evidence": "Correction unique data found",
                },
                scope_id="SELF_TEST",
                round_id="R3",
                is_correction=True,
                correction_reason="Verified unique asset on spot check",
            )
            if r_corr["superseded_events"] < 1:
                raise RuntimeError("Correction failed to supersede prior event")
        finally:
            conn.close()

        comp = compile_from_ledger(
            db_p,
            out_md=tmp / "UNIFIED.md",
            out_xlsx=tmp / "REPORT.xlsx",
            scope_id="SELF_TEST",
        )
        # Verify tools/list & fuzz resilience via internal handler
        tlist = _handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tools = tlist["result"]["tools"]
        for td_spec in tools:
            props = td_spec.get("inputSchema", {}).get("properties", {})
            bad = [k for k in props if k.lower() in FORBIDDEN_CREDENTIAL_KEYS]
            if bad:
                raise RuntimeError(f"Credential arg exposed in {td_spec['name']}: {bad}")

    return {
        "status": "ok",
        "server": SERVER_INFO["name"],
        "version": SERVER_INFO["version"],
        "tools": len(TOOLS_SPEC),
        "monotonic_guard_ok": True,
        "superseded_events": r_corr["superseded_events"],
        "compiled_md_exists": comp["out_md"] is not None,
        "compiled_xlsx_exists": comp["out_xlsx"] is not None,
    }


def serve_stdio() -> None:
    for raw_line in sys.stdin:
        sline = raw_line.strip()
        if not sline:
            continue
        try:
            msg = json.loads(sline)
        except json.JSONDecodeError as exc:
            resp = _jsonrpc_err(None, -32700, f"Parse error: {exc}")
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        try:
            resp = _handle_jsonrpc_message(msg)
        except Exception as exc:
            req_id = msg.get("id") if isinstance(msg, dict) else None
            resp = _jsonrpc_err(req_id, -32603, f"Internal error: {exc}")
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="folder-ledger JSON-RPC 2.0 MCP Server")
    parser.add_argument("--self-test", action="store_true", help="Run isolated 0-mock self-test")
    parser.add_argument("--json", action="store_true", help="Emit JSON output for --self-test")
    args = parser.parse_args(argv)
    if args.self_test:
        res = run_self_test()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if res.get("status") == "ok" else 1)
    serve_stdio()


if __name__ == "__main__":
    main()
