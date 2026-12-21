---
name: folder-ledger
version: 1.1.0
license: MIT
description: "Reusable Layer 1+2 tool plugin for append-only SQLite WAL disk audit ledgers, symlink/NTFS Junction anchor guards, 0-Delete quarantine, Markdown link rewriting, and 5-column Executive Excel export. Use for mechanical ledger and filesystem operations."
argument-hint: "[doctor|scan|links|ledger|index|relocate] [--db <path>] [--workspace <dir>] [--json]"
user-invocable: true
compatibility: "Python 3.12+, openpyxl>=3.1.0 (for Excel export), Antigravity IDE, AAIF agentskills.io v1.0"
metadata:
  standard: "AAIF-agentskills.io"
  wrapper_kind: "live-state"
---

# `folder-ledger` — Disk Audit Ledger & Filesystem Safety Plugin (`v1.1.0`)

<identity>
`folder-ledger` is a **reusable `live-state` plugin (Layers 1 + 2A + 2B)** designed to serve multiple Layer 3 governance skills (such as [`folder`](../folder/SKILL.md)).
- **Layer 0 (Outside `.git`):** SQLite WAL database and backups live at `${PLUGIN_DATA}` (`~/.gemini/runtime_data/folder_ledger/`), never inside `.git/`.
- **Layer 1:** Separates `physical_path` (`realpath`) from `logical_cluster`, executes `0` SQL `DELETE` statements, enforces the Monotonic Depth Guard (`L4..L1`), compiles synchronized Markdown + 5-column Excel strictly from the DB, checks live anchors & sibling `merged*.wav` integrity, audits/rewrites Markdown links, and counts symlinks/NTFS Junctions as `0 B`.
- **Layer 2A:** `folder_ledger_cli.py` (`6` verb families + `18` legacy aliases) and `folder_ledger_mcp_server.py` (`6` allowlisted stdio MCP tools).
</identity>

<trigger_routing>
## 1. Six Verb Families & MCP Tools

| Verb Family (CLI / MCP) | Operations | Reference |
| :--- | :--- | :--- |
| **`doctor`** (`folder_ledger_doctor`) | `inspect`, `check-anchors`, `audit-junctions` | [`01_capability_and_risk_matrix.md`](references/01_capability_and_risk_matrix.md) |
| **`scan`** (`folder_ledger_scan`) | `workspace`, `temp`, `stale-sprints`, `stray-dirs`, `unindexed`, `schema`, `machine` | [`03_cli_and_mcp_protocol.md`](references/03_cli_and_mcp_protocol.md) |
| **`links`** (`folder_ledger_links`) | `audit`, `rewrite` (`target` or `max_depth <= 2` via MCP) | [`03_cli_and_mcp_protocol.md`](references/03_cli_and_mcp_protocol.md) |
| **`ledger`** (`folder_ledger_ledger`) | `init`, `upsert`, `stage-merge`, `query`, `check-stale`, `compile` | [`02_ledger_schema_and_patch_contract.md`](references/02_ledger_schema_and_patch_contract.md) |
| **`index`** (`folder_ledger_index`) | `generate` | [`standard_index_template.md`](templates/standard_index_template.md) |
| **`relocate`** (`folder_ledger_relocate`) | `plan-clean`, `move`, `batch-move`, `quarantine`, `archive-sprint`, `rollback` | [`01_capability_and_risk_matrix.md`](references/01_capability_and_risk_matrix.md) |

```bash
python skills/folder-ledger/scripts/folder_ledger_cli.py doctor inspect --json
python skills/folder-ledger/scripts/folder_ledger_cli.py ledger stage-merge --input patch.json --json
python skills/folder-ledger/scripts/folder_ledger_cli.py ledger compile --scope DEMO --out-md ./tmp/out.md --out-xlsx ./tmp/out.xlsx --json
```
</trigger_routing>

<operating_rules>
## 2. Operational Guardrails (`Gotchas`)

1. **Monotonic Depth Guard & `0-Delete`:** Downgrading or changing conclusions of a verified `L4` item without `--correction --reason "..."` fails (`exit 2`, `MONOTONIC_DEPTH_VIOLATION`). Corrections mark prior events `superseded` rather than deleting rows.
2. **Stage-before-merge:** Sub-agents emit JSON patches with `schema_version: "1.0"`; dry-run `ledger stage-merge` first, then commit with `--confirm`.
3. **Dual reclaim metrics:** `KEEP_SSOT` always yields `0`; only verified-safe `L4` items count toward `verified_reclaim_bytes`.
4. **Preflight guards & safe defaults:** Run `check-anchors` (Junction `realpath` + active `sprint_log.db` + optional `FOLDER_LEDGER_TRACKER_CLI` + `merged*.wav` RIFF/WAVE gate) before `relocate quarantine`. Mutating MCP tools default to `confirm=false` and return `isError=true` on non-zero CLI exits.
5. **Config & secret hygiene:** Never pass raw secrets in tool arguments. Customize rules via `config/workspace_rules.json` or `<workspace>/.folder-ledger.json`; inspect [`external_ref_rules.json`](config/external_ref_rules.json), [`hygiene_audit_report_template.md`](templates/hygiene_audit_report_template.md), and [`quarantine_manifest_template.md`](templates/quarantine_manifest_template.md).
</operating_rules>
