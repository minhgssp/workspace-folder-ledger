# workspace-folder-ledger

**English** | [Tiếng Việt](README.vi.md)

A **4-Layer SQLite WAL disk audit ledger**, **symlink/NTFS Junction anchor guard**, **0-Delete quarantine with instant rollback**, **Markdown link graph rewriter**, **5-column Executive Excel compiler**, **CLI**, and **6-tool MCP server** — packaged with a reusable Layer 3 workspace governance skill (`skills/folder/`).

---

## 4-Layer Architecture

| Layer | Package Path | Role |
| :---: | :--- | :--- |
| **Layer 0** | `${PLUGIN_DATA}` (outside `.git/`) | Runtime SQLite WAL database (`folder_ledger.db`), backups, and optional telemetry log. |
| **Layer 1** | `skills/folder-ledger/scripts/core_engine/` | Deterministic Python engine: `ledger_db.py` (append-only, Monotonic Depth Guard `L4..L1`, `0` SQL `DELETE`), `anchor_guard.py` (symlink/junction `realpath`, optional external tracker CLI bridge, media-chunk guard, secret redaction), `forensic_census.py`, `link_engine.py`, `workspace_hygiene.py`, `ledger_compiler.py` (Markdown + 5-column 4-sheet Excel). |
| **Layer 2A** | `skills/folder-ledger/scripts/` | `folder_ledger_cli.py` (6 intent-grouped verb families + 18 backward-compatible aliases) and `folder_ledger_mcp_server.py` (6 allowlisted stdio JSON-RPC 2.0 MCP tools). |
| **Layer 2B** | `skills/folder-ledger/SKILL.md` + root manifests | Tool-facing manual, schemas, `plugin.json`, `mcp_config.json`, and `rules/AGENTS.md`. Reusable across multiple Layer 3 skills. |
| **Layer 3** | `skills/folder/` | Independent directory governance playbook (`SKILL.md`, SOPs, templates, and thin `hygiene_runner.py` shim). |

---

## Key Features

- **Append-only SQLite WAL Audit Ledger:** Separates `physical_path` (`realpath`) from `logical_cluster` to prevent double counting, rejects shallow overwrites of verified `L4` items (`MONOTONIC_DEPTH_VIOLATION`), and tracks `nominal_reclaim_bytes` separately from `verified_reclaim_bytes` (`KEEP_SSOT => 0`).
- **Symlink / NTFS Junction Anchor Guard:** Resolves real targets (`= 0 B` counted for reparse points) and blocks quarantine if targets collide with active anchors or unmerged media chunk folders (`PREFLIGHT_SAFETY_GATE_BLOCKED`).
- **0-Delete Quarantine & 1-Command Rollback:** Moves files into `Archive/Quarantine/<timestamp>/` with SHA-256 checksums in `manifest.json`; restores cleanly via `relocate rollback`.
- **Markdown Link Graph Auditor & Rewriter:** Detects broken internal links, isolates external reference warnings via `external_ref_rules.json`, and atomically rewrites relative/URI links across moves and batch reorganizations.
- **5-Column 4-Sheet Executive Excel Compiler (`openpyxl`):** Generates `01_Executive_Dashboard`, `02_Directory_Audit_Detail`, `03_File_Level_Detail`, and `04_Security_Alerts_P0` with live `=SUM`, `=COUNTIF`, and `=SUMIF` formulas plus `[REDACTED_SECRET]` scrubbing.
- **Configurable Per-Workspace Rules:** Customize domain prefixes, skip lists, memory walk roots, and whitelists via `<workspace>/.folder-ledger.json` without editing code.

---

## Quick Start

### Install as an Antigravity Plugin

```bash
git clone https://github.com/minhgssp/workspace-folder-ledger ~/.gemini/config/plugins/workspace-folder-ledger
python -m pip install -r ~/.gemini/config/plugins/workspace-folder-ledger/requirements.txt
```

On Windows PowerShell:

```powershell
git clone https://github.com/minhgssp/workspace-folder-ledger "$env:USERPROFILE\.gemini\config\plugins\workspace-folder-ledger"
python -m pip install -r "$env:USERPROFILE\.gemini\config\plugins\workspace-folder-ledger\requirements.txt"
```

### Install as Standalone Skills

Copy `skills/folder-ledger/` and (optionally) `skills/folder/` into `.agents/skills/` or `.claude/skills/`.

### CLI Examples

```bash
# Verify runtime DB lives outside .git/
python skills/folder-ledger/scripts/folder_ledger_cli.py doctor inspect --json

# Read-only disk audit with 5-column Executive Excel export
python skills/folder-ledger/scripts/folder_ledger_cli.py scan machine \
  --target ./my-workspace --export-xlsx ./tmp/audit.xlsx --json

# Merge a staged sub-agent JSON patch safely (Monotonic Depth Guard enforced)
python skills/folder-ledger/scripts/folder_ledger_cli.py ledger stage-merge \
  --input patch.json --confirm --json

# Compile synchronized Markdown summary + 5-column Excel workbook from SQLite WAL
python skills/folder-ledger/scripts/folder_ledger_cli.py ledger compile \
  --scope DEMO --out-md ./tmp/AUDIT_SSOT.md --out-xlsx ./tmp/AUDIT_SSOT.xlsx --json

# Audit Markdown links & dry-run quarantine
python skills/folder/scripts/hygiene_runner.py audit-links --strict
python skills/folder/scripts/hygiene_runner.py quarantine ./tmp/old_file.zip --dry-run --json
```

---

## Workspace Configuration (`.folder-ledger.json`)

Place an optional `.folder-ledger.json` at your workspace root (or set `FOLDER_LEDGER_RULES=/path/to/rules.json`):

```json
{
  "schema_version": "1.0.0",
  "ssot_domain_prefixes": ["docs", "src", "projects", "notes", "packages", "services"],
  "operational_prefixes": ["sprints", "archive", "_temp", "temp", "raw", "plans", "scratch"],
  "stray_skip_dirs": [".git", "node_modules", ".venv", "__pycache__", "Archive", "_TEMP"],
  "stray_whitelisted_rel": [],
  "memory_walk_roots": ["docs", "projects"],
  "extra_ssot_index_paths": []
}
```

### Optional External Tracker Bridge

To sync moved directories or active sprint anchors with an external task-tracker CLI, set:
- `FOLDER_LEDGER_TRACKER_CLI`: Path to a CLI script supporting `list`, `show --id <ID>`, and `update --id <ID> --path-ref <JSON>`.
- `FOLDER_LEDGER_TRACKER_DB`: Optional isolated DB path for testing.

When unset, the bridge is skipped cleanly with zero errors.

---

## Testing & Self-Check

```bash
pip install -r requirements.txt pytest
pytest -p no:asyncio skills/folder-ledger/tests skills/folder/tests
python skills/folder-ledger/scripts/folder_ledger_mcp_server.py --self-test --json
```

## License

[MIT](LICENSE)
