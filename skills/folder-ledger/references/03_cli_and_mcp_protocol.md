# CLI Protocol, MCP Allowlist & Standard Exit Codes

## 1. Environment Variables
- `FOLDER_LEDGER_DATA_DIR` / `PLUGIN_DATA`: Default directory outside `.git/` for runtime data (`cli_telemetry.jsonl`, `folder_ledger.db`, backups).
- `FOLDER_LEDGER_DB`: Override target SQLite DB file path (paths inside `.git/` are rejected with `DB_INSIDE_GIT_FORBIDDEN`, `exit 2`).
- `FOLDER_LEDGER_RULES`: Optional path to a custom `workspace_rules.json` file.
- `FOLDER_LEDGER_TRACKER_CLI` / `FOLDER_LEDGER_TRACKER_DB`: Optional external task-tracker CLI bridge for sprint anchor collection and path-reference syncing.
- `FOLDER_DISABLE_TELEMETRY=1`: Disable telemetry writes in isolated tests.

## 2. MCP Server Protocol (`folder-ledger-mcp`)
- Runs over JSON-RPC 2.0 stdio (`PYTHONUTF8=1`), exposing `6` intent-grouped tools: `folder_ledger_doctor`, `folder_ledger_scan`, `folder_ledger_links`, `folder_ledger_ledger`, `folder_ledger_index`, and `folder_ledger_relocate`.
- **Argument allowlist:** Rejects credential-like keys (`api_key`, `access_token`, `secret`, `password`, `cookie`, `private_key`) with `CREDENTIAL_ARG_FORBIDDEN` (`exit 2`).
- **Self-test:** `python skills/folder-ledger/scripts/folder_ledger_mcp_server.py --self-test --json`.

## 3. Standard Blocking Exit Codes (`exit 2`)
- `PREFLIGHT_SAFETY_GATE_BLOCKED`: Target collides with a live anchor or a `chunks/` directory lacks a valid sibling `merged*.wav`.
- `MONOTONIC_DEPTH_VIOLATION`: Attempted shallow overwrite or unlogged mutation of a verified `L4` item.
- `DB_INSIDE_GIT_FORBIDDEN`: Attempted to store the live SQLite WAL ledger inside `.git/`.
- `CREDENTIAL_ARG_FORBIDDEN`: Attempted to pass raw credentials through an MCP tool call.
