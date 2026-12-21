# CLI & Forensic Engine Reference (`folder v1.1.0` -> `folder-ledger v1.1.0`)

All deterministic execution lives in the reusable 4-Layer plugin [`folder-ledger`](../../folder-ledger/SKILL.md). [`hygiene_runner.py`](../scripts/hygiene_runner.py) provides a thin compatibility shim exposing both the `6` verb families and `18` flat legacy aliases.

---

## 1. Verb Family to Legacy Alias Mapping

| Plugin Verb Family | Legacy Alias via `hygiene_runner.py` | Purpose |
| :--- | :--- | :--- |
| **`doctor`** | `check-anchors`, `audit-junctions`, `doctor inspect` | Live anchor preflight, Junction resolution, media-chunk merge gate, runtime DB check outside `.git/`. |
| **`scan`** | `scan`, `scan-temp`, `check-stale`, `audit-stray-dirs`, `find-unindexed`, `validate-schema`, `audit-machine` | Layer classification, `_TEMP/` scan, stale sprints (`>= 14d`), schema validation, read-only disk census. |
| **`links`** | `audit-links`, `rewrite-links` | Markdown link graph auditing and bidirectional rewriting (`--dry-run`). |
| **`ledger`** | `ledger init\|upsert\|stage-merge\|query\|check-stale\|compile` | Append-only SQLite WAL ledger separating `physical_path`/`logical_cluster`, Monotonic Depth Guard, MD + Excel compilation. |
| **`index`** | `generate-index` | Generate compliant `INDEX.md` files with 4 required frontmatter fields and Coordinate System section. |
| **`relocate`** | `plan-clean`, `move`, `batch-move`, `quarantine`, `archive-sprint`, `rollback`, `export-excel` | Atomic moves, sprint archiving, `0-Delete` quarantine, Executive 5-column Excel export. |

---

## 2. Safety Contracts

See schema, error codes, and MCP allowlist details in:
- [`01_capability_and_risk_matrix.md`](../../folder-ledger/references/01_capability_and_risk_matrix.md)
- [`02_ledger_schema_and_patch_contract.md`](../../folder-ledger/references/02_ledger_schema_and_patch_contract.md)
- [`03_cli_and_mcp_protocol.md`](../../folder-ledger/references/03_cli_and_mcp_protocol.md)
