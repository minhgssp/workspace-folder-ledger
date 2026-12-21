---
name: folder
version: 1.1.0
license: MIT
description: "Layer 3 directory governance skill for workspace planning, _TEMP/ triage, reader-first INDEX.md standards, and 0-Delete quarantine workflows backed by folder-ledger. Use when organizing directories or cleaning temporary files."
argument-hint: '[scan-temp | check-anchors | audit-links | audit-machine | ledger | plan-clean | quarantine | move | archive-sprint]'
user-invocable: true
compatibility: "Python 3.12+, openpyxl>=3.1.0 (for Excel export), AAIF agentskills.io v1.0"
metadata:
  standard: "AAIF-agentskills.io"
  layer: "L3-governance"
---

# `folder` — Workspace Directory Governance & Indexing (`v1.1.0` · Layer 3)

<identity>
**Role (Layer 3):** Plan directory topology, maintain reader-first `INDEX.md` navigation, perform semantic triage of `_TEMP/` directories, and delegate deterministic filesystem/ledger operations to the reusable [`folder-ledger`](../folder-ledger/SKILL.md) plugin (or the `hygiene_runner.py` compatibility shim).
**Invariants:** (1) `0-Delete` & `KEEP_SSOT => reclaimable = 0`; (2) Avoid scattered static reports when the living SQLite WAL ledger exists — emit staged JSON patches for `ledger stage-merge`; (3) Never delete or modify active sprint artifacts without explicit handoff.
</identity>

<trigger_routing>
## 1. Workflow Routing (`hygiene_runner.py`)

| Layer 3 Workflow | CLI Command |
| :--- | :--- |
| **Triage `_TEMP/` & stale runs** | `scan-temp --json` · `check-stale` · `audit-stray-dirs` |
| **Preflight anchors & Junctions** | `check-anchors --strict --json` · `audit-junctions --strict` |
| **Disk census & `N:1` Ledger** | `audit-machine --target <dir> --export-xlsx out.xlsx --json` · `ledger stage-merge` · `ledger compile` |
| **Relocation, archive & quarantine** | `plan-clean` · `move --dry-run` · `batch-move --dry-run` · `archive-sprint --dry-run` · `quarantine` · `rollback` |
| **Link graph & `INDEX.md`** | `audit-links --strict` · `rewrite-links` · `validate-schema --strict` · `generate-index` |

```bash
python skills/folder/scripts/hygiene_runner.py check-anchors --strict --json
python skills/folder/scripts/hygiene_runner.py audit-links --strict
```
</trigger_routing>

<progressive_disclosure_map>
## 2. SOP References & Templates

- **Layer 1+2 Plugin:** [`folder-ledger`](../folder-ledger/SKILL.md) (`v1.1.0`, SQLite WAL DB stored outside `.git/` at `~/.gemini/runtime_data/folder_ledger/`). · [`05_cli_and_forensic_reference.md`](references/05_cli_and_forensic_reference.md)
- **Protocols & Templates:** [`01_safe_relocation_protocol.md`](references/01_safe_relocation_protocol.md) · [`02_link_graph_integrity_and_rewriting.md`](references/02_link_graph_integrity_and_rewriting.md) · [`03_zero_delete_quarantine_policy.md`](references/03_zero_delete_quarantine_policy.md) · [`04_hierarchical_indexing_standard.md`](references/04_hierarchical_indexing_standard.md) · [`external_ref_rules.json`](config/external_ref_rules.json) · [`standard_index_template.md`](templates/standard_index_template.md) · [`quarantine_manifest_template.md`](templates/quarantine_manifest_template.md) · [`hygiene_audit_report_template.md`](templates/hygiene_audit_report_template.md)
</progressive_disclosure_map>

<operating_rules>
## 3. Quality Gates & `Gotchas`

1. **Single living ledger:** Stage sub-agent findings as JSON patches, merge via `ledger stage-merge`, and compile via `ledger compile` — keeping nominal estimates distinct from verified `L4` totals.
2. **Preflight & media-chunk gate:** `quarantine` blocks (`exit 2`) on live-anchor collisions or `chunks/` directories missing a valid sibling `merged*.wav`.
3. **Safe defaults:** Always preview with `--dry-run` for `move`, `batch-move`, `archive-sprint`, and `rewrite-links`; finish sessions with `audit-links --strict`.
4. **Deterministic vs semantic split:** `folder-ledger` handles mechanical hashing, moves, and SQL; the LLM classifies `_TEMP/` items and writes Coordinate System descriptions in `INDEX.md`.
</operating_rules>
