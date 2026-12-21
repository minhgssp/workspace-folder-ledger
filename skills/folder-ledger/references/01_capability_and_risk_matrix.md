# Capability, Risk Matrix & Safety Invariants (`folder-ledger v1.1.0`)

| Verb Family | Operations | Risk | Required Layer 1 Guard |
| :--- | :--- | :---: | :--- |
| `doctor` | `inspect`, `check-anchors`, `audit-junctions` | Green | Read-only, resolves `realpath`, checks `merged*.wav` |
| `scan` | `workspace`, `temp`, `stale-sprints`, `stray-dirs`, `unindexed`, `schema`, `machine` | Green | Read-only, Junctions=`0 B`, flags `WinSxS`/Cloud placeholders, redacts `[REDACTED_SECRET]` |
| `links` | `audit` | Green | Read-only, separates `external_ref` warnings |
| `links` | `rewrite` | Yellow | Supports `--dry-run`; MCP defaults to `confirm=false` |
| `ledger` | `init`, `query`, `check-stale`, `compile` | Green / Yellow | Refuses DB inside `.git/`; writes `.bak_<ts>` backup before overwriting outputs |
| `ledger` | `upsert`, `stage-merge` | Yellow | Enforces Monotonic Depth Guard, `0` SQL `DELETE`, `BEGIN IMMEDIATE` |
| `index` | `generate` | Yellow | MCP defaults to `confirm=false` |
| `relocate` | `plan-clean` | Green | Read-only |
| `relocate` | `move`, `batch-move`, `quarantine`, `archive-sprint`, `rollback` | Red | Preflight anchor + media-chunk gate (`exit 2`), `0-Delete`, 2-phase SHA-256 verification, MCP defaults to `confirm=false` |
