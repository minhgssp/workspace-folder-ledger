# SQLite WAL Schema & Sub-Agent Patch Contract

## 1. Core Tables in `folder_ledger.db`

1. **`audit_items`:** Unique key `(scope_id, entity_kind, canonical_key)`.
   - `entity_kind`: `'physical_path'` (`os.path.realpath().lower()`) or `'logical_cluster'` (deterministic slug).
   - Tracks `nominal_reclaim_bytes` (initial scan estimate) separately from `verified_reclaim_bytes` (verified-safe `L4` only).
   - Tracks `observed_mtime_iso` and `stale_on_disk` for `ledger check-stale`.
2. **`audit_item_members`:** Maps `logical_cluster` entries to physical `member_realpath` records to prevent double counting.
3. **`inspection_rounds`:** Registry of inspection rounds (`round_id`, `scope_id`, `actor`, `description`, `recorded_at`).
4. **`inspection_events`:** Strictly append-only event log (`0` SQL `DELETE` statements). Corrections mark previous events `event_status = 'superseded'` and link `supersedes_event_id`.

## 2. JSON Patch Contract (`v1.0`) for `ledger stage-merge`

```json
{
  "schema_version": "1.0",
  "scope_id": "DEMO_SCOPE",
  "round_id": "ROUND-06-VERIFY",
  "actor": "@auditor",
  "is_correction": false,
  "correction_reason": "",
  "items": [
    {
      "entity_kind": "physical_path",
      "display_path": "path/to/target",
      "depth_level": "L4",
      "verdict": "CANDIDATE_DELETE_QUARANTINE",
      "planned_action": "Quarantine",
      "dup_status": "VERIFIED_100_DUP_SAFE",
      "size_bytes": 1048576,
      "nominal_reclaim_bytes": 1048576,
      "verified_reclaim_bytes": 1048576,
      "file_evidence": "[SHA-256] Verified 100% duplicate",
      "notes": "Safe to quarantine"
    }
  ]
}
```

- Downgrading depth (e.g., `L4 -> L2`) or modifying action/status of an item already at `L4` requires `is_correction: true` with a non-empty `correction_reason`; otherwise the engine rejects the write with `MONOTONIC_DEPTH_VIOLATION` (`exit 2`).
