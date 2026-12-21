# Security Policy

## Safety Invariants

- **Non-destructive quarantine (`0-Delete`):** `quarantine` moves files into timestamped `Archive/Quarantine/<timestamp>/` folders with SHA-256 `manifest.json` and supports 1-command `rollback`.
- **SQLite WAL outside `.git`:** `resolve_db_path()` rejects paths inside `.git/` with `DB_INSIDE_GIT_FORBIDDEN` (`exit 2`).
- **Append-only audit history & Monotonic Depth Guard:** Zero SQL `DELETE` statements in `ledger_db.py`. Downgrading or mutating verified `L4` items without explicit correction metadata fails with `MONOTONIC_DEPTH_VIOLATION` (`exit 2`).
- **Live anchor & media-chunk preflight guard:** `relocate quarantine` runs `check-anchors` (symlink/NTFS Junction `realpath` resolution + active workspace anchors + sibling `merged*.wav` integrity check) before moving targets.
- **MCP allowlist & secret redaction:** The stdio MCP server rejects credential-like arguments (`CREDENTIAL_ARG_FORBIDDEN`), defaults mutating actions to `confirm=false`, and scrubs common token patterns as `[REDACTED_SECRET]` in reports and Excel exports.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories for this repository, or open a minimal issue without sharing credentials, tokens, or sensitive local paths.
