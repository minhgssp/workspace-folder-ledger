# SOP-HYG-03: Zero-Delete Quarantine & Rollback Policy

---

## Core Invariants

1. **No destructive deletes on workspace assets:**
   - Never run `rm`, `Remove-Item`, `os.remove`, or `shutil.rmtree` on documents, source code, plans, or research data.
2. **Timestamped Quarantine + Manifest:**
   - Move obsolete, cruft, or temporary files into:
     `Archive/Quarantine/<YYYYMMDD_HHMMSS>/`
   - Always generate a `manifest.json` recording:
     - `original_path`
     - `quarantine_path`
     - SHA-256 checksum
     - File size in bytes
     - Quarantine `reason`
3. **1-Command Rollback:**
   - Restore quarantined items cleanly at any time with:
     `python skills/folder/scripts/hygiene_runner.py rollback --manifest <path/to/manifest.json>`
