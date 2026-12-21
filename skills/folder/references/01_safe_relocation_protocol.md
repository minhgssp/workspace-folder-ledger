# SOP-HYG-01: Safe Relocation Protocol

> **Golden rule:** *"Never move without a mapping; never finish without rewriting links."*

---

## 4-Step Safe Relocation Workflow

1. **Step 1 — Survey Inbound References:**
   - Before moving any file or directory, identify every Markdown file pointing to it.
2. **Step 2 — Define the Move Matrix:**
   - List explicit `{src: dst}` pairs.
   - Verify destinations do not collide with existing files or live anchors.
3. **Step 3 — Atomic Move:**
   - Move files/directories atomically and verify SHA-256 checksums before and after.
4. **Step 4 — Rewrite Links & Re-Audit:**
   - Run `python skills/folder/scripts/hygiene_runner.py rewrite-links` (or `move --rewrite-links` / `batch-move --confirm`) to update relative paths and file URIs.
   - Confirm `0` broken internal links with `audit-links --strict`.
