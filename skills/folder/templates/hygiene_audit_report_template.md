# Workspace Hygiene & Indexing Audit Report

> **Audit date:** {{DATE}}
> **Owner:** `@maintainer`
> **Scope:** {{WORKSPACE_PATH}}

---

## 1. Resource Overview
- **Total files:** {{TOTAL_FILES}}
- **Total size:** {{TOTAL_SIZE_MB}} MB
- **Control Plane files:** {{CONTROL_COUNT}}
- **SSOT Domain files:** {{SSOT_COUNT}}
- **Operational Plane files:** {{OPS_COUNT}}

---

## 2. Findings (Cruft, Orphans & Junctions)
- **Cruft / temporary files:** {{CRUFT_COUNT}}
- **Unindexed files:** {{ORPHAN_COUNT}}
- **Broken internal Markdown links:** {{BROKEN_COUNT}}
- **External reference warnings:** {{EXTERNAL_REF_COUNT}}
- **Broken / Quarantine->Prod Junctions or Symlinks:** {{BROKEN_JUNCTIONS_COUNT}} / {{QUAR_TO_PROD_COUNT}}
- **Stray directories outside `SPRINTS/` or `_TEMP/`:** {{STRAY_DIRS_COUNT}}
- **Schema + Coordinate System compliance:** {{SCHEMA_VALID}}/{{SCHEMA_TOTAL}}

---

## 3. Recommended Actions
1. Quarantine cruft safely (`0-Delete`): `python skills/folder/scripts/hygiene_runner.py quarantine ...`
2. Generate missing `INDEX.md` files: `python skills/folder/scripts/hygiene_runner.py generate-index ...`
3. Rewrite affected Markdown links with `rewrite-links --map ...` and re-verify via `audit-links --strict`.
