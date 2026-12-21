# SOP-HYG-04: Hierarchical Indexing Standard (`Reader-First`)

---

## 1. Index Topology by Depth

1. **L0 — Root Master Index:** `Index.md` (or `INDEX.md`) at the workspace root linking top-level domains, living ledgers, and operational directories.
2. **L1 — Domain Indices:** `docs/INDEX.md`, `projects/INDEX.md`, `src/INDEX.md`, or numbered domains such as `01_core/INDEX.md`.
3. **L2 — Sub-Domain Indices:** e.g., `projects/product-a/INDEX.md`.
4. **L3 — Unit / Module Indices:** e.g., `projects/product-a/module-x/README.md`.

---

## 2. Five Reader-First Review Questions

1. **Right audience & question:** What specific question does this index answer, and for whom?
2. **Strip noise:** Remove static file counts, byte/MB/GB stats, and completed history logs from navigation indices.
3. **TOC & clear headings:** Include a Table of Contents when the document has `> 3` sections or `> 60` lines.
4. **Zero duplication:** Do not repeat the same list across sections or copy details belonging to child indices.
5. **Consistent table layout:** Use `# | Name | Role / Question Answered | Link`.

---

## 3. Required `INDEX.md` Structure

1. **YAML Frontmatter (for SSOT indices):** Minimum 4 validated fields: `status` (`draft|active|archived|deprecated`), `owner` (`@alias`), `review_due` (`YYYY-MM-DD` when `active`/`draft`), and `tier` (`SSOT` / `L2-domain`).
2. **Role line, Breadcrumb & Coordinate System section:** Explain the hierarchy rule (by year, team, workflow, or product line) and workspace conventions.
3. **Table of Contents** linking directly to each section.
4. **Subdirectory & Key Files tables** without static disk-size columns.

Verify mechanically with:

```bash
python skills/folder/scripts/hygiene_runner.py validate-schema --scope all-ssot --require-coordinates --strict
```
