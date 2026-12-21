# SOP-HYG-02: Link Graph Integrity & Path Rewriting

---

## 1. Supported Markdown Link Forms

1. **Absolute file URIs:** e.g., `file:///path/to/workspace/docs/guide.md`
   - Immune when the source file moves; must be rewritten when the target moves.
2. **Relative paths:** e.g., `../other_dir/file.md`
   - Most portable across machines, GitHub, and web renderers.
   - Must be recomputed whenever either the source or target moves.
3. **Heading anchors:** e.g., `#1-overview` or `doc.md#1-overview`
   - The `#anchor` fragment must be preserved intact when rewriting.

---

## 2. Relative Path Recomputation

When source file `S` links to target file `T`:

```python
new_relative = os.path.relpath(T_new, start=S.parent).replace("\\", "/")
```

- Same directory: `file.md` or `./file.md`
- Child directory: `subfolder/file.md`
- Sibling or parent directory: `../sibling/file.md`
