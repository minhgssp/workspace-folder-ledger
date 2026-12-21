# Changelog

All notable changes to `workspace-folder-ledger` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-21

### Added
- Public dual-skill 4-Layer Antigravity plugin bundle combining `skills/folder-ledger` (Layers 1–2B deterministic engine, CLI, and 6-tool MCP server) with `skills/folder` (Layer 3 directory governance skill and compatibility shim).
- Configurable workspace classification via `skills/folder-ledger/config/workspace_rules.json` and optional per-workspace `.folder-ledger.json` override.
- Generic optional external tracker CLI bridge configured via `FOLDER_LEDGER_TRACKER_CLI` and `FOLDER_LEDGER_TRACKER_DB`.
- 5-column, 4-sheet Executive Excel audit compiler (`export_executive_excel`) with live `=SUM`/`=COUNTIF`/`=SUMIF` formulas, `KEEP_SSOT => 0` guard, and secret redaction.
- Zero-mock `pytest` suite across both skills plus GitHub Actions CI workflow running tests and MCP `--self-test --json`.

### Changed
- Standardized documentation, CLI messages, Excel sheet names/headers, and action labels to English, with Vietnamese quick-start in `README.vi.md`.
- Generalized domain prefixes, skip lists, memory walk roots, and external reference rules for cross-project open-source use.
- Changed ledger event timestamps to standard UTC ISO-8601.

### Fixed
- Removed all hardcoded local workspace paths, organization identifiers, and internal tracker defaults from engine code, docs, templates, and tests.
- Accepted both `"Coordinate System"` and legacy localized coordinate headings during `validate-schema --require-coordinates`.
