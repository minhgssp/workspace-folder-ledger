# /folder-ledger Runtime Guardrail

- Read `skills/folder-ledger/SKILL.md` (Layer 2B tool manual) or `skills/folder/SKILL.md` (Layer 3 governance) before invoking `folder-ledger-mcp` or `folder_ledger_cli.py`.
- Hard stops: default `confirm=false` on mutating ops; run `check-anchors` before `relocate quarantine`; never overwrite verified `L4` items without `--correction --reason`; store SQLite WAL DB outside `.git`.
