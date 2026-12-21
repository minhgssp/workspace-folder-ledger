#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hygiene_runner.py - Thin Layer-3 Compatibility Shim for folder (v1.1.0).
------------------------------------------------------------------------
Delegates all CLI invocations (18 legacy aliases & 6 verb families) directly to
`folder-ledger` (`folder_ledger_cli.py`) while preserving `-w`, `--json`,
`--no-telemetry`, and exit codes.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8")
        except Exception:
            pass

SCRIPTS_DIR = Path(__file__).resolve().parent
SKILLS_ROOT = SCRIPTS_DIR.parents[1]
PLUGIN_CANDIDATES = [
    SKILLS_ROOT / "folder-ledger" / "scripts",
    Path.home() / ".gemini" / "config" / "plugins" / "workspace-folder-ledger" / "skills" / "folder-ledger" / "scripts",
    Path.home() / ".gemini" / "config" / "plugins" / "folder-ledger" / "skills" / "folder-ledger" / "scripts",
]

PLUGIN_SCRIPTS_DIR = next((p for p in PLUGIN_CANDIDATES if (p / "folder_ledger_cli.py").is_file()), None)
if PLUGIN_SCRIPTS_DIR is None:
    searched = ", ".join(str(p) for p in PLUGIN_CANDIDATES)
    print(f"Error: Unable to locate folder-ledger plugin CLI (checked: {searched})", file=sys.stderr)
    sys.exit(1)

if str(PLUGIN_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_SCRIPTS_DIR))

from folder_ledger_cli import main as ledger_cli_main  # noqa: E402


def main() -> None:
    wrapper = argparse.ArgumentParser(add_help=False)
    wrapper.add_argument("--json", action="store_true", help="Emit JSON output")
    wrapper.parse_known_args(sys.argv[1:])
    ledger_cli_main(sys.argv[1:])


if __name__ == "__main__":
    main()
