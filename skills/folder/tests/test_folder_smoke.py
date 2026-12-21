# -*- coding: utf-8 -*-
"""Package-local smoke tests for folder skill."""

import json
import subprocess
import sys
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parents[1]
RUNNER = SKILL_ROOT / "scripts" / "hygiene_runner.py"


def test_package_local_smoke_and_help():
    cfg = SKILL_ROOT / "config" / "external_ref_rules.json"
    assert cfg.is_file()
    data = json.loads(cfg.read_text(encoding="utf-8"))
    assert "*external_ref_*" in data.get("source_path_globs", [])

    proc = subprocess.run(
        [sys.executable, str(RUNNER), "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert "audit-junctions" in proc.stdout
    assert "scan-temp" in proc.stdout
