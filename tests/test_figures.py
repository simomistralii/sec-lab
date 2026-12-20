from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_figures_and_readme_tables_match_the_committed_results() -> None:
    result = subprocess.run([sys.executable, str(ROOT / "tools" / "figures.py"), "--check"], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_readme_claims_what_the_results_hold() -> None:
    import json

    readme = (ROOT / "README.md").read_text()
    fuzz = json.loads((ROOT / "results" / "fuzz.json").read_text())
    before = json.loads((ROOT / "results" / "before-fixes" / "fuzz.json").read_text())
    found = sum(len(c["findings"]) for c in before["campaigns"])
    left = sum(len(c["findings"]) for c in fuzz["campaigns"])
    assert left == 0
    assert f"{found} distinct findings" in readme
    assert f"{len(fuzz['campaigns'])} fuzz targets" in readme
