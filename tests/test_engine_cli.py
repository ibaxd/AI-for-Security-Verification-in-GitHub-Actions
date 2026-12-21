import json
from pathlib import Path

from ghapolicy.cli import main

FX = Path(__file__).parent / "fixtures"


def test_cli_sarif(tmp_path):
    out = tmp_path / "r.sarif"
    assert main(["scan", str(FX / "unpinned.yml"), "--format", "sarif", "--rules", "GHA001", "-o", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == 1
