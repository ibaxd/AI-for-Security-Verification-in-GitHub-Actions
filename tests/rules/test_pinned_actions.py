from pathlib import Path

from ghapolicy.parser import load_workflow
from ghapolicy.rules.pinned_actions import PinnedActions

FX = Path(__file__).parent.parent / "fixtures"


def test_detects_unpinned():
    findings = PinnedActions().check(load_workflow(FX / "unpinned.yml"))
    assert len(findings) == 1
    assert findings[0].rule_id == "GHA001"
    assert findings[0].location.line == 7


def test_pinned_is_clean():
    assert PinnedActions().check(load_workflow(FX / "pinned.yml")) == []
