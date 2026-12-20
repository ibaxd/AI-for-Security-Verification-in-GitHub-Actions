from pathlib import Path

from ghapolicy.models import Severity
from ghapolicy.parser import load_workflow
from ghapolicy.rules.permissions import TokenPermissions

FX = Path(__file__).parent.parent / "fixtures"


def test_missing_permissions():
    findings = TokenPermissions().check(load_workflow(FX / "perm_missing.yml"))
    assert len(findings) == 1
    assert findings[0].rule_id == "GHA002"
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].location.line == 4


def test_write_all():
    findings = TokenPermissions().check(load_workflow(FX / "perm_writeall.yml"))
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].location.line == 3


def test_explicit_permissions_ok():
    assert TokenPermissions().check(load_workflow(FX / "perm_ok.yml")) == []