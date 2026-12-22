from pathlib import Path

from ghapolicy.models import Severity
from ghapolicy.parser import load_workflow
from ghapolicy.rules.secrets_inherit import SecretsInherit

FX = Path(__file__).parent.parent / "fixtures"


def check(name):
    return SecretsInherit().check(load_workflow(FX / name))


def test_external_workflow_with_inherit():
    findings = check("secrets_inherit_ext.yml")
    assert len(findings) == 1
    assert findings[0].rule_id == "GHA005"
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].location.line == 6
    assert findings[0].metadata["external"] is True


def test_local_workflow_with_inherit_is_lower_severity():
    findings = check("secrets_inherit_local.yml")
    assert len(findings) == 1
    assert findings[0].severity == Severity.LOW
    assert findings[0].metadata["external"] is False


def test_explicit_secrets_are_ok():
    assert check("secrets_explicit.yml") == []


def test_regular_job_without_uses_is_ignored():
    assert check("github_hosted.yml") == []
