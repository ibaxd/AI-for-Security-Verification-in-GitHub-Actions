from pathlib import Path

from ghapolicy.models import Severity
from ghapolicy.parser import load_workflow
from ghapolicy.rules.self_hosted_runner import SelfHostedRunner

FX = Path(__file__).parent.parent / "fixtures"


def check(name):
    return SelfHostedRunner().check(load_workflow(FX / name))


def test_self_hosted_on_pull_request_is_high():
    findings = check("self_hosted_pr.yml")
    assert len(findings) == 1
    assert findings[0].rule_id == "GHA006"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].location.line == 5
    assert findings[0].metadata["third_party_triggers"] == ["pull_request"]


def test_self_hosted_in_label_list_with_private_trigger_is_medium():
    findings = check("self_hosted_list.yml")
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].location.line == 7


def test_self_hosted_resolved_through_matrix():
    findings = check("self_hosted_matrix.yml")
    assert len(findings) == 1
    assert findings[0].location.line == 8


def test_runner_group_with_self_hosted_label():
    findings = check("self_hosted_group.yml")
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].location.line == 5


def test_github_hosted_is_ok():
    assert check("github_hosted.yml") == []
