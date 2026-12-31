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


def test_custom_runner_label_is_reported_as_medium():
    findings = check("self_hosted_custom_if.yml")  # the fastapi-style case
    assert len(findings) == 1
    assert findings[0].location.line == 8
    assert findings[0].severity == Severity.MEDIUM  # capped, even with pull_request
    assert findings[0].metadata["label_type"] == "custom"
    assert findings[0].metadata["labels"] == ["codspeed-macro-x64-ryzen-9950x-ubuntu-24-04"]
    assert findings[0].metadata["third_party_triggers"] == ["pull_request"]


def test_custom_labels_in_a_list_are_all_listed():
    findings = check("custom_runner_list.yml")
    assert len(findings) == 1
    assert findings[0].metadata["labels"] == ["arc-runner-set", "gpu"]


def test_self_hosted_label_wins_over_its_companion_labels():
    findings = check("self_hosted_list.yml")  # [self-hosted, linux, x64]
    assert findings[0].metadata["label_type"] == "self-hosted"
    assert findings[0].metadata["labels"] == ["self-hosted"]


def test_github_hosted_labels_in_a_matrix_are_ok():
    assert check("github_hosted_matrix.yml") == []


def test_unresolved_expression_is_not_guessed():
    assert check("runner_expression.yml") == []
