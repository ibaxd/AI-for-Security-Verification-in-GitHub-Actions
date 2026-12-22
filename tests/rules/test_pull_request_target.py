from pathlib import Path

import pytest

from ghapolicy.models import Severity
from ghapolicy.parser import load_workflow
from ghapolicy.rules.pull_request_target import PullRequestTargetCheckout, is_pr_controlled

FX = Path(__file__).parent.parent / "fixtures"


def check(name):
    return PullRequestTargetCheckout().check(load_workflow(FX / name))


def test_checkout_pr_head_then_run_is_critical():
    findings = check("prt_checkout_vuln.yml")
    assert len(findings) == 1
    assert findings[0].rule_id == "GHA004"
    assert findings[0].location.line == 13
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].metadata["executes_after_checkout"] is True


def test_checkout_of_fork_repository():
    findings = check("prt_repo_vuln.yml")
    assert len(findings) == 1
    assert findings[0].location.line == 9
    assert findings[0].metadata["param"] == "repository"


def test_checkout_without_later_execution_is_high():
    findings = check("prt_checkout_noexec.yml")
    assert len(findings) == 1
    assert findings[0].location.line == 10
    assert findings[0].severity == Severity.HIGH
    assert findings[0].metadata["executes_after_checkout"] is False


def test_default_checkout_is_safe():
    assert check("prt_base_checkout.yml") == []


def test_non_privileged_trigger_is_not_flagged():
    assert check("prt_not_privileged.yml") == []


@pytest.mark.parametrize("value", [
    "${{ github.event.pull_request.head.sha }}",
    "${{ github.event.pull_request.head.ref }}",
    "${{ github.head_ref }}",
    "refs/pull/${{ github.event.number }}/merge",
    "${{ github.event.pull_request.head.repo.full_name }}",
    "${{ github.event.pull_request.merge_commit_sha }}",
])
def test_pr_controlled_values(value):
    assert is_pr_controlled(value)


@pytest.mark.parametrize("value", [
    "main",
    "${{ github.sha }}",
    "${{ github.event.pull_request.base.ref }}",
    "${{ github.event.pull_request.number }}",
])
def test_non_pr_values(value):
    assert not is_pr_controlled(value)
