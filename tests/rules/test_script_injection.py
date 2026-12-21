from pathlib import Path

import pytest

from ghapolicy.models import Severity
from ghapolicy.parser import load_workflow
from ghapolicy.rules.script_injection import ScriptInjection, is_untrusted

FX = Path(__file__).parent.parent / "fixtures"


def check(name):
    return ScriptInjection().check(load_workflow(FX / name))


def test_inline_run_injection():
    findings = check("inject_vuln.yml")
    assert len(findings) == 1
    assert findings[0].rule_id == "GHA003"
    assert findings[0].location.line == 11
    assert findings[0].severity == Severity.CRITICAL  # pull_request_target


def test_multiline_block_gives_exact_line():
    findings = check("inject_multiline.yml")
    assert len(findings) == 1
    assert findings[0].location.line == 10
    assert findings[0].severity == Severity.CRITICAL  # issue_comment (trigger como string)


def test_github_script_injection():
    findings = check("inject_script.yml")
    assert len(findings) == 1
    assert findings[0].location.line == 10
    assert findings[0].metadata["sink"] == "script"


def test_env_indirection_is_safe():
    assert check("inject_safe.yml") == []


def test_trusted_context_is_safe():
    assert check("inject_trusted.yml") == []


@pytest.mark.parametrize("expr", [
    "github.event.issue.title",
    " github.head_ref ",
    "github.event.commits[0].message",
    "github.event.pull_request.head.ref",
    "contains(github.event.comment.body, 'x')",
])
def test_untrusted_expressions(expr):
    assert is_untrusted(expr)


@pytest.mark.parametrize("expr", [
    "github.sha",
    "github.event.pull_request.number",
    "secrets.TOKEN",
    "xgithub.head_ref",
])
def test_trusted_expressions(expr):
    assert not is_untrusted(expr)