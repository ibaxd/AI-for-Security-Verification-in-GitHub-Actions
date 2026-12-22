"""GHA006: jobs running on self-hosted runners.

Self-hosted runners are usually persistent machines inside a private network. If a
workflow that third parties can trigger (pull requests from forks, issue comments...)
runs on one, an attacker can execute code on that machine and persist or pivot.
A workflow file cannot tell whether the repository is public, so every use is
reported and the severity depends on who can trigger the workflow.
"""
import re

from ghapolicy.models import Finding, Location, Severity
from ghapolicy.parser import Workflow
from ghapolicy.parser.workflow import Job, _line_of_key

from .base import Rule
from .registry import register

# Events that a third party (e.g. a fork contributor or any GitHub user) can fire.
_THIRD_PARTY_TRIGGERS = {
    "pull_request", "pull_request_target", "issue_comment", "issues",
    "discussion", "discussion_comment", "workflow_run",
}

# `runs-on: ${{ matrix.runner }}`
_MATRIX_REF = re.compile(r"^\$\{\{\s*matrix\.([\w-]+)\s*\}\}$")


def _labels(job: Job) -> list[str]:
    """Runner labels of a job, resolving simple `${{ matrix.key }}` references."""
    runs_on = job.data.get("runs-on")
    values: list[str] = []
    if isinstance(runs_on, str):
        values = [runs_on]
    elif isinstance(runs_on, list):
        values = [str(x) for x in runs_on]
    elif isinstance(runs_on, dict):  # {group: ..., labels: ...}
        labels = runs_on.get("labels")
        if isinstance(labels, str):
            values = [labels]
        elif isinstance(labels, list):
            values = [str(x) for x in labels]

    strategy = job.data.get("strategy")
    matrix = strategy.get("matrix") if hasattr(strategy, "get") else None
    out: list[str] = []
    for value in values:
        ref = _MATRIX_REF.match(value.strip())
        if ref:
            options = matrix.get(ref.group(1)) if hasattr(matrix, "get") else None
            if isinstance(options, list):
                out += [str(o) for o in options]
        else:
            out.append(value)
    return [label.strip().lower() for label in out]


def uses_self_hosted(job: Job) -> bool:
    return "self-hosted" in _labels(job)


@register
class SelfHostedRunner(Rule):
    id = "GHA006"
    title = "Job runs on a self-hosted runner"
    severity = Severity.MEDIUM
    description = (
        "Self-hosted runners are persistent. Avoid them for workflows that untrusted users "
        "can trigger (public repositories), or use ephemeral, isolated runners."
    )

    def check(self, workflow: Workflow) -> list[Finding]:
        exposed = sorted(workflow.triggers() & _THIRD_PARTY_TRIGGERS)
        severity = Severity.HIGH if exposed else Severity.MEDIUM
        findings: list[Finding] = []
        for job in workflow.jobs:
            if not uses_self_hosted(job):
                continue
            line = _line_of_key(job.data, "runs-on")
            reason = (f"the workflow can be triggered by third parties ({', '.join(exposed)})"
                      if exposed else "it should be restricted to private, trusted repositories")
            findings.append(Finding(
                rule_id=self.id,
                title=self.title,
                message=(f"Job '{job.id}' runs on a self-hosted runner; {reason}."),
                severity=severity,
                location=Location(workflow.path, line),
                snippet=workflow.snippet(line),
                metadata={"job": job.id, "third_party_triggers": exposed},
            ))
        return findings
