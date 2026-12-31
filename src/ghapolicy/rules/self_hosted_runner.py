"""GHA006: jobs running on self-hosted (or custom-labelled) runners.

Self-hosted runners are usually persistent machines, often inside a private network. If a
workflow that third parties can trigger (pull requests from forks, issue comments...) runs on
one, an attacker can execute code on that machine and persist or pivot.

A workflow file cannot tell whether the repository is public, so every use is reported and
the severity depends on who can trigger the workflow.

Runners are recognised in two ways:
- the literal `self-hosted` label;
- a *custom* label, i.e. one that is not a GitHub-hosted image (`ubuntu-*`, `windows-*`,
  `macos-*`). It may be a self-hosted runner (for example one scaled by a Kubernetes
  controller) or a third-party managed runner, which cannot be told apart from the YAML.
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

# Labels of runners hosted by GitHub, e.g. ubuntu-latest, ubuntu-24.04-arm, windows-2022, macos-14.
_GITHUB_HOSTED = re.compile(r"^(?:ubuntu|windows|macos)-")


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


def classify_runner(job: Job) -> tuple[str | None, list[str]]:
    """Return (kind, offending labels) for a job.

    kind is "self-hosted" (literal label), "custom" (non-GitHub-hosted label) or None.
    Expressions that cannot be resolved (`${{ ... }}`) are ignored: they are not guessed.
    """
    labels = _labels(job)
    if "self-hosted" in labels:
        return "self-hosted", ["self-hosted"]
    custom = [
        label for label in labels
        if label and "${{" not in label and not _GITHUB_HOSTED.match(label)
    ]
    if custom:
        return "custom", custom
    return None, []


@register
class SelfHostedRunner(Rule):
    id = "GHA006"
    title = "Job runs on a self-hosted or custom runner"
    severity = Severity.MEDIUM
    description = (
        "Self-hosted runners are persistent. Avoid them (and custom runner labels that may be "
        "self-hosted) for workflows that untrusted users can trigger, or use ephemeral, "
        "isolated runners."
    )

    def check(self, workflow: Workflow) -> list[Finding]:
        exposed = sorted(workflow.triggers() & _THIRD_PARTY_TRIGGERS)
        reason = (f"the workflow can be triggered by third parties ({', '.join(exposed)})"
                  if exposed else "it should be restricted to private, trusted repositories")
        findings: list[Finding] = []
        for job in workflow.jobs:
            kind, labels = classify_runner(job)
            if kind is None:
                continue
            line = _line_of_key(job.data, "runs-on")
            if kind == "self-hosted":
                severity = Severity.HIGH if exposed else Severity.MEDIUM
                message = f"Job '{job.id}' runs on a self-hosted runner; {reason}."
            else:
                # A custom label may or may not be a persistent runner: never above MEDIUM.
                severity = Severity.MEDIUM
                names = ", ".join(f"'{x}'" for x in labels)
                message = (f"Job '{job.id}' runs on a non-standard runner label ({names}); it may "
                           f"be a self-hosted or third-party managed runner. If so, {reason}.")
            findings.append(Finding(
                rule_id=self.id,
                title=self.title,
                message=message,
                severity=severity,
                location=Location(workflow.path, line),
                snippet=workflow.snippet(line),
                metadata={"job": job.id, "label_type": kind, "labels": labels,
                          "third_party_triggers": exposed},
            ))
        return findings