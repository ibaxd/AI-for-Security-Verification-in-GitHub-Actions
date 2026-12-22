"""GHA004: checkout of untrusted pull request code under `pull_request_target`.

`pull_request_target` runs in the context of the base repository, with a
privileged GITHUB_TOKEN and access to secrets. If the workflow then checks out
code controlled by the PR author and executes it (build, tests, scripts), the
attacker gets code execution with those privileges ("pwn request").
"""
import re

from ghapolicy.models import Finding, Location, Severity
from ghapolicy.parser import Workflow
from ghapolicy.parser.workflow import _line_of_key

from .base import Rule
from .registry import register

# Values of `ref` / `repository` that make actions/checkout fetch PR-author code.
_PR_CONTROLLED = [
    re.compile(p)
    for p in (
        r"(?<![\w.])github\.event\.pull_request\.head\.(?:sha|ref|label|repo\.[\w.]+)(?![\w])",
        r"(?<![\w.])github\.event\.pull_request\.merge_commit_sha(?![\w])",
        r"(?<![\w.])github\.head_ref(?![\w])",
        r"refs/pull/",  # literal ref, e.g. refs/pull/<n>/merge
    )
]


def is_pr_controlled(value: str) -> bool:
    """True if a checkout `ref`/`repository` value points to code from the PR."""
    norm = re.sub(r"\s+", "", value)
    return any(p.search(norm) for p in _PR_CONTROLLED)


@register
class PullRequestTargetCheckout(Rule):
    id = "GHA004"
    title = "Untrusted pull request code checked out under pull_request_target"
    severity = Severity.HIGH
    description = (
        "Do not check out the PR head in a workflow triggered by 'pull_request_target'. "
        "Use 'pull_request', or split into an unprivileged build and a privileged follow-up."
    )

    def check(self, workflow: Workflow) -> list[Finding]:
        if "pull_request_target" not in workflow.triggers():
            return []
        findings: list[Finding] = []
        for job in workflow.jobs:
            for idx, step in enumerate(job.steps):
                if not (step.uses and str(step.uses).startswith("actions/checkout")):
                    continue
                with_ = step.data.get("with")
                if not hasattr(with_, "get"):
                    continue  # default checkout = base branch, which is safe
                hit = next(
                    ((k, str(with_[k])) for k in ("ref", "repository")
                     if with_.get(k) is not None and is_pr_controlled(str(with_[k]))),
                    None,
                )
                if hit is None:
                    continue
                param, value = hit
                # Heuristic: later `run:` steps or local actions may execute the checked-out code.
                executes = any(
                    s.run is not None or str(s.uses or "").startswith("./")
                    for s in job.steps[idx + 1:]
                )
                line = _line_of_key(with_, param)
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.title,
                    message=(f"Job '{job.id}' checks out pull request code ('{param}: {value}') "
                             "under 'pull_request_target', which runs with a privileged token "
                             "and secrets. Untrusted code may be executed."),
                    severity=Severity.CRITICAL if executes else Severity.HIGH,
                    location=Location(workflow.path, line),
                    snippet=workflow.snippet(line),
                    metadata={"job": job.id, "param": param, "value": value,
                              "executes_after_checkout": executes},
                ))
        return findings