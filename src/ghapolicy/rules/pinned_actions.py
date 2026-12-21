"""GHA001: third-party actions not pinned to a commit SHA."""
import re

from ghapolicy.models import Finding, Location, Severity
from ghapolicy.parser import Workflow

from .base import Rule
from .registry import register

_SHA = re.compile(r"^[0-9a-f]{40}$")


def _is_unpinned(uses: str) -> bool:
    if uses.startswith(("./", "docker://")):
        return False  # local action or docker image (handled by another rule)
    if "@" not in uses:
        return True
    ref = uses.rsplit("@", 1)[1]
    return not _SHA.match(ref)


@register
class PinnedActions(Rule):
    id = "GHA001"
    title = "Action not pinned to a commit SHA"
    severity = Severity.HIGH
    description = "References by tag or branch can change; pin to a full SHA."

    def check(self, workflow: Workflow) -> list[Finding]:
        findings: list[Finding] = []
        items = []
        for job in workflow.jobs:
            if job.uses:
                items.append((job.uses, job.uses_line or job.line))
            for step in job.steps:
                if step.uses:
                    items.append((step.uses, step.uses_line or step.line))
        for uses, line in items:
            if _is_unpinned(str(uses)):
                findings.append(
                    Finding(
                        rule_id=self.id,
                        title=self.title,
                        message=f"'{uses}' is not pinned to a 40-character commit SHA.",
                        severity=self.severity,
                        location=Location(workflow.path, line),
                        snippet=workflow.snippet(line),
                    )
                )
        return findings