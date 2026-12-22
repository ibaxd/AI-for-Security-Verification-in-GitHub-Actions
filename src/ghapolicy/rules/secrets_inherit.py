"""GHA005: reusable workflows called with `secrets: inherit`.

`secrets: inherit` hands *every* secret available to the caller (repository,
environment and organization secrets) to the called workflow, instead of only the
ones it needs. A compromise of that workflow then exposes all of them.
"""
from ghapolicy.models import Finding, Location, Severity
from ghapolicy.parser import Workflow
from ghapolicy.parser.workflow import _line_of_key

from .base import Rule
from .registry import register


@register
class SecretsInherit(Rule):
    id = "GHA005"
    title = "Reusable workflow called with 'secrets: inherit'"
    severity = Severity.MEDIUM
    description = (
        "Pass only the secrets the called workflow needs, explicitly, "
        "instead of 'secrets: inherit'."
    )

    def check(self, workflow: Workflow) -> list[Finding]:
        findings: list[Finding] = []
        for job in workflow.jobs:
            if not job.uses:
                continue
            secrets = job.data.get("secrets")
            if not (isinstance(secrets, str) and secrets.strip() == "inherit"):
                continue
            local = str(job.uses).startswith("./")
            line = _line_of_key(job.data, "secrets")
            # A workflow from the same repository is more trusted than an external one.
            severity = Severity.LOW if local else Severity.MEDIUM
            origin = "a workflow from the same repository" if local else "an external workflow"
            findings.append(Finding(
                rule_id=self.id,
                title=self.title,
                message=(f"Job '{job.id}' calls {origin} ('{job.uses}') with 'secrets: inherit', "
                         "exposing all caller secrets. Pass only the required secrets explicitly."),
                severity=severity,
                location=Location(workflow.path, line),
                snippet=workflow.snippet(line),
                metadata={"job": job.id, "uses": str(job.uses), "external": not local},
            ))
        return findings
