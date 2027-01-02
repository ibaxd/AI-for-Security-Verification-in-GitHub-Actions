"""GHA002: non-explicit or excessive GITHUB_TOKEN permissions."""
from ghapolicy.models import Finding, Location, Severity
from ghapolicy.parser import Workflow
from ghapolicy.parser.workflow import _line_of_key

from .base import Rule
from .registry import register


def _is_write_all(value) -> bool:
    return isinstance(value, str) and value.strip() == "write-all"

@register
class TokenPermissions(Rule):
    id = "GHA002"
    title = "non-explicit or excessive GITHUB_TOKEN permissions"
    severity = Severity.MEDIUM
    description = (
        "Define 'permissions:' with the minimum privilege and avoid 'write-all'"
    )

    def _finding(self, wf: Workflow, line: int,  message: str, severity: Severity) -> Finding:
        return Finding(
            rule_id=self.id,
            title=self.title,
            message=message,
            severity=severity,
            location=Location(wf.path, line),
            snippet=wf.snippet(line),
        )

    def check(self, workflow: Workflow) -> list[Finding]:
        findings: list[Finding] = []
        top_defined = "permissions" in workflow.data

        if top_defined and _is_write_all(workflow.data["permissions"]):
            line = _line_of_key(workflow.data, "permissions")
            findings.append(self._finding(
                workflow, line,
                "The workflow grants 'write-all' to the GITHUB_TOKEN.", Severity.HIGH))
            
        for job in workflow.jobs:
            if "permissions" in job.data:
                if _is_write_all(job.data["permissions"]):
                    line = _line_of_key(job.data, "permissions")
                    findings.append(self._finding(
                        workflow, line,
                        f"Job '{job.id}' grants 'write-all'to the GITHUB_TOKEN.",
                        Severity.HIGH))
            elif not top_defined:
                findings.append(self._finding(
                    workflow, job.line,
                    f"Job '{job.id}' does not declare 'permissions:' (and there is none at workflow level).",
                    Severity.MEDIUM))
        return findings