"""GHA001: acciones de terceros sin fijar a un SHA de commit."""
import re

from ghapolicy.models import Finding, Location, Severity
from ghapolicy.parser import Workflow

from .base import Rule
from .registry import register

_SHA = re.compile(r"^[0-9a-f]{40}$")


def _is_unpinned(uses: str) -> bool:
    if uses.startswith("./") or uses.startswith("docker://"):
        return False  # acción local o imagen docker (se trata en otra regla)
    if "@" not in uses:
        return True
    ref = uses.rsplit("@", 1)[1]
    return not _SHA.match(ref)


@register
class PinnedActions(Rule):
    id = "GHA001"
    title = "Acción sin fijar a SHA de commit"
    severity = Severity.HIGH
    description = "Las referencias por tag o rama pueden cambiar; fijar a un SHA completo."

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
                        message=f"'{uses}' no está fijada a un SHA de commit de 40 caracteres.",
                        severity=self.severity,
                        location=Location(workflow.path, line),
                        snippet=workflow.snippet(line),
                    )
                )
        return findings
