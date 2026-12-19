from abc import ABC, abstractmethod

from ghapolicy.models import Finding, Severity
from ghapolicy.parser import Workflow


class Rule(ABC):
    id: str = ""
    title: str = ""
    severity: Severity = Severity.MEDIUM
    description: str = ""

    @abstractmethod
    def check(self, workflow: Workflow) -> list[Finding]:
        """Devuelve los hallazgos de esta regla para un workflow."""
