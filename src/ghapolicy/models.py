"""Contrato de datos compartido por reglas, reporters, baselines e IA."""
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Location:
    file: str
    line: int
    column: int = 0


@dataclass
class Finding:
    rule_id: str                 # p. ej. "GHA001"
    title: str
    message: str
    severity: Severity
    location: Location
    snippet: str = ""
    source: str = "rules"        # "rules" | "ai" | "zizmor" | "actionlint"
    metadata: dict = field(default_factory=dict)
