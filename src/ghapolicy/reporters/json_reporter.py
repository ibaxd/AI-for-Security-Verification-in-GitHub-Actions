import json
from dataclasses import asdict

from ghapolicy.models import Finding


def render(findings: list[Finding]) -> str:
    return json.dumps([asdict(f) for f in findings], indent=2, default=str)
