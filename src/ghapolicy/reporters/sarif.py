import json

from ghapolicy import __version__
from ghapolicy.models import Finding
from ghapolicy.rules import all_rules

_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


def render(findings: list[Finding]) -> str:
    rules = [
        {"id": r.id, "name": r.title, "shortDescription": {"text": r.title},
         "fullDescription": {"text": r.description or r.title}}
        for r in all_rules()
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": _LEVEL[f.severity.value],
            "message": {"text": f.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.location.file.replace("\\", "/")},
                    "region": {"startLine": f.location.line},
                }
            }],
        }
        for f in findings
    ]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ghapolicy", "version": __version__, "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)
