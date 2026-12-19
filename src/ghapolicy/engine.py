from pathlib import Path

from ruamel.yaml.error import YAMLError

from ghapolicy.models import Finding
from ghapolicy.parser import load_workflow
from ghapolicy.rules import all_rules


def discover(path: str | Path) -> list[Path]:
    p = Path(path)
    if p.is_file():
        return [p]
    return sorted([*p.rglob("*.yml"), *p.rglob("*.yaml")])


def scan(path: str | Path, enabled: set[str] | None = None) -> list[Finding]:
    rules = all_rules(enabled)
    findings: list[Finding] = []
    for f in discover(path):
        try:
            wf = load_workflow(f)
        except (YAMLError, OSError, UnicodeDecodeError) as exc:
            print(f"[warn] no se pudo parsear {f}: {exc}")
            continue
        for rule in rules:
            findings.extend(rule.check(wf))
    return findings
