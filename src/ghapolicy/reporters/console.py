from ghapolicy.models import Finding


def render(findings: list[Finding]) -> str:
    if not findings:
        return "Sin hallazgos."
    out = []
    for f in findings:
        out.append(f"{f.location.file}:{f.location.line}  [{f.severity.value.upper()}] "
                   f"{f.rule_id} {f.message}")
    out.append(f"\n{len(findings)} hallazgo(s).")
    return "\n".join(out)
