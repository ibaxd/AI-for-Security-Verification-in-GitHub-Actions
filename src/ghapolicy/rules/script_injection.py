"""GHA003: Script injection via an untrusted context in 'run:' or github-script."""
import re

from ghapolicy.models import Finding, Location, Severity
from ghapolicy.parser import Workflow
from ghapolicy.parser.workflow import _line_of_key

from .base import Rule
from .registry import register

# Expresión de GitHub Actions: ${{ ... }}
_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)

# Índices o comodines: commits[0], commits.*
_IDX = r"(?:\.\*|\[[^\]]*\])"

# Contextos que un atacante puede controlar (título de issue, rama, mensaje de commit...).
# Basado en la guía "Security hardening for GitHub Actions".
_UNTRUSTED = [
    re.compile(r"(?<![\w.])" + p + r"(?![\w])")
    for p in (
        r"github\.event\.issue\.(?:title|body)",
        r"github\.event\.pull_request\.(?:title|body)",
        r"github\.event\.pull_request\.head\.(?:ref|label)",
        r"github\.event\.pull_request\.head\.repo\.default_branch",
        r"github\.event\.comment\.body",
        r"github\.event\.review\.body",
        r"github\.event\.review_comment\.body",
        r"github\.event\.discussion\.(?:title|body)",
        r"github\.event\.pages" + _IDX + r"\.page_name",
        r"github\.event\.commits" + _IDX + r"\.(?:message|author\.(?:name|email))",
        r"github\.event\.head_commit\.(?:message|author\.(?:name|email))",
        r"github\.event\.workflow_run\.(?:head_branch|head_commit\.(?:message|author\.(?:name|email)))",
        r"github\.event\.workflow_run\.pull_requests" + _IDX + r"\.head\.ref",
        r"github\.head_ref",
    )
]

# Triggers que ejecutan con secretos / token con escritura y los dispara un tercero.
_PRIVILEGED = {
    "pull_request_target", "issue_comment", "issues",
    "workflow_run", "discussion", "discussion_comment",
}


def is_untrusted(expr: str) -> bool:
    """True si la expresión referencia un contexto controlable por un atacante."""
    norm = re.sub(r"\s+", "", expr)
    return any(p.search(norm) for p in _UNTRUSTED)


def _triggers(data) -> set[str]:
    on = data.get("on", data.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    if isinstance(on, list):
        return {str(x) for x in on}
    return set()


@register
class ScriptInjection(Rule):
    id = "GHA003"
    title = "Possible script injection via an untrusted context"
    severity = Severity.HIGH
    description = (
        "Do not interpolate ${{ ... }} with data controllable by an attacker within 'run:'"
        "or 'actions/github-script'. Pass the value via an environment variable."
    )

    def check(self, workflow: Workflow) -> list[Finding]:
        privileged = bool(_triggers(workflow.data) & _PRIVILEGED)
        severity = Severity.CRITICAL if privileged else Severity.HIGH
        findings: list[Finding] = []
        for job in workflow.jobs:
            for step in job.steps:
                if step.run is not None and step.run_line:
                    findings += self._scan(workflow, job.id, str(step.run),
                                           step.run_line, "run", severity, privileged)
                if step.uses and str(step.uses).startswith("actions/github-script"):
                    with_ = step.data.get("with")
                    if hasattr(with_, "get") and with_.get("script") is not None:
                        findings += self._scan(workflow, job.id, str(with_["script"]),
                                               _line_of_key(with_, "script"), "script",
                                               severity, privileged)
        return findings

    def _scan(self, wf, job_id, text, key_line, key, severity, privileged):
        # ¿Cómo está escrito el valor? Para calcular la línea exacta de cada expresión.
        first = wf.lines[key_line - 1] if 1 <= key_line <= len(wf.lines) else ""
        rest = first.split(f"{key}:", 1)[1].strip() if f"{key}:" in first else ""
        if rest[:1] == "|":      # bloque literal: el texto empieza en la línea siguiente
            base = key_line + 1
        elif rest[:1] == ">":    # bloque plegado: se pierden los saltos de línea
            base = None
        else:                    # valor en la misma línea
            base = key_line

        out = []
        for m in _EXPR.finditer(text):
            expr = m.group(1).strip()
            if not is_untrusted(expr):
                continue
            line = key_line if base is None else base + text[: m.start()].count("\n")
            sink = "'run:'" if key == "run" else "'actions/github-script'"
            out.append(Finding(
                rule_id=self.id,
                title=self.title,
                message=(f"The expression '${{{{ {expr} }}}}' is interpolated directly into {sink}; "
                         "an attacker could inject commands. Pass it via 'env:'."),
                severity=severity,
                location=Location(wf.path, line),
                snippet=wf.snippet(line),
                metadata={"context": expr, "job": job_id, "sink": key,
                          "privileged_trigger": privileged},
            ))
        return out