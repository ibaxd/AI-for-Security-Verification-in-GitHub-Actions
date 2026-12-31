"""GHA003: script injection from untrusted context in `run:` or github-script."""
import re

from ghapolicy.models import Finding, Location, Severity
from ghapolicy.parser import Workflow
from ghapolicy.parser.workflow import _line_of_key

from .base import Rule
from .registry import register

# GitHub Actions expression: ${{ ... }}
_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)

# Array index or wildcard: commits[0], commits.*
_IDX = r"(?:\.\*|\[[^\]]*\])"

# Contexts an attacker can control (issue title, branch name, commit message...).
# Based on GitHub's "Security hardening for GitHub Actions" guide.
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

# Triggers that run with secrets / a write token and can be fired by a third party.
_PRIVILEGED = {
    "pull_request_target", "issue_comment", "issues",
    "workflow_run", "discussion", "discussion_comment",
}


def is_untrusted(expr: str) -> bool:
    """True if the expression references an attacker-controllable context."""
    norm = re.sub(r"\s+", "", expr)
    return any(p.search(norm) for p in _UNTRUSTED)


# Workflow inputs (`workflow_dispatch` / `workflow_call`) are set by whoever triggers the
# workflow: write access for a manual run, or the caller for a reusable workflow. The risk is
# lower than with attacker-controlled event data, but interpolating them into a script is
# still unsafe, so they are reported with a lower severity.
_INPUT = re.compile(r"(?<![\w.])(?:github\.event\.)?inputs(?:\.[\w-]+|\[)")


def is_input(expr: str) -> bool:
    """True if the expression references a workflow input (`inputs.*`, `github.event.inputs.*`)."""
    return bool(_INPUT.search(re.sub(r"\s+", "", expr)))


@register
class ScriptInjection(Rule):
    id = "GHA003"
    title = "Possible script injection from untrusted context"
    severity = Severity.HIGH
    description = (
        "Do not interpolate attacker-controllable ${{ ... }} values (or workflow inputs, with "
        "lower severity) into 'run:' or 'actions/github-script'. Pass the value through an "
        "environment variable instead."
    )

    def check(self, workflow: Workflow) -> list[Finding]:
        privileged = bool(workflow.triggers() & _PRIVILEGED)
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
        # How is the value written? Needed to compute the exact line of each expression.
        first = wf.lines[key_line - 1] if 1 <= key_line <= len(wf.lines) else ""
        rest = first.split(f"{key}:", 1)[1].strip() if f"{key}:" in first else ""
        if rest[:1] == "|":      # literal block: text starts on the next line
            base = key_line + 1
        elif rest[:1] == ">":    # folded block: newlines are lost, report the key line
            base = None
        else:                    # value on the same line
            base = key_line

        out = []
        for m in _EXPR.finditer(text):
            expr = m.group(1).strip()
            if is_untrusted(expr):
                context_type, level = "untrusted", severity
                reason = "an attacker can inject commands"
            elif is_input(expr):
                context_type, level = "input", Severity.MEDIUM
                reason = ("workflow inputs are set by whoever triggers the workflow, so the risk "
                          "is lower, but it is still unsafe")
            else:
                continue
            line = key_line if base is None else base + text[: m.start()].count("\n")
            sink = "'run:'" if key == "run" else "'actions/github-script'"
            out.append(Finding(
                rule_id=self.id,
                title=self.title,
                message=(f"Expression '${{{{ {expr} }}}}' is interpolated directly into {sink}; "
                         f"{reason}. Pass it through 'env:' instead."),
                severity=level,
                location=Location(wf.path, line),
                snippet=wf.snippet(line),
                metadata={"context": expr, "context_type": context_type, "job": job_id,
                          "sink": key, "privileged_trigger": privileged},
            ))
        return out