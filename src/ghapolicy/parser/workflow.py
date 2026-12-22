from dataclasses import dataclass, field
from pathlib import Path

from ruamel.yaml import YAML


def _line_of_key(node, key, default: int = 1) -> int:
    try:
        return node.lc.key(key)[0] + 1
    except (AttributeError, KeyError, IndexError, TypeError):
        return default


@dataclass
class Step:
    job_id: str
    index: int
    line: int
    data: dict
    uses: str | None = None
    uses_line: int | None = None
    run: str | None = None
    run_line: int | None = None


@dataclass
class Job:
    id: str
    line: int
    data: dict
    steps: list[Step] = field(default_factory=list)
    uses: str | None = None          # reusable workflow a nivel de job
    uses_line: int | None = None


@dataclass
class Workflow:
    path: str
    data: dict
    jobs: list[Job]
    lines: list[str]

    def snippet(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].rstrip()
        return ""

    def triggers(self) -> set[str]:
        """Event names under 'on:' (string, list or mapping form)."""
        on = self.data.get("on", self.data.get(True))
        if isinstance(on, str):
            return {on}
        if isinstance(on, dict):
            return {str(k) for k in on}
        if isinstance(on, list):
            return {str(x) for x in on}
        return set()


def load_workflow(path: str | Path) -> Workflow:
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    data = YAML(typ="rt").load(text) or {}
    jobs: list[Job] = []
    raw_jobs = data.get("jobs") or {}
    for job_id, jd in raw_jobs.items():
        if not hasattr(jd, "get"):
            continue
        job = Job(
            id=str(job_id),
            line=_line_of_key(raw_jobs, job_id),
            data=jd,
            uses=jd.get("uses"),
            uses_line=_line_of_key(jd, "uses") if "uses" in jd else None,
        )
        for i, sd in enumerate(jd.get("steps") or []):
            if not hasattr(sd, "get"):
                continue
            job.steps.append(
                Step(
                    job_id=job.id,
                    index=i,
                    line=sd.lc.line + 1,
                    data=sd,
                    uses=sd.get("uses"),
                    uses_line=_line_of_key(sd, "uses") if "uses" in sd else None,
                    run=sd.get("run"),
                    run_line=_line_of_key(sd, "run") if "run" in sd else None,
                )
            )
        jobs.append(job)
    return Workflow(path=str(path), data=data, jobs=jobs, lines=text.splitlines())
