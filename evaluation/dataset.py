"""Load and validate the labeled dataset (manifest.csv, labels.csv, workflows/).

Validation collects *every* problem and reports them together, so that a hand-edited
CSV can be fixed in one pass instead of one error at a time.
"""
import csv
from dataclasses import dataclass, field
from pathlib import Path

POLICIES = ("GHA001", "GHA002", "GHA003", "GHA004", "GHA005", "GHA006")

# Policies for which "exploitable" is not meaningful (see dataset/README.md).
NA_POLICIES = frozenset({"GHA001", "GHA002", "GHA005"})
EXPLOITABLE_VALUES = frozenset({"yes", "no", "na", "unclear"})

_WORKFLOW_SUFFIXES = {".yml", ".yaml"}
_LABEL_COLUMNS = {"file", "policy_id", "line", "exploitable"}


class DatasetError(Exception):
    """The dataset is inconsistent. `problems` lists every issue found."""

    def __init__(self, problems: list[str]):
        self.problems = list(problems)
        lines = [f"{len(self.problems)} problem(s) found in the dataset:"]
        lines += [f"  - {p}" for p in self.problems]
        super().__init__("\n".join(lines))


@dataclass(frozen=True)
class Label:
    file: str
    policy_id: str
    line: int
    exploitable: str


@dataclass
class Dataset:
    root: Path
    workflows_dir: Path
    manifest: dict[str, dict[str, str]]
    labels: list[Label]
    warnings: list[str] = field(default_factory=list)

    @property
    def files(self) -> list[str]:
        """Every workflow in the manifest (violating and clean), in manifest order."""
        return list(self.manifest)

    def positive_pairs(self) -> set[tuple[str, str]]:
        """Ground-truth positives as (file, policy_id) pairs."""
        return {(lb.file, lb.policy_id) for lb in self.labels}

    def labeled_lines(self, file: str, policy_id: str) -> list[int]:
        return sorted(
            lb.line for lb in self.labels if lb.file == file and lb.policy_id == policy_id
        )

    def exploitable_values(self, file: str, policy_id: str) -> list[str]:
        return sorted(
            {lb.exploitable for lb in self.labels if lb.file == file and lb.policy_id == policy_id}
        )


def _read_csv(path: Path, required: set[str], problems: list[str]) -> list[tuple[int, dict]]:
    """Rows as (csv line number, stripped values). Reads with newline="" (CRLF-safe)."""
    if not path.is_file():
        problems.append(f"{path.name}: file not found ({path})")
        return []
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = required - set(reader.fieldnames or [])
        if missing:
            problems.append(f"{path.name}: missing column(s): {', '.join(sorted(missing))}")
            return []
        rows = []
        for number, row in enumerate(reader, start=2):
            clean = {k: (v or "").strip() for k, v in row.items() if k is not None}
            rows.append((number, clean))
    return rows


def _check_label(number: int, row: dict, manifest: dict, line_counts: dict) -> list[str]:
    """Problems of one labels.csv row (empty list if the row is valid)."""
    where = f"labels.csv:{number}"
    file, policy = row["file"], row["policy_id"]
    exploitable = row["exploitable"]
    problems = []

    if file not in manifest:
        problems.append(f"{where}: file '{file}' is not in manifest.csv")
    if policy not in POLICIES:
        problems.append(f"{where}: unknown policy_id '{policy}' (expected {', '.join(POLICIES)})")

    if exploitable not in EXPLOITABLE_VALUES:
        allowed = ", ".join(sorted(EXPLOITABLE_VALUES))
        problems.append(f"{where}: invalid exploitable '{exploitable}' (expected {allowed})")
    elif policy in NA_POLICIES and exploitable != "na":
        problems.append(f"{where}: exploitable must be 'na' for {policy}, found '{exploitable}'")
    elif policy in POLICIES and policy not in NA_POLICIES and exploitable == "na":
        problems.append(f"{where}: exploitable cannot be 'na' for {policy}")

    try:
        line = int(row["line"])
    except ValueError:
        problems.append(f"{where}: line must be an integer, found '{row['line']}'")
    else:
        if line < 1:
            problems.append(f"{where}: line must be >= 1, found {line}")
        elif file in line_counts and line > line_counts[file]:
            problems.append(
                f"{where}: line {line} is beyond the end of '{file}' ({line_counts[file]} lines)"
            )
    return problems


def load_dataset(root: str | Path) -> Dataset:
    """Load `root`/manifest.csv, `root`/labels.csv and `root`/workflows/ and validate them.

    Raises DatasetError listing every problem if anything is inconsistent.
    """
    root = Path(root)
    workflows_dir = root / "workflows"
    problems: list[str] = []
    warnings: list[str] = []

    manifest_rows = _read_csv(root / "manifest.csv", {"file"}, problems)
    label_rows = _read_csv(root / "labels.csv", _LABEL_COLUMNS, problems)

    workflows_ok = workflows_dir.is_dir()
    if not workflows_ok:
        problems.append(f"workflows directory not found ({workflows_dir})")

    manifest: dict[str, dict[str, str]] = {}
    line_counts: dict[str, int] = {}
    for number, row in manifest_rows:
        name = row["file"]
        if not name:
            problems.append(f"manifest.csv:{number}: empty file name")
        elif name in manifest:
            problems.append(f"manifest.csv:{number}: duplicate file '{name}'")
        else:
            manifest[name] = row
            path = workflows_dir / name
            if path.is_file():
                text = path.read_text(encoding="utf-8", errors="replace")
                line_counts[name] = len(text.splitlines())
            elif workflows_ok:
                problems.append(f"manifest.csv:{number}: '{name}' not found in {workflows_dir}")

    labels: list[Label] = []
    seen: set[tuple[str, str, str]] = set()
    for number, row in label_rows:
        row_problems = _check_label(number, row, manifest, line_counts)
        key = (row["file"], row["policy_id"], row["line"])
        if key in seen:
            row_problems.append(f"labels.csv:{number}: duplicate row {key}")
        seen.add(key)
        problems += row_problems
        if not row_problems:
            labels.append(
                Label(row["file"], row["policy_id"], int(row["line"]), row["exploitable"])
            )

    if workflows_ok:
        untracked = sorted(
            p.name
            for p in workflows_dir.iterdir()
            if p.is_file() and p.suffix.lower() in _WORKFLOW_SUFFIXES and p.name not in manifest
        )
        for name in untracked:
            warnings.append(f"'{name}' is in workflows/ but not in manifest.csv (it is ignored)")

    if problems:
        raise DatasetError(problems)
    return Dataset(root, workflows_dir, manifest, labels, warnings)
