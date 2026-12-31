"""Turn metrics and findings into CSV / Markdown tables and an error report."""
import csv
from collections.abc import Iterable
from pathlib import Path

from evaluation.dataset import Dataset
from evaluation.metrics import Counts, macro, micro
from ghapolicy.models import Finding

METRIC_COLUMNS = ["policy", "tp", "fp", "fn", "tn", "precision", "recall", "f1", "fpr"]
ERROR_COLUMNS = [
    "file", "policy_id", "error", "labeled_lines", "tool_lines", "exploitable", "note", "message",
]


def metric_rows(per_policy: dict[str, Counts]) -> list[dict]:
    """One row per policy, then the 'micro' and 'macro' summary rows."""
    rows = [
        {"policy": policy, "tp": c.tp, "fp": c.fp, "fn": c.fn, "tn": c.tn,
         "precision": c.precision, "recall": c.recall, "f1": c.f1, "fpr": c.fpr}
        for policy, c in per_policy.items()
    ]
    total = micro(per_policy)
    rows.append({"policy": "micro", "tp": total.tp, "fp": total.fp, "fn": total.fn,
                 "tn": total.tn, "precision": total.precision, "recall": total.recall,
                 "f1": total.f1, "fpr": total.fpr})
    mean = macro(per_policy)
    rows.append({"policy": "macro", "tp": None, "fp": None, "fn": None, "tn": None, **mean})
    return rows


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{100 * value:.1f}%"


def _ratio(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "n/a"
    return f"{numerator}/{denominator} ({100 * numerator / denominator:.1f}%)"


def to_markdown(rows: list[dict]) -> str:
    """Markdown table with absolute numbers next to the percentages."""
    header = ["Policy", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1", "FPR"]
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for r in rows:
        if r["tp"] is None:  # macro row: no pooled counts, only the mean of each metric
            cells = [r["policy"], "", "", "", "", _pct(r["precision"]), _pct(r["recall"]),
                     _pct(r["f1"]), _pct(r["fpr"])]
        else:
            tp, fp, fn, tn = r["tp"], r["fp"], r["fn"], r["tn"]
            cells = [r["policy"], str(tp), str(fp), str(fn), str(tn),
                     _ratio(tp, tp + fp), _ratio(tp, tp + fn), _pct(r["f1"]), _ratio(fp, fp + tn)]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def _csv_value(value):
    if value is None:
        return ""
    return round(value, 4) if isinstance(value, float) else value


def write_csv(path: Path, columns: list[str], rows: Iterable[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({c: _csv_value(row.get(c)) for c in columns})


def error_rows(
    dataset: Dataset,
    policies: Iterable[str],
    findings: dict[str, list[Finding]],
    failures: dict[str, list[str]],
    truth: set[tuple[str, str]],
    predicted: set[tuple[str, str]],
) -> list[dict]:
    """Every false positive and false negative, with where to look."""
    rows = []
    for policy in policies:
        for file in dataset.files:
            is_true = (file, policy) in truth
            is_flagged = (file, policy) in predicted
            if is_true == is_flagged:
                continue
            hits = [f for f in findings.get(file, []) if f.rule_id == policy]
            rows.append({
                "file": file,
                "policy_id": policy,
                "error": "FN" if is_true else "FP",
                "labeled_lines": ";".join(map(str, dataset.labeled_lines(file, policy))),
                "tool_lines": ";".join(str(n) for n in sorted({f.location.line for f in hits})),
                "exploitable": ";".join(dataset.exploitable_values(file, policy)),
                "note": "; ".join(failures.get(file, [])),
                "message": hits[0].message if hits else "",
            })
    rows.sort(key=lambda r: (r["error"], r["policy_id"], r["file"]))
    return rows
