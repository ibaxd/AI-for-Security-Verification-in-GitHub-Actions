"""Run the rule-based configuration on the labeled dataset and compute detection metrics.

    python -m evaluation.run_baseline [--dataset dataset] [--out results] [--name rules]

Writes metrics_<name>.csv, metrics_<name>.md and errors_<name>.csv into --out.
"""
import argparse
import sys
from dataclasses import dataclass, field
from pathlib import Path

from ruamel.yaml.error import YAMLError

from evaluation import metrics, report
from evaluation.dataset import POLICIES, Dataset, DatasetError, load_dataset
from ghapolicy.models import Finding
from ghapolicy.parser import load_workflow
from ghapolicy.rules import all_rules

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASET = REPO_ROOT / "dataset"
DEFAULT_OUT = REPO_ROOT / "results"


@dataclass
class RunResult:
    findings: dict[str, list[Finding]] = field(default_factory=dict)
    failures: dict[str, list[str]] = field(default_factory=dict)

    @property
    def predicted(self) -> set[tuple[str, str]]:
        """(file, policy) pairs for which the tool reported at least one finding."""
        return {
            (file, f.rule_id)
            for file, found in self.findings.items()
            for f in found
            if f.rule_id in POLICIES
        }


def run_rules(dataset: Dataset) -> RunResult:
    """Run every registered rule on every workflow of the manifest.

    A file that cannot be parsed, or a rule that crashes, is never ignored silently: it is
    recorded in `failures` and shown in the console and in the error report.
    """
    result = RunResult()
    rules = all_rules()
    for name in dataset.files:
        result.findings[name] = []
        try:
            workflow = load_workflow(dataset.workflows_dir / name)
        except (YAMLError, OSError, UnicodeDecodeError) as exc:
            first_line = (str(exc).strip().splitlines() or [""])[0]
            result.failures.setdefault(name, []).append(
                f"parse failure: {type(exc).__name__}: {first_line}"
            )
            continue
        for rule in rules:
            try:
                result.findings[name].extend(rule.check(workflow))
            except Exception as exc:  # noqa: BLE001 - a rule bug must not abort the evaluation
                result.failures.setdefault(name, []).append(
                    f"rule {rule.id} crashed: {type(exc).__name__}: {exc}"
                )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m evaluation.run_baseline",
        description="Evaluate the rule-based configuration on the labeled dataset.",
    )
    parser.add_argument("--dataset", default=str(DEFAULT_DATASET), help="dataset directory")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="output directory")
    parser.add_argument("--name", default="rules",
                        help="configuration name used in the output file names")
    args = parser.parse_args(argv)

    try:
        dataset = load_dataset(args.dataset)
    except DatasetError as exc:
        print(exc, file=sys.stderr)
        return 2

    for warning in dataset.warnings:
        print(f"[warn] {warning}")

    run = run_rules(dataset)
    truth = dataset.positive_pairs()
    predicted = run.predicted

    per_policy = metrics.confusion(dataset.files, POLICIES, truth, predicted)
    rows = report.metric_rows(per_policy)
    errors = report.error_rows(dataset, POLICIES, run.findings, run.failures, truth, predicted)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    table = report.to_markdown(rows)
    report.write_csv(out / f"metrics_{args.name}.csv", report.METRIC_COLUMNS, rows)
    (out / f"metrics_{args.name}.md").write_text(table, encoding="utf-8")
    report.write_csv(out / f"errors_{args.name}.csv", report.ERROR_COLUMNS, errors)

    n_pairs = len(dataset.files) * len(POLICIES)
    print(f"{len(dataset.files)} workflows x {len(POLICIES)} policies = {n_pairs} pairs; "
          f"{len(truth)} labeled positive.\n")
    print(table)
    n_fp = sum(1 for e in errors if e["error"] == "FP")
    print(f"{len(errors)} errors ({n_fp} FP, {len(errors) - n_fp} FN) -> "
          f"{out / f'errors_{args.name}.csv'}")
    if run.failures:
        print(f"\n[warn] {len(run.failures)} file(s) had failures (results may be incomplete):")
        for name, messages in sorted(run.failures.items()):
            for message in messages:
                print(f"  - {name}: {message}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
