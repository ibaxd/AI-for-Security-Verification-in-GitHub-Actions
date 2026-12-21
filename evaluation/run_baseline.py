"""Runs the configurations on dataset/ and computes metrics.

TODO: load dataset/labels.csv, run ghapolicy.engine.scan(dataset/workflows)
and compare with zizmor/actionlint (ghapolicy.baselines).
"""
from pathlib import Path

from ghapolicy import engine

DATASET = Path(__file__).resolve().parent.parent / "dataset" / "workflows"

if __name__ == "__main__":
    findings = engine.scan(DATASET)
    print(f"{len(findings)} findings on the dataset (metrics computation pending).")