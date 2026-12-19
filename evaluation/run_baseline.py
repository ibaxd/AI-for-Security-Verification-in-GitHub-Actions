"""Ejecuta las configuraciones sobre dataset/ y calcula métricas.

TODO: cargar dataset/labels.csv, ejecutar ghapolicy.engine.scan(dataset/workflows)
y comparar con zizmor/actionlint (ghapolicy.baselines).
"""
from pathlib import Path

from ghapolicy import engine

DATASET = Path(__file__).resolve().parent.parent / "dataset" / "workflows"

if __name__ == "__main__":
    findings = engine.scan(DATASET)
    print(f"{len(findings)} hallazgos sobre el dataset (cálculo de métricas pendiente).")
