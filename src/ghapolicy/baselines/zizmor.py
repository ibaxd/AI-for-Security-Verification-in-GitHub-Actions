"""Wrapper de zizmor (https://github.com/zizmorcore/zizmor).

TODO (entrega intermedia): ejecutar `zizmor --format json <path>` y convertir
la salida a ghapolicy.models.Finding con source="zizmor".
"""
from ghapolicy.models import Finding


def run(path: str) -> list[Finding]:
    raise NotImplementedError("Pendiente de implementar")
