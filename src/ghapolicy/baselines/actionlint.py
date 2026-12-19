"""Wrapper de actionlint (https://github.com/rhysd/actionlint).

TODO (entrega intermedia): ejecutar `actionlint -format '{{json .}}' <path>` y
convertir la salida a ghapolicy.models.Finding con source="actionlint".
"""
from ghapolicy.models import Finding


def run(path: str) -> list[Finding]:
    raise NotImplementedError("Pendiente de implementar")
