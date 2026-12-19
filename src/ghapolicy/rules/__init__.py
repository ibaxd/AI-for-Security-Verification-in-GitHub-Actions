# Importar las reglas para que se registren.
from . import pinned_actions  # noqa: F401
from .registry import all_rules, register

__all__ = ["all_rules", "register"]