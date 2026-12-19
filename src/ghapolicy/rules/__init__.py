from .registry import all_rules, register

# Importar las reglas para que se registren.
from . import pinned_actions  # noqa: F401,E402

__all__ = ["all_rules", "register"]
