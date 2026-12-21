# Importar las reglas para que se registren.
from . import permissions, pinned_actions, script_injection  # noqa: F401
from .registry import all_rules, register

__all__ = ["all_rules", "register"]