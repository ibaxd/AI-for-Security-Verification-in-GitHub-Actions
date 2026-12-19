from .base import Rule

_REGISTRY: dict[str, type[Rule]] = {}


def register(cls: type[Rule]) -> type[Rule]:
    """Decorador: registra una regla por su id."""
    _REGISTRY[cls.id] = cls
    return cls


def all_rules(enabled: set[str] | None = None) -> list[Rule]:
    """Instancias de las reglas registradas (opcionalmente filtradas por id)."""
    return [c() for i, c in sorted(_REGISTRY.items()) if enabled is None or i in enabled]
