from .base import Rule

_REGISTRY: dict[str, type[Rule]] = {}


def register(cls: type[Rule]) -> type[Rule]:
    """Decorator: registers a rule by its id."""
    _REGISTRY[cls.id] = cls
    return cls


def all_rules(enabled: set[str] | None = None) -> list[Rule]:
    """Instances of the registered rules (optionally filtered by id)."""
    return [c() for i, c in sorted(_REGISTRY.items()) if enabled is None or i in enabled]