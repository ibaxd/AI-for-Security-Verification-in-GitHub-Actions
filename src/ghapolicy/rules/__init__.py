# Import the rules so that they register themselves.
from . import (  # noqa: F401
    permissions,
    pinned_actions,
    pull_request_target,
    script_injection,
    secrets_inherit,
    self_hosted_runner,
)
from .registry import all_rules, register

__all__ = ["all_rules", "register"]