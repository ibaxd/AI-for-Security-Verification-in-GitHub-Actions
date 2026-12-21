"""zizmor wrapper (https://github.com/zizmorcore/zizmor).

TODO (intermediate submission): run `zizmor --format json <path>` and convert
the output to ghapolicy.models.Finding with source="zizmor".
"""
from ghapolicy.models import Finding


def run(path: str) -> list[Finding]:
    raise NotImplementedError("Not implemented yet")