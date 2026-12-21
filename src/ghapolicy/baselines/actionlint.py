"""actionlint wrapper (https://github.com/rhysd/actionlint).

TODO (intermediate submission): run `actionlint -format '{{json .}}' <path>` and
convert the output to ghapolicy.models.Finding with source="actionlint".
"""
from ghapolicy.models import Finding


def run(path: str) -> list[Finding]:
    raise NotImplementedError("Not implemented yet")