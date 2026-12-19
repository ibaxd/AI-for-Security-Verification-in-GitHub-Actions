from pathlib import Path

from ghapolicy.parser import load_workflow

FX = Path(__file__).parent / "fixtures"


def test_parser_keeps_lines():
    wf = load_workflow(FX / "unpinned.yml")
    steps = wf.jobs[0].steps
    assert len(steps) == 3
    assert steps[0].uses == "actions/checkout@v4"
    assert steps[0].uses_line == 7
