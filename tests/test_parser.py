from pathlib import Path

from ghapolicy.parser import load_workflow

FX = Path(__file__).parent / "fixtures"


def test_parser_keeps_lines():
    wf = load_workflow(FX / "unpinned.yml")
    steps = wf.jobs[0].steps
    assert len(steps) == 3
    assert steps[0].uses == "actions/checkout@v4"
    assert steps[0].uses_line == 7

def test_triggers_in_all_forms(tmp_path):
    assert load_workflow(FX / "inject_multiline.yml").triggers() == {"issue_comment"}  # string
    assert load_workflow(FX / "inject_vuln.yml").triggers() == {"pull_request_target"}  # mapping
    f = tmp_path / "w.yml"
    f.write_text("on: [push, pull_request]\njobs: {}\n")
    assert load_workflow(f).triggers() == {"push", "pull_request"}  # list
