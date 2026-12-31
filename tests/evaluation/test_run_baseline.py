import csv

from conftest import CLEAN, UNPINNED

from evaluation.run_baseline import main

BROKEN = "name: [unclosed\non: push\njobs: {}\n"  # invalid YAML


def _dataset(build_dataset):
    workflows = {
        "unpinned.yml": UNPINNED,   # GHA001 labeled and detected      -> TP
        "clean.yml": CLEAN,         # nothing labeled, nothing detected -> TN
        "fp.yml": UNPINNED,         # detected but not labeled          -> FP
        "missed.yml": CLEAN,        # labeled GHA003 but not detected   -> FN
        "broken.yml": BROKEN,       # cannot be parsed, labeled GHA001  -> FN with a note
    }
    labels = [
        ("unpinned.yml", "GHA001", 9, "na"),
        ("missed.yml", "GHA003", 9, "yes"),
        ("broken.yml", "GHA001", 1, "na"),
    ]
    return build_dataset(workflows, labels)


def test_end_to_end(build_dataset, tmp_path, capsys):
    root = _dataset(build_dataset)
    out = tmp_path / "results"
    assert main(["--dataset", str(root), "--out", str(out)]) == 0

    metrics = {r["policy"]: r for r in csv.DictReader((out / "metrics_rules.csv").open(newline=""))}
    gha001 = metrics["GHA001"]
    assert (gha001["tp"], gha001["fp"], gha001["fn"], gha001["tn"]) == ("1", "1", "1", "2")
    gha003 = metrics["GHA003"]
    assert (gha003["tp"], gha003["fp"], gha003["fn"], gha003["tn"]) == ("0", "0", "1", "4")
    assert gha003["precision"] == ""  # undefined, not 0
    assert (out / "metrics_rules.md").read_text().startswith("| Policy |")

    errors = list(csv.DictReader((out / "errors_rules.csv").open(newline="")))
    summary = {(e["file"], e["policy_id"], e["error"]) for e in errors}
    assert summary == {
        ("fp.yml", "GHA001", "FP"),
        ("broken.yml", "GHA001", "FN"),
        ("missed.yml", "GHA003", "FN"),
    }
    by_file = {e["file"]: e for e in errors}
    assert by_file["fp.yml"]["tool_lines"] == "9"
    assert "unpinned" in by_file["fp.yml"]["message"] or "pinned" in by_file["fp.yml"]["message"]
    assert "parse failure" in by_file["broken.yml"]["note"]
    assert by_file["missed.yml"]["exploitable"] == "yes"

    console = capsys.readouterr().out
    assert "3 errors (1 FP, 2 FN)" in console
    assert "broken.yml" in console  # parse failures are never silent


def test_invalid_dataset_returns_exit_code_2(build_dataset, tmp_path, capsys):
    root = build_dataset({"a.yml": CLEAN}, [("a.yml", "GHA099", 1, "na")])
    assert main(["--dataset", str(root), "--out", str(tmp_path / "r")]) == 2
    assert "unknown policy_id" in capsys.readouterr().err
