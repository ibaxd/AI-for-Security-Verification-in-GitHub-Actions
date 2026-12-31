import pytest
from conftest import CLEAN, UNPINNED

from evaluation.dataset import DatasetError, load_dataset

WORKFLOWS = {"a.yml": UNPINNED, "b.yml": CLEAN}


def test_valid_dataset_loads(build_dataset):
    root = build_dataset(WORKFLOWS, [("a.yml", "GHA001", 9, "na"), ("a.yml", "GHA001", 5, "na")])
    ds = load_dataset(root)
    assert ds.files == ["a.yml", "b.yml"]
    assert ds.positive_pairs() == {("a.yml", "GHA001")}  # two lines, one pair
    assert ds.labeled_lines("a.yml", "GHA001") == [5, 9]
    assert ds.exploitable_values("a.yml", "GHA001") == ["na"]
    assert ds.warnings == []


def test_clean_file_without_labels_is_a_negative(build_dataset):
    ds = load_dataset(build_dataset(WORKFLOWS, [("a.yml", "GHA001", 9, "na")]))
    assert "b.yml" in ds.files
    assert ("b.yml", "GHA001") not in ds.positive_pairs()


@pytest.mark.parametrize(("row", "expected"), [
    (("a.yml", "GHA007", 9, "na"), "unknown policy_id"),
    (("zzz.yml", "GHA001", 9, "na"), "not in manifest.csv"),
    (("a.yml", "GHA001", 9, "maybe"), "invalid exploitable"),
    (("a.yml", "GHA001", 9, "yes"), "must be 'na' for GHA001"),
    (("a.yml", "GHA005", 9, "no"), "must be 'na' for GHA005"),
    (("a.yml", "GHA003", 9, "na"), "cannot be 'na' for GHA003"),
    (("a.yml", "GHA001", "abc", "na"), "line must be an integer"),
    (("a.yml", "GHA001", 0, "na"), "line must be >= 1"),
    (("a.yml", "GHA001", 999, "na"), "beyond the end"),
])
def test_invalid_label_rows(build_dataset, row, expected):
    with pytest.raises(DatasetError) as excinfo:
        load_dataset(build_dataset(WORKFLOWS, [row]))
    assert expected in str(excinfo.value)


def test_duplicate_label_row(build_dataset):
    row = ("a.yml", "GHA001", 9, "na")
    with pytest.raises(DatasetError, match="duplicate row"):
        load_dataset(build_dataset(WORKFLOWS, [row, row]))


def test_manifest_file_missing_from_workflows(build_dataset):
    root = build_dataset(WORKFLOWS, [], manifest_files=["a.yml", "b.yml", "ghost.yml"])
    with pytest.raises(DatasetError, match=r"'ghost\.yml' not found"):
        load_dataset(root)


def test_all_problems_are_reported_together(build_dataset):
    labels = [("a.yml", "GHA009", 9, "na"), ("a.yml", "GHA001", 9, "maybe")]
    with pytest.raises(DatasetError) as excinfo:
        load_dataset(build_dataset(WORKFLOWS, labels))
    assert len(excinfo.value.problems) == 2


def test_untracked_workflow_is_a_warning_not_an_error(build_dataset):
    root = build_dataset(WORKFLOWS, [], manifest_files=["a.yml"])
    ds = load_dataset(root)
    assert ds.files == ["a.yml"]
    assert any("b.yml" in w for w in ds.warnings)


def test_missing_column(build_dataset):
    root = build_dataset(WORKFLOWS, [])
    (root / "labels.csv").write_text("file,policy_id,line\r\n", encoding="utf-8")
    with pytest.raises(DatasetError, match="missing column"):
        load_dataset(root)


def test_missing_csv_files(tmp_path):
    with pytest.raises(DatasetError, match="file not found"):
        load_dataset(tmp_path)
