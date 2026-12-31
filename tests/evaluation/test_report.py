import csv

from evaluation.metrics import Counts
from evaluation.report import METRIC_COLUMNS, metric_rows, to_markdown, write_csv


def test_markdown_shows_absolute_numbers_next_to_percentages():
    rows = metric_rows({"GHA001": Counts(tp=1, fp=1, fn=1, tn=1)})
    table = to_markdown(rows)
    assert "| GHA001 | 1 | 1 | 1 | 1 | 1/2 (50.0%) | 1/2 (50.0%) | 50.0% | 1/2 (50.0%) |" in table
    assert "| micro |" in table
    assert "| macro |" in table


def test_markdown_undefined_values_are_na():
    rows = metric_rows({"GHA001": Counts(tp=0, fp=0, fn=2, tn=3)})
    assert "n/a" in to_markdown(rows).splitlines()[2]


def test_csv_writes_empty_cell_for_undefined(tmp_path):
    rows = metric_rows({"GHA001": Counts(tp=0, fp=0, fn=2, tn=3)})
    path = tmp_path / "m.csv"
    write_csv(path, METRIC_COLUMNS, rows)
    first = next(csv.DictReader(path.open(newline="")))
    assert first["policy"] == "GHA001"
    assert first["precision"] == ""
    assert first["recall"] == "0.0"
