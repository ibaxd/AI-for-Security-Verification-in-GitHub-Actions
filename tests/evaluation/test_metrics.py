import pytest

from evaluation.metrics import Counts, confusion, macro, micro

FILES = ["f1", "f2", "f3", "f4"]


def test_confusion_counts_by_hand():
    truth = {("f1", "A"), ("f2", "A"), ("f1", "B")}
    predicted = {("f1", "A"), ("f3", "A"), ("f4", "B")}
    result = confusion(FILES, ["A", "B"], truth, predicted)
    # A: f1 TP, f2 FN, f3 FP, f4 TN
    assert result["A"] == Counts(tp=1, fp=1, fn=1, tn=1)
    # B: f1 FN, f4 FP, f2 and f3 TN
    assert result["B"] == Counts(tp=0, fp=1, fn=1, tn=2)


def test_metric_values():
    c = Counts(tp=3, fp=1, fn=1, tn=5)
    assert c.precision == pytest.approx(0.75)
    assert c.recall == pytest.approx(0.75)
    assert c.f1 == pytest.approx(0.75)
    assert c.fpr == pytest.approx(1 / 6)


def test_undefined_metrics_are_none_not_zero():
    nothing_flagged = Counts(tp=0, fp=0, fn=2, tn=3)
    assert nothing_flagged.precision is None
    assert nothing_flagged.f1 is None
    assert nothing_flagged.recall == 0.0
    no_positives = Counts(tp=0, fp=1, fn=0, tn=4)
    assert no_positives.recall is None
    assert Counts(tp=0, fp=1, fn=1, tn=0).f1 == 0.0  # precision and recall defined, both 0


def test_micro_pools_counts_and_macro_averages_metrics():
    per_policy = {"A": Counts(tp=1, fp=1, fn=1, tn=1), "B": Counts(tp=3, fp=0, fn=1, tn=0)}
    total = micro(per_policy)
    assert total == Counts(tp=4, fp=1, fn=2, tn=1)
    assert total.precision == pytest.approx(0.8)
    mean = macro(per_policy)
    assert mean["precision"] == pytest.approx((0.5 + 1.0) / 2)
    assert mean["recall"] == pytest.approx((0.5 + 0.75) / 2)


def test_macro_skips_undefined_values():
    per_policy = {"A": Counts(tp=1, fp=0, fn=0, tn=1), "B": Counts(tp=0, fp=0, fn=2, tn=0)}
    assert macro(per_policy)["precision"] == pytest.approx(1.0)  # B undefined, ignored
    assert macro({"B": Counts(tp=0, fp=0, fn=2, tn=0)})["precision"] is None
