"""Detection metrics over (file, policy) pairs.

The unit of comparison is the pair (workflow file, policy), with a yes/no value:
- ground truth: the pair appears in labels.csv  -> positive, otherwise negative;
- tool:        it reported at least one finding of that policy in that file -> positive.

The number of findings or their lines does not matter here, so tools that report
different lines for the same problem are comparable, and true negatives are defined.
"""
from collections.abc import Iterable
from dataclasses import dataclass

METRIC_NAMES = ("precision", "recall", "f1", "fpr")


def _div(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


@dataclass(frozen=True)
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    @property
    def precision(self) -> float | None:
        return _div(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float | None:
        return _div(self.tp, self.tp + self.fn)

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        if p is None or r is None:
            return None
        return 0.0 if p + r == 0 else 2 * p * r / (p + r)

    @property
    def fpr(self) -> float | None:
        """False-positive rate: share of negative pairs the tool flagged."""
        return _div(self.fp, self.fp + self.tn)

    def __add__(self, other: "Counts") -> "Counts":
        return Counts(self.tp + other.tp, self.fp + other.fp, self.fn + other.fn,
                      self.tn + other.tn)


def confusion(
    files: Iterable[str],
    policies: Iterable[str],
    truth: set[tuple[str, str]],
    predicted: set[tuple[str, str]],
) -> dict[str, Counts]:
    """Confusion counts per policy. The universe is every file x every policy."""
    files = list(files)
    result: dict[str, Counts] = {}
    for policy in policies:
        tp = fp = fn = tn = 0
        for file in files:
            is_true = (file, policy) in truth
            is_flagged = (file, policy) in predicted
            if is_true and is_flagged:
                tp += 1
            elif is_flagged:
                fp += 1
            elif is_true:
                fn += 1
            else:
                tn += 1
        result[policy] = Counts(tp, fp, fn, tn)
    return result


def micro(per_policy: dict[str, Counts]) -> Counts:
    """Pool every pair of every policy and compute the metrics once."""
    total = Counts()
    for counts in per_policy.values():
        total = total + counts
    return total


def macro(per_policy: dict[str, Counts]) -> dict[str, float | None]:
    """Mean of each metric over the policies where it is defined."""
    result: dict[str, float | None] = {}
    for name in METRIC_NAMES:
        values = [getattr(c, name) for c in per_policy.values()]
        defined = [v for v in values if v is not None]
        result[name] = sum(defined) / len(defined) if defined else None
    return result
