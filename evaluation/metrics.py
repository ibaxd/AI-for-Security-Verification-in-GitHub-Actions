"""Métricas de evaluación a partir de etiquetas (ground truth) y hallazgos."""


def precision_recall_f1(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    return p, r, f1


def confusion(truth: set, predicted: set) -> tuple[int, int, int]:
    """truth/predicted: conjuntos de tuplas (archivo, regla, línea)."""
    tp = len(truth & predicted)
    return tp, len(predicted - truth), len(truth - predicted)
