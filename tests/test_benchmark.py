"""Benchmark harness: measured against local ground-truth fixtures."""
from crossinjector.benchmark import (
    GROUND_TRUTH,
    Fixtures,
    Metrics,
    _score,
    run_crossinjector,
)
from crossinjector.findings import Confidence


def test_metrics_math():
    m = Metrics("x", tp=3, fp=1, fn=0, tn=2)
    assert round(m.precision, 2) == 0.75
    assert m.recall == 1.0
    assert 0.85 <= m.f1 <= 0.86


def test_ground_truth_has_both_classes():
    assert any(c.vulnerable for c in GROUND_TRUTH)
    assert any(not c.vulnerable for c in GROUND_TRUTH)


def test_score_counts_confusion_matrix():
    verdicts = {c.path: c.vulnerable for c in GROUND_TRUTH}  # perfect oracle
    m = _score("perfect", verdicts)
    assert m.fp == 0 and m.fn == 0
    assert m.tp == sum(c.vulnerable for c in GROUND_TRUTH)
    assert m.tn == sum(not c.vulnerable for c in GROUND_TRUTH)


def test_crossinjector_has_no_false_positives_and_full_recall():
    with Fixtures() as fx:
        m = run_crossinjector(fx.base, threshold=Confidence.PROBABLE)
    assert m.fp == 0, "escaped/safe endpoints must not be flagged"
    assert m.recall == 1.0, "all reflected vulnerable endpoints should be flagged"
    assert m.tp == 3 and m.tn == 3
    assert m.requests == 0 or m.seconds >= 0  # smoke: ran
