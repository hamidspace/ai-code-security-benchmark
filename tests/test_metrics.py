"""Verify metrics math with a hand-computed mini case."""
from __future__ import annotations

from benchmark.metrics import evaluate
from benchmark.models import DetectorResult, Finding


def _mini_case():
    expected = {
        "a.py": [Finding(file="a.py", rule="SQLI-001")],
        "b.py": [Finding(file="b.py", rule="SECRET-001")],
    }
    result = DetectorResult(
        detector="fake",
        findings=[
            Finding(file="a.py", rule="SQLI-001"),
            Finding(file="c.py", rule="SQLI-001"),
        ],
        scanned_files=3,
        total_files=3,
        runtime_seconds=1.5,
    )
    all_files = ["a.py", "b.py", "c.py", "samples/secure_d.py"]
    return result, expected, all_files


def test_recall_precision_f1():
    result, expected, all_files = _mini_case()
    m = evaluate(result, expected, all_files)
    assert m.tp == 1
    assert m.fp == 1
    assert m.fn == 1
    assert abs(m.recall - 0.5) < 1e-9
    assert abs(m.precision - 0.5) < 1e-9
    assert abs(m.f1 - 0.5) < 1e-9


def test_fpr_is_clean_alarm_share():
    result, expected, all_files = _mini_case()
    m = evaluate(result, expected, all_files)
    # one clean sample, no alarms on it -> FPR 0.0
    assert m.clean_alarms == 0
    assert m.fpr == 0.0
    assert m.tn_files == 1


def test_coverage():
    result, expected, all_files = _mini_case()
    m = evaluate(result, expected, all_files)
    assert m.coverage == 1.0
