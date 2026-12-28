"""Evaluation metrics: recall, precision, F1, false-positive rate, coverage."""
from __future__ import annotations

from pathlib import Path
from typing import Dict, List

from .ground_truth import finding_key
from .models import DetectorResult, Finding, Metrics


def _secure_files(all_files: List[str]) -> List[str]:
    return [f for f in all_files if Path(f).name.startswith("secure")]


def evaluate(result: DetectorResult, expected: Dict[str, List[Finding]], all_files: List[str]) -> Metrics:
    expected_keys = {finding_key(f) for fs in expected.values() for f in fs}
    pred_keys = {finding_key(f) for f in result.findings}

    tp = len(expected_keys & pred_keys)
    fn = len(expected_keys - pred_keys)
    fp = len(pred_keys - expected_keys)

    secure = _secure_files(all_files)
    clean_alarms = sum(1 for f in secure if any(pred.file == f for pred in result.findings))

    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = clean_alarms / len(secure) if secure else 0.0
    coverage = result.scanned_files / result.total_files if result.total_files else 0.0

    return Metrics(
        detector=result.detector,
        tp=tp,
        fp=fp,
        fn=fn,
        tn_files=len(secure),
        clean_alarms=clean_alarms,
        recall=recall,
        precision=precision,
        f1=f1,
        fpr=fpr,
        coverage=coverage,
        runtime_seconds=result.runtime_seconds,
    )


def dataset_files(dataset_dir: Path, suffixes=(".py", ".js", ".php", ".sql")) -> List[str]:
    return sorted(
        p.relative_to(dataset_dir).as_posix()
        for p in dataset_dir.rglob("*")
        if p.is_file() and p.suffix in suffixes
    )
