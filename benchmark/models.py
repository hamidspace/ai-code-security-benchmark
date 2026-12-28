"""Shared data models for the benchmark."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Finding:
    """A normalized finding produced by a detector."""

    file: str
    rule: str
    severity: str = "Medium"
    line: int = 0
    detail: str = ""


@dataclass
class DetectorResult:
    """Everything a detector produced for one run."""

    detector: str
    findings: List[Finding] = field(default_factory=list)
    scanned_files: int = 0
    total_files: int = 0
    runtime_seconds: float = 0.0
    error: Optional[str] = None


@dataclass
class Metrics:
    """Evaluation metrics for one detector on the dataset."""

    detector: str
    tp: int
    fp: int
    fn: int
    tn_files: int
    clean_alarms: int
    recall: float
    precision: float
    f1: float
    fpr: float
    coverage: float
    runtime_seconds: float

    def as_dict(self) -> dict:
        return {
            "detector": self.detector,
            "true_positives": self.tp,
            "false_positives": self.fp,
            "false_negatives": self.fn,
            "clean_samples": self.tn_files,
            "clean_alarms": self.clean_alarms,
            "recall": round(self.recall, 4),
            "precision": round(self.precision, 4),
            "f1": round(self.f1, 4),
            "false_positive_rate": round(self.fpr, 4),
            "coverage": round(self.coverage, 4),
            "runtime_seconds": round(self.runtime_seconds, 3),
        }
