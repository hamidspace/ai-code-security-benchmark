"""Run detectors over the dataset and produce JSON + Markdown reports."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List

from .detectors.bandit import BanditDetector
from .detectors.rule_engine import RuleEngineDetector
from .detectors.semgrep import SemgrepDetector
from .ground_truth import load_ground_truth
from .metrics import dataset_files, evaluate
from .models import DetectorResult, Metrics

DETECTORS = {
    "rule_engine": RuleEngineDetector,
    "bandit": BanditDetector,
    "semgrep": SemgrepDetector,
}


def run_benchmark(
    dataset_dir: Path,
    ground_truth_path: Path,
    detectors: List[str],
    output_path: Path,
    report_path: Path,
) -> Dict[str, Metrics]:
    expected = load_ground_truth(ground_truth_path)
    all_files = dataset_files(dataset_dir)

    metrics_by_detector: Dict[str, Metrics] = {}
    results_by_detector: Dict[str, DetectorResult] = {}
    for name in detectors:
        cls = DETECTORS[name]
        result = cls().run(dataset_dir)
        results_by_detector[name] = result
        metrics_by_detector[name] = evaluate(result, expected, all_files)

    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "dataset": str(dataset_dir),
        "total_samples": len(all_files),
        "vulnerable_samples": len([f for f in all_files if Path(f).name.startswith("vuln")]),
        "secure_samples": len([f for f in all_files if Path(f).name.startswith("secure")]),
        "expected_findings": sum(len(v) for v in expected.values()),
        "detectors": {
            name: {
                **m.as_dict(),
                "error": results_by_detector[name].error,
                "raw_findings": len(results_by_detector[name].findings),
            }
            for name, m in metrics_by_detector.items()
        },
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(build_markdown(report), encoding="utf-8")
    return metrics_by_detector


def build_markdown(report: dict) -> str:
    lines = ["# Benchmark Report", ""]
    lines.append(f"- Generated: `{report['generated_at']}`")
    lines.append(f"- Total samples: {report['total_samples']} "
                 f"(vulnerable: {report['vulnerable_samples']}, secure: {report['secure_samples']})")
    lines.append(f"- Expected findings: {report['expected_findings']}")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append("| Detector | Recall | Precision | F1 | FPR | Coverage | Runtime (s) | TP | FP | FN |")
    lines.append("|----------|--------|-----------|-----|-----|----------|-------------|----|----|----|")
    for name, m in report["detectors"].items():
        lines.append(
            f"| {name} | {m['recall']:.2%} | {m['precision']:.2%} | {m['f1']:.2f} "
            f"| {m['false_positive_rate']:.2%} | {m['coverage']:.2%} "
            f"| {m['runtime_seconds']:.2f} | {m['true_positives']} | {m['false_positives']} | {m['false_negatives']} |"
        )
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append("- TP/FP/FN are finding-level matches keyed by `(file, rule)`.")
    lines.append("- FPR is file-level: fraction of clean (secure) samples that triggered at least one finding.")
    lines.append("- Coverage is the share of dataset files the detector actually scanned.")
    lines.append("- Metrics measure detector capability on this dataset only; a clean scan is not proof an application is secure.")
    lines.append("")
    for name, m in report["detectors"].items():
        lines.append(f"## {name}")
        lines.append("")
        if m.get("error"):
            lines.append(f"Status: skipped ({m['error']})")
        else:
            lines.append(f"- Raw findings: {m['raw_findings']}")
            lines.append(f"- Recall: {m['recall']:.2%}, Precision: {m['precision']:.2%}, F1: {m['f1']:.2f}")
            lines.append(f"- False-positive rate (on clean samples): {m['false_positive_rate']:.2%}")
            lines.append(f"- Coverage: {m['coverage']:.2%}, Runtime: {m['runtime_seconds']:.2f}s")
        lines.append("")
    return "\n".join(lines)
