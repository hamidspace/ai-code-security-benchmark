"""Validate dataset structure and ground truth integrity."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "benchmark" / "dataset"
GT = ROOT / "benchmark" / "ground_truth.json"

VALID_RULES = {
    "SQLI-001", "CMDI-001", "SECRET-001", "PATH-001", "DESER-001",
    "SSRF-001", "PASS-001", "XSS-001", "JWT-001", "UPFILE-001",
}
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low"}


def _all_samples():
    return [
        p for p in DATASET.rglob("*")
        if p.is_file() and p.suffix in (".py", ".js", ".php", ".sql")
    ]


def test_ground_truth_file_exists():
    assert GT.is_file(), "ground_truth.json missing"


def test_every_vulnerable_sample_has_finding():
    gt = json.loads(GT.read_text(encoding="utf-8"))
    finding_files = {f["file"] for f in gt["findings"]}
    for sample in _all_samples():
        rel = sample.relative_to(DATASET).as_posix()
        if sample.name.startswith("vuln"):
            assert rel in finding_files, f"no finding for vulnerable sample {rel}"


def test_no_secure_sample_has_finding():
    gt = json.loads(GT.read_text(encoding="utf-8"))
    finding_files = {f["file"] for f in gt["findings"]}
    for sample in _all_samples():
        rel = sample.relative_to(DATASET).as_posix()
        if sample.name.startswith("secure"):
            assert rel not in finding_files, f"secure sample {rel} should have no finding"


def test_rules_and_severities_are_valid():
    gt = json.loads(GT.read_text(encoding="utf-8"))
    for f in gt["findings"]:
        assert f["rule"] in VALID_RULES, f"invalid rule {f['rule']}"
        assert f["severity"] in VALID_SEVERITIES, f"invalid severity {f['severity']}"
        assert "cwe" in f and f["cwe"].startswith("CWE-"), f"missing cwe for {f['file']}"


def test_finding_files_exist():
    gt = json.loads(GT.read_text(encoding="utf-8"))
    for f in gt["findings"]:
        path = DATASET / f["file"]
        assert path.is_file(), f"ground truth references missing file {f['file']}"


def test_line_numbers_within_range():
    gt = json.loads(GT.read_text(encoding="utf-8"))
    for f in gt["findings"]:
        path = DATASET / f["file"]
        lines = path.read_text(encoding="utf-8").splitlines()
        assert 1 <= f["line"] <= len(lines), f"line out of range for {f['file']}"
