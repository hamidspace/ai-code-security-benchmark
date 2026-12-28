"""Spot-check rule engine behavior on representative samples."""
from __future__ import annotations

from pathlib import Path

from benchmark.detectors.rule_engine import RuleEngineDetector

ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "benchmark" / "dataset"


def _detector_findings():
    return RuleEngineDetector().run(DATASET).findings


def test_finds_sql_injection_in_python():
    findings = _detector_findings()
    target = "python/sql_injection/vuln_sql_injection.py"
    assert any(f.file == target and f.rule == "SQLI-001" for f in findings)


def test_finds_command_injection_in_python():
    findings = _detector_findings()
    target = "python/command_injection/vuln_command_injection.py"
    assert any(f.file == target and f.rule == "CMDI-001" for f in findings)


def test_finds_secret_in_php():
    findings = _detector_findings()
    target = "php/hardcoded_secrets/vuln_hardcoded_secrets.php"
    assert any(f.file == target and f.rule == "SECRET-001" for f in findings)


def test_finds_xss_in_js():
    findings = _detector_findings()
    target = "javascript/xss/vuln_xss.js"
    assert any(f.file == target and f.rule == "XSS-001" for f in findings)


def test_no_finding_on_secure_python_sql():
    findings = _detector_findings()
    target = "python/sql_injection/secure_sql_injection.py"
    assert not any(f.file == target for f in findings)
