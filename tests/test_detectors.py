"""Detector normalization and coverage accounting tests."""
from __future__ import annotations

from benchmark.detectors.bandit import BanditDetector
from benchmark.detectors.semgrep import SemgrepDetector, map_semgrep_rule


def test_semgrep_rule_mapping_for_known_families():
    assert map_semgrep_rule(
        "javascript.lang.security.detect-child-process.detect-child-process"
    ) == "CMDI-001"
    assert map_semgrep_rule(
        "javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret"
    ) == "JWT-001"
    assert map_semgrep_rule(
        "python.lang.security.deserialization.pickle.avoid-pickle"
    ) == "DESER-001"


def test_semgrep_unknown_rule_is_preserved():
    check_id = "rules.custom.rule-without-benchmark-family"
    assert map_semgrep_rule(check_id) == check_id


def test_coverage_total_counts_all_source_files(tmp_path):
    (tmp_path / "python").mkdir()
    (tmp_path / "python" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "php").mkdir()
    (tmp_path / "php" / "b.php").write_text("<?php\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("not source\n", encoding="utf-8")

    # Bandit only scans Python but coverage is measured against the whole dataset.
    assert BanditDetector._total(tmp_path) == 2
    assert SemgrepDetector._total(tmp_path) == 2
