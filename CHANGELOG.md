# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-10-31

### Fixed
- Semgrep detector now uses the current `--no-git-ignore` flag (Semgrep 1.38+).
- Coverage denominator now counts all dataset source files, so Bandit correctly
  reports ~40% coverage instead of implying full cross-language coverage.
- Semgrep check IDs are mapped to benchmark rule IDs, preventing genuine findings
  from being scored as false positives purely because of naming.

### Added
- Detector normalization and coverage regression tests.
- Reference benchmark results for rule engine, Bandit, and Semgrep.
- Security policy, contributing guide, and code of conduct.

## [0.1.0] - 2026-10-30

### Added
- 40-sample synthetic dataset (20 vulnerable + 20 secure) across Python,
  JavaScript, PHP, and SQL.
- Ground truth with rule IDs, severity, and CWE mapping.
- Built-in cross-language rule engine.
- Bandit and Semgrep detector wrappers.
- Recall, precision, F1, false-positive rate, coverage, and runtime metrics.
- JSON and Markdown report generation.
- Pytest suite and GitHub Actions CI workflow.
