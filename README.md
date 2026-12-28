# ai-code-security-benchmark

> A reproducible benchmark for measuring how well security scanners detect vulnerabilities in **AI-generated code**.

![CI](https://github.com/mhamidlad/ai-code-security-benchmark/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB)
![License](https://img.shields.io/badge/License-MIT-blue)

AI assistants generate a lot of code — and a lot of vulnerable code. This project gives you a small, reproducible dataset of realistic vulnerable and secure samples across **Python, JavaScript, PHP, and SQL**, plus a runner that evaluates scanners and reports **recall, precision, F1, false-positive rate, coverage, and runtime**.

The goal is not to rank tools for marketing. The goal is to measure detection capability honestly, on samples an AI assistant might actually produce, and to make the measurement repeatable.

## Why it matters

- AI-generated code introduces familiar vulnerabilities (SQL injection, XSS, hardcoded secrets, command injection, SSRF) at scale.
- Developers and security teams need to know what their scanners actually catch.
- A benchmark with ground truth turns "we scan for vulnerabilities" into measurable numbers.

## What's included

| Piece | Location | Purpose |
|-------|----------|---------|
| Dataset | `benchmark/dataset/` | 40 samples (20 vulnerable + 20 secure) across Python, JavaScript, PHP, SQL |
| Ground truth | `benchmark/ground_truth.json` | Expected findings per vulnerable sample (file, line, rule, severity, CWE) |
| Rule engine | `benchmark/detectors/rule_engine.py` | Built-in cross-language pattern detector, no external tools |
| Bandit detector | `benchmark/detectors/bandit.py` | Wraps [Bandit](https://bandit.readthedocs.io/) for Python samples |
| Semgrep detector | `benchmark/detectors/semgrep.py` | Optional wrapper for [Semgrep](https://semgrep.dev/) |
| Runner + metrics | `benchmark/runner.py`, `benchmark/metrics.py` | Evaluation and JSON/Markdown reports |
| Tests | `tests/` | Dataset validation + rule engine + metrics math |

## Install

```bash
git clone https://github.com/mhamidlad/ai-code-security-benchmark.git
cd ai-code-security-benchmark
pip install -e .[dev]
# optional detectors
pip install bandit      # Python scanner
pip install semgrep     # multi-language scanner
```

## Usage

Run the default detectors (rule engine + Bandit):

```bash
benchmark-run
```

Or invoke directly:

```bash
python -m benchmark.cli run \
  --dataset benchmark/dataset \
  --ground-truth benchmark/ground_truth.json \
  --detectors rule_engine,bandit,semgrep \
  --output reports/benchmark_results.json \
  --markdown reports/benchmark_report.md
```

Run the tests:

```bash
pytest -q
```

## Reference results

Generated on 2026-10-31 with Python 3.11.9, Bandit 1.9.4, and Semgrep 1.183.0
(`python -m benchmark.cli run --detectors rule_engine,bandit,semgrep`):

| Detector | Recall | Precision | F1 | FPR | Coverage | Runtime (s) | TP | FP | FN |
|----------|--------|-----------|-----|-----|----------|-------------|----|----|----|
| rule_engine | 100.00% | 100.00% | 1.00 | 0.00% | 100.00% | 0.03 | 20 | 0 | 0 |
| bandit | 20.00% | 40.00% | 0.27 | 10.00% | 40.00% | 0.91 | 4 | 6 | 16 |
| semgrep | 15.00% | 100.00% | 0.26 | 0.00% | 100.00% | 11.65 | 3 | 0 | 17 |

How to read this honestly:

- `rule_engine` scores 100% because it was designed alongside this dataset. That
  is a baseline for pattern matching, **not** evidence that a simple rule engine
  detects all real-world vulnerabilities.
- Bandit covers Python only, so its coverage is 40% (16 of 40 files). Its
  precision is limited by findings that do not map to the benchmark's rule IDs.
- Semgrep's `p/security-audit` ruleset found three genuine issues (command
  injection, a hardcoded JWT secret, unsafe pickle use). Its low recall shows
  how much a general ruleset misses on this small dataset.
- Semgrep check IDs are mapped to benchmark rule IDs (for example
  `...detect-child-process` → `CMDI-001`) so a correct detection is not counted
  as a false positive only because the tool uses a different name.

A full report is regenerated every CI run and attached as an artifact
(`reports/benchmark_report.md`). CI runs `rule_engine` and `bandit`; Semgrep is
optional because it downloads a remote ruleset.

## Metrics explained

- **Recall** — share of expected findings the detector found: `TP / (TP + FN)`.
- **Precision** — share of reported findings that are real: `TP / (TP + FP)`.
- **F1** — harmonic mean of precision and recall.
- **False-positive rate** — file-level: fraction of clean (secure) samples that triggered at least one finding.
- **Coverage** — share of dataset files the detector actually scanned.
- **Runtime** — wall-clock seconds for one pass over the dataset.

See [docs/metrics.md](docs/metrics.md) for the exact definitions and evaluation keying.

## Limitations (read this)

- Metrics measure **detector capability on this included dataset only**. A clean scan is **not** proof that an application is secure.
- The dataset is **synthetic**: samples were written to resemble common AI-assistant output and are not harvested from real applications or real users.
- The rule engine is intentionally simple and was developed against this dataset. Its 100% score is expected and should not be generalized.
- Bandit only scans Python samples; cross-language coverage is therefore partial by design.
- Semgrep uses the remote `p/security-audit` ruleset, whose contents and results can change between versions. Reference results are pinned to the versions above.
- Findings are matched by `(file, rule)`; line-level accuracy and severity calibration are not scored.
- Ground truth is curated for detectability; real-world code has more nuance (frameworks, context, data flow).

## Roadmap

- More languages (Go, Java) and more vulnerability categories.
- Larger samples and multi-file scenarios.
- Confidence/severity calibration analysis.
- Detector comparison across versions.

## Need help securing your application?

This project demonstrates how to measure security tooling honestly on realistic
code samples. If your team needs help with:

- Reviewing AI-generated code for security vulnerabilities
- Evaluating whether your current SAST or secret-scanning setup catches real issues
- Building reproducible security tests and remediation workflows
- Hardening CI/CD pipelines for AI-assisted development

You can reach me at **mhamidlad@users.noreply.github.com**.

For consulting inquiries, include a short description of your application,
technology stack, and the security objective you want to achieve. Security
testing is performed only on systems for which appropriate authorization has
been obtained.

## License

MIT — see [LICENSE](LICENSE).

## Author

Muhammad Hamid — Cybersecurity Engineer | AI Code Security | Application Security
- GitHub: [mhamidlad](https://github.com/mhamidlad)
