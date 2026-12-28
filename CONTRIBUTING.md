# Contributing

Thank you for helping improve the AI Code Security Benchmark. The most useful
contributions are new vulnerable/secure sample pairs, better ground truth, and
detector integrations that can be evaluated reproducibly.

## How to Contribute

1. **Fork** the repository.
2. **Clone** your fork locally.
3. **Create a branch**: `git checkout -b feat/my-improvement`
4. **Make your changes** and add tests.
5. **Run tests**: `python -m pytest -v`
6. **Commit** with a clear message.
7. **Push** and open a pull request.

## Development Setup

```bash
git clone https://github.com/mhamidlad/ai-code-security-benchmark.git
cd ai-code-security-benchmark
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows
pip install -e ".[dev]"
```

## Adding a Dataset Sample

Each sample must come as a pair:

- `vuln_<category>.<ext>` — a deliberately vulnerable implementation.
- `secure_<category>.<ext>` — a safe implementation of the same behavior.

Then:

1. Add a ground-truth entry in `benchmark/ground_truth.json` for the vulnerable
   file only, with `file`, `line`, `rule`, `severity`, and `cwe`.
2. Use synthetic credentials and fictional data only.
3. Run `pytest -q` to validate the dataset structure and ground truth.
4. Regenerate the report and check that the sample does not create unexpected
   false positives:
   `python -m benchmark.cli run --detectors rule_engine,bandit`

## Adding a Detector

1. Create a module in `benchmark/detectors/` that returns a `DetectorResult`.
2. Normalize the tool's findings to the benchmark rule IDs where a mapping is
   unambiguous. Keep unmapped findings (do not silently drop them).
3. Report `scanned_files` and `total_files` so coverage is meaningful.
4. Register the detector in `benchmark/runner.py`.
5. Document install requirements and versions.

## Code Standards

- Follow PEP 8 for Python code.
- Write docstrings for public functions and classes.
- Add type hints where practical.
- Add tests for new detector mappings, metric behavior, and dataset entries.

## Reporting Issues

Use GitHub Issues for bug reports and feature requests. For security
vulnerabilities in the harness itself, see [SECURITY.md](SECURITY.md).
