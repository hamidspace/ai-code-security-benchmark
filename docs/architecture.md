# Architecture

```
benchmark/
  dataset/               # vulnerable + secure samples per language/category
    python/
    javascript/
    php/
    sql/
  ground_truth.json      # expected findings (file, line, rule, severity, CWE)
  detectors/
    rule_engine.py       # built-in cross-language heuristic detector
    bandit.py            # Bandit wrapper (Python only)
    semgrep.py           # optional Semgrep wrapper
  runner.py              # orchestrates detectors and report generation
  metrics.py             # recall / precision / F1 / FPR / coverage / runtime
  cli.py                 # Typer CLI entry point
  models.py              # Finding, DetectorResult, Metrics dataclasses
  ground_truth.py        # ground truth loader + finding keying
tests/                   # dataset validation + rule engine + metrics tests
.github/workflows/ci.yml # CI: pytest + demo benchmark scan
```

## Design decisions

1. **Ground truth is keyed by `(file, rule)`.** A finding matches if both the file and the rule id match. This avoids brittle line-number matching while keeping line hints for humans.
2. **Rule IDs are stable and CWE-tagged.** Each rule maps to a CWE so reports are useful to security engineers.
3. **Multiple detection layers.** A zero-dependency rule engine guarantees the benchmark is reproducible anywhere; Bandit and Semgrep add realistic off-the-shelf scanner comparisons.
4. **FPR is file-level on clean samples.** A detector that alarms on a secure sample counts as one false alarm for that file. This is simple to explain and hard to game.
5. **Reports are JSON + Markdown.** JSON for machines, Markdown for humans and CI artifacts.

## Detector contracts

Every detector exposes a `run(dataset_dir) -> DetectorResult` method. The runner calls it, normalizes findings, and evaluates against ground truth. New detectors only need to implement this one contract.
