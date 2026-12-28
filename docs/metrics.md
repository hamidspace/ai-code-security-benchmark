# Metrics definitions

## Finding matching

Ground truth entries are matched to detector output by the key `(file, rule)`.
Line numbers in ground truth are advisory (used by tests to verify the file
contains the annotated line, and to guide human review).

## Confusion matrix (finding-level)

- **TP** — expected finding was reported by the detector.
- **FP** — reported finding is not in ground truth.
- **FN** — expected finding was not reported.

## Derived metrics

| Metric | Formula | Meaning |
|--------|---------|---------|
| Recall | TP / (TP + FN) | How many real issues did the detector find? |
| Precision | TP / (TP + FP) | How many reports are real issues? |
| F1 | 2·P·R / (P + R) | Balanced score. |
| FPR | clean_alarms / clean_samples | File-level: fraction of secure samples that alarmed at least once. |
| Coverage | scanned_files / total_files | Share of all dataset source files the detector examined. `total_files` includes languages the detector does not support, so a Python-only tool tops out at the Python share. |
| Runtime | wall clock seconds | Cost of one full pass. |

## Interpretation guidance

- High recall + low precision = noisy scanner (finds everything, cries wolf).
- Low recall + high precision = conservative scanner (few reports, mostly real).
- FPR matters because false alarms destroy trust in security tooling.
- Always compare detectors on the same dataset and ground truth version; the
  `schema_version` in `ground_truth.json` pins this.

## Reproducibility

- The rule engine is deterministic.
- Bandit/Semgrep versions should be pinned in CI or documented in reports.
- Reports embed the generation timestamp; keep the JSON report with the commit
  that produced it for traceability.
