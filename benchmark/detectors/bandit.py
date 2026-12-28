"""Bandit-based detector for Python samples."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import List

from ..models import DetectorResult, Finding

BANDIT_RULE_MAP = {
    "B602": "CMDI-001",
    "B603": "CMDI-001",
    "B605": "CMDI-001",
    "B607": "CMDI-001",
    "B608": "SQLI-001",
    "B105": "SECRET-001",
    "B106": "SECRET-001",
    "B107": "SECRET-001",
    "B108": "SECRET-001",
    "B301": "DESER-001",
    "B302": "DESER-001",
    "B303": "PASS-001",
    "B310": "SSRF-001",
    "B324": "SSRF-001",
    "B501": "PASS-001",
}


class BanditDetector:
    """Runs Bandit over Python samples and maps its test IDs to benchmark rules."""

    name = "bandit"

    def run(self, dataset_dir: Path) -> DetectorResult:
        start = time.time()
        if shutil.which("bandit") is None:
            return DetectorResult(detector=self.name, total_files=self._total(dataset_dir), error="bandit not installed")

        py_dir = dataset_dir / "python"
        files = sorted(p for p in py_dir.rglob("*.py") if p.is_file())
        proc = subprocess.run(
            ["bandit", "-r", str(py_dir), "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        elapsed = time.time() - start
        findings: List[Finding] = []
        if proc.returncode in (0, 1):
            try:
                data = json.loads(proc.stdout)
            except json.JSONDecodeError:
                data = {"results": []}
            for res in data.get("results", []):
                raw_path = res.get("filename", "")
                rel = Path(raw_path).relative_to(dataset_dir).as_posix()
                test_id = res.get("test_id", "")
                rule = BANDIT_RULE_MAP.get(test_id, f"BANDIT-{test_id}")
                findings.append(
                    Finding(
                        file=rel,
                        rule=rule,
                        severity=str(res.get("issue_severity", "MEDIUM") or "MEDIUM"),
                        line=int(res.get("line_number", 0) or 0),
                        detail=res.get("issue_text", "")[:200],
                    )
                )
        return DetectorResult(
            detector=self.name,
            findings=findings,
            scanned_files=len(files),
            total_files=self._total(dataset_dir),
            runtime_seconds=elapsed,
            error=None if proc.returncode in (0, 1) else f"bandit exited {proc.returncode}",
        )

    @staticmethod
    def _total(dataset_dir: Path) -> int:
        """All dataset source files, so coverage reflects Bandit's Python-only scope."""
        return len(
            [
                p
                for p in dataset_dir.rglob("*")
                if p.is_file() and p.suffix in (".py", ".js", ".php", ".sql")
            ]
        )
