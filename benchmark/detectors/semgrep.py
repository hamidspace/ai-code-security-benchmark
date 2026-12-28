"""Optional Semgrep-based detector (used when semgrep is installed)."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import List

from ..models import DetectorResult, Finding

# Semgrep check IDs are stable upstream rule names, but the benchmark compares
# findings by its own normalized rule IDs. Map the relevant families so a
# genuine Semgrep finding is not counted as a false positive purely because of
# naming. Unmapped checks are left as-is and count against precision.
SEMGREP_RULE_MAP = (
    ("sql-injection", "SQLI-001"),
    ("sqli", "SQLI-001"),
    ("formatted-sql", "SQLI-001"),
    ("tainted-sql", "SQLI-001"),
    ("command-injection", "CMDI-001"),
    ("detect-child-process", "CMDI-001"),
    ("subprocess", "CMDI-001"),
    ("shell-injection", "CMDI-001"),
    ("hardcoded-jwt-secret", "JWT-001"),
    ("jwt", "JWT-001"),
    ("hardcoded", "SECRET-001"),
    ("avoid-pickle", "DESER-001"),
    ("deserialization", "DESER-001"),
    ("unsafe-unserialize", "DESER-001"),
    ("ssrf", "SSRF-001"),
    ("path-traversal", "PATH-001"),
    ("path-join", "PATH-001"),
    ("xss", "XSS-001"),
    ("raw-html", "XSS-001"),
    ("weak-hash", "PASS-001"),
    ("md5", "PASS-001"),
    ("sha1", "PASS-001"),
    ("file-upload", "UPFILE-001"),
    ("unrestricted-file-upload", "UPFILE-001"),
)


def map_semgrep_rule(check_id: str) -> str:
    """Map a Semgrep check ID to a benchmark rule ID when a family is known."""
    lowered = check_id.lower()
    for needle, rule in SEMGREP_RULE_MAP:
        if needle in lowered:
            return rule
    return check_id


class SemgrepDetector:
    """Runs Semgrep with the security-audit ruleset over the dataset."""

    name = "semgrep"

    def run(self, dataset_dir: Path) -> DetectorResult:
        start = time.time()
        if shutil.which("semgrep") is None:
            return DetectorResult(detector=self.name, total_files=self._total(dataset_dir), error="semgrep not installed")
        files = sorted(p for p in dataset_dir.rglob("*") if p.is_file() and p.suffix in (".py", ".js", ".php", ".sql"))
        proc = subprocess.run(
            ["semgrep", "scan", "--config", "p/security-audit", "--json", "--no-git-ignore", "-q", str(dataset_dir)],
            capture_output=True,
            text=True,
            timeout=600,
        )
        elapsed = time.time() - start
        findings: List[Finding] = []
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            data = {"results": []}
        for res in data.get("results", []):
            raw_path = res.get("path", "")
            rel = Path(raw_path).relative_to(dataset_dir).as_posix()
            check_id = str(res.get("check_id", "SEMGREP"))
            findings.append(
                Finding(
                    file=rel,
                    rule=map_semgrep_rule(check_id),
                    severity=str(res.get("extra", {}).get("severity", "MEDIUM") or "MEDIUM"),
                    line=int(res.get("start", {}).get("line", 0) or 0),
                    detail=f"[{check_id}] {(res.get('extra', {}).get('message', '') or '')}"[:200],
                )
            )
        return DetectorResult(
            detector=self.name,
            findings=findings,
            scanned_files=len(files),
            total_files=self._total(dataset_dir),
            runtime_seconds=elapsed,
            error=None if proc.returncode in (0, 1) else f"semgrep exited {proc.returncode}",
        )

    @staticmethod
    def _total(dataset_dir: Path) -> int:
        return len(
            [
                p
                for p in dataset_dir.rglob("*")
                if p.is_file() and p.suffix in (".py", ".js", ".php", ".sql")
            ]
        )
