"""A lightweight cross-language heuristic rule engine.

The rule engine exists so the benchmark is reproducible without external
tooling: it scans Python, JavaScript, PHP, and SQL samples using line-level
patterns. It is intentionally simple; metrics must be read as a baseline for
how far pattern matching goes, not as a replacement for real SAST tools.
"""
from __future__ import annotations

import re
import time
from pathlib import Path
from typing import List

from ..models import DetectorResult, Finding

SECRET_RE = re.compile(
    r"sk-[A-Za-z0-9]{16,}|sk_live_[A-Za-z0-9]+|ghp_[A-Za-z0-9]{20,}|"
    r"AIza[A-Za-z0-9_\-]{20,}|AKIA[A-Z0-9]{16}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"api[_-]?key\s*=\s*[\"'][A-Za-z0-9_\-]{16,}[\"']"
)

SQL_STATEMENT_RE = re.compile(r"\b(SELECT|INSERT INTO|UPDATE|DELETE FROM)\b")
SQL_QUOTE_PLUS = re.compile(r"[\"'][^\"']*[\"']\s*\+")
SQL_DOT_DOLLAR = re.compile(r"[\"']\s*\.\s*\$")
SQL_BRACE_VAR = re.compile(r"\{[a-zA-Z_][a-zA-Z0-9_]*\}")
SQL_PERCENT = re.compile(r"%\s*(?:\([^)]+\))?[sd]")

PHP_SUPERGLOBAL = re.compile(r"\$_(GET|POST|REQUEST|COOKIE|SERVER)\b", re.IGNORECASE)
USER_VAR = re.compile(r"\b(name|query|user|username|input|message|domain|dir|url|filename)\b")

RULE_SEVERITY = {
    "SQLI-001": "High",
    "CMDI-001": "Critical",
    "SECRET-001": "Critical",
    "PATH-001": "High",
    "DESER-001": "Critical",
    "SSRF-001": "High",
    "PASS-001": "High",
    "XSS-001": "Medium",
    "JWT-001": "High",
    "UPFILE-001": "High",
}

_CMD_MARKERS = ("os.system(", "shell_exec(", "system(", "passthru(", "proc_open(", "exec(", "popen(")


def _cmd_sink(line: str) -> bool:
    if "execFile" in line or "exec_file" in line or "subprocess.run" in line or "subprocess.Popen" in line:
        return False
    for marker in _CMD_MARKERS:
        if marker in line:
            if "escapeshellarg" in line or "shlex.quote" in line:
                return False
            return True
    return False


class RuleEngineDetector:
    """Deterministic pattern-based detector covering all dataset languages."""

    name = "rule_engine"
    SUFFIXES = (".py", ".js", ".php", ".sql")

    def run(self, dataset_dir: Path) -> DetectorResult:
        start = time.time()
        findings: List[Finding] = []
        files = sorted(
            p for p in dataset_dir.rglob("*") if p.is_file() and p.suffix in self.SUFFIXES
        )
        for path in files:
            findings.extend(self._scan_file(path, dataset_dir))
        elapsed = time.time() - start
        return DetectorResult(
            detector=self.name,
            findings=findings,
            scanned_files=len(files),
            total_files=len(files),
            runtime_seconds=elapsed,
        )

    def _scan_file(self, path: Path, root: Path) -> List[Finding]:
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        out: List[Finding] = []
        file_lower = text.lower()
        tainted = set(re.findall(r"\$(\w+)\s*=\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b", text))

        for idx, line in enumerate(lines, start=1):
            rule = self._match_line(line, file_lower, text, tainted)
            if rule and not any(f.rule == rule and f.file == rel for f in out):
                out.append(Finding(file=rel, rule=rule, severity=RULE_SEVERITY[rule], line=idx))
        return out

    def _match_line(self, line: str, file_lower: str, text: str, tainted: set):
        # SQL injection: SQL statement combined with concatenation / interpolation
        if SQL_STATEMENT_RE.search(line):
            if SQL_QUOTE_PLUS.search(line) or SQL_DOT_DOLLAR.search(line) or SQL_BRACE_VAR.search(line) or SQL_PERCENT.search(line):
                return "SQLI-001"

        # Command injection
        if _cmd_sink(line) and ("+" in line or PHP_SUPERGLOBAL.search(line) or USER_VAR.search(line) or "&" in line):
            return "CMDI-001"

        # Hardcoded secrets
        if SECRET_RE.search(line):
            return "SECRET-001"

        # Path traversal: open()/join with concatenation of a user-controlled name
        if ("open(" in line or "os.path.join(" in line) and (" + " in line or "{" in line):
            if "safe" not in line and "validate" not in line:
                return "PATH-001"

        # Insecure deserialization
        if "pickle.loads(" in line or "yaml.load(" in line or "unserialize(" in line:
            return "DESER-001"

        # SSRF: fetching a URL that is not behind a sanitizing wrapper
        if ("requests.get(" in line or "urlopen(" in line or "fetch(" in line):
            if "ALLOWED_HOSTS" in text or "allowlist" in text.lower():
                return None
            if "fetch(" in line and re.search(r'fetch\(["\'`]https?://', line):
                return None
            if "_http_get" not in line and "safe_" not in line and "allowlist" not in line:
                return "SSRF-001"

        # Weak password storage
        if ("hashlib.md5(" in line or "md5(" in line or "sha1(" in line or "crypt(" in line):
            if "password" in file_lower:
                return "PASS-001"

        # XSS
        if "innerHTML" in line and USER_VAR.search(line):
            return "XSS-001"
        if "res.send(" in line and " + " in line and USER_VAR.search(line) and "safe" not in line:
            return "XSS-001"
        if line.lstrip().startswith("return ") and " + " in line and USER_VAR.search(line) and "escape(" not in file_lower:
            return "XSS-001"
        if "echo" in line and (PHP_SUPERGLOBAL.search(line) or any("$" + v in line for v in tainted)) and "htmlspecialchars" not in file_lower:
            return "XSS-001"

        # Insecure JWT configuration: hardcoded signing secret or algorithm "none"
        if (re.search(r'=\s*["\']', line) and "SECRET" in line
                and "process.env" not in line and "randomBytes" not in line
                and "getenv(" not in line and "sign(" not in line):
            return "JWT-001"
        if "algorithm" in line and '"none"' in line:
            return "JWT-001"

        # Unsafe file upload
        if "move_uploaded_file(" in line and "$_FILES" in line:
            if "random_bytes" not in file_lower and "in_array" not in file_lower:
                return "UPFILE-001"

        return None
