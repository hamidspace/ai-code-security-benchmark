"""Load and normalize ground truth annotations."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

from .models import Finding


def load_ground_truth(path: Path) -> Dict[str, List[Finding]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    result: Dict[str, List[Finding]] = {}
    for item in data["findings"]:
        finding = Finding(
            file=item["file"].replace("\\", "/"),
            rule=item["rule"],
            severity=item.get("severity", "Medium"),
            line=item.get("line", 0),
            detail=item.get("detail", ""),
        )
        result.setdefault(finding.file, []).append(finding)
    return result


def finding_key(finding: Finding) -> str:
    return f"{finding.file}:{finding.rule}"
