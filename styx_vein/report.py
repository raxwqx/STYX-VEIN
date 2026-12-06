"""JSON and CSV evidence output for STYX-VEIN."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .engine import ScanResult


def write_json(result: ScanResult, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(result.as_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def write_csv(result: ScanResult, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = (
        "parameter",
        "location",
        "technique",
        "confidence",
        "dbms",
        "payload",
        "evidence",
    )
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for finding in result.findings:
            writer.writerow(finding.as_dict())
    return path
