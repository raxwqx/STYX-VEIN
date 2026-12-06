"""Evidence output for STYX-VEIN.

Every writer is dependency-free.  JSON is the canonical machine-readable
format; CSV is convenient for spreadsheets, Markdown for reports and SARIF for
CI/security dashboards.
"""

from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta
from pathlib import Path

from .engine import ScanResult

SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)
PROJECT_URL = "https://github.com/raxwqx/STYX-VEIN"

_RULES = {
    "error": {
        "id": "VEIN-ERROR",
        "name": "ErrorBasedSqlInjection",
        "short": "Error-based SQL injection signal",
        "full": (
            "A database error signature appeared in the response that was "
            "absent from the baseline, which suggests unsanitised SQL input."
        ),
    },
    "boolean": {
        "id": "VEIN-BOOLEAN",
        "name": "BooleanBasedSqlInjection",
        "short": "Boolean-based SQL injection signal",
        "full": (
            "A true/false payload pair produced a repeatable response "
            "difference consistent with boolean-based SQL injection."
        ),
    },
    "time": {
        "id": "VEIN-TIME",
        "name": "TimeBasedSqlInjection",
        "short": "Time-based SQL injection signal",
        "full": (
            "A database delay payload produced a repeatable response-time "
            "increase over the baseline."
        ),
    },
}


def _prepare(path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def write_json(result: ScanResult, path: str | Path) -> Path:
    path = _prepare(path)
    path.write_text(
        json.dumps(result.as_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def write_csv(result: ScanResult, path: str | Path) -> Path:
    path = _prepare(path)
    columns = (
        "target",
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


def write_markdown(result: ScanResult, path: str | Path) -> Path:
    """Write a self-contained Markdown report suitable for a ticket or PR."""
    path = _prepare(path)
    lines = [
        "# STYX-VEIN scan report",
        "",
        "> Detection only. A finding is an injection **signal**, not proof of "
        "exploitability. Use only on systems you are authorized to test.",
        "",
        "| Field | Value |",
        "|:--|:--|",
        f"| Target | `{_cell(result.target)}` |",
        f"| Method | `{_cell(result.method)}` |",
        f"| Techniques | `{_cell(result.techniques)}` |",
        f"| Scope | {_cell(result.scope)} |",
        f"| Started | `{_cell(result.started_at)}` |",
        f"| Duration | {result.duration:.2f} s |",
        f"| Requests | {result.requests} |",
        f"| Findings | {len(result.findings)} |",
        f"| Tool | {result.tool} {result.version} |",
        "",
    ]

    targets = result.targets or [result.target]
    if len(targets) > 1:
        lines.extend(["## Targets", ""])
        lines.extend(f"{index}. `{_cell(target)}`" for index, target in enumerate(targets, 1))
        lines.append("")

    lines.extend(["## Findings", ""])
    show_target = len(targets) > 1

    if result.findings:
        header = ["Target"] if show_target else []
        header.extend(
            ["Parameter", "Location", "Technique", "Confidence", "DBMS", "Payload", "Evidence"]
        )
        lines.append("| " + " | ".join(header) + " |")
        lines.append("|" + ":--|" * len(header))
        for finding in result.findings:
            values = [finding.target or result.target] if show_target else []
            values.extend(
                [
                    finding.parameter,
                    finding.location,
                    finding.technique,
                    finding.confidence,
                    finding.dbms or "-",
                    finding.payload,
                    finding.evidence,
                ]
            )
            lines.append("| " + " | ".join(_cell(value) for value in values) + " |")
    else:
        lines.append(
            "No injection signals were detected with the selected techniques. "
            "This does not prove the target is safe: coverage depends on the "
            "parameters supplied and the target's runtime behaviour."
        )

    if result.errors:
        lines.extend(["", "## Notes", ""])
        lines.extend(f"- {_cell(error)}" for error in result.errors)

    lines.extend(
        [
            "",
            "## Baseline",
            "",
            f"- Status: `{result.baseline.get('status', '-')}`",
            f"- Length: `{result.baseline.get('length', '-')}` bytes",
            f"- Median response: `{result.baseline.get('median_seconds', '-')}` s",
            "",
            f"Generated by [{result.tool}]({PROJECT_URL}) {result.version}.",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _finish_time(result: ScanResult) -> str:
    try:
        started = datetime.fromisoformat(result.started_at)
    except ValueError:
        return result.started_at
    return (started + timedelta(seconds=result.duration)).isoformat()


def write_sarif(result: ScanResult, path: str | Path) -> Path:
    """Write a SARIF 2.1.0 log for code-scanning and CI dashboards."""
    path = _prepare(path)
    used = {finding.technique for finding in result.findings}
    rules = []
    for technique, rule in _RULES.items():
        if technique not in used:
            continue
        rules.append(
            {
                "id": rule["id"],
                "name": rule["name"],
                "shortDescription": {"text": rule["short"]},
                "fullDescription": {"text": rule["full"]},
                "helpUri": f"{PROJECT_URL}#detection-techniques",
                "properties": {"tags": ["security", "sql-injection", "detection"]},
            }
        )

    results = []
    for finding in result.findings:
        rule = _RULES.get(finding.technique)
        if rule is None:
            continue
        level = {"HIGH": "error", "MEDIUM": "warning"}.get(
            finding.confidence.upper(), "note"
        )
        finding_target = finding.target or result.target
        results.append(
            {
                "ruleId": rule["id"],
                "level": level,
                "message": {
                    "text": (
                        f"{finding.technique} SQL injection signal in "
                        f"{finding.parameter} ({finding.location}) at "
                        f"{finding_target}: {finding.evidence}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding_target},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": finding.parameter,
                                "kind": "parameter",
                            }
                        ],
                    }
                ],
                "properties": {
                    "target": finding_target,
                    "parameter": finding.parameter,
                    "location": finding.location,
                    "technique": finding.technique,
                    "confidence": finding.confidence,
                    "dbms": finding.dbms,
                    "payload": finding.payload,
                    "evidence": finding.evidence,
                },
            }
        )

    document = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": result.tool,
                        "informationUri": PROJECT_URL,
                        "version": result.version,
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": "styx-vein/scan"},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": result.started_at,
                        "endTimeUtc": _finish_time(result),
                    }
                ],
                "properties": {
                    "target": result.target,
                    "method": result.method,
                    "techniques": result.techniques,
                    "scope": result.scope,
                    "requests": result.requests,
                    "durationSeconds": round(result.duration, 4),
                },
            }
        ],
    }
    path.write_text(
        json.dumps(document, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path
