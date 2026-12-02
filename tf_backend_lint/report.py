"""Renderers. One function per --format, all taking the same findings list."""

from __future__ import annotations

import csv
import io
import json
from typing import Dict, List

from .checks import CHECK_SEVERITY, CHECK_TITLES, Finding

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "none"}

_COLUMNS = ("SEVERITY", "CHECK", "LOCATION", "DETAIL")


def render(findings: List[Finding], fmt: str, summary: Dict) -> str:
    if fmt == "json":
        return render_json(findings, summary)
    if fmt == "csv":
        return render_csv(findings)
    if fmt == "sarif":
        return render_sarif(findings)
    return render_table(findings, summary)


def render_table(findings: List[Finding], summary: Dict) -> str:
    if not findings:
        return (
            "No backend hardening findings in {files} file(s) across {dirs} "
            "directory(ies).".format(files=summary.get("files", 0), dirs=summary.get("directories", 0))
        )
    rows = []
    for f in findings:
        detail = f.message
        if f.unverified:
            detail = "[unverified] " + detail
        rows.append((f.severity.upper(), f.check, f"{f.file}:{f.line}", detail))
    widths = [max(len(r[i]) for r in [_COLUMNS, *rows]) for i in range(3)]
    lines = []
    header = "  ".join(_COLUMNS[i].ljust(widths[i]) for i in range(3)) + "  " + _COLUMNS[3]
    lines.append(header)
    lines.append("  ".join("-" * widths[i] for i in range(3)) + "  " + "-" * 7)
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(3)) + "  " + row[3])
    counts = summary.get("counts", {})
    tally = ", ".join(f"{sev} {counts[sev]}" for sev in ("high", "medium", "low", "info") if counts.get(sev))
    lines.append("")
    lines.append(
        f"{len(findings)} finding(s) ({tally}) in {summary.get('files', 0)} file(s), "
        f"{summary.get('directories', 0)} directory(ies)."
    )
    return "\n".join(lines)


def render_json(findings: List[Finding], summary: Dict) -> str:
    payload = {
        "tool": "tf-backend-hardening-lint",
        "summary": summary,
        "findings": [f.as_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=False)


def render_csv(findings: List[Finding]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        ["severity", "check", "file", "line", "backend_type", "argument", "unverified", "message"]
    )
    for f in findings:
        writer.writerow(
            [
                f.severity,
                f.check,
                f.file,
                f.line,
                f.backend_type or "",
                f.argument or "",
                "true" if f.unverified else "false",
                f.message,
            ]
        )
    return buffer.getvalue().rstrip("\n")


def render_sarif(findings: List[Finding]) -> str:
    rules = []
    for check, title in sorted(CHECK_TITLES.items()):
        rules.append(
            {
                "id": check,
                "name": check.title().replace("_", ""),
                "shortDescription": {"text": title},
                "defaultConfiguration": {"level": SARIF_LEVEL[CHECK_SEVERITY[check]]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.check,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(f.line, 1)},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tf-backend-hardening-lint",
                        "informationUri": "https://github.com/moveeeax/tf-backend-hardening-lint",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def explain(findings: List[Finding]) -> str:
    """Long form for one finding per block, used by --format table with --verbose."""
    chunks = []
    for f in findings:
        lines = [f"{f.severity.upper()}  {f.check}  {f.file}:{f.line}", f"  {f.title}", f"  {f.message}"]
        if f.argument:
            lines.append(f"  argument: {f.argument}")
        if f.related:
            lines.append("  also: " + ", ".join(f.related))
        for key, value in sorted(f.evidence.items()):
            lines.append(f"  {key}: {value}")
        chunks.append("\n".join(lines))
    return "\n\n".join(chunks)
