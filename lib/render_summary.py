# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Render an audit report as a GitHub step summary.

Reads the JSON report on stdin and writes Markdown on stdout.
"""

from __future__ import annotations

import io
import json
import sys
from typing import cast

SEVERITY_ICON = {
    "error": "❌",
    "warning": "⚠️",
    "notice": "ℹ️",
}

HEADING = "### ReadTheDocs configuration audit"


def text_of(report: dict[str, object], key: str, fallback: str = "") -> str:
    """Read a report field as text, substituting a fallback when empty."""
    value = report.get(key)
    if value is None or value == "":
        return fallback
    return str(value)


def property_rows(report: dict[str, object]) -> list[str]:
    """Build the property table for a report."""
    return [
        "| Property | Value |",
        "| -------- | ----- |",
        f"| Build image | `{inline(text_of(report, 'build_os', 'not declared'))}` |",
        f"| ReadTheDocs Python | `{inline(text_of(report, 'rtd_python', 'not declared'))}` |",
        f"| tox Python | `{inline(text_of(report, 'tox_python', 'not pinned'))}` |",
        f"| Resolved docs Python | `{inline(text_of(report, 'docs_python', 'unknown'))}` |",
        f"| Errors | {inline(text_of(report, 'errors', '0'))} |",
        f"| Warnings | {inline(text_of(report, 'warnings', '0'))} |",
        "",
    ]


def cell(value: str) -> str:
    """Quote each space-separated value as code for a table cell."""
    return " ".join(f"`{part}`" for part in value.split()).replace("|", "\\|")


def match_icon(left: str, right: str) -> str:
    """Mark a pair of values as matching only when both are known."""
    return "✅" if left and left == right else "⚠️"


def parity_rows(report: dict[str, object]) -> list[str]:
    """Build the runner parity table, setting the two builds side by side."""
    build_os = text_of(report, "build_os")
    runner_os = text_of(report, "runner_os")
    rtd_python = text_of(report, "rtd_python")
    docs_python = text_of(report, "docs_python")
    rows = [
        "#### Runner parity",
        "",
        "| Aspect | Read the Docs | This runner | Match |",
        "| ------ | ------------- | ----------- | ----- |",
        f"| OS | {cell(build_os) or 'not declared'} | {cell(runner_os) or 'unknown'} "
        + f"| {match_icon(build_os, runner_os)} |",
        f"| Python | {cell(rtd_python) or 'not declared'} | {cell(docs_python) or 'unknown'} "
        + f"| {match_icon(rtd_python, docs_python)} |",
    ]
    packages = text_of(report, "apt_packages")
    if packages:
        rows.append(f"| APT packages | {cell(packages)} | not installed by tox | ⚠️ |")
    jobs = text_of(report, "build_jobs")
    if jobs:
        rows.append(f"| Build jobs | {cell(jobs)} | not run by tox | ⚠️ |")
    rows.append("")
    return rows


def flatten(text: str) -> str:
    """Collapse a message onto one line.

    A parser error carries the offending YAML across several lines, and a
    raw newline inside a table cell ends the table.
    """
    return " ".join(text.split())


def inline(text: str) -> str:
    """Keep text inside one table cell.

    Text from the configuration can hold a line break, which would end
    the table, or a pipe, which would end the cell.
    """
    return flatten(text).replace("|", "\\|")


def finding_rows(report: dict[str, object]) -> list[str]:
    """Build the findings table for a report."""
    raw = report.get("findings")
    if not isinstance(raw, list) or not raw:
        return ["No findings.", ""]

    rows = ["| | Finding |", "| --- | ------- |"]
    for item in cast("list[object]", raw):
        if not isinstance(item, dict):
            continue
        entry = cast("dict[str, object]", item)
        icon = SEVERITY_ICON.get(str(entry.get("severity", "")), "")
        message = inline(str(entry.get("message", "")))
        rows.append(f"| {icon} | {message} |")
    rows.append("")
    return rows


def render(report: dict[str, object]) -> str:
    """Build the Markdown summary for a report."""
    if not report.get("config_found"):
        return "\n".join([HEADING, "", "No ReadTheDocs configuration found.", ""])

    outcome = "passed ✅" if report.get("passed") else "failed ❌"
    lines = [
        HEADING,
        "",
        f"Audit {outcome} for `{flatten(text_of(report, 'config_path'))}`.",
        "",
    ]
    lines += property_rows(report)
    lines += parity_rows(report)
    lines += finding_rows(report)
    return "\n".join(lines)


def main() -> int:
    """Read a report from stdin and print its summary."""
    # A "\ud800" escape in the YAML reaches the report as a lone
    # surrogate, which UTF-8 cannot encode; print it as an escape.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        loaded = cast("object", json.load(sys.stdin))
    except json.JSONDecodeError:
        print(f"{HEADING}\n\nThe audit produced no readable report.\n")
        return 0
    if not isinstance(loaded, dict):
        print(f"{HEADING}\n\nThe audit produced no readable report.\n")
        return 0
    print(render(cast("dict[str, object]", loaded)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
