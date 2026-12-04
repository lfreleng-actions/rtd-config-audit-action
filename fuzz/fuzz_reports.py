# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz the renderers that write the audit report for GitHub.

Both renderers read the JSON report on stdin and write repository
text to stdout, so the harness drives each ``main()`` with a report and
captures stdout as bytes, the way the runner receives them, decoding
them as strict UTF-8.

The contract, in the words of ``lib/render_annotations.py``:

* It writes "workflow commands on stdout so that each finding appears
  against the run": one ``::error``, ``::warning`` or ``::notice`` line
  per finding.
* ``escape_data``: "GitHub treats the percent sign and line breaks as
  control characters inside a command, so replace them with their
  documented escapes."
* ``escape_property``: "A property list separates entries with commas
  and each key from its value with a colon, so both need escaping on
  top of the rules that apply to the message."

And of ``lib/render_summary.py``, which writes Markdown tables:

* ``flatten``: "a raw newline inside a table cell ends the table", so a
  message collapses onto one line.
* Pipes in cell text are escaped, so each row keeps its columns. GitHub
  renders Markdown with cmark-gfm, whose table extension treats a pipe
  as a cell boundary unless a backslash precedes it.

Text a UTF-8 stream cannot carry, such as a lone surrogate from a
``\\ud800`` escape in the YAML, is written as a backslash escape.

Input layout: the whole input is the report as JSON.
"""

from __future__ import annotations

import io
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, cast

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fuzz.common import Atheris, decode_json, require, with_seeds  # noqa: E402
from lib import render_annotations, render_summary  # noqa: E402

COMMANDS = ("error", "warning", "notice")
ICONS = {"error": "❌", "warning": "⚠️", "notice": "ℹ️"}
HEADING = "### ReadTheDocs configuration audit"
UNREADABLE = f"{HEADING}\n\nThe audit produced no readable report.\n\n"
NO_CONFIG = f"{HEADING}\n\nNo ReadTheDocs configuration found.\n\n"

#: Escapes a runner decodes in a message, and in a property value.
DATA_ESCAPES = {"%25": "%", "%0D": "\r", "%0A": "\n"}
PROPERTY_ESCAPES = {**DATA_ESCAPES, "%3A": ":", "%2C": ","}

#: A summary line: exact text, or a table row with this many cells.
Line = str | int


def writable(text: str) -> str:
    """Return ``text`` as a UTF-8 stream escaping unencodable characters carries it."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def run_main(main: Callable[[], int], report: object) -> str:
    """Run a renderer's ``main()`` on a report and return what it printed."""
    stdin = io.TextIOWrapper(io.BytesIO(json.dumps(report).encode()), encoding="utf-8")
    captured = io.BytesIO()
    stdout = io.TextIOWrapper(captured, encoding="utf-8", errors="strict", newline="\n")
    saved = sys.stdin, sys.stdout
    sys.stdin, sys.stdout = stdin, stdout
    try:
        status = main()
        stdout.flush()
    finally:
        sys.stdin, sys.stdout = saved
    require(status == 0, f"renderer exited {status}")
    return captured.getvalue().decode("utf-8")


def unescape(value: str, escapes: dict[str, str]) -> str:
    """Decode workflow command escapes, refusing a bare percent sign."""
    out: list[str] = []
    index = 0
    while index < len(value):
        if value[index] == "%":
            token = value[index : index + 3]
            # Name only the token: formatting the whole value for every
            # escape would make the oracle quadratic in the input.
            require(token in escapes, f"undecodable escape {token!r} at {index}")
            out.append(escapes[token])
            index += 3
        else:
            out.append(value[index])
            index += 1
    return "".join(out)


def findings_of(report: dict[str, object]) -> list[dict[str, object]]:
    """Return the findings a renderer reads: the mappings in the list."""
    raw = report.get("findings")
    if not isinstance(raw, list):
        return []
    items = cast("list[object]", raw)
    return [cast("dict[str, object]", item) for item in items if isinstance(item, dict)]


def verify_annotations(report: object, output: str) -> None:
    """Check the workflow commands printed for a report."""
    if not isinstance(report, dict):
        require(output == "", f"annotations for a non-object report: {output!r}")
        return
    findings = [
        entry
        for entry in findings_of(cast("dict[str, object]", report))
        if entry.get("severity") in COMMANDS
    ]
    require(
        output.endswith("\n") or output == "",
        f"annotations end mid-line: {output!r}",
    )
    lines = output.split("\n")[:-1] if output else []
    require(
        len(lines) == len(findings),
        f"{len(lines)} annotation lines for {len(findings)} findings: {output!r}",
    )
    for entry, line in zip(findings, lines, strict=False):
        command = f"::{entry['severity']} "
        require(line.startswith(command), f"{line!r} does not start {command!r}")
        require("\r" not in line, f"raw carriage return in {line!r}")
        properties, separator, message = line.removeprefix(command).partition("::")
        require(separator == "::", f"no message separator in {line!r}")
        require(":" not in properties, f"raw colon in properties of {line!r}")
        values: dict[str, str] = {}
        for item in properties.split(","):
            key, equals, value = item.partition("=")
            require(equals == "=" and key not in values, f"bad property in {line!r}")
            values[key] = unescape(value, PROPERTY_ESCAPES)

        path = entry.get("path")
        expected = {"title": writable(f"RTD audit: {entry.get('code', '')}")}
        if path:
            expected["file"] = writable(str(path))
        require(values == expected, f"properties {values!r}, expected {expected!r}")
        text = writable(str(entry.get("message", "")))
        decoded = unescape(message, DATA_ESCAPES)
        require(decoded == text, f"message {decoded!r}, expected {text!r}")


def shown(report: dict[str, object], key: str, fallback: str = "") -> str:
    """Return the text the summary shows for a report field."""
    value = report.get(key)
    return fallback if value is None or value == "" else str(value)


def one_line(text: str) -> str:
    """Collapse whitespace runs, line breaks included, to single spaces."""
    return " ".join(writable(text).split())


def cells(row: str) -> list[str]:
    """Split a table row at the pipes cmark-gfm treats as boundaries.

    A pipe after a backslash stays in the cell, and the backslash goes.
    """
    parts: list[str] = []
    current: list[str] = []
    for index, char in enumerate(row):
        if char == "|" and (index == 0 or row[index - 1] != "\\"):
            parts.append("".join(current))
            current = []
        elif char == "\\" and row[index + 1 : index + 2] == "|":
            continue
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def summary_layout(report: dict[str, object]) -> list[Line]:
    """Return the summary's lines: fixed text, or the cell count of a row."""
    layout: list[Line] = [HEADING, "", 0, ""]
    layout += ["| Property | Value |", "| -------- | ----- |", 2, 2, 2, 2, 2, 2, ""]
    layout += [
        "#### Runner parity",
        "",
        "| Aspect | Read the Docs | This runner | Match |",
        "| ------ | ------------- | ----------- | ----- |",
        4,
        4,
    ]
    for key in ("apt_packages", "build_jobs"):
        if shown(report, key) != "":
            layout.append(4)
    layout.append("")
    raw = report.get("findings")
    if isinstance(raw, list) and raw:
        layout += ["| | Finding |", "| --- | ------- |"]
        layout += [2] * len(findings_of(report))
        layout.append("")
    else:
        layout += ["No findings.", ""]
    return layout


def code_spans(text: str) -> str:
    """Return the parity cell for a value: each word as code, or nothing."""
    return " ".join(f"`{word}`" for word in writable(text).split())


def expected_rows(report: dict[str, object]) -> list[list[str]]:
    """Return every table row's cells, unescaped, in the order printed.

    Each value comes from the report field it shows, not from the
    renderer, so a cell holding the wrong value fails the comparison.
    """
    rows = [
        [" Build image ", f" `{one_line(shown(report, 'build_os', 'not declared'))}` "],
        [
            " ReadTheDocs Python ",
            f" `{one_line(shown(report, 'rtd_python', 'not declared'))}` ",
        ],
        [" tox Python ", f" `{one_line(shown(report, 'tox_python', 'not pinned'))}` "],
        [
            " Resolved docs Python ",
            f" `{one_line(shown(report, 'docs_python', 'unknown'))}` ",
        ],
        [" Errors ", f" {one_line(shown(report, 'errors', '0'))} "],
        [" Warnings ", f" {one_line(shown(report, 'warnings', '0'))} "],
    ]
    pairs = (("OS", "build_os", "runner_os"), ("Python", "rtd_python", "docs_python"))
    for aspect, left_key, right_key in pairs:
        left, right = shown(report, left_key), shown(report, right_key)
        match = "✅" if left != "" and left == right else "⚠️"
        rows.append(
            [
                f" {aspect} ",
                f" {code_spans(left) or 'not declared'} ",
                f" {code_spans(right) or 'unknown'} ",
                f" {match} ",
            ]
        )
    extras = (
        ("APT packages", "apt_packages", "not installed by tox"),
        ("Build jobs", "build_jobs", "not run by tox"),
    )
    for aspect, key, runner in extras:
        value = shown(report, key)
        if value != "":
            rows.append([f" {aspect} ", f" {code_spans(value)} ", f" {runner} ", " ⚠️ "])
    for entry in findings_of(report):
        icon = ICONS.get(str(entry.get("severity", "")), "")
        rows.append([f" {icon} ", f" {one_line(str(entry.get('message', '')))} "])
    return rows


def verify_summary(report: object, output: str) -> None:
    """Check the Markdown summary printed for a report."""
    if not isinstance(report, dict):
        require(output == UNREADABLE, f"summary for a non-object: {output!r}")
        return
    fields = cast("dict[str, object]", report)
    if not fields.get("config_found"):
        require(output == NO_CONFIG, f"summary without a config: {output!r}")
        return

    require("\r" not in output, f"raw carriage return in {output!r}")
    lines = output.split("\n")
    layout = [*summary_layout(fields), ""]
    require(
        len(lines) == len(layout),
        f"{len(lines)} summary lines, expected {len(layout)}: {output!r}",
    )
    outcome = "passed ✅" if fields.get("passed") else "failed ❌"
    audit_line = f"Audit {outcome} for `{one_line(shown(fields, 'config_path'))}`."
    rows: list[list[str]] = []
    for line, expected in zip(lines, layout, strict=False):
        if isinstance(expected, str):
            require(line == expected, f"summary line {line!r}, expected {expected!r}")
        elif expected == 0:
            require(line == audit_line, f"audit line {line!r}, expected {audit_line!r}")
        else:
            parts = cells(line)
            require(
                len(parts) == expected + 2 and parts[0] == "" and parts[-1] == "",
                f"row {line!r} does not hold {expected} cells",
            )
            rows.append(parts[1:-1])

    wanted = expected_rows(fields)
    for row, want in zip(rows, wanted, strict=True):
        require(row == want, f"table row {row!r}, expected {want!r}")


def check(data: bytes) -> None:
    """Render one report both ways and verify the output."""
    try:
        decoded = decode_json(data)
    except ValueError:
        return
    # The renderers read the report back from JSON, which joins a high
    # surrogate and a following low one into a single character, so
    # verify against the report they actually receive.
    report = cast("object", json.loads(json.dumps(decoded)))
    verify_annotations(report, run_main(render_annotations.main, report))
    verify_summary(report, run_main(render_summary.main, report))


def finding(
    severity: object, code: object, message: object, **extra: object
) -> dict[str, object]:
    """Build one finding for a seed report."""
    return {"severity": severity, "code": code, "message": message, **extra}


def report_seed(**fields: object) -> bytes:
    """Encode a seed report like the one the audit prints."""
    report: dict[str, object] = {
        "passed": False,
        "config_found": True,
        "config_path": ".readthedocs.yaml",
        "build_os": "ubuntu-24.04",
        "rtd_python": "3.12",
        "tox_python": "3.12",
        "docs_python": "3.12",
        "runner_os": "ubuntu-24.04",
        "apt_packages": "graphviz",
        "build_jobs": "post_install",
        "errors": 1,
        "warnings": 1,
        "findings": [],
    }
    report.update(fields)
    return json.dumps(report).encode()


#: Reports shaped like the audit's, with the awkward text a configuration
#: can carry into them, plus one long message.
SEEDS = (
    report_seed(
        findings=[
            finding(
                "error", "build-os-unsupported", "'build.os' is 'a:b,c'", path="x.yaml"
            ),
            finding("warning", "parity-build-jobs", "runs: echo \ud800 a\\|b | c"),
            finding("notice", "parity-apt-packages", "100% done\r\nnext\x85line"),
            finding("debug", "ignored", "skipped"),
            finding(True, None, 5, path=""),
            "not a finding",
        ]
    ),
    report_seed(build_os="a|b\nc", config_path="docs/\nx.yaml", errors="1|2"),
    report_seed(build_os="\ud800", build_jobs="", apt_packages=""),
    report_seed(build_os="X", findings=[finding("error", "c", "X")]).replace(
        b'"X"', b'"\\ud800\x80"'
    ),
    report_seed(passed=True, findings=["x"]),
    report_seed(config_found=False),
    report_seed(findings={"severity": "error"}),
    report_seed(findings=[finding("error", "c", "%0A%25%3A\u2028x", path="p%2C:q")]),
    report_seed(findings=[finding("warning", "long", "word | " * 700)]),
    b"[]",
    b'"report"',
)


def main() -> None:
    """Fuzz ``check`` under Atheris."""
    if TYPE_CHECKING:
        atheris = cast("Atheris", object())
    else:
        # Type checkers skip this branch, so Atheris need not be installed
        # for them, and Atheris ships no type information to check.
        # aislop-ignore-next-line ai-slop/hallucinated-import -- the fuzz job installs it
        import atheris

    atheris.instrument_all()
    _ = atheris.Setup(with_seeds(sys.argv, SEEDS), check)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
