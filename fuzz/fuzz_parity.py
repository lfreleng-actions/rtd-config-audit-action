# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz the runner parity checks against a parsed configuration.

The contract, in the words of ``lib/rtd_parity.py``:

* ``check_parity`` runs "every parity check against a parsed
  configuration"; findings accumulate in ``Audit`` and nothing raises,
  even though "a YAML alias can make the mapping refer to itself".
* ``read_apt_packages`` returns "the valid ``build.apt_packages``
  entries in declared order". "A caller passes these names to
  ``apt-get``, so an entry that breaks the Debian naming rules is
  dropped and reported rather than passed on."
* ``runner_for`` returns "the GitHub-hosted runner label matching
  ``build.os``", one of the fixed releases in ``PINNED_BUILD_OS``.
* ``read_build_jobs`` returns "the ``build.jobs`` step names in
  declared order".
* ``check_build_commands``: "Presence of the key decides".

Input layout: byte 0 picks the runner OS the audit reports; bit 0 of
byte 1 makes ``build.jobs`` hold itself under ``alias`` and bit 1 makes
each list in ``build.jobs`` hold itself, as a YAML alias can; the rest
is the configuration as JSON, standing in for the YAML mapping because
PyYAML is not available to the fuzz job.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, cast

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fuzz.common import Atheris, decode_json, require, with_seeds  # noqa: E402
from lib.rtd_model import (  # noqa: E402
    APT_PACKAGE_NAME,
    FLOATING_BUILD_OS,
    PINNED_BUILD_OS,
    Audit,
    Finding,
)
from lib.rtd_parity import Parity, check_parity  # noqa: E402

#: Where the findings say the configuration lives.
LOCATION = ".readthedocs.yaml"

#: Runner OS values ``read_runner_os`` can report: none, or an Ubuntu.
RUNNER_OSES = ("", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04", "ubuntu-20.04")

#: Debian Policy 5.6.1: package names hold lower-case letters, digits,
#: ``+``, ``-`` and ``.``, start with an alphanumeric and run to at least
#: two characters. Spelled out here rather than taken from the audit's
#: own pattern.
NAME_FIRST = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
NAME_REST = NAME_FIRST | frozenset("+-.")

APT_NOTICE_PREFIX = "Read the Docs installs APT packages "


def is_debian_name(entry: object) -> bool:
    """Return whether ``entry`` is a valid Debian package name."""
    return (
        isinstance(entry, str)
        and len(entry) >= 2
        and entry[0] in NAME_FIRST
        and all(char in NAME_REST for char in entry)
    )


def build_section(config: dict[str, object]) -> dict[str, object]:
    """Return the ``build`` mapping, or an empty one when it is not a mapping."""
    build = config.get("build")
    return cast("dict[str, object]", build) if isinstance(build, dict) else {}


def make_aliases(config: dict[str, object], flags: int) -> None:
    """Make parts of ``build.jobs`` refer to themselves, as a YAML alias can."""
    jobs = build_section(config).get("jobs")
    if not isinstance(jobs, dict):
        return
    steps_by_job = cast("dict[str, object]", jobs)
    if flags & 2:
        for steps in list(steps_by_job.values()):
            if isinstance(steps, list):
                items = cast("list[object]", steps)
                items.append(items)
    if flags & 1:
        steps_by_job["alias"] = steps_by_job


def caller_build_os(config: dict[str, object]) -> str:
    """Return ``build.os`` as ``check_build_os`` hands it to ``check_parity``.

    That check returns "whatever the file declares" as text, or an empty
    string when ``build.os`` is absent.
    """
    declared = build_section(config).get("os")
    return "" if declared is None else str(declared)


def verify(
    config: dict[str, object],
    runner_os: str,
    parity: Parity,
    findings: list[Finding],
) -> None:
    """Check a ``check_parity`` result against the configuration it read.

    ``config`` is a copy the code under test never saw.
    """
    build = build_section(config)
    expected: list[tuple[str, str]] = []

    runner = ""
    declared_os = build.get("os")
    if declared_os is not None:
        if str(declared_os) in PINNED_BUILD_OS:
            runner = str(declared_os)
        elif str(declared_os) == FLOATING_BUILD_OS:
            expected.append(("warning", "build-os-floating"))
        else:
            expected.append(("error", "build-os-unsupported"))
    if runner and runner_os and runner != runner_os:
        expected.append(("warning", "runner-os-mismatch"))

    packages: list[str] = []
    declared_packages = build.get("apt_packages")
    if isinstance(declared_packages, list):
        for entry in cast("list[object]", declared_packages):
            if is_debian_name(entry):
                packages.append(cast("str", entry))
            else:
                expected.append(("error", "apt-package-invalid"))
    elif declared_packages is not None:
        expected.append(("error", "apt-package-invalid"))
    if packages:
        expected.append(("notice", "parity-apt-packages"))

    jobs = build.get("jobs")
    job_names = list(cast("dict[str, object]", jobs)) if isinstance(jobs, dict) else []
    if job_names:
        expected.append(("warning", "parity-build-jobs"))

    has_commands = "commands" in build
    if has_commands:
        expected.append(("warning", "parity-build-commands"))

    require(
        parity.runner == runner,
        f"runner {parity.runner!r}, expected {runner!r}",
    )
    require(
        parity.runner == "" or parity.runner in PINNED_BUILD_OS,
        f"runner {parity.runner!r} is not a pinned build.os",
    )
    require(
        parity.apt_packages == packages,
        f"apt_packages {parity.apt_packages!r}, expected {packages!r}",
    )
    for name in parity.apt_packages:
        require(
            APT_PACKAGE_NAME.fullmatch(name) is not None,
            f"apt package {name!r} is not a Debian name",
        )
    require(
        parity.build_jobs == job_names,
        f"build_jobs {parity.build_jobs!r}, expected {job_names!r}",
    )
    require(
        parity.build_commands is has_commands,
        f"build_commands {parity.build_commands!r}, expected {has_commands!r}",
    )

    produced = [(finding.severity, finding.code) for finding in findings]
    require(produced == expected, f"findings {produced!r}, expected {expected!r}")
    for finding in findings:
        require(finding.path == LOCATION, f"finding path {finding.path!r}")
        if finding.code == "parity-apt-packages":
            listed = finding.message.removeprefix(APT_NOTICE_PREFIX).partition(";")[0]
            require(
                finding.message.startswith(APT_NOTICE_PREFIX)
                and listed.split(" ") == packages,
                f"APT notice {finding.message!r} does not list {packages!r}",
            )


def check(data: bytes) -> None:
    """Run ``check_parity`` on one input and verify the result."""
    if len(data) < 2:
        return
    runner_os = RUNNER_OSES[data[0] % len(RUNNER_OSES)]
    try:
        given = decode_json(data[2:])
        reference = decode_json(data[2:])
    except ValueError:
        return
    # load_config hands on only a mapping; anything else is an error
    # recorded before the parity checks run.
    if not isinstance(given, dict) or not isinstance(reference, dict):
        return
    config = cast("dict[str, object]", given)
    oracle_copy = cast("dict[str, object]", reference)
    make_aliases(config, data[1])
    make_aliases(oracle_copy, data[1])

    audit = Audit()
    parity = check_parity(config, LOCATION, caller_build_os(config), runner_os, audit)
    verify(oracle_copy, runner_os, parity, audit.findings)


def seed(runner: int, flags: int, config: str) -> bytes:
    """Encode one seed in the input layout ``check`` reads."""
    return bytes((runner, flags)) + config.encode("utf-8")


#: Hand-written inputs that reach every branch, plus the longest and
#: deepest configurations the harness accepts.
SEEDS = (
    seed(
        2,
        0,
        json.dumps(
            {
                "version": 2,
                "build": {
                    "os": "ubuntu-24.04",
                    "tools": {"python": "3.12"},
                    "apt_packages": [
                        *("graphviz", "openjdk-21-jdk-headless", "g++", "libxml2-dev"),
                        *("Bad", "-o", "x", "a:b", "\u00e9l\u00e8ve", 5, None, True),
                    ],
                    "jobs": {
                        "post_install": ["pip install .", "echo \ud800"],
                        "build": {"html": ["make html"], "pdf": ["make pdf"]},
                    },
                    "commands": None,
                },
            }
        ),
    ),
    seed(
        1,
        3,
        json.dumps(
            {
                "build": {
                    "os": "ubuntu-lts-latest",
                    "jobs": {"pre_build": ["a"], "build": {"html": ["b"]}, "alias": 1},
                }
            }
        ),
    ),
    seed(3, 0, '{"build": {"os": "ubuntu-22.04", "commands": ["make"]}}'),
    seed(0, 0, '{"build": {"os": "ubuntu-18.04", "apt_packages": "graphviz"}}'),
    seed(0, 0, '{"build": {"os": ["ubuntu-24.04"], "apt_packages": {}}}'),
    seed(0, 0, '{"build": {"os": null, "apt_packages": null, "jobs": {}}}'),
    seed(4, 2, '{"build": {"os": 24.04, "jobs": {"x": [[1, {"a": "b"}], []]}}}'),
    seed(0, 0, '{"build": "ubuntu-24.04"}'),
    seed(0, 0, "[]"),
    seed(
        2,
        0,
        '{"build": {"os": "ubuntu-24.04", "apt_packages": ['
        + ", ".join(f'"pkg-{index}+x.y"' for index in range(300))
        + "]}}",
    ),
    seed(0, 1, '{"build": {"jobs": {"x": ' + "[" * 497 + "]" * 497 + "}}}"),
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
