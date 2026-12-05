# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Replay the fuzz harness seeds and prove each oracle can fail.

The harnesses under ``fuzz/`` run under Atheris in a central job. This
suite needs no Atheris: it runs every seed through each harness's check
once, and hands each oracle a deliberately wrong result that it must
reject.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import unittest
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import cast

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from fuzz import common, fuzz_parity, fuzz_reports, fuzz_versions  # noqa: E402
from fuzz.common import ContractBroken  # noqa: E402
from lib import render_annotations, render_summary  # noqa: E402
from lib.rtd_model import Audit  # noqa: E402
from lib.rtd_parity import Parity, check_parity  # noqa: E402

#: Each harness and the inputs it carries.
HARNESSES = {
    "fuzz_parity": (fuzz_parity.check, fuzz_parity.SEEDS),
    "fuzz_versions": (fuzz_versions.check, fuzz_versions.SEEDS),
    "fuzz_reports": (fuzz_reports.check, fuzz_reports.SEEDS),
}


class Seeds(unittest.TestCase):
    """Every seed holds against its harness's contract."""

    def test_every_seed_passes(self) -> None:
        for name, (check, seeds) in HARNESSES.items():
            for index, seed in enumerate(seeds):
                with self.subTest(harness=name, seed=index):
                    check(seed)

    def test_seeds_go_to_a_directory_unless_a_file_is_named(self) -> None:
        argv = common.with_seeds(["harness", "-runs=0"], [b"one", b"two"])
        seed_dir = Path(argv[-1])
        self.addCleanup(shutil.rmtree, seed_dir)
        self.assertEqual(argv[:-1], ["harness", "-runs=0"])
        self.assertEqual(
            sorted(path.read_bytes() for path in seed_dir.iterdir()), [b"one", b"two"]
        )
        named = ["harness", str(seed_dir / "seed-000")]
        self.assertEqual(common.with_seeds(named, [b"x"]), named)

    def test_rejects_nesting_deeper_than_yaml_allows(self) -> None:
        deepest = "[" * common.MAX_DEPTH + "]" * common.MAX_DEPTH
        self.assertEqual(common.nesting_depth(deepest), common.MAX_DEPTH)
        _ = common.decode_json(deepest.encode())
        with self.assertRaises(ValueError):
            _ = common.decode_json(("[" + deepest + "]").encode())
        self.assertEqual(common.nesting_depth('["[[\\"[", {}]'), 2)


class Discovery(unittest.TestCase):
    """Harnesses are found by text, so only harness files may carry it."""

    def test_only_harnesses_import_atheris(self) -> None:
        git = shutil.which("git")
        if git is None or not (REPO_ROOT / ".git").exists():
            self.skipTest("needs a git checkout")
        listed = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [git, "ls-files", "-z", "--", "*.py"],
            capture_output=True,
            check=True,
            cwd=REPO_ROOT,
        ).stdout.decode()
        marker = "import " + "atheris"
        carrying = sorted(
            name
            for name in listed.split("\0")
            if name and marker in (REPO_ROOT / name).read_text(encoding="utf-8")
        )
        harnesses = sorted(f"fuzz/{name}.py" for name in HARNESSES)
        tracked = [name for name in harnesses if name in listed.split("\0")]
        self.assertEqual(carrying, tracked)


def rejects(test: unittest.TestCase, oracle: Callable[[], None]) -> None:
    """Assert that an oracle call raises ``ContractBroken``."""
    with test.assertRaises(ContractBroken):
        oracle()


class ParityOracle(unittest.TestCase):
    """``fuzz_parity.verify`` rejects wrong parity results."""

    config: dict[str, object] = {
        "build": {
            "os": "ubuntu-24.04",
            "apt_packages": ["graphviz", "Bad", "g++"],
            "jobs": {"pre_build": ["a"], "post_build": ["b"]},
            "commands": None,
        }
    }

    def run_check(self) -> tuple[Parity, Audit]:
        """Run the real check on a fresh copy of the configuration."""
        audit = Audit()
        config = cast("dict[str, object]", json.loads(json.dumps(self.config)))
        parity = check_parity(
            config, fuzz_parity.LOCATION, "ubuntu-24.04", "ubuntu-22.04", audit
        )
        return parity, audit

    def verify(self, parity: Parity, audit: Audit) -> None:
        """Run the oracle over a result."""
        fuzz_parity.verify(self.config, "ubuntu-22.04", parity, audit.findings)

    def test_accepts_the_real_result(self) -> None:
        parity, audit = self.run_check()
        self.verify(parity, audit)

    def test_rejects_wrong_fields(self) -> None:
        wrong = {
            "runner": "ubuntu-22.04",
            "apt_packages": ["g++", "graphviz"],
            "build_jobs": ["pre_build"],
        }
        for field, value in wrong.items():
            with self.subTest(field=field):
                parity, audit = self.run_check()
                setattr(parity, field, value)
                rejects(self, partial(self.verify, parity, audit))

    def test_rejects_an_invalid_name_passed_on(self) -> None:
        parity, audit = self.run_check()
        parity.apt_packages.insert(1, "Bad")
        rejects(self, lambda: self.verify(parity, audit))

    def test_rejects_a_truthy_non_bool(self) -> None:
        parity, audit = self.run_check()
        vars(parity)["build_commands"] = 1
        rejects(self, lambda: self.verify(parity, audit))

    def test_rejects_a_missing_finding(self) -> None:
        parity, audit = self.run_check()
        codes = [finding.code for finding in audit.findings]
        del audit.findings[codes.index("apt-package-invalid")]
        rejects(self, lambda: self.verify(parity, audit))

    def test_rejects_a_notice_missing_a_package(self) -> None:
        parity, audit = self.run_check()
        for finding in audit.findings:
            if finding.code == "parity-apt-packages":
                finding.message = finding.message.replace(" g++", "")
        rejects(self, lambda: self.verify(parity, audit))


class VersionOracles(unittest.TestCase):
    """The version and list oracles reject wrong answers."""

    def test_accepts_real_results(self) -> None:
        fuzz_versions.verify_python("py313", "3.13")
        fuzz_versions.verify_python("py3", "")
        fuzz_versions.verify_planted("py313", "3.13", "3.13")
        fuzz_versions.verify_split("a,\n b ,", ["a", "b"])

    def test_rejects_wrong_versions(self) -> None:
        for result in ("\u0663.\u0661\u0663", "3.13 ", "313", "3.", ".13", "3.1.3"):
            with self.subTest(result=result):
                rejects(self, partial(fuzz_versions.verify_python, "x", result))
        rejects(self, lambda: fuzz_versions.verify_planted("py313", "3.13", "31.3"))

    def test_rejects_wrong_splits(self) -> None:
        for entries in (
            ["a"],
            ["a", "", "b"],
            ["a", " b"],
            ["b", "a"],
            ["a", "b", "b"],
        ):
            with self.subTest(entries=entries):
                rejects(self, partial(fuzz_versions.verify_split, "a,\n b ,", entries))


class ReportOracles(unittest.TestCase):
    """The rendering oracles reject output that breaks its format."""

    report: dict[str, object] = {
        "config_found": True,
        "build_os": "a|b",
        "apt_packages": "",
        "build_jobs": "",
        "findings": [
            {"severity": "error", "code": "c:d", "message": "x\ny | z", "path": "p,q"}
        ],
    }

    def annotations(self) -> str:
        """Render the report's real annotations."""
        return fuzz_reports.run_main(render_annotations.main, self.report)

    def summary(self) -> str:
        """Render the report's real summary."""
        return fuzz_reports.run_main(render_summary.main, self.report)

    def test_accepts_real_output(self) -> None:
        fuzz_reports.verify_annotations(self.report, self.annotations())
        fuzz_reports.verify_summary(self.report, self.summary())

    def test_rejects_broken_annotations(self) -> None:
        real = self.annotations()
        broken = {
            "raw comma": real.replace("p%2Cq", "p,q"),
            "raw colon": real.replace("c%3Ad", "c:d"),
            "split line": real.replace("%0A", "\n"),
            "bare percent": real.replace("%0A", "%0"),
            "wrong message": real.replace("x%0A", "x"),
            "missing line": "",
            "wrong command": real.replace("::error", "::warning"),
        }
        for name, output in broken.items():
            with self.subTest(name=name):
                rejects(
                    self,
                    partial(fuzz_reports.verify_annotations, self.report, output),
                )

    def test_rejects_broken_summaries(self) -> None:
        real = self.summary()
        broken = {
            "raw pipe": real.replace("a\\|b", "a|b"),
            "split row": real.replace("x y", "x\ny"),
            "wrong cell": real.replace("a\\|b", "a\\|c"),
            "no findings": real.replace("| ❌ |", "| |"),
            "carriage return": real.replace("x y", "x\ry"),
        }
        for name, output in broken.items():
            with self.subTest(name=name):
                self.assertNotEqual(output, real)
                rejects(self, partial(fuzz_reports.verify_summary, self.report, output))

    def test_rejects_wrong_values_in_any_row(self) -> None:
        report = cast("dict[str, object]", json.loads(fuzz_reports.report_seed()))
        real = fuzz_reports.run_main(render_summary.main, report)
        fuzz_reports.verify_summary(report, real)
        broken = {
            "audit path": real.replace("`.readthedocs.yaml`", "`other.yaml`"),
            "outcome": real.replace("failed ❌", "passed ✅"),
            "rtd python": real.replace(
                "| ReadTheDocs Python | `3.12`", "| ReadTheDocs Python | `3.11`"
            ),
            "errors": real.replace("| Errors | 1 |", "| Errors | 2 |"),
            "warnings": real.replace("| Warnings | 1 |", "| Warnings | 0 |"),
            "runner": real.replace("| `ubuntu-24.04` | ✅", "| `ubuntu-22.04` | ✅"),
            "match": real.replace("| `3.12` | ✅", "| `3.12` | ⚠️"),
            "apt package": real.replace("`graphviz`", "`wrong-package`"),
            "build job": real.replace("`post_install`", "`post_build`"),
            "runner text": real.replace("not run by tox", "run by tox"),
        }
        for name, output in broken.items():
            with self.subTest(name=name):
                self.assertNotEqual(output, real)
                rejects(self, partial(fuzz_reports.verify_summary, report, output))

    def test_rejects_wrong_fixed_text(self) -> None:
        rejects(self, lambda: fuzz_reports.verify_summary([], "### x\n"))
        rejects(self, lambda: fuzz_reports.verify_annotations([], "::error x::y\n"))

    def test_cells_follow_cmark_gfm(self) -> None:
        self.assertEqual(fuzz_reports.cells("| a\\|b | c |"), ["", " a|b ", " c ", ""])
        self.assertEqual(fuzz_reports.cells("|a\\\\|b|"), ["", "a\\|b", ""])


if __name__ == "__main__":
    _ = unittest.main(verbosity=2)
