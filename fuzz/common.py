# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Helpers the fuzz harnesses share.

Nothing here starts the fuzzer: each harness does that itself, so the
harnesses and the unit suite can import this module without Atheris.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Protocol, cast

#: Deepest JSON nesting a harness accepts. The audit reads YAML through
#: PyYAML, whose composer recurses once per level and raises
#: RecursionError before 500 levels, so no deeper configuration ever
#: reaches the code under test.
MAX_DEPTH = 500


class Atheris(Protocol):
    """The part of the Atheris module the harnesses call."""

    def instrument_all(self) -> None:
        """Add coverage feedback to every loaded Python function."""
        ...

    def Setup(
        self, args: list[str], test_one_input: Callable[[bytes], None]
    ) -> list[str]:
        """Hand libFuzzer its arguments and the function to fuzz."""
        ...

    def Fuzz(self) -> None:
        """Run libFuzzer until it stops."""
        ...


class ContractBroken(AssertionError):
    """The code under test broke the contract a harness checks."""


def require(condition: bool, message: str) -> None:
    """Raise ``ContractBroken`` with ``message`` unless ``condition`` holds."""
    if not condition:
        raise ContractBroken(message)


def nesting_depth(text: str) -> int:
    """Return the deepest bracket nesting in JSON text, outside strings."""
    depth = deepest = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif char in "]}":
            depth -= 1
    return deepest


def decode_json(data: bytes) -> object:
    """Decode fuzz input as JSON, raising ``ValueError`` when it is not.

    Bytes that are not UTF-8 decode through ``surrogateescape``, and JSON
    ``\\ud800`` escapes decode to lone surrogates, so both kinds of text
    a UTF-8 stream cannot carry reach the code under test.
    """
    text = data.decode("utf-8", "surrogateescape")
    if nesting_depth(text) > MAX_DEPTH:
        raise ValueError("nested deeper than a YAML configuration can be")
    return cast("object", json.loads(text))


def with_seeds(argv: list[str], seeds: Iterable[bytes]) -> list[str]:
    """Return libFuzzer arguments with a seed directory appended.

    When any argument names an existing file, libFuzzer runs just those
    inputs and the arguments pass through unchanged. Otherwise the seeds
    are written to a fresh temporary directory, appended after any
    corpus directories given, so a run with no arguments fuzzes from
    them.
    """
    if any(Path(arg).is_file() for arg in argv[1:]):
        return argv
    directory = Path(tempfile.mkdtemp(prefix="fuzz-seeds-"))
    for index, seed in enumerate(seeds):
        _ = (directory / f"seed-{index:03d}").write_bytes(seed)
    return [*argv, str(directory)]
