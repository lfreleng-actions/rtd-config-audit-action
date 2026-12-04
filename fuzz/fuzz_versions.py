# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz the version and list normalisation in ``lib/rtd_model.py``.

The contract, in that module's words:

* ``normalise_python`` reduces "a Python version token to a bare
  ``X.Y`` string". It "accepts the forms tox and Read the Docs use:
  ``3.13``, ``python3.13``, ``py313`` and ``py3.13``", and "returns an
  empty string for a generic interpreter such as ``py3`` or
  ``python3``, which pins nothing". ``X`` and ``Y`` are ASCII digits:
  the result names a CPython release and reaches ``setup-python``.
* ``split_list`` splits "a newline or comma separated input into
  entries. Blank entries and surrounding whitespace disappear."

Input layout: bytes 0 to 3 build a version token whose answer is known
(form, wrapping, major and minor); the rest is free text that both
functions read.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING, cast

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fuzz.common import Atheris, require, with_seeds  # noqa: E402
from lib.rtd_model import normalise_python, split_list  # noqa: E402

ASCII_DIGITS = frozenset("0123456789")

#: Version token forms with a dot, which take any major and minor.
DOTTED_FORMS = ("{x}.{y}", "python{x}.{y}", "py{x}.{y}", "PYTHON{x}.{y}", "Py{x}.{y}")

#: The dotless form, which reads its first digit as the major version.
DOTLESS_FORM = "py{x}{y}"

#: Tokens that name no particular release.
GENERIC_TOKENS = ("py3", "python3", "PYTHON3", "py", "python", "", "3")

#: Quoting and whitespace the function strips from around a token.
WRAPPERS = ("{}", "  {}\n", '"{}"', "'{}'", ' "{}"\t')


def is_version(text: str) -> bool:
    """Return whether ``text`` is ASCII digits, one dot, ASCII digits."""
    major, dot, minor = text.partition(".")
    return (
        dot == "."
        and major != ""
        and minor != ""
        and all(char in ASCII_DIGITS for char in major + minor)
    )


def verify_python(token: str, result: str) -> None:
    """Check a ``normalise_python`` result for any token."""
    require(
        result == "" or is_version(result),
        f"normalise_python({token!r}) gave {result!r}, not empty or ASCII X.Y",
    )
    if result:
        again = normalise_python(result)
        require(
            again == result,
            f"normalise_python({result!r}) gave {again!r}; not idempotent",
        )


def verify_planted(token: str, expected: str, result: str) -> None:
    """Check a ``normalise_python`` result for a token built to give ``expected``."""
    require(
        result == expected,
        f"normalise_python({token!r}) gave {result!r}, expected {expected!r}",
    )


def verify_split(raw: str, entries: list[str]) -> None:
    """Check a ``split_list`` result against the text it split."""
    expected = [
        piece.strip() for piece in raw.replace("\n", ",").split(",") if piece.strip()
    ]
    require(
        entries == expected,
        f"split_list({raw!r}) gave {entries!r}, expected {expected!r}",
    )
    for entry in entries:
        require(
            entry != ""
            and entry == entry.strip()
            and "\n" not in entry
            and "," not in entry,
            # Not ``raw``: formatting it for every entry is quadratic.
            f"split_list gave entry {entry!r}",
        )


def planted_token(data: bytes) -> tuple[str, str]:
    """Build a version token and the answer it must give from four bytes."""
    form, wrap, major, minor = data[0], data[1], data[2], data[3]
    wrapper = WRAPPERS[wrap % len(WRAPPERS)]
    if form % 8 == 6:
        x, y = str(major % 10), str(minor % 100)
        return wrapper.format(DOTLESS_FORM.format(x=x, y=y)), f"{x}.{y}"
    if form % 8 == 7:
        return wrapper.format(GENERIC_TOKENS[major % len(GENERIC_TOKENS)]), ""
    x, y = str(major), str(minor)
    pattern = DOTTED_FORMS[form % 8 % len(DOTTED_FORMS)]
    return wrapper.format(pattern.format(x=x, y=y)), f"{x}.{y}"


def check(data: bytes) -> None:
    """Run both normalisers on one input and verify the results."""
    if len(data) < 4:
        return
    token, expected = planted_token(data)
    verify_planted(token, expected, normalise_python(token))

    text = data[4:].decode("utf-8", "surrogateescape")
    verify_python(text, normalise_python(text))
    verify_split(text, split_list(text))


#: Hand-written inputs covering each token form, non-ASCII digits, and
#: list separators, plus one long list.
SEEDS = (
    b"\x00\x00\x03\x0d3.13",
    b"\x01\x02\x03\x0dpython3.13",
    b"\x06\x03\x03\x0dpy313",
    b"\x07\x00\x00\x00py3",
    b"\x02\x04\xff\xff 'py3.10' ",
    "\x00\x00\x03\x0d\u0663.\u0661\u0663".encode(),
    "\x06\x00\x03\x0dpy\u0663\u0661\u0663".encode(),
    "\x00\x00\x03\x0d\uff13.\uff11\uff13".encode(),
    b"\x00\x00\x03\x0dPython3.14\n",
    b"\x00\x00\x03\x0da, b,,\n c \n\n,d\r\n",
    b"\x00\x00\x03\x0d\xff\xfe,\xed\xa0\x80\n\xc2\x85,\xe2\x80\xa8",
    b"\x00\x00\x03\x0d" + b",".join(b"entry-%d" % index for index in range(400)),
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
