<!--
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
-->

# 📄 ReadTheDocs Configuration Audit

<!-- prettier-ignore-start -->
<!-- markdownlint-disable-next-line MD013 -->
[![Linux Foundation](https://img.shields.io/badge/Linux-Foundation-blue)](https://linuxfoundation.org/) [![Source Code](https://img.shields.io/badge/GitHub-100000?logo=github&logoColor=white&color=blue)](https://github.com/lfreleng-actions/rtd-config-audit-action) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/lfreleng-actions/rtd-config-audit-action/badge)](https://scorecard.dev/viewer/?uri=github.com/lfreleng-actions/rtd-config-audit-action)
<!-- prettier-ignore-end -->

## rtd-config-audit-action

Checks a repository's ReadTheDocs setup for policy compliance, and
reports the Python version the documentation build should use.

The action parses `.readthedocs.yaml` as YAML. Pattern matching against
the raw text cannot tell `build.tools.python` apart from a `python:` key
elsewhere in the document, and that ambiguity has produced false results
in earlier tooling.

Policy arrives through inputs. With no configuration the action checks
what every project shares:

- The configuration parses and declares schema version 2.
- It declares `build.os` and `build.tools.python`.
- It avoids keys ReadTheDocs no longer honours.
- The documentation Python version still receives upstream support.
- The tox documentation environment agrees with ReadTheDocs about the
  Python version.

## Usage Example

<!-- markdownlint-disable MD046 -->

```yaml
steps:
  - name: "Audit ReadTheDocs configuration"
    id: rtd-audit
    uses: lfreleng-actions/rtd-config-audit-action@main

  - name: "Set up the documentation interpreter"
    uses: actions/setup-python@v6
    with:
      python-version: ${{ steps.rtd-audit.outputs.docs_python }}
```

<!-- markdownlint-enable MD046 -->

Supplying a project policy:

<!-- markdownlint-disable MD046 -->

```yaml
steps:
  - name: "Audit ReadTheDocs configuration"
    uses: lfreleng-actions/rtd-config-audit-action@main
    with:
      build_os: "ubuntu-24.04"
      required_files: |
        docs/index.rst
        docs/conf.py
        docs/requirements-docs.txt
      forbidden_files: "docs/conf.yaml"
      eol_behaviour: "fail"
```

<!-- markdownlint-enable MD046 -->

## Inputs

<!-- markdownlint-disable MD013 -->

| Input                   | Required | Default  | Description                                                             |
| ----------------------- | -------- | -------- | ----------------------------------------------------------------------- |
| `path_prefix`           | False    | `.`      | Directory location containing project code                              |
| `config_file`           | False    |          | Path to the config; empty searches `.readthedocs.yaml` then `.yml`      |
| `tox_file`              | False    |          | Path to the tox file; empty searches `docs/tox.ini` then `tox.ini`      |
| `required_files`        | False    |          | Files the project must ship; empty disables the check                   |
| `forbidden_files`       | False    |          | Files the project must not ship; empty disables the check               |
| `build_os`              | False    |          | Expected `build.os`; empty accepts whatever the project declares        |
| `python_version`        | False    |          | Expected `build.tools.python`; empty accepts any supported version      |
| `default_python`        | False    | `3.13`   | Version to assume when the project declares none                        |
| `eol_behaviour`         | False    | `warn`   | Treatment of an end-of-life Python version: `warn`, `fail` or `ignore`  |
| `linkcheck_policy`      | False    | `warn`   | Treatment of a linkcheck environment setting `-W`                       |
| `require_sphinx_strict` | False    | `false`  | Expect `-W` on documentation builds                                     |
| `fail_on_warning`       | False    | `false`  | Fail the action when the audit reports warnings                         |
| `offline_mode`          | False    | `false`  | Skip the network lookup of supported Python versions                    |
| `summary`               | False    | `true`   | Write a report to the workflow step summary                             |

<!-- markdownlint-enable MD013 -->

Both `required_files` and `forbidden_files` accept newline or comma
separated entries.

`config_file` and `tox_file` name a single file each, overriding the
search. A relative value resolves against `path_prefix` rather than the
working directory, so `docs/tox.ini` means that file inside the project
under audit. An absolute value stands on its own.

## Outputs

<!-- markdownlint-disable MD013 -->

| Output            | Description                                                      |
| ----------------- | ---------------------------------------------------------------- |
| `passed`          | Whether the audit completed without a failing finding            |
| `config_found`    | Whether the action located a ReadTheDocs config                  |
| `config_path`     | Path of the config inspected; empty when it found none           |
| `tox_path`        | Path of the tox file inspected; empty when it found none         |
| `tox_dir`         | Directory holding the tox file; empty when it found none         |
| `docs_python`     | Python version the documentation build should use                |
| `tox_python`      | Version pinned by the tox docs environment                       |
| `rtd_python`      | Version declared by `build.tools.python`                         |
| `python_mismatch` | Whether the tox and ReadTheDocs versions diverge                 |
| `python_eol`      | Whether the documentation Python version has reached end of life |
| `build_os`        | The `build.os` value the project declares                        |
| `runner`          | GitHub-hosted runner label matching `build.os`; may be empty     |
| `runner_os`       | OS of the runner the audit ran on, as `ubuntu-<VERSION_ID>`      |
| `apt_packages`    | Space-separated `build.apt_packages`, in declared order          |
| `build_jobs`      | Space-separated `build.jobs` step names, in declared order       |
| `build_commands`  | Whether the configuration declares `build.commands`              |
| `errors`          | Count of findings at error severity                              |
| `warnings`        | Count of findings at warning severity                            |
| `findings_json`   | Complete audit report as a JSON string                           |

<!-- markdownlint-enable MD013 -->

## Link checking and `-W`

Sphinx treats `-W` as "turn warnings into errors". That setting suits a
documentation build, where a broken cross-reference marks a genuine
fault. A link check gains nothing from it.

External sites increasingly refuse automated requests, classing them as
unwanted crawler traffic. A link check that fails the build on an
unreachable URL reports another site's bot policy as a fault in the
change under review, and the author can do nothing about it.

The action reports `-W` on a linkcheck builder as a warning by default.
Set `linkcheck_policy: fail` to block such a configuration, or `ignore`
to say nothing. The matching flag for documentation builds,
`require_sphinx_strict`, stays off by default and applies to builders
other than linkcheck.

## Python version resolution

The action reads two sources and reconciles them:

1. `basepython` in the `[testenv:docs]` section of the tox file, falling
   back to `[testenv]`.
2. `build.tools.python` in the ReadTheDocs configuration.

`docs_python` reports whichever tox pins, because tox drives the
verification job. When the two disagree the action emits a
`python-mismatch` warning: a verification job running a different
interpreter from the published build tests something other than what
readers receive.

End-of-life data comes from
[supported-versions-action][py-versions], so a single source holds
the release calendar for the whole organisation.

## Runner parity

A documentation build often runs twice: on a GitHub runner through tox,
and on Read the Docs. When the two environments differ, one can fail
while the other passes. The action reports what a caller needs to
match the Read the Docs build:

- `runner` names the GitHub-hosted runner label matching `build.os`
  (`ubuntu-22.04`, `ubuntu-24.04` or `ubuntu-26.04`). It stays empty for
  `ubuntu-lts-latest`, which Read the Docs moves on its own schedule,
  and for any release Read the Docs does not accept.
- `runner_os` names the OS the audit itself ran on, read from
  `/etc/os-release`. When it differs from `runner`, the action warns.
- `apt_packages`, `build_jobs` and `build_commands` report the extra
  steps Read the Docs runs that a tox build does not. The action drops
  any package name that breaks the Debian naming rules, so a caller can
  pass the list to `apt-get`.

The step summary sets the two builds side by side in a **Runner
parity** table.

## Findings

<!-- markdownlint-disable MD013 -->

| Code                     | Severity | Meaning                                                    |
| ------------------------ | -------- | ---------------------------------------------------------- |
| `path-missing`           | Error    | The `path_prefix` directory does not exist                 |
| `config-missing`         | Error    | No ReadTheDocs configuration found                         |
| `config-unreadable`      | Error    | The configuration exists but resists reading               |
| `config-unparsable`      | Error    | The configuration is not valid YAML                        |
| `config-empty`           | Error    | The configuration file holds nothing                       |
| `config-not-mapping`     | Error    | The top level is not a mapping                             |
| `version-missing`        | Error    | The configuration omits `version`                          |
| `version-unsupported`    | Error    | The configuration declares a version other than 2          |
| `build-os-missing`       | Error    | The configuration omits `build.os`                         |
| `python-missing`         | Error    | The configuration omits `build.tools.python`               |
| `build-os-unsupported`   | Error    | `build.os` is empty or names a release ReadTheDocs rejects |
| `apt-package-invalid`    | Error    | `build.apt_packages` holds an invalid package name         |
| `required-file-missing`  | Error    | A file named by policy is absent                           |
| `forbidden-file-present` | Error    | A file named by policy still exists                        |
| `retired-key`            | Warning  | The configuration uses a key ReadTheDocs ignores           |
| `build-os-mismatch`      | Warning  | `build.os` differs from the configured policy              |
| `build-os-floating`      | Warning  | `build.os` is `ubuntu-lts-latest`; pin a release instead   |
| `runner-os-mismatch`     | Warning  | This runner's OS differs from `build.os`                   |
| `parity-build-jobs`      | Warning  | ReadTheDocs runs `build.jobs` steps tox does not           |
| `parity-build-commands`  | Warning  | `build.commands` replaces the whole ReadTheDocs build      |
| `python-policy-mismatch` | Warning  | `build.tools.python` differs from the configured policy    |
| `python-mismatch`        | Warning  | The tox and ReadTheDocs Python versions diverge            |
| `python-eol`             | Warning  | The documentation Python version has reached end of life   |
| `linkcheck-strict`       | Warning  | A linkcheck environment sets `-W`                          |
| `sphinx-not-strict`      | Warning  | A documentation build omits `-W` while policy expects it   |
| `sphinx-absent`          | Warning  | The tox file runs no `sphinx-build` command                |
| `tox-unparsable`         | Warning  | The tox file does not parse                                |
| `tox-absent`             | Notice   | No tox file found; the action skipped the tox checks       |
| `parity-apt-packages`    | Notice   | ReadTheDocs installs APT packages a GitHub build must add  |

<!-- markdownlint-enable MD013 -->

Errors fail the action. Warnings fail it when `fail_on_warning` is
`true`. Every finding also appears as a workflow annotation.

## Runtime dependencies

The action runs its Python helpers on an interpreter it sets up itself
with `actions/setup-python` (Python 3.13, `update-environment: false`),
never on whichever `python3` the caller's `PATH` finds first. It starts
that interpreter with `-I`, so the caller's environment variables,
working directory and user site cannot change which modules it imports.
With `update-environment` off, the step leaves the caller's `PATH` and
environment unchanged.

The audit needs PyYAML. When that interpreter lacks it, the action
installs the version pinned in [`requirements.txt`](requirements.txt)
into it with `pip install --require-hashes`, so every run gets the
version the unit tests cover, verified against its published hashes.
It runs pip with `--isolated` and a null `PIP_CONFIG_FILE`, so the
caller's `PIP_*` variables and `pip.conf` files, such as `PIP_USER` or
an install `target`, cannot place PyYAML where the audit cannot import
it. That also ignores any index or mirror the caller configures, so the
install needs access to PyPI; the setup needs a Python 3.13 in the
runner's tool cache or access to download one.

## Testing

The audit runs as a standalone script, so the suite needs no runner:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.txt
.venv/bin/python -m unittest discover -s tests -p "test_*.py"
```

Fixture projects under `tests/fixtures/` cover a compliant project, a
configuration using retired keys, a Python version mismatch, a strict
linkcheck environment, unparsable YAML and a project with no config.

`tests/test_action_deps.py` reads the install step from `action.yaml`
and checks that it installs PyYAML from a hash-pinned file, never by
bare package name. `tests/test_action_python.py` checks that every
step runs that interpreter with `-I` and never a `python3` from `PATH`,
and runs the install step against a fresh virtual environment to show
that `PIP_USER` or a `PIP_CONFIG_FILE` cannot move PyYAML out of reach.

### Fuzzing

Three [Atheris](https://github.com/google/atheris) harnesses under
`fuzz/` feed generated input to the code that reads text from the
repository under audit:

- `fuzz/fuzz_parity.py`: the runner parity checks, including which
  `build.apt_packages` names may reach `apt-get` and a `build.jobs`
  mapping that refers to itself.
- `fuzz/fuzz_versions.py`: Python version tokens and comma or newline
  separated lists.
- `fuzz/fuzz_reports.py`: the workflow annotations and the Markdown
  step summary written from a report.

An organisation job runs them daily, so this repository carries no
fuzz workflow and does not depend on Atheris. To run one by hand from
the repository root, in the virtual environment above:

```bash
.venv/bin/python -m pip install atheris
.venv/bin/python fuzz/fuzz_parity.py -max_total_time=60
.venv/bin/python fuzz/fuzz_parity.py -runs=0
```

With no input file named, a harness fuzzes from its own seeds; the
last command loads them and stops. Naming a file, such as a `crash-*`
input libFuzzer saved, runs that one input and exits.
`tests/test_fuzz.py` replays every seed without Atheris and checks
that each oracle rejects a wrong result.

[py-versions]: https://github.com/lfreleng-actions/supported-versions-action
