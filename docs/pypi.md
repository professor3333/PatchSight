# PatchSight

**Know which vulnerable Python dependencies your code actually calls.**

[![PyPI](https://img.shields.io/pypi/v/patchsight?color=4338CA)](https://pypi.org/project/patchsight/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](https://pypi.org/project/patchsight/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/professor3333/PatchSight/blob/main/LICENSE)
[![ci](https://github.com/professor3333/PatchSight/actions/workflows/ci.yml/badge.svg)](https://github.com/professor3333/PatchSight/actions/workflows/ci.yml)

Dependency scanners flag a package *version* as vulnerable. PatchSight checks whether your code references the vulnerable *functions*.

An LLM reads each PyPI security fix offline and records which functions carry the bug. Your scan looks those functions up and checks your code with static analysis: **no LLM, no server, and your code never leaves your machine.** Only package names and versions are sent to [OSV](https://osv.dev).

## Quick start

```bash
pip install patchsight

patchsight db update      # download the latest symbol database (SHA-256 verified)
patchsight scan .         # scan the lockfile and the code under .
```

PatchSight needs Python 3.12 or newer, and is tested on Python 3.12, 3.13 and 3.14 on Linux, macOS and Windows.

| Option | What it does |
|:---|:---|
| `--lockfile PATH` | Scan a specific lockfile: `requirements.txt`, `uv.lock`, `poetry.lock`, `pylock.toml` (or a named `pylock.<name>.toml`), `pdm.lock` or `Pipfile.lock` (default: the first found, in that order) |
| `--format json` | Machine-readable output |
| `--format sarif` | SARIF 2.1.0 for GitHub code scanning and other SARIF readers |
| `--format markdown` | Every alert, for a pull-request comment or a CI job summary |
| `--fail-on called` | Exit 1 if any alert is CALLED: a CI gate (`unknown` also fails on UNKNOWN) |
| `--update-db` | Download the latest database first if there is a newer one, as `db update` does; if that fails, scan with the one already downloaded |
| `--db PATH` | Use a specific database file (or set `PATCHSIGHT_DB`) |
| `patchsight explain ID` | Why the database lists an advisory's symbols: confidence, models, rationale and the changed lines; or why it has none |
| `patchsight report ID` | Draft a GitHub issue saying an advisory's symbols look wrong, filled with the `explain` output. Nothing is sent: you review and submit it |
| `patchsight vex PATH --approvals FILE` | Write OpenVEX 0.2.0 for the statements a person approved in a TOML file, each checked against a fresh scan; a "not affected" claim is refused for a CALLED alert, and any problem means no document ([how](https://github.com/professor3333/PatchSight#writing-vex-for-alerts-you-reviewed)) |
| `patchsight db info` | Show which database a scan uses, and its age |

As a [pre-commit](https://pre-commit.com) hook, it scans when a commit changes a lockfile or a Python file and stops the commit on a CALLED alert ([how](https://github.com/professor3333/PatchSight#before-each-commit-the-pre-commit-hook)).

In GitHub Actions, the [PatchSight action](https://github.com/professor3333/PatchSight#in-ci-the-github-action) scans, uploads the SARIF report to code scanning, writes the full report to the job summary and, with `comment: "true"` (and `pull-requests: write`), keeps one pull-request comment up to date:

```yaml
- uses: professor3333/PatchSight@v0.15.0
  with:
    fail-on: called
    comment: "true"
```

## Verdicts

| | Verdict | Meaning |
|:---:|:---|:---|
| 🔴 | **CALLED** | A reference in your code resolves to a vulnerable function, its class, or an entry point that reaches it, or to one of the package's own functions that calls the vulnerable code: then the alert shows the call path. **Fix these first.** |
| 🟡 | **UNKNOWN** | No symbol data (the alert says why, for example "the fix changes no Python code"), only low-confidence data, or code the scanner can't follow: dynamic imports, a vulnerable method called on an object of unknown type, a template filter, a package whose import name isn't known, or a package your project runs as a command (`exec gunicorn app.wsgi`). |
| 🟢 | **IMPORTED, NOT CALLED** | The package is imported, but no vulnerable symbol is referenced. Given only for high-confidence data, which is [withheld for now](https://github.com/professor3333/PatchSight/blob/main/docs/adr/0008-withhold-high-confidence.md). |
| ⚪ | **NOT IMPORTED** | Your code never imports the package directly, and no file that starts processes names it (a Dockerfile, Procfile, start script or CI workflow). It may still be used through other dependencies. |

Each alert also says what the vulnerability is, how severe its advisory rates it and which version fixes it. After the alerts, the report suggests one upgrade for each package that has a fixed version: of the versions its advisories name, the one that clears at least one alert and leaves the fewest known vulnerabilities. Severity orders alerts within a verdict and never changes one. Check an upgrade before you take it, because PatchSight doesn't know whether it breaks your code ([ADR 0025](https://github.com/professor3333/PatchSight/blob/main/docs/adr/0025-advisory-facts-in-the-database.md)).

Reports list alerts in this order, so an alert that may be called comes before one the data says is not ([ADR 0022](https://github.com/professor3333/PatchSight/blob/main/docs/adr/0022-unknown-ranks-second.md)).

**Fail towards noise, never towards silence.** Every alert is shown. Low-confidence data, a call into the package that reaches the vulnerable code, and a correction a person reviewed ([manual override](https://github.com/professor3333/PatchSight/blob/main/overrides/README.md)) can raise an alert to CALLED but never lower it, and "not called" covers only direct use that can be resolved statically. PatchSight supports triage; it doesn't judge whether your deployment is vulnerable.

## Results

On the Go benchmark of Dunlap et al. (DIMVA 2024), 280 vulnerability reports:

| System | Precision | Recall | F1 |
|:---|:---:|:---:|:---:|
| Every changed function (naive baseline, reproduced) | 0.225 | 0.893 | 0.360 |
| Changed functions the advisory names (keyword match) | 0.531 | 0.088 | 0.152 |
| Best open model in the paper (Mixtral 8x7B) | 0.60 | 0.74 | 0.66 |
| **PatchSight: Qwen3.8-27B, 4-bit** | **0.751** | **0.621** | **0.680** |

The F1 95% interval is 0.62 to 0.74. On Python the model is weaker: F1 0.488 (0.37 to 0.62) on 54 PyPI entries, most of whose labels a language model decided ([result](https://github.com/professor3333/PatchSight/blob/main/docs/evaluation.md#python-gold-set-f1)). The reports and a one-command offline reproduction are [in the repository](https://github.com/professor3333/PatchSight#results-at-a-glance).

On 20 real projects pinned to their May 2024 lockfiles, **76.3% of 3,853 alerts have symbol data**, and a scan of a project with 200 or more dependencies takes **1.50 s at the median and 5.74 s at p95** on a 4-CPU GitHub-hosted runner, OSV query included ([report](https://github.com/professor3333/PatchSight/blob/main/docs/reports/panel-db-2026.12.24.md)). On 58 small programs with a known answer, no program that uses the vulnerable code is labelled "not called" or "not imported" ([fixtures](https://github.com/professor3333/PatchSight/blob/main/docs/reports/reachability-fixtures-labelled.md)).

## Status: early release

- Reads `requirements.txt` (exact `==` pins only), `uv.lock`, `poetry.lock`, `pylock.toml` ([PEP 751](https://peps.python.org/pep-0751/)), `pdm.lock` and `Pipfile.lock`. Packages without a PyPI release version (unpinned requirements, git, URL or local sources) are listed, not guessed.
- The [symbol database](https://github.com/professor3333/PatchSight/releases) is updated every night and covers more than 3,700 PyPI vulnerabilities, all at **low confidence** so far: every function the fix changed, plus the model's picks for most of them. High-confidence records are withheld because the confidence rule missed its safety target, so expect UNKNOWN rather than IMPORTED, NOT CALLED.
- Transitive use and dynamic code (`getattr` with a computed name, `importlib`, star imports) aren't analysed. They give UNKNOWN or NOT IMPORTED, never a false "not called".

## Links

- [Source, design and benchmark reports](https://github.com/professor3333/PatchSight)
- [Symbol database releases](https://github.com/professor3333/PatchSight/releases)
- [Issues](https://github.com/professor3333/PatchSight/issues)

Code: Apache-2.0. Advisory data: [OSV.dev](https://osv.dev), the [GitHub Advisory Database](https://github.com/github/advisory-database) and the [PyPA Advisory Database](https://github.com/pypa/advisory-database), all CC BY 4.0. No third-party source code is redistributed.
