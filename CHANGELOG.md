# Changelog

What changed for people who use the `patchsight` CLI and the GitHub Action, release by release. The symbol database is released separately, most nights, and the pipeline that builds it is covered by the [experiments log](docs/experiments.md) and the [decision records](docs/adr/README.md); this file mentions a database change only where it changes what a scan reports. Each GitHub release lists every pull request it contains.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [semantic versioning](https://semver.org/) as it applies before 1.0: a minor version may change what a scan reports.

## [Unreleased]

## [0.15.0] - 2026-12-26

### Added

- `scan` and `vex` read `pylock.toml`, the standard lockfile of [PEP 751](https://peps.python.org/pep-0751/) that `pip lock` and `uv export` write. It is found after `requirements.txt`, `uv.lock` and `poetry.lock`; a named `pylock.<name>.toml` is read when passed with `--lockfile`. Packages from an index keep their version, a package locked once per environment is checked at each version, and VCS, directory and archive sources are listed as unpinned with the reason. A file with a `lock-version` other than 1.x is refused, as PEP 751 requires.
- `scan` and `vex` read `pdm.lock`, found after `pylock.toml`. Releases keep their version; git and other VCS, local path and URL sources are listed as unpinned, though PDM records a version for them. A package with extras, which PDM writes a second time, is checked once, and the report's header counts each release checked once, however often a lockfile lists it.
- `scan` and `vex` read `Pipfile.lock` (pipenv), found last: the packages of `default` and then `develop`, each at the line of its key. An exact `==` release keeps its version; git and other VCS, `path` and `file` sources are listed as unpinned with the reason.
- The pre-commit hook also runs when a `pylock.toml`, `pdm.lock` or `Pipfile.lock` changes.

### Fixed

- In a `poetry.lock` or `uv.lock`, a package summary containing a Unicode line separator (U+2028, U+2029 or U+0085) moved the reported line of every later package down by one. The versions read were never affected.

## [0.14.0] - 2026-12-26

### Added

- A [pre-commit](https://pre-commit.com) hook, `id: patchsight`: it scans when a commit changes a lockfile or a Python file and stops the commit on a CALLED alert ([how](README.md#before-each-commit-the-pre-commit-hook)).
- `scan --update-db` downloads a newer database first, as `db update` does, so a CI job or a hook needs one command. If the update fails, the scan goes on with the database already downloaded and says so.
- The Action runs on macOS and Windows runners as well as Linux, and is tested on all three.
- The files on each GitHub release come with signed build provenance: `gh attestation verify <file> --repo professor3333/PatchSight` checks that this repository's release workflow built them from the tagged commit ([how to verify](SECURITY.md#verifying-what-you-download)).

### Changed

- The verdict step judges each distinct name once instead of once per alert, so projects with many alerts are scanned sooner. The panel's 3,815 alerts get the same verdicts as before.
- Every push runs the tests on Python 3.12, 3.13 and 3.14, on Linux, macOS and Windows, and the package lists Python 3.13 and 3.14 as supported.

### Fixed

- On Windows, `scan --format sarif` wrote code locations with backslashes when the scanned directory was below the current one (`services\api`), which GitHub code scanning cannot place, and crashed when it was on another drive. Locations now use `/`, and are `file:` URIs when there is no relative path.
- On Windows, `db update` crashed with a `PermissionError` when a download was not a usable database, instead of saying what was wrong with it.
- `db update` tries again when the server is busy (a 5xx or 429 answer) or a connection drops, four times in all, instead of failing at once with a traceback. A download that still fails is one error line, with exit status 2.
- On Windows, output redirected to a file or a pipe was encoded as cp1252, so `--format markdown` failed part-way at its first "→" with exit status 1, and lines ended in CRLF. Redirected output is now UTF-8 with LF line ends on every system.

## [0.13.0] - 2026-12-21

### Added

- Each alert says what the vulnerability is: its title, how severe its advisories rate it, and the lowest version above the pin that its advisories name as fixed and none lists as affected, in every output format ([ADR 0025](docs/adr/0025-advisory-facts-in-the-database.md)).
- An **Upgrades** section suggests one version for each package that has a fix: of the fixed versions the package's advisories name, the lowest that clears at least one alert and leaves the fewest known vulnerabilities.
- `explain` shows the same facts.

### Changed

- Within a verdict, more severe alerts come first; one with no severity ranks above MODERATE, as it may be worse. Severity never changes a verdict.

### Fixed

- A shortened Markdown comment lists nothing after the first alert it leaves out, so the alerts it shows are always the most urgent.
- Equal versions such as `26.2` and `26.2.0` are named the same way in every run.

## [0.12.0] - 2026-12-13

### Added

- Manual overrides: a reviewed correction to a record wins over the model's answer in every later release, and `explain` shows its reason ([ADR 0021](docs/adr/0021-manual-overrides.md)).

### Changed

- UNKNOWN ranks second in every report, after CALLED and before the verdicts that say "not called", because it is not evidence of safety ([ADR 0022](docs/adr/0022-unknown-ranks-second.md)).
- Every release now runs an end-to-end scan of a project calling `yaml.full_load` on PyYAML 5.3.1 before it publishes.

## [0.11.1] - 2026-12-07

### Fixed

- `vex` refuses a second statement about an alert another statement already covers. It used to write a document that the OpenVEX schema rejects; SARIF and OpenVEX output are now validated against their published schemas in CI.

## [0.11.0] - 2026-12-06

### Added

- `patchsight vex . --approvals patchsight-vex.toml` writes OpenVEX 0.2.0 for the statements a person approved. It refuses `not_affected` for an alert the scan says is CALLED, and writes nothing if any statement is refused ([ADR 0019](docs/adr/0019-openvex-only-for-approved-statements.md)).

## [0.10.0] - 2026-12-05

### Added

- A static call path can mark an alert CALLED: the database stores, for each record, the functions in the affected release that reach the vulnerable code, and a reference to one of them counts. The report shows the path ([ADR 0017](docs/adr/0017-stored-callers-mark-an-alert-called.md)). On the 20-project panel, the same database gives 460 CALLED alerts with its stored callers and 170 without them.
- `explain` lists a record's callers.
- The GitHub Action keeps the symbol database between runs.

### Changed

- A name a package defines in some other way is not treated as a re-export of a vulnerable symbol ([ADR 0018](docs/adr/0018-a-name-the-package-defines-is-not-a-re-export.md)), and a type hint or type test starts no call path.

### Fixed

- Evidence lines in `uv.lock`, `poetry.lock` and launch files were shifted when a package header carried a comment or the file held unusual line breaks.

## [0.9.0] - 2026-11-24

### Changed

- A dunder name alone, such as `__init__`, no longer counts as a re-export of a vulnerable symbol ([ADR 0015](docs/adr/0015-a-dunder-name-alone-is-not-a-re-export.md)).

### Fixed

Found by property tests of the scan path:

- `requirements.txt` lines with a tab before a comment or `--hash`, `-r<TAB>file`, `-rfile` and `-e./path` were misread, so their pins went unchecked.
- Very deeply nested code (a 500-branch `elif`) crashed the whole scan; it is now scanned.
- `getattr(package.module, ...)` was not seen as dynamic use.

## [0.8.0] - 2026-11-21

### Added

- `scan --format markdown`: every alert, for a pull-request comment or a job summary, shortened to fit by leaving out the least urgent rows.
- The GitHub Action can post that report as one pull-request comment and keep it updated (`comment: true`).

## [0.7.0] - 2026-11-20

### Changed

- A package the project runs as a command, in a Dockerfile, Procfile, compose file, script, Makefile or CI workflow, is UNKNOWN, never "not imported" ([ADR 0012](docs/adr/0012-packages-run-as-commands.md)).

## [0.6.0] - 2026-11-20

### Added

- `patchsight report <id>` drafts a GitHub issue saying a record's symbols look wrong, with the `explain` output filled in. Nothing is sent.
- An alert without symbol data says why: no fix commit on GitHub, a malicious package, a fix with no Python change, and so on.

## [0.5.0] - 2026-11-18

### Changed

- Large projects are scanned faster: references are indexed by import root, the import walk visits statements only, and the OSV query runs while the code is scanned.

### Fixed

Found by the new reachability fixtures, so that none of them is falsely suppressed:

- An imported name that is only re-exported counts as a reference.
- A vulnerable name reached through an untyped object or a first-party module, or named in a template tag, gives UNKNOWN instead of a "not called" verdict.
- A package with no known import name is never "not imported".

## [0.4.0] - 2026-11-18

### Added

- `scan --format sarif`: SARIF 2.1.0 for GitHub code scanning.
- A composite GitHub Action that runs the scan, uploads SARIF and can fail the job on a verdict.

### Changed

- Every published record is low confidence until a confidence rule meets its target on unseen data, so no scan says "imported, not called" yet ([ADR 0008](docs/adr/0008-withhold-high-confidence.md)).
- The symbol database is licensed CC BY 4.0.

## [0.3.0] - 2026-11-17

### Added

- `db update` follows the nightly database: it reads the release pointer from the `db-pointer` branch, with `main` as a fallback.

## [0.2.0] - 2026-11-17

### Added

- `patchsight explain <id>`: a record's symbols, the diff hunks each came from, the model's rationale, the confidence tier and the model and prompt versions. Any alias works.
- `uv.lock` and `poetry.lock` are read as well as `requirements.txt`; `scan --lockfile` picks one.

## [0.1.0] - 2026-11-16

### Added

- `patchsight scan`: reads `requirements.txt`, asks OSV which pinned versions are vulnerable, joins the symbol database and scans the code with Python's `ast`. Each alert gets a verdict (CALLED, IMPORTED_NOT_CALLED, NOT_IMPORTED or UNKNOWN) with file-and-line evidence, as text or JSON.
- `--fail-on <verdict>` for CI gates.
- `patchsight db update` downloads the current symbol database over HTTPS, checks its SHA-256 and schema, and swaps it in; `db info` says which database a scan uses.

[Unreleased]: https://github.com/professor3333/PatchSight/compare/v0.15.0...HEAD
[0.15.0]: https://github.com/professor3333/PatchSight/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/professor3333/PatchSight/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/professor3333/PatchSight/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/professor3333/PatchSight/compare/v0.11.1...v0.12.0
[0.11.1]: https://github.com/professor3333/PatchSight/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/professor3333/PatchSight/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/professor3333/PatchSight/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/professor3333/PatchSight/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/professor3333/PatchSight/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/professor3333/PatchSight/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/professor3333/PatchSight/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/professor3333/PatchSight/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/professor3333/PatchSight/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/professor3333/PatchSight/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/professor3333/PatchSight/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/professor3333/PatchSight/releases/tag/v0.1.0
