# Smoke fixture: PyYAML 5.3.1 and CVE-2020-14343

A tiny project that calls `yaml.full_load`, pinned to PyYAML 5.3.1, and one record of the
symbol database. `scripts/smoke_scan.py` builds the record into a database, scans the project
with the installed CLI and checks the verdict and `explain`. CI runs it offline with OSV
stubbed (`tests/test_smoke.py`), and the release job runs it against the built wheel with
the real OSV API.

- `smoke.toml`: the lockfile (written out as `requirements.txt` only in a scratch copy) and
  the expected verdict.
- `project/`: the code that is scanned.
- `database.json`: the record for GHSA-8q59-q68h-6hv4 (CVE-2020-14343) and its callers,
  copied from the published database `db-2026.12.11`. It holds names, file paths, a commit
  SHA and a wheel's SHA-256, and no source code.

## Attribution

The record is derived from the GitHub Advisory Database entry
[GHSA-8q59-q68h-6hv4](https://github.com/advisories/GHSA-8q59-q68h-6hv4), as published by
[OSV](https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4), under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changes: the advisory text is
left out; the symbols are the definitions its fix commit names or uses, and the callers were
read from PyYAML 5.3.1's own files.
