# Contributing to PatchSight

Thanks for helping. Bug reports, wrong symbol data and pull requests are all welcome.

## Reporting problems

- **A bug in the CLI or pipeline:** use the
  [bug report form](https://github.com/professor3333/PatchSight/issues/new?template=bug_report.yml).
- **Wrong or missing symbols for an advisory:** use the
  [wrong symbol data form](https://github.com/professor3333/PatchSight/issues/new?template=wrong_symbols.yml).
  Paste the output of `patchsight explain <advisory-id>` (or run `patchsight report
  <advisory-id>`, which drafts the issue for you). A confirmed correction becomes a reviewed
  file in [`overrides/`](overrides/README.md), which every later release applies over the
  model's answer, and a candidate for the gold set.
- **A security problem:** report it privately, as described in [SECURITY.md](SECURITY.md).

## Development setup

```bash
uv sync --all-extras    # the offline pipeline needs the 'pipeline' extra
make check              # ruff, mypy (strict) and the offline tests: no network, no keys
make ci                 # everything the ci check runs, but the Docker build
make reproduce          # rebuild the benchmark tables from committed files
```

Tests never call a model or a live API. Mark a test that needs the network or a model
`@pytest.mark.live`, and a long-running one `@pytest.mark.slow`.

SARIF and OpenVEX output is checked against the published schemas, which are pinned in
`manifests/output-schemas.json` but not committed. Those tests skip until you fetch the
schemas once with `uv run python -I scripts/fetch_schemas.py`; CI and `make ci` always fetch
them, and fail rather than skip.

`make figures` redraws the README's results chart, the social preview and the evaluation
page's scorecard from the committed reports; tests fail when one of them is stale.

## Design rules a change must keep

The full list is in [docs/proposal.md](docs/proposal.md); the ones changes most often touch:

- **No model at scan time.** Code under `src/patchsight/scan/` and the CLI must never import the
  offline pipeline or an LLM client. `tests/test_import_boundary.py` enforces this.
- **Fail towards noise, never towards silence.** Uncertain data may raise an alert, never lower
  one, and every alert is shown.
- **The model answers with IDs, not names**, and code checks every answer.
- **No third-party source code in the repository.** Store commit SHAs, paths, line ranges and
  names; fetched code lives in ignored caches.
- **Only measured numbers.** A change to a prompt, model, validator or ranker comes with
  evaluation numbers before and after (see [docs/experiments.md](docs/experiments.md)).
  Choices people will question get a short record in [docs/adr/](docs/adr/).
- **Text files are UTF-8 on every system:** pass `encoding="utf-8"` to every `read_text`,
  `write_text` and text-mode `open`, as Windows would otherwise use its own encoding.
  `tests/test_text_encoding.py` checks `src/` and `scripts/`, and the `compat` job in CI runs
  the tests on Linux, macOS and Windows.
- **Workflows pin every action to a full commit SHA**, with its release in a comment, and
  start read-only; a job that needs to write says why on the permission's line.
  `tests/test_workflows.py` checks the workflows and `action.yml`.

## Pull requests

- Keep one change per pull request, with tests.
- `make check` must pass, and `make ci` runs the rest of what the required `ci` check runs.
- Describe what changed and how you verified it.

## Releases

Every change a user of the CLI or the Action would notice gets a line under `[Unreleased]`
in `CHANGELOG.md`, in the pull request that makes it.

A CLI release bumps `version` in `pyproject.toml` and in `CITATION.cff`, whose
`date-released` becomes the tag's date, and renames `[Unreleased]` in `CHANGELOG.md` to the
new version with the same date, adding a fresh `[Unreleased]` above it and the compare links
below. `tests/test_citation.py` and `tests/test_changelog.py` fail when these disagree. The
release workflow turns that changelog section into the release notes, and stops before
publishing when it is missing. The owner pushes the `v*` tag and approves the PyPI
deployment.
