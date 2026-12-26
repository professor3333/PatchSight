# Security policy

## Reporting a vulnerability

Please report security problems **privately**, through GitHub's private vulnerability
reporting: open the [Security tab](https://github.com/professor3333/PatchSight/security) and
choose **Report a vulnerability**. Please do not open a public issue for a security problem.

Include what you found, how to reproduce it, and which version you used
(`patchsight --version`, and `patchsight db info` for the database).

## Supported versions

| Component | Supported |
|---|---|
| CLI | the latest release on [PyPI](https://pypi.org/project/patchsight/) |
| GitHub Action | the latest `v*` tag |
| Symbol database | the release the pointer currently names (`patchsight db info`) |
| Explorer | the site as deployed from `main` |

## What is in scope

- **The CLI:** `patchsight scan`, `explain`, `report` and `db update`, including how a
  downloaded database is verified (HTTPS only, SHA-256 checked, schema checked, then swapped
  in), and anything that makes a scan send more than package names and versions, or makes
  `report`'s draft issue carry anything but database content.
- **`patchsight vex`:** an OpenVEX statement is a claim others rely on, so a way to make
  `vex` write a statement nobody approved, or a `not_affected` statement for an alert the
  scan says is CALLED, is a security problem.
- **The GitHub Action:** its use of the token it is given, and its pull-request comment and
  job summary. Advisory titles in them are written by whoever wrote the advisory; a way to
  make one act as markup or a link is in scope.
- **The explorer:** the site inserts every value from the database as text, under a policy
  that loads nothing from other hosts. A way to run script in it, or to make it load
  anything from elsewhere, is in scope.
- **Untrusted text in the offline pipeline:** advisory text, commit messages, code comments and
  diffs can contain instructions aimed at the model. A way to make the pipeline mark a used,
  vulnerable symbol as safe is a security problem. The [threat model](docs/threat-model.md)
  describes the known paths and their defences.
- **The published database and its pointer:** anything that could make users download a
  database other than the one the pointer names.

## What is not a security problem

**Wrong or missing symbol data for an advisory** is a data-quality issue: please use the
[wrong symbol data](https://github.com/professor3333/PatchSight/issues/new?template=wrong_symbols.yml)
issue form. By design, low-confidence data can raise an alert but never hide one, and every
alert is always shown.

## Verifying what you download

- **The CLI on PyPI.** Every release since 0.1.0 was uploaded by
  [`release.yml`](.github/workflows/release.yml) through Trusted Publishing, and PyPI keeps
  a Sigstore-signed provenance statement for each file, naming this repository and that
  workflow. To check a file:

  ```bash
  uvx pypi-attestations verify pypi --repository https://github.com/professor3333/PatchSight \
    pypi:patchsight-0.13.0-py3-none-any.whl
  ```

- **The files on a CLI release on GitHub**, from 0.14.0 on, come with a
  build provenance attestation: the workflow, the tagged commit and each file's SHA-256,
  signed through Sigstore. The wheel and sdist are the same bytes as on PyPI, so this checks a
  file from either place:

  ```bash
  gh attestation verify patchsight-<version>-py3-none-any.whl --repo professor3333/PatchSight
  ```

  The release's `.sigstore.json` file is the same attestation, for checking with `--bundle`
  without GitHub's API. Use a current `gh`: 2.49 cannot read these bundles and stops with
  "unsupported tlog public key type", while 2.108 verifies them.

- **A database release built by the nightly** comes with the same kind of attestation, naming
  [`nightly.yml`](.github/workflows/nightly.yml) and the commit it ran:

  ```bash
  gh attestation verify patchsight-db-<version>.sqlite.gz --repo professor3333/PatchSight
  ```

  A release published by hand (the merge of a backfill or a promotion, which runs on the
  maintainer's machine) has none. The CLI doesn't need one: it checks every download against
  the SHA-256 in the pointer.

## Design safeguards

- The scan runs locally and sends only package names and versions to OSV. No user code leaves
  the machine, and no model runs at scan time.
- Model answers are restricted to numbered candidates and checked by code; anything uncertain
  falls back to every changed function.
- Database releases are immutable, verified by SHA-256, and published only after a release gate.
