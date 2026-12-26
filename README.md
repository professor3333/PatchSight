<div align="center">

<img src="docs/assets/patchsight-logo.svg" width="104" alt="PatchSight logo">

# PatchSight

**Know which vulnerable dependencies your code actually calls.**

Symbol-level vulnerability triage for Python. An LLM reads each security fix offline;<br>
your scan is a database lookup and static analysis, with no model and no server.

[![ci](https://github.com/professor3333/PatchSight/actions/workflows/ci.yml/badge.svg)](https://github.com/professor3333/PatchSight/actions/workflows/ci.yml)
[![nightly](https://github.com/professor3333/PatchSight/actions/workflows/nightly.yml/badge.svg)](https://github.com/professor3333/PatchSight/actions/workflows/nightly.yml)
[![PyPI](https://img.shields.io/pypi/v/patchsight?color=4338CA&label=pypi)](https://pypi.org/project/patchsight/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![LLM at scan time: none](https://img.shields.io/badge/LLM_at_scan_time-none-2ea44f)](docs/adr/0002-no-llm-at-scan-time.md)
[![Benchmark: reproducible](https://img.shields.io/badge/benchmark-reproducible-8957e5)](#results-at-a-glance)
[![Symbol database](https://img.shields.io/github/v/release/professor3333/PatchSight?filter=db-*&label=symbol%20database&color=4338CA)](https://github.com/professor3333/PatchSight/releases)

[Explorer](https://professor3333.github.io/PatchSight/) · [Quick start](#quick-start) · [Results](#results-at-a-glance) · [How it works](#how-it-works) · [Status](#project-status) · [Docs](docs/README.md)

</div>

---

## Why PatchSight

Dependency scanners flag a package *version* as vulnerable, even when your code never touches the vulnerable function. Teams get dozens of alerts and no way to rank them. Ranking them needs to know **which functions carry each bug**, and for Python that data barely exists:

> [!IMPORTANT]
> Of **7,105** PyPI vulnerabilities in OSV (snapshot of 14 November 2026), only **2** record which functions are affected.
> See the [Week 1 data report](docs/reports/week1-data-gate.md).

PatchSight builds that data, then uses it:

<table>
<tr>
<td width="33%" valign="top">

**Pinpoints the vulnerable code**<br>
An open-weight LLM reads each advisory's fix commit and names the functions that carry the bug. Deterministic checks then validate every answer.

</td>
<td width="33%" valign="top">

**Keeps your code private**<br>
Scans run locally with Python's `ast`. Your code is never sent anywhere; OSV only receives package names and versions.

</td>
<td width="33%" valign="top">

**Measured, not claimed**<br>
Every number below links to a generated report, and `make reproduce` rebuilds the benchmark tables offline, with no API key.

</td>
</tr>
</table>

## Results at a glance

On the Go benchmark of [Dunlap et al. (DIMVA 2024)](https://www.enck.org/pubs/dunlap-dimva24.pdf): 280 vulnerability reports, scored on finding the vulnerable functions.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/results-dark.svg">
  <img src="docs/assets/results-light.svg" width="100%" alt="Bar chart of F1 on the Dunlap Go benchmark: PatchSight 0.680 (95% interval 0.62 to 0.74), Mixtral 8x7B 0.660 as published, ChangedFuncs 0.360 (0.25 to 0.55), keyword match 0.152 (0.11 to 0.20). The table below gives precision, recall and F1.">
</picture>

| System | Precision | Recall | F1 |
|:---|:---:|:---:|:---:|
| Mark every changed function vulnerable (*ChangedFuncs*, reproduced) | 0.225 | 0.893 | 0.360 |
| Mark the changed functions the advisory names (*keyword match*) | 0.531 | 0.088 | 0.152 |
| Best open model in the paper (Mixtral 8x7B) | 0.60 | 0.74 | 0.66 |
| **PatchSight: Qwen3.8-27B, 4-bit, prompt not tuned** | **0.751** | **0.621** | **0.680** |

<sub>The F1 95% interval for PatchSight is 0.62 to 0.74. 220 of the 280 reports form a held-out test split that has never been used for any decision; on it, F1 is 0.681. Reports: [baseline](docs/reports/changedfuncs-baseline.md) · [keyword match](docs/reports/keyword-baseline.md) · [LLM run](docs/reports/extraction-dunlap-all-extract-v1-qwen3.8-27b-q4km.md) · [run provenance](docs/reports/kaggle-run-extract-v1-qwen3.8-27b-q4km.json)</sub>

**On Python the extractor is weaker.** On the 54 gold-set entries with a vulnerable symbol, its F1 is **0.488** (95% interval 0.37 to 0.62), short of the target of staying within 0.10 of Go ([report](docs/reports/python-gold-v1-eval.md)). A language model decided 34 of those 54 labels. On the first round's labels, made blind and without a model, F1 is 0.514. The published records keep every changed function, not only the model's picks, and miss the vulnerable code entirely in 9.3% of entries ([why](docs/evaluation.md#python-gold-set-f1)).

**On Go, precision is three times the naive baseline's.** Recall is lower, so the model alone sometimes misses the vulnerable function. That is why PatchSight never trusts it alone to say "not called" (see [the safety rule](#reading-the-verdicts)).

**On 20 real projects**, each pinned to its lockfile from May 2024 ([panel](benchmarks/panel-v1.toml), [report](docs/reports/panel-db-2026.12.24.md)):

| Metric | Measured | Target |
|:---|:---:|:---:|
| Alerts with symbol data | **76.3%** of 3,853 | 50% or more |
| Scan time, projects with 200+ dependencies (p50 / p95) | **1.50 s / 5.74 s** | under 5 s / under 15 s |
| LLM tokens per scan | **0** | 0 |

<sub>Scan time includes the OSV query, on a 4-CPU GitHub-hosted runner with the database already downloaded ([how it was measured](docs/evaluation.md#scan-time-and-a-busy-machine)). Since every record is low confidence for now, most alerts are UNKNOWN: the report breaks down why.</sub>

**What the model work would cost** at Groq's published on-demand prices (read 2026-11-22): the whole PyPI backfill, 8.6 million input and 1.3 million output tokens, **$12.16**, or $0.0035 a vulnerability. It ran on Kaggle's free GPUs, and a scan calls no model at all ([operations report](docs/reports/operations.md#cost-at-paid-rates)). Among the configurations measured on dev, the 4-bit Qwen has the best F1 and none comes within 2 points of it ([cost against quality](docs/reports/cost-quality-dunlap-dev.md)).

The [evaluation page](docs/evaluation.md) sets every success target from the proposal against what was measured, with the source of each number, and explains every target that is missed.

## Quick start

```bash
pip install patchsight

patchsight db update                  # download the latest symbol database (SHA-256 verified)
patchsight scan .                     # scan the lockfile and the code under .
```

`scan` reads the first lockfile it finds, in this order: `requirements.txt`, `uv.lock`, `poetry.lock`, `pylock.toml` ([PEP 751](https://peps.python.org/pep-0751/)), `pdm.lock` and `Pipfile.lock`. Pass `--lockfile` for another, such as a named `pylock.<name>.toml`. PatchSight needs Python 3.12 or newer. Every push runs its tests on Python 3.12, 3.13 and 3.14, on Linux, macOS and Windows.

<details>
<summary><b>More options</b></summary>

```bash
patchsight scan . --lockfile requirements/prod.txt        # a specific lockfile
patchsight scan . --format json                           # machine-readable output
patchsight scan . --format sarif > patchsight.sarif       # SARIF 2.1.0, for code scanning
patchsight scan . --format markdown > patchsight.md       # every alert, for a PR comment or job summary
patchsight scan . --fail-on called                        # exit 1 if any alert is CALLED (CI gate)
patchsight scan . --update-db                             # update the database first, if there is a newer one
patchsight explain GHSA-87cj-px37-rc3x                    # why these symbols, with evidence
patchsight report GHSA-87cj-px37-rc3x                     # draft an issue if the symbols look wrong
patchsight vex . --approvals patchsight-vex.toml          # OpenVEX for the statements you approved
patchsight db info                                        # which database a scan uses, and its age
```

`--db PATH`, or the `PATCHSIGHT_DB` environment variable, selects a specific database file.

</details>

Example output: the [example project](docs/demo/) scanned with the published database it names. Each CALLED alert shows the static call path from the function the code uses to the vulnerable code.

Each alert also says what the vulnerability is, how severe its advisory rates it and which version fixes it. After the alerts, the report suggests one upgrade for each package that has a fixed version: of the versions its advisories name, the one that clears at least one alert and leaves the fewest known vulnerabilities. Severity orders alerts within a verdict and never changes one. Check an upgrade before you take it, because PatchSight doesn't know whether it breaks your code ([ADR 0025](docs/adr/0025-advisory-facts-in-the-database.md)).

<!-- scan-demo:start -->
<img src="docs/assets/scan-demo.svg" alt="Terminal: patchsight scan of the example project. The text follows in the collapsed section below." width="100%">

<details>
<summary>The same output as text</summary>

```text
Lockfile: requirements.txt (3 pinned, 1 unpinned)   Alerts: 5 (10 advisory IDs)   DB: 2026.12.24 (llm-v1)

CALLED (fix first)  3
  GHSA-8q59-q68h-6hv4 (also PYSEC-2021-142)  pyyaml 5.3.1
    Improper Input Validation in PyYAML
    severity: critical; fixed in 5.4
    your code references yaml.full_load, which reaches a vulnerable symbol (static call path in the source of pyyaml 5.3.1)
    matched: yaml.full_load
    call path: yaml.full_load -> yaml.loader.FullLoader -> yaml.constructor.FullConstructor
    at: app/main.py:9
    symbol data: low confidence
  GHSA-9hjg-9r4m-mvj7 (also PYSEC-2026-1872)  requests 2.31.0
    Requests vulnerable to .netrc credentials leak via malicious URLs
    severity: moderate; fixed in 2.32.4
    your code references requests.get, which reaches a vulnerable symbol (static call path in the source of requests 2.32.3)
    matched: requests.get
    call path: requests.api.get -> requests.api.request -> requests.sessions.Session.request -> requests.sessions.Session.prepare_request -> requests.utils.get_netrc_auth
    at: app/main.py:13
    symbol data: low confidence
  GHSA-9wx4-h78v-vm56 (also PYSEC-2026-1873)  requests 2.31.0
    Requests `Session` object does not verify requests after making first request with verify=False
    severity: moderate; fixed in 2.32.0
    your code references requests.get, which reaches a vulnerable symbol (static call path in the source of requests 2.31.0)
    matched: requests.get
    call path: requests.api.get -> requests.api.request -> requests.sessions.Session -> requests.sessions.Session.__init__ -> requests.adapters.HTTPAdapter
    at: app/main.py:13
    symbol data: low confidence

UNKNOWN (no symbol data, low confidence, or dynamic use)  1
  GHSA-gc5v-m9x4-r6x2 (also PYSEC-2026-2275)  requests 2.31.0
    Requests has Insecure Temp File Reuse in its extract_zipped_paths() utility function
    severity: moderate; fixed in 2.33.0
    symbol data is low confidence, so 'not called' cannot be claimed
    your code uses: requests.get
    at: app/main.py:3
    symbol data: low confidence

IMPORTED, NOT CALLED  0

NOT IMPORTED (transitive only)  1
  GHSA-vqfr-h8mv-ghfj (also PYSEC-2026-348)  h11 0.14.0
    h11 accepts some malformed Chunked-Encoding bodies
    severity: critical; fixed in 0.16.0
    your code never imports h11; transitive use is not analysed
    symbol data: low confidence

UPGRADES (versions the advisories name as fixed)  3
  requests 2.31.0 -> 2.33.0: clears 3 alerts, 2 CALLED
  pyyaml 5.3.1 -> 5.4: clears 1 alert, CALLED
  h11 0.14.0 -> 0.16.0: clears 1 alert

Not checked (no exact pin)  1
  flask: not an exact pin (>=3.0) (requirements.txt:4)

'Not called' covers direct, statically resolvable use in your code only. Transitive use through other dependencies is not analysed, and no alert is hidden.
```

</details>
<!-- scan-demo:end -->

## In CI: the GitHub Action

The action installs PatchSight in its own environment, downloads the database, scans, writes the full report to the job summary and uploads a SARIF report to GitHub code scanning. CALLED alerts appear as errors at the line that references the vulnerable code; the rest appear as warnings or notes on the lockfile. With `comment: "true"`, a pull request also gets the report as one comment, updated on each push.

```yaml
# .github/workflows/patchsight.yml
name: patchsight
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # to upload the SARIF report to code scanning
  pull-requests: write     # only with comment: "true"
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: professor3333/PatchSight@v0.14.0
        with:
          fail-on: called   # fail the job if any alert is CALLED
          comment: "true"   # keep one pull-request comment up to date
```

| Input | Default | What it does |
|:---|:---|:---|
| `path` | `.` | Project directory to scan |
| `lockfile` | the first found | `requirements.txt`, `uv.lock`, `poetry.lock`, `pylock.toml` (or a named `pylock.<name>.toml`), `pdm.lock` or `Pipfile.lock` |
| `fail-on` | `never` | `called`, or `unknown` (unknown or called) |
| `sarif-file` | `patchsight.sarif` | Where to write the report |
| `upload-sarif` | `true` | Upload to code scanning; set `false` to keep the file only |
| `comment` | `false` | On a pull request, post the report as a comment and update it on later pushes. A pull request from a fork gets a read-only token, so there it only warns |
| `github-token` | the job's token | Token for the comment |

Outputs: `sarif-file`, `report-file` (the markdown report), `alerts`, `called` and `unknown`.

The Action is tested on Linux, macOS and Windows runners. Windows needs v0.14.0 or later; earlier releases ran from a Linux or macOS runner only.

The Action keeps the symbol database between runs with `actions/cache`, under a key that changes once a day (UTC), so a repository's workflows download it at most once a day.

## Before each commit: the pre-commit hook

With [pre-commit](https://pre-commit.com), the hook scans the project when a commit changes a lockfile or a Python file, and stops the commit if an alert is CALLED:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/professor3333/PatchSight
    rev: v0.14.0
    hooks:
      - id: patchsight
        # args: [--fail-on, unknown]   # to stop on UNKNOWN alerts too
```

It runs `patchsight scan --update-db --fail-on called`, so it downloads a newer database when there is one, and shows the report only when it stops a commit. Like any scan, it sends package names and versions to OSV and no code. The hook is in releases from v0.14.0, and needs Python 3.12 or newer.

## Reading the verdicts

| | Verdict | Meaning |
|:---:|:---|:---|
| 🔴 | **CALLED** | A reference in your code resolves to a vulnerable function, its class, or an entry point that reaches it, or to one of the package's own functions that calls the vulnerable code: then the alert shows the call path. **Fix these first.** |
| 🟡 | **UNKNOWN** | No symbol data (the alert says why, for example "the fix changes no Python code"), only low-confidence data, or code the scanner can't follow: dynamic imports, a vulnerable method called on an object of unknown type, a template filter, a package whose import name isn't known, or a package your project runs as a command (`exec gunicorn app.wsgi`). |
| 🟢 | **IMPORTED, NOT CALLED** | The package is imported, but no vulnerable symbol is referenced. Given only for high-confidence data, which is [withheld for now](docs/adr/0008-withhold-high-confidence.md). |
| ⚪ | **NOT IMPORTED** | Your code never imports the package directly, and no file that starts processes names it (a Dockerfile, Procfile, start script or CI workflow). It may still be used through other dependencies. |

Reports list alerts in this order, so an alert that may be called comes before one the data says is not ([ADR 0022](docs/adr/0022-unknown-ranks-second.md)).

> [!NOTE]
> **The safety rule: fail towards noise, never towards silence.** A wrong "not called" could hide a real vulnerability, so:
> - every alert is shown;
> - "not called" covers only direct use that can be resolved statically;
> - dynamic code (`getattr` with a computed name, `importlib`, star imports, modules passed as values) gives **unknown**;
> - so does a vulnerable symbol's name used where the scanner can't tell what it belongs to: a method of an untyped object, or a filter in a template;
> - a package whose import name isn't known is never **not imported**;
> - low-confidence data can raise an alert to **called**, but never lower it;
> - a call into the package that reaches the vulnerable code only ever raises an alert, and naming a class in a type hint or an `isinstance` test is not a call;
> - a correction a person reviewed (a [manual override](overrides/README.md)) beats the model's answer, and is low confidence too, so it can raise an alert but never lower it ([ADR 0021](docs/adr/0021-manual-overrides.md)).
>
> PatchSight supports triage. It doesn't judge whether your deployment is vulnerable.

### Writing VEX for alerts you reviewed

`patchsight vex` writes an [OpenVEX](https://openvex.dev) 0.2.0 document, but only for statements a person has reviewed and approved ([ADR 0019](docs/adr/0019-openvex-only-for-approved-statements.md)). The verdicts above never become VEX on their own. You write the statements in a TOML file:

```toml
product = "my-service"            # what the statements are about: your project
author = "Security team"           # who issues the document

[[statement]]
vulnerability = "CVE-2018-18074"   # any ID of the alert: GHSA, PYSEC or CVE
package = "requests"
version = "2.19.0"                 # the pinned version the scan reports
status = "not_affected"            # or affected (with action) or under_investigation
justification = "vulnerable_code_not_in_execute_path"
impact = "We never follow redirects to another host."
approved_by = "A. Reviewer"
approved_on = 2026-12-06
```

```bash
patchsight vex . --approvals patchsight-vex.toml --out patchsight.vex.json
```

- **Every statement is checked against a fresh scan.** It must match an alert by an ID the scan or the database knows, the package and the exact version.
- **A "not affected" claim is refused for an alert the scan marks CALLED.** If you think the symbol data is wrong, `patchsight report` drafts an issue.
- **One statement per alert.** A second statement about an alert already covered, under any of its IDs, is refused: a document gives each vulnerability one status.
- **All or nothing.** Any problem is listed and no document is written (exit 2).
- **Only approved statements are written,** each with who approved it and when, and the verdict and database version it was checked against. `--timestamp` fixes the issue time for a reproducible document.

**Tested on 58 [reachability fixtures](tests/fixtures/reachability/):** small programs for 16 advisories, 36 of which use the vulnerable code, through aliases, re-exports, subclasses, templates and dynamic imports. **No program that uses the vulnerable code is labelled "not called" or "not imported"**, either with correct high-confidence records ([report](docs/reports/reachability-fixtures-labelled.md)) or with the published database ([report](docs/reports/reachability-fixtures-db-2026.12.12.1.md)). The fixtures found the cases that needed fixing: the 0.4.0 scanner gives 7 such false suppressions with correct high-confidence records, and 1 with the published database. 0.5.0 gives none.

## How it works

```mermaid
flowchart LR
  subgraph OFFLINE["Offline pipeline: the only place an LLM runs"]
    A["OSV PyPI advisories"] --> B["Fix commits from GitHub"]
    B --> C["tree-sitter: diff hunks to functions"]
    C --> D["LLM extractor<br/>schema-checked, validated"]
    C --> E["Fallback: every changed function<br/>low confidence"]
    C --> K["Callers: the package's functions that reach them,<br/>from the source of an affected release"]
    D --> F[("Symbol database")]
    E --> F
    K --> F
  end
  subgraph SCAN["patchsight scan: no LLM, no server"]
    G["Lockfile: requirements.txt, uv.lock,<br/>poetry.lock, pylock.toml,<br/>pdm.lock or Pipfile.lock"] --> H["OSV batch query"]
    I["Your code, parsed with ast"] --> J["Verdict per alert<br/>with file:line evidence"]
    H --> J
  end
  F -- "versioned release<br/>+ SHA-256 pointer" --> J
```

1. **Find the fix.** Each PyPI advisory's fix commit is resolved on GitHub and kept only if it sits on the package's own repository, or changes code that an affected release ships ([ADR 0026](docs/adr/0026-a-fix-outside-the-declared-repository.md)). In a random sample, 92 of 100 candidate links were real fixes ([sample check](docs/reports/fix-candidate-sample.md)).
2. **Map the change.** tree-sitter maps every diff hunk to the function it changes, on both sides of the fix.
3. **Ask the model, then check it.** The model sees the advisory and the numbered candidate functions, and answers in a strict JSON schema with candidate IDs only. Code then rejects invented IDs, requires one verdict per candidate, and requires every "vulnerable" verdict to cite a change shown under that function.
4. **Decide confidence.** High confidence would need a second model from another family to agree, on an answer that includes a public symbol; anything else keeps every changed function ([ADR 0004](docs/adr/0004-fall-back-to-the-baseline.md)). That rule missed its safety target on held-out data, so every published record is low confidence for now: it keeps every changed function, with the model's picks marked ([ADR 0008](docs/adr/0008-withhold-high-confidence.md)).
5. **Find the callers.** A static call graph of a release the advisory affects finds the package's own functions that reach each vulnerable one, so a call to `yaml.full_load` counts for a bug in `FullConstructor` ([ADR 0017](docs/adr/0017-stored-callers-mark-an-alert-called.md)). No model is involved.
6. **Scan locally.** Your lockfile is matched against OSV, joined with the database, and checked against your code's syntax tree.

Every stage and table is described in the [architecture doc](docs/architecture.md). The [model card](docs/model_card.md) covers the extractor and its measured accuracy, and the [dataset card](docs/dataset_card.md) covers the database. The [labelling guideline](docs/labelling-guideline.md) says how the Python gold set is labelled.

<details>
<summary><b>Pipeline command reference</b></summary>

The offline pipeline is `python -m patchsight.pipeline <command>`.

| Command | What it does |
|:---|:---|
| **Data** | |
| `snapshot`, `normalise`, `clone-ghsa` | Download the OSV PyPI dump with its SHA-256 pinned and normalise it; sparse-clone GitHub's advisory database at a pinned commit |
| `week1-report`, `fix-sample` | Measure the data: fix-link coverage, existing symbol data, real-fix share |
| `fetch-top-packages` | Pin a most-downloaded list, used only to order quota-limited work, never published |
| **Database** | |
| `build-db`, `update-db`, `import-names`, `callers` | Build the symbol database, rebuild only what changed, read import names from wheels, and store each record's callers |
| `overrides`, `overrides-changed` | Apply the reviewed corrections in `overrides/`, and tell whether they changed since a release |
| `gate-db`, `db-diff`, `package-db`, `release-notes` | Run the release gate, compare two databases (a shadow against production), package a release with its pointer, write its notes |
| `hf-publish`, `site-build` | Publish a release to the Hugging Face dataset, and build the explorer from it |
| **Extraction** | |
| `pypi-extract`, `merge-llm`, `nightly-targets` | LLM extraction for PyPI advisories, merging it into a published database, and choosing what the nightly extracts |
| `export-kaggle-inputs`, `restore-kaggle-inputs`, `import-kaggle-run` | Move the backfill's inputs to Kaggle and its answers back |
| `topup-plan` | List the prompts a configuration change alters, so a top-up run re-asks only those |
| `drift-freeze`, `drift-check`, `drift-known` | Pin prompts for the nightly drift check, re-ask them live, and record answers seen on earlier nights |
| **Go benchmark** | |
| `fetch-dunlap`, `dunlap-split`, `export-dunlap-bundle` | Fetch the Dunlap dataset with its pins, freeze the dev/test split, write the code-free bundle |
| `dunlap-baseline`, `keyword-baseline`, `dunlap-extract` | The baselines (ChangedFuncs, keyword match) and LLM extraction |
| `holdout-freeze`, `holdout-baseline`, `holdout-report` | The Go temporal holdout: freeze it, its baseline, and its declared evaluation |
| `export-replay`, `confidence-report`, `reproduce` | Replay committed model answers offline, compare confidence rules, rebuild the tables |
| `parity-report`, `failure-report`, `cost-quality` | Two runs of one prompt compared, misses by cause, and F1 against tokens with the selection rule |
| `retrieval-freeze`, `retrieval-report` | Which candidates a prompt cut to its token budget keeps, under each ordering and an oracle |
| `robustness-freeze`, `robustness-report` | Scores on the hard cases: many candidates, cut prompts, renamed files, add-only fixes |
| `injection-suite`, `injection-report` | Plant instructions in advisory text and code comments, and score what they change |
| `added-freeze`, `added-picks-report`, `existing-first-report` | Two declared experiments: picks of definitions the fix adds (E19), and existing definitions first when a prompt is cut (E20) |
| **Python and the scanner** | |
| `gold-sample`, `gold-round`, `gold-check`, `gold-agreement`, `gold-eval` | The Python gold set: freeze the sample, start and check each labelling round, measure agreement, score it once |
| `regression-freeze`, `regression-check` | Freeze the PyPI regression set from finished runs, and replay it offline |
| `reachability-report` | Score the reachability fixtures, with labelled records or a published database |
| `panel-report`, `scan-demo` | Scan the 20-project panel (coverage, verdicts, scan time), and the README's example project |
| **Fix-commit locator** | |
| `locator-sample`, `locator-eval`, `locator-agent-eval` | Freeze a masked sample, score the heuristic baselines, run the agent |
| **Reports and checks** | |
| `eval-sets` | Check every frozen evaluation set against its SHA-256 pin |
| `operations-report`, `fetch-nightly` | The operations dashboard, from run traces, usage ledgers, nightly artefacts and a database |
| `scorecard`, `results-chart`, `social-card` | The evaluation page's scorecard, the README's results chart and the social preview, from the committed reports |
</details>

## Project status

- [x] OSV ingestion with pinned snapshots, and alias grouping across GHSA, PYSEC and CVE
- [x] Fix-commit resolution, and tree-sitter hunk-to-function mapping for Python and Go
- [x] LLM extractor: versioned prompt, strict schema, validators, one repair attempt, dead-letter table, response cache
- [x] Benchmark harness that reproduces the published baseline, and `make reproduce` in CI
- [x] `patchsight scan` for `requirements.txt`, `uv.lock`, `poetry.lock`, `pylock.toml`, `pdm.lock` and `Pipfile.lock`, with `patchsight explain`, `db update` and `db info`
- [x] Confidence tiers from two model families, chosen on the dev split ([ADR 0004](docs/adr/0004-fall-back-to-the-baseline.md))
- [x] **Public symbol database:** [releases](https://github.com/professor3333/PatchSight/releases), updated **every night** by the [nightly pipeline](.github/workflows/nightly.yml) after a release gate ([ADR 0006](docs/adr/0006-nightly-pipeline.md)). It ran unattended on 14 consecutive scheduled nights, 2026-11-18 to 2026-12-01, and runs on. 3,806 PyPI vulnerabilities and 3,970 records in `db-2026.12.21`, all low confidence so far
- [x] LLM-extracted records for PyPI: the self-hosted backfill is merged (4 of 4 Kaggle shards, about 38 GPU hours). In [`db-2026.11.21.1`](https://github.com/professor3333/PatchSight/releases/tag/db-2026.11.21.1), 3,447 vulnerabilities (3,605 records) carry model picks with a rationale and cited hunks; the nightly extracts new and changed ones
- [x] Held-out test evaluation of the confidence rule, declared in advance and run once: the safety target is **not met** ([ADR 0004](docs/adr/0004-fall-back-to-the-baseline.md#test-result-2026-11-18))
- [x] Reachability fixtures: 58 programs, 0 false suppressions ([report](docs/reports/reachability-fixtures-labelled.md))
- [x] Prompt-injection suite on cached answers ([report](docs/reports/injection-dunlap-dev-extract-v1-qwen3.8-27b-vs-extract-v1-gpt-oss-120b.md)): an advisory that names a decoy makes both model families agree on it, 8 of 15 times. One more reason high confidence stays withheld
- [x] A panel of 20 real projects: 76.3% of alerts with symbol data, and scan time within target, measured [on a GitHub runner](.github/workflows/panel.yml) ([report](docs/reports/panel-db-2026.12.24.md))
- [x] **Callers:** the package's own functions that reach each vulnerable one, from a static call graph of a release the advisory affects. A call through the package's API, such as `yaml.full_load`, marks an alert CALLED with the call path ([ADR 0017](docs/adr/0017-stored-callers-mark-an-alert-called.md)). On the panel, CALLED rises from 170 to 460 of 3,550 alerts (the same release, `db-2026.12.04.1`, without and with its callers), with still no false suppression on the fixtures ([report](docs/reports/reachability-fixtures-db-2026.12.04.1.md))
- [x] **What fixes it:** each alert shows its advisory's title, severity and lowest fixed version, and the report suggests one upgrade per package. The facts cover all 7,299 vulnerabilities in `db-2026.12.20`, with or without symbol data, and 7,530 of the 8,492 package entries name a fixed version ([ADR 0025](docs/adr/0025-advisory-facts-in-the-database.md))
- [x] Retrieval at the prompt budget: on the 32 benchmark prompts cut to fit, BM25 keeps 42% of the true functions and no ranking keeps 69% ([E9](docs/experiments.md#e9-ordering-candidates-to-fit-the-prompt-budget)). A replacement, keeping the smallest candidates first, was chosen on dev and passed a declared evaluation on the Go holdout ([E10](docs/experiments.md#e10-a-replacement-for-bm25-at-the-prompt-budget-declared-before-measuring)); switched on in a shadow database, its picks were no better, so it is not used ([E12](docs/experiments.md#e12-the-switch-on-batch-before-and-after))
- [x] Regression suite: 50 PyPI vulnerabilities whose recorded answers are replayed through the live code in CI, with the output pinned ([set](benchmarks/pypi-regression-v1/README.md))
- [x] Robustness suite: CI checks how the pipeline handles huge, squashed, add-only and renamed fixes. The extractor is measured on real fixes of each kind, and is weakest on large ones: with 15 or more candidates it misses 10 of 21 reports ([report](docs/reports/robustness-dunlap-v1-extract-v1-qwen3.8-27b-q4km.md))
- [x] Property-based tests for the diff parser, the AST scanner, the lockfile parsers and the verdict rules. Writing them found five bugs, each fixed with a regression test. One silently left a pinned package unchecked when its `requirements.txt` line used a tab; another crashed the scan on deeply nested code ([#143](https://github.com/professor3333/PatchSight/pull/143), [#151](https://github.com/professor3333/PatchSight/pull/151), [#152](https://github.com/professor3333/PatchSight/pull/152))
- [x] Every success target from the proposal, set against what was measured, with each miss explained ([evaluation page](docs/evaluation.md))
- [x] The proposal's definition of done, checked item by item: 13 of 15 conditions met, 1 met with exceptions and 1 not met, because the injection suite finds attacks that work ([page](docs/definition-of-done.md))
- [x] Tracing of every model run, and an operations dashboard: Kaggle sessions, quota against each daily cap, and what the database holds ([report](docs/reports/operations.md))
- [x] **On PyPI:** [`pip install patchsight`](https://pypi.org/project/patchsight/), published from CI with Trusted Publishing and a required approval, and every file has signed provenance ([how to check](SECURITY.md#verifying-what-you-download))
- [x] **SARIF output and a GitHub Action, with a pull-request comment** (`professor3333/PatchSight@v0.14.0`), with a [smoke test](.github/workflows/action-smoke.yml) on every change
- [x] Python gold set: 60 entries, frozen before labelling and scored once, as declared beforehand. The target is **missed** ([result](docs/evaluation.md#python-gold-set-f1)). It is not a human gold standard: a language model helped with the second round and decided the 35 disagreements ([how it was labelled](docs/labelling-guideline.md#how-python-gold-v1-was-labelled))
- [ ] Fix-commit locator agent: built, bounded and evaluated ([ADR 0011](docs/adr/0011-fix-commit-locator-agent.md#result-2026-11-30)): 40.0% exact and 11.5% wrong against targets of 70% and 5%. A second evaluation on a fresh sample ([ADR 0020](docs/adr/0020-locator-agent-v2-declared.md#result-2026-12-01)) found 54.0% and was wrong on 9.0%, counting a commit that makes the linked fix's change. Both missed, so it builds no records
- [x] **Manual overrides:** reviewed corrections in [`overrides/`](overrides/README.md) beat the model's answer wherever a record is read, and a [wrong-symbol report](https://github.com/professor3333/PatchSight/issues/new?template=wrong_symbols.yml) asks for the correction in their terms ([ADR 0021](docs/adr/0021-manual-overrides.md))
- [x] OpenVEX output, written only for statements a person reviewed and approved (`patchsight vex`, [ADR 0019](docs/adr/0019-openvex-only-for-approved-statements.md))
- [x] **[Explorer](https://professor3333.github.io/PatchSight/)** on GitHub Pages: every advisory in the current release, with its symbols, the model's reasons and cited lines, entry points and callers, rebuilt after each nightly

> [!WARNING]
> **The confidence rule doesn't meet its safety target.** In its one declared evaluation on the held-out test split, high-confidence records missed the vulnerable symbol in 8 of 115 reports: 7.0% (95% interval 3.6% to 13.1%), against a target of 2% or less ([report](docs/reports/confidence-dunlap-test-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-gpt-oss-120b.md)). In six of the eight, the fix never touched the labelled symbol, which no agreement between models can detect. So high-confidence records are **withheld from releases** until a rule meets the target on data it wasn't chosen on ([ADR 0008](docs/adr/0008-withhold-high-confidence.md)). On the Go temporal holdout, published after the model's release, the rule then had no high-confidence miss in 36 reports, but 26 of those 36 records left out an exported function the advisory lists ([ADR 0010](docs/adr/0010-go-temporal-holdout.md#result-2026-11-22)), so the tier stays withheld. Until a rule covers those too, the scanner never says **imported, not called**. Work on such a rule is [parked](docs/adr/0008-withhold-high-confidence.md#amendment-2026-12-17-the-tier-is-parked): on the 20-project panel it could change at most 154 of 3,749 alerts.

## How database releases work

- **Every night**, [`nightly.yml`](.github/workflows/nightly.yml) snapshots OSV, rebuilds only the advisories whose extraction inputs changed, and runs a [release gate](src/patchsight/pipeline/gate.py) against the previous release.
- **A passing build** becomes a dated, immutable release (`db-YYYY.MM.DD`), and the pointer `latest.json` on the [`db-pointer`](https://github.com/professor3333/PatchSight/tree/db-pointer) branch moves to it. `patchsight db update` follows that pointer and verifies the download's SHA-256.
- **The same version goes to Hugging Face** as the dataset [`professor3333/patchsight`](https://huggingface.co/datasets/professor3333/patchsight), tagged like its GitHub release, with the records as JSONL (from `db-2026.11.21.1` on).
- **The [explorer](https://professor3333.github.io/PatchSight/)** shows the release `db-pointer` serves: look up any advisory ID or package and see its record, with the model's reasons, the lines it cited and the stored callers. [`site.yml`](.github/workflows/site.yml) rebuilds it on GitHub Pages after every successful night. It loads nothing from other hosts.
- **A failing build** publishes nothing and opens an issue. A deliberately damaged build was blocked in a [recorded rehearsal](docs/reports/gate-rehearsal-2026-11-18.md).
- **Rollback** is one commit: revert the pointer move on `db-pointer`. Releases are never deleted. In a [timed rehearsal](docs/reports/rollback-rehearsal-2026-11-18.md), users' `db update` followed within 5 minutes.

## Development

```bash
uv sync --all-extras    # the offline pipeline needs the 'pipeline' extra
make check              # ruff, mypy (strict) and the offline tests: no network, no keys
make ci                 # everything the ci check runs, but the Docker build
make reproduce          # rebuild the benchmark tables from committed files
```

Tests never call a model or a live API. Design decisions are recorded in [`docs/adr/`](docs/adr/), and the full design is in [`docs/proposal.md`](docs/proposal.md).

An end-to-end smoke check scans a small project pinned to PyYAML 5.3.1 with a one-record database ([`tests/fixtures/smoke/`](tests/fixtures/smoke/)) and expects CVE-2020-14343 to be CALLED through `yaml.full_load`. CI runs it with OSV stubbed. Every CLI release runs it against the built wheel and the real OSV API, and so can you: `uv run python -I scripts/smoke_scan.py`.

The pipeline also comes as a container image, built from the [`Dockerfile`](Dockerfile) with base images pinned by digest and dependencies from `uv.lock`. It holds no data, so mount a working copy:

```bash
docker build -t patchsight-pipeline .
docker run --rm -v "$PWD":/work:ro patchsight-pipeline reproduce --root /work
```

CI builds the image and reproduces the benchmark tables inside it on every push. The nightly workflow runs the same lockfile directly on the runner.

<details>
<summary><b>Project layout</b></summary>

```text
src/patchsight/
├── cli.py              patchsight scan / db (no LLM, no pipeline imports)
├── db.py               the symbol database (stdlib sqlite3)
├── scan/               lockfiles, OSV client, AST scanner, verdicts, reports
├── pipeline/           offline only: ingest, diffs, LLM client, extraction, benchmarks
└── eval/               metrics, confidence tiers, the safety view
benchmarks/dunlap-v1/   candidate metadata and model answers for offline replay (no code)
docs/                   proposal, ADRs, generated reports
```

</details>

## Contributing and security

- **Wrong symbols for an advisory?** Open a [wrong symbol data](https://github.com/professor3333/PatchSight/issues/new?template=wrong_symbols.yml) report with the output of `patchsight explain`.
- **Found a bug?** Use the [bug report](https://github.com/professor3333/PatchSight/issues/new?template=bug_report.yml) form. To contribute code, see [CONTRIBUTING.md](CONTRIBUTING.md). What changed in each release is in the [changelog](CHANGELOG.md).
- **Checking a download?** Each PatchSight file on PyPI has Sigstore-signed provenance naming this repository's release workflow. The release and nightly workflows also sign the files they attach to GitHub releases, from the first releases after 24 December 2026. [SECURITY.md](SECURITY.md#verifying-what-you-download) gives the commands.
- **Security problem?** Report it privately, as described in [SECURITY.md](SECURITY.md). The [threat model](docs/threat-model.md) lists the attacks PatchSight is built to withstand, and which ones aren't covered yet.
- **Citing PatchSight?** [CITATION.cff](CITATION.cff) has the details, and GitHub's *Cite this repository* button turns it into APA or BibTeX. Results on the Go benchmark should also cite its authors, [Dunlap et al. (DIMVA 2024)](https://doi.org/10.1007/978-3-031-64171-8_18).

## Data and licences

| | |
|:---|:---|
| **Code** | Apache License 2.0 ([LICENSE](LICENSE)) |
| **Advisory data** | [OSV.dev](https://osv.dev), the [GitHub Advisory Database](https://github.com/github/advisory-database) and the [PyPA Advisory Database](https://github.com/pypa/advisory-database), all CC BY 4.0. Published databases credit them and state what changed |
| **Symbol database** | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), like the advisory data it derives from. Credit "PatchSight symbol database" with the release, and keep the attribution in its release notes |
| **Benchmark** | Dunlap et al. (Apache-2.0) and the Go vulnerability database (CC BY 4.0) |
| **Third-party code** | Never redistributed. Only commit SHAs, file paths and function names are stored |

## Limitations

- **"Not called" is a static claim.** Python is dynamic, and use through other packages isn't analysed. Templates are read only inside the scanned directory, and only for names in their tags.
- **Patch-based extraction has a ceiling.** A vulnerable function the fix left unchanged can't be found from the patch alone. PyYAML's CVE-2020-14343, whose fix only edits module-level registration calls, is one example.
- **GitHub-hosted fixes only.** Advisories whose fix lives elsewhere get no symbol data, so their alerts stay UNKNOWN.
- **Arguments are not read.** A vulnerability that depends on its arguments, such as `yaml.load` with an unsafe `Loader`, is matched by name, so a safe call such as `yaml.load(text, Loader=yaml.SafeLoader)` is still CALLED ([ADR 0023](docs/adr/0023-argument-dependent-vulnerabilities-match-by-name.md)).
