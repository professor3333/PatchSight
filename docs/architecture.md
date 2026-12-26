# Architecture

PatchSight has two halves that meet at one artefact:

- an **offline pipeline**, the only place a language model runs;
- a **hot path**, `patchsight scan`, with no model and no server.

The versioned **symbol database** is the only thing that crosses between them. This page describes the system as built. Parts that are designed but not built yet are marked *planned* and link to their issues. The target design is in the [proposal](proposal.md#8-system-architecture).

```mermaid
flowchart TB
    subgraph OFFLINE["Offline pipeline: GitHub Actions nightly, Kaggle backfill"]
        A["OSV PyPI dump<br/>pinned by SHA-256"] --> B["Normalise records<br/>group aliases"]
        B --> C{"Fix commit on the<br/>package's GitHub repo?"}
        C -- no --> Z["No record"]
        C -. "evaluated, below its targets (#56)" .-> D["Fix-commit locator agent<br/>4 read-only tools, 8 steps"]:::planned
        C -- yes --> E["Fetch diffs and files<br/>GitHub REST, cached"]
        E --> F["Path filter<br/>tree-sitter: hunks to definitions"]
        F --> G["Fallback record<br/>every changed definition"]
        F --> H["LLM extractor<br/>BM25 budget, JSON schema,<br/>validators, one repair"]
        H --> I{"Second model family agrees,<br/>public symbol, not truncated?"}
        I -- yes --> HI["High confidence:<br/>agreed symbols"]
        I -- no --> LO["Low confidence:<br/>every changed definition + picks"]
        G --> K[("Symbol database<br/>SQLite, schema 1")]
        HI --> K
        LO --> K
    end
    subgraph RELEASE["Release"]
        K --> Q{"Release gate"}
        Q -- pass --> R["Dated GitHub Release<br/>db-YYYY.MM.DD"]
        R --> P["latest.json<br/>on the db-pointer branch"]
        Q -- fail --> X["GitHub issue"]
    end
    subgraph HOT["Hot path: patchsight scan, no LLM, no server"]
        L["Lockfile<br/>requirements.txt, uv.lock,<br/>poetry.lock, pylock.toml,<br/>pdm.lock, Pipfile.lock"] --> M["OSV querybatch"]
        M --> N["Join with the cached database"]
        N --> O["AST scan of your code"]
        O --> V["Verdict and evidence per alert"]
        V --> T["Terminal, JSON, SARIF or markdown report"]
        T --> S["GitHub Action: code scanning,<br/>job summary, PR comment"]
    end
    P -. "patchsight db update<br/>SHA-256 verified" .-> N
    classDef planned stroke-dasharray: 5 5
```

## Offline pipeline

Each stage is plain Python under `src/patchsight/pipeline/`, run through `python -m patchsight.pipeline <command>`. There is no orchestration framework.

| Stage | What it does | Code |
|---|---|---|
| Snapshot | Downloads OSV's PyPI dump and records its SHA-256 in `manifests/snapshot.json`. | `ingest/snapshot.py` |
| Normalise | Keeps PyPI advisories, drops malicious-package reports and withdrawn records, and groups GHSA, PYSEC and CVE aliases into one vulnerability. | `ingest/osv.py`, `ingest/aliases.py` |
| Classify references | A commit or pull-request URL on the package's own GitHub repository is a candidate fix. The repository comes from PyPI's project URLs. | `ingest/references.py`, `pypi.py` |
| Fetch | Commits, pull-request commits and file contents at the fix and its parent, through a cached HTTP client that waits out rate limits. An offline mode serves only from the cache. | `diffs/github.py`, `diffs/commits.py`, `http.py` |
| Map | Drops tests, docs, changelogs and vendored code by path, then maps every hunk, on both sides, to its innermost function, method or class with tree-sitter. | `diffs/paths.py`, `diffs/hunks.py`, `diffs/mapping.py` |
| Fallback record | Every changed definition, at low confidence. A fix that changes only module-level code (registration calls, a pattern list) lists the definitions those lines name or use instead. Fixes that change more than 500 definitions get no record (`too_broad`). | `build_db.py`, `diffs/mapping.py` |
| Render | Numbers the candidates (`F1`…) and hunks (`H1`…), delimits untrusted text, and ranks candidates with BM25 against the advisory text when they exceed the 4,600-token budget. Truncation is recorded. | `extract/prompt.py`, `prompts/extract_v1.md` |
| Extract | One call per vulnerability through one OpenAI-compatible client, with a strict JSON schema (grammar-constrained on llama.cpp), temperature 0, a fixed seed and a response cache keyed by model, parameters, prompt version and prompt. | `llm/client.py`, `llm/config.py`, `extract/schema.py` |
| Validate | Candidate and hunk IDs must exist, every cited hunk must lie inside its symbol, and every entry point must resolve to a known definition, by its exact name or as the one definition it matches on a dotted boundary. Known definitions are those before the fix plus what its changed modules define in the newest affected release, read from the callers cache; both sides of the fix where no release can be read. On failure, one repair attempt with the errors appended, then the dead-letter table. | `extract/validate.py`, `extract/extractor.py` |
| Tier | High confidence needs both families valid, an untruncated prompt, `subset` agreement and a public symbol. Anything else keeps every changed definition. Releases withhold the high tier, and the work to lift that is parked ([ADR 0008](adr/0008-withhold-high-confidence.md#amendment-2026-12-17-the-tier-is-parked)). No published record has a second opinion. | `eval/confidence.py`, `llm_records.py` |
| Write | One SQLite file, plus a `builds` ledger of input hashes so later runs rebuild only what changed. | `db.py`, `build_db.py`, `update_db.py` |
| Advisory facts | For every vulnerability in the snapshot, with or without a record: a cleaned title, a severity (GitHub's label, else the CVSS v3 band) and the union of its advisories' affected versions. Recomputed each night from the snapshot, with no network call ([ADR 0025](adr/0025-advisory-facts-in-the-database.md)). | `advisory_facts.py`, `facts.py` |
| Overrides | Reviewed corrections from `overrides/`, checked against the database and stored in its `overrides` table. They are applied when a record is read, never written into it ([ADR 0021](adr/0021-manual-overrides.md)). | `pipeline/overrides.py`, `db.py` |
| Callers | For each record, the package's own definitions that reach its symbols through references a reader of the source can resolve (an unknown receiver only to a unique method, `self.m` never to a subclass's override), read from the newest release the advisories call affected: a wheel first, at most 50 MB, fetched from PyPI's file host, checked against its SHA-256 and cached outside git, read in memory and never unpacked. A record with more than 500 callers keeps none. Every database rewrite keeps the callers of a record whose symbols and entry points did not change, so the nightly reads only the release files of its new and changed records, within a time budget. | `callers.py`, `callgraph.py` |

The LLM stages run in two places today:

- **The Kaggle backfill.** Qwen3.8-27B (4-bit) on llama.cpp, two T4 GPUs, one shard of the PyPI vulnerabilities per session. It works offline from a private input bundle (`export-kaggle-inputs`), because the bundle holds third-party code. Its answers come home as a zip and are replayed locally with no model calls (`import-kaggle-run`, `pypi-extract --cache-only`). `merge-llm` then folds them into the published database under a new version.
- **The benchmark.** `dunlap-extract` runs the same extractor on the Dunlap Go benchmark. Replay bundles in `benchmarks/dunlap-v1/` hold the answers and candidate metadata, with no source code, so `reproduce` rebuilds the results table in CI with no network and no key.

The nightly workflow builds fallback records for new and changed advisories and carries every unchanged record forward, including the backfill's model picks. With the `GROQ_API_KEY` secret it also extracts, with Qwen3.8-27B on Groq, the night's changed vulnerabilities and then those still waiting for picks, at most 25 a night, and merges the picks into that night's release before the gate ([ADR 0013](adr/0013-llm-extraction-in-the-nightly.md)). It applies the reviewed overrides, a change in which is published even on a night OSV is quiet ([ADR 0021](adr/0021-manual-overrides.md)), and then reads the callers of the night's new and changed records ([ADR 0017](adr/0017-stored-callers-mark-an-alert-called.md#amendment-2026-11-29-in-the-nightly)). After the release steps it asks the same model 10 pinned prompts again, live, and opens an issue if its decisions changed on 2 or more, counting only decisions it never gave that request on earlier nights ([ADR 0016](adr/0016-live-drift-check.md)); the check never blocks a release.

## The symbol database

One SQLite file, schema version 1. Tables added since the first release are additive, so older CLIs still read newer files.

| Table | One row per | Holds |
|---|---|---|
| `records` | vulnerability and package | confidence, source (`llm`, `fallback`, `override`), import roots (from the package's wheels when they can be read), entry points, fix commits, model, prompt version, input hash, advisory `modified`, truncation flag, extraction time |
| `symbols` | symbol of a record | qualified name, module, name, kind (function, method, class), file path |
| `evidence` | model-picked symbol | the one-sentence rationale and the cited hunks: commit, path and line ranges |
| `extraction` | LLM record | the second-opinion model and why the tier was chosen |
| `aliases` | identifier | the vulnerability it belongs to, for every vulnerability the builder considered, with or without a record, so a scan shows one alert per vulnerability |
| `builds` | vulnerability | its input hash and build status (`built`, `module_level_references`, `no_python_fix`, `other_repository`, `module_level_only`, `no_github_fix`, …). A scan uses the status to say why an alert has no symbol data |
| `advisories` | vulnerability and package | what its advisories say: one title, one severity, the union of their affected version ranges, and the affected versions they list outside those ranges. It covers every vulnerability, with or without a record, and no verdict reads it ([ADR 0025](adr/0025-advisory-facts-in-the-database.md)) |
| `import_names` | package | the top-level import names in its wheels on PyPI, and which wheels were read ([ADR 0009](adr/0009-import-names-from-wheels.md)) |
| `overrides` | vulnerability and package | a reviewed correction: mode (`replace` or `add`), symbols, entry points, import roots, reason, reviewer, review date, issue and the source file's SHA-256. Every reader applies it over the record ([ADR 0021](adr/0021-manual-overrides.md)) |
| `callers_source` | record whose callers were read | the release and file read, its SHA-256, a digest of the record symbols the callers were computed for, and the status (`ok`, or why there are none) |
| `callers` | caller of a record | the next definition on one static call path towards a record symbol, so a scan can show the whole path ([ADR 0017](adr/0017-stored-callers-mark-an-alert-called.md)) |
| `callers_names` | name the package binds to a record's caller, symbol, or a class holding one | what it names: re-exports, module-level aliases and module-level instances' methods, such as `requests.get` for `requests.api.get` |
| `callers_collisions` | definition of the package that shares its package and final name with a record's symbol or entry point | nothing more: the scan does not take it for a re-export of that symbol ([ADR 0018](adr/0018-a-name-the-package-defines-is-not-a-re-export.md)) |
| `meta` | key | database version, schema version, builder, code commit, snapshot SHA-256 |

No third-party source code is stored: only names, paths, line ranges and commit SHAs (rule 13 of the design).

## Hot path

`patchsight scan` does six things, in order:

1. **Parse the lockfile.** `requirements.txt` (with `-r` includes, markers and hashes), `uv.lock`, `poetry.lock`, `pylock.toml` (PEP 751; a named `pylock.<name>.toml` when passed with `--lockfile`), `pdm.lock` and `Pipfile.lock`. Only exact pins give a version; anything else is reported as unpinned (`scan/lockfiles/`).
2. **Ask OSV.** One `querybatch` request to `api.osv.dev` with package names and versions only (`scan/osv_client.py`).
3. **Join with the database.** Through the alias table, so all IDs of one vulnerability become one alert.
4. **Scan your code.** The standard library `ast` module finds imports and references: aliases, from-imports, attribute chains, names passed as arguments, and dynamic use such as `getattr` with a computed name or `importlib` (`scan/ast_scanner.py`). It also records what could reach vulnerable code unseen, each of which withholds "not called": unused from-imports (possible re-exports), attributes of objects it cannot type, and names inside template tags, in Python strings and template files. It also reads the files that start processes (Dockerfiles, Procfiles, scripts, CI workflows): a package named there is never "not imported" or "not called" ([ADR 0012](adr/0012-packages-run-as-commands.md)).
5. **Decide and report.** One verdict per alert with file-and-line evidence (`scan/verdicts.py`). A reference matches a vulnerable symbol when it is the same name, the class or module that contains it, or a name inside it; or, for re-exports, when it has the same package and final name. For a dunder such as `__init__`, the class must match too ([ADR 0015](adr/0015-a-dunder-name-alone-is-not-a-re-export.md)). Where the record's callers are stored, the reference is first rewritten through the names the package binds, and the re-export rule does not apply to a name the package defines as another definition ([ADR 0018](adr/0018-a-name-the-package-defines-is-not-a-re-export.md)). If no reference matches a symbol, one that matches a stored caller of the record gives CALLED too, with the call path as evidence. The reference is first rewritten through the names the package binds, then matched without the re-export rule; callers count only while they were computed for the record's current symbols ([ADR 0017](adr/0017-stored-callers-mark-an-alert-called.md)). A reference that only names a type, in a type hint or as the class an `isinstance` test checks, starts no call path ([amendment](adr/0017-stored-callers-mark-an-alert-called.md#amendment-2026-11-29-a-reference-that-only-names-a-type)). Reports come as text, JSON, SARIF 2.1.0 for code scanning (`scan/report.py`, `scan/sarif.py`), or markdown for a pull-request comment or job summary. Every alert is shown, most urgent first: CALLED, UNKNOWN, IMPORTED, NOT CALLED, then NOT IMPORTED ([ADR 0022](adr/0022-unknown-ranks-second.md)); in SARIF, CALLED is an error, UNKNOWN a warning and the rest notes. The markdown report counts every verdict and, if GitHub's comment limit forces it to leave rows out, leaves out the least urgent ones and says how many. The [Action](../action.yml) uploads the SARIF report, writes the markdown one as the job summary and, with `comment: "true"`, keeps one pull-request comment up to date (`scripts/pr-comment.sh`). The [pre-commit hook](../.pre-commit-hooks.yaml) runs `scan --update-db --fail-on called` when a commit changes a lockfile or a Python file. A low-confidence record can raise an alert to CALLED but never lower it.
6. **Say what fixes it.** Once the verdicts are decided, each alert gets its advisory's title and severity and the lowest version that fixes it, and each package gets one suggested upgrade (`facts.py`, `scan/upgrades.py`). These come from the database's advisory facts, so they need no request, and no verdict reads them. Severity orders the alerts within a verdict ([ADR 0025](adr/0025-advisory-facts-in-the-database.md#in-the-scan)).

The scan makes two kinds of network call: the OSV query, and the database download when the cache is empty or `patchsight db update` is run. The download follows `latest.json` on the `db-pointer` branch (falling back to `main` only if that file is missing), verifies the SHA-256 and schema version, and swaps the file in atomically (`scan/dbcache.py`). The scan warns when the database is more than 7 days old. There is no telemetry.

`patchsight vex` (`vex.py`) runs the same scan, then writes OpenVEX only for the statements a person approved in a TOML file: each must match an alert, a "not affected" claim is refused for a CALLED one, and any problem means no document ([ADR 0019](adr/0019-openvex-only-for-approved-statements.md)).

`tests/test_import_boundary.py` checks that no hot-path module imports the pipeline, `openai` or `tree-sitter`, and the published package doesn't depend on them.

## Releases and operations

| Workflow | Trigger | What it does |
|---|---|---|
| [`ci.yml`](../.github/workflows/ci.yml) | every push and pull request | ruff, mypy, offline pytest, `reproduce` of the benchmark table, `regression-check` of the PyPI regression set, `eval-sets` against their pins, and a build of the pipeline image ([`Dockerfile`](../Dockerfile)) with `reproduce` run inside it. A second job, `compat`, runs the offline tests on Python 3.12 to 3.14 on Linux, macOS and Windows. No secrets |
| [`action-smoke.yml`](../.github/workflows/action-smoke.yml) | a change to the Action, its pull-request comment script or the scanner, or by hand | runs the composite Action from the checkout, on Linux, macOS and Windows runners, on a small project pinned to old releases; it needs OSV and the published database, so it stays out of `ci.yml`. No secrets |
| [`nightly.yml`](../.github/workflows/nightly.yml) | 03:17 UTC daily, or by hand | snapshot, `update-db`, extraction of the night's changed vulnerabilities when the Groq secret is set ([ADR 0013](adr/0013-llm-extraction-in-the-nightly.md)), import names, callers of new and changed records, release gate, dated release with signed build provenance, pointer move by `github-actions[bot]`, the same version on Hugging Face when its secret is set; the live drift check ([ADR 0016](adr/0016-live-drift-check.md)); an issue on failure or drift |
| [`hf-publish.yml`](../.github/workflows/hf-publish.yml) | by hand, with a release tag | one existing release to the Hugging Face dataset; the nightly does the same for each release it publishes |
| [`site.yml`](../.github/workflows/site.yml) | after each successful nightly, a push that changes the page or its builder, or by hand | builds the explorer from the release `db-pointer` serves, deploys it to GitHub Pages, then checks that the live site serves that release. No secrets |
| [`panel.yml`](../.github/workflows/panel.yml) | by hand, with a database release; a pull request that changes the panel tries two small projects | scans the 20 panel projects on a GitHub-hosted runner for coverage, verdicts and scan time; the report is committed by hand from the artifact ([evaluation](evaluation.md)). No secrets |
| [`release.yml`](../.github/workflows/release.yml) | a `v*` tag | full tests, `reproduce`, build, clean-install smoke test, then PyPI through Trusted Publishing after the owner approves, and the GitHub Release |
| [`scorecard.yml`](../.github/workflows/scorecard.yml) | every push to `main`, weekly, and a branch-rule change | OpenSSF Scorecard's supply-chain checks on the repository; findings go to code scanning, and the signed result to the public Scorecard API, which serves a badge. Reads no secret and no cache |

- **Release gate** (`gate-db`): the builds ledger covers every vulnerability with a record; every record has between 1 and 500 symbols; every record is found by its own ID and every alias points at a record; no more than 2% of vulnerabilities (at least 10 allowed) lose their records at once; a high-confidence record whose inputs did not change stays high; and no record is high confidence while ADR 0008 withholds the tier.
- **Releases are immutable.** Rollback is one commit that moves `latest.json` on `db-pointer` back ([ADR 0006](adr/0006-nightly-pipeline.md)). It was rehearsed and timed: users followed within 5 minutes ([report](reports/rollback-rehearsal-2026-11-18.md)).
- **A release that merges new extractions** (a backfill shard, a top-up run) is prepared by `scripts/prepare-merged-release.sh <version> <outcomes>...`: it downloads the current release as users get it, merges, restores the import names, computes the callers the merge could not keep, runs the release gate and writes the asset, the pointer and the notes. It stops at the first failure and publishes nothing; the GitHub release and the pointer commit on `db-pointer` follow by hand.
- **Shadow, then promote.** A prompt, model or validator change reaches users only through this path:
  1. The change lands on a branch with its before-and-after evaluation (`docs/experiments.md`) and, when its output moves, a re-pinned [regression set](../benchmarks/pypi-regression-v1/README.md).
  2. The affected prompts are re-extracted. `topup-plan --after <config>` lists them (the prompts whose rendered messages differ), and the notebook's `topup` mode runs just those on Kaggle. Unchanged prompts replay from the cache at no cost.
  3. `merge-llm` folds the new answers into a copy of the production database, as a **shadow** version that is never released or pointed to.
  4. `db-diff <production> <shadow>` writes `docs/reports/shadow-<name>.md`: what changed, by field, and a seeded sample of 20 changed records. A person reads each one with `explain` and the fix commit, and marks it better, same or worse, with a reason.

     `scripts/prepare-shadow.sh <name> <config> <plan>` does steps 3 and 4 once the top-up is imported: it replays every PyPI prompt under the new configuration from the cache, stops if a prompt the plan says the change alters lacks an answer (one it leaves as it is keeps production's state), merges into a copy of the current release with the release gate, and writes the diff.
  5. After a week of nightly releases, the shadow is rebuilt on the latest production and compared again. If no "worse" verdict is left unexplained, it is promoted: the change merges, and the database goes out through the gate like any release.
- **Tracing** (`pipeline/trace.py`): every extraction run writes `data/interim/traces/<run>-<start>.jsonl`. It holds the run's start and end, one line per model call (model, prompt version, input hash, cache hit, outcome, tokens, seconds) and one per extraction. No prompt, answer or account detail is written, and a trace that cannot be written never stops the run. Kaggle runs bring their traces home in the zip.
- **Operations dashboard** (`operations-report`, [report](reports/operations.md)): Kaggle sessions and GPU hours by week, traced runs, each hosted model's tokens against its daily cap, and what the published database holds: records by source and confidence, tier reasons and second-opinion coverage.
- **Suites:** the injection suite and the deterministic robustness suite run as described in the [threat model](threat-model.md). The [regression set](../benchmarks/pypi-regression-v1/README.md) pins the Python path's output for 50 PyPI vulnerabilities: their recorded answers go through the live extraction loop, evidence, naming, entry-point qualification and record merge on every push.
- **Hugging Face dataset** ([`professor3333/patchsight`](https://huggingface.co/datasets/professor3333/patchsight), `hf-publish`): from `db-2026.11.21.1` on, each release is one commit there, tagged like its GitHub release: the records, aliases and advisory facts as JSONL, the release asset itself and a dataset card with the attribution. The asset must match the SHA-256 its GitHub release states, and a version already there is never replaced. The `HF_TOKEN` secret is a fine-grained token, read only by those two publishing steps; nothing that runs on pull requests sees it.
- **Explorer** ([site](https://professor3333.github.io/PatchSight/), `site-build`, [`site.yml`](../.github/workflows/site.yml)): a static page on GitHub Pages for the release `db-pointer` serves, rebuilt after every successful nightly (and dispatched by hand after a release published outside it). The build reads the pointer from the branch itself and waits out the five-minute cache on raw.githubusercontent.com, so it never builds the release before. After each deploy a job checks that the live site serves the release it built, with every advisory ID. `site-build` writes the release as JSON beside the page: every advisory ID mapped to its vulnerability, each package's vulnerabilities in brief (worst severity first, with or without a record), and the vulnerabilities in 256 shards, each as `patchsight explain` shows it. The page has no framework, loads nothing from other hosts (its Content-Security-Policy allows only its own files) and inserts database text as text, never as HTML, since anyone can write an advisory's title, and the model's rationales come from advisory text. No secret is read.
- **Planned:** a Langfuse export of the traces ([#60](https://github.com/professor3333/PatchSight/issues/60)).

## Design rules and where they are enforced

| Rule | Enforced by |
|---|---|
| No LLM at scan time ([ADR 0002](adr/0002-no-llm-at-scan-time.md)) | `tests/test_import_boundary.py`; optional `pipeline` extra |
| The model answers with IDs, not names | the JSON schema and `extract/validate.py` |
| Every vulnerable symbol cites a hunk inside it | `extract/validate.py` |
| Fail towards noise ([ADR 0004](adr/0004-fall-back-to-the-baseline.md), [ADR 0008](adr/0008-withhold-high-confidence.md)) | `llm_records.py`, `scan/verdicts.py`, a property test that a low-confidence record is never worse than the fallback, the gate's `high_withheld` check, and the [reachability fixtures](../tests/fixtures/reachability/) (0 false suppressions, checked in CI) |
| Re-extract only when inputs change ([ADR 0001](adr/0001-re-extract-only-when-inputs-change.md)) | input hashes, the response cache and the `builds` ledger |
| No vector database ([ADR 0003](adr/0003-no-vector-database.md)) | BM25 only, in `extract/prompt.py` |
| Two model families for high confidence ([ADR 0005](adr/0005-two-model-families.md)) | `eval/confidence.py` |
| Determinism | temperature 0, fixed seeds, deterministic BM25 ties, cached responses |
| Rank alerts; never hide one ([ADR 0022](adr/0022-unknown-ranks-second.md)) | `verdicts.order` (CALLED, UNKNOWN, then the verdicts that say "not called"); every report counts every alert, and a pull-request comment over GitHub's limit says how many rows it left out (`tests/test_sarif.py`, `tests/test_markdown_report.py`) |
| Manual overrides beat model output ([ADR 0021](adr/0021-manual-overrides.md)) | `SymbolDatabase.effective_record`, the one place every reader applies them; `pipeline/overrides.py` refuses a file it cannot apply; the gate's `overrides` check; an override is always low confidence, so it can raise an alert but never say "not called" (`tests/test_overrides.py`) |
| VEX only after a person approves it ([ADR 0019](adr/0019-openvex-only-for-approved-statements.md)) | `vex.py`: no statement without `approved_by` and `approved_on`, none for a CALLED alert, all or nothing |

Measured results, including the ones that lost, are in [`experiments.md`](experiments.md) and [`reports/`](reports/). The model and the data are described in the [model card](model_card.md) and the [dataset card](dataset_card.md).
