# Dataset card: PatchSight symbol database

A versioned SQLite database that maps PyPI security advisories to the functions, methods and classes their fix commits changed, and, where a language model has read the fix, to the ones it judged vulnerable. `patchsight scan` joins it with your lockfile and your code. It is built offline and published as [GitHub Releases](https://github.com/professor3333/PatchSight/releases) tagged `db-*` and, from `db-2026.11.21.1` on, as the same tagged versions of the Hugging Face dataset [`professor3333/patchsight`](https://huggingface.co/datasets/professor3333/patchsight), where the records are also JSONL. The [explorer](https://professor3333.github.io/PatchSight/) shows the current release record by record.

```bash
patchsight db update   # follows the release pointer, verifies SHA-256 and schema version
patchsight db info
```

The CLI checks every download against the SHA-256 the pointer names. Releases the nightly builds also carry signed build provenance, which ties the file to the workflow and the commit that made it ([how to check](../SECURITY.md#verifying-what-you-download)).

Figures on this card describe release **`db-2026.12.21`** unless stated otherwise. Each release's notes give its own counts.

## Sources

| Source | Used for | Licence |
|---|---|---|
| [OSV.dev](https://osv.dev) PyPI dump (`PyPI/all.zip`) | advisories, aliases, references to fix commits | CC BY 4.0 (GitHub Advisory Database and PyPA Advisory Database content) |
| GitHub REST API | fix commits, their diffs and file contents | each repository's own licence; no code is kept |
| PyPI JSON API | each package's declared source repository | public metadata |

The dump is pinned by SHA-256 in every release (`snapshot_sha256` in `patchsight db info`). For `db-2026.12.21` it is `628f3872c1c31f33b80be531cdeb3ebf0f93a3ec853b186b06d5d14115219ae1`, downloaded on 2026-12-21. The nightly pipeline takes a fresh snapshot each night.

## Filters and counts

- **Kept:** advisories in the PyPI ecosystem. **Dropped:** malicious-package reports and withdrawn records. On the 2026-11-14 snapshot that left 7,105 PyPI vulnerabilities, after excluding 12,021 malicious-package reports and 640 withdrawn records ([week 1 report](reports/week1-data-gate.md)).
- **Aliases** (GHSA, PYSEC, CVE and others) are grouped, so one vulnerability is one entry however many IDs it has. The release holds 22,817 identifiers for 7,299 vulnerabilities.
- **Every vulnerability is recorded** in the `builds` ledger with its outcome. 4,992 of them have a fix candidate on GitHub:

| Outcome | Vulnerabilities | Meaning |
|---|---|---|
| `built` | 3,735 | a record exists |
| `module_level_references` | 71 | a record exists: the fix changes only module-level code, and the record lists the definitions that code names |
| `no_github_fix` | 2,307 | no advisory links a fix commit on GitHub |
| `no_python_fix` | 969 | the fix changes no Python definition after the path filter |
| `no_resolvable_commit` | 94 | GitHub shows none of the linked commits or pull requests |
| `module_level_only` | 53 | the fix changes only module-level code that names no definition |
| `other_repository` | 51 | the linked fix is in another repository, and changes no code the package ships |
| `too_broad` | 19 | the fix changes more than 500 definitions |

A build that fails gets the status `error` and is tried again every night. This release has none.

The 3,806 vulnerabilities with a record give 3,970 records (one per vulnerability and package) across 1,042 packages, with 36,663 symbols: 18,518 methods, 13,347 functions and 4,798 classes.

## How fix commits are found

A reference is a fix candidate when it is a commit or pull-request URL on GitHub. It is used only when it resolves, changes Python source and sits on the package's declared repository (from PyPI's project URLs, when one is declared). When no linked commit there changes Python, one on another repository counts if an affected release of the package defines at least half of the definitions it changes ([ADR 0026](adr/0026-a-fix-outside-the-declared-repository.md)). Pull requests are resolved to their commits. Tests, docs, changelogs and vendored code are removed by path, and each remaining hunk is mapped with tree-sitter to the innermost function, method or class that contains it, before and after the fix. Fixes referenced only by a tag range, or hosted outside GitHub, are not resolved yet.

## Extraction

- **Fallback records** list every changed definition. They need no model. When a fix changes only module-level code, such as registration calls or a module-level pattern list, its record lists the definitions those lines name or use (ledger status `module_level_references`).
- **LLM records** add the model's picks among those definitions, each with a one-sentence rationale and the hunks it cites, plus public entry points that resolve to a definition. They come from Qwen3.8-27B with prompt `extract-v1`: 3,615 records from its 4-bit build (`ggml-org/Qwen3.8-27B-GGUF@c1869413:Q4_K_M`), run on Kaggle, and 252 from the same model on Groq, which the nightly uses. The method, its validation and its measured accuracy are in the [model card](model_card.md).
- **3,867 records hold a valid model answer.** In 3,562 of them the model picked at least one definition. In the other 305 it judged none of the changed definitions it was shown vulnerable ([why](experiments.md#pypi-answers-that-pick-nothing)).
- **103 records are fallback only:** 71 built from module-level references, which leave the model nothing to judge, 29 waiting for the nightly, which extracts at most 25 a night, and 3 whose extraction failed, named on the record ([ADR 0013](adr/0013-llm-extraction-in-the-nightly.md)).

## Confidence tiers

| Tier | What the record holds | What the scanner may conclude |
|---|---|---|
| **low** | every changed definition, plus any entry points and model picks | CALLED on a match; otherwise UNKNOWN, never "imported, not called" |
| **high** | only the symbols two model families agree on, including a public one, from an untruncated prompt | CALLED on a match; otherwise IMPORTED_NOT_CALLED |

**Every published record is low confidence, by policy.** On the Go benchmark's test split, the high-confidence rule missed the vulnerable symbol in 7.0% of high-confidence reports, against a target of 2% or less ([ADR 0004](adr/0004-fall-back-to-the-baseline.md#test-result-2026-11-18)). So the tier is withheld from releases until a rule meets the target on unseen data ([ADR 0008](adr/0008-withhold-high-confidence.md)), and the work towards one is [parked](adr/0008-withhold-high-confidence.md#amendment-2026-12-17-the-tier-is-parked). Expect only low-confidence records. A record the rule would have made high stays low, and its tier reason says so.

## Fields

Each record carries: vulnerability ID and aliases, package (PEP 503 name) and its import names (read from its wheels on PyPI when possible, [ADR 0009](adr/0009-import-names-from-wheels.md)), fix commits (repository and SHA), symbols (qualified name, module, name, kind, file path), entry points, confidence, source (`llm`, `fallback` or `override`), model and second-opinion model, prompt version, input hash, the advisory's `modified` time, truncation flag and extraction time. Model picks add their rationale and cited hunk locations (commit, path and line ranges). A record with source `override` carries a correction a person reviewed, from [`overrides/`](https://github.com/professor3333/PatchSight/tree/main/overrides); its tier reason gives the reason, the reviewer and the date, and the record as built stays in the database's own table ([ADR 0021](adr/0021-manual-overrides.md)). A fallback record whose extraction failed names, in its tier reason, the model and prompt that tried ([ADR 0013](adr/0013-llm-extraction-in-the-nightly.md#amendment-2026-11-21-the-backlog)). The full schema is in the [architecture doc](architecture.md#the-symbol-database).

**For every vulnerability, with or without a record,** the database also holds what its advisories say ([ADR 0025](adr/0025-advisory-facts-in-the-database.md)):

- **Title:** one line from the advisory, at most 160 characters, with control and invisible characters removed.
- **Severity:** GitHub's label, else the band of the CVSS v3 score. About 3% of vulnerabilities have neither.
- **Affected versions:** the union of every advisory's ranges, per package, so a version counts as fixed only when none of them lists it. Which alerts a project gets is still OSV's answer at scan time.

**Not included:**

- **Third-party source code.** Only names, paths, line ranges and commit SHAs.
- **Line ranges for fallback symbols.** Only model-picked symbols record the hunks they rest on.
- **Upstream symbol data.** The two PyPI advisories that already name their symbols upstream (PYSEC-2026-4009 and PYSEC-2026-4010) are built from their fix commits like the rest. They are gold-set items, and only a reviewed override can bring their data in ([ADR 0024](adr/0024-upstream-symbol-data-stays-out-of-records.md)).

## Evaluation

The database itself has no labelled split. The extraction method is evaluated on the Dunlap et al. Go benchmark (dev 60 reports, test 220, frozen in [`splits/dunlap-v1.json`](../splits/dunlap-v1.json)); see the [model card](model_card.md#metrics). A Python gold set ([#54](https://github.com/professor3333/PatchSight/issues/54)) measures it on PyPI: 120 advisories were chosen by a recorded seed before any labelling ([`annotations/python-gold-v1/`](../annotations/python-gold-v1/worksheet.md)), and the first 60 entries are labelled twice, a week apart, by one annotator following the [labelling guideline](labelling-guideline.md). Both rounds are done. Round 2 was not blind and had a language model's help, so the agreement between the rounds (41.7% exact match) is descriptive, not self-agreement ([report](reports/python-gold-v1-agreement.md)). A language model decided the 35 disagreements, and no person checked them one by one, so scores are reported on three label sets, as [declared beforehand](labelling-guideline.md#how-the-score-is-reported). On the final labels the model's picks reach F1 0.488 (95% interval 0.37 to 0.62), well below the 0.680 on Go, and the published records hold no labelled symbol for 9.3% of the entries ([report](reports/python-gold-v1-eval.md)). **Treat a record's model picks as a hint, not as verified symbols.** Separately, a [regression set](../benchmarks/pypi-regression-v1/README.md) of 50 PyPI vulnerabilities pins the pipeline's output on recorded answers; it checks the code, not the labels.

## Known limitations and biases

- **GitHub-hosted fixes only.** Advisories whose fix lives elsewhere, or is referenced only by a tag range, have no record, and their alerts stay UNKNOWN.
- **The patch ceiling.** A vulnerable function the fix did not change cannot be found from the patch. Low-confidence records still contain every changed definition, so they are never worse than that baseline.
- **Concentration.** The ten packages with the most vulnerabilities (Django, Apache Airflow, vLLM, pypdf, Pillow, Open WebUI, MLflow, aiohttp, NLTK, rdiffweb) hold 20.8% of the records; 576 of the 991 packages have one.
- **Advisory quality varies.** The model reads the advisory text, and short or vague advisories give it less to go on.
- **Missing data is not evidence of safety.** A vulnerability without a record is not a vulnerability without risk.

## Licence and attribution

Advisory identifiers and affected-package data come from [OSV.dev](https://osv.dev), which aggregates the [GitHub Advisory Database](https://github.com/github/advisory-database) and the [PyPA Advisory Database](https://github.com/pypa/advisory-database), all licensed CC BY 4.0.

**Changes made:** PatchSight resolved each advisory's fix commit on GitHub, mapped the changed lines to function names with tree-sitter, and, where shown, had language models choose the vulnerable ones. It stores those names with file paths, line ranges and commit SHAs. No third-party source code is included.

**Licence:** the PatchSight symbol database is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). If you share it, or data derived from it, credit "PatchSight symbol database" with the release, keep the attribution above, and say what you changed.

Every release repeats this notice and the licence in its release notes. The repository's code is licensed separately, under Apache 2.0.
