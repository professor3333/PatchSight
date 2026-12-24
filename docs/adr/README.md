# Architecture decision records

Each record states one decision people would question, the context that forced it, what was decided, and what follows from it. Some were evaluated after they were written: their result is recorded in the file, and decisions that failed their evaluation stay here, marked as such.

A record is never rewritten to change its decision. A later change is an amendment at the end of the file, with its date, or a new record.

| ADR | Decision | Area | Status |
|---|---|---|---|
| [0001](0001-re-extract-only-when-inputs-change.md) | Re-extract an advisory only when its extraction inputs change | pipeline | accepted |
| [0002](0002-no-llm-at-scan-time.md) | No LLM at scan time | scanner | accepted |
| [0003](0003-no-vector-database.md) | No vector database or RAG | extraction | accepted |
| [0004](0004-fall-back-to-the-baseline.md) | Fall back to every changed function unless confidence is high | extraction | accepted; its high tier missed the safety target on test, so it is withheld ([0008](0008-withhold-high-confidence.md)) |
| [0005](0005-two-model-families.md) | Two model families decide confidence | extraction | accepted |
| [0006](0006-nightly-pipeline.md) | The nightly pipeline publishes through a pointer branch | operations | accepted |
| [0007](0007-self-hosted-second-opinion.md) | A self-hosted second opinion for the PyPI backfill | extraction | rejected by its declared dev evaluation |
| [0008](0008-withhold-high-confidence.md) | Withhold high confidence until a rule meets its target on unseen data | extraction | accepted; the work to lift it is parked since 2026-12-17 |
| [0009](0009-import-names-from-wheels.md) | Read import names from wheels, not from repository paths | database | accepted |
| [0010](0010-go-temporal-holdout.md) | The Go temporal holdout, and its declared evaluation | evaluation | accepted; evaluated once on 2026-11-22 |
| [0011](0011-fix-commit-locator-agent.md) | The fix-commit locator agent, and why its tools are JSON actions | locator agent | accepted |
| [0012](0012-packages-run-as-commands.md) | A package the project runs as a command is never "not imported" | scanner | accepted |
| [0013](0013-llm-extraction-in-the-nightly.md) | LLM extraction in the nightly | operations | accepted |
| [0014](0014-evaluation-sets-pinned-in-git.md) | Evaluation sets pinned in git, not DVC | evaluation | accepted |
| [0015](0015-a-dunder-name-alone-is-not-a-re-export.md) | A dunder name alone is not a re-export | scanner | accepted |
| [0016](0016-live-drift-check.md) | A live drift check on the nightly model | operations | accepted |
| [0017](0017-stored-callers-mark-an-alert-called.md) | A reference to a stored caller marks an alert CALLED | scanner | accepted |
| [0018](0018-a-name-the-package-defines-is-not-a-re-export.md) | A name the package defines otherwise is not a re-export | scanner | accepted |
| [0019](0019-openvex-only-for-approved-statements.md) | OpenVEX only for statements a person approved | output | accepted |
| [0020](0020-locator-agent-v2-declared.md) | The fix-commit locator, second evaluation, declared before measuring | locator agent | accepted; evaluated once, both targets missed |
| [0021](0021-manual-overrides.md) | Manual overrides, applied over the records | database | accepted |
| [0022](0022-unknown-ranks-second.md) | UNKNOWN ranks second, before the verdicts that say "not called" | scanner | accepted |
| [0023](0023-argument-dependent-vulnerabilities-match-by-name.md) | A vulnerability that depends on its arguments is matched by name | scanner | accepted |
| [0024](0024-upstream-symbol-data-stays-out-of-records.md) | Upstream symbol data stays out of the records | database | accepted |
| [0025](0025-advisory-facts-in-the-database.md) | Titles, severities and affected versions in the database | database | accepted |
| [0026](0026-a-fix-outside-the-declared-repository.md) | A fix outside the declared repository counts when the release ships its code | pipeline | accepted |

`tests/test_adr_index.py` checks that every record in this folder is listed once, under its own title and status.
