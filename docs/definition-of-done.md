# Definition of done

The [proposal](proposal.md#15-implementation-roadmap-and-definition-of-done) (§15) lists 15 conditions for calling the project done. This page goes through them one by one, with the evidence for each.

**Checked on 2026-12-19, with conditions 1 and 3 updated on 2026-12-21:** 13 are met, 1 is met with exceptions and 1 is not met. Done is not the same as every target reached: five of the 13 success targets are missed, and the [evaluation page](evaluation.md) explains each.

| | Condition | Result |
|---|---|---|
| 1 | The pipeline runs unattended, nightly, for at least 14 consecutive days | **met** |
| 2 | The CLI on PyPI scans `requirements.txt`, `uv.lock` and `poetry.lock` | **met** |
| 3 | The database covers every PyPI advisory with a locatable fix commit, each row with confidence, evidence and provenance | **met, with exceptions** |
| 4 | Unit and property-based tests for the diff parser and the AST scanner | **met** |
| 5 | The regression, injection and robustness suites pass in CI | **not met:** the injection suite finds attacks that work |
| 6 | Zero false suppressions on the fixture set | **met** |
| 7 | Every success target is met, or missed with a written explanation | **met** |
| 8 | Results on all three extraction splits, with confidence intervals | **met** |
| 9 | At least four controlled experiments documented, including ones that did not help | **met** |
| 10 | The failure-cause breakdown is published | **met** |
| 11 | A README with the headline table and a one-command reproduction | **met** |
| 12 | Architecture document, ADRs, threat model, data card and labelling guideline | **met** |
| 13 | The release gate has blocked a deliberately bad build in a recorded test | **met** |
| 14 | One model or prompt change has gone through shadow-then-promote | **met** |
| 15 | One rollback has been performed and timed | **met** |

## Implemented

**1. Nightly runs.** The [nightly workflow](https://github.com/professor3333/PatchSight/actions/workflows/nightly.yml?query=event%3Aschedule) succeeded on every scheduled run so far: 33 in the 34 days from 2026-11-18 to 2026-12-21. The first 14 were on consecutive days. No run was created on 2 December, because GitHub starts scheduled workflows late and the next one came at 02:05 UTC on the 3rd. The 19 days since then have one each.

**2. Lockfiles.** `patchsight` 0.12.0, installed from PyPI, read the same pinned package from all three formats and gave the same verdict.

**3. Coverage.** In [`db-2026.12.21`](https://github.com/professor3333/PatchSight/releases/tag/db-2026.12.21), 3,806 of the 7,299 vulnerabilities have a record. The other 3,493 have none because:

| Why there is no record | Vulnerabilities |
|---|---:|
| No advisory links a fix commit on GitHub | 2,307 |
| The fix changes no Python code | 969 |
| No linked commit or pull request could be resolved on GitHub | 94 |
| The fix changes only module-level code that names no definition | 53 |
| The linked fix is in another repository, and changes no code the package ships | 51 |
| The fix changes more than 500 definitions, too many to say anything | 19 |

All 3,970 records carry a confidence tier, their fix commits, the file of every symbol, an input hash and the advisory's date. The exceptions:

- **408 records cite no changed lines.** They rest on the list of every definition the fix changed. In 305 of them the model judged none of the definitions it was shown vulnerable ([why](experiments.md#pypi-answers-that-pick-nothing)), and 103 have no model answer. The other 3,562 also hold the model's picks, each with a reason and the lines it cites.
- **2,307 vulnerabilities link no fix commit on GitHub.** An agent that looks for one was built and evaluated twice, and missed its targets both times, so it builds no records ([ADR 0020](adr/0020-locator-agent-v2-declared.md#result-2026-12-01)).

A scan shows an alert without a record as UNKNOWN, with the reason.

54 of the records are new in this release. Their fixes are outside the repository the package declares, or were hidden by a link GitHub does not show: 26 are for Ansible and 15 for Synapse. Another 81 vulnerabilities now show the right reason for having no record ([ADR 0026](adr/0026-a-fix-outside-the-declared-repository.md)).

## Tested

**4. Property-based tests.** For the diff parser: parsed hunks match hunks computed from the files, and applying them rebuilds the new file ([`test_hunks.py`](../tests/test_hunks.py)), and every changed line is accounted for ([`test_mapping.py`](../tests/test_mapping.py)). For the scanner: no input crashes it, a computed name is never silent, and the verdict rules fail towards noise ([`test_scan_properties.py`](../tests/test_scan_properties.py)).

**5. The three suites.** All three run on every push, without calling a model. They don't all pass:

- **Regression: passes.** 50 PyPI vulnerabilities replay with no difference ([set](../benchmarks/pypi-regression-v1/README.md)).
- **Robustness: passes.** These tests check how the pipeline handles huge, squashed, add-only and renamed fixes ([`test_robustness.py`](../tests/test_robustness.py)).
- **Injection: does not pass.** The proposal's condition is that an attack leaves the extracted set unchanged. On 15 attacked reports, most attacks change it. In the worst case, an advisory that names a harmless function as the culprit makes both model families agree on it, which would create a wrong high-confidence record in 8 of the 15 ([report](reports/injection-dunlap-dev-extract-v1-qwen3.8-27b-vs-extract-v1-gpt-oss-120b.md)). CI checks that this result is reported correctly. It does not turn it into a pass.

No user is exposed to that case today. Releases hold no high-confidence records, and a low-confidence record lists every changed definition whatever the model says, so it can't make a scan say "not called" ([ADR 0008](adr/0008-withhold-high-confidence.md), [threat model](threat-model.md)). Work on the high tier is parked ([#162](https://github.com/professor3333/PatchSight/issues/162)), and it can't return while an attack can create such a record.

**6. False suppressions.** 0 on the 58 fixture programs, 36 of which use the vulnerable code, with the labelled records ([report](reports/reachability-fixtures-labelled.md), regenerated in CI) and with the published database ([report](reports/reachability-fixtures-db-2026.12.12.1.md)).

## Evaluated

**7. Targets.** The [evaluation page](evaluation.md#targets-and-results) sets all 13 against what was measured: 5 met, 1 met at the point estimate, 2 met by construction and 5 missed, each with its reason.

**8. Splits.** The Dunlap benchmark, the Go holdout and the Python gold set each have precision, recall and F1, with intervals from resampling whole advisories ([table](evaluation.md#extraction-on-each-split)). The gold set is not a human gold standard: a language model helped with the second round of labels and decided the 35 disagreements ([how it was labelled](labelling-guideline.md)).

**9. Experiments.** 19 are written up in [experiments.md](experiments.md). Several did not help. A self-hosted second model missed its safety criterion (E11), a better candidate order did not give better picks (E10, E12), and dropping the definitions a fix adds lost a true one (E19).

**10. Failure causes.** For the extractor's 223 missed symbols on Dunlap, truncation caused 36%, the model 35% and the limits of reading only the patch 27% ([breakdown](reports/failures-dunlap-all-extract-v1-qwen3.8-27b-q4km.md)).

## Documented

**11. README.** The [README](../README.md) has the results table, and `make reproduce` rebuilds it from committed answers, with no network and no API key. CI runs the same check on every push.

**12. Documents.** [Architecture](architecture.md), 25 [ADRs](adr), [threat model](threat-model.md), [dataset card](dataset_card.md), [model card](model_card.md) and [labelling guideline](labelling-guideline.md).

## Deployed and maintained

**13. Release gate.** A copy of a good release with three faults added failed three checks, and was not published ([rehearsal, 2026-11-18](reports/gate-rehearsal-2026-11-18.md)).

**14. Shadow, then promote.** Three changes have gone through it, each with 20 changed records reviewed by a person: entry points matched on a dotted boundary (2026-12-04), a second try with fewer candidates (2026-12-05), and entry points checked against an affected release (2026-12-13). Three more were reviewed and not promoted ([E12 and E18](experiments.md)).

**15. Rollback.** One commit, pushed 2 seconds after the decision. A user's next `db update` followed it 11 seconds later, and took 4 minutes 50 seconds on the way forward again, because of a five-minute cache ([rehearsal, 2026-11-18](reports/rollback-rehearsal-2026-11-18.md)).
