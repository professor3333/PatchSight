# ADR 0008: Withhold high confidence until a rule meets its target on unseen data

- **Status:** accepted; since 2026-12-17 the work to lift it is parked ([amendment](#amendment-2026-12-17-the-tier-is-parked))
- **Date:** 2026-11-18

## Context

The confidence rule of [ADR 0004](0004-fall-back-to-the-baseline.md) (`subset` agreement between two model families, plus a public symbol) was chosen on the dev split and evaluated once on the test split, as declared beforehand. On test, **8 of 115 high-confidence reports missed the labelled symbol: 7.0%** (Wilson 95% interval 3.6% to 13.1%), against the proposal's target of 2% or less.

Six of the eight misses are the patch ceiling: the labelled symbol is not among the definitions the fix changed, so no agreement between models that read only the diff can catch them.

A high-confidence record is the only kind that lets the scanner say IMPORTED, NOT CALLED. A miss there can hide a vulnerable symbol the user's code reaches, which design rule 3 forbids. No published record is high confidence today, because no second opinion has been merged.

## Decision

- **Published databases hold no high-confidence records.** A record the rule would make high is kept **low**: every changed definition, plus the models' picks, rationales and entry points. Its tier reason reads `high confidence withheld (ADR 0008)` followed by the rule's own reason, so `patchsight explain` shows that the models agreed.
- **Enforced twice:**
  - `llm_records.PUBLISH_HIGH = False`, on every build and merge path;
  - the release gate's `high_withheld` check, which fails any candidate that holds a high-confidence record, however it was built.
- **Lifting it takes a new ADR,** not a flag.

## When to lift it

A revised rule, chosen on dev, passes a declared evaluation on data not used to choose it: the Go temporal holdout ([ADR 0010](0010-go-temporal-holdout.md)), or the Python gold set. It passes when the high-confidence miss rate is at or below 2%, every miss is analysed, and the interval is reported.

It must also make **no wrong high-confidence record on the [injection suite](../reports/injection-dunlap-dev-extract-v1-qwen3.8-27b-vs-extract-v1-gpt-oss-120b.md)**. The ADR 0004 rule makes 8 of 15 when the advisory text names a decoy, because both model families read the same text and agree on it.

Candidates:

- entry points resolved by a unique dotted match ([E6](../experiments.md#e6-entry-points-resolved-on-a-dotted-boundary)), already measured on dev;
- a larger budget, so fewer prompts are truncated;
- adding the unchanged callers and callees of changed definitions, aimed at the patch ceiling.
- deciding "not called" against every changed definition, not only the agreed ones, so a decoy the models agree on cannot remove the real symbol from the check.

## Evaluated on the Go holdout, 2026-11-22

The frozen rule, and the same with dotted entry points, passed the criterion above on the Go temporal holdout with no high-confidence miss (0 of 36 and 0 of 38). But only 10 of the 36 high-confidence records cover every labelled exported function ([ADR 0010](0010-go-temporal-holdout.md#result-2026-11-22)), and the rule still fails the injection suite. **The tier stays withheld.** A lifting rule must also cover the exported callers, measured as ADR 0010 measures coverage, on a holdout it was not chosen on.

## Consequences

- **The scanner gives CALLED, NOT IMPORTED or UNKNOWN** until this is lifted, never IMPORTED, NOT CALLED. Fewer alerts can be deprioritised, but none is wrongly lowered.
- **Second opinions are still worth collecting** (no longer: see the [amendment](#amendment-2026-12-17-the-tier-is-parked)). Their answers are cached and validated, and any future rule needs them. They no longer change what users get, so they rank behind the extractor backfill.
- **The gpt-oss-20b evaluation ([ADR 0007](0007-self-hosted-second-opinion.md)) keeps its purpose:** it decides which second opinion the backfill collects.

## Amendment, 2026-12-17: the tier is parked

**Decision.** PatchSight stops working towards a published high-confidence tier. The decision above stands unchanged: `PUBLISH_HIGH` stays `False`, the gate keeps its `high_withheld` check, and the conditions for lifting it stay as written. What stops is the work to meet them:

- no second opinions are collected for the PyPI records;
- no Go call graph is built, and no second Go holdout is frozen.

**Why: the gain is small.** The only thing the tier adds for a user is the verdict IMPORTED, NOT CALLED in place of UNKNOWN. The most it could add was measured by scanning the repository panel with a scratch copy of db-2026.12.15 in which every record counts as high confidence, with every changed definition, entry point and stored caller still checked ([as published](../reports/panel-db-2026.12.15.md), [every record high](../reports/panel-db-2026.12.15-shadow-all-high.md)). No confidence rule can do better than that copy.

| | Alerts | Share of 3,749 |
|---|---:|---:|
| UNKNOWN because the record is low confidence | 198 | 5.3% |
| Would become IMPORTED, NOT CALLED if every record were high | **154** | **4.1%** |
| … and has stored callers, which a lifting rule needs | 140 | 3.7% |
| … and has model picks from an untruncated prompt | 121 | 3.2% |

- **Only 3 of the 20 projects change:** posthog (75), mealie (43) and open-webui (36). In the others, computed dynamic imports, dynamic use of the package or missing symbol data decide first.
- **A real rule would reach fewer.** The two models must also agree, which the ADR 0004 rule finds in 27 of 60 dev reports.

**What it would cost:** weeks of the free hosted quota for second opinions; a Go call graph, so that a holdout can test the check on callers; and a declared evaluation. Even with no miss among 40 high-confidence reports, that evaluation would only bound the miss rate below 8.8%. And the error it risks, a wrong "not called", is the one design rule 3 puts first.

**When to look again.** Measure the panel the same way if the scanner learns to resolve the dynamic uses that decide first today, or if a user needs IMPORTED, NOT CALLED. The unseen data will be there: on 2026-12-17 GoVulnDB held 88 reports eligible under [ADR 0010](0010-go-temporal-holdout.md)'s selection that are not in its holdout. They were counted and not read. The design measurements are in [#162](https://github.com/professor3333/PatchSight/issues/162).
