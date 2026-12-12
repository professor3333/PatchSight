# ADR 0024: Upstream symbol data stays out of the records

- **Status:** accepted
- **Date:** 2026-12-12

## Context

A few advisories already name their vulnerable symbols: the GitHub Advisory Database's `ecosystem_specific.affected_functions` and the PyPA Advisory Database's `imports`. The proposal left open whether to ship them in the product database (open question 5). They are also gold-set material, so shipping them must not leak into evaluation.

The week 1 count ([report](../reports/week1-data-gate.md)) found almost none:

- **In the OSV PyPI dump:** 2 of 7,105 vulnerabilities, PYSEC-2026-4009 and PYSEC-2026-4010.
- **In `github/advisory-database` itself:** none of 6,612 PyPI files checked.

Both are in the gold sample (`annotations/python-gold-v1/sample.json`). PYSEC-2026-4009 is among the 60 declared entries, at position 28 of round 1's seeded order, and has a label. PYSEC-2026-4010 is at position 110, outside the declared 60.

## Decision

**Upstream symbol data is not copied into the records.** The pipeline builds every record from the fix commit, as for any other advisory.

- **A person can still bring it to users** through a reviewed override ([ADR 0021](0021-manual-overrides.md)). That route needs a review and leaves a name and a reason, and it is the only one.
- **Gold-set scores never see overrides.** `gold-eval` scores the published records as the pipeline built them (`python_gold.published_symbols`), so a correction resting on gold labels cannot inflate the score of the system those labels measure. A test pins this.
- **Revisit if the count grows.** If upstream symbol data covers a share of PyPI advisories worth a pipeline step, the step needs its own ADR: it must keep gold advisories out, or the gold set must exclude it.

## Consequences

- Two records may be less exact than their upstream data until someone reviews an override.
- The gold set measures the pipeline alone. The upstream labels are not used twice.
- Nothing in the build changes; no release is affected.
