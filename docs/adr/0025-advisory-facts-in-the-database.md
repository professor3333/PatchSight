# ADR 0025: Titles, severities and affected versions in the database

- **Status:** accepted
- **Date:** 2026-12-19

## Context

An alert said which advisory matched, which package it is in and whether the code calls it. It did not say what the vulnerability is, how severe it is, or which version fixes it. A reader who fixes the CALLED alerts first, as the report asks, had to open every advisory to find the version to move to. The SARIF help text said "Upgrade to a fixed version" without naming one.

The proposal's end-to-end example ends with an upgrade, and the planned record fields included the affected ranges. No release ever held them: the dataset card listed them under "Not included", because matching a version to its advisories is OSV's job at scan time.

The data is already there. The nightly downloads the whole OSV PyPI dump. Measured on the pinned snapshot of 2026-11-14 (7,105 vulnerabilities, 8,293 pairs of vulnerability and package):

| Fact | Coverage |
|---|---|
| A severity label from GitHub | 6,604 vulnerabilities |
| No label, but a CVSS v3 vector | 297 |
| A fixed version named | 7,346 pairs (89%) |
| Described by two or more advisories | 7,043 pairs |
| … whose fixed versions differ | 980 (14% of those) |

The last row matters most. For `lief`, GHSA-22x7-vwh9-5w4g names 0.11.0 as the fix and PYSEC-2021-324 names 0.11.5. Whoever follows the first one still gets an alert from the second.

There were two ways to get the facts to a scan:

1. **Ask OSV for each advisory at scan time.** The batch query a scan makes returns only IDs, so this is one more request per advisory. Projects on the repository panel have up to 497 alerts.
2. **Store them in the database.** They cost no request, and a scan stays as fast and as private as it was. They are as old as the database, like everything else in it.

## Decision

**Every release stores, for each vulnerability and package, a title, a severity and the affected versions,** in an additive `advisories` table. They cover every vulnerability in the snapshot, with or without a symbol record.

- **Affected versions are the union of every advisory's ranges,** plus the versions an advisory lists outside its ranges. A version counts as fixed only when no advisory of the vulnerability lists it as affected. A range with a bound that is not a PEP 440 version cannot be put in order, so it counts as affecting every version: too wide, never too narrow.
- **Severity is GitHub's label;** the worst one, if a vulnerability's advisories differ. Without a label it is the band of the CVSS v3 base score, computed by the published formula. Where GitHub's advisories have only a v3 vector, that formula gives GitHub's own label for 3,258 of 3,266. A CVSS v4 vector alone gives no severity, because v4 scoring needs a lookup table that would serve 61 vulnerabilities.
- **The title is the advisory's summary,** GHSA's first, or else the start of a description. Anyone can write advisory text (design rule 7), and this text reaches terminals, pull-request comments and web pages. So it is cut to one line of 160 characters, without control, invisible or direction-changing characters, before it is stored. Each output still escapes it for its own format.
- **No verdict reads these facts.** They describe the advisory, not the user's code.
- **OSV still decides which alerts exist.** The stored ranges only answer which version fixes one.
- **They are recomputed from the snapshot every night,** with no network call and no model. A changed title, severity or range counts as a change worth a release. The gate fails a database that drops the table, or lacks facts for a vulnerability in its ledger.

## Consequences

- On the pinned snapshot, the facts cover every one of the 1,400,358 releases that OSV's advisories list as affected. The test suite checks the same property on generated ranges.
- The download grows from 9.0 to 9.7 MB (db-2026.12.19, rebuilt with the facts). Collecting the facts takes about 1.4 seconds.
- PatchSight 0.12.0 and earlier ignore the table. The first nightly after this change publishes a release even if OSV is quiet, because every entry is new.
- The derived data now includes text from the advisories, so the attribution says so (CC BY 4.0, design rule 14).
- **A fixed version is what the advisories say.** It may be missing from PyPI, or yanked, or need a newer Python. PatchSight names it and does not check that it installs.
