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

### In the scan

- **Each alert says what the bug is, how severe it is and the lowest version that fixes it:** the lowest version above the pinned one that an advisory names as fixed and none lists as affected. Final releases come before pre-releases. When the advisories name none, the report says so.
- **Each package with alerts gets one suggested upgrade.** One package often has several alerts with different fixes, so following them one at a time means upgrading more than once. The suggestion is the named fix that clears at least one of the alerts and that the fewest known vulnerabilities of the package affect, including those introduced after the pinned version. If some remain, it says how many. Suggestions that clear the most CALLED alerts come first.
- **Severity orders alerts within a verdict, never across verdicts.** Whether the code calls the vulnerable symbol stays the first question. This replaces the package order of [ADR 0022](0022-unknown-ranks-second.md) inside each group, so a pull-request comment that must leave rows out drops the least severe. An alert without a severity ranks between HIGH and MODERATE: what is not known must not sink to the end of a long list (design rule 3).
- **In a pull-request comment, detail gives way before rows do.** If not every row fits GitHub's limit, the titles go first, then each alert's other IDs. Severity and fix stay on every row. Titles appear only on CALLED rows.
- **The SARIF rules carry no `security-severity`.** GitHub [shows the highest scores first](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning), which would put a critical alert the code never imports above a CALLED one. The severity is in the message and in our own properties instead.

### Elsewhere

- **One version has one spelling.** Two advisories can write it as `26.2` and `26.2.0`. The shortest is shown, so every run shows the same one.
- **`patchsight explain`** shows the title, the severity and each package's affected and fixed versions, for a vulnerability without a record too. Ranges are PEP 440 specifiers, such as `>=2.6.0,<2.6.3`, without any that another one covers.
- **The explorer** shows the same. A package's page now lists every vulnerability of the package, worst first, where it used to list only those with a record.
- **The Hugging Face dataset** gains a table, `advisories.jsonl`, with one line per vulnerability and package.

## Consequences

- On the pinned snapshot, the facts cover every one of the 1,400,358 releases that OSV's advisories list as affected. The test suite checks the same property on generated ranges.
- The download grows from 9.0 to 9.7 MB (db-2026.12.19, rebuilt with the facts). Collecting the facts takes about 1.4 seconds.
- PatchSight 0.12.0 and earlier ignore the table. The first nightly after this change publishes a release even if OSV is quiet, because every entry is new.
- The derived data now includes text from the advisories, so the attribution says so (CC BY 4.0, design rule 14).
- **A fixed version is what the advisories say.** It may be missing from PyPI, or yanked, or need a newer Python. PatchSight names it and does not check that it installs.

Measured on the 20-project panel with today's OSV data (2,116 alerts on 283 distinct pinned packages), asking OSV and PyPI about every version named:

| Check | Result |
|---|---|
| Alerts with a fixed version named | 2,070 (97.8%) |
| … which PyPI has, not yanked | 2,061 (6 missing, 3 yanked) |
| … which OSV still matches to the same vulnerability | 2, both `langchain-community` 0.2.19: a withdrawn advisory that OSV's API still returns |
| Packages with an upgrade suggested | 280 of 283 |
| Alerts those upgrades clear | 2,095 (99.0%) |
| Upgrades said to leave nothing known | 273; OSV has no alert for any of them |
| Suggested versions PyPI has, not yanked | 279 of 280 (`transformers` 5.10.0 is yanked) |

Working out every upgrade took 0.2 seconds for the whole panel.

Against PatchSight 0.12.0 on the same database, all 3,815 alerts of the 20 projects keep their verdict, reason and evidence. The comments of the four largest projects leave out 340 rows in all, against 329 before: posthog's drops 4 UNKNOWN alerts and all 51 NOT_IMPORTED ones, where it used to drop 45 NOT_IMPORTED. The rows left out are the least severe of their group.
