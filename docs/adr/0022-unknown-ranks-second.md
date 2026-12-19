# ADR 0022: UNKNOWN ranks second, before the verdicts that say "not called"

- **Status:** accepted
- **Date:** 2026-12-12

## Context

Design rule 4 says to rank alerts and never hide one. The proposal left one part of the ranking open: where UNKNOWN goes relative to IMPORTED, NOT CALLED (open question 8). Its example lists UNKNOWN last.

The scanner followed that example. Every report listed alerts as CALLED, IMPORTED_NOT_CALLED, NOT_IMPORTED, UNKNOWN. That covers the text output, the JSON, the SARIF results and the pull-request comment. Two other parts of the CLI already ranked UNKNOWN second:

- **SARIF levels:** CALLED is an `error`, UNKNOWN a `warning`, and the other two a `note`.
- **`--fail-on unknown`** fails on UNKNOWN or CALLED, and never on the other two.

The list order matters most in the pull-request comment. Past GitHub's comment limit, the comment lists rows in that order and counts the rest as "N more". On the 20-project panel, with db-2026.12.11, 4 comments leave rows out:

| Project | Alerts | Left out |
|---|---|---|
| posthog | 78 CALLED, 212 UNKNOWN, 51 NOT_IMPORTED | 18 UNKNOWN; all 51 NOT_IMPORTED listed |
| langflow | 40 CALLED, 457 UNKNOWN | 258 UNKNOWN |
| jumpserver | 15 CALLED, 286 UNKNOWN | 8 UNKNOWN |
| awx | 65 CALLED, 224 UNKNOWN | 3 UNKNOWN |

In posthog's comment, the alerts a reader could skip were listed, and some that may be called were not. That is the wrong way round under design rule 3, which says to fail towards noise.

## Decision

**The order is CALLED, UNKNOWN, IMPORTED_NOT_CALLED, NOT_IMPORTED,** most urgent first, in every report.

- **UNKNOWN is second.** It means the scanner could not rule out a call: no symbol data, low-confidence data, or code it cannot follow. An alert that may be called ranks above any alert whose direct use was checked and found absent.
- **IMPORTED_NOT_CALLED comes before NOT_IMPORTED.** Both leave transitive use unanalysed. IMPORTED_NOT_CALLED means the package is used directly and only its vulnerable symbols are absent, so a code change can start calling them. NOT_IMPORTED means no direct use at all.
- **Within a verdict,** alerts stay in package, then advisory, order. *(Since 2026-12-19 the worst severity comes first: [ADR 0025](0025-advisory-facts-in-the-database.md#in-the-scan).)*
- **Verdicts and counts do not change.** No alert is hidden, and the SARIF levels and `--fail-on` stay as they were; the list order now agrees with them.
- **Evaluation reports keep the proposal's order** (`verdicts.VERDICTS`) for their tables, so committed panel and fixture reports still render byte for byte.

## Consequences

- **Long pull-request comments now leave out the least urgent rows:** first NOT_IMPORTED, then IMPORTED_NOT_CALLED, and UNKNOWN only after them. Measured on the same panel and database, posthog's comment lists all 212 UNKNOWN alerts and leaves out 28 NOT_IMPORTED rows. More rows go than before because those rows are shorter. The other three comments still leave out UNKNOWN rows, because they have nothing less urgent to drop. No verdict or count changed in any of the 20 projects.
- The README's example output, produced by the published CLI, keeps the old order until the next CLI release regenerates it (`scan-demo`).
- When the high tier is lifted ([ADR 0008](0008-withhold-high-confidence.md)), IMPORTED_NOT_CALLED alerts will appear. They will rank below every alert the scanner could not settle.
