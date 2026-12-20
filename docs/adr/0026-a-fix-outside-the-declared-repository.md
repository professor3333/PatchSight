# ADR 0026: A fix outside the declared repository counts when the release ships its code

- **Status:** accepted
- **Date:** 2026-12-19

## Context

A linked fix commit was used only when it sits on the repository the package declares on PyPI. That keeps another project's fix out. `inventree` on PyPI is a client library, for example, and its advisories link fixes to the InvenTree server.

But a package's declared repository changes. `matrix-synapse` now declares `element-hq/synapse`, and its older fixes are on `matrix-org/synapse`. `ansible` declares the repository that assembles its releases, while its code was in `ansible/ansible`. Those fixes were thrown away, and the database said "the fix changes no Python code", which was not true.

In `db-2026.12.19`, 1,104 vulnerabilities had the status `no_python_fix` or `error`. Looking at each one's links again showed three faults:

| What was wrong | Vulnerabilities |
|---|---:|
| A linked fix outside the declared repository changes Python definitions, and none on it does | 100 |
| GitHub shows none of the linked commits or pull requests, yet the reason given was "no Python code" or "building the record failed" | 30 |
| One linked pull request could not be read, so the vulnerability's good commits were ignored | 3 |

## Decision

**A commit outside the declared repository counts when an affected release ships the code it changes.** Of the definitions the commit changes that existed before it, the newest affected release must define at least half, in the same modules. The release is the one the callers step reads ([ADR 0017](0017-stored-callers-mark-an-alert-called.md)).

- **It is only a second chance.** It applies when no linked commit on the declared repository changes Python code, so no existing record changes.
- **Without a readable release, nothing is accepted.** The alert stays UNKNOWN.
- **The record names the repository** its fix commit is on, as before.
- **The model sees the same definitions.** `pypi-extract` finds its candidates in the same step.

**The database gives the true reason when there is no record:**

- `other_repository`: the linked fix is in another repository, and changes no code this package ships. New.
- `no_resolvable_commit`: GitHub shows none of the linked commits. A link that cannot be read no longer hides the other links.
- `error`: something failed that may work later, such as a server error after every retry. Every update tries these again. A build that fails the same way again is not news, so it does not cause a release by itself.

The builder's revision goes to 3, so the next update builds the `no_python_fix` vulnerabilities again, once ([ADR 0001](0001-re-extract-only-when-inputs-change.md#amendment-2026-11-18-builder-revisions)).

## Measured before deciding

Each commit's changed definitions were looked up in the newest affected release. The limit of one half was fixed before looking.

| Commits | Judged | At least half shipped | Fewer, but some | None |
|---|---:|---:|---:|---:|
| On the declared repository, behind a random 300 published records | 303 | 244 (81%) | 6 | 53 |
| The same commits against another package's release | 320 | 0 | 0 | 320 |
| Outside the declared repository | 146 | 106 | 0 | 40 |

- **It keeps strangers out.** No commit matched another package's release. That test is easy, because unrelated packages rarely share module names, so the rejected commits were also read one by one. They are fixes to other projects: a server, an installer, a static analyser, an MCP server linked from a Pillow advisory.
- **It misses some good fixes.** 59 of 303 trusted commits fail it, 50 of them because no module could be matched: a wrapper package that ships no code of its own, or a layout the module rule does not read. As a second chance, a miss only leaves things as they were.
- **The limit hardly matters here.** Every commit outside the declared repository had at least half its definitions shipped, or none.

## Result

Building `db-2026.12.19` again:

- **54 vulnerabilities get their first record:** 26 for `ansible`, 15 for `matrix-synapse`, 2 for `snowflake-connector-python` and 11 others. 51 come from this rule and 3 from links no longer hidden. In a random 20, the changed functions fit the advisory's title in all 20.
- **81 get the right reason:** 51 `other_repository` and 30 `no_resolvable_commit`. No `error` is left.
- **No record is lost or changed.**

It matters most to projects that use Ansible or Synapse directly. In the six largest projects of the repository panel, one alert of 1,976 gains symbol data.

## Consequences

- The first nightly with this makes about 2,800 GitHub requests and reads 72 release files (537 MB). Later nights only look at what changed. This was expected to take two hours longer, at 1,000 requests an hour. In a trial run on Actions on 2026-12-20 the rate limit never made it wait: the update took 11 minutes and the whole run 24, with the same 54 new records and 81 corrected reasons.
- A fork's commit can now be used when an advisory links it and the release ships the code it changes. The records are low confidence, so a wrong one can only add noise.

## Alternatives considered

- **Keep a list of former repositories.** Exact, but someone has to maintain it, and it would not say whether a given commit concerns the package.
- **Accept a commit that is in the declared repository's history.** It works for a moved repository such as Synapse, but not for `ansible`, whose declared repository never held the code.
- **Accept every linked commit.** It would add the InvenTree server's functions to a client library that has none of them.
