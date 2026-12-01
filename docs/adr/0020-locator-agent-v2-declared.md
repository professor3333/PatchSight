# ADR 0020: The fix-commit locator, second evaluation, declared before measuring

- **Status:** accepted
- **Date:** 2026-11-30

## Context

The agent's first evaluation ([ADR 0011](0011-fix-commit-locator-agent.md#result-2026-11-30)) found the linked commit for 40.0% of the 200 masked vulnerabilities and a wrong one for 11.5%, against targets of 70% and 5%. Reading its misses after scoring showed three things:

- **13 of its 23 wrong commits make the same change as a linked fix,** under another commit: a cherry-pick to a release branch, or a squashed merge. A record is built from the definitions a fix changes, so these would give the same record. Exact-SHA scoring counts them as wrong.
- **25 of the 50 answers the verifier discarded named a linked fix.** 20 of those are not between the two release tags. The release carries the fix as another commit, so rule 8's range check cannot see it.
- **18 runs stopped at the prompt budget,** 8 before the first step. The agent has the extractor's 4,600 tokens, which Groq's limits set. Kaggle's server has a 12,288-token context.

That sample has now been read, so it can no longer measure a change made because of what it showed. This ADR declares a second evaluation on vulnerabilities not read yet, with every rule fixed before anything is measured on them.

## Decision

**One run of the agent on a fresh sample, with three changes, scored by a declared rule, reported as it comes out.** It runs on Kaggle (`locator-agent-eval --variant v2`, notebook `LOCATOR_VARIANT = "v2"`).

**The sample** (`benchmarks/locator/masked-v2.json`, pinned in `manifests/eval-sets.json`):

- 200 vulnerabilities, drawn as masked-v1 was (one package, a fixed version, fix commits linked on a repository the package's PyPI metadata declares).
- The same pinned OSV snapshot, seed 20261130, and **masked-v1's 200 left out**.

**The changes** (the model `Qwen3.8-27B` Q4_K_M and the prompt `locate-v1` stay the same):

1. **The verifier accepts a commit the release carries.** A commit outside the release range stands when a commit inside it:
   - names it in its message, as a cherry-pick's does, or has its first line (ignoring a leading branch tag such as "[4.2.x]" and a trailing pull-request number such as "(#123)");
   - and makes at least 90% of its changed lines in non-test Python source.

   At most three such commits are read per answer. The answer stays the commit the agent named. This amends rule 8 for this evaluation: "between the last vulnerable and the first fixed tag, or carried by a commit between them". Every other check stays: the commit must exist and touch non-test Python source, and an answer whose range GitHub cannot list is discarded.
2. **A prompt budget of 10,000 tokens,** within Kaggle's 12,288-token context and the 1,500-token answer.
3. **Scoring by the change as well as the SHA.**
   - A located commit is **found** when it is a linked commit, or when it makes at least 90% of a linked fix's changed lines in non-test Python source.
   - A line is its file's name (the last path part), whether it was added or removed, and its text without leading and trailing spaces. Blank lines are left out (`locator/changes.py`).
   - It is **wrong** otherwise, and **abstained** when no commit is located.
   - Exact-SHA rates are reported beside these, as before.

**The targets, unchanged:** found 70% or more, and wrong 5% or less, under the scoring above. The heuristic baselines are measured on the same sample and scored the same way.

**What follows from the result.** If both targets are met, building records from the agent's commits is a decision of its own, with its own ADR. If either is missed, the result is reported as it is, and the agent builds no records.

## Consequences

- **The 90% threshold and the line test were chosen after reading masked-v1's misses.** That makes masked-v1 design data for them, and only masked-v2 can measure them. On masked-v1, 13 of 23 wrong commits pass the threshold, and 7 make less than 30% of any linked fix's lines.
- **The same change is a looser match than the same commit.** A commit that makes most of a fix's lines among other changes counts as found, and so does a squashed merge that contains it. A revert does not, because a removed line and an added line are different lines.
- **The verifier's new path costs requests:** the range's commit list, which the range check already reads, and up to three commits.
- **masked-v1's numbers stand as reported.** They are not rescored under this ADR.

## Result, 2026-12-01

The Kaggle run (PatchSight `a87b873`, the commit that declared this evaluation; Qwen3.8-27B Q4_K_M on llama.cpp `b12024`) finished all 200 vulnerabilities in one session: 1,012 model calls over 2.84 hours ([report](../reports/locator-masked-v2-locate-v1-qwen3.8-27b-q4km.md)). A local replay from its answers, with 0 model calls, gives every outcome again.

Scored as declared above:

| Locator | Found | of which the same change | Wrong: a different change | Abstained |
|---|---:|---:|---:|---:|
| The heuristic baseline | 16.0% | 4 | 58.5% | 25.5% |
| The ranked heuristic | 32.5% | 10 | 43.5% | 24.0% |
| **The agent** | **54.0%** (108; 95% CI 47.1% to 60.8%) | 14 | **9.0%** (18; 5.8% to 13.8%) | 37.0% (74) |
| Target | 70% or more | | 5% or less | |

By exact SHA, the agent found 47.0% (94; 40.2% to 53.9%) and was wrong on 16.0% (32; 11.6% to 21.7%).

**Both targets are missed, so the agent builds no records,** as decided above. Neither confidence interval reaches its target.

- **How each run ended:** 126 answers kept and 37 discarded by the verifier; 33 abstentions; 3 runs out of prompt budget and 1 at the step cap.
- **Effort:** a median of 5 steps and 4 tool calls; 2,481,088 input and 80,862 output tokens.

**What each change did, read after scoring from the commits in the cache.** This explains the numbers; it does not score them again.

- **The verifier's new path (change 1)** accepted 6 answers outside the release range: 4 linked commits and 2 that make a linked fix's change, 5 of them Django's. It did not save the other 26 answers outside the range. 10 of those named a linked fix or made one's change:
  - in 8, the task had no release range at all, so nothing in it could carry the commit;
  - in 2, no commit in the range named the answer or shared its first line.

  The other 16 were other commits.
- **20 of the 200 tasks have no release range.** No pair of the repository's tags brackets a fixed version, so the verifier can accept no answer for them (rule 8). 9 of these runs abstained, and 11 answers were discarded.
- **The larger budget (change 2):** 3 runs stopped at the budget, 2 of them before the first step, against 18 and 8 on masked-v1.
- **Scoring by the change (change 3)** counted 14 of the 32 wrong commits as found.
- **The 18 wrong commits that remain:** 3 make part of a linked fix's change (66% to 88% of its lines), and 15 make a different change (under 30%). All 18 are inside the release range and touch non-test Python, so the verifier could not tell them from a fix.
- **The other discards:** 10 answers touch no non-test Python, 6 of them linked commits, so no record could come from them. One range was too long for GitHub to list.

**What this leaves.** The agent stays an evaluated component that builds no records, and records are built only from fix commits the advisory links. Both masked samples have now been read, so a third evaluation needs a new decision and a fresh sample. The wrong rate is the harder target. 18 of the 126 kept answers (14%) make a different change, and the verifier accepts them because they lie in the range and touch Python.
