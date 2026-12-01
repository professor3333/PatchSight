# ADR 0011: The fix-commit locator agent, and why its tools are JSON actions

- **Status:** accepted
- **Date:** 2026-11-19

## Context

2,306 PyPI vulnerabilities link no fix commit on GitHub, so their alerts get no symbol data. The proposal's answer is a bounded agent (rule 8). The masked evaluation of [E7](../experiments.md#e7-locating-a-fix-commit-the-advisory-does-not-link) showed that deterministic heuristics are far from its targets:

| Variant | Exact commit | Wrong commit |
|---|---:|---:|
| The best heuristic | 25.0% | 47.0% |
| Target | 70% or more | 5% or less |

Of the heuristic's wrong commits, 64 of 94 were wrong choices within a correct release comparison, and 30 needed a wider search. (Measured on the newest 250 commits of each range; with whole ranges, 24.5% exact and 49.5% wrong, and 73 of 99 wrong choices within the comparison: see the 2026-11-29 section.) So the agent needs to choose better, by reading candidate diffs, and to search further, through commit search.

The proposal describes the agent as "our own code over native tool calling".

## Decision

`pipeline/locator/agent.py`: a loop of at most **8 steps** over four read-only tools.

- **The tools:**
  - **list references:** the advisory's references, with fix links hidden in the masked evaluation;
  - **compare two tags:** commits between two releases, with the first line of each message;
  - **search commits:** GitHub commit search within one repository;
  - **get a commit:** its message, its files, and the start of its Python changes.

  The task also states the package's repositories, its fixed versions, and the release comparisons computed from its tags.
- **Bounds (rule 8):**
  - **Hosts.** Every tool reads through the cached GitHub client, whose host is fixed to `api.github.com`; package metadata comes from `pypi.org`. No action takes a URL.
  - **Repositories.** Only those the package's PyPI metadata declares; any other is refused.
  - **Steps.** At most 8; then the run ends as *step cap*.
- **The verifier.** An answer stands only if the commit exists, sits between the last vulnerable and the first fixed tag, and touches non-test Python source. Otherwise it is *discarded*, which counts like an abstention, never as a found commit.
- **Untrusted text.** Advisory text, commit messages and code reach the model inside `<observation>` tags, neutralised so they cannot close them. The prompt (`prompts/locate_v1.md`, version `locate-v1`) says to treat them as data.
- **Actions are strict-schema JSON, not native tool calls.** At each step the model returns one object: the action, its arguments (null when unused), and a one-sentence reason. Three reasons:
  - **One path for every provider.** The extractor's client, limiter and strict-schema output already work on Groq and on llama.cpp (grammar-constrained). Native tool-call formats differ between them, and between models' chat templates.
  - **The grammar is the tool list.** The model cannot call a tool, or pass a field, that is not offered.
  - **Replay comes free.** Every step is a cached request over the plain message list, so a run replays exactly, which rule 8 asks for. A Kaggle run ships the GitHub answers it fetched, so a local replay sees the same data.

## Evaluation

The agent is scored on the frozen masked sample of E7 (`locator-agent-eval`), by the same harness as the heuristics, with the same targets: exact-commit accuracy of 70% or more and a wrong-commit rate of 5% or less. Its evaluation runs on Kaggle (`MODE = "locator"`), because 200 vulnerabilities of up to 8 steps exceed Groq's free daily quota.

It builds no records until it meets both targets. A wrong commit becomes a record of the wrong functions, and abstaining only costs coverage.

## Consequences

- **The proposal's "native tool calling" is not used.** The loop is still our own code with four tools and a step cap.
- **Commit search has its own rate limit** on GitHub (30 requests a minute). The client waits it out.
- **The Kaggle evaluation fits a session or resumes.** The notebook gives `locator-agent-eval` the session's remaining time (`--max-minutes`); no case starts after it, the results are always packaged, and a run that did not finish writes no report. Adding its zip as input to a second session replays the finished cases from the cache and continues.
- **The prompt is versioned and cached like the extractor's.** Changing it, or the tools' output format, misses the cache and is a new evaluated run.

## The first Kaggle run, 2026-11-22: not a result

The first evaluation on Kaggle (PatchSight `ccbf47a`) ran all 200 vulnerabilities, but GitHub refused the notebook's token: every tool call, and every tag listing behind the release comparisons, answered HTTP 401. The agent saw no repository and abstained on all 200. The run measures nothing about the agent, so it is not reported as a result; the evaluation is run again with a valid token.

The pipeline let it run for hours because a 401 was handled like any other HTTP error: the tools turned it into an observation for the model. Now a refused token is an error of its own (`AuthError`) that the tools let through, `locator-agent-eval` asks GitHub whether it accepts the token before the first case, and the notebook does the same at setup for every mode that reads GitHub.

## The second Kaggle run, 2026-11-29: stopped by the verifier

The second run (PatchSight `9f3bf44`, a valid token) stopped after 1 hour 42 minutes of cases. The agent answered with a Weblate commit, and the verifier asked GitHub for the release comparison `weblate-5.11.4...weblate-5.12`. GitHub refused it with HTTP 422 ("Sorry, this diff is taking too long to generate"), and it refuses every page of that range too. The tools already turn such an error into an observation for the model, but the verifier let it through, which ended the evaluation. The notebook packages its zip only after the run, so the session's answers were lost too.

Two changes follow, and one fix for a gap the same check exposed:

- **A range GitHub cannot list discards the answer**, with the reason, and the run goes on. The verifier cannot confirm the commit is between the releases, so the answer cannot stand (rule 8).
- **A long range is read in full.** GitHub's plain comparison lists only the newest 250 commits; 22 of the 174 comparisons in the local cache are longer, up to 1,989 commits. The verifier now pages through the older commits, 100 at a time, up to 3,000. Before, a correct fix in the older part of a long range was discarded.
- **The notebook keeps a failed run's work.** When a long step fails, the steps after it are skipped and the zip is still written, with the failure in its `run-info.json`; `import-kaggle-run` says so. Adding the zip as input to the next run resumes from it.

The heuristic baselines (E7) read only the newest 250 commits of each range too. They now read whole ranges, so the agent and its baseline are measured on the same ranges: baseline 9.0% exact and 66.0% wrong, ranked 24.5% exact and 49.5% wrong ([E7](../experiments.md#e7-locating-a-fix-commit-the-advisory-does-not-link)).

## Result, 2026-11-30

The third Kaggle run (PatchSight `fc18774`, Qwen3.8-27B Q4_K_M on llama.cpp `b12024`) finished all 200 vulnerabilities in one session ([report](../reports/locator-masked-v1-locate-v1-qwen3.8-27b-q4km.md)). A local replay from its answers, with 0 model calls, gives every outcome again.

| Locator | Exact commit | Wrong commit | Abstained |
|---|---:|---:|---:|
| The ranked heuristic (E7) | 24.5% | 49.5% | 26.0% |
| **The agent** | **40.0%** (80; 95% CI 33.5% to 46.9%) | **11.5%** (23; 7.8% to 16.7%) | 48.5% (97) |
| Target | 70% or more | 5% or less | |

**Both targets are missed, so the agent builds no records,** as decided above.

- **How each run ended:** 103 answers found and 50 discarded by the verifier; 28 abstentions; 18 runs out of prompt budget and 1 at the step cap.
- **Effort:** a median of 4 steps and 3 tool calls; 2,220,362 input and 78,177 output tokens over 978 model calls.

**The misses, read after scoring from the commits in the cache.** This explains the numbers; it does not score them again.

- **Wrong commits (23):**
  - 13 make the same change as a linked fix: 90% or more of its changed Python lines. In 6 of them the linked commit is outside the release range, so the release carries the change under another commit. In 4, both are inside. 3 cannot be checked from the cache.
  - 3 make part of the change, and 7 a different one.
- **Discarded answers (50):** 25 named a linked fix. 20 of those are not between the two release tags, and 5 touch no non-test Python code, so no record could come from them.
- **Budget (18):** the agent has the extractor's 4,600-token prompt budget, which Groq's limits set. The Kaggle server's context is 12,288 tokens. In 8 of the 18, the task alone (advisory text and references) was over the budget, so the agent never took a step.

**What could move it, none decided here.** This sample has now been read, so any of these needs a new decision and a fresh sample to measure on:

- Scoring the change rather than the SHA, with a rule for "the same change" declared first.
- A verifier that accepts a commit outside the release range when the release carries its change, which amends rule 8.
- A larger prompt budget for the agent on Kaggle.

**A second evaluation is declared in [ADR 0020](0020-locator-agent-v2-declared.md),** before anything was measured for it. It runs on a fresh sample of 200 (masked-v2), with these three changes and that scoring, on Kaggle. **Its result, 2026-12-01:** found 54.0% and wrong 9.0%, so both targets are missed again ([ADR 0020 result](0020-locator-agent-v2-declared.md#result-2026-12-01)).
