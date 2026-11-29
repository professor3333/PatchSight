# ADR 0013: LLM extraction in the nightly

- **Status:** accepted
- **Date:** 2026-11-21

## Context

[ADR 0006](0006-nightly-pipeline.md) started the nightly pipeline fallback-only: no model call and no secret. Model picks came only from the Kaggle backfill, merged by hand. So:

- **New advisories get no picks** until someone runs an extraction by hand. About 8 PyPI vulnerabilities a day are new or change (week 1 measured 7.7 new ones a day).
- **Picks go stale.** When an advisory's inputs change, the nightly rebuilds its record and the old picks no longer apply. 26 picks were set aside this way by 2026-11-21.
- **The pipeline the proposal describes runs only in part.** Its nightly extracts, and the target "nightly dead-letter rate after retries below 2%" cannot be measured without it.

## Decision

After `update-db`, the nightly extracts the night's changed vulnerabilities and merges the picks into that night's release, before the import names and the gate.

- **What is extracted:** `nightly-targets` lists the night's rebuilt or new vulnerabilities that have a record, sorted, then the backlog (see the amendment below), **at most 25 a night**. At about 2,800 tokens a prompt, with repairs, that is roughly a third of Groq's 200,000-token daily cap for the model, so other work keeps the rest. Anything over the cap keeps the fallback record until a later night's backlog reaches it.
- **The model:** the `extractor` role, Qwen3.8-27B on Groq, with prompt `extract-v1`: the same prompt as the backfill. Groq does not publish the precision it serves the weights at. The [parity check](../reports/parity-dunlap-dev-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-qwen3.8-27b.md) found it the more inclusive of the two, and every record names the model that made its picks.
- **No second opinion yet.** While [ADR 0008](0008-withhold-high-confidence.md) withholds high confidence, a second opinion changes no published record; it would only spend the other model's quota. It is turned on with the rule that lifts ADR 0008.
- **A quota stop loses nothing.** Groq's daily cap can be reached mid-run, since its ledger also counts work done elsewhere. The live pass then stops cleanly, and a second, cache-only pass collects every answer that did come back. The merge takes those; the rest keep the fallback.
- **The merge stays an update.** `merge-llm` merges into the night's own version, so the release keeps "updated from" the previous one, and its notes gain a "Model picks extracted for this release" section.
- **The secret:** `GROQ_API_KEY`, a repository secret read only by the extraction step of `nightly.yml`. No workflow that runs on pull requests sees it. **Without it, the step is skipped** and the nightly is exactly the fallback-only pipeline of ADR 0006.
- **Traced.** The extraction writes its trace (`pipeline/trace.py`), kept with the night's reports. The dead-letter rate is read from it.

## Consequences

- A release can hold picks from two servings of the same model: the Kaggle backfill (Q4_K_M, llama.cpp) and the nightly (Groq). The two agreed on 47 of 55 dev reports; where they differed, Groq's set contained Kaggle's.
- Groq's JSON rejections (24% of calls on the first dev run) cost repair calls and some dead letters. Each one keeps the fallback, which is the safe direction.
- The nightly's runtime grows by about 30 seconds a vulnerability, so 15 minutes at most for 25, within its 330-minute limit. (Since Groq's output limit, about a minute each: see the amendment below.)
- The owner adds the secret. Until then, nothing changes.

## Amendment, 2026-11-21: the backlog

As first built, `nightly-targets` offered only the night's own changes. A vulnerability over the cap, or left unanswered by a quota stop, was carried unchanged the next night and never offered again, so the decision's "until a later run" did not hold. On the nights a builder revision rebuilt 84 to 89 vulnerabilities, about 60 would have kept the fallback until the next backfill.

- **The backlog.** After the night's changes, the targets continue with the vulnerabilities in the night's database whose records hold no model picks, whose fix changes definitions (ledger status `built`), and that the extracting model and prompt have not already failed on, **newest advisory first**. On db-2026.11.21 that was 994, of which 892 are in backfill shard 4; once shard 4 is merged, about a hundred remain.
- **Failed attempts are recorded in the release.** A dead letter, or a prompt with no candidates, keeps the fallback symbols, and the record's tier reason names the model and prompt that tried, for example `fallback: extraction by <model> (prompt extract-v1) failed: no valid answer after one repair`. The backlog skips it, so the quota is not spent on the same attempt every night. A rebuilt record starts without the note, and a new model or prompt tries again (ADR 0001: those are extraction inputs).
- **Only a release that will be published spends quota.** A run on a UTC date whose release already exists (a second run, or a rehearsal by dispatch) publishes nothing, so it skips extraction.
- **A night with no change in OSV still extracts the backlog, and publishes if it merged new picks.** This first said such a night extracts nothing, expecting a change almost every night (7.7 new vulnerabilities a day). But OSV's PyPI feed had no change from 2026-11-21 03:27 to 2026-11-22 11:14 UTC apart from four malicious-package reports, and two quiet nights left about a hundred vulnerabilities waiting. New picks are a change users can see, so they are published like one.
- The run's reports keep `nightly-targets.json`: the night's changes, the backlog and the targets chosen.

## Amendment, 2026-11-21: Groq's output limit

On 2026-11-21 Groq began enforcing **1,000 output tokens per minute** for `qwen/qwen3.8-27b`. A request whose output allowance is 1,500 tokens, as the extractor's was, is refused outright as "too large", even when its answer would be two tokens; an allowance of 1,000 is accepted (measured that day). The first night with extraction would have been refused on its first request. `gpt-oss-120b` still accepted 1,500.

- **The extractor asks for at most 1,000 output tokens.** `output_tokens_per_minute` on the model's config records the limit, and a config whose allowance exceeds it is refused at load. The prompt budget stays 4,600 tokens for every role, so prompts, and the Kaggle backfill's, are unchanged.
- **The client paces output.** Each request reserves its allowance in a 60-second window until its answer's real size is known. On this model that is about one request a minute, so a night of 25 takes about half an hour, well within the job's limit. Checked live: two extractions, 2 calls, 65 seconds, no refusal.
- **Longer answers would fail.** 3.2% of the backfill's answers (84 of 2,609) were over 1,000 tokens. Cut off, such an answer and its repair fail, and the record keeps the fallback with the failure named on it. That alone would put the nightly's dead-letter rate above the 2% target. It would also leave the record stuck, because the backlog does not retry a failure by the same model and prompt.
- **So the nightly's extractor is capped at 9 candidates a prompt.** This is the output-capacity cap of experiment E4 (105 output tokens per candidate, so 1,000 // 105 = 9), set on the Groq extractor role alone. In the backfill, 83 of the 84 long answers came from prompts with more than 9 candidates, and only 1 of 2,387 smaller prompts ran over. The cost: planned offline over all 3,505 PyPI vulnerabilities, 167 more prompts are cut (957 against 790), every one with more than 9 candidates. In the backfill so far, 43 of the newly cut prompts would have fitted. The 9 kept are chosen by BM25. Prompts that fit are identical under both roles. A cut prompt still gets the model's picks among what it shows, and the record still lists every changed definition. The Kaggle roles stay uncapped until #52, so the backfill and the benchmark runs are unchanged.

## Amendment, 2026-11-23: the night's answers are kept

The nightly kept its reports and trace but not its model answers, so a record it extracted could not be replayed anywhere: re-validating it under a new configuration, as a shadow database does, meant calling Groq again (design rule 12 asks for re-runs that are free and repeatable). The first shadow built without them carried the nightly's 50 records unchanged.

- **The night's response files go into its artifact** (`.cache/llm/<ab>/<key>.json`; never the usage ledger). They hold the model's answers, which the database already publishes as picks and rationales, and no prompt or third-party code.
- **`fetch-nightly` adds them to the local response cache**, taking only files whose name is their own cache key and whose content is an answer or a rejection, and never overwriting one already there.
- Artifacts expire after 90 days, so answers needed for longer are kept by fetching them in time.

**Checked on the first night with it, 2026-11-24** ([run](https://github.com/professor3333/PatchSight/actions/runs/45405184914)).

- **The answers are kept and imported.** The artifact holds the night's 29 answers: 25 vulnerabilities, 4 of them repaired. `fetch-nightly` added all 29 to the local cache.
- **They replay exactly, where the prompt matches.** Of the 25 vulnerabilities, 12 rendered the same prompt locally and replayed with no model call, all 12 with the night's own outcome.
- **The other 13 cannot replay against the pinned snapshot.** Their advisory text is new or has changed since the local OSV snapshot (2026-11-14), and the advisory text is part of the prompt, so the cache key differs. A shadow database therefore re-validates a nightly record only when its advisory reads the same in the shadow's snapshot as on its night; any other record keeps production's state, as before.

## Amendment, 2026-11-29: a prompt over the request limit is cut to fit

Since 2026-11-27 the client refuses to send a prompt over the provider's input limit for one request: Groq's 7,000 tokens. Such a prompt became a dead letter with no call made. That left the nightly's dead-letter rate at 4.4% (6 of 137 over 6 nights), against a target under 2%. 5 of those 6 were prompts over the limit. A prompt keeps its advisory whole and always keeps its first candidate, so an advisory with a long write-up, or one definition with hundreds of hunks, can pass any budget.

**Decision.** A prompt above the provider's input limit is cut until it fits (`prompt.render`, with `LLMConfig.input_bounds`), and marked truncated.
- **The size it is cut to:** at most the limit, less the output allowance and the repair note (5,600 tokens for Groq), so its repair round fits too.
- **The order of the cut:**
  1. The advisory's details are cut first, down to 2,000 characters at the least. Its summary stays whole, and a note says how much is not shown.
  2. Then the lines shown per hunk are halved, down to 10.
  3. Then the hunks shown per definition are halved, down to one. A definition then lists, and can cite, only the hunks it shows.
  4. Then the lines go down to one.
- **Candidates are still ranked against the whole advisory.** A shorter advisory leaves room under the budget, so a cut prompt can hold more candidates than before.
- **A prompt within the limit renders exactly as before,** and so does every prompt for a role without such a limit, the Kaggle ones. Their cached answers, the regression set (0 differences) and `make reproduce` are unchanged.

**Measured with 0 model calls,** on the 3,505 PyPI prompts as the nightly's extractor role renders them:
- 25 were over the limit, and all 25 now fit, at 4,539 to 5,600 tokens. No other prompt changes.
- 15 of the 25 had an advisory of 6,862 to 23,964 tokens, an exploit write-up larger than the whole limit.
- 2, both docassemble from one fix, had a definition with 270 hunks (18,574 tokens even at one line a hunk). They go from 24,221 and 24,257 tokens to 4,569 and 4,575, and now hold 5 and 3 candidates instead of 1.

**Checked live on 2026-11-29**, on the four that failed in the nightly and are in the pinned snapshot (both docassemble prompts, GHSA-vgf2-gvx8-xwc3 and GHSA-xvh5-g6gv-559v):
- All four got a valid answer, 2 at the first call and 2 after one repair.
- Each repair round fit under the limit.
- The six calls cost 31,522 tokens.
- Groq counted the largest cut prompt at 5,618 tokens, 18 more than our count, well within the 1,400 tokens of margin the repair allowance leaves.

The nightly's fifth such dead letter, GHSA-v2wp-frmc-5q3v, is newer than the snapshot and could not be rendered offline. Groq refused it at 7,270 tokens, so it is cut by the same rule.

**Consequences.**
- **The nightly's 6 dead letters would have been at most 1:** GHSA-j8g8-j4j7-8j54. Groq refused both its requests, for a reason the trace does not keep; the evaluation page thinks the same size limit likely. One in 137 is 0.7%, under the target.
- **The five records keep their failure note,** which keeps the nightly from trying the same model and prompt again (the backlog's rule). Their new answers have to be merged by hand.
- **A cut prompt shows less of the advisory or the diff.** It is marked truncated, so it can never be high confidence, which is already the case for every published record (ADR 0008).

