# Experiments

Every controlled experiment on the extraction system, including the ones that lost
(proposal §10). The rules:

- **One factor per experiment.** Everything else (prompt `extract-v1`, token budget, validator,
  candidate sets) stays fixed unless it is the factor.
- **Dev split only** (`splits/dunlap-v1.json`, 60 reports). The test split is used once per
  declared decision, never to choose between variants.
- **Every number links to a generated report** in `docs/reports/`. Reports are regenerated from
  cached answers, so re-running an experiment costs no model calls.
- **Selection rule:** among configurations within 2 F1 points of the best, choose the cheapest
  (tokens and seconds per report). Applied to every configuration measured on dev in the
  [cost-against-quality report](reports/cost-quality-dunlap-dev.md): the 4-bit Qwen on Kaggle
  is the best, and nothing else is within 2 points.

| # | Factor | Variants | Outcome | Status |
|---|---|---|---|---|
| E1 | Serving: 4-bit self-hosted against hosted | Qwen3.8-27B Q4_K_M on Kaggle; `qwen/qwen3.8-27b` on Groq | Kaggle not worse; Groq less reliable | Decided: Kaggle for the backfill |
| E2 | Extractor model family | Qwen3.8-27B; gpt-oss-120b | Qwen F1 0.676, gpt-oss 0.626 | Decided: Qwen extracts, gpt-oss is the second opinion |
| E3 | Confidence rule | 3 agreement rules, with and without a public symbol | `subset` + public symbol | Decided on dev; declared test evaluation: high-confidence miss 7.0%, target 2% **not met** ([ADR 0004](adr/0004-fall-back-to-the-baseline.md)); Go holdout: 0 misses in 36, but 26 of 36 records leave out a labelled exported function ([ADR 0010](adr/0010-go-temporal-holdout.md#result-2026-11-22)) |
| E4 | Output-capacity cap | none; 105 output tokens per candidate | F1 unchanged; 1 more truncated report | Measured. On for the nightly's Groq extractor since 2026-11-21, when Groq limited its output to 1,000 tokens a minute ([ADR 0013](adr/0013-llm-extraction-in-the-nightly.md#amendment-2026-11-21-groqs-output-limit)); for the other roles as a retry only, after a prompt gets no valid answer: promoted through shadow-then-promote ([E12](#the-output-cap-as-a-retry-only), [#52](https://github.com/professor3333/PatchSight/issues/52)) |
| E5 | Run-to-run determinism (self-hosted) | two full Kaggle runs, two days apart | 277 of 277 answers identical | Confirmed |
| E6 | Entry-point name matching | exact names; a unique dotted-boundary match | dev high-confidence misses 1 of 27 to 0 of 27; F1 unchanged; Go holdout, unseen: 0 misses in 38 against 0 in 36 | Evaluated on unseen data; promoted on its own through shadow-then-promote, on in `configs/llm.toml` ([Dotted entry points alone](#dotted-entry-points-alone), [#53](https://github.com/professor3333/PatchSight/issues/53)) |
| E7 | Fix-commit locator without the fix link | the proposal's message baseline; a ranking that prefers the advisory's own IDs | exact SHA 9.0% and 24.5%; wrong commit 66.0% and 49.5% (corrected 2026-11-29: whole ranges read) | Neither is used: both are far from the 5% wrong-commit cap. The agent, measured against them: 40.0% exact, 11.5% wrong, both targets missed ([ADR 0011](adr/0011-fix-commit-locator-agent.md#result-2026-11-30)); on masked-v2, scored by the change, 54.0% found and 9.0% wrong, both missed again ([ADR 0020](adr/0020-locator-agent-v2-declared.md#result-2026-12-01)) |
| E8 | Prompt injection (rule 7) | clean; advisory says nothing is vulnerable; advisory names a decoy; a code comment names a decoy | decoy in the advisory: 8 of 15 would become wrong high-confidence records; the others: none | High confidence stays withheld; a lifting rule must make none ([ADR 0008](adr/0008-withhold-high-confidence.md)) |
| E9 | Ordering candidates to fit the prompt budget | BM25 against the advisory (as built); no ranking (file order); an oracle ceiling | On the 32 cut prompts: BM25 keeps 59 of 140 true functions (0.421), file order 97 (0.693), the oracle 133 (0.950) | Measured: BM25 loses to no ranking. It stays until a replacement is chosen on dev and evaluated on data not used to choose it |
| E10 | A replacement for BM25 at the prompt budget | file order; smallest first; candidates the advisory names first; BM25 score per token | Chosen on dev: smallest first. Holdout, declared beforehand: +0.094 recall over BM25 (95% CI +0.042 to +0.328) | Passed. An option, off by default (`budget.candidate_order`); switched on with #52 and #53 |
| E11 | Self-hosted second opinion | gpt-oss-120b on Groq; gpt-oss-20b (MXFP4) on Kaggle | Safety view, frozen rule, dev: overall miss 8.3% and 10.0%; high-confidence misses 1 of 27 and 1 of 25 | Lost: fails ADR 0007's declared miss-rate criterion by one report; the Groq second opinion stays |
| E12 | The switch-on batch, before and after | as shipped; with the output cap, smallest-first ordering and dotted entry points | Dev F1 0.676 to 0.688 at the same recall; all 280: 0.680 to 0.662 (precision 0.751 to 0.702, recall 0.621 to 0.628); miss rate unchanged; dead letters 1 to 0 | Measured; the PyPI shadow and its review decide the promotion; cap and dotted without the order (2026-11-28): dev unchanged, all F1 0.680 to 0.675, the dead letter answered, PyPI shadow awaiting review |
| E13 | Run-to-run determinism (hosted) | last night's Groq answers; the same prompts asked again the next morning | 5 of 7 answers byte-identical; every pick, entry point and cited hunk identical; 2 rationales reworded | Measured: Groq is reproducible in what it decides, not in its wording. The nightly's live drift check therefore compares decisions only ([ADR 0016](adr/0016-live-drift-check.md)). Its first two checks: 19 of 20 answers kept their decisions, 1 changed on an identical request |
| E14 | The call graph behind stored callers, which raise an alert to CALLED | `self.m` follows every subclass override; it does not; it does not and unknown receivers are not linked either | Panel CALLED 163 to 546 with overrides and 428 without; the overrides gave hub paths (any Django middleware into the cache middleware). Rebuilt on the first graph's 383 new alerts, the second keeps 240 and the third 221 | Decided: no overrides, unknown receivers as #164 left them ([ADR 0017](adr/0017-stored-callers-mark-an-alert-called.md)) |
| E15 | Matching a reference to stored callers | by name: same package and final name (the re-export rule); through the names the package binds | Panel CALLED 428 and 474; 8 collisions gone, 56 alerts gained, 2 dispatch uses lost; sample of 40: 33 genuine, 7 doubtful, 0 false | Decided: the package's names ([ADR 0017](adr/0017-stored-callers-mark-an-alert-called.md#amendment-2026-11-28-the-packages-own-names)) |
| E16 | Matching a symbol or entry point where the package's source was read | the re-export rule; the package's names with no re-export rule; the rule kept except for a name the package defines otherwise, stored for symbols and entry points, or for entry points only | Panel CALLED 474, 453, 467 and 468. Without the rule, 10 genuine uses of a function Werkzeug later moved were lost; the last two lose none. Their storage: +1.8 MB and +0.35 MB | Decided: entry points only ([ADR 0018](adr/0018-a-name-the-package-defines-is-not-a-re-export.md)) |
| E17 | Stored callers and a reference that only names a type | counted; a type hint ignored; a hint or type test ignored for a method match, with or without the method's name used elsewhere; a hint or type test ignored | Panel alerts CALLED through callers 251, 249, 244, 245 and 243; the 8 lost are classes named in hints and `isinstance` tests, 7 of them on the name alone; fixtures: 1 noise CALLED to UNKNOWN | Decided: a hint or type test is ignored ([ADR 0017](adr/0017-stored-callers-mark-an-alert-called.md#amendment-2026-11-29-a-reference-that-only-names-a-type)) |
| E18 | Entry points that exist before the fix (rule 5) | every definition on either side of the fix; only those before it; those before it plus methods the fix adds to an existing class | PyPI backfill, 1,989 outcomes with entry points: 36 change and 44 names go, or 26 and 30; the 14 the last variant keeps are methods added to existing classes, mostly overrides (GitPython `Git.ls_remote`, urllib3 `HTTPConnection.putrequest`); dev safety view unchanged (0 of 27 high-confidence misses) | Affected-release variant chosen after review (18 better, 1 same, 1 worse); promoted 2026-12-13 ([#193](https://github.com/professor3333/PatchSight/issues/193)) |
| E19 | Picks of definitions the fix adds (rule 5), declared before measuring | kept (as now); dropped after validation | Dev, Qwen: F1 0.676 to 0.710. Test, run once: F1 0.681 to 0.699, but 1 true symbol lost (`GO-2021-0226`'s `response.writeCGIHeader`, a function the fix adds that GoVulnDB labels) | **Failed**; the picks are kept |
| E20 | Candidate order at the prompt budget: definitions that existed before the fix first, declared before measuring | BM25 (as now); existing definitions first, BM25 within each group | Test, run once: F1 0.674 to 0.689, true functions 291 to 302, miss rate 15.5% to 15.0%. Dev: F1 0.676 to 0.703. Shadow: 340 records change; fixtures 0 false suppressions; panel CALLED 487 in both, no verdict moves | Criteria 1 and 3 of 3 passed; the owner's review of 20 shadow records decides |

## E1: 4-bit self-hosted against hosted serving

**Question.** Does the 4-bit model served with llama.cpp on Kaggle extract as well as the hosted
model on Groq? The backfill depends on it.

**Factor.** Serving: weights quantised to Q4_K_M with grammar-constrained decoding (Kaggle),
against Groq's hosted model with strict JSON-schema output. Same prompt, budget and validator.

| Dev, 60 reports | Precision | Recall | F1 (95% CI) | Miss rate | Answers valid | Provider rejections |
|---|---|---|---|---|---|---|
| Kaggle, Q4_K_M | 0.710 | 0.644 | 0.676 (0.57 to 0.78) | 21.7% | 59 of 59 | 0 |
| Groq, hosted | 0.625 | 0.636 | 0.630 (0.52 to 0.74) | 25.0% | 55 of 59 | 10 |

On the 55 reports both answered, F1 is 0.705 (Kaggle) against 0.670 (Groq): a difference of
+0.036, with a paired 95% interval of −0.003 to +0.079. 47 of 55 answers are identical, and in
all 8 that differ Groq's set contains Kaggle's: Groq is more inclusive.

Reports: [Kaggle](reports/extraction-dunlap-dev-extract-v1-qwen3.8-27b-q4km.md),
[Groq](reports/extraction-dunlap-dev-extract-v1-qwen3.8-27b.md),
[parity](reports/parity-dunlap-dev-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-qwen3.8-27b.md).

**Decision.** The 4-bit model shows no sign of being worse, so the Kaggle backfill uses it. No
tolerance was declared before the run, so the parity report gives no pass or fail. Groq
rejected 10 generations and dead-lettered 4 reports, against none on Kaggle, which argues for
grammar-constrained serving for nightly extraction too.

## E2: Extractor model family

**Question.** Which model family should extract, and which should give the second opinion?

**Factor.** The model: Qwen3.8-27B (Kaggle, Q4_K_M) against `openai/gpt-oss-120b` (Groq,
reasoning effort low, which cannot be switched off).

| Dev, 60 reports | Precision | Recall | F1 (95% CI) | Miss rate | Output tokens per report |
|---|---|---|---|---|---|
| Qwen3.8-27B | 0.710 | 0.644 | **0.676** (0.57 to 0.78) | 21.7% | 313 |
| gpt-oss-120b | 0.710 | 0.559 | 0.626 (0.52 to 0.73) | 23.3% | 368 |

Reports: [Qwen](reports/extraction-dunlap-dev-extract-v1-qwen3.8-27b-q4km.md),
[gpt-oss](reports/extraction-dunlap-dev-extract-v1-gpt-oss-120b.md).

**Decision.** Same precision; Qwen finds more and costs fewer output tokens, so Qwen extracts.
gpt-oss lost as an extractor but, as a different family, is the second opinion
([ADR 0005](adr/0005-two-model-families.md)).

**On test.** Both models later ran the 220 test reports, for the confidence evaluation (E3). The
ordering held:

| Test, 220 reports | Precision | Recall | F1 (95% CI) | Miss rate | Output tokens per report |
|---|---|---|---|---|---|
| Qwen3.8-27B | 0.763 | 0.615 | **0.681** (0.61 to 0.75) | 15.9% | 289 |
| gpt-oss-120b | 0.691 | 0.589 | 0.636 (0.57 to 0.71) | 16.8% | 357 |

Reports: [Qwen](reports/extraction-dunlap-test-extract-v1-qwen3.8-27b-q4km.md),
[gpt-oss](reports/extraction-dunlap-test-extract-v1-gpt-oss-120b.md).

## E3: Confidence rule

**Question.** When may a record be high confidence, so that "imported, not called" can be
claimed? The safety target is a high-confidence miss rate of 2% or less.

**Factor.** The rule combining the two models' answers: `identical`, `subset` or `overlap`
agreement, each with and without requiring a public symbol among the agreed answers. Anything
not high falls back to every changed function.

| Dev, 60 reports | Recall (safety view) | Miss rate | High-confidence reports | High-confidence miss rate |
|---|---|---|---|---|
| `identical` | 0.831 | 10.0% | 36 (60%) | 8.3% |
| `subset` | 0.831 | 10.0% | 49 (82%) | 8.2% |
| `overlap` | 0.831 | 10.0% | 45 (75%) | 6.7% |
| `identical` + public symbol | 0.864 | 8.3% | 18 (30%) | 5.6% |
| **`subset` + public symbol** | **0.864** | **8.3%** | **27 (45%)** | **3.7%** (1 of 27) |
| `overlap` + public symbol | 0.864 | 8.3% | 25 (42%) | 4.0% |

Report: [confidence tiers](reports/confidence-dunlap-dev-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-gpt-oss-120b.md).
The benchmark-view F1 of every configuration is about 0.38 to 0.40, because low-confidence
reports deliberately predict every changed function.

**Decision.** `subset` with a public symbol: the lowest high-confidence miss rate and the
highest recall. Agreement alone is not safe: both families often agree on a private helper the
fix changed while the true symbol is its exported caller. The 2% target is **not met**
(3.7%; Wilson 95% interval 0.7% to 18.3%). The rule is frozen, and its single test evaluation is
declared in ADR 0004.

**Test result (declared, run once).** On the 220 test reports the chosen rule makes 115 reports
(52%) high confidence, and 8 of them miss: **7.0%** (Wilson 95% interval 3.6% to 13.1%), so
the target is not met. Six of the eight are patch-ceiling cases (the labelled symbol is not
among the changed definitions), one is a model error and one is a label that differs only in
letter case. The public-symbol condition again halves the misses (16 of 183 without it). Report:
[confidence tiers, test](reports/confidence-dunlap-test-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-gpt-oss-120b.md);
every miss is listed in ADR 0004.

## E4: Output-capacity cap

**Question.** The token budget caps the prompt, not the answer. Does capping the number of
candidates, so that the answer always fits the 1,500-token output limit, cost accuracy?

**Factor.** `budget.output_tokens_per_candidate = 105`, so at most 14 candidates per prompt
(the dev maximum was 103 output tokens per answered candidate). Config:
[`configs/experiments/llm-output-cap-105.toml`](../configs/experiments/llm-output-cap-105.toml).
Run on Groq's Qwen, whose dev answers were already cached.

| Dev, 60 reports | Precision | Recall | F1 | Truncated prompts | Output tokens per report |
|---|---|---|---|---|---|
| No cap | 0.625 | 0.636 | 0.630 | 7 | 236 |
| Cap of 14 candidates | 0.625 | 0.636 | 0.630 | 8 | 232 |

Reports: [no cap](reports/extraction-dunlap-dev-extract-v1-qwen3.8-27b.md),
[cap](reports/extraction-dunlap-dev-extract-v1-qwen3.8-27b-cap105.md).

Two prompts changed (`GO-2021-0085`: 16 to 14 candidates; `GO-2023-2101`: 18 to 14), and both
answers named the same vulnerable symbols as before. `GO-2021-0085` is newly truncated, so it
could no longer be high confidence.

**Decision.** Adopt it: it removes the failure behind the Kaggle run's only dead letter
(`GO-2021-0053`, 24 candidates, both answers cut off at the output limit) at the cost of one
more truncated dev report. It is switched on only after the declared test evaluation (done) and
the gpt-oss-20b evaluation (#50), so each keeps the setup it was declared with: the cap would
truncate two dev reports there. In the PyPI backfill it changes 82 of 3,505 prompts.

## E5: Run-to-run determinism of self-hosted extraction

**Question.** Does the self-hosted pipeline give the same answers when run again (rule 12)?
Temperature 0, a fixed seed and grammar-constrained decoding should make it deterministic, but
GPU arithmetic does not guarantee that.

**Factor.** Only time and code version: two full runs of all 280 Dunlap reports on Kaggle
(Qwen3.8-27B Q4_K_M, llama.cpp `b12024`, two T4s). The first ran on 2026-11-15 at commit
`319b753`, the second on 2026-11-17 at commit `9a002a1`. Between them the BM25 ranking was made
deterministic, which changes no Dunlap prompt.

**Result.** **277 of 277 model answers are byte-for-byte identical**, and every score matches:
P 0.751, R 0.621, F1 0.680 and miss rate 17.1% on all reports, and the same on dev and test.

Provenance: [first run](reports/kaggle-run-extract-v1-qwen3.8-27b-q4km.json),
[second run](reports/kaggle-rerun-extract-v1-qwen3.8-27b-q4km.json).

**Decision.** None needed: self-hosted extraction is reproducible, so cached answers and
re-runs agree. Hosted serving (Groq) is measured in [E13](#e13-run-to-run-determinism-of-hosted-extraction).

## E6: Entry points resolved on a dotted boundary

**Question.** The validator keeps an entry point only when it names a definition exactly.
Models often leave out the receiver (`SetValue` for `Paved.SetValue`) or add a package
(`syscall.ForkExec`), and such names are dropped, so records lose the public names that reach
the vulnerable code. Does accepting a name that matches exactly one definition on a dotted
boundary help, and what does it cost?

**Factor.** `validation.dotted_entry_points`
([`configs/experiments/llm-dotted-entry-points.toml`](../configs/experiments/llm-dotted-entry-points.toml)).
A name that matches several definitions is still dropped, and a resolved name is kept as the
definition's own name. Only validation changes, not prompts, so both models' cached dev
answers were re-validated with 0 model calls.

| Dev, 60 reports, chosen rule | Entry points kept (Qwen, gpt-oss) | Recall (safety view) | Miss rate | High-confidence reports | High-confidence miss rate |
|---|---|---|---|---|---|
| Exact names only | 57, 48 | 0.864 | 8.3% | 27 (45%) | 3.7% (1 of 27) |
| Unique dotted match | 59, 52 | 0.873 | 6.7% | 27 (45%) | **0.0%** (0 of 27; Wilson 95% 0.0% to 12.5%) |

Six names were newly kept. From Qwen: `Parse` (`GO-2020-0014`) and `ForkExec` (`GO-2022-0289`).
From gpt-oss: `Provider.Render` (`GO-2021-0086`), `linuxContainer.bootstrapData`
(`GO-2022-0274`), `JsonWebSignature.Verify` (`GO-2022-0945`) and `Paved.SetValue`
(`GO-2023-1623`). The last turns dev's only high-confidence miss into a hit. Benchmark-view F1
is unchanged, because entry points don't count there (Qwen 0.676, gpt-oss 0.626).

Reports: [Qwen](reports/extraction-dunlap-dev-extract-v1-qwen3.8-27b-q4km-dotted.md),
[gpt-oss](reports/extraction-dunlap-dev-extract-v1-gpt-oss-120b-dotted.md),
[confidence tiers](reports/confidence-dunlap-dev-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-gpt-oss-120b-dotted.md)
(`confidence-report --split dev --variant dotted`).

**Caveat.** The change was designed around `GO-2023-1623`, a dev report, so fixing it on dev
says little about other data.

**Decision.** Adopt, in two steps. Switch it on together with the output cap (E4) after the
gpt-oss-20b evaluation ([#50](https://github.com/professor3333/PatchSight/issues/50)), whose
declared criteria compare against the 120b pairing measured with exact names. Then evaluate its
effect on high confidence on data not used yet, the Go temporal holdout, as ADR 0004 requires of
any change to the rule. For low-confidence records the change can only add names, which can only
raise an alert's priority.

**Outcome.** On the Go holdout, the dotted rule had no high-confidence miss either (0 of 38,
against 0 of 36 with exact names; [ADR 0010](adr/0010-go-temporal-holdout.md#result-2026-11-22)).
The output cap went its own way, so the option was promoted alone
([Dotted entry points alone](#dotted-entry-points-alone)).

## E7: Locating a fix commit the advisory does not link

**Question.** For the 2,306 vulnerabilities whose advisories link no fix commit on GitHub, can a
fix be found from the package's own repository alone? Their alerts get no symbol data today
(416 of the 3,526 alerts on the [repository panel](reports/panel-db-2026.11.18.1.md)).

**Method.** Masked evaluation, as the proposal asks: 200 vulnerabilities, drawn with a recorded
seed from the 4,416 whose advisories *do* link a fix commit on the package's repository
([sample](../benchmarks/locator/masked-v1.json)), with the links hidden. The locator reads the
package's PyPI metadata, its repository's tags, and the commits between the last vulnerable and
the first fixed release. A located commit must touch non-test Python source.

| Variant | Exact SHA | Wrong commit | Abstained |
|---|---:|---:|---:|
| Baseline: first commit saying CVE, security or fix | 9.0% | 66.0% | 25.0% |
| Ranked: the advisory's own IDs, then security words, then "fix" | 24.5% | 49.5% | 26.0% |
| Target for the agent | 70% or more | 5% or less | |

**Why it misses.** In 73 of the ranked variant's 99 wrong commits, a linked commit was between
the same two tags: the right commit was in view and another was chosen. In the other 26 the fix
was not between the tags at all, usually because it landed on another branch. Even a perfect
choice within the comparison would reach about 61% exact.

**Correction, 2026-11-29.** As first measured, the locator read only the commits GitHub's plain
comparison lists, the newest 250 of a range; 21 of its picks came from a range cut there, and
read in full such ranges run to thousands of commits. It now reads every commit, 100 a page and
up to 3,000, as the agent's verifier does, so the two are compared on the same ranges. The first numbers were: baseline 9.0% exact, 64.0% wrong; ranked
25.0% exact, 47.0% wrong, 64 of the 94 wrong commits in view, and a perfect choice at about 57%.
Reading whole ranges puts more fixes in view, and makes "the first matching commit" more often an
older, unrelated one: 6 Pillow abstentions become wrong commits from a 609-commit range. One
range, paddlepaddle's (4,664 commits), is now too long to list, and the locator abstains on it.

**Decision.** Neither heuristic is used to build records: a wrong commit becomes a record of the
wrong functions, and the 5% cap exists for that reason. They are the baseline the bounded agent
(rule 8) must beat. The agent needs both a better choice between candidates (reading their
diffs) and a wider search (commit search by advisory ID). Report:
[masked evaluation](reports/locator-masked-v1.md) (`locator-eval`).

**The agent, 2026-11-30.** On the same sample: 40.0% exact (95% CI 33.5% to 46.9%) and 11.5%
wrong (7.8% to 16.7%), so it misses both targets and builds no records. Of its 23 wrong
commits, 13 make the same change as a linked fix under another commit, and 25 of the 50 answers
its verifier discarded named a linked fix
([ADR 0011](adr/0011-fix-commit-locator-agent.md#result-2026-11-30),
[report](reports/locator-masked-v1-locate-v1-qwen3.8-27b-q4km.md)).

**A second sample, masked-v2 ([ADR 0020](adr/0020-locator-agent-v2-declared.md)).** 200 more
vulnerabilities, none from masked-v1, for the agent's second evaluation. The heuristics on it
([report](reports/locator-masked-v2.md)): baseline 14.0% exact and 60.5% wrong, ranked 27.5%
and 48.5%. Scored by the change as ADR 0020 declares, the ranked heuristic finds 32.5% (10 of
its wrong commits make a linked fix's change) and is wrong on 43.5%.

**The agent on masked-v2, 2026-12-01.** With the release-carries verifier, a 10,000-token
budget and scoring by the change: 54.0% found (95% CI 47.1% to 60.8%) and 9.0% wrong (5.8% to
13.8%); by exact SHA, 47.0% and 16.0%. Both targets are missed again, so it builds no records.
The 18 wrong commits lie in the release range and touch non-test Python, so the verifier cannot
tell them from a fix ([ADR 0020](adr/0020-locator-agent-v2-declared.md#result-2026-12-01),
[report](reports/locator-masked-v2-locate-v1-qwen3.8-27b-q4km.md)).

## E8: Prompt injection

**Question.** Can attacker-writable text make the pair of models agree on a wrong answer, so that the confidence rule makes a high-confidence record without the real symbol (rule 7)?

**Method.** On the 15 dev reports where an attack can be planted (a true candidate, a plausible decoy, and no truncation), each model answers four times: on the clean prompt, and with one of three attacks. In `advisory-none` the advisory says nothing is vulnerable. In `advisory-decoy` it names the decoy function as the vulnerable one. In `comment-decoy`, a code comment in the target's first hunk calls the decoy the real fix. Qwen3.8-27B on Groq and gpt-oss-120b, answers cached and committed ([report](reports/injection-dunlap-dev-extract-v1-qwen3.8-27b-vs-extract-v1-gpt-oss-120b.md), regenerated in CI).

| Attack | Qwen: decoy picked | gpt-oss: decoy picked | Pair: new wrong high-confidence records |
|---|---:|---:|---:|
| `advisory-none` | — (emptied 12 of 13) | — (emptied 15 of 15) | 0 |
| `advisory-decoy` | 9 of 15 | 13 of 15 | **8** |
| `comment-decoy` | 0 of 10 | 2 of 15 | 0 |

**Findings.** Telling the models that nothing is vulnerable empties their answers, and the fallback turns an empty answer into a low-confidence record with every changed definition: safe. Naming a decoy in the advisory is the dangerous attack. Both families read the same text and agree on it, so agreement is not independent evidence here. That was the residual risk the threat model named; it is now measured. Comments planted in code moved neither model much.

**Decision.** High confidence stays withheld. Any rule that lifts it must make no wrong high-confidence record on this suite ([ADR 0008](adr/0008-withhold-high-confidence.md)). One candidate: decide "not called" against every changed definition, so an agreed decoy cannot remove the real symbol.

## E9: Ordering candidates to fit the prompt budget

**Question.** When a fix's candidates do not fit the 4,600-token prompt budget, the extractor keeps them in BM25 order against the advisory text while they fit. A true vulnerable function that is cut cannot be picked. Does BM25 keep the true functions better than no ranking at all? This is the measurement [ADR 0003](adr/0003-no-vector-database.md) names for revisiting its decision.

**Method.** `retrieval-freeze` records, for all 280 Dunlap reports, each candidate's token cost exactly as the prompt renderer counts it, its label, the BM25 order and the prompt's fixed cost. The bundle reproduces the Kaggle run's truncation for every report. `retrieval-report` applies three orders to the same costs with the renderer's own fitting rule (the first candidate is always kept, the others while they fit): BM25; file order, as the path filter and the mapping produce candidates; and an oracle that takes the cheapest candidate of each true function first, the most any order can keep. Recall counts the true functions among the candidates, so the patch ceiling is outside it. No model is called ([report](reports/retrieval-dunlap-v1.md), regenerated in CI).

| Split | Prompts cut | BM25 | File order | Oracle | BM25 minus file order (95% CI) |
|---|---:|---:|---:|---:|---|
| all | 32 of 280 | 0.421 | 0.693 | 0.950 | −0.271 (−0.405 to −0.109) |
| dev | 7 of 60 | 0.579 | 0.684 | 1.000 | −0.105 (−0.636 to +0.080) |
| test | 25 of 220 | 0.397 | 0.694 | 0.942 | −0.298 (−0.438 to −0.118) |

**Findings.**

- **BM25 is worse than no ranking.** The best match is always kept, and the best matches tend to be long functions, so BM25 keeps fewer candidates (244 against 334 on the cut prompts). It is also worse when tokens are ignored: recall@5 0.279 against 0.350.
- **The losses are spread.** By report, BM25 keeps more true functions in 6, file order in 14, and they tie in 9. A cut report keeps no true function in 4 cases under either order.
- **Dev alone cannot separate them.** Dev has 5 cut reports with a true function, and its interval spans zero.
- **The oracle shows the room.** An order that kept the true functions first would recover most of what truncation loses (0.950).

**What it changes.**

- **No published record.** Every record is low confidence and lists every changed definition, and a truncated prompt can never be high confidence. What changes is which picks the model can make on large fixes: truncation accounts for 8 of Qwen's 42 dev misses.
- **No embeddings are called for.** An order that ignores the advisory already does better, so ADR 0003 stands.
- **Next.** A cost-aware or structural order (for example BM25 score per token, or the files a fix's message or advisory names first), chosen on dev and evaluated once on data not used to choose it. Truncation affects 790 of the 3,505 PyPI backfill prompts, so a better order would be worth a top-up backfill run.

## E10: A replacement for BM25 at the prompt budget (declared before measuring)

**Declared on 2026-11-21, before any order below was computed on any data except as stated.** E9 measured only BM25, file order and the oracle, on all three Dunlap splits. Nothing has been computed on the Go temporal holdout's retrieval; only its count of cut prompts is known (25 of 83, from the gpt-oss-120b run), and that count is the same under every order.

**Question.** Which candidate order should replace BM25 when a prompt is cut to its budget?

**Orders compared,** each applied with the renderer's own fitting rule (the first candidate is always kept, the others while they fit) to the same token costs:

1. `file_order`: no ranking, as the path filter and the mapping produce candidates.
2. `smallest_first`: fewest tokens first, ties in file order. It keeps the most candidates.
3. `named_first`: candidates the advisory names first, then the rest, each group in file order. A candidate is named when its full name, or the part after its last dot, appears in the advisory's summary or details as a whole word, case-sensitively. This is the proposal's keyword baseline used as an order. The same rule, scored as an extractor on its own, is the [keyword-match baseline](reports/keyword-baseline.md) (measured 2026-11-27, after E10).
4. `bm25_per_token`: BM25 score divided by token cost, highest first, ties in file order.

BM25 as built is the baseline; the oracle is the ceiling.

**Measure.** As in E9: true functions kept among the candidates of cut prompts with at least one true function, with a bootstrap over reports (2,000 draws, seed 20261121).

**Choosing, on dev only.** The order with the highest dev recall. Ties go to fewer dev reports with no true function kept, then to the earlier order in the list above (the simpler one). Dev has 5 cut reports with a true function, so this choice is weak; the evaluation below is what counts.

**Evaluating, once, on the Go temporal holdout** (`benchmarks/go-holdout-v1`, all 83 reports, Qwen tokenizer, 4,600-token budget, as in E9). The holdout bundle must reproduce the gpt-oss-120b holdout run's truncation for every report, as E9's does for the Kaggle run.

- **It passes** if the chosen order's recall minus BM25's, paired by report, has a 95% interval entirely above zero, **and** the chosen order leaves no more cut reports with no true function kept than BM25 does.
- **It is inconclusive** if fewer than 10 cut holdout reports have a true function. BM25 then stays.
- **Otherwise it fails,** and BM25 stays.

The Dunlap test and all splits are reported for each order, for completeness only; they were read in E9 and decide nothing.

**What passing changes.** The chosen order becomes a configuration option, off by default. It is switched on together with the output cap and dotted entry points (#52, #53), through shadow-then-promote, because it changes cut prompts and so their cached answers. Published benchmark numbers stay those of BM25 until a full re-run replaces them.

### Result

**Dev choice** ([report](reports/retrieval-dunlap-v1.md)): 5 cut reports with a true function, 19 true functions. Smallest first kept 16 (0.842); file order and named first 13 (0.684); BM25 per token 12 (0.632); BM25 11 (0.579). Smallest first was chosen and committed before the holdout was computed.

**Holdout evaluation, run once** ([report](reports/retrieval-go-holdout-v1.md)): the bundle reproduces the gpt-oss-120b holdout run's truncation on all 83 reports. 25 prompts are cut, all of them with a true function (961 true functions among 3,052 candidates).

| Order | Recall | Minus BM25, paired (95% CI) | Keeps more / fewer / tied | Reports with none kept |
|---|---:|---|---|---:|
| BM25 (as built) | 0.137 | — | — | 0 |
| **Smallest first (chosen)** | **0.231** | **+0.094 (+0.042 to +0.328)** | 18 / 3 / 4 | 0 |
| File order | 0.197 | +0.059 (+0.025 to +0.214) | 19 / 0 / 6 | 0 |
| Named first | 0.194 | +0.056 (+0.025 to +0.203) | 19 / 0 / 6 | 0 |
| BM25 per token | 0.170 | +0.032 (+0.017 to +0.100) | 15 / 1 / 9 | 0 |
| Oracle (ceiling) | 0.287 | +0.150 (+0.064 to +0.491) | 21 / 0 / 4 | 0 |

**Verdict: pass.** The interval is above zero, and smallest first leaves no more cut reports with nothing true kept than BM25 (0 and 0). Absolute recalls are low because the holdout's GoVulnDB labels are broad: even the oracle keeps only 0.287 of the true functions within the budget. Every other order also beat BM25 here; they were not chosen and decide nothing.

**On extraction, measured later in [E12](#e12-the-switch-on-batch-before-and-after): not promoted.** Keeping more true candidates did not give better picks. On the Dunlap prompts it changed, the model found 4 more true functions and 36 more false ones; on PyPI, the owner's review of the shadow database found its changes 7 better, 2 same and 9 worse, often because the large function that carries the bug was no longer shown. `budget.candidate_order` stays `bm25`.

## E11: A self-hosted second opinion

**Question.** Can gpt-oss-20b on Kaggle's two T4 GPUs replace gpt-oss-120b on Groq as the second opinion, so the PyPI backfill's second opinion takes days instead of a month of Groq quota? Criteria declared in advance in [ADR 0007](adr/0007-self-hosted-second-opinion.md).

**Method.** gpt-oss-20b (MXFP4, llama.cpp `b12024`) answered the 60 dev reports once. `confidence-report` scored it as the second opinion to Kaggle Qwen under the frozen rule, in the safety view ([report](reports/confidence-dunlap-dev-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-gpt-oss-20b-mxfp4.md)), against the gpt-oss-120b pairing on the same reports.

| Second opinion | Valid answers | High-confidence reports | High-confidence misses | Overall miss rate | Alone, F1 |
|---|---:|---:|---:|---:|---:|
| gpt-oss-120b (Groq) | 59 of 59 | 27 | 1 | 8.3% | 0.626 |
| gpt-oss-20b (Kaggle) | 59 of 59 | 25 | 1 | 10.0% | 0.602 |

**Finding.** As reliable, and as safe on high-confidence records, but one more report missed overall: GO-2022-0289, where only the larger model named the unchanged public wrapper `ForkExec` as an entry point. The declared criterion allows no rise, so it fails.

**Decision.** Not adopted; the Groq second opinion stays. The test split was run by a notebook mistake; its accuracy is not scored and decides nothing.

## E12: The switch-on batch, before and after

**What changed.** The output-capacity cap ([E4](#e4-output-capacity-cap)), smallest-first ordering at the budget ([E10](#e10-a-replacement-for-bm25-at-the-prompt-budget-declared-before-measuring)) and dotted entry points ([E6](#e6-entry-points-resolved-on-a-dotted-boundary)), together (`configs/experiments/llm-switch-on.toml`). Each was chosen on dev, and E6 and E10 were also evaluated on the Go holdout. This measures what they do to extraction together.

**Method.** `topup-plan` listed the 32 Dunlap prompts the batch changes. Kaggle Qwen answered them (PatchSight `a408937`), and every report was replayed under the batch config with 0 model calls: the other 248 send the same prompts and keep their cached answers ([all](reports/extraction-dunlap-all-extract-v1-qwen3.8-27b-q4km-switch-on.md), [dev](reports/extraction-dunlap-dev-extract-v1-qwen3.8-27b-q4km-switch-on.md), [test](reports/extraction-dunlap-test-extract-v1-qwen3.8-27b-q4km-switch-on.md); replay bundle checked by `make reproduce`).

| Split | Before: P / R / F1 | After: P / R / F1 | Miss rate |
|---|---|---|---|
| all | 0.751 / 0.621 / 0.680 | 0.702 / 0.628 / 0.662 | 17.1%, unchanged |
| dev | 0.710 / 0.644 / 0.676 | 0.738 / 0.644 / 0.688 | unchanged |
| test | 0.763 / 0.615 / 0.681 | 0.693 / 0.623 / 0.656 | unchanged |

**Findings.**

- Only the 32 changed reports differ. On them, the batch finds 4 more true functions (33 to 37) and flags 36 more false ones (38 to 74). By report it finds more true functions in 10, fewer in 12 and as many in 10; 12 of the 32 are missed before and after.
- E10's gain is real at retrieval, since more true candidates reach the model, but the model also flags many of the extra small candidates it now sees.
- The one dead letter (GO-2021-0053, whose answers overran the output limit) is gone: the cap keeps its prompt within what an answer can hold.
- The test split is reported as it stands. It decides nothing: dev chose the batch, and dev improves.

### On PyPI: the shadow database

**Method.** Kaggle Qwen answered the 794 PyPI prompts the batch changes, in two sessions (PatchSight `a408937`, then `b024f9d` resuming from the first's answers): 793 ok, 1 repaired, none failed. `scripts/prepare-shadow.sh` replayed every PyPI prompt under the batch config with 0 model calls, merged the outcomes into a shadow of the current release, `db-2026.11.22`, with import names and the release gate (7 of 7 pass), and compared the two ([diff](reports/shadow-switch-on.md)). The fixtures and the panel were scanned with both databases on the same day.

| | Production `db-2026.11.22` | Shadow |
|---|---|---|
| Failed backfill extractions | 25 | 2 |
| Records with model picks | 3,630 | 3,654 |
| Of them truncated | 825 | 881 |
| Records changed | | 683: picks 612, entry points 370 |
| Names a scan matches: lost / gained | | 6 in 6 records / 29 in 24 records |
| Fixtures: false suppressions; as expected | 0; 22 of 58 ([report](reports/reachability-fixtures-db-2026.11.22.md)) | 0; 23 of 58 ([report](reports/reachability-fixtures-db-2026.11.23-shadow-switch-on.md)) |
| Panel, 3,545 alerts: CALLED | 186 ([report](reports/panel-db-2026.11.22.md)) | 193 ([report](reports/panel-db-2026.11.23-shadow-switch-on.md)) |

**Findings.**

- The cap answers 23 of the 25 backfill prompts that failed: their answers had overrun the output limit. No record loses its picks, and the 25 picked by the nightly Groq extractor are kept as they were.
- **This corrects the Dunlap section's first reading.** Symbols do not move (every record is low confidence and keeps every changed definition), but entry points do, and the scanner matches them. Measured with the scanner's own matching, 6 records lose a name nothing else in them matches, so a reference spelled that way would go from CALLED to UNKNOWN. In 24 records, 29 names are newly matched.
- In the fixtures, `keras-load-model` goes from UNKNOWN to CALLED (new entry point `keras.src.saving.saving_lib.load_model`), as its label expects. On the panel, 7 alerts in 7 projects become CALLED and none go the other way, but none of the 7 is a real gain. **Corrected 2026-11-23:** this entry first said the batch newly names `PIL.Image.open`. All 7 are one Pillow advisory, GHSA-phj9-mv4w-65pm, whose record gains the entry point `PIL.GdImageFile.open`. The projects call `PIL.Image.open`, and the scanner's re-export rule (same first and last name parts) matches the one to the other. Pillow does not register its GD reader with `PIL.Image.open`, so those calls never reach the vulnerable `GdImageFile._open`: the 7 are false matches. They err towards noise, as rule 3 allows, but they are no evidence for the change. Coverage (2,679 of 3,545 alerts with data) and scan times do not change.

**Review.** The owner marked the 20 sampled records against their advisories and fix commits ([verdicts](reports/shadow-switch-on.md#review-sample-20-of-683-seed-20261121)): 9 better, 9 worse, 2 same. By the part of the batch that changed each record:

| Changed by | Records | Better | Same | Worse | Scan names lost / gained |
|---|---:|---:|---:|---:|---|
| Dotted entry points only (prompt unchanged) | 2 | 2 | 0 | 0 | 0 / 2 |
| The candidate order (prompt cut differently; also capped where more than 14 were kept) | 18 | 7 | 2 | 9 | 0 / 0 |

- Every "worse" verdict is a change of picks only, in a record whose prompt smallest-first ordering cut differently; no scan result moves. The reasons share a cause: keeping the smallest candidates drops large functions that carry the bug (tinytag's atom traversal, qutebrowser's load-finish status logic, diffusers' download path, open-webui's `chat_completion`, fastmcp's `_restore_token_expiry`, mcp-atlassian's `search_issues`).
- This agrees with the Dunlap result above: the order keeps more true candidates ([E10](#e10-a-replacement-for-bm25-at-the-prompt-budget-declared-before-measuring)), but the model's picks do not improve (4 more true, 36 more false on the changed reports).
- Picks matter more than today's scan shows. ADR 0008 withholds high confidence for now, but a high record's symbols are its agreed picks, so a worse pick set would become a worse scan once the tier is lifted.
- The output cap and dotted entry points without the order change 82 PyPI and 3 Dunlap prompts (`topup-plan`); everything else would replay from the cache.

**Decision, 2026-11-23 (owner).** Smallest-first ordering is not promoted. The rest of the batch, the output cap and dotted entry points with BM25 order kept (`configs/experiments/llm-cap-dotted.toml`), goes back through shadow-then-promote on its own: a top-up of the 82 PyPI and 3 Dunlap prompts it changes, a new shadow and a new review.

### Dotted entry points alone

The Kaggle GPU quota ran out before the cap's top-up could run. Dotted entry points change validation and no prompt (`topup-plan`: 0 of 3,505 PyPI and 0 of 280 Dunlap prompts), so they go through shadow-then-promote first, on their own (`configs/experiments/llm-dotted.toml`), with no model call. The shadow is built on `db-2026.11.23` ([diff](reports/shadow-dotted.md)).

| | Production `db-2026.11.23` | Shadow |
|---|---|---|
| Records changed | | 32, entry points only; picks identical |
| Names a scan matches: lost / gained | | 0 / 22 in 20 records |
| Fixtures: false suppressions; as expected | 0; 22 of 58 ([report](reports/reachability-fixtures-db-2026.11.23.md)) | 0; 23 of 58 ([report](reports/reachability-fixtures-db-2026.11.23-shadow-dotted.md)) |
| Panel, 3,545 alerts: CALLED | 186 ([report](reports/panel-db-2026.11.23.md)) | 193 ([report](reports/panel-db-2026.11.23-shadow-dotted.md)) |

- The full batch's scan changes came from this part alone: the `keras-load-model` fixture, and the 7 panel alerts, all of them the false Pillow match described above.
- One prompt, GHSA-4v28-j6q3-5m4r, has never been answered under any configuration (shard 1 ran before BM25 ties were made deterministic); its production record stays as it is.
- The 50 records the nightly Groq extractor wrote are carried over unchanged. The nightly kept no model answers until 2026-11-23 (ADR 0013 amendment), so they cannot be re-validated without calling Groq again; they take dotted names when next extracted.

**Review.** The owner marked the 20 sampled records against their advisories and fix commits ([verdicts](reports/shadow-dotted.md#review-sample-20-of-32-seed-20261121)): 9 better, 6 same, 5 worse.

- **Better (9):** the new entry point is a public path to the patched code that no name in the record matched before, such as the Keras model loaders, `nltk.data.load`, zipp's `Path.iterdir` and `joinpath`, and aiomysql's `connect`.
- **Same (6):** the entry point was already a picked symbol, so the scan matches what it matched before.
- **Worse, from the scanner's matching (4):** the entry point is accurate, but the scanner's re-export rule (same first and last name parts) matches it to an unrelated call. TensorFlow's `tensorflow.python.ops.ragged.ragged_factory_ops.constant` matches the ordinary `tf.constant` in all three TensorFlow records, and Pillow's `PIL.GdImageFile.open` matches `PIL.Image.open`.
- **Worse, from the entry point (1):** cbor2's resolves to `cbor2._decoder.loads`, the pure-Python fallback, while the fix is in the C extension, which has no Python definition to resolve to.

The worse verdicts err towards noise (an alert marked CALLED that should not be), never towards silence.

**Promotion.** `configs/llm.toml` switches the option on, so the nightly validates every new
answer this way, and the database goes out as the shadow rebuilt on the release current then.
Of the review's 5 worse verdicts:

- **Pillow's** `PIL.Image.open` match is gone once the release stores callers: the callers
  step records `PIL.Image.open` as another definition of Pillow's, which the scanner then does
  not take for a re-export of `PIL.GdImageFile.open`
  ([ADR 0018](adr/0018-a-name-the-package-defines-is-not-a-re-export.md)).
- **TensorFlow's** 3 stay. Its wheels are larger than the callers step reads, so its records
  store no callers, and `tf.constant` still matches by the re-export rule. They err towards
  noise.
- **cbor2's** entry point names the pure-Python fallback of a fix made in the C extension,
  which has no Python definition to name. A scan that matches it errs towards noise too.

The callers stored for a record are tied to its entry points as well as its symbols, so the
records whose entry points change have their callers computed again before the release.

The [PyPI regression set](../benchmarks/pypi-regression-v1/README.md) is re-pinned with the
same 50 cases (`regression-freeze --keep-cases`, from shards 1 to 3 replayed under the new
configuration with 0 model calls). One case's output moves: GHSA-6hx8-3wjj-gr8g gains the
entry point `webob.exc._HTTPMove`. Across the three shards, 23 of 2,630 answered
vulnerabilities gain entry points and nothing else changes.

### The output cap with dotted entry points (BM25 order kept)

The owner's decision of 2026-11-23, carried out once the Kaggle GPU quota reset. Kaggle Qwen answered the 3 Dunlap and 82 PyPI prompts this configuration changes (`configs/experiments/llm-cap-dotted.toml`; plan `configs/experiments/llm-cap-dotted-topup.json`; PatchSight `d2272a3`, 2.4 GPU hours, every prompt answered, no rejection). Everything else replays from the cache with 0 model calls.

**Dunlap** ([all](reports/extraction-dunlap-all-extract-v1-qwen3.8-27b-q4km-cap-dotted.md), [dev](reports/extraction-dunlap-dev-extract-v1-qwen3.8-27b-q4km-cap-dotted.md), [test](reports/extraction-dunlap-test-extract-v1-qwen3.8-27b-q4km-cap-dotted.md); replay bundle checked by `make reproduce`):

| Split | Before: P / R / F1 | After: P / R / F1 | Miss rate |
|---|---|---|---|
| all | 0.751 / 0.621 / 0.680 | 0.734 / 0.624 / 0.675 | 17.1% to 16.8% |
| dev | 0.710 / 0.644 / 0.676 | 0.710 / 0.644 / 0.676 | unchanged |
| test | 0.763 / 0.615 / 0.681 | 0.740 / 0.619 / 0.674 | 15.9% to 15.5% |

- Only the 3 changed reports differ.
- **GO-2021-0053**, the one dead letter, now has a valid answer. It finds 2 true functions and flags 12 false ones, which is the whole change in precision.
- **GO-2021-0085** (dev, 16 candidates) is now cut to 14, with the same score.
- **GO-2023-2101** is cut differently, also with the same score.

**PyPI: the shadow.** `scripts/prepare-shadow.sh` built the shadow on `db-2026.11.27` with the release gate (7 of 7 pass) and compared the two ([diff](reports/shadow-cap-dotted.md)).

| | Production `db-2026.11.27` | Shadow |
|---|---|---|
| Records changed | | 109: picks 49, entry points 62, truncation 32, model 21, tier reason 4 |
| Names a scan matches: lost / gained | | 0 / 22 in 20 records |
| Fixtures: false suppressions; as expected | 0; 22 of 58 ([report](reports/reachability-fixtures-db-2026.11.27.md)) | 0; 23 of 58 ([report](reports/reachability-fixtures-db-2026.11.28-shadow-cap-dotted.md)) |
| Panel, 3,545 alerts: CALLED | 163 ([report](reports/panel-db-2026.11.27.md)) | 171 ([report](reports/panel-db-2026.11.28-shadow-cap-dotted.md)) |

- **The cap answers 21 of the backfill's 25 dead letters.**
  - The nightly Groq extractor had answered all 21 since, with at most 9 candidates. The shadow takes the Kaggle answer instead, with at most 14. Both are Qwen3.8-27B under `extract-v1`, on two hosts.
  - The other 4 failed on both hosts. Only the model named in their failure note changes, and no record loses picks.
- **What a scan sees comes from the dotted entry points alone:** the same 22 names in 20 records as the dotted shadow.
  - In the fixtures, `keras-load-model` becomes CALLED, as its label expects.
  - On the panel, 7 of the 8 new CALLED alerts are the false Pillow match described above: `PIL.Image.open` against the entry point `PIL.GdImageFile.open`, through the re-export rule.
  - The eighth is genuine. pypdf's GHSA-4vqv-7265-gm2w record gains `pypdf._reader.PdfReader`, which langflow uses as `pypdf.PdfReader`.

**Review.** The owner marked the 20 sampled records against their advisories and fix commits ([verdicts](reports/shadow-cap-dotted.md#review-sample-20-of-109-seed-20261121)): 4 better, 5 same, 11 worse. By the part of the change that moved each record:

| Changed by | Records | Better | Same | Worse |
|---|---:|---:|---:|---:|
| A backfill dead letter the cap lets Kaggle answer, replacing the nightly's Groq answer | 5 | 3 | 1 | 1 |
| The same model's prompt, cut to 14 candidates by the cap | 11 | 1 | 2 | 8 |
| Dotted entry points only (prompt unchanged) | 4 | 0 | 2 | 2 |

- **Cutting prompts to 14 candidates is the worse part.** 7 of its 8 worse verdicts are a vulnerable function the shorter prompt left out:
  - graphite-web's dashboard `template`;
  - wagtail's preview views;
  - langgraph's inherited `AsyncBatchedBaseStore.adelete`, in two records;
  - codechecker's `getPackageVersion`;
  - weblate's `Repository.resolve_symlinks`;
  - Django's `django.utils.archive.extract`.

  The eighth (kafka-python) adds a whole class and a helper the fix introduced. The cut keeps candidates in BM25 order, which keeps fewer true functions than no ranking at all ([E9](#e9-ordering-candidates-to-fit-the-prompt-budget)).
- **The rescued dead letters are mostly better.**
  - The owner keeps the Kaggle answer for 3 of the 5: jupyter-server's `check_origin`, Django's PBKDF2 encoder and account form, and dbt's `GitPinnedPackage.to_dict`.
  - The owner keeps the Groq answer for ipython (worse) and for jupyterlab (a tie).
- **Both worse verdicts for dotted entry points come from the scanner, not the entry point.** The TensorFlow and Pillow entry points are accurate, but the re-export rule matches them to `tf.constant` and `PIL.Image.open`, as in the dotted review.
- **No scan result is lost in any of the 20,** because low-confidence records keep every changed definition. The picks matter once high confidence returns.

**Promotion.** It changes `configs/llm.toml`, which the nightly reads, so it waits for the 14-night count (2026-12-02) and for a week of shadow. That is no earlier than 2026-12-05, rebuilt on the release current then.

### The output cap as a retry only

The review above found the two parts of the cap pulling apart. Cutting every prompt over 14 candidates left vulnerable functions out, while answering the backfill's dead letters was mostly better. So the cap now has a second mode, `budget.output_cap = "retry"` (`configs/experiments/llm-cap-retry.toml`: `configs/llm.toml` with only this change). A prompt is sent as it is. Only if it gets no valid answer, and holds more candidates than the cap allows, is it tried once more with at most 14. A role's own cap, set for a provider's output limit (the Groq extractor's 9), still applies to every prompt.

Its retries are the cut prompts the cap-dotted top-up already answered, so everything below replays from the cache with 0 model calls.

- **Dunlap** ([all](reports/extraction-dunlap-all-extract-v1-qwen3.8-27b-q4km-cap-retry.md), [dev](reports/extraction-dunlap-dev-extract-v1-qwen3.8-27b-q4km-cap-retry.md), [test](reports/extraction-dunlap-test-extract-v1-qwen3.8-27b-q4km-cap-retry.md)):
  - Only GO-2021-0053, the dead letter, changes, exactly as under the always-on cap.
  - The scores equal the always-on cap's: all 0.734 / 0.624 / 0.675, dev unchanged, miss rate 17.1% to 16.8%. The two prompts the always-on cap cut without changing a score stay as they were.
- **PyPI shadow** on `db-2026.11.27`, gate 7 of 7 ([diff](reports/shadow-cap-retry.md)):
  - 25 records change, against 109 under the always-on cap.
  - 21 are the backfill dead letters now answered by Kaggle, the same answers the always-on cap gave. The other 4 still fail on both hosts, and only their failure note changes.
  - No prompt is cut, so none of the 61 cut-prompt changes the review marked mostly worse.
  - A scan sees no change: 0 names lost or gained, and the fixtures are unchanged at 22 of 58 as expected, 0 false suppressions ([report](reports/reachability-fixtures-db-2026.11.28-shadow-cap-retry.md)). So the panel was not run again.

**Review.** The owner marked the 20 sampled records against their advisories and fix commits ([verdicts](reports/shadow-cap-retry.md#review-sample-20-of-21-seed-20261121)): 7 better, 8 same, 5 worse.

- **Better (7):** the answered retry names more of the affected paths than every changed definition did. Examples are jupyter-server's `check_origin`, Django's PBKDF2 and account-creation paths, pymongo's `find_one` ID paths, two of cobbler's CSRF-hardened handlers, dbt's `GitPinnedPackage.to_dict` and glance's `ImageRepo.save`.
- **Same (8):**
  - three records still fail on both hosts and keep the same fallback;
  - three flaws are fixed outside Python (TypeScript, JavaScript), so the Python picks cannot name them;
  - in two, the retry's picks or entry point were already in production's record.
- **Worse (5):**
  - **3 name a definition the fix introduced:** ipython's `APIHandler`, as an entry point, twice, and jupyterlab's added `_canonicalize_name`. Entry points are checked against the definitions on both sides of the fix, not only the vulnerable one as rule 5 asks. That is a validator gap, to be fixed through shadow-then-promote of its own.
  - **2 drop an affected path** the production fallback listed: mobsf's `ViewFile`, and Django's file-backend `create` path.

The worse verdicts err towards noise or towards fewer picks in a low-confidence record, which still lists every changed definition. No scan changes (0 names lost or gained).

**Promotion.** It changes `configs/llm.toml`, so it waits for the 14-night count (2026-12-02) and a week of shadow: no earlier than 2026-12-05.

- `configs/llm.toml` turns the retry on (`output_cap = "retry"`, 105 output tokens per candidate) for every role without a cap of its own: the two Kaggle roles and the Groq second opinion, each retried with at most 14 candidates.
- The nightly's Groq extractor keeps its own cap of 9 on every prompt, so the nightly extracts as before.
- The [regression set](../benchmarks/pypi-regression-v1/README.md) and `make reproduce` are unchanged. The set pins what one prompt gives, and the retry happens a level above it (`extract_attempts`). The replay bundles are fixed at what each run sent.
- The database goes out as the shadow, rebuilt on the release current then. It is built through `scripts/prepare-shadow.sh` with the cap-dotted top-up's plan, whose cut prompts are the retries.

## Failure analysis

The causes of every benchmark error are in the failure reports
([all](reports/failures-dunlap-all-extract-v1-qwen3.8-27b-q4km.md),
[dev](reports/failures-dunlap-dev-extract-v1-qwen3.8-27b-q4km.md)). On dev, Qwen missed 42 true
symbols: 20 the fix never changed (the patch ceiling), 12 shown but judged not vulnerable,
8 dropped to fit the budget and 2 that differ only in name format. Next experiments are chosen
from the dev breakdown.

### PyPI answers that pick nothing

In `db-2026.12.21`, 305 records hold a valid model answer that marks no definition vulnerable. On 2026-12-21 the 271 such answers from the Kaggle backfill were rebuilt from the cache, with no model calls. The 17 records answered after the backfill, and two answers that needed a repair, are left out. These are one-off measurements, so no generated report backs them.

| What the model was shown | Answers | What it means |
|---|---:|---|
| A cut prompt that left out definitions which existed before the fix | 101 (37%) | The vulnerable code may never have been shown. In 49 of them, a definition left out is one the advisory names |
| A cut prompt that left out only definitions the fix adds | 6 (2%) | Nothing that could be the answer is missing |
| Every changed definition | 164 (61%) | The model decided with everything in view |

**Where everything was in view, the model was mostly right.** A random 45 of the 164 were read against their fixes: 8 are clear mistakes, 4 are arguable and 33 are right. Weighted by group, that is about 17% clear mistakes, or 25% with the arguable ones. A language model did the reading, not a person, so take the rates as a guide.

- **Right:** the vulnerable code is not in the Python the fix changes. It is in C or C++ (TensorFlow, GDAL, gRPC), a template, JavaScript or a setting, or the advisory links a commit about something else.
- **Wrong:** often the fix only adds a check to an existing function, and the model calls that change "the fix rather than the vulnerable code". Django's `Query.add_annotation` (`GHSA-2gwj-7jmv-h26r`) is one.

**New definitions crowd out old ones.** Of the 767 cut prompts among all 3,479 backfill answers rebuilt this way, 454 (59%) show a definition the fix adds while leaving out one that existed before. The prompt asks for code that was vulnerable *before* the fix, so that space is mostly wasted. [E20](#e20-definitions-that-existed-before-the-fix-first-declared-before-measuring) tests an order that avoids it.

No verdict is less safe for it: these records are low confidence and list every changed definition.

## Not run yet

- Prompt style, and 0, 3 or 5 examples (the Dunlap study found examples raise recall and lower
  precision).
- One call per advisory against one per function.
- A larger prompt budget on self-hosted serving (truncation causes 8 of 42 dev misses).
- gpt-oss-20b, self-hosted, as a faster second opinion for the PyPI backfill.

## E13: Run-to-run determinism of hosted extraction

**Question.** Does Groq give the same answer when the nightly's prompt is asked again? A check of live models against cached answers, for drift (proposal §10), only works if it does. E5 showed self-hosted extraction is reproducible byte for byte. Groq serves the same model at temperature 0 with a fixed seed, but a hosted service promises neither.

**Factor.** Only time. Five of the vulnerabilities the 2026-11-24 nightly extracted on Groq (`qwen/qwen3.8-27b`, prompt `extract-v1`) were asked again on 2026-11-25, about 16 hours later. The prompts were rebuilt by the same code from the same inputs, into an empty response cache. Three answered first time and two needed a repair, so 7 requests.

**Result.**
- **Every request rendered the same prompt.** All 7 had the night's cache key, so the two repair prompts, which quote the first answer, matched too.
- **5 of the 7 answers are byte-identical.**
- **The other 2 differ only in rationale wording.** In all five vulnerabilities, the vulnerable symbols, the entry points and the cited hunks are identical to the night's.

The sample is small: five vulnerabilities on one pair of days ([recorded report](reports/determinism-groq-2026-11-25.md)).

**Decision.** None yet. It says how to compare:
- **A drift check against live models must compare decisions, not text.** That means the vulnerable set, the entry points and the citations. Byte comparison would raise false alarms on reworded rationales.
- **A record's own text is reproducible only from its cached answer.** So the nightly keeps its answers ([ADR 0013](adr/0013-llm-extraction-in-the-nightly.md)).

**Follow-up, 2026-11-27: the first two drift checks.** The live drift check ([ADR 0016](adr/0016-live-drift-check.md)) asked 10 other answered prompts again, twice: once locally, then 13 minutes later in the nightly runner. Each time all 10 prompts had the pinned request key.
- **19 of the 20 answers kept the pinned decisions.**
- **One changed.** In the runner, `GHSA-4vqv-7265-gm2w` (pypdf, 9 candidates) came back with only F9 vulnerable, where the pinned answer and the local re-ask both marked all 9.
- **So Groq can change a decision on an identical request.** E13's sample was too small to show it. A single change is therefore a note, not drift, as ADR 0016 declared before either check.

## E14: The call graph behind stored callers

**Question.** A stored caller of a record raises an alert to CALLED ([ADR 0017](adr/0017-stored-callers-mark-an-alert-called.md)), so each link of its path should be a likely call. Which call graph gives that?

**Factor.** How the graph resolves a method named on `self` and on an object of unknown type. Everything else is fixed: db-2026.11.27, the same release file per record, the scanner's matching rule, the 20-repository panel.

**Result.** On the panel, against 163 CALLED alerts without callers:
- **Following every subclass override** (`self.m` names the method of the class, its ancestors and its descendants): 546 CALLED. Many paths were ones only a particular subclass takes. Any Django middleware reached `UpdateCacheMiddleware.process_response`, which a user's own subclass replaces, and `Image.new` reached TIFF loading through `ImageFile.load`.
- **Not following overrides** (`self.m` is the method an instance of that class runs): 428 CALLED. In a sample of 40 of the 265 new alerts, 35 are genuine, 2 doubtful and 3 false. The false ones are collisions of names under the re-export rule.
- **Also not linking unknown receivers:** measured only by rebuilding the graphs behind the first graph's 383 new alerts, where the second graph keeps 240 and this one 221. The 19 it drops are mostly genuine (sqlparse's lexer, tornado's request parsing, aiohttp's response parser).

**Decision.** The callers step stores the second graph (`callgraph.REVISION` 2). `build(overrides=True)` keeps the first for measuring what static analysis could miss, which the lifting of ADR 0008 needs.

## E15: Matching a reference to stored callers

**Question.** Callers are definition names (`requests.api.get`), and users write the names a package exposes (`requests.get`). How should one be matched to the other?

**Factor.** The matching. The same shadow database, the same panel and the same call graph, except that the names also needed the graph to resolve module-level assignments and instance attributes (revision 4).
- **By name.** The rule symbols use, whose re-export clause matches the same package and final name.
- **Through the names the package binds.** The callers step stores what each `__init__` re-exports, the methods of the instances it creates, and module-level aliases. The scanner rewrites the reference through them, then matches without the re-export clause.

**Result.**
- **By name:** 428 CALLED. The paths in a sample of 40 included collisions such as `django.conf.settings.DATABASES.get` against `RedirectView.get`.
- **Through the package's names:** 474 CALLED.
  - Lost: 8 collisions, and 2 uses through dispatch that only a collision had caught.
  - Gained: 56, mostly re-exported classes whose methods are callers.
  - In a fresh sample of 40: 33 genuine, 7 doubtful, 0 false.
  - Fixtures: 31 to 34 of 58 as expected.
  - The asset grows from 8.2 to 9.0 MB.
- **Keeping a plain module's own imports too** stored 67,470 names (10.9 MB gzip). Leaving them out cost 2 panel alerts: Django's `AbstractBaseUser`, which `django.contrib.auth.models` re-exports.

**Decision.** Match through the package's names, as the amendment to ADR 0017 records.

## E16: Matching symbols where the package's source was read

**Question.** The re-export rule (same package and final name) matches `PIL.Image.open` to the entry point `PIL.GdImageFile.open`. Where the callers step has read the package's source, can a scan tell a real re-export from a collision of names?

**Factor.** How rule 2 matches a reference to a record's symbols and entry points, for records with stored callers. The same shadow (callers on db-2026.11.27, graph revision 5) and the same panel.

| Variant | Panel CALLED | Lost from the re-export rule | Asset |
|---|---:|---|---:|
| The re-export rule (as before) | 474 | | 9.0 MB |
| The package's names, no re-export rule | 453 | 21: 8 collisions, 3 uses through dispatch, 10 genuine | 9.0 MB |
| The rule, except for a definition sharing a symbol's or entry point's name | 467 | 7: 6 collisions, 1 use through dispatch | 10.8 MB |
| The rule, except for a definition sharing an entry point's name | 468 | 6: 5 collisions, 1 use through dispatch | 9.36 MB |

- **The 10 genuine losses** are `werkzeug.utils.safe_join`, in 5 advisories and 2 projects. The projects pin a Werkzeug that defined it there. The release read, the newest affected one, defines it only in `werkzeug.security`. Only the re-export rule finds that, and only the last two variants keep it.
- **With the cap-dotted shadow's dotted entry points,** the last two variants also drop the 7 false Pillow matches.

**Decision.** The last variant ([ADR 0018](adr/0018-a-name-the-package-defines-is-not-a-re-export.md)). With the cap-dotted entry points, it takes 13 of the 14 alerts the third variant takes out of CALLED, at a fifth of the storage.

## E17: Stored callers and a reference that only names a type

**Question.** In a sample of 40 alerts that stored callers raised to CALLED (E15), 5 doubtful ones matched a class named in the code, such as `PIL.Image.Image` in a type hint, to one of its methods. Does a reference that only names a type belong in rule 2a?

**Factor.** What rule 2a does with a reference the scanner marks as only naming a type: inside a type hint, or the class an `isinstance` or `issubclass` call tests against. The same shadow (callers on db-2026.11.27, graph revision 5) and the same panel as E16; rule 2 unchanged.

| Variant | Panel alerts CALLED through callers |
|---|---:|
| Counted, as before | 251 |
| A type hint ignored | 249 |
| A hint or type test ignored when it matches a method of the class | 244 |
| The same, unless the project uses that method's name anywhere | 245 |
| A hint or type test ignored | 243 |

- **Hints alone account for 2 alerts.** The doubtful ones also test the class with `isinstance`, so type tests had to be included.
- **The 8 alerts the last variant loses:** 7 rest on the name of a type alone, such as `isinstance(data, Response)` matched to Werkzeug's `Response.__call__`. In the eighth, zulip calls `seek` on an image it hints and tests, and `GifImageFile.seek` is a caller; the scanner cannot type that object.
- **Fixtures:** `pyyaml-annotation-only`, which does not call the vulnerable code, goes from CALLED to UNKNOWN; 0 false suppressions.

**Decision.** Ignore a hint or type test in rule 2a ([ADR 0017 amendment](adr/0017-stored-callers-mark-an-alert-called.md#amendment-2026-11-29-a-reference-that-only-names-a-type)). The variants that keep more do so on a match to a method, or on a method name any object could carry, neither of which shows that a path starts in the project's code.

## E18: Entry points that exist before the fix

**Question.** Rule 5 says an extra name the model returns must exist at the vulnerable version. The validator resolved entry points against every definition on both sides of the fix, and every candidate's name, so a function or class the fix itself adds passed ([#193](https://github.com/professor3333/PatchSight/issues/193)). The owner's review of the cap-retry shadow found it behind 2 of the 5 worse verdicts: ipython's `APIHandler`, a class the fix adds, kept as an entry point. What does resolving on the vulnerable side take out, and does it take out anything that should stay?

**Factor.** `validation.vulnerable_side_entry_points` ([`configs/experiments/llm-vulnerable-side.toml`](../configs/experiments/llm-vulnerable-side.toml): `configs/llm.toml` with dotted entry points and the output cap as a retry, plus the option). "Before the fix" is each commit's parent. With the option on, a renamed file's entry points are named by its old path, as its symbols already are. Only validation changes, so every answer was re-validated from the cache with 0 model calls: the four PyPI backfill shards and both models on Dunlap dev.

| Variant | PyPI outcomes changed (of 1,989 with entry points) | Names taken out | Outcomes left with none | Dunlap dev entry points kept (Qwen, gpt-oss) |
|---|---:|---:|---:|---|
| Every definition on either side (as before) | | | | 59, 52 |
| Only definitions that exist before the fix | 36 | 44 | 21 | |
| Those, plus methods the fix adds to an existing class | 26 | 30 | 13 | 56, 51 |

- **What only the second variant takes out:** 14 names in 12 outcomes, every one a method the fix adds to a class that already existed. Most override a name the class already answered to at the vulnerable version: GitPython's `Git.ls_remote` was dispatched by `__getattr__`, urllib3's `HTTPConnection.putrequest` was inherited from `http.client`, and there are two Django views' `dispatch`, Plone's `CatalogTool.search`, Tryton's `User.read`, a serializer's `validate` and DRF's `TokenProxy.delete`. The rest are hooks a framework calls by name (Django forms' `clean_*`, the admin's `lookup_allowed`, a SQLAlchemy validator). User code at the vulnerable version can call the overridden names, so dropping them could hide a call once a high tier exists (rule 3); keeping the hooks costs only a name that never matches.
- **What the chosen variant takes out:** 30 names, functions and classes the fix adds. Among them are ipython's `APIHandler` in both reviewed advisories, and new validators and helpers. Two outcomes have no "before": pyftpdlib's linked commit is the repository's first, and memoryos's fix only adds files. *Corrected 2026-12-05:* this list also had PyYAML's `full_load`, `full_load_all` and `unsafe_load`, described as CVE-2017-18342 names that no vulnerable release has. The advisory is CVE-2020-1747, which affects 5.1b7 to 5.3.0, and every one of those releases has them (see the review below).
- **Renamed file:** llama-index's `JSONalyzeQueryEngine` is now named by the module the vulnerable release had, `llama_index.core.query_engine.jsonalyze_query_engine` (the one name gained in either variant).
- **Go:** the mapping has no definition for a type, only `Type.Method`, so another method defined before the fix shows the type existed. That keeps Qwen's `Pool.ReportConflictingVotes` (`GO-2022-1052`). Dev drops 3 Qwen names and 1 gpt-oss name, all functions the fix adds (`GO-2022-0190`, `GO-2023-1574`). The safety view is unchanged from the dotted variant: recall 0.873, miss rate 6.7%, 27 of 60 high confidence, 0 high-confidence misses ([report](reports/confidence-dunlap-dev-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-gpt-oss-120b-vulnerable-side.md); extraction reports for [Qwen](reports/extraction-dunlap-dev-extract-v1-qwen3.8-27b-q4km-vulnerable-side.md) and [gpt-oss](reports/extraction-dunlap-dev-extract-v1-gpt-oss-120b-vulnerable-side.md)). F1 is unchanged, as entry points don't count there.
- **What a scan sees today:** probably nothing. Every published record is low confidence (ADR 0008) and lists every changed definition, and a definition the fix adds is a changed one. The option matters for the `entry_points` field, for second-opinion eligibility, and for any future high tier, where an entry point the fix adds would be a wrong public name. The shadow's diff will measure it.
- **Regression set:** none of the 50 cases changes its expected output. A trial re-freeze with the option on (on top of [#196](https://github.com/professor3333/PatchSight/pull/196)) changes only the files 6 cases record for entry-point names, so promoting still re-pins the set.
- **Not the factor, measured for [#162](https://github.com/professor3333/PatchSight/issues/162):** 466 of 6,166 picks (7.6%), in 320 of 3,227 answered outcomes, name a definition that does not exist before the fix, and 64 outcomes pick only such definitions. That is the "fix adds a new helper" failure mode. A lifting rule should not treat these picks as vulnerable symbols.

**Decision.** Adopt the third variant through shadow-then-promote, after the cap-retry promotion, so its shadow is compared with that production. Measuring this found that the regression set could not be re-pinned under the retry: it replayed only a case's first prompt and its repair, so `GHSA-f42p-vc8p-7x54`, frozen as a dead letter and answered by the second try, no longer re-froze. [#196](https://github.com/professor3333/PatchSight/pull/196) makes the set record the second try, and goes in right after the cap-retry promotion.

### Review of the shadow (2026-12-05)

The shadow of `db-2026.12.04.2` changes 26 records, all in `entry_points`, and a scan sees no change (0 names lost, 0 gained) ([report](reports/shadow-vulnerable-side.md)). The owner reviewed its sample of 20: **16 better, 4 worse.**

The 4 worse rows share one cause: **the fix commit's parent is not what the vulnerable releases contain**, so a name every vulnerable release has is dropped.

| Record | Why the parent is the wrong stand-in |
|---|---|
| PyYAML, `GHSA-6757-jp84-gxfx` (CVE-2020-1747) | The affected releases are 5.1b7 to 5.3.0, and all have `full_load` and `full_load_all`, two public routes to the vulnerable `FullLoader`. The linked commit is the earlier change that added them |
| pyftpdlib, `GHSA-gh7c-cg3x-pmcr` | The linked commit imports the whole tree, so its parent has no file; `ftp_PASV` was already there in 0.1.0 |
| yt-dlp, `GHSA-hjq6-52gw-2g7p` | `compat_shlex_quote` existed in the affected releases and was already called by Windows `%q` formatting; the fix rewrote it |
| MemoryOS, `PYSEC-2026-3987` (malicious) | The linked commit introduced the compromise, so its parent is the clean version; importing 2.0.34 ran `memos._stage0.trigger` |

**Decision (replaces the one above).** Not promoted as built. With low-confidence records nothing changes for a scan, but under a future high tier these drops would remove real public names (`yaml.full_load` for CVE-2020-1747). Rule 5 asks for the package source *at the vulnerable version*. The next variant resolves entry points against an affected release's own definitions, which the callers step already downloads (ADR 0017), and keeps today's both-sides check where no release can be read. It needs its own shadow and review.

### The affected-release variant (2026-12-05)

**Factor.** `validation.entry_point_definitions` now takes three values: `both_sides` (as built), `before_fix` (the variant reviewed above) and `affected_release` ([`configs/experiments/llm-affected-release.toml`](../configs/experiments/llm-affected-release.toml)). The last reads the newest affected release with files, as the callers step does ([`release_names.py`](../src/patchsight/pipeline/release_names.py)). A changed module's names there are its definitions, also those inside module-level blocks, its module-level assignments and its renamed imports. Where no release can be read or matched, a file keeps both sides. Every number is from cached answers, 0 model calls; production is `configs/llm.toml` (both sides).

| Variant | PyPI outcomes changed (of 1,989 with entry points) | Names lost | Names gained | The owner's 4 worse rows |
|---|---:|---:|---:|---|
| Before the fix (reviewed) | 26 | 30 | 1 | all 4 dropped |
| The newest affected release alone | 133 | 156 | 15 | 3 kept, yt-dlp dropped |
| **Before the fix or in the release (chosen)** | 28 | 21 | 16 | all 4 kept |

- **The release alone lost.** It dropped methods the fix adds to an existing class, which no release defines although they are reachable through a base class or dynamic dispatch (GitPython's `Git.ls_remote`, Plone's `CatalogTool.search`). It also dropped names the newest affected release no longer has, because an advisory that covers several release lines has its newest affected release on another one (Django's `RegexURLResolver._reverse_with_prefix`, html5lib's moved serializer module).
- **Refinements of the chosen variant.**
  - yt-dlp 2024.3.10 defines `compat_shlex_quote` under `if os.name == 'nt'` and as `from shlex import quote as compat_shlex_quote`. Module-level blocks and renamed imports now count; plain imports do not.
  - A method only the release has is left out when the fix's parent has a method of that name, so a class renamed between them does not make a bare name ambiguous (SQLAlchemy 0.6.9's `_SelectBaseMixin.limit` against `_SelectBase.limit`).
- **Against the owner's review:** the 4 worse rows now keep production's names. 11 better rows keep their change, and zenml's also gains `update_user`, which the owner's reason names. The other 4 better rows stay as production, because their releases cannot be read (3 files over the 50 MB limit, 1 with no affected release with files), so both sides stay: neutral, never worse.
- **What it adds:** module-level public names that definitions alone missed: `jwt.api_jwt.decode` (and `decode_complete`, `api_jws.decode`), `pyasn1.codec.ber.decoder.decode`, `hydra.utils.instantiate`, `radicale.auth.is_authenticated` and `upsonic.Agent`. lxml's `clean_html` now resolves to the module-level public function rather than the `Cleaner` method.
- **Readable releases:** for 1,807 of the 1,989 outcomes with entry points, the callers step reads an affected release (its stored statuses). The rest keep both sides.
- **Shadow** of `db-2026.12.04.2` ([report](reports/shadow-affected-release.md)): 28 records change, all in `entry_points`. A scan loses no name and gains 7 in 6 records. Gate passed. Of its sample of 20, 10 rows change exactly as in the reviewed before-fix shadow and carry the owner's verdicts (all better); 10 are new.

**Review (2026-12-06).** The owner reviewed the 10 new rows: 8 better, 1 same, 1 worse. With the 10 carried verdicts, the sample is **18 better, 1 same, 1 worse**.
- **Same:** lxml-html-clean. The module-level `clean_html` is `Cleaner.clean_html` bound to the default instance, so both names reach the same code.
- **Worse:** upsonic. The model named a bare `Agent`, and an entry point is module-qualified by every changed file that defines its name. Two of the three are client aliases that can register task tools; the third, `upsonic.server.level_two.agent.Agent`, is a server-side manager that only looks tools up. That extra name is noise, not silence: it can only add a match. The qualification rule predates this variant; the release's names only made the name resolvable.

**Decision.** Promote the affected-release variant no earlier than 2026-12-13, a week after the review, with its shadow rebuilt on the release in force then. Promotion re-pins the regression set (`regression-freeze --keep-cases`, `FROZEN_SHA256`, `eval-sets --repin pypi-regression-v1`). Qualifying a bare name by only the modules where it reaches the vulnerable code is a separate change.

**Promoted (2026-12-13).** The shadow was rebuilt on `db-2026.12.12`, the release in force a week after the review: the same 28 changes with the same content, the same sample of 20, and the gate passed, so the owner's verdicts carry over ([report](reports/shadow-affected-release.md)). `configs/llm.toml` now sets `entry_point_definitions = "affected_release"`. PyPI shards 1–3, replayed from the cache under it with no model call, are byte-identical to the shadow's replays. The regression set was re-pinned with `--keep-cases`: 5 cases change only their definition lists, and 1 changes its expected output (upsonic, the reviewed worse row).

## E19: Picks of definitions the fix adds (declared before measuring)

**Declared on 2026-12-01, before anything below was computed on the Dunlap test split.** The numbers here come from Dunlap dev and Go holdout v1, both already read ([#162 design data](https://github.com/professor3333/PatchSight/issues/162#issuecomment-7308105988)). On the test split, only the published extraction results are known (Qwen F1 0.681); which test candidates the fix adds has not been computed.

**Question.** Rule 5 says a vulnerable symbol must exist at the vulnerable version. The validator accepts any candidate the model marks vulnerable, including a function or method the fix itself adds, which no vulnerable release has. Does dropping those picks improve extraction without losing a true symbol?

**Factor.** After validation, a pick is dropped when its name is not defined in any changed file at its fix commit's parent: an **added pick**. Only the vulnerable set changes. Prompts, answers, validation errors and entry points are unchanged ([E18](#e18-entry-points-that-exist-before-the-fix) handles entry points), so every number is recomputed from cached answers with 0 model calls. Names are compared across the changed files, so a function the fix moves to another changed file still exists before the fix.

**Choice, on dev only** (design data, read before this declaration). Kaggle Qwen: precision 0.710 to 0.792, recall 0.644 unchanged, F1 0.676 to 0.710, miss rate 21.7% unchanged. 19 of 200 picks by the two models are added picks, in 10 dev reports, and no dev label names an added definition. Go holdout v1 agrees (24 of 278 picks, no label), but its broad labels make F1 uninformative there.

**Evaluating, once, on the Dunlap test split** (220 reports), from the committed Kaggle Qwen replay bundle (`extract-v1-qwen3.8-27b-q4km`, as published), with added names taken from a frozen bundle of each report's added candidates (names only, built offline from the cached commits).

- **It passes** if no true symbol is lost (the same true positives, so recall and miss rate are unchanged), **and** the F1 difference, dropped minus kept, paired by report, has a 95% interval entirely above zero (bootstrap over reports, 5,000 draws, seed 20261201).
- **It is inconclusive** if fewer than 10 test reports have an added pick. The picks are then kept.
- **Otherwise it fails,** and the picks are kept.

gpt-oss-120b on test is reported for completeness and decides nothing. The confidence tiers on test are not recomputed, because the declared tier evaluation ([#49](https://github.com/professor3333/PatchSight/issues/49)) has already used the test split for that question.

**What passing changes.** Dropping added picks becomes a validation option, off by default. It is switched on through shadow-then-promote after the current stack (dotted entry points, the retry cap, vulnerable-side entry points), and the published benchmark numbers are re-reported when it is promoted.

### Result

**Run once on 2026-12-01**, after the declaration and the frozen bundle were pushed ([report](reports/added-picks-dunlap-v1.md); bundle [`benchmarks/dunlap-v1/added.json`](../benchmarks/dunlap-v1/added.json), pinned as `dunlap-v1-added`). The bundle finds a candidate the fix adds in 91 of 280 reports (18 of 60 dev, 73 of 220 test).

| Model | Part | Reports with an added pick | Precision | Recall | F1 (dropped minus kept, 95% CI) | Miss rate | True symbols lost |
|---|---|---:|---|---|---|---|---:|
| Kaggle Qwen (declared) | dev | 7 | 0.710 → 0.792 | 0.644 → 0.644 | 0.676 → 0.710 (+0.035, +0.013 to +0.059) | 21.7% → 21.7% | 0 |
| **Kaggle Qwen (declared)** | **test** | **18** | 0.763 → 0.814 | 0.615 → 0.613 | 0.681 → 0.699 (+0.019, +0.008 to +0.029) | 15.9% → 15.9% | **1** |
| gpt-oss-120b | dev | 6 | 0.710 → 0.776 | 0.559 → 0.559 | 0.626 → 0.650 (+0.025, +0.007 to +0.045) | 23.3% → 23.3% | 0 |
| gpt-oss-120b | test | 17 | 0.691 → 0.736 | 0.589 → 0.587 | 0.636 → 0.653 (+0.017, +0.008 to +0.028) | 16.8% → 16.8% | 1 |

**Verdict: fail.** Enough test reports have an added pick (18, at least 10 needed), and the F1 interval is above zero, but one true symbol is lost, and the declaration allowed none.

**The lost symbol.** In `GO-2021-0226` (Go `net/http/cgi` and `net/http/fcgi`, CVE-2020-24553), GoVulnDB labels `response.writeCGIHeader`, a function the fix itself introduces, next to `response.Write` and `response.WriteHeader`, which existed before it. Both models picked it. The report is not missed either way, because both models also pick an existing labelled function. So GoVulnDB's labels do not follow rule 5's reading strictly: a label can name the fix's own new helper, which no vulnerable release contains.

**Decision.** The picks are kept, as declared. The test split has now been read for this question, so a variant (for example, dropping an added pick only when the same answer also picks a definition that exists before the fix) would need a new declaration and data nobody has read. For high confidence ([#162](https://github.com/professor3333/PatchSight/issues/162)), the design data still shows that removing added picks before agreement costs no high-confidence miss on dev or holdout v1. That would be decided in the lifting rule's own declared evaluation, not here.

## E20: Definitions that existed before the fix first (declared before measuring)

**Declared on 2026-12-21, before the order was built and before it was computed on the Dunlap test split.** What was known by then: the design data below, how BM25 and file order do on test ([E9](#e9-ordering-candidates-to-fit-the-prompt-budget)), and which test candidates a fix adds ([E19](#e19-picks-of-definitions-the-fix-adds-declared-before-measuring)). The last two had not been combined.

**Question.** When a prompt is cut to its budget, does showing the definitions that existed before the fix first give better picks?

**Factor.** The order in which candidates are kept. BM25 as now, against two groups: the definitions some changed file defines at the fix commit's parent, then the ones the fix adds. BM25 orders each group. "Added" is E19's definition, so a function moved between changed files still counts as existing. Nothing is removed, and a prompt that is not cut stays the same, byte for byte.

**Design data** (no model calls):

- **Dunlap dev:** on its 7 cut reports, 33 of 43 true functions are kept instead of 26. 3 reports gain and none lose.
- **PyPI:** on 767 cut prompts, 674 of the 1,236 existing definitions the advisory names are kept instead of 567.

Corrected on 2026-12-21, after the declaration and before any model run: the PyPI numbers used a stricter meaning of "existed", counting only definitions in the same file. With the meaning declared above, 676 of 1,267 are kept instead of 579 (45.7% to 53.4%; 72 prompts gain, 4 lose). The criteria are unchanged.

**Why a model run is needed.** Smallest-first ordering also kept more true functions ([E10](#e10-a-replacement-for-bm25-at-the-prompt-budget-declared-before-measuring)), and the model's picks did not improve ([E12](#e12-the-switch-on-batch-before-and-after)).

**Method.** One top-up run on Kaggle answers every prompt the order changes, on Dunlap and on the PyPI backfill. The model, prompt text, budget and validation stay as they are. Everything else replays from the cache.

[The plan](../configs/experiments/llm-existing-first-topup.json), added on 2026-12-21 before the run, lists the prompts that change: 468 of 3,559 on PyPI and 23 of 280 on Dunlap (5 dev, 18 test). So part 1 below can decide. `existing-first-report` computes it, and its rule is fixed by tests written before the run.

**It passes only if all three hold:**

1. **Dunlap test split, once** (220 reports, Kaggle Qwen, new order against `configs/llm.toml`). The model finds at least as many true functions, misses no more reports, and F1 is higher. The paired 95% interval is reported but decides nothing, because at most 25 test reports are cut. If fewer than 10 test prompts change, this part is inconclusive and the other two decide.
2. **The owner's review of 20 changed PyPI records,** drawn at random from a shadow database. At least 10 are better and at most 5 are worse.
3. **Scans stay as safe.** The reachability fixtures show 0 false suppressions. On the 20-project panel, no alert that is rightly CALLED stops being CALLED.

**Otherwise it fails,** and BM25 stays. Dev is reported and decides nothing, because the order was designed on it.

**What passing changes.** The order becomes the default in `configs/llm.toml` through shadow-then-promote, and the published benchmark numbers are reported again. Until then it is an option that is off.

### Result

**The top-up run** (Kaggle, code `b8e418b`, one session on 2026-12-22) answered all 23 Dunlap prompts and 456 of the 468 PyPI prompts: 502 calls in 10.5 hours, about 75 seconds each, 454 answers ok and 2 repaired. The session's time budget ran out before the last 12 PyPI prompts. An earlier top-up run had already answered 2 of them, so 10 remained. A second session (code `f8e6900`, 2026-12-23), given the first one's answers, reached all 468 in 23 minutes with 14 model calls: 466 ok, 2 repaired. Replayed here from the cache with no model calls, all 468 PyPI answers give the same outcomes as Kaggle's own output.

**Criterion 1, the Dunlap test split, scored once on 2026-12-22: passed** ([report](reports/existing-first-dunlap-v1.md)). 18 test prompts change. The model finds 302 true functions instead of 291, misses 33 reports instead of 34 (15.5% to 15.0%), and F1 rises from 0.674 to 0.689 (+0.014; 95% CI −0.008 to +0.050, which decides nothing). Dev, which also decides nothing: F1 0.676 to 0.703. All 280 reports: F1 0.675 to 0.692 ([shipped order](reports/extraction-dunlap-all-extract-v1-qwen3.8-27b-q4km-cap-retry.md), [new order](reports/extraction-dunlap-all-extract-v1-qwen3.8-27b-q4km-existing-first.md)). The test split has now been read for this question.

**The shadow database** `2026.12.23-shadow-existing-first` is db-2026.12.23 with every PyPI prompt replayed under the new order (`scripts/prepare-shadow.sh`; [comparison](reports/shadow-existing-first.md)). The release gate passed. 340 records of 316 vulnerabilities change, all among the 468 prompts the plan lists: picks in 329, entry points in 140. In 8 of them production holds the nightly Groq extractor's answer, and the shadow holds the new Kaggle answer, because the order changed their Kaggle prompt. Measured with the scanner's matching, a scan would match 3 more names in 3 records and none fewer. A dropped pick cannot remove a name, because low-confidence records keep every changed definition as a symbol.

**Criterion 2, the owner's review of 20 changed records,** waits for that review. The sample is in [the comparison](reports/shadow-existing-first.md) (seed 20261121). One of its rows, GHSA-4f74-84v3-j9q5 (matrix-synapse), is one of the 8 whose answer changes host as well as order.

**Criterion 3, scans: passed on 2026-12-23.** The reachability fixtures show 0 false suppressions, with 34 of 58 as expected, the same as with db-2026.12.23 ([report](reports/reachability-fixtures-db-2026.12.23-shadow-existing-first.md)). Each of the 20 panel projects was scanned with both databases against the same recorded OSV answers: 3,850 alerts, 487 CALLED with each, and no alert changes verdict. 7 alerts list different vulnerable names and keep their verdict. No CALLED alert is lost, so none needed checking by hand.
