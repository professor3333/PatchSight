# Model card: PatchSight's symbol extractor

PatchSight trains no model. This card describes the **extraction system**: open-weight models, a versioned prompt and deterministic validators that read a public fix commit and name the functions and classes that carry a vulnerability. Its output is the [symbol database](dataset_card.md). Every number below was measured in this repository; the reports are linked.

## Intended use

Given a public PyPI advisory and its fix commit, name the vulnerable functions, methods and classes and the public entry points that reach them, each citing the diff hunks it rests on, with a confidence tier. The database built from this ranks dependency alerts by static call-site evidence: `patchsight scan` checks whether your code references those names.

## Not for

- **Declaring an application not vulnerable,** or suppressing, closing or deprioritising alerts without human review.
- **Reading "not imported", "unknown" or missing symbol data as "not affected".**
- **Writing VEX statements** without explicit human approval.
- **Private advisories or private code.** The models see only public advisories and public diffs; user code never reaches a model.
- **Other ecosystems,** until they are measured. The benchmark is Go and the database is PyPI.
- **Replacing version matching** (OSV-Scanner, pip-audit). PatchSight sits on top of it.

## Models

| Role | Model | Serving | Licence |
|---|---|---|---|
| Extractor (backfill and benchmark) | Qwen3.8-27B, `ggml-org/Qwen3.8-27B-GGUF@c1869413`, Q4_K_M (SHA-256 `d15d4b6d…`) | llama.cpp `b12024` (official CUDA 12.8 build), two T4 GPUs on Kaggle | Apache 2.0 |
| Extractor (nightly, and the dev parity check) | `qwen/qwen3.8-27b` | Groq, `reasoning_effort: none` | Apache 2.0 |
| Second opinion | `openai/gpt-oss-120b` | Groq, `reasoning_effort: low` (it can't be switched off) | Apache 2.0 |
| Proposed second opinion ([ADR 0007](adr/0007-self-hosted-second-opinion.md), not adopted) | `ggml-org/gpt-oss-20b-GGUF@41e8a94d`, MXFP4 | llama.cpp on Kaggle | Apache 2.0 |

Licences as listed on each model's Hugging Face page, checked 2026-11-18. Exact model IDs, revisions and quantisation are in [`configs/llm.toml`](../configs/llm.toml) and in every report.

**Decoding:** temperature 0, seed `20261114`, at most 1,500 output tokens (1,000, and at most 9 candidates a prompt, for the nightly's Groq extractor, under Groq's output limit), no chain-of-thought. Output is held to a JSON schema: Groq's strict schema mode, and grammar-constrained decoding on llama.cpp.

**Prompt:** [`prompts/extract_v1.md`](../prompts/extract_v1.md), version `extract-v1`. The advisory text and the numbered candidates (`F1`…), each with its hunks (`H1`…), sit inside labelled delimiters as untrusted data. At most 4,600 prompt tokens, counted with the model's own tokenizer; beyond that, candidates are ranked with BM25 against the advisory text and the prompt is marked truncated.

**Provenance on every record:** model ID, second-opinion model, prompt version, input hash, the advisory's `modified` time, truncation flag and extraction time. Each release also records the code commit and the snapshot's SHA-256.

## Data

- **Inputs:** the advisory's summary and details, and the fix diff after the path filter (tests, docs, changelogs and vendored code removed), mapped to changed definitions with tree-sitter.
- **Evaluation data:** the Dunlap et al. Go benchmark, 280 reports with GoVulnDB's curated vulnerable symbols, split into dev (60 reports) and test (220) in [`splits/dunlap-v1.json`](../splits/dunlap-v1.json), frozen and SHA-checked before any prompt work. Reports that share a fix commit stay in one split.
- **No few-shot examples,** so no evaluation report can leak into a prompt.
- **Go temporal holdout** ([ADR 0010](adr/0010-go-temporal-holdout.md)): 83 GoVulnDB reports published after 2026-08-13, the day the extractor's weights were released, so neither model can have seen them. Frozen, with its evaluation declared before any model run. ChangedFuncs on it: [baseline](reports/changedfuncs-go-holdout-v1.md). Its labels are broader than the 2023 benchmark's (exported callers are listed too), so its scores do not compare with the Dunlap ones.
- **Python gold set** ([#54](https://github.com/professor3333/PatchSight/issues/54)): 60 declared entries from a seeded sample of 120 PyPI advisories, labelled twice by one annotator. Round 2 was not blind and had a language model's help, so the agreement between the rounds (41.7% exact match) is descriptive only. A language model then decided the 35 disagreements, and no person checked them one by one, so most final labels are not a human judgement. Scores are reported on three label sets because of that, as [declared beforehand](labelling-guideline.md#how-the-score-is-reported). The [PyPI regression set](../benchmarks/pypi-regression-v1/README.md) replays 50 recorded answers through the live code on every push, to catch changes in validation, naming and record building. Neither model card states a knowledge cutoff, so the 2023 benchmark may be in the models' training data; the holdout controls for that.

## Metrics

Every success target against what was measured, with each miss explained, is on the [evaluation page](evaluation.md).

### Extraction (Dunlap Go benchmark, function level)

| System | Split | Precision | Recall | F1 (95% CI) | Miss rate |
|---|---|---|---|---|---|
| ChangedFuncs (every changed function) | all | 0.225 | 0.893 | 0.360 | 9.6% |
| Keyword match (changed functions the advisory names) | all | 0.531 | 0.088 | 0.152 (0.11 to 0.20) | 83.9% |
| Best open model in Dunlap et al. (Mixtral 8x7B), as published | all | 0.60 | 0.74 | 0.66 | n/a |
| **Qwen3.8-27B Q4_K_M** | all | **0.751** | **0.621** | **0.680** (0.62 to 0.74) | 17.1% |
| Qwen3.8-27B Q4_K_M | test | 0.763 | 0.615 | 0.681 (0.61 to 0.75) | 15.9% |
| gpt-oss-120b | test | 0.691 | 0.589 | 0.636 (0.57 to 0.71) | 16.8% |

Intervals are bootstrapped over reports. The miss rate is the share of reports where no labelled symbol was returned. Only 54 of the 280 advisories name any changed function, so the keyword baseline misses most reports. Reports: [keyword match](reports/keyword-baseline.md), [Qwen, all](reports/extraction-dunlap-all-extract-v1-qwen3.8-27b-q4km.md), [Qwen, test](reports/extraction-dunlap-test-extract-v1-qwen3.8-27b-q4km.md), [gpt-oss, test](reports/extraction-dunlap-test-extract-v1-gpt-oss-120b.md). Rebuild the table with `make reproduce`.

### Extraction on Python (gold set)

| Label set | Entries | Precision | Recall | F1 (95% CI) | Miss rate |
|---|---:|---|---|---|---|
| Final labels | 54 | 0.457 | 0.525 | **0.488** (0.37 to 0.62) | 25.9% |
| Both rounds agree | 20 | 0.588 | 0.769 | 0.667 (0.48 to 0.86) | 10.0% |
| Round 1 alone | 55 | 0.479 | 0.554 | 0.514 (0.42 to 0.64) | 27.3% |

Run once, as declared ([report](reports/python-gold-v1-eval.md)). **The target, within 0.10 of the Go F1, is missed.** Expect more wrong and missing picks on PyPI than the Go table suggests. The [evaluation page](evaluation.md#python-gold-set-f1) breaks the errors down. A published record keeps every changed definition, and holds no labelled symbol for 9.3% of the final entries.

### Reliability (Qwen on Kaggle, all 280 reports)

- **Schema-valid after one repair:** 275 of the 276 reports that had candidates (99.6%; target 99%). The one dead letter had 24 candidates, and both answers hit the output limit.
- **Invented candidate IDs before validation:** 0. **Entry points:** 242 of the 251 named resolved to a definition (96.4%); the other 9 were dropped.
- **Citations after validation:** every cited hunk exists and lies inside its symbol, enforced by the validator.
- **Provider rejections:** 0 on llama.cpp. On Groq, the same model's dev run had 10 rejected generations and 4 dead letters out of 60 reports ([E1](experiments.md#e1-4-bit-self-hosted-against-hosted-serving)).
- **Prompts too large for Groq:** Groq takes at most 7,000 input tokens in one request. A prompt whose single kept candidate is larger than that is not sent and becomes a nightly dead letter. That is 25 of the 3,505 backfill prompts (0.7%), and 3 of 21 on the night of 2026-11-26 ([evaluation](evaluation.md#nightly-dead-letter-rate)).
- **Determinism:** a second Kaggle run gave byte-identical answers for 277 of 277 calls ([E5](experiments.md#e5-run-to-run-determinism-of-self-hosted-extraction)). On Groq, the same prompts asked again a day later gave the same picks, entry points and citations in 5 of 5 vulnerabilities, but reworded 2 of 7 rationales ([E13](experiments.md#e13-run-to-run-determinism-of-hosted-extraction)).

### Confidence tiers (safety view)

High confidence needs both families valid, an untruncated prompt, `subset` agreement and a public symbol ([ADR 0004](adr/0004-fall-back-to-the-baseline.md)). The rule was chosen on dev and evaluated once on test, as declared beforehand.

| Split | High-confidence reports | High-confidence miss rate | Target |
|---|---|---|---|
| dev | 27 of 60 (45%) | 3.7% (1 of 27; Wilson 95% 0.7% to 18.3%) | 2% or less |
| test | 115 of 220 (52%) | **7.0%** (8 of 115; Wilson 95% 3.6% to 13.1%) | 2% or less |
| Go holdout (unseen) | 36 of 83 (43%) | 0.0% (0 of 36; Wilson 95% 0.0% to 9.6%) | 2% or less |

**The target is not met on test.** Six of the eight test misses are fixes that never touched the labelled symbol. Releases therefore withhold the high tier until a rule meets the target on unseen data ([ADR 0008](adr/0008-withhold-high-confidence.md)). The work towards such a rule is [parked](adr/0008-withhold-high-confidence.md#amendment-2026-12-17-the-tier-is-parked): on the repository panel it could change 4.1% of alerts at most.

**On the Go temporal holdout,** evaluated once as declared ([ADR 0010](adr/0010-go-temporal-holdout.md#result-2026-11-22)), the same rule had no high-confidence miss. But only 10 of its 36 high-confidence records cover every exported function the advisory lists. A published high tier would let the scanner say "imported, not called" for code that calls one of the others. So the tier stays withheld. With dotted entry points ([E6](experiments.md#e6-entry-points-resolved-on-a-dotted-boundary)) the result is the same: 0 misses in 38, 10 of 38 covered.

Reports: [dev](reports/confidence-dunlap-dev-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-gpt-oss-120b.md), [test](reports/confidence-dunlap-test-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-gpt-oss-120b.md), [holdout](reports/holdout-go-holdout-v1-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-gpt-oss-120b.md).

**A smaller second opinion was tried and not adopted** ([E11](experiments.md#e11-a-self-hosted-second-opinion), [ADR 0007](adr/0007-self-hosted-second-opinion.md)). Self-hosted gpt-oss-20b answered all 59 dev reports and had no more high-confidence misses than gpt-oss-120b, but missed one more report overall (10.0% against 8.3%), which its declared criteria did not allow.

### Retrieval at the prompt budget

When a fix's candidates do not fit the 4,600-token budget, the prompt is cut, and a true vulnerable function that is cut cannot be picked. On the 32 cut Dunlap prompts, BM25 against the advisory kept 0.421 of the true functions, and no ranking at all kept 0.693 ([E9](experiments.md#e9-ordering-candidates-to-fit-the-prompt-budget)). Keeping the smallest candidates first was then chosen on dev and beat BM25 on the Go holdout by +0.094 (95% CI +0.042 to +0.328) ([E10](experiments.md#e10-a-replacement-for-bm25-at-the-prompt-budget-declared-before-measuring)). Through shadow-then-promote, though, the model's picks with it were no better, and it is not used ([E12](experiments.md#e12-the-switch-on-batch-before-and-after)).

### Cost

- **Benchmark:** about 31 seconds per report on two T4 GPUs.
- **PyPI backfill:** four Kaggle sessions, one shard each: 3,531 calls in 38.25 hours of answering (9.06 to 9.76 hours a session), a median of 30 seconds a call, with prompts averaging about 2,400 input and 370 output tokens. 3,505 vulnerabilities reached the model: 3,480 got a valid answer and 25 were dead letters (0.7%), with 8 provider rejections in all. Kaggle's quota of 30 GPU hours a week ran out after shards 1 to 3 and was full again for shard 4 three days later ([operations report](reports/operations.md)).
- **At paid rates:** the backfill's 8.6 million input and 1.3 million output tokens would cost $12.16 at Groq's published prices for the same model, read 2026-11-22 (`configs/pricing.toml`), or $0.0035 a vulnerability.
- **Scan time:** 0 LLM tokens.

### Quantisation

On the 55 dev reports both hosts answered, the 4-bit Kaggle model scored F1 0.705 and Groq's hosted model 0.670 (difference +0.036, 95% CI −0.003 to +0.079); 47 of 55 answers were identical. No tolerance was declared beforehand, so this is evidence, not a pass ([parity report](reports/parity-dunlap-dev-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-qwen3.8-27b.md)).

## Known failure modes

Measured in the [failure-cause breakdown](reports/failures-dunlap-all-extract-v1-qwen3.8-27b-q4km.md) and the confidence analysis:

- **Patch ceiling.** The labelled function is unchanged and only its callee or caller changed, so it is not a candidate. This is the main cause of high-confidence misses.
- **Truncation.** The budget drops the vulnerable function before the model sees it. BM25 made this worse than no ranking ([E9](experiments.md#e9-ordering-candidates-to-fit-the-prompt-budget)).
- **Large fixes, and fixes that add a new definition** ([report](reports/robustness-dunlap-v1-extract-v1-qwen3.8-27b-q4km.md)). On Dunlap reports with 15 or more candidates, the extractor misses 10 of 21. When the fix adds a new definition, such as a helper, it misses 20 of 92, against 48 of 280 overall. Fixes spread over several commits keep only a third of their labelled functions. Fixes that only add code are easier than average.
- **Exported callers left out.** A high-confidence record holds the agreed vulnerable functions and entry points, and on the Go holdout most such records left out an exported function the advisory lists (26 of 36). This is why the high tier stays withheld.
- **Model error.** A refactored or helper function is picked instead, and the two families can agree on the same wrong answer: agreement is not correctness.
- **Internal symbol found, public entry point missed** (or the reverse). An entry point must resolve to a definition: by its exact name, or to the one definition it matches on a dotted boundary, so `SetValue` is kept as `Paved.SetValue` ([E6](experiments.md#e6-entry-points-resolved-on-a-dotted-boundary)). A name that matches several definitions, or none, is dropped. Definitions are those before the fix plus what the changed modules define in the newest affected release, so a name the fix introduced is dropped unless a vulnerable release has it ([E18](experiments.md)).
- **Output limit.** Very large candidate sets can exhaust the 1,500 output tokens. A prompt that gets no valid answer is now tried once more with at most 14 candidates, which the answer can fit ([E4](experiments.md#e4-output-capacity-cap), [E12](experiments.md#the-output-cap-as-a-retry-only)). Capping every prompt instead left vulnerable functions out. The nightly's Groq extractor, limited by Groq to 1,000 output tokens a minute since 2026-11-21, already holds at most 9 candidates a prompt ([ADR 0013](adr/0013-llm-extraction-in-the-nightly.md#amendment-2026-11-21-groqs-output-limit)).
- **Prompt injection.** An advisory that names a decoy function makes both model families agree on it in 8 of 15 attackable dev reports, which would give wrong high-confidence records; telling the models nothing is vulnerable empties their answers, which the fallback makes safe, and comments planted in code moved neither much ([E8](experiments.md#e8-prompt-injection)).
- **Argument-dependent vulnerabilities** such as `yaml.load` with an unsafe `Loader` are matched on the bare name, which errs towards CALLED. Conditions appear only as text in a symbol's rationale ([ADR 0023](adr/0023-argument-dependent-vulnerabilities-match-by-name.md)).

## Release process

- The confidence rule and the gate are chosen on dev data, never on test.
- A database release passes the [release gate](architecture.md#releases-and-operations) and records its code commit, builder, snapshot hash and the release it replaces.
- A change of prompt or model needs a full evaluation, with before-and-after reports, before any release uses it. Rollback moves `latest.json` back by one commit.
