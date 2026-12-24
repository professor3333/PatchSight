# Reports

Nearly every file here is written by a pipeline command (`python -m patchsight.pipeline <command>`) from committed inputs: answer bundles, frozen benchmarks and published databases, and its Markdown has a JSON twin with the same numbers. The three recorded rehearsals and checks at the end of the table below are the exceptions. CI regenerates many of them and fails when a committed copy differs. The [evaluation page](../evaluation.md) links the newest report behind each success target, and the [experiments log](../experiments.md) links the ones each experiment rests on.

## Start here

| Report | What it shows |
|---|---|
| [Extraction on the Dunlap benchmark](extraction-dunlap-all-extract-v1-qwen3.8-27b-q4km.md) | The headline result: precision, recall, F1 and miss rate of the Kaggle Qwen run on all 280 Go reports, next to ChangedFuncs |
| [ChangedFuncs, reproduced](changedfuncs-baseline.md) | The naive baseline from the paper, reproduced on our own candidate sets |
| [Keyword match](keyword-baseline.md) | The baseline that marks the changed functions an advisory names |
| [Failure causes](failures-dunlap-all-extract-v1-qwen3.8-27b-q4km.md) | Each missed symbol and missed report, by cause: truncation, model, patch ceiling, naming |
| [Go temporal holdout](holdout-go-holdout-v1-extract-v1-qwen3.8-27b-q4km-vs-extract-v1-gpt-oss-120b.md) | The declared evaluation on reports published after the model's training ([ADR 0010](../adr/0010-go-temporal-holdout.md)) |
| [Python gold set](python-gold-v1-eval.md) | The extractor and the published records on the 60 advisories of the Python gold set, under three label sets, with how the labels were made |
| [Injection suite](injection-dunlap-dev-extract-v1-qwen3.8-27b-vs-extract-v1-gpt-oss-120b.md) | What instructions planted in advisory text and code comments do to the answers |
| [Reachability fixtures](reachability-fixtures-labelled.md) | 58 small programs, each pinned to a vulnerable package: false suppressions and verdicts |
| [Operations](operations.md) | Kaggle sessions, nightly runs, tokens against each provider's cap, cost at paid rates, and what the current database holds |

## How the files are named

| Name | What it measures | Written by |
|---|---|---|
| `extraction-<benchmark>-<split>-<tag>` | One model run's extraction scores on one split | `dunlap-extract` |
| `failures-dunlap-<split>-<tag>` | That run's misses, by cause | `failure-report` |
| `confidence-dunlap-<split>-<primary>-vs-<secondary>` | Confidence tiers from two model families, and the safety view | `confidence-report` |
| `holdout-…`, `changedfuncs-go-holdout-v1` | The Go temporal holdout and its baseline | `holdout-report`, `holdout-baseline` |
| `retrieval-<benchmark>` | True functions kept at the prompt budget, for each candidate order | `retrieval-report` |
| `robustness-dunlap-v1-<tag>` | Scores on the hard slices: many candidates, cut prompts, renamed files, add-only fixes | `robustness-report` |
| `injection-dunlap-dev-…` | The injection suite | `injection-report` |
| `panel-db-<version>` | The 20-project panel on one database: alerts with symbol data, verdicts, scan time | `panel-report` |
| `reachability-fixtures-<labelled or db-version>` | The fixtures, with labelled data or a published database | `reachability-report` |
| `shadow-<name>` | A shadow database against production: what changed, and a sample of 20 to review | `db-diff` |
| `locator-masked-<sample>[-<tag>]` | The fix-commit locator on a masked sample: heuristics, then the agent | `locator-eval`, `locator-agent-eval` |
| `python-gold-v1-agreement`, `python-gold-v1-eval` | Agreement between labelling rounds, and the gold-set score | `gold-agreement`, `gold-eval` |
| `parity-…`, `cost-quality-…`, `existing-first-…`, `added-picks-…` | One experiment each; see [experiments](../experiments.md) | `parity-report`, `cost-quality`, `existing-first-report`, `added-picks-report` |
| `operations` | The operations dashboard | `operations-report` |
| `week1-data-gate`, `fix-candidate-sample` | The Week 1 measurements behind the go decision | `week1-report`, `fix-sample` |
| `gate-rehearsal-…`, `rollback-rehearsal-…`, `determinism-…` | Recorded rehearsals and a one-off check, written up from their logs; no JSON twin | |

Reports for a shadow database never feed the evaluation page: it reads published databases only.
