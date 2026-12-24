# Documentation

PatchSight has two halves: an offline pipeline, the only place a language model runs, and a scanner that reads its database with no model and no server. These pages cover how to use it, how it is built and how it is measured.

## Using PatchSight

| Page | What it covers |
|---|---|
| [README](../README.md) | Install, scan, the GitHub Action, reading the verdicts, writing VEX for reviewed alerts |
| [Example project](demo/) | The small project the README's example scan runs on |
| [Explorer](https://professor3333.github.io/PatchSight/) | Every vulnerability in the current database, searchable by any advisory ID or package |
| [Changelog](../CHANGELOG.md) | What changed for users in each CLI release |
| [Manual overrides](../overrides/README.md) | How a reviewed correction to a record reaches every later release |
| [Security policy](../SECURITY.md) | How to report a vulnerability in PatchSight privately |

## How it is built

| Page | What it covers |
|---|---|
| [Proposal](proposal.md) | Scope and design, the source of truth |
| [Architecture](architecture.md) | The pipeline and the scanner as built, releases and operations, and where each design rule is enforced |
| [Decision records](adr/README.md) | 26 decisions people would question, each with its context and consequences, including the rejected ones |
| [Threat model](threat-model.md) | The path from planted text to a false "not affected", and the defences and tests that cover it |
| [Model card](model_card.md) | The extraction system: intended use, provenance, metrics and known failure modes |
| [Dataset card](dataset_card.md) | The symbol database: sources, counts, confidence tiers, licence and what it leaves out |

## How it is measured

| Page | What it covers |
|---|---|
| [Evaluation](evaluation.md) | Every success target from the proposal against what was measured, and why each missed one is missed |
| [Experiments](experiments.md) | Every controlled experiment, E1 to E20, including the ones that lost |
| [Definition of done](definition-of-done.md) | Each item checked, with its evidence |
| [Reports](reports/README.md) | The generated reports behind every number, and how their files are named |
| [Labelling guideline](labelling-guideline.md) | How the Python gold set was labelled, and the conditions each round was labelled under |
| [Dunlap benchmark](../benchmarks/dunlap-v1/README.md) | The Go benchmark the headline result is measured on |
| [PyPI regression set](../benchmarks/pypi-regression-v1/README.md) | 50 PyPI vulnerabilities whose output is pinned and checked on every push |
| [Reachability fixtures](../tests/fixtures/reachability/README.md) | 58 small programs, each pinned to a vulnerable package, for false suppressions |
| [Smoke check](../tests/fixtures/smoke/README.md) | The end-to-end scan every CLI release runs before it publishes |

[`pypi.md`](pypi.md) is the package's description on PyPI.
