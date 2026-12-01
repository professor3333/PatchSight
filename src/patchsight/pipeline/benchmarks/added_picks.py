"""Experiment E19: picks of definitions the fix adds (declared in docs/experiments.md).

Rule 5 says a vulnerable symbol must exist at the vulnerable version. A candidate the fix
itself adds exists only after it, so a model that marks it vulnerable has picked something no
vulnerable release has. E19 drops such picks after validation and asks whether extraction
improves without losing a true symbol.

The bundle (``benchmarks/dunlap-v1/added.json``) records, per Dunlap report, the candidate
names not defined in any changed file at their fix commit's parent. Names only: built offline
from the cached commits, it holds no code. Comparing names across the changed files means a
function the fix moves from one changed file to another still exists before the fix.

The report is recomputed from the committed replay bundles with the live validator, so it
costs no model call and CI regenerates it.
"""

from collections.abc import Mapping, Sequence, Set

from pydantic import BaseModel, ConfigDict

from patchsight.eval.metrics import Interval, SetScores, score
from patchsight.eval.parity import parity
from patchsight.pipeline.benchmarks.replay import ReplayBundle, replay_report
from patchsight.pipeline.diffs.commits import CommitMapping

NAME = "dunlap-v1-added"
PRIMARY = "extract-v1-qwen3.8-27b-q4km"  # the declared run: Kaggle Qwen, as published
BOOTSTRAP = 5000
SEED = 20261201
MIN_REPORTS = 10  # fewer test reports with an added pick: inconclusive


class Case(BaseModel):
    model_config = ConfigDict(frozen=True)

    report: str
    split: str
    candidates: int  # changed functions and methods offered to the model, before any cut
    added: tuple[str, ...]  # candidate names no changed file defines at the fix's parent


class Bundle(BaseModel):
    model_config = ConfigDict(frozen=True)

    benchmark: str
    split_sha256: str
    cases: tuple[Case, ...]


def describe(
    report: str, split: str, mappings: Sequence[CommitMapping], candidates: Sequence[str]
) -> Case:
    """``candidates``: the report's candidate names (changed functions and methods)."""
    before = {name for m in mappings for f in m.files for name in f.mapping.vulnerable_names}
    return Case(
        report=report,
        split=split,
        candidates=len(candidates),
        added=tuple(sorted({n for n in candidates if n not in before})),
    )


class RunScores(BaseModel):
    model_config = ConfigDict(frozen=True)

    tag: str
    model: str
    part: str
    reports: int
    reports_with_added_pick: int
    added_picks: int
    kept: SetScores
    dropped: SetScores
    f1_difference: float  # dropped minus kept, over the reports both answered
    f1_difference_ci95: Interval
    true_symbols_lost: int


class Verdict(BaseModel):
    model_config = ConfigDict(frozen=True)

    outcome: str  # pass, fail or inconclusive
    reason: str


class Report(BaseModel):
    model_config = ConfigDict(frozen=True)

    bundle_sha256: str
    runs: tuple[RunScores, ...]
    verdict: Verdict


def score_run(
    tag: str,
    run: ReplayBundle,
    part: str,
    ids: Set[str],
    added: Mapping[str, Set[str]],
    truth: Mapping[str, Set[str]],
) -> RunScores:
    """One run on one part, with added picks kept and dropped."""
    kept: dict[str, set[str] | None] = {}
    dropped: dict[str, set[str] | None] = {}
    with_added = picks = 0
    for report in run.reports:
        if report.id not in ids:
            continue
        status, names = replay_report(report, run.prompt_version)
        valid = status in ("ok", "repaired")
        gone = names & added.get(report.id, set())
        with_added += bool(gone)
        picks += len(gone)
        kept[report.id] = set(names) if valid else None
        dropped[report.id] = (set(names) - gone) if valid else None
    part_truth = {r: set(truth[r]) for r in sorted(ids) if r in kept}
    paired = parity(dropped, kept, part_truth, bootstrap=BOOTSTRAP, seed=SEED)
    before = score({r: kept[r] or set() for r in part_truth}, part_truth)
    after = score({r: dropped[r] or set() for r in part_truth}, part_truth)
    return RunScores(
        tag=tag, model=run.model, part=part, reports=len(part_truth),
        reports_with_added_pick=with_added, added_picks=picks, kept=before, dropped=after,
        f1_difference=paired.f1_difference, f1_difference_ci95=paired.f1_difference_ci95,
        true_symbols_lost=before.true_positives - after.true_positives,
    )  # fmt: skip


def verdict(test: RunScores) -> Verdict:
    """The declared rule, on the primary run's test split."""
    if test.reports_with_added_pick < MIN_REPORTS:
        return Verdict(
            outcome="inconclusive",
            reason=f"{test.reports_with_added_pick} test reports have an added pick; "
            f"the declaration needs at least {MIN_REPORTS}",
        )
    ci = test.f1_difference_ci95
    if test.true_symbols_lost == 0 and ci.low > 0:
        return Verdict(
            outcome="pass",
            reason=f"no true symbol lost; F1 difference {test.f1_difference:+.3f} "
            f"(95% CI {ci.low:+.3f} to {ci.high:+.3f}) is above zero",
        )
    n = test.true_symbols_lost
    lost = f"{n} true symbol{'' if n == 1 else 's'} lost" if n else ""
    above = "" if ci.low > 0 else f"the 95% interval ({ci.low:+.3f} to {ci.high:+.3f}) reaches zero"
    return Verdict(outcome="fail", reason="; ".join(p for p in (lost, above) if p))


def render_markdown(report: Report, bundle_path: str) -> str:
    def row(r: RunScores) -> str:
        ci = r.f1_difference_ci95
        return (
            f"| {r.model} | {r.part} | {r.reports} | {r.reports_with_added_pick} | {r.added_picks} "
            f"| {r.kept.precision:.3f} → {r.dropped.precision:.3f} "
            f"| {r.kept.recall:.3f} → {r.dropped.recall:.3f} "
            f"| {r.kept.f1:.3f} → {r.dropped.f1:.3f} "
            f"| {r.f1_difference:+.3f} ({ci.low:+.3f} to {ci.high:+.3f}) "
            f"| {r.kept.miss_rate:.1%} → {r.dropped.miss_rate:.1%} | {r.true_symbols_lost} |"
        )

    lines = [
        "# E19: picks of definitions the fix adds, on the Dunlap benchmark",
        "",
        "Generated by `python -m patchsight.pipeline added-picks-report`; do not edit by hand. "
        "Computed offline from the committed replay bundles with the live validator, and from "
        f"[`{bundle_path}`](../../{bundle_path}) (SHA-256 `{report.bundle_sha256}`), "
        "the candidate names each fix adds. No model call.",
        "",
        "An **added pick** names a candidate that no changed file defines at its fix commit's "
        "parent. Kept is the extractor as published; dropped removes added picks after "
        "validation. The F1 difference is dropped minus kept, paired by report "
        f"({BOOTSTRAP:,} bootstrap draws, seed {SEED}). The declaration is in "
        "[docs/experiments.md](../experiments.md#e19-picks-of-definitions-the-fix-adds-declared-before-measuring).",
        "",
        "| Model | Part | Reports | With an added pick | Added picks | Precision | Recall | F1 "
        "| F1 difference (95% CI) | Miss rate | True symbols lost |",
        "|---|---|---:|---:|---:|---|---|---|---|---|---:|",
        *(row(r) for r in report.runs),
        "",
        f"**Verdict, on the declared run's test split: {report.verdict.outcome}.** "
        f"{report.verdict.reason[0].upper()}{report.verdict.reason[1:]}.",
        "",
        "Dev was used to choose the factor. gpt-oss-120b is shown for completeness and decides "
        "nothing.",
        "",
    ]
    return "\n".join(lines)
