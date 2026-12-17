"""The success-targets table in docs/evaluation.md, read from the committed reports only."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from patchsight.eval import scorecard
from patchsight.pipeline.benchmarks import python_gold as gold
from patchsight.pipeline.llm.config import load_config
from patchsight.pipeline.locator.masked import LocatorReport, VariantScores
from patchsight.pipeline.nightly_runs import NightlyRun
from patchsight.pipeline.operations import OperationsReport

REPO = Path(__file__).resolve().parents[1]


def test_the_committed_table_is_what_the_reports_give() -> None:
    dotted = load_config(REPO / "configs" / "llm.toml").validation.dotted_entry_points
    page = (REPO / scorecard.PAGE).read_text("utf-8")
    card = scorecard.build(REPO, dotted=dotted)
    assert scorecard.fill(page, scorecard.render(card)) == page, (
        "docs/evaluation.md is stale: run python -m patchsight.pipeline scorecard"
    )
    assert len(card.targets) == 13  # every target in proposal §8
    assert all(row.sources for row in card.targets)


def test_the_newest_published_database_counts_and_a_shadow_never(tmp_path: Path) -> None:
    for name in ("panel-db-2026.11.9", "panel-db-2026.11.18", "panel-db-2026.11.18.1",
                 "panel-db-2026.11.23-shadow-dotted", "other-panel-db-2026.12.1"):  # fmt: skip
        (tmp_path / f"{name}.json").write_text("{}")
    assert scorecard.latest(tmp_path, "panel").name == "panel-db-2026.11.18.1.json"
    with pytest.raises(FileNotFoundError):
        scorecard.latest(tmp_path, "reachability-fixtures")


@pytest.mark.parametrize(
    ("final", "agreed", "first", "status"),
    [(0.60, 0.70, 0.62, "met"), (0.70, 0.70, 0.40, "missed"), (0.40, 0.70, 0.70, "missed")],
)
def test_the_gold_target_is_met_only_when_every_label_set_agrees(
    tmp_path: Path, final: float, agreed: float, first: float, status: str
) -> None:
    go = f"extraction-dunlap-all-{scorecard.EXTRACTOR}.json"
    (tmp_path / go).write_text((REPO / scorecard.REPORTS / go).read_text())
    [score] = gold.score_against(
        [gold.Label(advisory="A", package="p", version="1", symbols=("p:x",), status="labelled",
                    round=1)],
        {"Extractor alone": {"A/p": {"p.x"}}}, 10,
    )  # fmt: skip
    rows = [
        score.model_copy(update={"labels": labels, "strict": score.strict.model_copy(
            update={"f1": f1})}).model_dump(mode="json")
        for labels, f1 in ((gold.FINAL, final), (gold.AGREED, agreed), (gold.FIRST, first))
    ]  # fmt: skip
    (tmp_path / f"{gold.NAME}-eval.json").write_text(json.dumps(rows))
    row = scorecard.python_gold(tmp_path)  # the Go F1 is 0.680
    assert row.status == status
    assert f"F1 {final:.3f} on the final labels" in row.measured
    assert f"{first:.3f} on round 1 alone" in row.measured


def test_only_the_marked_section_is_replaced() -> None:
    page = f"intro\n{scorecard.START}\nold\n{scorecard.END}\nafter\n"
    assert scorecard.fill(page, f"{scorecard.START}\nnew\n{scorecard.END}") == (
        f"intro\n{scorecard.START}\nnew\n{scorecard.END}\nafter\n"
    )
    with pytest.raises(ValueError, match="no"):
        scorecard.fill("a page without the markers", "table")


def _operations(tmp_path: Path, nights: list[dict[str, int]]) -> Path:
    when = datetime(2026, 11, 23, tzinfo=UTC)
    runs = tuple(NightlyRun(run_id=i, event="schedule", conclusion="success", started=when,
                            extraction=n) for i, n in enumerate(nights))  # fmt: skip
    report = OperationsReport(generated_at=when, sessions=(), weeks=(), hosted=(),
                              database=None, nightly=runs)  # fmt: skip
    (tmp_path / "operations.json").write_text(report.model_dump_json())
    return tmp_path


def test_the_nightly_rate_counts_only_nights_that_extracted(tmp_path: Path) -> None:
    row = scorecard.nightly_dead_letters(_operations(tmp_path, [{}, {}]))
    assert (row.measured, row.status) == ("—", "not measured yet")
    row = scorecard.nightly_dead_letters(
        _operations(tmp_path, [{}, {"ok": 24, "repaired": 1}, {"ok": 23, "dead_letter": 2}])
    )
    assert (row.measured, row.status) == ("4.0% (2 of 50) over 2 nights", "missed")
    row = scorecard.nightly_dead_letters(_operations(tmp_path, [{"ok": 99, "dead_letter": 1}]))
    assert row.status == "met"  # 1.0%: under 2%


def _locator(tmp_path: Path, sample: str, agent: bool, by_change: bool, **counts: int) -> None:
    scores = VariantScores(variant="agent" if agent else "ranked", cases=100, abstain_reasons={},
                           wrong_linked_in_range=0, median_requests=1, **counts)  # fmt: skip
    report = LocatorReport(sample=sample, seed=1, snapshot_sha256="0" * 64, eligible=1,
                           scores=(scores,), results={}, scored_by_change=by_change)  # fmt: skip
    if agent:  # the agent's file carries its runs beside the report
        path = tmp_path / f"locator-{sample}-{scorecard.LOCATOR_AGENT}.json"
        path.write_text(json.dumps({"report": report.model_dump(mode="json"), "runs": []}))
    else:
        (tmp_path / f"locator-{sample}.json").write_text(report.model_dump_json())


def test_the_locator_row_reads_the_newest_declared_evaluation(tmp_path: Path) -> None:
    _locator(tmp_path, "masked-v1", False, False, exact=20, wrong=50, abstained=30)
    _locator(tmp_path, "masked-v1", True, False, exact=40, wrong=12, abstained=48)
    _locator(tmp_path, "masked-v2", False, True, exact=25, wrong=50, abstained=25, same_change=5)
    row = scorecard.locator(tmp_path)  # v2's agent has not run: the v1 evaluation stands
    assert row.measured.startswith("masked-v1, 100 cases: agent 40.0% exact, 12.0% wrong")
    assert row.threshold == "exact SHA 70% or more, wrong 5% or less"

    _locator(tmp_path, "masked-v2", True, True, exact=66, wrong=9, abstained=25, same_change=5)
    row = scorecard.locator(tmp_path)
    assert row.measured.startswith(
        "masked-v2, 100 cases: agent 71.0% found, 4.0% wrong (66.0% and 9.0% by exact SHA); "
        "ranked heuristic 30.0% found, 45.0% wrong"
    )
    assert row.status == "met"  # by the change: 71% found, 4% wrong
    assert [Path(s).name for s in row.sources] == [
        f"locator-masked-v2-{scorecard.LOCATOR_AGENT}.md",
        "locator-masked-v2.md",
    ]
