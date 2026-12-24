"""The README's headline chart is drawn from the committed reports and is never stale."""

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from patchsight.eval import results_chart
from patchsight.pipeline.benchmarks import dunlap

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("theme", results_chart.THEMES)
def test_the_committed_chart_matches_the_committed_reports(theme: results_chart.Theme) -> None:
    drawn = results_chart.render(results_chart.bars(ROOT), theme)
    committed = (ROOT / results_chart.path(theme)).read_text("utf-8")
    assert drawn == committed, "stale: run python -m patchsight.pipeline results-chart"


def test_the_bars_are_the_readme_headline_table() -> None:
    rows = results_chart.bars(ROOT)
    assert [b.name for b in rows] == ["PatchSight", "Mixtral 8x7B", "ChangedFuncs", "Keyword match"]
    assert [b.ours for b in rows] == [True, False, False, False]
    by_name = {b.name: b for b in rows}
    assert by_name["Mixtral 8x7B"].f1 == dunlap.PAPER_BEST_F1
    assert by_name["Mixtral 8x7B"].low is None  # the paper published no interval
    for b in rows:
        assert 0 < b.f1 < results_chart.DOMAIN
        if b.low is not None:
            assert b.high is not None
            assert b.low <= b.f1 <= b.high < results_chart.DOMAIN
    readme = (ROOT / "README.md").read_text("utf-8")
    for b in rows:
        assert f"{b.f1:.3f}" in readme or f"{b.f1:.2f}" in readme, b.name


@pytest.mark.parametrize("theme", results_chart.THEMES)
def test_the_svg_is_well_formed_and_describes_every_value(theme: results_chart.Theme) -> None:
    svg = (ROOT / results_chart.path(theme)).read_text("utf-8")
    root = ET.fromstring(svg)  # noqa: S314 (this module's own output, not untrusted data)
    namespace = "{http://www.w3.org/2000/svg}"
    description = root.find(f"{namespace}desc")
    assert description is not None
    assert description.text
    for b in results_chart.bars(ROOT):
        assert f"{b.name} " in description.text
        assert f"F1 {b.f1:.3f}" in description.text
    assert "<script" not in svg  # an image: nothing to run
    assert "href" not in svg  # and nothing to fetch


def test_both_variants_are_in_the_readme() -> None:
    readme = (ROOT / "README.md").read_text("utf-8")
    for theme in results_chart.THEMES:
        assert str(results_chart.path(theme)) in readme
