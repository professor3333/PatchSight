"""The social preview is drawn from the committed reports."""

import xml.etree.ElementTree as ET
from pathlib import Path

from patchsight.eval import results_chart, social_card

ROOT = Path(__file__).resolve().parent.parent


def test_the_card_is_redrawn_from_the_committed_reports() -> None:
    drawn = social_card.render(results_chart.bars(ROOT))
    committed = (ROOT / social_card.SVG).read_text("utf-8")
    assert drawn == committed, "run: python -m patchsight.pipeline social-card"


def test_the_card_says_each_number_and_holds_nothing_active() -> None:
    svg = (ROOT / social_card.SVG).read_text("utf-8")
    root = ET.fromstring(svg)  # noqa: S314 (this module's own output, not untrusted data)
    assert (root.get("width"), root.get("height")) == ("1280", "640")
    desc = root.find("{http://www.w3.org/2000/svg}desc")
    assert desc is not None
    assert desc.text is not None
    for bar in results_chart.bars(ROOT):
        assert f"{bar.f1:.3f}" in desc.text
        assert f">{bar.f1:.3f}</text>" in svg
    assert "<script" not in svg
    assert "href" not in svg
