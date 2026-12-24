"""The social preview is drawn from the committed reports, and its PNG from the committed SVG."""

import hashlib
import struct
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

from patchsight.eval import results_chart, social_card

ROOT = Path(__file__).resolve().parent.parent


def _chunks(png: bytes) -> list[tuple[bytes, bytes]]:
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    found, at = [], 8
    while at < len(png):
        (length,) = struct.unpack(">I", png[at : at + 4])
        kind, data = png[at + 4 : at + 8], png[at + 8 : at + 8 + length]
        (crc,) = struct.unpack(">I", png[at + 8 + length : at + 12 + length])
        assert crc == zlib.crc32(kind + data), kind
        found.append((kind, data))
        at += 12 + length
    return found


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


def test_the_png_is_rendered_from_the_committed_svg() -> None:
    chunks = _chunks((ROOT / social_card.PNG).read_bytes())
    width, height = struct.unpack(">II", chunks[0][1][:8])
    assert chunks[0][0] == b"IHDR"
    assert (width, height) == (1280, 640)
    texts = dict(data.split(b"\0", 1) for kind, data in chunks if kind == b"tEXt")
    svg = (ROOT / social_card.SVG).read_bytes()
    assert texts[b"svg-sha256"].decode() == hashlib.sha256(svg).hexdigest(), (
        "re-render: uv run --no-project --with playwright==1.49.1 "
        "python -I scripts/render_social_preview.py"
    )
