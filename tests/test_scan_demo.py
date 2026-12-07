"""The README's example scan: drawing keeps every character, and the demo project has no
lockfile a dependency bot would read."""

import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from patchsight.pipeline import scan_demo

ROOT = Path(__file__).resolve().parent.parent
SVG_NS = "{http://www.w3.org/2000/svg}"


def test_the_demo_has_no_lockfile_a_dependency_bot_would_read() -> None:
    demo = ROOT / scan_demo.DEMO
    names = {p.name for p in demo.rglob("*")}
    assert not {n for n in names if re.search(r"requirements.*\.(txt|in)$|\.lock$", n)}
    lockfile = tomllib.loads((demo / "demo.toml").read_text("utf-8"))["lockfile"]
    assert "==" in lockfile


def _parse(svg: str) -> ET.Element:
    return ET.fromstring(svg)  # noqa: S314 (this module's own output, not untrusted data)


def _drawn_lines(svg: str) -> list[str]:
    root = _parse(svg)
    return ["".join(t.itertext()) for t in root.iter(f"{SVG_NS}text")]


LINE = st.text(st.sampled_from([*"ab <>&'\"-/.", "é"]), max_size=300)


@given(lines=st.lists(LINE, min_size=1, max_size=20), columns=st.integers(20, 120))
def test_drawing_escapes_and_keeps_every_character(lines: list[str], columns: int) -> None:
    output = "\n".join(lines) + "\n"
    rows = _drawn_lines(scan_demo.render_svg(output, columns=columns))[1:]  # parses as XML
    assert "".join("".join(rows).split()) == "".join(output.split())
    assert all(len(row) <= columns for row in rows)


@pytest.mark.parametrize(
    ("line", "rows"),
    [
        ("short", ["short"]),
        ("    a b c d e f", ["    a b c", "    d e f"]),
        (" " * 12, [""]),
        ("    " + "x" * 12, ["    xxxxx", "    xxxxx", "    xx"]),
    ],
)
def test_long_lines_wrap_at_spaces_keeping_their_indent(line: str, rows: list[str]) -> None:
    assert scan_demo.wrap(line, columns=9) == rows
