"""The README's example scan: the text, the SVG and the README section agree, and drawing
keeps every character. Offline: the committed text is the scan's output."""

import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from patchsight.pipeline import scan_demo

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = (ROOT / scan_demo.TEXT).read_text("utf-8")
SVG_NS = "{http://www.w3.org/2000/svg}"


def test_the_committed_svg_and_readme_section_come_from_the_committed_text() -> None:
    """Regenerate with `python -m patchsight.pipeline scan-demo --db <database>`."""
    assert (ROOT / scan_demo.SVG).read_text("utf-8") == scan_demo.render_svg(OUTPUT)
    readme = (ROOT / scan_demo.README).read_text("utf-8")
    assert scan_demo.readme_section(OUTPUT) in readme
    assert readme.count(scan_demo.START) == readme.count(scan_demo.END) == 1


def test_the_text_is_a_scan_of_the_demo_project_with_a_published_database() -> None:
    header = OUTPUT.split("\n", 1)[0]
    assert re.match(r"Lockfile: requirements\.txt \(\d+ pinned, \d+ unpinned\)", header)
    assert re.search(r"DB: \d{4}\.\d{2}\.\d{2}(\.\d+)? \(", header)  # a release, not a shadow
    assert "Warning:" not in OUTPUT  # drawn from a current database
    for heading in ("CALLED (fix first)", "NOT IMPORTED (transitive only)", "UNKNOWN ("):
        assert f"\n{heading}" in OUTPUT
    assert "call path: " in OUTPUT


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


def test_the_window_shows_the_command_then_every_line() -> None:
    svg = scan_demo.render_svg(OUTPUT)
    command, *rows = _drawn_lines(svg)
    assert command == f"$ {scan_demo.COMMAND}"
    assert all(len(row) <= scan_demo.COLUMNS for row in rows)
    drawn = "".join(row.replace(" ", "") for row in rows)
    assert drawn == "".join(OUTPUT.split())  # nothing lost or added, only wrapped
    width = int(_parse(svg).attrib["width"])
    assert width >= 2 * scan_demo.PAD + scan_demo.COLUMNS * scan_demo.CHAR_WIDTH - 1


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
