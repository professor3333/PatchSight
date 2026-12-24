"""docs/adr/README.md lists every decision record once, under its own title and status."""

import re
from pathlib import Path

ADR = Path(__file__).resolve().parents[1] / "docs" / "adr"
ROW = re.compile(r"^\| \[(\d{4})\]\(([^)]+)\) \| (.+?) \| (.+?) \| (.+?) \|$", re.M)


def _records() -> dict[str, tuple[str, str, str]]:
    """Number -> (file name, title, first word of the status line), from each record."""
    found = {}
    for path in sorted(ADR.glob("[0-9][0-9][0-9][0-9]-*.md")):
        text = path.read_text("utf-8")
        heading = re.match(r"# ADR (\d{4}): (.+)\n", text)
        status = re.search(r"^- \*\*Status:\*\* (\w+)", text, re.M)
        assert heading, f"{path.name} has no '# ADR NNNN: title' heading"
        assert status, f"{path.name} has no status line"
        assert path.name.startswith(heading.group(1)), path.name
        found[heading.group(1)] = (path.name, heading.group(2), status.group(1))
    return found


def test_every_record_is_listed_once_under_its_title_and_status() -> None:
    rows = ROW.findall((ADR / "README.md").read_text("utf-8"))
    records = _records()
    assert [r[0] for r in rows] == sorted(records), "the index must list every record, in order"
    for number, target, title, _area, status in rows:
        name, own_title, own_status = records[number]
        assert target == name, number
        assert title == own_title, number
        assert status.split(";")[0].split()[0] == own_status, number
