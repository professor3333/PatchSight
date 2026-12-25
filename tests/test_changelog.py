"""CHANGELOG.md stays in step with the package, and every release's notes can be made from it."""

import importlib.util
import itertools
import re
import tomllib
from datetime import date
from pathlib import Path
from types import ModuleType

import pytest
import yaml
from packaging.version import Version

ROOT = Path(__file__).resolve().parent.parent
TEXT = (ROOT / "CHANGELOG.md").read_text("utf-8")
KINDS = {"Added", "Changed", "Deprecated", "Removed", "Fixed", "Security"}  # Keep a Changelog
COMPARE = "https://github.com/professor3333/PatchSight/compare/"


def _script() -> ModuleType:
    path = ROOT / "scripts" / "cli_release_notes.py"
    spec = importlib.util.spec_from_file_location("cli_release_notes", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


notes = _script()
HEADINGS = [(m["version"], m["date"]) for m in notes.HEADING.finditer(TEXT)]
RELEASED = [(Version(v), date.fromisoformat(d)) for v, d in HEADINGS if v != "Unreleased"]


def test_unreleased_comes_first_then_releases_newest_first() -> None:
    assert HEADINGS[0] == ("Unreleased", None)
    assert all(d is not None for _, d in HEADINGS[1:])
    versions = [v for v, _ in RELEASED]
    assert versions == sorted(versions, reverse=True)
    assert len(set(versions)) == len(versions)
    dates = [d for _, d in RELEASED]
    assert dates == sorted(dates, reverse=True)


def test_sections_use_the_standard_kinds() -> None:
    assert set(re.findall(r"^### (.+)$", TEXT, re.M)) <= KINDS


def test_every_heading_links_to_its_changes() -> None:
    links = dict(re.findall(r"^\[([^\]]+)\]: (\S+)$", TEXT, re.M))
    assert set(links) == {v for v, _ in HEADINGS}
    chain = [f"v{v}" for v, _ in RELEASED]  # newest first; each compares with the one before
    assert links["Unreleased"] == f"{COMPARE}{chain[0]}...HEAD"
    for current, previous in itertools.pairwise(chain):
        assert links[current[1:]] == f"{COMPARE}{previous}...{current}"
    assert links[chain[-1][1:]].endswith(f"/releases/tag/{chain[-1]}")


def test_the_package_version_has_its_dated_section() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    citation = yaml.safe_load((ROOT / "CITATION.cff").read_text("utf-8"))
    released = dict(RELEASED)
    version = Version(project["version"])
    assert version in released, "a version bump needs its changelog section"
    assert str(citation["date-released"]) == released[version].isoformat()


def test_release_notes_come_from_the_section_with_links_that_work_elsewhere() -> None:
    version = str(RELEASED[0][0])
    text = notes.notes(TEXT, version)
    assert text.startswith(f"Install with `pip install patchsight=={version}`")
    assert "### " in text
    assert not re.search(r"\]\((?!https?://|#)", text), "a relative link would break on GitHub"
    assert f"](https://github.com/professor3333/PatchSight/blob/v{version}/" in text
    assert "[Unreleased]:" not in text


def test_a_version_without_a_dated_section_is_refused() -> None:
    with pytest.raises(SystemExit, match=r"no section for 9\.9\.9"):
        notes.notes(TEXT, "9.9.9")
    with pytest.raises(SystemExit, match="no date"):
        notes.section("## [1.0.0]\n\n- something\n", "1.0.0")
    with pytest.raises(SystemExit, match="empty"):
        notes.section("## [1.0.0] - 2027-01-01\n\n## [0.9.0] - 2026-12-01\n", "1.0.0")


def test_the_package_metadata_links_the_changelog() -> None:
    urls = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["urls"]
    assert urls["Changelog"] == f"{urls['Source']}/blob/main/CHANGELOG.md"
    assert urls["Documentation"] == f"{urls['Source']}/blob/main/docs/README.md"


def test_the_docs_pin_the_package_version() -> None:
    """The README, the PyPI page and the hook manifest show the release being prepared, so
    what a reader copies is what the tag runs."""
    version = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    pin = re.compile(r"PatchSight@v([0-9][^\s`]*)|^\s*#?\s*rev: v(\S+)$", re.M)
    for name in ("README.md", "docs/pypi.md", ".pre-commit-hooks.yaml"):
        text = (ROOT / name).read_text("utf-8")
        found = {action or hook for action, hook in pin.findall(text)}
        assert found == {version}, f"{name} pins {sorted(found)}, not {version}"
