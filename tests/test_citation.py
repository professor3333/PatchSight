"""CITATION.cff, behind GitHub's "Cite this repository" button, stays valid and current.

It must validate against the Citation File Format 1.2.0 schema (pinned in
manifests/output-schemas.json) and name the version and licence pyproject.toml releases, so a
release that bumps the version without the citation fails here first.
"""

import tomllib
from datetime import date
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent


def _citation() -> dict[str, Any]:
    document = yaml.safe_load((ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def test_the_citation_validates_against_the_published_schema(pinned_schema: Any) -> None:
    validator = pinned_schema("citation-file-format-1.2.0")
    errors = [f"{list(e.path)}: {e.message}" for e in validator.iter_errors(_citation())]
    assert not errors, errors


def test_the_citation_names_the_version_and_licence_being_released() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    citation = _citation()
    assert citation["version"] == project["version"]
    assert citation["license"] == project["license"]
    date.fromisoformat(citation["date-released"])  # a quoted ISO date, as CFF wants
    assert citation["repository-code"] == project["urls"]["Source"]


def test_the_benchmark_paper_is_credited() -> None:
    papers = [r for r in _citation()["references"] if r["type"] == "conference-paper"]
    assert [p["doi"] for p in papers] == ["10.1007/978-3-031-64171-8_18"]
