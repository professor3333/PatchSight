"""Manual overrides (design rule 10, ADR 0021): stored apart from the records, applied over
them wherever a record is read, and never above low confidence."""

import sqlite3
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from patchsight import db

NOW = datetime(2026, 11, 15, tzinfo=UTC)
VULN = "GHSA-0001-0001-0001"


def _record(**fields: object) -> db.Record:
    base: dict[str, object] = {
        "vulnerability": VULN, "package": "pyyaml", "confidence": "low", "source": "llm",
        "import_roots": ("yaml",), "entry_points": ("yaml.load",),
        "symbols": (
            db.Symbol(qualified_name="yaml.constructor.FullConstructor.make",
                      module="yaml.constructor", name="FullConstructor.make", kind="method",
                      path="lib/yaml/constructor.py"),
            db.Symbol(qualified_name="yaml.reader.Reader.peek", module="yaml.reader",
                      name="Reader.peek", kind="method", path="lib/yaml/reader.py"),
        ),
        "fix_commits": (db.FixCommitRef(repo="yaml/pyyaml", sha="a" * 40),),
        "model": "qwen/qwen3.8-27b", "prompt_version": "extract-v1", "input_hash": "h" * 64,
        "advisory_modified": NOW, "truncated": False, "extracted_at": NOW,
        "tier_reason": "no valid second opinion",
        "evidence": (
            db.SymbolEvidence(qualified_name="yaml.constructor.FullConstructor.make",
                              rationale="Builds objects from tags.", hunks=()),
            db.SymbolEvidence(qualified_name="yaml.reader.Reader.peek", rationale="Reads.",
                              hunks=()),
        ),
    }  # fmt: skip
    base.update(fields)
    return db.Record.model_validate(base)


def _override(**fields: object) -> db.Override:
    base: dict[str, object] = {
        "vulnerability": VULN, "package": "pyyaml", "mode": "replace",
        "symbols": ("yaml.constructor:FullConstructor.make", "yaml:full_load"),
        "entry_points": ("yaml.full_load",), "import_roots": ("yaml",),
        "reason": "The fix only re-registers constructors; full_load reaches them.",
        "reviewed_by": "Niroj33", "reviewed_on": date(2026, 12, 12), "issue": 7,
        "file_sha256": "f" * 64,
    }  # fmt: skip
    base.update(fields)
    return db.Override.model_validate(base)


def test_replace_makes_the_symbol_data_exactly_the_overrides() -> None:
    seen = db.apply_override(_record(), _override())
    assert [s.qualified_name for s in seen.symbols] == [
        "yaml.constructor.FullConstructor.make", "yaml.full_load",
    ]  # fmt: skip
    kept, added = seen.symbols
    assert kept.path == "lib/yaml/constructor.py"  # a name the record holds keeps its path
    assert (added.module, added.name, added.kind, added.path) == ("yaml", "full_load",
                                                                  "override", "")  # fmt: skip
    assert seen.entry_points == ("yaml.full_load",)
    assert [e.qualified_name for e in seen.evidence] == ["yaml.constructor.FullConstructor.make"]
    assert (seen.source, seen.confidence, seen.model, seen.prompt_version) == (
        "override", "low", None, None,
    )  # fmt: skip
    assert seen.tier_reason == (
        "override (replace): The fix only re-registers constructors; full_load reaches them. "
        "(reviewed by Niroj33 on 2026-12-12, #7)"
    )
    assert seen.fix_commits == _record().fix_commits


def test_add_only_raises_and_keeps_what_the_model_did() -> None:
    record = _record(confidence="high")
    seen = db.apply_override(record, _override(mode="add", issue=None))
    names = {s.qualified_name for s in seen.symbols}
    assert names == {s.qualified_name for s in record.symbols} | {"yaml.full_load"}
    assert seen.entry_points == ("yaml.load", "yaml.full_load")
    assert seen.evidence == record.evidence
    assert (seen.model, seen.source) == ("qwen/qwen3.8-27b", "override")
    assert seen.confidence == "low"  # an override never makes or keeps a record high
    assert seen.tier_reason is not None
    assert seen.tier_reason.endswith("on 2026-12-12); no valid second opinion")


def test_replace_creates_a_record_and_add_needs_one() -> None:
    created = db.apply_override(None, _override())
    assert (created.vulnerability, created.package, created.source) == (VULN, "pyyaml",
                                                                       "override")  # fmt: skip
    assert (created.import_roots, created.fix_commits, created.input_hash) == (
        ("yaml",), (), "override:" + "f" * 64,
    )  # fmt: skip
    assert created.extracted_at == datetime(2026, 12, 12, tzinfo=UTC)
    with pytest.raises(ValueError, match="no record to add to"):
        db.apply_override(None, _override(mode="add"))


def test_the_table_round_trips_and_exists_only_with_overrides(tmp_path: Path) -> None:
    path = tmp_path / "p.sqlite"
    db.write(path, [_record()], {VULN: VULN}, {})
    with sqlite3.connect(path) as connection:
        tables = {n for (n,) in connection.execute("SELECT name FROM sqlite_master")}
    assert "overrides" not in tables
    plain = db.SymbolDatabase(path)
    assert (plain.overrides(), plain.override_for(VULN, "pyyaml")) == ({}, None)
    assert plain.effective_record(VULN, "pyyaml") == _record()
    plain.close()

    other = _override(
        vulnerability="GHSA-0002-0002-0002", package="pillow", symbols=("PIL.Image:open",),
        entry_points=(), import_roots=("PIL",),
    )  # fmt: skip
    db.write(path, [_record()], {VULN: VULN}, {}, overrides=[other, _override()])
    database = db.SymbolDatabase(path)
    assert database.overrides() == {(VULN, "pyyaml"): _override(),
                                    ("GHSA-0002-0002-0002", "pillow"): other}  # fmt: skip
    assert database.override_for(VULN, "pyyaml") == _override()
    assert database.record(VULN, "pyyaml") == _record()  # stored as the pipeline built it
    assert database.effective_record(VULN, "pyyaml") == db.apply_override(_record(), _override())
    created = database.effective_records_for("GHSA-0002-0002-0002")
    assert [(r.package, r.source) for r in created] == [("pillow", "override")]
    assert [(r.vulnerability, r.source) for r in database.effective_records()] == [
        (VULN, "override"), ("GHSA-0002-0002-0002", "override"),
    ]  # fmt: skip
    database.close()


def test_an_add_override_without_a_record_changes_nothing(tmp_path: Path) -> None:
    path = tmp_path / "p.sqlite"
    db.write(path, [], {VULN: VULN}, {}, overrides=[_override(mode="add")])
    database = db.SymbolDatabase(path)
    assert database.effective_record(VULN, "pyyaml") is None
    assert database.effective_records() == []
    database.close()
