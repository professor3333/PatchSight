"""The release gate: a candidate database passes only if every check holds."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from patchsight import db
from patchsight.db import BuildEntry, FixCommitRef, Record, Symbol
from patchsight.facts import AdvisoryFacts
from patchsight.pipeline import gate
from patchsight.pipeline.__main__ import app

NOW = datetime(2026, 11, 17, tzinfo=UTC)


def _record(vulnerability: str, confidence: str = "low", symbols: int = 1) -> Record:
    return Record(
        vulnerability=vulnerability, package="pkg", confidence=confidence,  # type: ignore[arg-type]
        source="llm" if confidence == "high" else "fallback", import_roots=("pkg",),
        entry_points=(),
        symbols=tuple(Symbol(qualified_name=f"pkg.f{i}", module="pkg", name=f"f{i}",
                             kind="function", path="pkg/__init__.py") for i in range(symbols)),
        fix_commits=(FixCommitRef(repo="o/pkg", sha="a" * 40),), model=None,
        prompt_version=None, input_hash="h", advisory_modified=NOW, truncated=False,
        extracted_at=NOW,
    )  # fmt: skip


def _write(
    path: Path, records: list[Record], hashes: dict[str, str] | None = None,
    aliases: dict[str, str] | None = None, ledger: bool = True, names: bool = True,
) -> Path:  # fmt: skip
    keys = {r.vulnerability for r in records}
    builds = [
        BuildEntry(vulnerability=k, input_hash=(hashes or {}).get(k, "h"), status="built")
        for k in sorted(keys)
    ]
    looked_up = [db.ImportNames(package=p, names=("pkg",), source="pkg-1.0-py3-none-any.whl")
                 for p in sorted({r.package for r in records})] if names else []  # fmt: skip
    db.write(path, records, aliases if aliases is not None else {k: k for k in keys},
             {"db_version": path.stem}, builds=builds if ledger else (),
             import_names=looked_up)  # fmt: skip
    return path


def _run(tmp_path: Path, new: list[Record], old: list[Record], **kw: object) -> gate.GateReport:
    candidate = db.SymbolDatabase(_write(tmp_path / "new.sqlite", new, **kw))  # type: ignore[arg-type]
    previous = db.SymbolDatabase(_write(tmp_path / "old.sqlite", old))
    try:
        return gate.run(candidate, previous)
    finally:
        candidate.close()
        previous.close()


def _failed(report: gate.GateReport) -> set[str]:
    return {c.name for c in report.checks if not c.passed}


def test_a_healthy_candidate_passes(tmp_path: Path) -> None:
    records = [_record(f"GHSA-{i:04d}") for i in range(20)]
    report = _run(tmp_path, records, records)
    assert report.passed
    assert _failed(report) == set()


def test_mass_loss_fails_but_a_few_withdrawals_pass(tmp_path: Path) -> None:
    before = [_record(f"GHSA-{i:04d}") for i in range(100)]
    assert _run(tmp_path, before[10:], before).passed  # 10 lost: the minimum allowed
    assert _failed(_run(tmp_path, before[11:], before)) == {"no_mass_loss"}


def test_records_without_ledger_entries_or_symbols_fail(tmp_path: Path) -> None:
    records = [_record("GHSA-0001"), _record("GHSA-0002", symbols=0)]
    assert _failed(_run(tmp_path, records, records)) == {"symbols"}
    assert "ledger" in _failed(_run(tmp_path, records[:1], records[:1], ledger=False))


def test_aliases_must_reach_every_record_and_nothing_else(tmp_path: Path) -> None:
    records = [_record("GHSA-0001")]
    report = _run(tmp_path, records, records, aliases={"CVE-1": "GHSA-0001", "CVE-2": "GHSA-9"})
    assert _failed(report) == {"aliases"}
    detail = next(c.detail for c in report.checks if c.name == "aliases")
    assert "GHSA-0001" in detail  # not found by its own ID
    assert "CVE-2" in detail  # points at nothing


def test_an_unchanged_high_record_must_stay_high(tmp_path: Path) -> None:
    old = [_record("GHSA-0001", confidence="high")]
    assert _failed(_run(tmp_path, [_record("GHSA-0001")], old)) == {"high_kept"}
    changed = _run(tmp_path, [_record("GHSA-0001")], old, hashes={"GHSA-0001": "new"})
    assert changed.passed  # its inputs changed, so a fallback record is expected


def test_no_high_confidence_record_is_released_while_adr_0008_withholds_it(
    tmp_path: Path,
) -> None:
    report = _run(tmp_path, [_record("GHSA-0001", confidence="high")], [_record("GHSA-0001")])
    assert _failed(report) == {"high_withheld"}
    detail = next(c.detail for c in report.checks if c.name == "high_withheld")
    assert "GHSA-0001/pkg" in detail
    assert _run(tmp_path, [_record("GHSA-0001")], [_record("GHSA-0001")]).passed


@pytest.mark.parametrize(("lost", "code"), [(0, 0), (20, 1)])
def test_gate_db_exit_code_and_report(tmp_path: Path, lost: int, code: int) -> None:
    before = [_record(f"GHSA-{i:04d}") for i in range(30)]
    _write(tmp_path / "old.sqlite", before)
    _write(tmp_path / "new.sqlite", before[lost:])
    result = CliRunner().invoke(app, [
        "gate-db", "new.sqlite", "--previous", "old.sqlite", "--root", str(tmp_path),
        "--out", "gate",
    ])  # fmt: skip
    assert result.exit_code == code, result.output
    assert (
        (tmp_path / "gate.md")
        .read_text()
        .startswith("# Release gate PASSED" if code == 0 else "# Release gate FAILED")
    )


def test_release_notes_carry_changes_gate_provenance_and_attribution(tmp_path: Path) -> None:
    import json

    from patchsight.pipeline.update_db import UpdateReport

    records = [_record("GHSA-0001", confidence="high"), _record("GHSA-0002")]
    path = tmp_path / "db.sqlite"
    db.write(path, records, {"GHSA-0001": "GHSA-0001", "GHSA-0002": "GHSA-0002"},
             {"db_version": "2026.11.18", "updated_from": "2026.11.17", "builder": "llm-v1",
              "code_commit": "abc", "snapshot_sha256": "def",
              "import_names": json.dumps({"packages": 4, "with_names": 3}),
              "callers": json.dumps({"records": 2, "with_callers": 1}),
              "overrides": json.dumps({"add": 1})})  # fmt: skip
    (tmp_path / "latest.json").write_text(json.dumps({
        "db_version": "2026.11.18", "schema_version": db.SCHEMA_VERSION, "url": "https://x/y.gz",
        "sha256": "f" * 64, "size": 1, "built_at": NOW.isoformat(), "records": 2,
    }))  # fmt: skip
    update = UpdateReport(previous_version="2026.11.17", db_version="2026.11.18", carried=1,
                          rebuilt=1, new=0, removed=0, aliases_added=2, aliases_removed=0,
                          status={"built": 1},
                          to_extract=("GHSA-0002",))  # fmt: skip
    (tmp_path / "update.json").write_text(update.model_dump_json())
    passing = [_record("GHSA-0001"), _record("GHSA-0002")]
    gate_report = _run(tmp_path, passing, passing)
    (tmp_path / "gate.json").write_text(gate_report.model_dump_json())
    result = CliRunner().invoke(app, [
        "release-notes", "db.sqlite", "--pointer", "latest.json", "--update", "update.json",
        "--gate", "gate.json", "--root", str(tmp_path), "--out", "notes.md",
    ])  # fmt: skip
    assert result.exit_code == 0, result.output
    notes = (tmp_path / "notes.md").read_text()
    assert notes.startswith("Symbol database **2026.11.18**, updated from 2026.11.17.")
    assert "1 high confidence, 1 low confidence" in notes
    assert "1 carried unchanged, 1 rebuilt, 0 new, 0 removed; 2 aliases added" in notes
    assert "## Release gate: passed" in notes
    assert "wheels on PyPI for 3 of 4 packages. The rest keep names derived" in notes
    assert "- **Callers** for 1 of 2 records" in notes
    assert "- **Manual overrides** for 1 record (0 replace, 1 add)" in notes
    assert "IDs**" not in notes  # every vulnerability here has a record
    assert f"Asset SHA-256: `{'f' * 64}`" in notes
    assert "CC BY 4.0" in notes
    assert "No third-party source code is included." in notes
    assert (
        "symbol database is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)"
        in notes
    )


@pytest.mark.parametrize("high", [0, 1])
def test_release_notes_describe_a_merge(tmp_path: Path, high: int) -> None:
    import json

    from patchsight.pipeline.llm_records import MergeReport, Picks

    records = [_record("GHSA-0001", confidence="high" if high else "low"), _record("GHSA-0002")]
    meta = {"db_version": "2026.11.17.1", "merged_into": "2026.11.17", "builder": "llm-v1"}
    db.write(tmp_path / "db.sqlite", records, {k: k for k in ("GHSA-0001", "GHSA-0002")}, meta)
    (tmp_path / "latest.json").write_text(json.dumps({
        "db_version": "2026.11.17.1", "schema_version": db.SCHEMA_VERSION, "url": "https://x/y.gz",
        "sha256": "f" * 64, "size": 1, "built_at": NOW.isoformat(), "records": 2,
    }))  # fmt: skip
    report = MergeReport(
        previous_version="2026.11.17", db_version="2026.11.17.1", models=("qwen",),
        second_opinion_models=("gpt-oss",) if high else (), prompt_versions=("extract-v1",),
        before=Picks(vulnerabilities=895, records=934),
        after=Picks(vulnerabilities=1770, records=1855),
        tiers={"high": high, "low": 2 - high}, outcomes={"low: no valid second opinion": 2},
    )  # fmt: skip
    (tmp_path / "merge.json").write_text(report.model_dump_json())
    result = CliRunner().invoke(app, [
        "release-notes", "db.sqlite", "--pointer", "latest.json", "--merge", "merge.json",
        "--root", str(tmp_path), "--out", "notes.md",
    ])  # fmt: skip
    assert result.exit_code == 0, result.output
    notes = (tmp_path / "notes.md").read_text()
    assert notes.startswith("Symbol database **2026.11.17.1**, 2026.11.17 with new model picks.")
    assert "## Changes since 2026.11.17" in notes
    assert notes.index("## Changes since") < notes.index("## Contents")
    assert "Merges model picks from `qwen` (prompt `extract-v1`)" in notes
    assert "1,770 vulnerabilities (1,855 records) now carry model picks" in notes
    assert "up from 895 (934 records)" in notes
    assert ("second opinion `gpt-oss`" in notes) == bool(high)
    assert ("No record is high confidence yet" in notes) == (not high)
    assert ("1 record is high confidence" in notes) == bool(high)


def test_a_build_that_skipped_import_names_fails(tmp_path: Path) -> None:
    records = [_record("GHSA-0001")]
    assert _failed(_run(tmp_path / "a", records, records, names=False)) == {"import_names"}
    stale = [_record("GHSA-0001").model_copy(update={"import_roots": ("libs",)})]
    report = _run(tmp_path / "b", stale, records)
    assert _failed(report) == {"import_names"}
    detail = next(c.detail for c in report.checks if c.name == "import_names")
    assert "records not using them: GHSA-0001/pkg" in detail
    unread = db.ImportNames(package="pkg", names=(), source="no wheel on PyPI")
    path = tmp_path / "c.sqlite"
    db.write(path, stale, {"GHSA-0001": "GHSA-0001"}, {"db_version": "c"},
             builds=[BuildEntry(vulnerability="GHSA-0001", input_hash="h", status="built")],
             import_names=[unread])  # fmt: skip
    candidate, previous = db.SymbolDatabase(path), db.SymbolDatabase(path)
    try:
        assert gate.run(candidate, previous).passed  # no wheel: the path-derived roots stay
    finally:
        candidate.close()
        previous.close()


def test_aliases_may_point_at_ledgered_vulnerabilities_without_records(tmp_path: Path) -> None:
    records = [_record("GHSA-0001")]
    path = tmp_path / "c.sqlite"
    builds = [
        BuildEntry(vulnerability="GHSA-0001", input_hash="h", status="built"),
        BuildEntry(vulnerability="GHSA-0002", input_hash="h", status="no_python_fix"),
    ]
    aliases = {"GHSA-0001": "GHSA-0001", "GHSA-0002": "GHSA-0002", "PYSEC-1": "GHSA-0002"}
    names = [db.ImportNames(package="pkg", names=("pkg",), source="w.whl")]
    db.write(path, records, aliases, {"db_version": "c"}, builds=builds, import_names=names)
    unknown = tmp_path / "d.sqlite"
    db.write(unknown, records, {**aliases, "PYSEC-2": "GHSA-0009"}, {"db_version": "d"},
             builds=builds, import_names=names)  # fmt: skip
    good, bad = db.SymbolDatabase(path), db.SymbolDatabase(unknown)
    try:
        assert gate.run(good, good).passed
        report = gate.run(bad, good)
        assert _failed(report) == {"aliases"}
        assert "aliases of no known vulnerability: PYSEC-2" in next(
            c.detail for c in report.checks if c.name == "aliases"
        )
    finally:
        good.close()
        bad.close()


def _callers(record: Record) -> db.Callers:
    return db.Callers(
        vulnerability=record.vulnerability, package=record.package,
        symbols_digest=db.symbols_digest(record), version="1.0", filename="pkg-1.0.whl",
        sha256="s" * 64, status="ok", seeds=1, seeds_found=1, graph_revision=5,
        callers=(("pkg.api", "pkg.f0"),),
    )  # fmt: skip


def test_callers_of_an_unchanged_record_must_survive_a_rewrite(tmp_path: Path) -> None:
    kept, changed = _record("GHSA-0001"), _record("GHSA-0002")
    renamed = changed.model_copy(update={"entry_points": ("pkg.f0",)})  # re-extracted
    keys = {r.vulnerability: r.vulnerability for r in (kept, changed)}
    builds = [BuildEntry(vulnerability=k, input_hash="h", status="built") for k in keys]
    names = [db.ImportNames(package="pkg", names=("pkg",), source="pkg-1.0.whl")]

    def write(path: Path, records: list[Record], stored: list[db.Callers]) -> db.SymbolDatabase:
        db.write(path, records, keys, {"db_version": path.stem}, builds=builds,
                 import_names=names, callers=stored)  # fmt: skip
        return db.SymbolDatabase(path)

    previous = write(tmp_path / "old.sqlite", [kept, changed], [_callers(kept), _callers(changed)])
    # The changed record may lose its callers; the unchanged one may not.
    fine = write(tmp_path / "fine.sqlite", [kept, renamed], [_callers(kept)])
    lost = write(tmp_path / "lost.sqlite", [kept, renamed], [])
    try:
        assert "callers_kept" not in _failed(gate.run(fine, previous))
        report = gate.run(lost, previous)
        assert _failed(report) == {"callers_kept"}
        assert "GHSA-0001/pkg" in next(c.detail for c in report.checks if c.name == "callers_kept")
        assert "GHSA-0002" not in next(c.detail for c in report.checks if not c.passed)
    finally:
        for opened in (previous, fine, lost):
            opened.close()


def _override(vulnerability: str, mode: str = "add") -> db.Override:
    return db.Override.model_validate({
        "vulnerability": vulnerability, "package": "pkg", "mode": mode, "symbols": ("pkg:g",),
        "entry_points": (), "import_roots": ("pkg",), "reason": "r", "reviewed_by": "o",
        "reviewed_on": "2026-12-12", "file_sha256": "f" * 64,
    })  # fmt: skip


def test_every_override_must_still_apply(tmp_path: Path) -> None:
    records = [_record("GHSA-0001"), _record("GHSA-0002")]
    keys = {r.vulnerability: r.vulnerability for r in records} | {"GHSA-0003": "GHSA-0003"}
    builds = [BuildEntry(vulnerability=k, input_hash="h", status="built") for k in keys]
    names = [db.ImportNames(package="pkg", names=("pkg",), source="pkg-1.0.whl")]

    def check(*corrections: db.Override) -> gate.Check:
        path = tmp_path / f"c{len(list(tmp_path.iterdir()))}.sqlite"
        db.write(path, records, keys, {"db_version": "c"}, builds=builds, import_names=names,
                 overrides=corrections)  # fmt: skip
        candidate = db.SymbolDatabase(path)
        previous = db.SymbolDatabase(_write(tmp_path / "old.sqlite", records))
        try:
            return next(c for c in gate.run(candidate, previous).checks if c.name == "overrides")
        finally:
            candidate.close()
            previous.close()

    assert check().passed
    fine = check(_override("GHSA-0001"), _override("GHSA-0003", mode="replace"))
    assert (fine.passed, fine.detail) == (True, "2 manual overrides (1 replace, 1 add)")
    stale = check(_override("GHSA-0003"), _override("GHSA-0009", mode="replace"))
    assert not stale.passed  # nothing to add to; a vulnerability the build no longer knows
    assert stale.detail.endswith("no longer apply: GHSA-0003/pkg, GHSA-0009/pkg")


def test_a_rewrite_that_drops_the_advisory_facts_fails(tmp_path: Path) -> None:
    records = [_record("GHSA-0001")]
    builds = [BuildEntry(vulnerability=v, input_hash="h", status="built")
              for v in ("GHSA-0001", "GHSA-0002")]  # fmt: skip
    facts = [AdvisoryFacts(vulnerability=b.vulnerability, package="pkg") for b in builds]
    names = [db.ImportNames(package="pkg", names=("pkg",), source="w")]

    def check(old: list[AdvisoryFacts], new: list[AdvisoryFacts]) -> gate.Check:
        opened = []
        for name, stored in (("old", old), ("new", new)):
            path = tmp_path / f"{name}.sqlite"
            db.write(path, records, {"GHSA-0001": "GHSA-0001"}, {"db_version": name},
                     builds=builds, import_names=names, advisories=stored)  # fmt: skip
            opened.append(db.SymbolDatabase(path))
        report = gate.run(opened[1], opened[0])
        for database in opened:
            database.close()
        return next(c for c in report.checks if c.name == "advisories")

    assert check(facts, facts).passed
    assert check([], facts).passed  # the first release that stores them
    assert check([], []).passed
    assert not check(facts, []).passed
    partial = check(facts, facts[:1])
    assert not partial.passed
    assert "GHSA-0002" in partial.detail
