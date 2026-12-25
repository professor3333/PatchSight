"""The ``overrides`` step (ADR 0021): reviewed files checked against the database, stored
in its table, and carried by every command that rewrites a database."""

import hashlib
from datetime import UTC, datetime
from pathlib import Path

from typer.testing import CliRunner

from patchsight import db
from patchsight.pipeline import overrides
from patchsight.pipeline.__main__ import app

NOW = datetime(2026, 11, 15, tzinfo=UTC)
VULN = "GHSA-8q59-q68h-6hv4"
OTHER = "GHSA-0002-0002-0002"


def _record() -> db.Record:
    return db.Record(
        vulnerability=VULN, package="pyyaml", confidence="low", source="llm",
        import_roots=("yaml",), entry_points=(),
        symbols=(db.Symbol(qualified_name="yaml.constructor.FullConstructor.make",
                           module="yaml.constructor", name="FullConstructor.make",
                           kind="method", path="lib/yaml/constructor.py"),),
        fix_commits=(db.FixCommitRef(repo="yaml/pyyaml", sha="a" * 40),),
        model="qwen/qwen3.8-27b", prompt_version="extract-v1", input_hash="h1",
        advisory_modified=NOW, truncated=False, extracted_at=NOW,
    )  # fmt: skip


def _database(root: Path, callers: tuple[db.Callers, ...] = ()) -> Path:
    path = root / "current.sqlite"
    db.write(
        path, [_record()],
        {VULN: VULN, "CVE-2020-14343": VULN, OTHER: OTHER},
        {"db_version": "2026.12.12", "builder": "llm-v1"},
        builds=[db.BuildEntry(vulnerability=VULN, input_hash="h1", status="built"),
                db.BuildEntry(vulnerability=OTHER, input_hash="h2", status="no_github_fix")],
        import_names=[db.ImportNames(package="pillow", names=("PIL",), source="wheel")],
        callers=callers,
    )  # fmt: skip
    return path


ADD = """vulnerability = "CVE-2020-14343"
package = "PyYAML"
mode = "add"
entry_points = ["yaml.full_load"]
reason = "full_load reaches the constructors the fix re-registers."
reviewed_by = "Niroj33"
reviewed_on = 2026-12-12
issue = 7
"""

CREATE = """vulnerability = "GHSA-0002-0002-0002"
package = "Pillow"
mode = "replace"
symbols = ["PIL.Image:open"]
reason = "The fix is not on GitHub; the advisory names Image.open."
reviewed_by = "Niroj33"
reviewed_on = 2026-12-12
"""


def _files(root: Path, **texts: str) -> Path:
    directory = root / "overrides"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "README.md").write_text("not an override")
    for name, text in texts.items():
        (directory / f"{name}.toml").write_bytes(text.encode())  # as written, on any system
    return directory


def test_files_resolve_through_aliases_and_package_names(tmp_path: Path) -> None:
    directory = _files(tmp_path, yaml=ADD, pillow=CREATE)
    database = db.SymbolDatabase(_database(tmp_path))
    try:
        found, problems = overrides.resolve(directory, database)
    finally:
        database.close()
    assert problems == []
    added, created = sorted(found, key=lambda o: o.vulnerability, reverse=True)
    assert (added.vulnerability, added.package, added.mode, added.import_roots) == (
        VULN, "pyyaml", "add", ("yaml",),
    )  # fmt: skip
    assert added.file_sha256 == hashlib.sha256(ADD.encode()).hexdigest()
    assert (created.vulnerability, created.package, created.import_roots) == (
        OTHER, "pillow", ("PIL",),  # from the wheel import names the database holds
    )  # fmt: skip
    assert overrides.digests(directory) == {added.file_sha256, created.file_sha256}


def test_every_problem_is_named(tmp_path: Path) -> None:
    broken = {
        "unknown": ADD.replace("CVE-2020-14343", "CVE-2099-0001"),
        "nothing": ADD.replace('package = "PyYAML"', 'package = "pyyaml-ng"'),
        "format": ADD.replace("entry_points", 'symbols = ["yaml.load"]\nentry_points'),
        "outside": ADD.replace("yaml.full_load", "ruamel.yaml.load"),
        "twice": ADD.replace("issue = 7", "issue = 8"),
        "typo": ADD + 'reviewd_by = "x"\n',
        "unexplained": ADD.replace("full_load reaches the constructors the fix re-registers.", ""),
    }
    directory = _files(tmp_path, a_yaml=ADD, **broken)
    database = db.SymbolDatabase(_database(tmp_path))
    try:
        found, problems = overrides.resolve(directory, database)
    finally:
        database.close()
    assert [o.file_sha256 for o in found] == [hashlib.sha256(ADD.encode()).hexdigest()]
    text = "\n".join(problems)
    assert "unknown.toml: CVE-2099-0001 is not in the database" in text
    assert f"nothing.toml: {VULN} has no record for pyyaml-ng to add to" in text
    assert "format.toml: symbol 'yaml.load' is not written module:Qualified.name" in text
    assert "outside.toml: ruamel.yaml.load not under the package's import names (yaml)" in text
    assert f"twice.toml: {VULN}/pyyaml is also in a_yaml.toml" in text
    assert "typo.toml: 1 validation error for OverrideFile" in text
    assert "unexplained.toml: says neither why nor who reviewed it" in text


def _stored(record: db.Record) -> db.Callers:
    return db.Callers(
        vulnerability=record.vulnerability, package=record.package,
        symbols_digest=db.symbols_digest(record), version="5.3.1", filename="PyYAML-5.3.1.tar.gz",
        sha256="s" * 64, status="ok", seeds=1, seeds_found=1, graph_revision=5,
        callers=(("yaml.load", "yaml.constructor.FullConstructor.make"),),
    )  # fmt: skip


def test_the_command_stores_them_and_keeps_callers_of_the_overridden_record(
    tmp_path: Path,
) -> None:
    _files(tmp_path, yaml=ADD)
    _database(tmp_path, callers=(_stored(_record()),))
    runner = CliRunner()
    result = runner.invoke(app, ["overrides", "current.sqlite", "--root", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "1 overrides (0 replace, 1 add); the database had 0 before" in result.output
    database = db.SymbolDatabase(tmp_path / "current.sqlite")
    try:
        (stored,) = database.overrides().values()
        assert database.record(VULN, "pyyaml") == _record()  # the record stays as built
        seen = database.effective_record(VULN, "pyyaml")
        assert seen is not None
        assert seen.entry_points == ("yaml.full_load",)
        # Callers were computed for the record without the entry point: now stale.
        assert database.callers() == {}
        assert database.meta["overrides"] == '{"add": 1}'
    finally:
        database.close()
    # Callers computed for the overridden record survive the command run again.
    _database(tmp_path, callers=(_stored(db.apply_override(_record(), stored)),))
    again = runner.invoke(app, ["overrides", "current.sqlite", "--root", str(tmp_path)])
    assert again.exit_code == 0, again.output
    database = db.SymbolDatabase(tmp_path / "current.sqlite")
    try:
        assert set(database.callers()) == {(VULN, "pyyaml")}
    finally:
        database.close()


def test_no_change_writes_nothing(tmp_path: Path) -> None:
    path = _database(tmp_path)
    before = path.read_bytes()
    runner = CliRunner()
    result = runner.invoke(app, ["overrides", "current.sqlite", "--root", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "0 overrides (0 replace, 0 add); unchanged, nothing written" in result.output
    assert path.read_bytes() == before
    _files(tmp_path, yaml=ADD)
    assert (
        runner.invoke(app, ["overrides", "current.sqlite", "--root", str(tmp_path)]).exit_code == 0
    )
    stored = path.read_bytes()
    again = runner.invoke(app, ["overrides", "current.sqlite", "--root", str(tmp_path)])
    assert "1 overrides (0 replace, 1 add); unchanged, nothing written" in again.output
    assert path.read_bytes() == stored


def test_a_problem_writes_nothing(tmp_path: Path) -> None:
    _files(tmp_path, yaml=ADD.replace("yaml.full_load", "ruamel.load"))
    path = _database(tmp_path)
    before = path.read_bytes()
    result = CliRunner().invoke(app, ["overrides", "current.sqlite", "--root", str(tmp_path)])
    assert result.exit_code == 1
    assert "1 problems in overrides; nothing written" in result.output
    assert path.read_bytes() == before


def test_rewrites_carry_the_table_and_the_change_check_reads_it(tmp_path: Path) -> None:
    _files(tmp_path, yaml=ADD, pillow=CREATE)
    _database(tmp_path)
    runner = CliRunner()
    assert (
        runner.invoke(app, ["overrides", "current.sqlite", "--root", str(tmp_path)]).exit_code == 0
    )
    (tmp_path / "none.jsonl").write_text("")
    merged = runner.invoke(app, [
        "merge-llm", "current.sqlite", "--version", "2026.12.12.1", "--llm", "none.jsonl",
        "--root", str(tmp_path), "--out", "merged",
    ])  # fmt: skip
    assert merged.exit_code == 0, merged.output
    database = db.SymbolDatabase(tmp_path / "merged.sqlite")
    try:
        assert set(database.overrides()) == {(VULN, "pyyaml"), (OTHER, "pillow")}
    finally:
        database.close()

    def check() -> str:
        result = runner.invoke(app, ["overrides-changed", "merged.sqlite", "--root", str(tmp_path)])
        assert result.exit_code == 0, result.output
        return result.output.strip()

    assert check() == "false"
    (tmp_path / "overrides" / "pillow.toml").unlink()
    assert check() == "true"
