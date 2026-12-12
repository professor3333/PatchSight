"""The end-to-end smoke check (scripts/smoke_scan.py), offline: the same fixture, database
and checks the release job runs against the built wheel, with OSV stubbed."""

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest
from typer.testing import CliRunner

from patchsight import db
from patchsight.cli import app
from patchsight.scan import run

ROOT = Path(__file__).resolve().parent.parent


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("smoke_scan", ROOT / "scripts" / "smoke_scan.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


smoke = _script()


@pytest.fixture
def scanned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    database = tmp_path / "smoke.sqlite"
    smoke.build_database(smoke.FIXTURE, database)
    project = smoke.write_project(smoke.FIXTURE, tmp_path / "project")

    def osv(packages: list[tuple[str, str]], client: object = None) -> dict[
        tuple[str, str], list[str]
    ]:  # fmt: skip
        # What api.osv.dev answers for PyYAML 5.3.1, cut to this vulnerability's two IDs.
        assert packages == [("pyyaml", "5.3.1")]
        return {packages[0]: ["GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"]}

    monkeypatch.setattr(run.osv_client, "query", osv)
    return database, project


def test_the_fixture_project_is_called_through_its_call_path(scanned: tuple[Path, Path]) -> None:
    database, project = scanned
    result = CliRunner().invoke(
        app, ["scan", str(project), "--db", str(database), "--format", "json"]
    )
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert smoke.check_scan(report, smoke.expected(smoke.FIXTURE)) == []
    (alert,) = report["alerts"]  # both IDs are one vulnerability: one alert
    assert alert["path"] == [
        "yaml.full_load", "yaml.loader.FullLoader", "yaml.constructor.FullConstructor",
    ]  # fmt: skip


def test_explain_shows_the_record_and_its_provenance(scanned: tuple[Path, Path]) -> None:
    database, _ = scanned
    result = CliRunner().invoke(app, ["explain", smoke.QUERY, "--db", str(database)])
    assert result.exit_code == 0, result.output
    assert smoke.check_explain(result.output, smoke.expected(smoke.FIXTURE)) == []


def test_the_checks_catch_a_wrong_verdict(scanned: tuple[Path, Path]) -> None:
    want = smoke.expected(smoke.FIXTURE)
    wrong = {"advisory": "GHSA-8q59-q68h-6hv4", "aliases": [], "verdict": "UNKNOWN",
             "reason": "no hit", "evidence": [], "matched": [], "path": []}  # fmt: skip
    report = {"alerts": [wrong]}
    problems = smoke.check_scan(report, want)
    assert [p.split(" ")[0] for p in problems] == ["verdict", "evidence", "matched", "call"]
    assert smoke.check_scan({"alerts": []}, want) == [
        "expected one alert for GHSA-8q59-q68h-6hv4, found 0"
    ]
    assert len(smoke.check_explain("", want)) == 4


def test_the_fixture_record_matches_the_database_it_builds(tmp_path: Path) -> None:
    path = tmp_path / "smoke.sqlite"
    smoke.build_database(smoke.FIXTURE, path)
    data = json.loads((smoke.FIXTURE / "database.json").read_text("utf-8"))
    database = db.SymbolDatabase(path)
    try:
        (record,) = database.all_records()
        assert record.model_dump(mode="json") == data["records"][0]
        # The stored callers are used only while their digest matches the record.
        (callers,) = database.callers().values()
        assert callers.symbols_digest == db.symbols_digest(record)
    finally:
        database.close()
    # No requirements.txt is committed: dependency bots never see the vulnerable pin.
    assert not list(smoke.FIXTURE.rglob("requirements*.txt"))
