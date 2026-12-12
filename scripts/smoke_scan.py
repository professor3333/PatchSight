"""End-to-end smoke check of an installed PatchSight CLI.

Builds the one-record database in ``tests/fixtures/smoke/database.json``, writes the fixture
project with its lockfile as ``requirements.txt`` in a scratch folder, then runs
``patchsight scan`` (JSON) and ``patchsight explain CVE-2020-14343`` against that database
and checks what they say. The scan asks the OSV API about PyYAML 5.3.1, so it needs the
network.

Run it with ``python -I`` from the environment whose CLI is to be checked; the release job
runs it against the built wheel:

    /tmp/smoke/bin/python -I scripts/smoke_scan.py

Exit status: 0 if every check holds, 1 otherwise (each failed check is printed).
"""

import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

FIXTURE = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "smoke"
QUERY = "CVE-2020-14343"


def build_database(fixture: Path, path: Path) -> None:
    """The fixture's records, aliases, ledger, import names and callers as a database."""
    from patchsight import db

    data = json.loads((fixture / "database.json").read_text("utf-8"))
    db.write(
        path,
        [db.Record.model_validate(r) for r in data["records"]],
        data["aliases"],
        data["meta"],
        builds=[db.BuildEntry.model_validate(b) for b in data["builds"]],
        import_names=[db.ImportNames.model_validate(n) for n in data["import_names"]],
        callers=[db.Callers.model_validate(c) for c in data["callers"]],
    )


def expected(fixture: Path) -> Mapping[str, str]:
    expectations: Mapping[str, str] = tomllib.loads((fixture / "smoke.toml").read_text("utf-8"))[
        "expected"
    ]
    return expectations


def write_project(fixture: Path, target: Path) -> Path:
    """A scratch copy of the project, with the lockfile written out as requirements.txt."""
    shutil.copytree(fixture / "project", target)
    lockfile = tomllib.loads((fixture / "smoke.toml").read_text("utf-8"))["lockfile"]
    (target / "requirements.txt").write_text(lockfile.lstrip("\n"), "utf-8")
    return target


def check_scan(report: Mapping[str, Any], want: Mapping[str, str]) -> list[str]:
    """Every way the JSON report differs from what the fixture expects."""
    alerts = [
        a for a in report.get("alerts", [])
        if want["advisory"] in [a["advisory"], *a.get("aliases", [])]
    ]  # fmt: skip
    if len(alerts) != 1:
        return [f"expected one alert for {want['advisory']}, found {len(alerts)}"]
    (alert,) = alerts
    problems = []
    if alert["verdict"] != want["verdict"]:
        problems.append(
            f"verdict {alert['verdict']}, expected {want['verdict']}: {alert['reason']}"
        )
    places = [f"{e['path']}:{e['line']}" for e in alert.get("evidence", [])]
    if want["evidence"] not in places:
        problems.append(f"evidence {places}, expected {want['evidence']}")
    if want["matched"] not in alert.get("matched", []):
        problems.append(f"matched {alert.get('matched')}, expected {want['matched']}")
    path = alert.get("path", [])
    if not path or path[-1] != want["path_ends"]:
        problems.append(f"call path {path}, expected one ending at {want['path_ends']}")
    return problems


def check_explain(text: str, want: Mapping[str, str]) -> list[str]:
    """``explain`` must show the record with its provenance: tier, fix commit, callers."""
    needed = (
        f"{want['advisory']} (also ",
        "pyyaml: LOW confidence",
        "https://github.com/yaml/pyyaml/commit/a001f2782501ad2d24986959f0239a354675f9dc",
        "callers (22, read from pyyaml 5.3.1)",
    )
    return [f"explain does not show {n!r}" for n in needed if n not in text]


def _cli() -> list[str]:
    found = Path(sys.executable).parent / "patchsight"
    if not found.exists():
        raise SystemExit(f"no patchsight next to {sys.executable}")
    return [str(found)]


def _run(command: Sequence[str]) -> str:
    done = subprocess.run(command, capture_output=True, text=True, check=False)  # noqa: S603
    if done.returncode != 0:
        raise SystemExit(f"{' '.join(command)} exited {done.returncode}:\n{done.stderr}")
    return done.stdout


def main() -> int:
    want = expected(FIXTURE)
    with tempfile.TemporaryDirectory() as scratch:
        database = Path(scratch) / "smoke.sqlite"
        build_database(FIXTURE, database)
        project = write_project(FIXTURE, Path(scratch) / "project")
        cli = _cli()
        report = json.loads(
            _run([*cli, "scan", str(project), "--db", str(database), "--format", "json"])
        )
        explained = _run([*cli, "explain", QUERY, "--db", str(database)])
    problems = check_scan(report, want) + check_explain(explained, want)
    for problem in problems:
        print(f"FAIL {problem}")
    if not problems:
        print(f"smoke check passed: {want['advisory']} is {want['verdict']} at {want['evidence']}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
