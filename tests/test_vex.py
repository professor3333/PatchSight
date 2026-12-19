"""OpenVEX only for statements a person approved (ADR 0019, design rule 9)."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from patchsight import vex
from patchsight.cli import app
from patchsight.scan.verdicts import Alert

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
REASON = "symbol data is low confidence, so 'not called' cannot be claimed"
HEADER = 'product = "pkg:github/example/app"\nauthor = "Example Security <sec@example.com>"\n'
NOT_AFFECTED = """
[[statement]]
vulnerability = "{vuln}"
package = "{package}"
version = "5.3.1"
status = "not_affected"
justification = "vulnerable_code_not_in_execute_path"
impact = "Only yaml.safe_load is used, on files the service writes itself."
approved_by = "Jane Doe"
approved_on = 2026-11-30
"""


def _alert(verdict: str = "UNKNOWN", advisory: str = "GHSA-8q59-q68h-6hv4") -> Alert:
    # As a scan gives it: the IDs OSV returned for the lockfile, no CVE.
    return Alert(advisory=advisory, aliases=("PYSEC-2021-142",),
                 package="pyyaml", version="5.3.1", verdict=verdict,  # type: ignore[arg-type]
                 reason=REASON)  # fmt: skip


def _approvals(tmp_path: Path, body: str) -> vex.Approvals:
    path = tmp_path / "patchsight-vex.toml"
    path.write_text(HEADER + body)
    return vex.load_approvals(path)


def _one(
    tmp_path: Path, vuln: str = "GHSA-8q59-q68h-6hv4", package: str = "pyyaml"
) -> vex.Approvals:
    return _approvals(tmp_path, NOT_AFFECTED.format(vuln=vuln, package=package))


def test_nothing_is_written_without_approvals(tmp_path: Path) -> None:
    with pytest.raises(vex.ApprovalsError, match="no approvals file"):
        vex.load_approvals(tmp_path / "absent.toml")
    with pytest.raises(vex.ApprovalsError, match="no statements"):
        _approvals(tmp_path, "")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (('status = "not_affected"', 'status = "fine"'), "statement.0.status"),
        (('justification = "vulnerable_code_not_in_execute_path"', 'justification = "trust me"'),
         "statement.0.justification"),
        (('impact = "Only yaml.safe_load is used, on files the service writes itself."\n', ""),
         "needs a justification and an impact statement"),
        (('approved_by = "Jane Doe"\n', ""), "statement.0.approved_by"),
        (('status = "not_affected"', 'status = "affected"'), "only not_affected takes"),
    ],
)  # fmt: skip
def test_a_statement_must_say_what_its_status_needs(
    tmp_path: Path, change: tuple[str, str], message: str
) -> None:
    body = NOT_AFFECTED.format(vuln="GHSA-8q59-q68h-6hv4", package="pyyaml").replace(*change)
    with pytest.raises(vex.ApprovalsError, match=message):
        _approvals(tmp_path, body)


def test_the_document_holds_exactly_the_approved_statements(tmp_path: Path) -> None:
    other = _alert(advisory="GHSA-rprw-h62v-c2w7")  # no approval: left out
    document = vex.build(_one(tmp_path), [_alert(), other], "2026.12.02", "0.11.0", NOW)
    assert document["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert str(document["@id"]).startswith("urn:uuid:")
    assert document["author"] == "Example Security <sec@example.com>"
    assert document["timestamp"] == "2026-11-30T12:00:00Z"
    assert document["version"] == 1
    assert document["tooling"] == "patchsight 0.11.0"
    [statement] = document["statements"]  # type: ignore[misc]
    assert statement == {
        "vulnerability": {"name": "GHSA-8q59-q68h-6hv4", "aliases": ["PYSEC-2021-142"]},
        "timestamp": "2026-11-30T00:00:00Z",
        "products": [{"@id": "pkg:github/example/app",
                      "subcomponents": [{"@id": "pkg:pypi/pyyaml@5.3.1"}]}],
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
        "impact_statement": "Only yaml.safe_load is used, on files the service writes itself.",
        "status_notes": "Approved by Jane Doe on 2026-11-30. PatchSight scan, database "
        "2026.12.02: UNKNOWN (symbol data is low confidence, so 'not called' cannot be claimed).",
    }  # fmt: skip


def test_a_statement_matches_by_any_id_and_the_normalised_package_name(tmp_path: Path) -> None:
    # The CVE is not among the scan's IDs; the database's aliases know it.
    approvals = _one(tmp_path, vuln="cve-2020-14343", package="PyYAML")
    with pytest.raises(vex.ApprovalsError, match="no such alert"):
        vex.build(approvals, [_alert()], "d", "v", NOW)
    known = {"GHSA-8q59-q68h-6hv4": ["CVE-2020-14343", "GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"]}
    document = vex.build(approvals, [_alert()], "d", "v", NOW, lambda a: known.get(a, []))
    [statement] = document["statements"]  # type: ignore[misc]
    assert statement["vulnerability"] == {
        "name": "GHSA-8q59-q68h-6hv4", "aliases": ["PYSEC-2021-142", "CVE-2020-14343"],
    }  # fmt: skip


def test_not_affected_is_refused_for_an_alert_the_scan_marks_called(tmp_path: Path) -> None:
    with pytest.raises(vex.ApprovalsError, match="marks it CALLED"):
        vex.build(_one(tmp_path), [_alert("CALLED")], "d", "v", NOW)


def test_a_stale_statement_is_refused_and_nothing_is_written(tmp_path: Path) -> None:
    body = (NOT_AFFECTED.format(vuln="GHSA-8q59-q68h-6hv4", package="pyyaml")
            + NOT_AFFECTED.format(vuln="GHSA-8q59-q68h-6hv4", package="pyyaml")
            .replace('version = "5.3.1"', 'version = "5.3.0"'))  # fmt: skip
    with pytest.raises(vex.ApprovalsError) as raised:
        vex.build(_approvals(tmp_path, body), [_alert()], "d", "v", NOW)
    # Only the bad one is listed, and no document comes back for the good one either.
    assert str(raised.value).count("statement") == 1
    assert "statement 2" in str(raised.value)
    assert "no such alert" in str(raised.value)


def test_a_second_statement_about_the_same_alert_is_refused(tmp_path: Path) -> None:
    # Statement 2 names the alert by its PYSEC alias: still the same alert, and the two would
    # give it two statuses. OpenVEX's schema also refuses two identical statements.
    second = NOT_AFFECTED.format(vuln="pysec-2021-142", package="PyYAML").replace(
        'status = "not_affected"\njustification = "vulnerable_code_not_in_execute_path"\n'
        'impact = "Only yaml.safe_load is used, on files the service writes itself."',
        'status = "under_investigation"',
    )
    body = NOT_AFFECTED.format(vuln="GHSA-8q59-q68h-6hv4", package="pyyaml") + second
    with pytest.raises(vex.ApprovalsError) as raised:
        vex.build(_approvals(tmp_path, body), [_alert()], "d", "v", NOW)
    assert str(raised.value) == (
        "statement 2 (pysec-2021-142, PyYAML 5.3.1): repeats statement 1, which is about the "
        "same alert (GHSA-8q59-q68h-6hv4); keep one statement per alert"
    )
    # Statements about different alerts of the same package version stand together.
    other = NOT_AFFECTED.format(vuln="GHSA-rprw-h62v-c2w7", package="pyyaml")
    alerts = [_alert(), _alert(advisory="GHSA-rprw-h62v-c2w7")]
    document = vex.build(_approvals(tmp_path, body.replace(second, other)), alerts, "d", "v", NOW)
    assert len(document["statements"]) == 2  # type: ignore[arg-type]


def test_affected_and_under_investigation(tmp_path: Path) -> None:
    body = """
[[statement]]
vulnerability = "GHSA-8q59-q68h-6hv4"
package = "pyyaml"
version = "5.3.1"
status = "affected"
action = "Upgrade PyYAML to 5.4 or later."
approved_by = "Jane Doe"
approved_on = 2026-11-30
"""
    [statement] = vex.build(_approvals(tmp_path, body), [_alert("CALLED")], "d", "v", NOW)[
        "statements"
    ]  # type: ignore[misc]
    assert statement["status"] == "affected"
    assert statement["action_statement"] == "Upgrade PyYAML to 5.4 or later."
    assert "justification" not in statement
    body = body.replace('status = "affected"', 'status = "under_investigation"').replace(
        'action = "Upgrade PyYAML to 5.4 or later."\n', ""
    )
    [statement] = vex.build(_approvals(tmp_path, body), [_alert()], "d", "v", NOW)["statements"]  # type: ignore[misc]
    assert statement["status"] == "under_investigation"


def test_the_same_statements_give_the_same_document_id(tmp_path: Path) -> None:
    approvals = _one(tmp_path)
    first = vex.build(approvals, [_alert()], "d", "v", NOW)
    later = vex.build(approvals, [_alert()], "d", "v", datetime(2027, 1, 1, tzinfo=UTC))
    assert first["@id"] == later["@id"]
    other = vex.build(approvals, [_alert()], "another database", "v", NOW)
    assert other["@id"] != first["@id"]  # the evidence it was checked against is part of it


def test_the_command_writes_nothing_without_approval_and_the_document_with_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from patchsight.scan import run

    (tmp_path / "requirements.txt").write_text("PyYAML==5.3.1\n")
    monkeypatch.setattr(run, "run_scan", lambda *a, **k: ([_alert()], [], {"db_version": "d"}, []))

    class Database:  # the aliases the command reads; the scan itself is faked above
        def __init__(self, path: Path) -> None: ...
        def vulnerability_for(self, identifier: str) -> str | None:
            return "GHSA-8q59-q68h-6hv4"

        def identifiers_for(self, vulnerability: str) -> list[str]:
            return ["CVE-2020-14343", "GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"]

        def close(self) -> None: ...

    monkeypatch.setattr("patchsight.db.SymbolDatabase", Database)
    out = tmp_path / "vex.json"
    args = ["vex", str(tmp_path), "--db", str(tmp_path / "db.sqlite"), "--out", str(out),
            "--timestamp", "2026-11-30T12:00:00Z"]  # fmt: skip
    refused = CliRunner().invoke(app, [*args, "--approvals", str(tmp_path / "absent.toml")])
    assert refused.exit_code == 2
    assert "no approvals file" in refused.output
    assert not out.exists()

    approvals = tmp_path / "patchsight-vex.toml"
    approvals.write_text(HEADER + NOT_AFFECTED.format(vuln="GHSA-8q59-q68h-6hv4", package="pyyaml"))
    written = CliRunner().invoke(app, [*args, "--approvals", str(approvals)])
    assert written.exit_code == 0, written.output
    assert f"{out}: 1 approved statement\n" in written.output
    document = json.loads(out.read_text())
    assert [s["status"] for s in document["statements"]] == ["not_affected"]
    assert document["timestamp"] == "2026-11-30T12:00:00Z"
