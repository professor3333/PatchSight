"""Machine-readable output validates against the published schemas: SARIF 2.1.0 from
``scan --format sarif`` and OpenVEX 0.2.0 from ``vex``.

The schemas are pinned in manifests/output-schemas.json and fetched, not committed:
``uv run python -I scripts/fetch_schemas.py``. Without them these tests skip, except where
PATCHSIGHT_REQUIRE_SCHEMAS is set, as in CI, where a missing schema fails the run.
"""

import hashlib
import json
import os
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from jsonschema.validators import validator_for

from patchsight import vex
from patchsight.scan.ast_scanner import Location
from patchsight.scan.lockfiles import Dependency
from patchsight.scan.sarif import render_sarif
from patchsight.scan.verdicts import Alert

ROOT = Path(__file__).resolve().parent.parent
PINS = {
    pin["name"]: pin
    for pin in json.loads((ROOT / "manifests" / "output-schemas.json").read_text())["schemas"]
}
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def _validator(name: str) -> Any:
    pin = PINS[name]
    path = ROOT / ".cache" / "schemas" / pin["file"]
    if not path.exists():
        message = f"{name} schema not fetched: run uv run python -I scripts/fetch_schemas.py"
        if os.environ.get("PATCHSIGHT_REQUIRE_SCHEMAS"):
            pytest.fail(message)
        pytest.skip(message)
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == pin["sha256"], f"{path} is not the pinned file"
    schema = json.loads(data)
    cls = validator_for(schema)
    cls.check_schema(schema)
    return cls(schema, format_checker=cls.FORMAT_CHECKER)


@pytest.fixture(scope="module")
def sarif_schema() -> Any:
    return _validator("sarif-2.1.0")


@pytest.fixture(scope="module")
def openvex_schema() -> Any:
    return _validator("openvex-0.2.0")


def _assert_valid(validator: Any, document: object) -> None:
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    assert not errors, "\n".join(
        f"{'/'.join(str(p) for p in e.absolute_path) or '(document)'}: {e.message}"
        for e in errors[:10]
    )


# --- SARIF -------------------------------------------------------------------------------

VERDICTS = ["CALLED", "IMPORTED_NOT_CALLED", "NOT_IMPORTED", "UNKNOWN"]
TEXT = st.text(alphabet=st.sampled_from([*"ab ./\\|<>\n`*_:", "é", "\u2028"]), max_size=20)
PATHS = st.one_of(TEXT, st.sampled_from(["app/x.py", "/abs/app.py", "../up.py", "a b.py"]))


@st.composite
def _alerts(draw: st.DrawFn) -> list[Alert]:
    found = []
    for _ in range(draw(st.integers(0, 12))):
        verdict = draw(st.sampled_from(VERDICTS))
        found.append(Alert(
            advisory=draw(st.sampled_from(["GHSA-aaaa-aaaa-aaaa", "PYSEC-2026-1", "MAL-1"])),
            aliases=tuple(draw(st.lists(st.sampled_from(["CVE-1", "PYSEC-2"]), max_size=2))),
            package=draw(st.sampled_from(["pyyaml", "requests", "a.b"])),
            version=draw(st.sampled_from(["5.3.1", "2.31.0", "1.0rc1"])),
            verdict=verdict, reason=draw(TEXT),
            evidence=tuple(Location(path=draw(PATHS), line=draw(st.integers(0, 10**6)))
                           for _ in range(draw(st.integers(0, 25)))),
            matched=tuple(draw(st.lists(TEXT, max_size=3))),
            confidence=draw(st.sampled_from([None, "low", "high"])),
            path=tuple(draw(st.lists(TEXT, max_size=4))),
            title=draw(TEXT), severity=draw(st.sampled_from([None, "CRITICAL", "LOW"])),
            fixed_in=draw(st.sampled_from([None, "6.0"])),
        ))  # fmt: skip
    return found


@st.composite
def _dependencies(draw: st.DrawFn) -> list[Dependency]:
    return [
        Dependency(name=name, raw_name=name.upper(), source=draw(PATHS),
                   version=draw(st.sampled_from([None, "5.3.1", "2.31.0"])),
                   line=draw(st.integers(0, 500)),
                   unpinned_reason=draw(st.sampled_from([None, "no exact pin", "git source"])))
        for name in draw(st.lists(st.sampled_from(["pyyaml", "requests", "flask"]), unique=True))
    ]  # fmt: skip


@given(
    alerts=_alerts(),
    dependencies=_dependencies(),
    base=st.sampled_from(["", "src", "/home/user/project"]),
    age=st.sampled_from([timedelta(0), timedelta(days=30)]),  # 30 days: a stale warning
)
def test_every_sarif_log_validates(
    sarif_schema: Any, alerts: list[Alert], dependencies: list[Dependency], base: str,
    age: timedelta,
) -> None:  # fmt: skip
    meta = {"db_version": "2026.12.05", "builder": "llm-v1",
            "built_at": (datetime.now(UTC) - age).isoformat()}  # fmt: skip
    _assert_valid(sarif_schema, json.loads(
        render_sarif(alerts, dependencies, "requirements.txt", meta, base)
    ))  # fmt: skip


# --- OpenVEX -----------------------------------------------------------------------------

ALERTS = [
    Alert(advisory="GHSA-8q59-q68h-6hv4", aliases=("PYSEC-2021-142",), package="pyyaml",
          version="5.3.1", verdict="UNKNOWN", reason="low confidence"),
    Alert(advisory="GHSA-rprw-h62v-c2w7", package="pyyaml", version="5.3.1", verdict="CALLED",
          reason="references yaml.full_load"),
    Alert(advisory="GHSA-j8r2-6x86-q33q", package="requests", version="2.31.0",
          verdict="NOT_IMPORTED", reason="never imported"),
]  # fmt: skip
JUSTIFICATIONS = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
]
WORDS = st.text(st.characters(exclude_categories=("Cs",)), min_size=1, max_size=40)


@st.composite
def _statement(draw: st.DrawFn, alert: Alert) -> dict[str, object]:
    statuses = ["affected", "under_investigation"]
    if alert.verdict != "CALLED":  # vex refuses not_affected for a CALLED alert
        statuses.append("not_affected")
    status = draw(st.sampled_from(statuses))
    vulnerability = draw(st.sampled_from([alert.advisory, *alert.aliases]))
    statement: dict[str, object] = {
        "vulnerability": vulnerability.lower() if draw(st.booleans()) else vulnerability,
        "package": draw(st.sampled_from([alert.package, alert.package.upper()])),
        "version": alert.version, "status": status, "approved_by": draw(WORDS),
        "approved_on": draw(st.dates(date(2026, 1, 1), date(2027, 12, 31))),
    }  # fmt: skip
    if status == "not_affected":
        statement["justification"] = draw(st.sampled_from(JUSTIFICATIONS))
        statement["impact"] = draw(WORDS)
    if status == "affected":
        statement["action"] = draw(WORDS)
    return statement


@st.composite
def _statements(draw: st.DrawFn) -> tuple[list[dict[str, object]], bool]:
    """Statements about distinct alerts and, half the time, one more about an alert already
    covered (perhaps by another ID or with another status); and whether that one is there."""
    alerts = draw(st.permutations(ALERTS))[: draw(st.integers(1, len(ALERTS)))]
    statements = [draw(_statement(alert)) for alert in alerts]
    repeated = draw(st.booleans())
    if repeated:
        again = draw(_statement(draw(st.sampled_from(alerts))))
        statements.insert(draw(st.integers(0, len(statements))), again)
    return statements, repeated


def _approvals(statements: list[dict[str, object]]) -> vex.Approvals:
    return vex.Approvals.model_validate(
        {"product": "pkg:github/example/app", "author": "Example Security <sec@example.com>",
         "statement": statements}
    )  # fmt: skip


@pytest.mark.parametrize("status", ["not_affected", "affected", "under_investigation"])
def test_each_status_validates(openvex_schema: Any, status: str) -> None:
    statement: dict[str, object] = {
        "vulnerability": "CVE-2020-14343", "package": "PyYAML", "version": "5.3.1",
        "status": status, "approved_by": "Jane Doe", "approved_on": "2026-12-06",
    }  # fmt: skip
    if status == "not_affected":
        statement |= {"justification": "vulnerable_code_not_in_execute_path",
                      "impact": "Only yaml.safe_load is used."}  # fmt: skip
    if status == "affected":
        statement["action"] = "Upgrade PyYAML to 5.4 or later."
    aliases = {"GHSA-8q59-q68h-6hv4": ["CVE-2020-14343", "PYSEC-2021-142"]}
    document = vex.build(_approvals([statement]), ALERTS, "2026.12.05", "0.11.0", NOW,
                         lambda a: aliases.get(a, []))  # fmt: skip
    _assert_valid(openvex_schema, json.loads(vex.render(document)))


@given(drawn=_statements())
def test_every_document_vex_writes_validates(
    openvex_schema: Any, drawn: tuple[list[dict[str, object]], bool]
) -> None:
    """Whatever approved statements it is given, vex either refuses the file or writes a
    document the schema accepts: never an invalid one. It refuses exactly the files that
    cover an alert twice."""
    statements, repeated = drawn
    approvals = _approvals(statements)
    if repeated:
        with pytest.raises(vex.ApprovalsError) as refused:
            vex.build(approvals, ALERTS, "2026.12.05", "0.11.0", NOW)
        assert str(refused.value).count("repeats statement") == 1
        return
    document = vex.build(approvals, ALERTS, "2026.12.05", "0.11.0", NOW)
    assert len(document["statements"]) == len(statements)  # type: ignore[arg-type]
    _assert_valid(openvex_schema, json.loads(vex.render(document)))
