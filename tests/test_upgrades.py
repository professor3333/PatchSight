"""What a scan says about fixing an alert: severity, the fixed version and the upgrade
(ADR 0025)."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from patchsight import db
from patchsight.cli import app
from patchsight.facts import SEVERITIES, AdvisoryFacts, Severity, Span
from patchsight.scan import run
from patchsight.scan.report import render_markdown
from patchsight.scan.sarif import render_sarif
from patchsight.scan.upgrades import Suggestion, describe, order, suggest
from patchsight.scan.verdicts import Alert, Verdict
from patchsight.scan.verdicts import order as order_alerts

NOW = datetime.now(UTC)
RECORD = db.Record(
    vulnerability="GHSA-0001-0001-0001", package="pyyaml", confidence="low", source="fallback",
    import_roots=("yaml",), entry_points=("yaml.full_load",),
    symbols=(db.Symbol(qualified_name="yaml.loader.FullLoader", module="yaml.loader",
                       name="FullLoader", kind="class", path="lib/yaml/loader.py"),),
    fix_commits=(db.FixCommitRef(repo="yaml/pyyaml", sha="a" * 40),),
    model=None, prompt_version=None, input_hash="h", advisory_modified=NOW, truncated=False,
    extracted_at=NOW,
)  # fmt: skip
META = {"db_version": "2026.12.19", "builder": "llm-v1", "built_at": NOW.isoformat()}


def _alert(advisory: str, verdict: Verdict = "UNKNOWN", severity: Severity | None = None,
           **extra: object) -> Alert:  # fmt: skip
    return Alert.model_validate(
        {"advisory": advisory, "package": "pkg", "version": "1.0", "verdict": verdict,
         "reason": "r", "severity": severity, **extra}
    )  # fmt: skip


def _facts(vulnerability: str, fixed: str | None, introduced: str | None = None) -> AdvisoryFacts:
    return AdvisoryFacts(
        vulnerability=vulnerability, package="pkg",
        spans=(Span(introduced=introduced, fixed=fixed),),
    )  # fmt: skip


# --- The suggestion ------------------------------------------------------------------------


def test_one_upgrade_per_package_counts_what_it_clears() -> None:
    a, b, c = _facts("A", "1.2"), _facts("B", "1.4"), _facts("C", None)
    alerts = [(_alert("A", "CALLED"), a), (_alert("B"), b), (_alert("C"), c)]
    found = suggest("pkg", "1.0", alerts, [a, b, c])
    assert found == Suggestion(package="pkg", version="1.0", to="1.4", alerts=3, clears=2,
                               clears_called=1, remaining=("C",))  # fmt: skip
    assert describe(found) == (
        "clears 2 of 3 alerts, 1 CALLED; 1 known vulnerability still affects it"
    )


def test_an_alert_the_database_does_not_describe_is_never_counted_as_cleared() -> None:
    a = _facts("A", "1.2")
    found = suggest("pkg", "1.0", [(_alert("A"), a), (_alert("NEW"), None)], [a])
    assert (found.to, found.alerts, found.clears) == ("1.2", 2, 1)
    assert describe(found) == "clears 1 of 2 alerts"


def test_no_version_is_suggested_when_none_clears_an_alert() -> None:
    open_, later = _facts("A", None), _facts("B", "1.5", introduced="1.3")
    found = suggest("pkg", "1.0", [(_alert("A"), open_)], [open_, later])
    assert (found.to, found.clears, found.remaining) == (None, 0, ())
    assert describe(found) == "no version that the advisories name as fixed clears its alert"


@pytest.mark.parametrize(
    ("found", "words"),
    [
        ({"alerts": 1, "clears": 1}, "clears 1 alert"),
        ({"alerts": 1, "clears": 1, "clears_called": 1}, "clears 1 alert, CALLED"),
        ({"alerts": 3, "clears": 3, "clears_called": 2}, "clears 3 alerts, 2 CALLED"),
        ({"alerts": 2, "clears": 2, "remaining": ("X", "Y")},
         "clears 2 alerts; 2 known vulnerabilities still affect it"),
    ],
)  # fmt: skip
def test_the_words_agree_with_the_numbers(found: dict[str, object], words: str) -> None:
    base = {"package": "pkg", "version": "1.0", "to": "2.0"}
    assert describe(Suggestion.model_validate({**base, **found})) == words


def test_upgrades_that_clear_called_alerts_come_first() -> None:
    def made(package: str, clears: int, called: int) -> Suggestion:
        return Suggestion(package=package, version="1", to="2", alerts=9, clears=clears,
                          clears_called=called)  # fmt: skip

    ranked = order([made("many", 9, 0), made("two", 2, 2), made("one", 5, 1), made("few", 1, 0)])
    assert [s.package for s in ranked] == ["two", "one", "many", "few"]


# --- Severity orders alerts, and only within a verdict -------------------------------------


def test_the_worst_severity_comes_first_within_a_verdict() -> None:
    alerts = [_alert("a", severity="LOW"), _alert("b", severity="MODERATE"), _alert("c"),
              _alert("d", severity="HIGH"), _alert("e", severity="CRITICAL"),
              _alert("f", "CALLED", "LOW"), _alert("g", "NOT_IMPORTED", "CRITICAL")]  # fmt: skip
    # An alert without a severity sits above MODERATE, so it cannot sink to the end unseen.
    assert [a.advisory for a in order_alerts(alerts)] == ["f", "e", "d", "c", "b", "a", "g"]


@given(st.lists(st.tuples(st.sampled_from(["CALLED", "UNKNOWN", "IMPORTED_NOT_CALLED",
                                           "NOT_IMPORTED"]),
                          st.sampled_from([None, *SEVERITIES])), max_size=12))  # fmt: skip
def test_severity_never_moves_an_alert_to_another_verdict_group(
    drawn: list[tuple[Verdict, Severity | None]],
) -> None:
    alerts = [_alert(f"A{n}", verdict, severity) for n, (verdict, severity) in enumerate(drawn)]
    bare = [a.model_copy(update={"severity": None}) for a in alerts]
    assert [a.verdict for a in order_alerts(alerts)] == [a.verdict for a in order_alerts(bare)]


# --- The reports ---------------------------------------------------------------------------


def _scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
          facts: list[AdvisoryFacts], *options: str, charset: str = "utf-8") -> str:  # fmt: skip
    project = tmp_path / "project"
    project.mkdir(exist_ok=True)
    (project / "requirements.txt").write_text("PyYAML==5.3.1\n")
    (project / "a.py").write_text("import yaml\nyaml.full_load('x')\n")
    database = tmp_path / "db.sqlite"
    db.write(database, [RECORD], {RECORD.vulnerability: RECORD.vulnerability}, META,
             advisories=facts)  # fmt: skip
    ids = [RECORD.vulnerability]
    monkeypatch.setattr(run.osv_client, "query",
                        lambda packages, client=None: dict.fromkeys(packages, ids))  # fmt: skip
    runner = CliRunner(charset=charset)
    result = runner.invoke(app, ["scan", str(project), "--db", str(database), *options])
    assert result.exit_code == 0, result.output
    return result.output if charset == "utf-8" else result.stdout_bytes.decode("utf-8")


def test_reports_are_utf8_whatever_the_locale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On Windows, output redirected to a file is cp1252 with CRLF line ends unless the CLI
    says otherwise, and cp1252 has no "→": the Markdown report used to fail part-way."""
    facts = _described()
    expected = _scan(tmp_path, monkeypatch, facts, "--format", "markdown")
    assert "\u2192" in expected
    for fmt in ("markdown", "text"):
        assert _scan(tmp_path, monkeypatch, facts, "--format", fmt, charset="cp1252") == _scan(
            tmp_path, monkeypatch, facts, "--format", fmt
        )


def _described() -> list[AdvisoryFacts]:
    return [AdvisoryFacts(vulnerability=RECORD.vulnerability, package=RECORD.package,
                          title="Unsafe loading", severity="CRITICAL",
                          spans=(Span(fixed="5.4"),))]  # fmt: skip


def test_every_format_names_the_fix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    facts = _described()
    text = _scan(tmp_path, monkeypatch, facts)
    assert "    Unsafe loading\n    severity: critical; fixed in 5.4\n" in text
    assert "UPGRADES (versions the advisories name as fixed)  1\n  pyyaml 5.3.1 -> 5.4: " in text

    data = json.loads(_scan(tmp_path, monkeypatch, facts, "--format", "json"))
    (alert,) = data["alerts"]
    assert (alert["title"], alert["severity"], alert["fixed_in"]) == (
        "Unsafe loading", "CRITICAL", "5.4",
    )  # fmt: skip
    assert [(u["package"], u["to"], u["clears"]) for u in data["upgrades"]] == [
        ("pyyaml", "5.4", 1)
    ]

    markdown = _scan(tmp_path, monkeypatch, facts, "--format", "markdown")
    assert "- pyyaml 5.3.1 → **5.4**: clears 1 alert" in markdown
    assert "· critical" in markdown
    assert "| pyyaml 5.3.1 → 5.4 |" in markdown

    sarif = json.loads(_scan(tmp_path, monkeypatch, facts, "--format", "sarif"))
    (result,) = sarif["runs"][0]["results"]
    assert "Severity: critical. Fixed in 5.4." in result["message"]["text"]
    assert (result["properties"]["severity"], result["properties"]["fixedIn"]) == (
        "CRITICAL", "5.4",
    )  # fmt: skip


def test_a_database_without_facts_scans_as_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with_facts = json.loads(_scan(tmp_path, monkeypatch, _described(),
                                  "--format", "json"))  # fmt: skip
    without = json.loads(_scan(tmp_path, monkeypatch, [], "--format", "json"))
    assert without["upgrades"] == []
    about = ("title", "severity", "fixed_in")
    for data in (with_facts, without):
        for alert in data["alerts"]:
            for field in about:
                alert.pop(field)
    assert with_facts["alerts"] == without["alerts"]  # no verdict reads the facts
    text = _scan(tmp_path, monkeypatch, [])
    assert "severity" not in text
    assert "UPGRADES" not in text


def test_the_sarif_rule_carries_no_score_that_could_outrank_the_verdict() -> None:
    alert = _alert("GHSA-x", "NOT_IMPORTED", "CRITICAL", title="Bad")
    (rule,) = json.loads(render_sarif([alert], [], "r.txt", META))["runs"][0]["tool"]["driver"][
        "rules"
    ]
    assert rule["shortDescription"]["text"] == "Bad"
    assert "security-severity" not in rule["properties"]


def test_a_title_stays_plain_text_in_a_comment() -> None:
    title = (
        "[x](https://evil.example) ![i](http://e.example/a.png) www.evil.example @octocat "
        "fixes #1 GH-2 a/b#3 :tada: $x$ `c` **b** _e_ ~~s~~ <img src=x> a | b \\"
    )
    text = render_markdown([_alert("GHSA-x", "CALLED", "HIGH", title=title)], [], "r.txt", META)
    (row,) = [line for line in text.splitlines() if line.startswith("| GHSA-x")]
    for live in ("](", "://", "www.evil", "@o", "#1", "#3", "GH-2", ":tada", "$x", " `c", " **b",
                 " _e", " ~~s", "<img", " | b", "\\ ·"):  # fmt: skip
        assert live not in row, live


def test_titles_then_other_ids_give_way_before_any_row_does() -> None:
    alerts = [_alert(f"GHSA-{n:03d}", "CALLED", "HIGH", title="t" * 150, aliases=("PYSEC-2",),
                     fixed_in="1.2") for n in range(40)]  # fmt: skip

    def shown(limit: int) -> tuple[int, tuple[int, int, int, int, int]]:
        text = render_markdown(alerts, [], "r.txt", META, limit=limit)
        assert len(text) <= limit
        rows = sum(line.startswith("| GHSA-") for line in text.splitlines())
        return len(text), (rows, text.count("t" * 150), text.count("PYSEC-2"), text.count("· high"),
                text.count("→ 1.2"))  # fmt: skip

    full, everything = shown(60_000)
    assert everything == (40, 40, 40, 40, 40)
    untitled, without_titles = shown(full - 1)
    assert without_titles == (40, 0, 40, 40, 40)
    # The renderer keeps room for a "not listed" note, so this limit is too tight for the IDs.
    _, bare = shown(untitled - 1)
    assert bare == (40, 0, 0, 40, 40)  # the severity and the fix stay with every row


def test_a_comment_lists_the_best_upgrades_and_counts_the_rest() -> None:
    moves = [Suggestion(package=f"p{n}", version="1", to="2", alerts=1, clears=1)
             for n in range(7)]  # fmt: skip
    stuck = Suggestion(package="stuck", version="1", to=None, alerts=1)
    text = render_markdown([], [], "r.txt", META, upgrades=[*moves, stuck])
    assert text.count("→ **2**") == 5
    assert "- and 2 more in `patchsight scan`" in text
    assert "stuck" not in text
