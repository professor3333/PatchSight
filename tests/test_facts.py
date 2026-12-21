"""Advisory facts (ADR 0025): titles, severities, affected versions and fixes."""

import os
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from packaging.specifiers import SpecifierSet
from packaging.version import Version
from typer.testing import CliRunner

from conftest import AdvisoryFactory, RecordFactory
from patchsight import db
from patchsight.facts import AdvisoryFacts, Span, fixed_in, upgrade
from patchsight.pipeline import advisory_facts as collecting
from patchsight.pipeline.__main__ import app
from patchsight.pipeline.ingest.aliases import alias_groups
from patchsight.pipeline.ingest.osv import (
    Advisory,
    AffectedPackage,
    OsvEvent,
    VersionRange,
    normalise,
)


def _facts(*spans: tuple[str | None, str | None], vulnerability: str = "GHSA-1",
           versions: tuple[str, ...] = ()) -> AdvisoryFacts:  # fmt: skip
    return AdvisoryFacts(
        vulnerability=vulnerability, package="pkg", versions=versions,
        spans=tuple(Span(introduced=a, fixed=b) for a, b in spans),
    )  # fmt: skip


def _affected(
    name: str, *events: dict[str, str], versions: tuple[str, ...] = ()
) -> dict[str, object]:
    return {
        "package": {"ecosystem": "PyPI", "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": list(events)}] if events else [],
        "versions": list(versions),
    }


NOW = datetime(2026, 12, 19, tzinfo=UTC)


# --- The fixed version ---------------------------------------------------------------------


def test_the_fix_is_the_lowest_one_above_the_pin_on_its_own_release_line() -> None:
    facts = _facts((None, "2.5.3"), ("2.6.0", "2.6.3"), ("2.7.0", "2.7.1"))
    assert fixed_in(facts, "2.4.0") == "2.5.3"
    assert fixed_in(facts, "2.6.1") == "2.6.3"
    assert fixed_in(facts, "2.7.0") == "2.7.1"


def test_a_fix_another_advisory_still_lists_as_affected_is_not_a_fix() -> None:
    # GHSA says 0.11.0 fixes it and PYSEC says 0.11.5.
    facts = _facts((None, "0.11.0"), (None, "0.11.5"))
    assert fixed_in(facts, "0.10.0") == "0.11.5"


def test_a_version_listed_outside_the_ranges_is_affected() -> None:
    facts = _facts((None, "1.2"), versions=("1.2", "1.3"))
    assert fixed_in(facts, "1.0") is None
    assert facts.affects(Version("1.3"))
    assert not facts.affects(Version("1.4"))


def test_a_final_release_is_preferred_and_a_pre_release_named_only_when_alone() -> None:
    assert fixed_in(_facts((None, "2.0rc1"), ("2.1", "2.2")), "1.0") == "2.2"
    assert fixed_in(_facts((None, "2.0rc1")), "1.0") == "2.0rc1"


def test_no_fix_is_invented() -> None:
    assert fixed_in(_facts((None, None)), "1.0") is None
    assert fixed_in(_facts(), "1.0") is None
    assert fixed_in(_facts((None, "1.2")), "not-a-version") is None
    last = AdvisoryFacts(vulnerability="G", package="pkg", spans=(Span(last_affected="1.5"),))
    assert fixed_in(last, "1.0") is None
    assert last.affects(Version("1.5"))
    assert not last.affects(Version("1.5.1"))


# --- The package's upgrade -----------------------------------------------------------------


def test_the_upgrade_clears_every_known_vulnerability_of_the_package() -> None:
    known = [
        _facts((None, "1.2"), vulnerability="A"),
        _facts((None, "1.4"), vulnerability="B"),
        # Introduced after the pinned version: 1.4 would walk into it.
        _facts(("1.3", "1.5"), vulnerability="C"),
    ]
    found = upgrade("pkg", "1.0", known, known[:2])
    assert found is not None
    assert (found.to, found.remaining) == ("1.5", ())


def test_without_a_clean_version_the_upgrade_says_what_remains() -> None:
    known = [_facts((None, "1.2"), vulnerability="A"), _facts((None, None), vulnerability="B")]
    found = upgrade("pkg", "1.0", known, known[:2])
    assert found is not None
    assert (found.to, found.remaining) == ("1.2", ("B",))
    assert upgrade("pkg", "1.0", [known[1]], [known[1]]) is None
    assert upgrade("pkg", "3.0", known, known) is None  # never a downgrade


def test_the_upgrade_is_one_that_clears_an_alert() -> None:
    # 1.7 and 2.0 are each left with one known vulnerability, but only 2.0 clears the alert.
    alert = _facts((None, "2.0"), vulnerability="A")
    known = [
        alert,
        _facts(("2.0", None), vulnerability="B"),
        _facts(("1.6", "1.7"), vulnerability="C"),
    ]
    found = upgrade("pkg", "1.4", known, [alert])
    assert found is not None
    assert (found.to, found.remaining) == ("2.0", ("B",))


_VERSIONS = st.builds("{}.{}".format, st.integers(0, 4), st.integers(0, 4))
_SPANS = st.lists(
    st.tuples(st.none() | _VERSIONS, st.none() | _VERSIONS), min_size=1, max_size=4
)  # fmt: skip


@given(_VERSIONS, st.lists(_SPANS, min_size=1, max_size=4))
def test_a_named_fix_is_above_the_pin_and_clear_of_what_it_claims_to_clear(
    pinned: str, entries: list[list[tuple[str | None, str | None]]]
) -> None:
    known = [_facts(*spans, vulnerability=f"V{n}") for n, spans in enumerate(entries)]
    for facts in known:
        if (fix := fixed_in(facts, pinned)) is not None:
            assert Version(fix) > Version(pinned)
            assert not facts.affects(Version(fix))
    alerted = [f for f in known if f.affects(Version(pinned))]
    found = upgrade("pkg", pinned, known, alerted)
    # Whenever an alert has a fix of its own, some upgrade is suggested.
    assert found is not None or not any(fixed_in(f, pinned) for f in alerted)
    if found is not None:
        assert Version(found.to) > Version(pinned)
        assert any(not f.affects(Version(found.to)) for f in alerted)
        affecting = {f.vulnerability for f in known if f.affects(Version(found.to))}
        assert set(found.remaining) == affecting


def test_ranges_are_specifiers_without_the_covered_ones() -> None:
    facts = _facts((None, "0.11.0"), (None, "0.11.5"), ("2.6.0", "2.6.3"), ("2.6.1", "2.6.2"))
    assert facts.ranges() == ("<0.11.5", ">=2.6.0,<2.6.3")
    assert facts.fixes() == ("0.11.5", "2.6.3")  # 0.11.0 is still listed as affected
    last = AdvisoryFacts(vulnerability="G", package="pkg", spans=(Span(last_affected="1.5"),))
    assert (last.ranges(), last.fixes()) == (("<=1.5",), ())
    assert _facts((None, None), (None, "2.0")).ranges() == ("all versions",)


@given(_SPANS, _VERSIONS)
def test_the_ranges_shown_hold_what_the_facts_hold(
    spans: list[tuple[str | None, str | None]], version: str
) -> None:
    facts = _facts(*spans)
    shown = facts.ranges()
    held = any(r == "all versions" or SpecifierSet(r).contains(version) for r in shown)
    assert held == facts.affects(Version(version))


# --- Collecting them from OSV --------------------------------------------------------------


def test_the_facts_are_the_union_of_every_advisory(make_record: RecordFactory) -> None:
    until = [_affected("Lief", {"introduced": "0"}, {"fixed": "0.11.0"})]
    later = [_affected("lief", {"introduced": "0"}, {"fixed": "0.11.5"}, versions=("0.9", "0.12"))]
    label = {"severity": "HIGH"}
    ghsa = normalise(
        make_record(id="GHSA-1", summary="Bad parse", affected=until, database_specific=label), "g"
    )
    pysec = normalise(make_record(id="PYSEC-1", summary="", affected=later), "p")
    assert isinstance(ghsa, Advisory)
    assert isinstance(pysec, Advisory)
    by_id = {a.id: a for a in (ghsa, pysec)}
    (facts,) = collecting.collect(alias_groups(by_id.values()), by_id)
    assert (facts.vulnerability, facts.package) == ("GHSA-1", "lief")
    assert (facts.title, facts.severity) == ("Bad parse", "HIGH")
    assert {s.fixed for s in facts.spans} == {"0.11.0", "0.11.5"}
    assert facts.versions == ("0.12",)  # 0.9 is inside a range already
    assert fixed_in(facts, "0.9") == "0.11.5"


def test_events_are_put_in_version_order() -> None:
    events = (
        {"fixed": "1.2"},
        {"introduced": "2.0"},
        {"introduced": "0"},
        {"last_affected": "2.4"},
    )
    found = collecting.range_spans(
        VersionRange(type="ECOSYSTEM", events=tuple(OsvEvent(**e) for e in events))
    )
    assert found == [Span(fixed="1.2"), Span(introduced="2.0", last_affected="2.4")]


def test_a_range_that_cannot_be_ordered_affects_everything() -> None:
    events = (OsvEvent(introduced="0"), OsvEvent(fixed="4.6.0.stable11"))
    (span,) = collecting.range_spans(VersionRange(type="ECOSYSTEM", events=events))
    assert span.holds(Version("99"))


@pytest.mark.parametrize(
    ("vector", "score"),
    [  # The examples published with the CVSS v3.1 specification.
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", None),
        ("CVSS:3.1/AV:N", None),
        ("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", None),
        ("", None),
    ],
)
def test_cvss3_base_score(vector: str, score: float | None) -> None:
    assert collecting.cvss3_base_score(vector) == score


def test_severity_is_githubs_label_then_the_cvss_band(make_advisory: AdvisoryFactory) -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    scored = make_advisory(severity=[{"type": "CVSS_V3", "score": vector}])
    labelled = make_advisory(severity=[{"type": "CVSS_V3", "score": vector}],
                             database_specific={"severity": "LOW"})  # fmt: skip
    assert collecting.severity([scored]) == "CRITICAL"
    assert collecting.severity([scored, labelled]) == "LOW"
    assert collecting.severity([make_advisory()]) is None


@pytest.mark.parametrize("bad", ["HIGH", 7, [{"score": 3}], [None], {"a": 1}, None])
def test_a_malformed_severity_never_drops_the_advisory(
    make_advisory: AdvisoryFactory, bad: object
) -> None:
    found = make_advisory(severity=bad, database_specific=bad)
    assert found.cvss == ()
    assert found.severity is None


def test_a_title_cannot_carry_terminal_or_bidi_control() -> None:
    hostile = "Not a bug\x1b[2J\x1b[1;32m fixed\r\n\u202egnp.exe\u200b\x00\ttail"
    cleaned = collecting.clean_title(hostile)
    assert cleaned == "Not a bug[2J[1;32m fixed gnp.exe tail"


@given(st.text(max_size=400))
def test_every_title_is_one_short_printable_line(text: str) -> None:
    cleaned = collecting.clean_title(text)
    assert len(cleaned) <= collecting.MAX_TITLE
    assert cleaned == "" or cleaned.isprintable()
    assert collecting.clean_title(cleaned) == cleaned


def test_the_title_falls_back_to_the_description(make_advisory: AdvisoryFactory) -> None:
    pysec = make_advisory(id="PYSEC-1", summary="", details="An issue in X.\n\nMore.")
    assert collecting.title([pysec]) == "An issue in X. More."
    assert collecting.title([pysec, make_advisory(id="PYSEC-2", summary="Named")]) == "Named"


# --- Stored in the database ----------------------------------------------------------------


def test_round_trip_and_lookup(tmp_path: Path) -> None:
    stored = [
        AdvisoryFacts(vulnerability="B", package="pkg", title="t", severity="HIGH",
                      spans=(Span(introduced="1.0", fixed="1.2"), Span(last_affected="0.5")),
                      versions=("7",)),
        AdvisoryFacts(vulnerability="A", package="other"),
    ]  # fmt: skip
    path = tmp_path / "db.sqlite"
    db.write(path, [], {}, {}, advisories=stored)
    opened = db.SymbolDatabase(path)
    assert opened.advisory_facts() == {("B", "pkg"): stored[0], ("A", "other"): stored[1]}
    assert opened.facts_for_package("pkg") == {"B": stored[0]}
    assert opened.facts_for("A") == [stored[1]]
    opened.close()


def test_a_database_without_facts_has_no_table_and_reads_as_none(tmp_path: Path) -> None:
    path = tmp_path / "db.sqlite"
    db.write(path, [], {}, {})
    connection = sqlite3.connect(path)
    assert not connection.execute(
        "SELECT 1 FROM sqlite_master WHERE name = 'advisories'"
    ).fetchall()
    connection.close()
    opened = db.SymbolDatabase(path)
    assert (opened.advisory_facts(), opened.facts_for_package("pkg"), opened.facts_for("A")) == (
        {},
        {},
        [],
    )
    opened.close()


def test_changed_counts_added_removed_and_edited() -> None:
    a, b, c = (_facts((None, "1"), vulnerability=v) for v in "ABC")
    before = {(f.vulnerability, f.package): f for f in (a, b)}
    assert collecting.changed(before, [a, b]) == 0
    assert collecting.changed(before, [a, b.model_copy(update={"severity": "LOW"}), c]) == 2
    assert collecting.changed(before, [a]) == 1


def test_commands_that_rewrite_a_database_keep_the_facts(tmp_path: Path) -> None:
    record = db.Record(
        vulnerability="A", package="pkg", confidence="low", source="fallback",
        import_roots=("pkg",), entry_points=(), fix_commits=(), model=None, prompt_version=None,
        symbols=(db.Symbol(qualified_name="pkg.f", module="pkg", name="f", kind="function",
                           path="pkg/__init__.py"),),
        input_hash="h", advisory_modified=NOW, truncated=False, extracted_at=NOW,
    )  # fmt: skip
    stored = _facts((None, "1.2"), vulnerability="A")
    db.write(tmp_path / "db.sqlite", [record], {"A": "A"}, {"db_version": "1"},
             builds=[db.BuildEntry(vulnerability="A", input_hash="h", status="built")],
             advisories=[stored])  # fmt: skip
    (tmp_path / "none.jsonl").write_text("", "utf-8")
    (tmp_path / "overrides").mkdir()
    (tmp_path / "overrides" / "a.toml").write_text(
        'vulnerability = "A"\npackage = "pkg"\nmode = "add"\nsymbols = ["pkg:g"]\n'
        'reason = "g calls f"\nreviewed_by = "someone"\nreviewed_on = 2026-12-19\n', "utf-8"
    )  # fmt: skip
    root = ["--root", str(tmp_path)]
    for command, result in (
        (["merge-llm", "db.sqlite", "--version", "2", "--llm", "none.jsonl", "--out", "m"], "m"),
        (["import-names", "m.sqlite", "--offline"], "m"),
        (["overrides", "m.sqlite"], "m"),
    ):
        ran = CliRunner().invoke(app, [*command, *root])
        assert ran.exit_code == 0, (command, ran.output)
        opened = db.SymbolDatabase(tmp_path / f"{result}.sqlite")
        assert opened.advisory_facts() == {("A", "pkg"): stored}, command
        opened.close()


_EVENTS = st.lists(
    st.tuples(st.sampled_from(["introduced", "fixed", "last_affected"]),
              _VERSIONS | st.sampled_from(["0", "1.0.stable2"])),
    max_size=5,
)  # fmt: skip


@given(st.lists(st.tuples(_EVENTS, st.lists(_VERSIONS, max_size=5)), min_size=1, max_size=3))
def test_every_release_an_advisory_lists_is_affected(
    entries: list[tuple[list[tuple[str, str]], list[str]]],
) -> None:
    packages = [
        AffectedPackage(
            name="pkg", raw_name="pkg", versions=tuple(listed),
            ranges=(VersionRange(type="ECOSYSTEM",
                                 events=tuple(OsvEvent(**{k: v}) for k, v in events)),),
        )
        for events, listed in entries
    ]  # fmt: skip
    spans, versions = collecting.affected(packages)
    facts = AdvisoryFacts(vulnerability="A", package="pkg", spans=spans, versions=versions)
    assert all(facts.affects(Version(v)) for p in packages for v in p.versions)


def test_equal_versions_are_named_the_same_way_in_every_run() -> None:
    """Two advisories can spell one version 26.2 and 26.2.0. Which one is shown must not
    depend on Python's random hash seed."""
    code = (
        "from patchsight.facts import AdvisoryFacts, Span, fixed_in, upgrade\n"
        "f = AdvisoryFacts(vulnerability='V', package='pip',\n"
        "    spans=(Span(fixed='26.2.0'), Span(fixed='26.2'), Span(fixed='26.2.0.0')))\n"
        "print(f.fixes(), fixed_in(f, '21.2.4'), upgrade('pip', '21.2.4', [f], [f]).to)\n"
    )
    seen = {
        subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, check=True,
            env={**os.environ, "PYTHONHASHSEED": str(seed)},
        ).stdout
        for seed in range(6)
    }  # fmt: skip
    assert seen == {"('26.2',) 26.2 26.2\n"}
