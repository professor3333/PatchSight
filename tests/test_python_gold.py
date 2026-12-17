"""The Python gold set: the sample, the label files and their checks."""

import json
import tomllib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from patchsight.pipeline.benchmarks import python_gold as gold
from patchsight.pipeline.ingest.aliases import AliasGroup
from patchsight.pipeline.ingest.osv import (
    Advisory,
    AffectedPackage,
    OsvEvent,
    SymbolHint,
    VersionRange,
)
from patchsight.pipeline.ingest.references import FixCandidate

NOW = datetime(2026, 11, 14, tzinfo=UTC)


def _package(versions: tuple[str, ...] = (), **event: str) -> AffectedPackage:
    return AffectedPackage(
        name="pkg", raw_name="pkg", versions=versions,
        ranges=(VersionRange(type="ECOSYSTEM", events=(OsvEvent(introduced="0"),
                                                       OsvEvent(**event))),),
    )  # fmt: skip


def _advisory(key: str, upstream: bool = False) -> Advisory:
    fix = FixCandidate.model_validate({
        "kind": "github_commit", "origin": "reference", "url": f"https://github.com/o/pkg/commit/{key}",
        "host": "github.com", "repo": "o/pkg", "ref": key,
    })  # fmt: skip
    bare = FixCandidate.model_validate({  # a repository link is not a fix
        "kind": "other_commit", "origin": "reference", "url": "https://github.com/o/pkg",
        "host": "github.com",
    })  # fmt: skip
    hints = (SymbolHint(field="imports", package="pkg", value=["pkg.load"]),) if upstream else ()
    return Advisory(
        id=key, source="ghsa", aliases=(), related=(), published=NOW, modified=NOW, summary="s",
        details="d", packages=(_package(("1.0", "1.2", "1.10"), fixed="1.11"),), references=(),
        fix_candidates=(fix, bare), symbol_hints=hints,
    )  # fmt: skip


def test_the_last_vulnerable_version_is_the_highest_listed_one() -> None:
    assert gold.package_versions(_package(("1.0", "1.10", "1.9"), fixed="1.11")).model_dump() == {
        "name": "pkg", "last_vulnerable": "1.10", "fixed": "1.11",
    }  # fmt: skip
    marked = gold.package_versions(_package(last_affected="2.3.1"))
    assert (marked.last_vulnerable, marked.fixed) == ("2.3.1", None)
    neither = gold.package_versions(_package(fixed="3.0"))
    assert (neither.last_vulnerable, neither.fixed) == (None, "3.0")


def test_the_sample_takes_every_upstream_label_then_a_seeded_draw() -> None:
    keys = [f"GHSA-{i:02d}" for i in range(30)]
    by_id = {k: _advisory(k, upstream=(k == "GHSA-29")) for k in keys}
    groups = [AliasGroup(key=k, advisory_ids=(k,), identifiers=(k,)) for k in keys]
    extractable = set(keys[:20])  # GHSA-29 is not extractable, but upstream-labelled
    sample = gold.draw(groups, by_id, extractable, "0" * 64, size=6, seed=1)
    chosen = [i.advisory for i in sample.items]
    assert len(chosen) == 6
    assert "GHSA-29" in chosen
    assert set(chosen) - {"GHSA-29"} <= extractable
    assert (sample.population, sample.upstream) == (20, 1)
    assert chosen == [
        i.advisory for i in gold.draw(groups, by_id, extractable, "0" * 64, 6, 1).items
    ]
    item = sample.items[0]
    assert item.packages[0].last_vulnerable == "1.10"  # a bare repository link is not a fix
    assert item.fix_links == (f"https://github.com/o/pkg/commit/{item.advisory}",)


def _sample() -> gold.Sample:
    keys = ["GHSA-a", "GHSA-b"]
    by_id = {k: _advisory(k) for k in keys}
    groups = [AliasGroup(key=k, advisory_ids=(k,), identifiers=(k,)) for k in keys]
    return gold.draw(groups, by_id, keys, "0" * 64, size=2, seed=1)


def test_a_round_starts_as_todo_stubs_in_its_own_order(tmp_path: Path) -> None:
    sample = _sample()
    text = gold.stub_round(sample, 1)
    entries = tomllib.loads(text)["label"]
    assert {(e["advisory"], e["status"], e["round"], e["version"]) for e in entries} == {
        ("GHSA-a", "todo", 1, "1.10"), ("GHSA-b", "todo", 1, "1.10"),
    }  # fmt: skip
    path = tmp_path / "round1.toml"
    path.write_text(text)
    labels = gold.load_labels(path)
    problems = gold.check_labels(labels, sample, 1)
    assert sorted(problems) == ["GHSA-a pkg: still todo", "GHSA-b pkg: still todo"]


def test_label_checks_name_every_problem() -> None:
    sample = _sample()
    labels = [
        gold.Label(advisory="GHSA-a", package="pkg", version="1.10", symbols=("pkg.core:load",),
                   status="labelled", round=1),
        gold.Label(advisory="GHSA-a", package="pkg", version="1.10", status="no_fix", round=2),
        gold.Label(advisory="GHSA-z", package="pkg", version="1", status="labelled", round=1),
    ]  # fmt: skip
    problems = gold.check_labels(labels, sample, 1)
    assert "GHSA-a pkg: labelled twice" in problems
    assert "GHSA-a pkg: round 2, not 1" in problems
    assert "GHSA-z pkg: not in the sample" in problems  # and nothing more about it
    assert not [p for p in problems if p.startswith("GHSA-z") and "sample" not in p]
    assert "GHSA-b pkg: missing" in problems
    assert labels[0].qualified == frozenset({"pkg.core.load"})


def test_unassessed_entry_points_are_marked_and_never_listed() -> None:
    sample = _sample()
    base = {"package": "pkg", "version": "1.10", "symbols": ("pkg.core:load",),
            "status": "labelled", "round": 1}  # fmt: skip
    unassessed = gold.Label(advisory="GHSA-a", entry_points_assessed=False, **base)
    assert unassessed.entry_points == ()  # "not assessed", not "none"
    contradicted = gold.Label(advisory="GHSA-b", entry_points=("pkg.load",),
                              entry_points_assessed=False, **base)  # fmt: skip
    assert gold.check_labels([unassessed, contradicted], sample, 1) == [
        "GHSA-b pkg: entry points not assessed but listed"
    ]
    assert gold.Label(advisory="GHSA-a", **base).entry_points_assessed  # assessed by default


@pytest.mark.parametrize("symbol", ["pkg.core.load", ":load", "pkg:", "pkg: load"])
def test_a_symbol_is_written_module_colon_name(symbol: str) -> None:
    with pytest.raises(ValueError, match=r"module:Qualified\.name"):
        gold.Label(advisory="A", package="p", version="1", symbols=(symbol,), status="labelled",
                   round=1)  # fmt: skip


def test_the_worksheet_links_and_copies_no_advisory_text() -> None:
    text = gold.worksheet(_sample())
    assert "[GHSA-a](https://osv.dev/vulnerability/GHSA-a)" in text
    assert "[GHSA-a](https://github.com/o/pkg/commit/GHSA-a)" in text
    assert "| pkg 1.10 |" in text
    assert "details" not in text


def _label(advisory: str, round_: int, *symbols: str, status: str = "labelled",
           package: str = "pkg") -> gold.Label:  # fmt: skip
    entry = {"advisory": advisory, "package": package, "version": "1", "symbols": symbols,
             "status": status, "round": round_}  # fmt: skip
    return gold.Label.model_validate(entry)


def test_agreement_is_exact_match_and_jaccard_over_finished_entries() -> None:
    first = [_label("A", 1, "pkg.core:load"), _label("B", 1, "pkg:x", "pkg:y"),
             _label("C", 1, status="no_fix"), _label("D", 1, status="todo")]  # fmt: skip
    second = [_label("A", 2, "pkg.core:load"), _label("B", 2, "pkg:x"),
              _label("C", 2, status="no_fix"), _label("D", 2, "pkg:z")]  # fmt: skip
    result = gold.agreement(first, second, bootstrap=200)
    assert (result.compared, result.advisories) == (3, 3)  # D was not finished in round 1
    assert result.exact_match == pytest.approx(2 / 3)
    assert result.mean_jaccard == pytest.approx((1 + 0.5 + 1) / 3)
    assert result.exact_ci95.low <= result.exact_match <= result.exact_ci95.high
    (disagreement,) = result.disagreements
    assert (disagreement.advisory, disagreement.first, disagreement.second) == (
        "B", ("labelled", "pkg:x", "pkg:y"), ("labelled", "pkg:x"),
    )  # fmt: skip
    assert (
        gold.agreement([_label("A", 1, status="no_fix")], [_label("A", 2, "pkg:x")]).exact_match
        == 0
    )


def test_final_labels_take_agreement_or_the_recorded_resolution() -> None:
    first = [_label("A", 1, "pkg:load"), _label("B", 1, "pkg:x", "pkg:y"), _label("C", 1, "pkg:c")]
    second = [_label("A", 2, "pkg:load"), _label("B", 2, "pkg:x"), _label("C", 2, "pkg:d")]
    final, unresolved = gold.final_labels(first, second, [_label("B", 3, "pkg:x", "pkg:y")])
    assert [(f.advisory, f.round) for f in final] == [("A", 1), ("B", 3)]
    assert unresolved == [("C", "pkg")]


def test_systems_are_scored_strictly_and_on_a_dotted_boundary() -> None:
    labels = [_label("A", 1, "yaml.constructor:FullConstructor.construct_python_object"),
              _label("B", 1, "pkg:load"), _label("C", 1, status="no_python_symbol")]  # fmt: skip
    systems = {
        "extractor": {"A/pkg": {"lib.yaml.constructor.FullConstructor.construct_python_object"},
                      "B/pkg": {"pkg.load"}},
        "ChangedFuncs": {"A/pkg": {"yaml.constructor.FullConstructor.construct_python_object",
                                   "yaml.loader.Loader"}},
    }  # fmt: skip
    extractor, changed = gold.score_against(labels, systems, bootstrap=100)
    assert extractor.strict.reports == 2  # the no_python_symbol entry is not scored
    assert extractor.strict.true_positives == 1  # the src-layout module differs exactly...
    assert extractor.lenient.recall == 1.0  # ...but matches on a dotted boundary
    assert (changed.strict.true_positives, changed.strict.false_positives) == (1, 1)
    assert changed.lenient.miss_rate == 0.5  # B has no prediction at all


def test_the_commands_check_a_round_and_measure_agreement(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from patchsight.pipeline.__main__ import app

    directory = tmp_path / gold.DIRECTORY
    directory.mkdir(parents=True)
    sample = _sample()
    (tmp_path / gold.SAMPLE).write_text(sample.model_dump_json())
    (directory / "round1.toml").write_text(gold.stub_round(sample, 1))
    runner = CliRunner()
    todo = runner.invoke(app, ["gold-check", "--round", "1", "--root", str(tmp_path)])
    assert todo.exit_code == 1
    assert "round 1: 0 of 2 declared entries finished; {'todo': 2}" in todo.output
    for round_, symbols in ((1, '["pkg.core:load"]'), (2, '["pkg.core:load", "pkg:x"]')):
        text = gold.stub_round(sample, round_).replace("symbols = []", f"symbols = {symbols}")
        (directory / f"round{round_}.toml").write_text(text.replace('"todo"', '"labelled"'))
    done = runner.invoke(app, ["gold-check", "--round", "2", "--root", str(tmp_path)])
    assert done.exit_code == 0, done.output
    (tmp_path / "docs" / "reports").mkdir(parents=True)
    measured = runner.invoke(app, ["gold-agreement", "--root", str(tmp_path)])
    assert measured.exit_code == 0, measured.output
    assert "2 entries in both rounds: exact match 0.0%, mean Jaccard 0.500; 2 to resolve" in (
        measured.output
    )
    report = (tmp_path / "docs" / "reports" / f"{gold.NAME}-agreement.md").read_text()
    assert "**Exact match:** 0.0%" in report
    second = directory / "round2.toml"
    second.write_text("blind = false\n" + second.read_text())
    checked = runner.invoke(app, ["gold-check", "--round", "2", "--root", str(tmp_path)])
    assert checked.exit_code == 0
    assert "note: Round 2 was not labelled blind" in checked.output
    described = runner.invoke(app, ["gold-agreement", "--root", str(tmp_path)])
    assert "2 to resolve (descriptive, not self-agreement)" in described.output


def test_a_round_file_says_how_it_was_labelled(tmp_path: Path) -> None:
    path = tmp_path / "round2.toml"
    path.write_text(gold.stub_round(_sample(), 2))
    assert gold.load_conditions(path) == gold.Conditions()  # blind, without help
    assert gold.caveats({1: gold.Conditions(), 2: gold.Conditions()}) == ()
    path.write_text("blind = false\nassisted = true\n" + gold.stub_round(_sample(), 2))
    conditions = gold.load_conditions(path)
    assert (conditions.blind, conditions.assisted) == (False, True)
    notes = gold.caveats({1: gold.Conditions(), 2: conditions})
    assert [n.split(" was ")[0] for n in notes] == ["Round 2", "Round 2"]
    assert "not labelled blind" in notes[0]
    assert "language model" in notes[1]
    path.write_text("blind = false\nassisted = true\nmodel_decided = true\n")
    decided = gold.caveats({3: gold.load_conditions(path)})
    assert len(decided) == 2  # the stronger statement replaces "with a model's help"
    assert "decided by a language model, and no person checked them" in decided[1]
    for text in ("blnd = false\n", 'blind = "no"\n'):  # a typo or a string is never ignored
        path.write_text(text)
        with pytest.raises(ValueError, match="validation error for Conditions"):
            gold.load_conditions(path)


def test_agreement_with_caveats_is_descriptive_not_self_agreement() -> None:
    first, second = [_label("A", 1, "pkg:x")], [_label("A", 2, "pkg:x")]
    clean = gold.agreement(first, second, bootstrap=50)
    assert clean.self_agreement
    assert "self-agreement between rounds 1 and 2" in gold.render_agreement(clean)
    note = "Round 2 was not labelled blind: earlier reviews were visible while labelling."
    flagged = gold.agreement(first, second, bootstrap=50, notes=[note])
    assert not flagged.self_agreement
    report = gold.render_agreement(flagged)
    assert "# Python gold set: agreement between rounds 1 and 2" in report
    assert "descriptive only" in report
    assert f"- {note}" in report
    assert flagged.exact_match == clean.exact_match  # the numbers are the same; the claim differs
    scores = gold.score_against([_label("A", 1, "pkg:x")], {"s": {"A/pkg": {"pkg.x"}}}, 50)
    assert f"- {note}" in gold.render_scores(scores, 0, [note])
    assert "as the labelling guideline asks" not in gold.render_scores(scores, 0)


def test_the_scores_report_names_each_system() -> None:
    labels = [_label("A", 1, "pkg:load")]
    scores = gold.score_against(labels, {"Extractor alone": {"A/pkg": {"pkg.load"}}}, 50)
    text = gold.render_scores(scores, unresolved=2)
    assert "| Final labels | 1 | Extractor alone | 1.000 | 1.000 | 1.000" in text
    assert "still unresolved, so in no final label: 2" in text


def test_every_score_is_reported_on_three_label_sets() -> None:
    first = [_label("A", 1, "pkg:x"), _label("B", 1, "pkg:y"), _label("C", 1, status="todo"),
             _label("D", 1, "pkg:z")]  # fmt: skip
    second = [_label("A", 2, "pkg:x"), _label("B", 2, "pkg:other"), _label("D", 2, "pkg:z")]
    resolved = [_label("B", 3, "pkg:other")]
    scope = {("A", "pkg"), ("B", "pkg"), ("C", "pkg")}  # D was never declared
    sets = gold.label_sets(first, second, resolved, scope)
    assert {n: [(lb.advisory, lb.symbols) for lb in labels] for n, labels in sets.items()} == {
        gold.FINAL: [("A", ("pkg:x",)), ("B", ("pkg:other",))],
        gold.AGREED: [("A", ("pkg:x",))],  # only what needed no resolution
        gold.FIRST: [("A", ("pkg:x",)), ("B", ("pkg:y",))],  # untouched by the resolution
    }
    [scored] = gold.score_against(sets[gold.AGREED], {"s": {"A/pkg": {"pkg.x"}}}, 50, gold.AGREED)
    assert (scored.labels, scored.entries, scored.strict.f1) == (gold.AGREED, 1, 1.0)


def test_a_new_round_starts_fresh_and_round_three_holds_the_disagreements(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from patchsight.pipeline.__main__ import app

    directory = tmp_path / gold.DIRECTORY
    directory.mkdir(parents=True)
    sample = _sample()
    (tmp_path / gold.SAMPLE).write_text(sample.model_dump_json())
    labelled = {"GHSA-a": '["pkg:load"]', "GHSA-b": '["pkg:x"]'}
    for round_, changed in ((1, {}), (2, {"GHSA-b": '["pkg:y"]'})):
        entries = []
        for advisory, symbols in (labelled | changed).items():
            head = f'[[label]]\nadvisory = "{advisory}"\npackage = "pkg"\nversion = "1.10"\n'
            entries.append(head + f'symbols = {symbols}\nstatus = "labelled"\nround = {round_}\n')
        (directory / f"round{round_}.toml").write_text("\n".join(entries))
    runner = CliRunner()
    again = runner.invoke(app, ["gold-round", "--round", "2", "--root", str(tmp_path)])
    assert again.exit_code != 0  # never replaces a round's file
    third = runner.invoke(app, ["gold-round", "--round", "3", "--root", str(tmp_path)])
    assert third.exit_code == 0, third.output
    stubs = gold.load_labels(directory / "round3.toml")
    assert [(s.advisory, s.status, s.round) for s in stubs] == [("GHSA-b", "todo", 3)]
    header = (directory / "round3.toml").read_text().split("[[label]]")[0]
    assert "Read both rounds' labels" in header  # a resolution compares the rounds...
    assert "another round" not in header  # ...so it is not told to avoid them
    assert gold.load_conditions(directory / "round3.toml") == gold.Conditions()


def test_the_committed_sample_and_rounds_are_consistent() -> None:
    root = Path(__file__).resolve().parents[1]
    if not (root / gold.SAMPLE).exists():
        pytest.skip("no sample yet")
    sample = gold.Sample.model_validate_json((root / gold.SAMPLE).read_text())
    assert (len(sample.items), sample.seed) == (120, gold.SEED)
    assert all(i.fix_links for i in sample.items)
    for round_ in (1, 2, 3):
        path = root / gold.DIRECTORY / f"round{round_}.toml"
        if path.exists():  # unfinished entries are expected while a round is in progress
            labels = gold.load_labels(path)
            problems = gold.check_labels(labels, sample, round_, gold.declared(sample))
            if round_ == 3:  # resolutions cover the disagreements only
                problems = [p for p in problems if not p.endswith(": missing")]
            assert [p for p in problems if not p.endswith("still todo")] == []
    assert len(gold.declared(sample)) == gold.DECLARED == 60


def _wide_sample(n: int) -> gold.Sample:
    keys = [f"GHSA-{i:03d}" for i in range(n)]
    by_id = {k: _advisory(k) for k in keys}
    groups = [AliasGroup(key=k, advisory_ids=(k,), identifiers=(k,)) for k in keys]
    return gold.draw(groups, by_id, keys, "0" * 64, size=n, seed=7)


def test_the_declared_set_is_the_head_of_round_one_and_its_file_marks_the_end() -> None:
    sample = _wide_sample(80)
    chosen = gold.declared(sample)
    order = [(i.advisory, p.name) for i, p in gold.round_order(sample, 1)]
    assert chosen == frozenset(order[: gold.DECLARED])
    text = gold.stub_round(sample, 1)
    before, marker, after = text.partition(f"# ---- The declared {gold.DECLARED} end here.")
    assert marker
    assert before.count("[[label]]") == gold.DECLARED
    assert after.count("[[label]]") == 80 - gold.DECLARED


def test_round_two_holds_only_the_declared_entries_in_its_own_order() -> None:
    sample = _wide_sample(80)
    chosen = gold.declared(sample)
    second = tomllib.loads(gold.stub_round(sample, 2, only=chosen))["label"]
    keys = [(e["advisory"], e["package"]) for e in second]
    assert set(keys) == chosen
    first = [
        k for k in ((i.advisory, p.name) for i, p in gold.round_order(sample, 1)) if k in chosen
    ]
    assert keys != first  # not read in round 1's order
    assert "The declared" not in gold.stub_round(sample, 2, only=chosen)


def test_only_the_declared_entries_must_be_finished_or_are_compared() -> None:
    sample = _wide_sample(80)
    chosen = gold.declared(sample)
    entries = [(i.advisory, q.name) for i in sample.items for q in i.packages]
    labels = [_label(a, 1, "pkg:load", package=p) if (a, p) in chosen
              else _label(a, 1, status="todo", package=p) for a, p in entries]  # fmt: skip
    assert gold.check_labels(labels, sample, 1, chosen) == []
    assert any(p.endswith("still todo") for p in gold.check_labels(labels, sample, 1))
    later = [_label(lb.advisory, 2, "pkg:load") for lb in labels]  # round 2 did all 80
    assert gold.agreement(labels, later, bootstrap=10, scope=chosen).compared == gold.DECLARED
    final, unresolved = gold.final_labels(labels, later, scope=chosen)
    assert (len(final), unresolved) == (gold.DECLARED, [])
    assert "| ✓ |" in gold.worksheet(sample)


def test_the_committed_agreement_report_renders_from_the_committed_rounds() -> None:
    root = Path(__file__).resolve().parents[1]
    report = root / "docs" / "reports" / f"{gold.NAME}-agreement.md"
    if not report.exists():
        pytest.skip("no agreement report yet")
    sample = gold.Sample.model_validate_json((root / gold.SAMPLE).read_text())
    rounds = {n: root / gold.DIRECTORY / f"round{n}.toml" for n in (1, 2)}
    result = gold.agreement(
        gold.load_labels(rounds[1]), gold.load_labels(rounds[2]), scope=gold.declared(sample),
        notes=gold.caveats({n: gold.load_conditions(p) for n, p in rounds.items()}),
    )  # fmt: skip
    assert gold.render_agreement(result) == report.read_text()
    assert result.model_dump_json(indent=2) + "\n" == report.with_suffix(".json").read_text()


def test_the_committed_scores_report_renders_from_its_data_and_the_rounds() -> None:
    root = Path(__file__).resolve().parents[1]
    report = root / "docs" / "reports" / f"{gold.NAME}-eval.md"
    if not report.exists():
        pytest.skip("no scores yet")
    sample = gold.Sample.model_validate_json((root / gold.SAMPLE).read_text())
    paths = {n: root / gold.DIRECTORY / f"round{n}.toml" for n in (1, 2, 3)}
    rounds = [gold.load_labels(p) for p in paths.values()]
    scope = gold.declared(sample)
    _, unresolved = gold.final_labels(*rounds, scope)
    notes = gold.caveats({n: gold.load_conditions(p) for n, p in paths.items()})
    scores = [gold.GoldScores.model_validate(s)
              for s in json.loads(report.with_suffix(".json").read_text())]  # fmt: skip
    assert gold.render_scores(scores, len(unresolved), notes) == report.read_text()
    sizes = {name: sum(lb.status == "labelled" for lb in labels)
             for name, labels in gold.label_sets(*rounds, scope).items()}  # fmt: skip
    assert {s.labels: s.entries for s in scores} == sizes  # scored on the pinned labels


def test_published_records_are_scored_as_built_never_with_overrides(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    from patchsight import db

    now = datetime(2026, 12, 12, tzinfo=UTC)
    record = db.Record(
        vulnerability="PYSEC-2026-4009", package="pkg", confidence="low", source="fallback",
        import_roots=("pkg",), entry_points=("pkg.api.load",),
        symbols=(db.Symbol(qualified_name="pkg.core.parse", module="pkg.core", name="parse",
                           kind="function", path="pkg/core.py"),),
        fix_commits=(db.FixCommitRef(repo="o/pkg", sha="a" * 40),), model=None,
        prompt_version=None, input_hash="h", advisory_modified=now, truncated=False,
        extracted_at=now,
    )  # fmt: skip

    def override(vulnerability: str, mode: str) -> db.Override:
        return db.Override.model_validate({
            "vulnerability": vulnerability, "package": "pkg", "mode": mode,
            "symbols": ("pkg.core:Parser.feed",), "entry_points": (), "import_roots": ("pkg",),
            "reason": "the upstream advisory names it", "reviewed_by": "o",
            "reviewed_on": "2026-12-12", "file_sha256": "f" * 64,
        })  # fmt: skip

    path = tmp_path / "db.sqlite"
    db.write(path, [record], {"PYSEC-2026-4009": "PYSEC-2026-4009",
                              "PYSEC-2026-4010": "PYSEC-2026-4010"}, {"db_version": "x"},
             overrides=[override("PYSEC-2026-4009", "add"),
                        override("PYSEC-2026-4010", "replace")])  # fmt: skip
    database = db.SymbolDatabase(path)
    try:
        assert len(database.effective_records()) == 2  # what a scan sees
        assert gold.published_symbols(database) == {
            "PYSEC-2026-4009/pkg": {"pkg.core.parse", "pkg.api.load"}  # as built, nothing added
        }
    finally:
        database.close()
