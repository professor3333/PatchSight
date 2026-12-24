"""The explorer site: every ID leads to its vulnerability, records show what ``patchsight
explain`` shows, the build is a pure function of the database, and the page loads nothing
from other hosts and inserts no data as HTML."""

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from patchsight import db
from patchsight.db import (
    BuildEntry,
    Callers,
    FixCommitRef,
    HunkLocation,
    Record,
    Symbol,
    SymbolEvidence,
    symbols_digest,
)
from patchsight.facts import AdvisoryFacts, Span
from patchsight.pipeline import build_db, hf_dataset, site
from patchsight.pipeline.__main__ import app
from patchsight.scan import verdicts
from patchsight.scan.verdicts import no_data_reason

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 6, tzinfo=UTC)
SHA = "a001f27825" + "0" * 30
YAML = "GHSA-8q59-q68h-6hv4"
NO_FIX = "GHSA-65pc-fj4g-8rjx"


def _symbol(name: str) -> Symbol:
    return Symbol(qualified_name=f"yaml.constructor.{name}", module="yaml.constructor",
                  name=name, kind="method", path="lib/yaml/constructor.py")  # fmt: skip


def _record(**update: object) -> Record:
    base = Record(
        vulnerability=YAML, package="pyyaml", confidence="low", source="llm",
        import_roots=("yaml",), entry_points=("yaml.full_load",),
        symbols=(_symbol("FullConstructor.find_python_name"), _symbol("UnsafeConstructor")),
        fix_commits=(FixCommitRef(repo="yaml/pyyaml", sha=SHA),),
        model="qwen", prompt_version="extract-v1", input_hash="h", advisory_modified=NOW,
        truncated=False, extracted_at=NOW, tier_reason="no valid second opinion",
        evidence=(SymbolEvidence(
            qualified_name="yaml.constructor.FullConstructor.find_python_name",
            rationale="It imports any module named in the document, like `os`.",
            hunks=(HunkLocation(commit=SHA, path="lib/yaml/constructor.py", old_start=530,
                                old_count=16, new_start=530, new_count=20),
                   HunkLocation(commit=SHA, path="lib/yaml/loader.py", old_start=40,
                                old_count=0, new_start=41, new_count=3)),
        ),),
    )  # fmt: skip
    return base.model_copy(update=update)


def _callers(record: Record, names: list[str], digest: str | None = None) -> Callers:
    pairs = tuple(sorted((n, "yaml.constructor.UnsafeConstructor") for n in names))
    return Callers(vulnerability=record.vulnerability, package=record.package,
                   symbols_digest=digest or symbols_digest(record), version="5.3.1",
                   filename="PyYAML-5.3.1.tar.gz", sha256="0" * 64, status="ok", seeds=2,
                   seeds_found=2, graph_revision=5,
                   callers=pairs)  # fmt: skip


@pytest.fixture
def database(tmp_path: Path) -> Path:
    path = tmp_path / "db.sqlite"
    record = _record()
    names = ["yaml.load", "yaml.full_load", "yaml._private.helper", "yaml.loader.Loader.x"]
    aliases = {YAML: YAML, "CVE-2020-14343": YAML, "PYSEC-2021-142": YAML,
               NO_FIX: NO_FIX, "CVE-2026-45409": NO_FIX}  # fmt: skip
    ledger = [BuildEntry(vulnerability=YAML, input_hash="h", status="built"),
              BuildEntry(vulnerability=NO_FIX, input_hash="h", status="no_github_fix")]  # fmt: skip
    db.write(path, [record], aliases,
             {"db_version": "2026.12.06", "builder": "llm-v1", "built_at": NOW.isoformat()},
             builds=ledger, callers=[_callers(record, names)])  # fmt: skip
    return path


def _build(database: Path, out: Path) -> dict[str, object]:
    site.build(ROOT, database, out)
    return {
        p.relative_to(out).as_posix(): json.loads(p.read_text("utf-8"))
        for p in sorted((out / "data").rglob("*.json"))
    }


def test_every_id_leads_to_its_vulnerability_and_back(database: Path, tmp_path: Path) -> None:
    files = _build(database, tmp_path / "out")
    ids = files["data/ids.json"]
    assert isinstance(ids, dict)
    assert set(ids) == {YAML, "CVE-2020-14343", "PYSEC-2021-142", NO_FIX, "CVE-2026-45409"}
    for identifier, (vulnerability, shard) in ids.items():
        assert shard == site.shard(vulnerability)
        entry = files[f"data/v/{shard}.json"][vulnerability]  # type: ignore[index]
        assert identifier in entry["ids"]
    packages = files["data/packages.json"]
    assert packages == {"pyyaml": [[YAML, site.shard(YAML), "low", 2, 1, 1, None, ""]]}
    meta = files["data/meta.json"]
    assert meta == {
        "db_version": "2026.12.06", "builder": "llm-v1", "built_at": NOW.isoformat(),
        "vulnerabilities": 2, "records": 1, "packages": 1, "identifiers": 5, "symbols": 2,
        "with_facts": 0, "with_picks": 1, "with_callers": 1, "confidence": {"low": 1},
        "statuses": {"built": 1, "no_github_fix": 1},
        "severities": [], "top_packages": [["pyyaml", 1, 1]],  # no facts: records only
        "status_text": {"built": site.RECORDED["built"],
                        "no_github_fix": verdicts.NO_DATA["no_github_fix"]},
        "recorded": ["built", "module_level_references"],
    }  # fmt: skip


def test_every_build_status_has_the_words_a_scan_uses() -> None:
    """The explorer names a status without a record as the scanner does, and has words for
    every status the builder writes, so none is shown as its raw key."""
    written = {"built", build_db.MODULE_LEVEL_REFERENCES, build_db.NO_GITHUB_FIX,
               build_db.OTHER_REPOSITORY, "no_python_fix", "module_level_only",
               "no_resolvable_commit", "too_broad", "error"}  # fmt: skip
    assert written <= set(site.STATUS_TEXT)
    assert set(site.RECORDED) == {"built", build_db.MODULE_LEVEL_REFERENCES}
    for status in written - set(site.RECORDED):
        assert site.STATUS_TEXT[status] == verdicts.NO_DATA[status]


def test_a_record_shows_what_explain_shows(database: Path, tmp_path: Path) -> None:
    files = _build(database, tmp_path / "out")
    entry = files[f"data/v/{site.shard(YAML)}.json"][YAML]  # type: ignore[index]
    assert entry["ids"] == ["CVE-2020-14343", YAML, "PYSEC-2021-142"]
    assert entry["status"] == "built"
    [record] = entry["records"]
    assert record["tier_reason"] == "no valid second opinion"
    assert record["model"] == "qwen"
    assert [s["name"] for s in record["symbols"]] == [
        "yaml.constructor.FullConstructor.find_python_name", "yaml.constructor.UnsafeConstructor",
    ]  # fmt: skip
    [flagged] = record["flagged"]
    assert flagged["rationale"] == "It imports any module named in the document, like `os`."
    removed, added = flagged["hunks"]
    digest = hashlib.sha256(b"lib/yaml/constructor.py").hexdigest()
    assert removed == {"path": "lib/yaml/constructor.py", "commit": SHA, "repo": "yaml/pyyaml",
                       "before": [530, 16], "after": [530, 20],
                       "anchor": f"diff-{digest}L530"}  # fmt: skip
    assert added["anchor"].endswith("R41")  # an added hunk points at the new side
    # Public callers first, then shallower: the names a reader most likely uses.
    assert record["callers"] == {
        "status": "ok", "version": "5.3.1", "used": True, "count": 4,
        "shown": ["yaml.full_load", "yaml.load", "yaml.loader.Loader.x", "yaml._private.helper"],
    }  # fmt: skip
    nothing = files[f"data/v/{site.shard(NO_FIX)}.json"][NO_FIX]  # type: ignore[index]
    assert nothing["records"] == []
    assert nothing["reason"] == no_data_reason(NO_FIX, "no_github_fix")


def test_stale_callers_are_marked_unused_and_long_lists_cut(tmp_path: Path) -> None:
    record = _record()
    names = [f"yaml.f{n:03d}" for n in range(site.CALLERS_SHOWN + 7)]
    path = tmp_path / "db.sqlite"
    db.write(path, [record], {YAML: YAML}, {"db_version": "x"},
             callers=[_callers(record, names, digest="other symbols")])  # fmt: skip
    files = _build(path, tmp_path / "out")
    callers = files[f"data/v/{site.shard(YAML)}.json"][YAML]["records"][0]["callers"]  # type: ignore[index]
    assert callers["used"] is False
    assert callers["count"] == site.CALLERS_SHOWN + 7
    assert len(callers["shown"]) == site.CALLERS_SHOWN


def test_a_record_is_shown_with_its_override(database: Path, tmp_path: Path) -> None:
    override = db.Override.model_validate({
        "vulnerability": YAML, "package": "pyyaml", "mode": "add", "symbols": (),
        "entry_points": ("yaml.unsafe_load",), "import_roots": ("yaml",),
        "reason": "unsafe_load reaches it too.", "reviewed_by": "Niroj33",
        "reviewed_on": "2026-12-12", "issue": None, "file_sha256": "f" * 64,
    })  # fmt: skip
    opened = db.SymbolDatabase(database)
    try:
        records, aliases = opened.all_records(), opened.alias_map()
        ledger, meta = list(opened.build_ledger().values()), dict(opened.meta)
    finally:
        opened.close()
    path = tmp_path / "overridden.sqlite"
    db.write(path, records, aliases, meta, builds=ledger, overrides=[override])
    files = _build(path, tmp_path / "out")
    (shown,) = files[f"data/v/{site.shard(YAML)}.json"][YAML]["records"]  # type: ignore[index]
    assert shown["source"] == "override"
    assert shown["entry_points"] == ["yaml.full_load", "yaml.unsafe_load"]
    assert shown["tier_reason"].startswith("override (add): unsafe_load reaches it too.")


def test_the_build_is_a_pure_function_of_the_database(database: Path, tmp_path: Path) -> None:
    first, second = tmp_path / "a", tmp_path / "b"
    site.build(ROOT, database, first)
    (second / "stale.json").parent.mkdir(parents=True)
    (second / "stale.json").write_text("{}")  # a file from an earlier build: removed
    site.build(ROOT, database, second)

    def tree(root: Path) -> dict[str, bytes]:
        files = (p for p in root.rglob("*") if p.is_file())
        return {p.relative_to(root).as_posix(): p.read_bytes() for p in files}

    assert tree(first) == tree(second)
    assert {"index.html", "assets/app.js", "assets/style.css", "assets/patchsight-logo.svg"} <= set(
        tree(first)
    )


def test_a_release_with_facts_lists_every_vulnerability_of_a_package(tmp_path: Path) -> None:
    path = tmp_path / "facts.sqlite"
    no_record = "GHSA-rprw-h62v-c2w7"
    facts = [
        AdvisoryFacts(vulnerability=YAML, package="pyyaml", title="Unsafe loading",
                      severity="HIGH", spans=(Span(fixed="5.4"),)),
        AdvisoryFacts(vulnerability=no_record, package="pyyaml", title="Arbitrary code",
                      severity="CRITICAL", spans=(Span(fixed="5.1"),)),
    ]  # fmt: skip
    ledger = [
        BuildEntry(vulnerability=YAML, input_hash="h", status="built"),
        BuildEntry(vulnerability=no_record, input_hash="h", status="no_python_fix"),
    ]
    db.write(path, [_record()], {YAML: YAML, no_record: no_record},
             {"db_version": "2026.12.19", "builder": "llm-v1", "built_at": NOW.isoformat()},
             builds=ledger, advisories=facts)  # fmt: skip
    files = _build(path, tmp_path / "out")
    packages = files["data/packages.json"]
    assert isinstance(packages, dict)
    assert packages["pyyaml"] == [  # worst first, the one without a record included
        [no_record, site.shard(no_record), None, 0, 0, 0, "CRITICAL", "Arbitrary code"],
        [YAML, site.shard(YAML), "low", 2, 1, 1, "HIGH", "Unsafe loading"],
    ]
    entry = files[f"data/v/{site.shard(no_record)}.json"][no_record]  # type: ignore[index]
    assert (entry["title"], entry["severity"]) == ("Arbitrary code", "CRITICAL")
    assert entry["advisories"] == [
        {"package": "pyyaml", "affected": ["<5.1"], "affected_versions": [], "fixed": ["5.1"]}
    ]
    meta = files["data/meta.json"]
    assert isinstance(meta, dict)
    assert (meta["packages"], meta["records"], meta["with_facts"]) == (1, 1, 2)
    # What the home page draws: worst severity first, and each package's vulnerabilities
    # with how many have a record.
    assert meta["severities"] == [["CRITICAL", 1], ["HIGH", 1]]
    assert meta["top_packages"] == [["pyyaml", 2, 1]]


def test_the_home_page_figures_count_every_vulnerability_once(tmp_path: Path) -> None:
    """Severities sum to the vulnerabilities with facts, unrated ones last; the ranking is
    the longest package lists, ties by name, cut to TOP_PACKAGES."""
    path = tmp_path / "many.sqlite"
    facts = [
        AdvisoryFacts(vulnerability=f"PYSEC-2026-{i}", package=f"pkg{i % 12:02d}",
                      title="t", severity=(None, "LOW", "HIGH")[i % 3], spans=())
        for i in range(40)
    ]  # fmt: skip
    db.write(path, [], {f.vulnerability: f.vulnerability for f in facts},
             {"db_version": "2026.12.24", "builder": "llm-v1", "built_at": NOW.isoformat()},
             advisories=facts)  # fmt: skip
    meta = _build(path, tmp_path / "out")["data/meta.json"]
    assert isinstance(meta, dict)
    assert [s for s, _ in meta["severities"]] == ["HIGH", "LOW", None]
    assert sum(n for _, n in meta["severities"]) == meta["with_facts"] == 40
    ranking = meta["top_packages"]
    assert len(ranking) == site.TOP_PACKAGES
    assert [row[1] for row in ranking] == [4, 4, 4, 4, 3, 3, 3, 3, 3, 3]
    assert [row[0] for row in ranking[:4]] == ["pkg00", "pkg01", "pkg02", "pkg03"]
    assert all(row[2] == 0 for row in ranking)  # no records in this release


def test_the_command_reports_what_it_built(database: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app, ["site-build", "--db", str(database), "--out", str(out), "--root", str(ROOT)]
    )
    assert result.exit_code == 0, result.output
    assert result.output.startswith("database 2026.12.06: 2 vulnerabilities, 1 records in ")


def test_the_page_loads_nothing_from_other_hosts() -> None:
    page = (ROOT / site.PAGE / "index.html").read_text("utf-8")
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page)
    assert csp is not None
    policy = dict(part.strip().split(" ", 1) for part in csp.group(1).split(";"))
    assert policy["default-src"] == "'none'"
    for directive in ("script-src", "style-src", "img-src", "connect-src"):
        assert policy[directive] == "'self'", directive
    assert not re.search(r'<(script|link|img)[^>]+(src|href)="(https?:)?//', page)


def test_a_skipped_part_of_a_page_is_not_shown_as_null() -> None:
    """``replaceChildren(null)`` inserts the text "null", so parts left out are dropped first."""
    script = (ROOT / site.PAGE / "assets" / "app.js").read_text("utf-8")
    (call,) = re.findall(r"view\.replaceChildren\((.*)\);", script)
    assert call.endswith(".filter(Boolean)")


def test_the_script_inserts_no_data_as_html() -> None:
    """Rationales are model output written from advisory text, which anyone can author."""
    script = (ROOT / site.PAGE / "assets" / "app.js").read_text("utf-8")
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                 "new Function", "javascript:"):  # fmt: skip
        assert sink not in script, sink


def test_a_shared_link_shows_the_social_preview(database: Path, tmp_path: Path) -> None:
    """Link previews need absolute URLs: the explorer's own address and the card it serves."""
    page = (ROOT / site.PAGE / "index.html").read_text("utf-8")
    tags = dict(re.findall(r'<meta (?:property|name)="([^"]+)" content="([^"]+)">', page))
    assert tags["og:url"] == hf_dataset.EXPLORER
    assert tags["og:image"] == f"{hf_dataset.EXPLORER}assets/{site.PREVIEW.name}"
    assert (tags["og:image:width"], tags["og:image:height"]) == ("1280", "640")
    assert tags["twitter:card"] == "summary_large_image"
    out = tmp_path / "out"
    site.build(ROOT, database, out)
    assert (out / "assets" / site.PREVIEW.name).read_bytes() == (ROOT / site.PREVIEW).read_bytes()
