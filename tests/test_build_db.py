"""The fallback database builder, with GitHub and PyPI replaced by stubs."""

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import SHA_A, AdvisoryFactory
from patchsight.pipeline import build_db
from patchsight.pipeline import release_names as rn
from patchsight.pipeline.diffs.commits import CommitMapping, MappedFile
from patchsight.pipeline.diffs.mapping import ChangedDefinition, FileMapping
from patchsight.pipeline.http import CacheMissError, NotFoundError
from patchsight.pipeline.ingest.aliases import alias_groups

NOW = datetime(2026, 11, 15, tzinfo=UTC)


def _mapping(repo: str, files: dict[str, list[tuple[str, str]]]) -> CommitMapping:
    mapped = tuple(
        MappedFile(
            mapping=FileMapping(
                path=path,
                changed=tuple(
                    ChangedDefinition(path=path, name=n, kind=k, sides=("post",), hunks=(0,))
                    for n, k in names
                ),
                module_level_hunks=(),
                parse_errors=False,
            ),
            status="modified",
            previous_path=None,
            diff_source="github_patch",
        )
        for path, names in files.items()
    )
    return CommitMapping(
        repo=repo, sha=SHA_A, parent="p", files=mapped, skipped=(), truncated=False
    )


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    state: dict[str, Any] = {"repos": frozenset({"example/some-pkg"}), "mapping": None}
    monkeypatch.setattr(
        build_db, "package_repos", lambda g, b, gh, p: (("some-pkg",), state["repos"])
    )
    monkeypatch.setattr(build_db, "map_commit", lambda gh, repo, sha, include: state["mapping"])
    return state


def _build(make_advisory: AdvisoryFactory) -> tuple[list[Any], Any]:
    advisory = make_advisory()
    group = alias_groups([advisory])[0]
    return build_db.fallback_records(group, {advisory.id: advisory}, None, None, NOW)  # type: ignore[arg-type]


def test_fallback_record_is_low_confidence_and_module_qualified(
    stub: dict[str, Any], make_advisory: AdvisoryFactory
) -> None:
    stub["mapping"] = _mapping(
        "example/some-pkg",
        {"src/some_pkg/loader.py": [("Loader.read", "method"), ("load", "function")],
         "tools/my-script/run.py": [("main", "function")]},
    )  # fmt: skip
    records, outcome = _build(make_advisory)
    assert (outcome.status, outcome.records, outcome.symbols) == ("built", 1, 3)
    (record,) = records
    assert (record.confidence, record.source, record.package) == ("low", "fallback", "some-pkg")
    assert [s.qualified_name for s in record.symbols] == [
        "main",  # no importable module for that path: bare name only
        "some_pkg.loader.Loader.read",
        "some_pkg.loader.load",
    ]
    assert record.import_roots == ("some_pkg",)
    assert record.entry_points == ()


LOADER = b"def load(stream):\n    return stream\n\n\ndef dump(data):\n    return data\n"


def _outside(*names: str, repo: str = "former/some-pkg") -> CommitMapping:
    """A commit on another repository that changes functions existing before it."""
    mapping = _mapping(repo, {"src/some_pkg/loader.py": [(n, "function") for n in names]})
    (file,) = mapping.files
    changed = tuple(d.model_copy(update={"sides": ("pre", "post")}) for d in file.mapping.changed)
    changed_file = file.mapping.model_copy(update={"changed": changed})
    return mapping.model_copy(
        update={"files": (file.model_copy(update={"mapping": changed_file}),)}
    )


def _release(
    monkeypatch: pytest.MonkeyPatch, source: bytes | None, why: str = "not on PyPI"
) -> None:
    """The affected release defines ``source`` as some_pkg.loader, or cannot be read."""
    found = [rn.ReleaseSource("some-pkg", "1.0", "w", {"some_pkg/loader.py": source or b""})]
    names = rn.ReleaseNames(found, {}) if source else rn.ReleaseNames([], {"some-pkg": why})
    monkeypatch.setattr(build_db, "release_names", lambda advisories, packages, pypi, f: names)


def _build_with_releases(make_advisory: AdvisoryFactory) -> tuple[list[Any], Any]:
    advisory = make_advisory()
    group = alias_groups([advisory])[0]
    return build_db.fallback_records(
        group, {advisory.id: advisory}, None, None, NOW, object()  # type: ignore[arg-type]
    )  # fmt: skip


def test_a_fix_outside_the_declared_repository_counts_when_the_release_ships_its_code(
    stub: dict[str, Any], make_advisory: AdvisoryFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0026: matrix-synapse declares element-hq/synapse; its older fixes are on
    matrix-org/synapse."""
    stub["mapping"] = _outside("load")
    _release(monkeypatch, LOADER)
    (record,), outcome = _build_with_releases(make_advisory)
    assert outcome.status == "built"
    assert [s.qualified_name for s in record.symbols] == ["some_pkg.loader.load"]
    assert record.fix_commits[0].repo == "former/some-pkg"  # the record says where it is
    assert record.confidence == "low"


@pytest.mark.parametrize(
    ("names", "source", "why", "status"),
    [
        (("serve", "stop"), LOADER, "", "other_repository"),  # another project's functions
        (("load", "serve", "stop"), LOADER, "", "other_repository"),  # under half of them
        (("load",), None, "no affected release with files", "other_repository"),
        (("load",), None, "error: HTTP 503", "error"),  # may pass: the next update retries it
    ],
)
def test_a_fix_the_release_does_not_ship_builds_nothing_and_says_why(
    stub: dict[str, Any], make_advisory: AdvisoryFactory, monkeypatch: pytest.MonkeyPatch,
    names: tuple[str, ...], source: bytes | None, why: str, status: str,
) -> None:  # fmt: skip
    stub["mapping"] = _outside(*names)
    _release(monkeypatch, source, why)
    records, outcome = _build_with_releases(make_advisory)
    assert (records, outcome.status) == ([], status)


def test_a_release_missing_from_an_offline_cache_is_never_taken_for_no_fix(
    stub: dict[str, Any], make_advisory: AdvisoryFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub["mapping"] = _outside("load")
    _release(monkeypatch, None, rn.NOT_CACHED)
    with pytest.raises(CacheMissError):
        _build_with_releases(make_advisory)


def test_commits_off_the_package_repo_are_ignored_when_no_release_can_be_read(
    stub: dict[str, Any], make_advisory: AdvisoryFactory
) -> None:
    stub["mapping"] = _outside("load")
    records, outcome = _build(make_advisory)
    assert (records, outcome.status) == ([], "other_repository")


def test_a_commit_on_the_package_repo_is_used_alone(
    stub: dict[str, Any], make_advisory: AdvisoryFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    own, elsewhere = _outside("dump", repo="example/some-pkg"), _outside("load")
    monkeypatch.setattr(build_db, "_fix_commits", lambda g, b, gh: ([("a", "1"), ("b", "2")], 0))
    found = {"a": elsewhere, "b": own}
    monkeypatch.setattr(build_db, "map_commit", lambda gh, repo, sha, include: found[repo])
    _release(monkeypatch, LOADER)
    (record,), _ = _build_with_releases(make_advisory)
    assert [s.name for s in record.symbols] == ["dump"]


class _GitHub:
    """Pull request 7 is hidden; pull request 8 is merged."""

    def pull(self, repo: str, number: int) -> Any:
        if number == 7:
            raise NotFoundError("HTTP 404")
        return SimpleNamespace(merged=True, merge_commit_sha="f" * 40, repo=repo)


@pytest.mark.parametrize(("numbers", "status"), [((7, 8), "built"), ((7,), "no_resolvable_commit")])
def test_a_hidden_pull_request_does_not_hide_the_other_links(
    stub: dict[str, Any], make_advisory: AdvisoryFactory, numbers: tuple[int, ...], status: str
) -> None:
    """GHSA-968f-66r5-5v74 (waitress) links two good commits and a private pull request."""
    stub["mapping"] = _outside("load", repo="example/some-pkg")
    pulls = [{"type": "FIX", "url": f"https://github.com/example/some-pkg/pull/{n}"}
             for n in numbers]  # fmt: skip
    advisory = make_advisory(references=pulls)
    group = alias_groups([advisory])[0]
    _, outcome = build_db.fallback_records(
        group, {advisory.id: advisory}, _GitHub(), None, NOW  # type: ignore[arg-type]
    )  # fmt: skip
    assert outcome.status == status


def test_a_commit_github_does_not_show_is_not_called_a_fix_without_python(
    stub: dict[str, Any], make_advisory: AdvisoryFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    def hidden(gh: object, repo: str, sha: str, include: object) -> CommitMapping:
        raise NotFoundError("HTTP 404")

    monkeypatch.setattr(build_db, "map_commit", hidden)
    records, outcome = _build(make_advisory)
    assert (records, outcome.status) == ([], "no_resolvable_commit")


def test_fix_without_python_changes_builds_nothing(
    stub: dict[str, Any], make_advisory: AdvisoryFactory
) -> None:
    stub["mapping"] = _mapping("example/some-pkg", {})
    records, outcome = _build(make_advisory)
    assert (records, outcome.status) == ([], "no_python_fix")


def test_input_hash_tracks_only_extraction_inputs(make_advisory: AdvisoryFactory) -> None:
    def digest(**overrides: object) -> str:
        advisory = make_advisory(**overrides)
        return build_db.input_hash(alias_groups([advisory])[0], {advisory.id: advisory})

    base = digest()
    assert digest(modified="2026-12-01T00:00:00Z") == base  # a timestamp bump alone
    assert digest(details="Rewritten details.") != base
    assert digest(references=[]) != base  # fix candidates changed


def test_module_level_only_fixes_are_reported_as_such(
    stub: dict[str, Any], make_advisory: AdvisoryFactory
) -> None:
    from patchsight.pipeline.diffs.mapping import FileMapping as FM

    mapping = _mapping("example/some-pkg", {"src/some_pkg/registry.py": []})
    file = mapping.files[0].model_copy(
        update={"mapping": FM(path="src/some_pkg/registry.py", changed=(), module_level_hunks=(0,),
                              parse_errors=False)}
    )  # fmt: skip
    stub["mapping"] = mapping.model_copy(update={"files": (file,)})
    records, outcome = _build(make_advisory)
    assert (records, outcome.status) == ([], "module_level_only")


def test_fixes_touching_too_many_functions_get_no_record(
    stub: dict[str, Any], make_advisory: AdvisoryFactory
) -> None:
    names = [(f"f{i}", "function") for i in range(build_db.MAX_SYMBOLS + 1)]
    stub["mapping"] = _mapping("example/some-pkg", {"src/some_pkg/big.py": names})
    records, outcome = _build(make_advisory)
    assert records == []
    assert (outcome.status, outcome.symbols) == ("too_broad", build_db.MAX_SYMBOLS + 1)
