"""Entry points checked against an affected release's own names (rule 5; #193, E18)."""

import hashlib
import io
import zipfile
from pathlib import Path
from typing import Any

import pytest

from conftest import AdvisoryFactory
from patchsight.pipeline import release_names as rn
from patchsight.pipeline.callers import DistFetcher, DownloadError
from patchsight.pipeline.diffs.commits import CommitMapping, MappedFile
from patchsight.pipeline.diffs.mapping import ChangedDefinition, FileMapping
from patchsight.pipeline.http import NotFoundError

INIT = b"def load(stream):\n    pass\n\ndef full_load(stream):\n    pass\n\nunsafe_load = load\n"
SOURCES = {
    "yaml/__init__.py": INIT,
    "yaml/loader.py": b"class FullLoader:\n    def get(self):\n        pass\n",
}


def test_a_module_offers_its_definitions_and_module_level_names() -> None:
    release = rn.ReleaseSource("pyyaml", "5.3", "PyYAML-5.3.whl", SOURCES)
    assert release.names("yaml") == {"load", "full_load", "unsafe_load"}
    assert release.names("yaml.loader") == {"FullLoader", "FullLoader.get"}
    # The package is there but the module is not: it did not exist at that version.
    assert release.names("yaml.cyaml") == frozenset()
    # Neither: the release's layout could not be matched, so the caller keeps both sides.
    assert release.names("ruamel") is None


def test_conditional_definitions_and_renamed_imports_count() -> None:
    # yt-dlp 2024.3.10: compat_shlex_quote is a def on Windows and a renamed import elsewhere.
    source = (
        b"import os\nfrom shlex import split\n"
        b"if os.name == 'nt':\n    def compat_shlex_quote(s):\n        return s\n"
        b"else:\n    from shlex import quote as compat_shlex_quote  # noqa: F401\n"
        b"try:\n    import fast as speedy\nexcept ImportError:\n    speedy = None\n"
        b"with open(__file__):\n    def opened(): pass\n"
        b"class C:\n    if True:\n        def m(self): pass\n"
    )
    names = rn.module_names(source)
    assert {"compat_shlex_quote", "speedy", "opened", "C", "C.m"} <= names
    assert not {"os", "split", "quote", "fast"} & names  # plain imports are not entry points


def test_python_2_source_keeps_the_mapping_names() -> None:
    assert rn.module_names(b"def f():\n    print 'x'\n") == {"f"}


def test_an_sdist_layout_is_matched_by_module() -> None:
    release = rn.ReleaseSource("pyyaml", "5.3", "PyYAML-5.3.tar.gz", {"lib/yaml/__init__.py": INIT})
    assert release.names("yaml") == {"load", "full_load", "unsafe_load"}


def _file(
    path: str, known: tuple[str, ...], before: tuple[str, ...], previous: str | None = None
) -> MappedFile:
    mapping = FileMapping(path=path, changed=(), module_level_hunks=(), parse_errors=False,
                          known_names=known, vulnerable_names=before)  # fmt: skip
    return MappedFile(mapping=mapping, status="renamed" if previous else "modified",
                      previous_path=previous, diff_source="github_patch", hunks=())  # fmt: skip


def test_each_setting_names_a_changed_file() -> None:
    # The fix commit adds full_load to a module whose vulnerable releases already had it
    # (CVE-2020-1747), and a new helper no release has.
    file = _file("lib/yaml/__init__.py", ("full_load", "load", "new_check"), ("load",))
    release = rn.ReleaseNames([rn.ReleaseSource("pyyaml", "5.3", "w", SOURCES)], {})
    assert rn.file_entry_names(file, "both_sides", release) == (
        ("full_load", "load", "new_check"), "lib/yaml/__init__.py",
    )  # fmt: skip
    assert rn.file_entry_names(file, "before_fix", release) == (("load",), "lib/yaml/__init__.py")
    assert rn.file_entry_names(file, "affected_release", release) == (
        ("full_load", "load", "unsafe_load"), "lib/yaml/__init__.py",
    )  # fmt: skip


def test_a_name_before_the_fix_or_a_method_of_a_release_class_is_kept() -> None:
    # The newest affected release is on another line: it lost old_helper (renamed later),
    # which the fix's parent still has. FullLoader.reject is a method the fix adds to a class
    # the release defines (an override). brand_new is in neither, so only it is dropped.
    file = _file(
        "lib/yaml/loader.py", ("FullLoader.reject", "brand_new", "old_helper"), ("old_helper",)
    )
    release = rn.ReleaseNames([rn.ReleaseSource("pyyaml", "6.0", "w", SOURCES)], {})
    names, _ = rn.file_entry_names(file, "affected_release", release)
    assert names == ("FullLoader", "FullLoader.get", "FullLoader.reject", "old_helper")


def test_a_renamed_class_in_the_release_does_not_compete_on_a_dotted_boundary() -> None:
    # SQLAlchemy: the fix's parent has _SelectBase.limit, the newest affected release
    # (another line) _SelectBaseMixin.limit. A bare "limit" must still match one definition.
    source = b"class _SelectBaseMixin:\n    def limit(self): pass\n\ndef select(): pass\n"
    release = rn.ReleaseNames(
        [rn.ReleaseSource("sqlalchemy", "0.6.9", "s", {"sqlalchemy/sql/expression.py": source})], {}
    )
    file = _file("lib/sqlalchemy/sql/expression.py", ("_SelectBase.limit",), ("_SelectBase.limit",))
    names, _ = rn.file_entry_names(file, "affected_release", release)
    assert names == ("_SelectBase.limit", "_SelectBaseMixin", "select")


def test_no_readable_release_keeps_both_sides() -> None:
    file = _file("lib/yaml/__init__.py", ("full_load", "new_check"), ())
    nothing = rn.ReleaseNames([], {"pyyaml": "no affected release with files"})
    assert rn.file_entry_names(file, "affected_release", nothing)[0] == ("full_load", "new_check")
    assert rn.file_entry_names(file, "affected_release", None)[0] == ("full_load", "new_check")
    go = _file("pkg/parse.go", ("Parse",), ())
    release = rn.ReleaseNames([rn.ReleaseSource("pyyaml", "5.3", "w", SOURCES)], {})
    assert rn.file_entry_names(go, "affected_release", release)[0] == ("Parse",)


def test_a_renamed_file_is_looked_up_and_named_by_its_old_path() -> None:
    file = _file("lib/yaml/new_home.py", ("FullLoader",), (), previous="lib/yaml/loader.py")
    release = rn.ReleaseNames([rn.ReleaseSource("pyyaml", "5.3", "w", SOURCES)], {})
    assert rn.file_entry_names(file, "affected_release", release) == (
        ("FullLoader", "FullLoader.get"), "lib/yaml/loader.py",
    )  # fmt: skip


class _PyPI:
    def __init__(self, data: dict[str, Any] | None) -> None:
        self.http = self
        self._data = data

    def get_json(self, path: str) -> dict[str, Any]:
        if self._data is None:
            raise NotFoundError(path)
        return self._data


def _wheel() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as wheel:
        for name, data in SOURCES.items():
            wheel.writestr(name, data)
    return buffer.getvalue()


def test_the_newest_affected_release_is_read_from_the_cache(
    tmp_path: Path, make_advisory: AdvisoryFactory
) -> None:
    data = _wheel()
    digest = hashlib.sha256(data).hexdigest()
    cached = tmp_path / digest[:2] / f"{digest}.dist"
    cached.parent.mkdir(parents=True)
    cached.write_bytes(data)
    file = {
        "filename": "PyYAML-5.3-py3-none-any.whl",
        "url": "https://files.pythonhosted.org/x.whl",
        "size": len(data),
        "digests": {"sha256": digest},
        "packagetype": "bdist_wheel",
    }
    advisory = make_advisory(affected=[{
        "package": {"ecosystem": "PyPI", "name": "PyYAML"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "5.1"}, {"fixed": "5.3.1"}]}],
    }])  # fmt: skip
    releases = {"releases": {"5.0": [dict(file, url="https://files.pythonhosted.org/y.whl",
                                          digests={"sha256": "0" * 64})],
                             "5.3": [file], "5.3.1": [file]}}  # fmt: skip
    fetcher = DistFetcher(tmp_path, offline=True)
    found = rn.affected_release([advisory], "pyyaml", _PyPI(releases), fetcher)  # type: ignore[arg-type]
    assert isinstance(found, rn.ReleaseSource)
    assert (found.version, found.names("yaml")) == ("5.3", {"load", "full_load", "unsafe_load"})
    assert rn.affected_release([advisory], "pyyaml", _PyPI(None), fetcher) == "not on PyPI"  # type: ignore[arg-type]
    gone = {"releases": {"5.3.1": [file]}}
    assert rn.affected_release([advisory], "pyyaml", _PyPI(gone), fetcher) == (  # type: ignore[arg-type]
        "no affected release with files"
    )
    uncached = {"releases": {"5.2": [dict(file, digests={"sha256": "1" * 64})]}}
    assert rn.affected_release([advisory], "pyyaml", _PyPI(uncached), fetcher) == (  # type: ignore[arg-type]
        "not in the offline cache"
    )
    fetcher.close()


@pytest.mark.parametrize("found", [None, frozenset({"load"})])
def test_names_across_packages_are_their_union(found: frozenset[str] | None) -> None:
    class Source:
        def names(self, module: str) -> frozenset[str] | None:
            return found

    yaml = rn.ReleaseSource("pyyaml", "5.3", "w", SOURCES)
    both = rn.ReleaseNames([yaml, Source()], {})  # type: ignore[list-item]
    assert both.names("yaml") == {"load", "full_load", "unsafe_load"}
    assert rn.ReleaseNames([Source()], {}).names("yaml") == found  # type: ignore[list-item]


def test_a_release_that_cannot_be_downloaded_is_a_status_not_a_crash(
    make_advisory: AdvisoryFactory,
) -> None:
    class Failing:
        def fetch(self, file: object) -> bytes:
            raise DownloadError("HTTP 503")

    file = {"filename": "PyYAML-5.3-py3-none-any.whl", "size": 1, "packagetype": "bdist_wheel",
            "url": "https://files.pythonhosted.org/x.whl",
            "digests": {"sha256": "0" * 64}}  # fmt: skip
    advisory = make_advisory(affected=[{
        "package": {"ecosystem": "PyPI", "name": "PyYAML"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "5.1"}]}],
    }])  # fmt: skip
    pypi = _PyPI({"releases": {"5.3": [file]}})
    assert rn.affected_release([advisory], "pyyaml", pypi, Failing()) == "error: HTTP 503"  # type: ignore[arg-type]


def _commit(*changed: tuple[str, str, tuple[str, ...]]) -> CommitMapping:
    """A commit changing (path, name, sides) definitions."""
    files = tuple(
        MappedFile(
            mapping=FileMapping.model_validate({
                "path": path, "module_level_hunks": (), "parse_errors": False,
                "changed": [ChangedDefinition.model_validate(
                    {"path": path, "name": name, "kind": "function", "sides": sides, "hunks": (0,)}
                )],
            }),
            status="modified", previous_path=None, diff_source="github_patch",
        )
        for path, name, sides in changed
    )  # fmt: skip
    return CommitMapping(repo="r/r", sha="a" * 40, parent="p", files=files, skipped=(),
                         truncated=False)  # fmt: skip


def test_the_shipped_share_counts_what_existed_before_the_fix_in_the_same_module() -> None:
    release = rn.ReleaseNames([rn.ReleaseSource("pyyaml", "5.3", "w", SOURCES)], {})
    both, new = ("pre", "post"), ("post",)
    load, full = ("lib/yaml/__init__.py", "load", both), ("lib/yaml/__init__.py", "full_load", both)
    assert rn.shipped_share(_commit(load, full), release) == 1.0
    assert rn.shipped_share(_commit(load, ("lib/yaml/__init__.py", "gone", both)), release) == 0.5
    # The same name in another module is another function.
    assert rn.shipped_share(_commit(("server/api.py", "load", both)), release) == 0.0
    # A definition the fix adds was in no release; it neither helps nor hurts.
    assert rn.shipped_share(_commit(load, ("lib/yaml/__init__.py", "checked", new)), release) == 1.0
    assert rn.shipped_share(_commit(("lib/yaml/__init__.py", "load", new)), release) == 0.0
    assert rn.shipped_share(_commit(load), rn.ReleaseNames([], {"pyyaml": "not on PyPI"})) == 0.0
