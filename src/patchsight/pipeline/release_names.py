"""The names an affected release defines, for checking entry points against (rule 5).

Rule 5 says an extra name the model returns must resolve in the package source *at the
vulnerable version*. The fix commit's parent is a poor stand-in for that version when the
linked commit is not the one the vulnerable releases lack: an older commit that added the
names, the import of a whole tree, or a commit that introduced the malicious code (the
owner's review of the before-fix shadow, E18). So the names are read from a release the
advisory affects: the newest one with files, chosen and downloaded as the callers step
does (ADR 0017), read in memory, never extracted.

A module's names are its definitions (classes, functions, methods, as the diff mapping
names them) and its module-level assignments, so ``compat_shlex_quote = shlex.quote``
counts. Where no release can be read, or a changed file's module cannot be matched to the
release's layout, the caller keeps the names from both sides of the fix: fail towards noise.
"""

from collections.abc import Mapping, Sequence
from typing import Any

from patchsight.names import canonical_package_name, module_for_path
from patchsight.pipeline.callers import (
    DistFetcher,
    choose_file,
    python_sources,
    vulnerable_release,
)
from patchsight.pipeline.diffs.commits import MappedFile
from patchsight.pipeline.diffs.mapping import assignments, definitions
from patchsight.pipeline.http import CacheMissError, HttpError, NotFoundError
from patchsight.pipeline.ingest.osv import Advisory, AffectedPackage
from patchsight.pipeline.pypi import PyPIClient


class ReleaseSource:
    """One affected release's Python files by module, each parsed when first asked for."""

    def __init__(self, package: str, version: str, filename: str, sources: Mapping[str, bytes]):
        self.package, self.version, self.filename = package, version, filename
        self._by_module: dict[str, bytes] = {}
        for path in sorted(sources):
            module = module_for_path(path)
            if module is not None:
                self._by_module.setdefault(module, sources[path])
        self._roots = {m.split(".")[0] for m in self._by_module}
        self._parsed: dict[str, frozenset[str]] = {}

    def names(self, module: str) -> frozenset[str] | None:
        """The names ``module`` defines in this release. Empty when the release has the
        module's top-level package but not the module, which did not exist at that version;
        None when the release has neither, so its layout could not be matched."""
        if module in self._parsed:
            return self._parsed[module]
        source = self._by_module.get(module)
        if source is None:
            return frozenset() if module.split(".")[0] in self._roots else None
        found = {d.name for d in definitions(source, "python")[0]}
        found |= {name for _, _, names in assignments(source) for name in names}
        self._parsed[module] = frozenset(found)
        return self._parsed[module]


def packages_of(advisories: Sequence[Advisory], package: str) -> list[AffectedPackage]:
    wanted = canonical_package_name(package)
    return [p for a in advisories for p in a.packages if canonical_package_name(p.name) == wanted]


def affected_release(
    advisories: Sequence[Advisory], package: str, pypi: PyPIClient, fetcher: DistFetcher
) -> ReleaseSource | str:
    """The newest affected release's source, or why there is none."""
    try:
        data: dict[str, Any] = pypi.http.get_json(f"/pypi/{package}/json")
    except NotFoundError:
        return "not on PyPI"
    except CacheMissError:
        return "not in the offline cache"
    except HttpError as error:
        return f"error: {type(error).__name__}"
    chosen = vulnerable_release(packages_of(advisories, package), data.get("releases") or {})
    if chosen is None:
        return "no affected release with files"
    version, files = chosen
    file = choose_file(files)
    if file is None:
        return "no file under the size limit"
    try:
        content = fetcher.fetch(file)
    except CacheMissError:
        return "not in the offline cache"
    except ValueError as error:
        return f"error: {str(error)[:80]}"
    filename = str(file["filename"])
    return ReleaseSource(package, version, filename, python_sources(content, filename))


class ReleaseNames:
    """The affected releases of a vulnerability's packages, asked module by module."""

    def __init__(self, sources: Sequence[ReleaseSource], statuses: Mapping[str, str]):
        self.sources = tuple(sources)
        self.statuses = dict(statuses)  # package -> why it has no readable release

    def names(self, module: str) -> frozenset[str] | None:
        """The names some affected release defines in ``module``, or None when no readable
        release could be matched to it."""
        found = [n for s in self.sources if (n := s.names(module)) is not None]
        return frozenset().union(*found) if found else None


def release_names(
    advisories: Sequence[Advisory],
    packages: Sequence[str],
    pypi: PyPIClient,
    fetcher: DistFetcher,
) -> ReleaseNames:
    sources: list[ReleaseSource] = []
    statuses: dict[str, str] = {}
    for package in packages:
        found = affected_release(advisories, package, pypi, fetcher)
        if isinstance(found, str):
            statuses[package] = found
        else:
            sources.append(found)
    return ReleaseNames(sources, statuses)


def file_entry_names(
    file: MappedFile, side: str, release: ReleaseNames | None = None
) -> tuple[tuple[str, ...], str]:
    """The names an entry point may resolve to in one changed file, and the path that
    module-qualifies them, for ``validation.entry_point_definitions``.

    ``before_fix`` and ``affected_release`` name a renamed file by its path before the fix,
    where the vulnerable version has it. ``affected_release`` keeps both sides for a file whose
    module no readable release could be matched to (a Go file, an unmatched layout)."""
    if side == "before_fix":
        return file.mapping.entry_point_names(True), file.previous_path or file.mapping.path
    if side == "affected_release" and release is not None:
        path = file.previous_path or file.mapping.path
        module = module_for_path(path)
        names = release.names(module) if module is not None else None
        if names is not None:
            return tuple(sorted(names)), path
    return file.mapping.known_names, file.mapping.path
