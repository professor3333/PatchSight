"""The names an affected release defines, for checking entry points against (rule 5).

Rule 5 says an extra name the model returns must resolve in the package source *at the
vulnerable version*. The fix commit's parent is a poor stand-in for that version when the
linked commit is not the one the vulnerable releases lack: an older commit that added the
names, the import of a whole tree, or a commit that introduced the malicious code (the
owner's review of the before-fix shadow, E18). So the names are read from a release the
advisory affects: the newest one with files, chosen and downloaded as the callers step
does (ADR 0017), read in memory, never extracted.

A module's names are its definitions (classes, functions, methods, as the diff mapping
names them), including those inside module-level ``if``, ``try`` and ``with`` blocks, its
module-level assignments, and names it binds by renaming an import, so yt-dlp's
``from shlex import quote as compat_shlex_quote`` counts. A plain import does not:
``import os`` does not make ``os`` an entry point of the module.

A name is kept when it exists before the fix or in that release (``file_entry_names``).
Where no release can be read, or a changed file's module cannot be matched to the release's
layout, the caller keeps the names from both sides of the fix: fail towards noise.
"""

import ast
from collections.abc import Mapping, Sequence
from typing import Any

from patchsight.names import canonical_package_name, module_for_path
from patchsight.pipeline.callers import (
    DistFetcher,
    DownloadError,
    choose_file,
    python_sources,
    vulnerable_release,
)
from patchsight.pipeline.diffs.commits import CommitMapping, MappedFile
from patchsight.pipeline.diffs.mapping import assignments, definitions
from patchsight.pipeline.http import CacheMissError, HttpError, NotFoundError
from patchsight.pipeline.ingest.osv import Advisory, AffectedPackage
from patchsight.pipeline.pypi import PyPIClient

NOT_CACHED = "not in the offline cache"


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
        self._parsed[module] = frozenset(module_names(source))
        return self._parsed[module]


_BLOCKS = (ast.If, ast.Try, ast.With, ast.AsyncWith, ast.For, ast.While)


def _blocks(node: ast.stmt) -> list[list[ast.stmt]]:
    """The statement lists inside a compound statement: its body, ``else``, ``finally``
    and each ``except`` handler, whichever it has."""
    found = [getattr(node, field, None) or [] for field in ("body", "orelse", "finalbody")]
    found += [handler.body for handler in getattr(node, "handlers", None) or []]
    return found


def module_names(source: bytes) -> set[str]:
    """The names a module binds for callers, by the mapping's naming (``Class.method``):
    definitions, also inside module-level blocks, module-level assignments, and renamed
    imports. Source ``ast`` cannot parse (Python 2) keeps the mapping's definitions and
    assignments."""
    found = {d.name for d in definitions(source, "python")[0]}
    found |= {name for _, _, names in assignments(source) for name in names}
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return found

    def walk(body: Sequence[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found.add(prefix + node.name)
            elif isinstance(node, ast.ClassDef):
                found.add(prefix + node.name)
                walk(node.body, f"{prefix}{node.name}.")
            elif prefix:
                if isinstance(node, _BLOCKS):
                    for block in _blocks(node):
                        walk(block, prefix)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                found.update(a.asname for a in node.names if a.asname)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                found.update(n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name))
            elif isinstance(node, _BLOCKS):
                for block in _blocks(node):
                    walk(block, prefix)

    walk(tree.body, "")
    return found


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
        return NOT_CACHED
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
        return NOT_CACHED
    except (DownloadError, ValueError) as error:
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


def shipped_share(mapping: CommitMapping, release: ReleaseNames) -> float:
    """Of the definitions a commit changed that existed before it, the share some affected
    release defines in the same module: how far the commit changes the code the package
    ships, wherever its repository is. 0.0 when none existed before it."""
    total = shipped = 0
    for file in mapping.files:
        before = {d.name for d in file.mapping.changed if "pre" in d.sides}
        module = module_for_path(file.previous_path or file.mapping.path)
        total += len(before)
        shipped += len(before & ((release.names(module) if module else None) or frozenset()))
    return shipped / total if total else 0.0


def file_entry_names(
    file: MappedFile, side: str, release: ReleaseNames | None = None
) -> tuple[tuple[str, ...], str]:
    """The names an entry point may resolve to in one changed file, and the path that
    module-qualifies them, for ``validation.entry_point_definitions``.

    ``affected_release`` keeps a name that exists before the fix (``before_fix``) *or* in the
    newest affected release, where a method of a class the release defines also counts: it may
    override a name the class answered to through a base class or dynamic dispatch. So only a
    name neither has is dropped. The release alone is not enough: an advisory that covers
    several release lines has its newest affected release on another line, where code may be
    renamed or moved (Django's ``RegexURLResolver``). A file whose module no readable release
    could be matched to (a Go file, an unmatched layout) keeps both sides.

    ``before_fix`` and ``affected_release`` name a renamed file by its path before the fix,
    where the vulnerable version has it."""
    if side == "before_fix":
        return file.mapping.entry_point_names(True), file.previous_path or file.mapping.path
    if side == "affected_release" and release is not None:
        path = file.previous_path or file.mapping.path
        module = module_for_path(path)
        names = release.names(module) if module is not None else None
        if names is not None:
            before = set(file.mapping.entry_point_names(True))
            # A method only the release has competes on a dotted boundary with the fix's own
            # method of that name when its class was renamed between them (SQLAlchemy's
            # _SelectBaseMixin.limit and _SelectBase.limit), so it is left out.
            leaves = {n.rpartition(".")[2] for n in before if "." in n}
            extra = {n for n in names if "." not in n or n.rpartition(".")[2] not in leaves}
            kept = before | extra
            kept |= {n for n in file.mapping.known_names if n.rpartition(".")[0] in names}
            return tuple(sorted(kept)), path
    return file.mapping.known_names, file.mapping.path
