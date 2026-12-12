"""Manual overrides (design rule 10, ADR 0021): reviewed corrections of a record's symbol
data, one TOML file per vulnerability and package in ``overrides/``.

The ``overrides`` command reads the files, checks each against the database, and stores them
in the database's ``overrides`` table, where every reader applies them over the record
(``db.SymbolDatabase.effective_record``). The records themselves are never changed, so a file
that is edited or removed takes effect with the next release.

A file::

    vulnerability = "GHSA-8q59-q68h-6hv4"   # any of its IDs
    package = "PyYAML"                       # any spelling
    mode = "add"                             # add | replace
    symbols = ["yaml.constructor:FullConstructor.construct_python_object_apply"]
    entry_points = ["yaml.full_load"]
    reason = "full_load reaches the unsafe constructors the fix re-registers."
    reviewed_by = "Niroj33"
    reviewed_on = 2026-12-12
    issue = 123                              # optional: the report it answers
"""

import hashlib
import tomllib
from collections.abc import Iterable
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from patchsight.db import Override, SymbolDatabase
from patchsight.names import canonical_package_name
from patchsight.scan.explain import normalise_identifier

DIRECTORY = Path("overrides")


class OverrideFile(BaseModel):
    """One file as a person writes it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    vulnerability: str
    package: str
    mode: Literal["replace", "add"]
    symbols: tuple[str, ...] = ()
    entry_points: tuple[str, ...] = ()
    # Only for a replace that creates a record: the package's top-level import names, when
    # the database does not know them.
    import_roots: tuple[str, ...] = ()
    reason: str
    reviewed_by: str
    reviewed_on: date
    issue: int | None = None


def files(directory: Path) -> list[Path]:
    """The override files, in name order (``README.md`` and anything else is ignored)."""
    return sorted(directory.glob("*.toml")) if directory.is_dir() else []


def digests(directory: Path) -> frozenset[str]:
    """The files' SHA-256s: what the stored table records, to tell whether files changed."""
    return frozenset(hashlib.sha256(p.read_bytes()).hexdigest() for p in files(directory))


def _well_formed(name: str, written: str) -> list[str]:
    module, colon, qualname = written.partition(":")
    if not colon or not module or not qualname or " " in written:
        return [f"{name}: symbol {written!r} is not written module:Qualified.name"]
    return []


def resolve(directory: Path, database: SymbolDatabase) -> tuple[list[Override], list[str]]:
    """Every file as a stored override, and every problem that stops one being stored."""
    overrides: list[Override] = []
    problems: list[str] = []
    names = database.import_names()
    seen: dict[tuple[str, str], str] = {}
    for path in files(directory):
        data = path.read_bytes()
        try:
            written = OverrideFile.model_validate(tomllib.loads(data.decode("utf-8")))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError, ValidationError) as error:
            problems.append(f"{path.name}: {error}".splitlines()[0])
            continue
        found: list[str] = []
        vulnerability = database.vulnerability_for(normalise_identifier(written.vulnerability))
        if vulnerability is None:
            problems.append(f"{path.name}: {written.vulnerability} is not in the database")
            continue
        package = canonical_package_name(written.package)
        key = (vulnerability, package)
        first = seen.setdefault(key, path.name)
        if first != path.name:
            found.append(f"{path.name}: {vulnerability}/{package} is also in {first}")
        record = database.record(vulnerability, package)
        if record is None and written.mode == "add":
            found.append(f"{path.name}: {vulnerability} has no record for {package} to add to")
        if not written.symbols and not written.entry_points:
            found.append(f"{path.name}: names no symbol and no entry point")
        if not written.reason.strip() or not written.reviewed_by.strip():
            found.append(f"{path.name}: says neither why nor who reviewed it")
        for symbol in written.symbols:
            found += _well_formed(path.name, symbol)
        if record is not None:
            roots = record.import_roots
        elif written.import_roots:
            roots = written.import_roots
        else:
            known = names.get(package)
            roots = known.names if known is not None and known.names else ()
        if not roots:
            found.append(f"{path.name}: the package's import names are unknown; give import_roots")
        named = [s.partition(":")[0] for s in written.symbols] + list(written.entry_points)
        outside = sorted({n for n in named if roots and n.split(".")[0] not in roots})
        if outside:
            found.append(
                f"{path.name}: {', '.join(outside)} not under the package's import names "
                f"({', '.join(roots)})"
            )
        problems += found
        if found:
            continue
        overrides.append(
            Override(
                vulnerability=vulnerability, package=package, mode=written.mode,
                symbols=written.symbols, entry_points=written.entry_points,
                import_roots=tuple(roots), reason=written.reason.strip(),
                reviewed_by=written.reviewed_by.strip(), reviewed_on=written.reviewed_on,
                issue=written.issue, file_sha256=hashlib.sha256(data).hexdigest(),
            )
        )  # fmt: skip
    return overrides, problems


def changed(directory: Path, stored: Iterable[Override]) -> bool:
    """Whether the files differ from the overrides a database stores."""
    return digests(directory) != frozenset(o.file_sha256 for o in stored)
