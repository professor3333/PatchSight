"""The symbol database: the one artefact that crosses from the offline pipeline to the scan.

A record maps one vulnerability (an alias group) and one package to the symbols that carry
the bug, with confidence, evidence and provenance. Every advisory ID and alias points at
its vulnerability, so the scanner can look up whatever ID OSV returns.

* ``high`` confidence: LLM extraction that passed validation and agreement checks.
* ``low`` confidence: the fallback (every changed function) or an unconfirmed extraction.
  Low-confidence symbols can make an alert ``CALLED`` but never ``IMPORTED_NOT_CALLED``.

Stdlib ``sqlite3`` only, so the scan path can read it without any pipeline dependency.

Compatibility: three tables were added within schema version 1. ``extraction`` holds the
second-opinion model and the reason for the tier; ``evidence`` holds each flagged symbol's
rationale and cited hunk locations; ``builds`` is the ledger of every vulnerability
considered, with its input hash, for incremental updates. Readers that predate them never
query them, so they keep working; this reader treats a database without them as having no
such data. Evidence holds commit SHAs, paths and line ranges only, never code (rule 13).

Manual overrides (design rule 10, ADR 0021) sit in their own ``overrides`` table, created only
in a database that has one, and are applied over a record wherever it is read
(``apply_override``, ``SymbolDatabase.effective_record``). The stored record stays as the
pipeline built it, so changing or removing an override takes effect with the next release.

What the advisories say about each vulnerability (title, severity, affected versions) sits in
an ``advisories`` table, created only in a database that stores them (ADR 0025). It covers
every vulnerability considered, with or without a record, and no verdict reads it.
"""

import hashlib
import json
import sqlite3
from collections.abc import Iterable, Mapping
from datetime import UTC, date, datetime, time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from patchsight.facts import AdvisoryFacts, Span

SCHEMA_VERSION = 1

Confidence = Literal["high", "low"]
Source = Literal["llm", "fallback", "override"]

_SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE aliases (identifier TEXT PRIMARY KEY, vulnerability TEXT NOT NULL);
CREATE TABLE records (
    vulnerability TEXT NOT NULL,
    package TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK (confidence IN ('high', 'low')),
    source TEXT NOT NULL CHECK (source IN ('llm', 'fallback', 'override')),
    import_roots TEXT NOT NULL,
    entry_points TEXT NOT NULL,
    fix_commits TEXT NOT NULL,
    model TEXT,
    prompt_version TEXT,
    input_hash TEXT NOT NULL,
    advisory_modified TEXT NOT NULL,
    truncated INTEGER NOT NULL,
    extracted_at TEXT NOT NULL,
    PRIMARY KEY (vulnerability, package)
);
CREATE TABLE symbols (
    vulnerability TEXT NOT NULL,
    package TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    module TEXT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    FOREIGN KEY (vulnerability, package) REFERENCES records (vulnerability, package)
);
CREATE INDEX symbols_by_record ON symbols (vulnerability, package);
CREATE TABLE extraction (
    vulnerability TEXT NOT NULL,
    package TEXT NOT NULL,
    second_opinion_model TEXT,
    tier_reason TEXT,
    PRIMARY KEY (vulnerability, package)
);
CREATE TABLE builds (
    vulnerability TEXT PRIMARY KEY,
    input_hash TEXT NOT NULL,
    status TEXT NOT NULL
);
CREATE TABLE evidence (
    vulnerability TEXT NOT NULL,
    package TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    rationale TEXT NOT NULL,
    hunks TEXT NOT NULL,
    PRIMARY KEY (vulnerability, package, qualified_name)
);
CREATE TABLE import_names (
    package TEXT PRIMARY KEY,
    names TEXT NOT NULL,
    source TEXT NOT NULL
);
"""


# Created only in a database that stores callers (``pipeline.callers``), so databases built
# without them keep exactly the tables they had.
_CALLERS_SCHEMA = """
CREATE TABLE callers_source (
    vulnerability TEXT NOT NULL,
    package TEXT NOT NULL,
    symbols_digest TEXT NOT NULL,
    version TEXT,
    filename TEXT,
    sha256 TEXT,
    status TEXT NOT NULL,
    seeds INTEGER NOT NULL,
    seeds_found INTEGER NOT NULL,
    graph_revision INTEGER NOT NULL,
    PRIMARY KEY (vulnerability, package)
);
CREATE TABLE callers (
    vulnerability TEXT NOT NULL,
    package TEXT NOT NULL,
    caller TEXT NOT NULL,
    toward TEXT NOT NULL,
    PRIMARY KEY (vulnerability, package, caller)
);
CREATE TABLE callers_names (
    vulnerability TEXT NOT NULL,
    package TEXT NOT NULL,
    name TEXT NOT NULL,
    target TEXT NOT NULL,
    PRIMARY KEY (vulnerability, package, name, target)
);
CREATE TABLE callers_collisions (
    vulnerability TEXT NOT NULL,
    package TEXT NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY (vulnerability, package, name)
);
"""


# Created only in a database that has overrides (ADR 0021).
_OVERRIDES_SCHEMA = """
CREATE TABLE overrides (
    vulnerability TEXT NOT NULL,
    package TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('replace', 'add')),
    symbols TEXT NOT NULL,
    entry_points TEXT NOT NULL,
    import_roots TEXT NOT NULL,
    reason TEXT NOT NULL,
    reviewed_by TEXT NOT NULL,
    reviewed_on TEXT NOT NULL,
    issue INTEGER,
    file_sha256 TEXT NOT NULL,
    PRIMARY KEY (vulnerability, package)
);
"""


# Created only in a database that stores advisory facts (ADR 0025).
_ADVISORIES_SCHEMA = """
CREATE TABLE advisories (
    vulnerability TEXT NOT NULL,
    package TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT,
    spans TEXT NOT NULL,
    versions TEXT NOT NULL,
    PRIMARY KEY (vulnerability, package)
);
CREATE INDEX advisories_by_package ON advisories (package);
"""


class DatabaseError(RuntimeError):
    """The database is missing, of an unsupported schema version, or malformed."""


class FixCommitRef(BaseModel):
    model_config = ConfigDict(frozen=True)

    repo: str
    sha: str


class BuildEntry(BaseModel):
    """One vulnerability the builder considered, with or without a record: the ledger an
    incremental update compares against (ADR 0001: re-extract only when inputs change)."""

    model_config = ConfigDict(frozen=True)

    vulnerability: str
    input_hash: str
    status: str


class HunkLocation(BaseModel):
    """Where a cited diff hunk sits: the fix commit, the file and both line ranges."""

    model_config = ConfigDict(frozen=True)

    commit: str
    path: str
    old_start: int
    old_count: int
    new_start: int
    new_count: int


class ImportNames(BaseModel):
    """A distribution's top-level import names, read from its wheels' file lists, and the
    wheels read. Empty ``names`` means none could be read; ``source`` says why."""

    model_config = ConfigDict(frozen=True)

    package: str
    names: tuple[str, ...]
    source: str


class Callers(BaseModel):
    """The package's own definitions that reach a record's symbols, from the source of a
    release the record affects (``pipeline.callgraph``).

    Each caller maps to the next definition on one path towards a symbol, so a path can be
    shown as evidence; a path ends at a record symbol. ``symbols_digest`` names the record
    symbols and entry points they were computed for: once those change, they are stale.
    ``graph_revision`` is the call graph's (``callgraph.REVISION``): callers from another
    revision are computed again, never reused. ``status`` is ``ok``, or why there are none
    (no affected release with files, too large, ...)."""

    model_config = ConfigDict(frozen=True)

    vulnerability: str
    package: str
    symbols_digest: str
    version: str | None
    filename: str | None
    sha256: str | None
    status: str
    seeds: int  # record symbols
    seeds_found: int  # of them, defined in the release read
    graph_revision: int
    callers: tuple[tuple[str, str], ...] = ()  # (caller, next definition), sorted
    # (a name the package binds, the caller, symbol or class holding one it names), sorted:
    # re-exports and module-level aliases, such as ("requests.get", "requests.api.get").
    names: tuple[tuple[str, str], ...] = ()
    # The package's definitions that share the package and final name with a record's
    # entry point but are other definitions (ADR 0018), sorted: PIL.Image.open for the
    # entry point PIL.GdImageFile.open.
    collisions: tuple[str, ...] = ()


class SymbolEvidence(BaseModel):
    """Why the model flagged a symbol: a one-sentence rationale and the hunks it cited."""

    model_config = ConfigDict(frozen=True)

    qualified_name: str
    rationale: str
    hunks: tuple[HunkLocation, ...]


class Symbol(BaseModel):
    """A vulnerable definition. ``qualified_name`` is ``module.qualname`` when the module
    is known, otherwise just the qualname."""

    model_config = ConfigDict(frozen=True)

    qualified_name: str
    module: str | None
    name: str
    kind: str
    path: str


class Record(BaseModel):
    model_config = ConfigDict(frozen=True)

    vulnerability: str
    package: str
    confidence: Confidence
    source: Source
    import_roots: tuple[str, ...]
    entry_points: tuple[str, ...]
    symbols: tuple[Symbol, ...]
    fix_commits: tuple[FixCommitRef, ...]
    model: str | None
    prompt_version: str | None
    input_hash: str
    advisory_modified: datetime
    truncated: bool
    extracted_at: datetime
    # LLM records only: the second model's ID (ADR 0005) and why the tier was chosen.
    second_opinion_model: str | None = None
    tier_reason: str | None = None
    # The symbols the model judged vulnerable (all of a high record's symbols; in a low
    # record, the model's picks among every changed definition).
    evidence: tuple[SymbolEvidence, ...] = ()


class Override(BaseModel):
    """A person's correction of one record's symbol data (design rule 10, ADR 0021), from a
    file in ``overrides/`` that was reviewed in a pull request.

    * ``replace`` gives the complete symbol data: the record's symbols and entry points
      become exactly these, and a vulnerability without a record gets one.
    * ``add`` adds symbols and entry points to an existing record, so it can only raise an
      alert.

    Either way the result is low confidence: an override never makes a record high
    (ADR 0008), so it can mark an alert CALLED but never IMPORTED, NOT CALLED."""

    model_config = ConfigDict(frozen=True)

    vulnerability: str  # the database's key for the vulnerability
    package: str  # PEP 503
    mode: Literal["replace", "add"]
    symbols: tuple[str, ...]  # module:Qualified.name, as the gold set and fixtures write them
    entry_points: tuple[str, ...]
    import_roots: tuple[str, ...]  # used when the override creates the record
    reason: str
    reviewed_by: str
    reviewed_on: date
    issue: int | None = None  # the report it answers, if any
    file_sha256: str  # the override file it was read from

    @property
    def note(self) -> str:
        """The tier reason an overridden record carries."""
        issue = f", #{self.issue}" if self.issue is not None else ""
        return (
            f"override ({self.mode}): {self.reason} (reviewed by {self.reviewed_by} on "
            f"{self.reviewed_on.isoformat()}{issue})"
        )


def override_symbol(written: str) -> Symbol:
    """A symbol written ``module:Qualified.name``. Its path in the package is not recorded."""
    module, _, name = written.partition(":")
    return Symbol(qualified_name=f"{module}.{name}", module=module, name=name, kind="override",
                  path="")  # fmt: skip


def apply_override(record: Record | None, override: Override) -> Record:
    """The record as the scanner and ``explain`` see it once ``override`` is applied."""
    named = [override_symbol(s) for s in override.symbols]
    if record is None:
        if override.mode != "replace":
            raise ValueError(f"{override.vulnerability}/{override.package}: no record to add to")
        at = datetime.combine(override.reviewed_on, time(), tzinfo=UTC)
        return Record(
            vulnerability=override.vulnerability, package=override.package, confidence="low",
            source="override", import_roots=override.import_roots,
            entry_points=tuple(dict.fromkeys(override.entry_points)),
            symbols=tuple(sorted(named, key=lambda s: s.qualified_name)), fix_commits=(),
            model=None, prompt_version=None, input_hash=f"override:{override.file_sha256}",
            advisory_modified=at, truncated=False, extracted_at=at, tier_reason=override.note,
        )  # fmt: skip
    known = {s.qualified_name: s for s in record.symbols}
    if override.mode == "replace":
        # Names the record already holds keep their path and kind; the model's evidence is
        # kept only for them, and nothing claims the model chose the set.
        symbols = [known.get(s.qualified_name, s) for s in named]
        entry_points = tuple(dict.fromkeys(override.entry_points))
        update: dict[str, Any] = {
            "model": None,
            "prompt_version": None,
            "second_opinion_model": None,
            "tier_reason": override.note,
        }
    else:
        symbols = [*record.symbols, *(s for s in named if s.qualified_name not in known)]
        entry_points = tuple(dict.fromkeys([*record.entry_points, *override.entry_points]))
        before = f"; {record.tier_reason}" if record.tier_reason else ""
        update = {"tier_reason": override.note + before}
    kept = {s.qualified_name for s in symbols}
    return record.model_copy(
        update={
            **update,
            "confidence": "low",
            "source": "override",
            "symbols": tuple(sorted(symbols, key=lambda s: s.qualified_name)),
            "entry_points": entry_points,
            "evidence": tuple(e for e in record.evidence if e.qualified_name in kept),
        }
    )


def effective(
    records: Iterable[Record], overrides: Mapping[tuple[str, str], Override]
) -> list[Record]:
    """Records as a scan uses them, ordered by vulnerability and package: each with its
    override applied, plus the records ``replace`` overrides create. An ``add`` override
    without a record changes nothing."""
    stored = {(r.vulnerability, r.package): r for r in records}
    seen = []
    for key in sorted(set(stored) | set(overrides)):
        record, override = stored.get(key), overrides.get(key)
        if override is not None and (record is not None or override.mode == "replace"):
            seen.append(apply_override(record, override))
        elif record is not None:
            seen.append(record)
    return seen


def symbols_digest(record: Record) -> str:
    """Names the record symbols and entry points stored callers were computed for
    (``Callers``): the closure follows the symbols, the collisions the entry points too.
    Shared by the pipeline, which stores it, and the scanner, which uses callers only while
    it holds."""
    symbols = "\n".join(sorted({s.qualified_name for s in record.symbols}))
    entry_points = "\n".join(sorted(set(record.entry_points)))
    return hashlib.sha256(f"{symbols}\n\n{entry_points}".encode()).hexdigest()


def write(
    path: Path,
    records: Iterable[Record],
    aliases: dict[str, str],
    meta: dict[str, str],
    builds: Iterable[BuildEntry] = (),
    import_names: Iterable[ImportNames] = (),
    callers: Iterable[Callers] = (),
    overrides: Iterable[Override] = (),
    advisories: Iterable[AdvisoryFacts] = (),
) -> int:
    """Write a fresh database file. Returns the number of records written."""
    if path.exists():
        path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    count = 0
    try:
        connection.executescript(_SCHEMA)
        connection.executemany(
            "INSERT INTO meta VALUES (?, ?)",
            sorted({**meta, "schema_version": str(SCHEMA_VERSION)}.items()),
        )
        connection.executemany("INSERT INTO aliases VALUES (?, ?)", sorted(aliases.items()))
        connection.executemany(
            "INSERT INTO builds VALUES (?, ?, ?)",
            sorted((b.vulnerability, b.input_hash, b.status) for b in builds),
        )
        connection.executemany(
            "INSERT INTO import_names VALUES (?, ?, ?)",
            sorted((n.package, json.dumps(list(n.names)), n.source) for n in import_names),
        )
        stored = sorted(callers, key=lambda c: (c.vulnerability, c.package))
        if stored:
            connection.executescript(_CALLERS_SCHEMA)
        for c in stored:
            connection.execute(
                "INSERT INTO callers_source VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (c.vulnerability, c.package, c.symbols_digest, c.version, c.filename,
                 c.sha256, c.status, c.seeds, c.seeds_found, c.graph_revision),
            )  # fmt: skip
            connection.executemany(
                "INSERT INTO callers VALUES (?, ?, ?, ?)",
                [(c.vulnerability, c.package, caller, toward) for caller, toward in c.callers],
            )
            connection.executemany(
                "INSERT INTO callers_names VALUES (?, ?, ?, ?)",
                [(c.vulnerability, c.package, name, target) for name, target in c.names],
            )
            connection.executemany(
                "INSERT INTO callers_collisions VALUES (?, ?, ?)",
                [(c.vulnerability, c.package, name) for name in c.collisions],
            )
        corrections = sorted(overrides, key=lambda o: (o.vulnerability, o.package))
        if corrections:
            connection.executescript(_OVERRIDES_SCHEMA)
            connection.executemany(
                "INSERT INTO overrides VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(o.vulnerability, o.package, o.mode, json.dumps(list(o.symbols)),
                  json.dumps(list(o.entry_points)), json.dumps(list(o.import_roots)), o.reason,
                  o.reviewed_by, o.reviewed_on.isoformat(), o.issue, o.file_sha256)
                 for o in corrections],
            )  # fmt: skip
        facts = sorted(advisories, key=lambda f: (f.vulnerability, f.package))
        if facts:
            connection.executescript(_ADVISORIES_SCHEMA)
            connection.executemany(
                "INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?)",
                [(f.vulnerability, f.package, f.title, f.severity,
                  json.dumps([[s.introduced, s.fixed, s.last_affected] for s in f.spans]),
                  json.dumps(list(f.versions))) for f in facts],
            )  # fmt: skip
        for record in records:
            count += 1
            connection.execute(
                "INSERT INTO records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.vulnerability,
                    record.package,
                    record.confidence,
                    record.source,
                    json.dumps(record.import_roots),
                    json.dumps(record.entry_points),
                    json.dumps([c.model_dump() for c in record.fix_commits]),
                    record.model,
                    record.prompt_version,
                    record.input_hash,
                    record.advisory_modified.isoformat(),
                    int(record.truncated),
                    record.extracted_at.isoformat(),
                ),
            )
            if record.second_opinion_model is not None or record.tier_reason is not None:
                connection.execute(
                    "INSERT INTO extraction VALUES (?, ?, ?, ?)",
                    (
                        record.vulnerability,
                        record.package,
                        record.second_opinion_model,
                        record.tier_reason,
                    ),
                )
            connection.executemany(
                "INSERT INTO evidence VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        record.vulnerability,
                        record.package,
                        e.qualified_name,
                        e.rationale,
                        json.dumps([h.model_dump() for h in e.hunks]),
                    )
                    for e in record.evidence
                ],
            )
            connection.executemany(
                "INSERT INTO symbols VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        record.vulnerability,
                        record.package,
                        s.qualified_name,
                        s.module,
                        s.name,
                        s.kind,
                        s.path,
                    )
                    for s in record.symbols
                ],
            )
        connection.commit()
    finally:
        connection.close()
    return count


class SymbolDatabase:
    """Read-only access for the scanner."""

    def __init__(self, path: Path) -> None:
        if not path.exists():
            raise DatabaseError(f"no symbol database at {path}")
        self._connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            self._check(path)
        except BaseException:
            # A refused file must not stay open: Windows cannot delete or replace an open file,
            # so ``db update`` could not remove a bad download.
            self._connection.close()
            raise

    def _check(self, path: Path) -> None:
        try:
            self.meta = dict(self._connection.execute("SELECT key, value FROM meta").fetchall())
        except sqlite3.DatabaseError as error:
            raise DatabaseError(f"{path} is not a PatchSight database: {error}") from None
        version = self.meta.get("schema_version")
        if version != str(SCHEMA_VERSION):
            raise DatabaseError(
                f"{path} has schema version {version}; this version of PatchSight reads "
                f"version {SCHEMA_VERSION}. Update PatchSight or download a matching database."
            )
        tables = {
            name
            for (name,) in self._connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        self._has_extraction = "extraction" in tables
        self._has_evidence = "evidence" in tables
        self._has_builds = "builds" in tables
        self._has_import_names = "import_names" in tables
        self._has_callers = {
            "callers", "callers_source", "callers_names", "callers_collisions"
        } <= tables  # fmt: skip
        self._has_overrides = "overrides" in tables
        self._has_advisories = "advisories" in tables

    def close(self) -> None:
        self._connection.close()

    def record_count(self) -> int:
        return int(self._connection.execute("SELECT COUNT(*) FROM records").fetchone()[0])

    def vulnerability_for(self, identifier: str) -> str | None:
        row = self._connection.execute(
            "SELECT vulnerability FROM aliases WHERE identifier = ?", (identifier,)
        ).fetchone()
        return str(row[0]) if row else None

    def all_records(self) -> list[Record]:
        """Every record, ordered by vulnerability and package."""
        return [r for v in self.vulnerabilities() for r in self.records_for(v)]

    def confidence_counts(self) -> dict[str, int]:
        """Records by confidence tier."""
        rows = self._connection.execute(
            "SELECT confidence, COUNT(*) FROM records GROUP BY confidence ORDER BY confidence"
        )
        return {str(r[0]): int(r[1]) for r in rows}

    def vulnerabilities(self) -> list[str]:
        """Every vulnerability that has at least one record."""
        rows = self._connection.execute(
            "SELECT DISTINCT vulnerability FROM records ORDER BY vulnerability"
        )
        return [str(r[0]) for r in rows]

    def alias_map(self) -> dict[str, str]:
        """Every advisory ID and alias, mapped to its vulnerability."""
        rows = self._connection.execute("SELECT identifier, vulnerability FROM aliases")
        return {str(r[0]): str(r[1]) for r in rows}

    def build_ledger(self) -> dict[str, BuildEntry]:
        """Every vulnerability the builder considered; empty for an older database."""
        if not self._has_builds:
            return {}
        rows = self._connection.execute("SELECT vulnerability, input_hash, status FROM builds")
        return {r[0]: BuildEntry(vulnerability=r[0], input_hash=r[1], status=r[2]) for r in rows}

    def import_names(self) -> dict[str, ImportNames]:
        """Import names read from wheels, by package; empty for an older database."""
        if not self._has_import_names:
            return {}
        rows = self._connection.execute("SELECT package, names, source FROM import_names")
        return {
            r[0]: ImportNames(package=r[0], names=tuple(json.loads(r[1])), source=r[2])
            for r in rows
        }

    _CALLERS_SOURCE = (
        "SELECT vulnerability, package, symbols_digest, version, filename, sha256, status, "
        "seeds, seeds_found, graph_revision FROM callers_source"
    )

    @staticmethod
    def _callers(
        row: tuple[Any, ...],
        edges: Iterable[tuple[str, str]],
        names: Iterable[tuple[str, str]],
        collisions: Iterable[str],
    ) -> Callers:
        return Callers(
            vulnerability=row[0], package=row[1], symbols_digest=row[2], version=row[3],
            filename=row[4], sha256=row[5], status=row[6], seeds=row[7], seeds_found=row[8],
            graph_revision=row[9], callers=tuple(edges), names=tuple(names),
            collisions=tuple(collisions),
        )  # fmt: skip

    def callers(self) -> dict[tuple[str, str], Callers]:
        """Every record's callers, by (vulnerability, package); empty for an older
        database."""
        if not self._has_callers:
            return {}
        edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
        for v, p, caller, toward in self._connection.execute(
            "SELECT vulnerability, package, caller, toward FROM callers ORDER BY 1, 2, 3"
        ):
            edges.setdefault((v, p), []).append((caller, toward))
        names: dict[tuple[str, str], list[tuple[str, str]]] = {}
        for v, p, name, target in self._connection.execute(
            "SELECT vulnerability, package, name, target FROM callers_names ORDER BY 1, 2, 3, 4"
        ):
            names.setdefault((v, p), []).append((name, target))
        collisions: dict[tuple[str, str], list[str]] = {}
        for v, p, name in self._connection.execute(
            "SELECT vulnerability, package, name FROM callers_collisions ORDER BY 1, 2, 3"
        ):
            collisions.setdefault((v, p), []).append(name)
        rows = self._connection.execute(self._CALLERS_SOURCE)
        return {
            (r[0], r[1]): self._callers(
                r, edges.get((r[0], r[1]), ()), names.get((r[0], r[1]), ()),
                collisions.get((r[0], r[1]), ()),
            )
            for r in rows
        }  # fmt: skip

    def callers_for(self, vulnerability: str, package: str) -> Callers | None:
        """One record's callers; none for an older database or a record not read."""
        if not self._has_callers:
            return None
        key = (vulnerability, package)
        row = self._connection.execute(
            f"{self._CALLERS_SOURCE} WHERE vulnerability = ? AND package = ?", key
        ).fetchone()
        if row is None:
            return None
        edges = self._connection.execute(
            "SELECT caller, toward FROM callers WHERE vulnerability = ? AND package = ? "
            "ORDER BY caller",
            key,
        ).fetchall()
        names = self._connection.execute(
            "SELECT name, target FROM callers_names WHERE vulnerability = ? AND package = ? "
            "ORDER BY name, target",
            key,
        ).fetchall()
        collisions = self._connection.execute(
            "SELECT name FROM callers_collisions WHERE vulnerability = ? AND package = ? "
            "ORDER BY name",
            key,
        ).fetchall()
        return self._callers(
            row,
            ((str(c), str(t)) for c, t in edges),
            ((str(n), str(t)) for n, t in names),
            (str(n) for (n,) in collisions),
        )

    _OVERRIDES = (
        "SELECT vulnerability, package, mode, symbols, entry_points, import_roots, reason, "
        "reviewed_by, reviewed_on, issue, file_sha256 FROM overrides"
    )

    @staticmethod
    def _override(row: tuple[Any, ...]) -> Override:
        return Override(
            vulnerability=row[0], package=row[1], mode=row[2], symbols=tuple(json.loads(row[3])),
            entry_points=tuple(json.loads(row[4])), import_roots=tuple(json.loads(row[5])),
            reason=row[6], reviewed_by=row[7], reviewed_on=date.fromisoformat(row[8]),
            issue=row[9], file_sha256=row[10],
        )  # fmt: skip

    def overrides(self) -> dict[tuple[str, str], Override]:
        """Every override, by (vulnerability, package); empty for a database without any."""
        if not self._has_overrides:
            return {}
        rows = self._connection.execute(f"{self._OVERRIDES} ORDER BY 1, 2")
        return {(r[0], r[1]): self._override(r) for r in rows}

    def override_for(self, vulnerability: str, package: str) -> Override | None:
        if not self._has_overrides:
            return None
        row = self._connection.execute(
            f"{self._OVERRIDES} WHERE vulnerability = ? AND package = ?", (vulnerability, package)
        ).fetchone()
        return self._override(row) if row else None

    _ADVISORIES = "SELECT vulnerability, package, title, severity, spans, versions FROM advisories"

    @staticmethod
    def _facts(row: tuple[Any, ...]) -> AdvisoryFacts:
        return AdvisoryFacts(
            vulnerability=row[0], package=row[1], title=row[2], severity=row[3],
            spans=tuple(Span(introduced=s[0], fixed=s[1], last_affected=s[2])
                        for s in json.loads(row[4])),
            versions=tuple(json.loads(row[5])),
        )  # fmt: skip

    def advisory_facts(self) -> dict[tuple[str, str], AdvisoryFacts]:
        """Every vulnerability's advisory facts, by (vulnerability, package); empty for an
        older database."""
        if not self._has_advisories:
            return {}
        rows = self._connection.execute(f"{self._ADVISORIES} ORDER BY 1, 2")
        return {(r[0], r[1]): self._facts(r) for r in rows}

    def facts_for_package(self, package: str) -> dict[str, AdvisoryFacts]:
        """The facts of every vulnerability known in one package, by vulnerability."""
        if not self._has_advisories:
            return {}
        rows = self._connection.execute(
            f"{self._ADVISORIES} WHERE package = ? ORDER BY vulnerability", (package,)
        )
        return {r[0]: self._facts(r) for r in rows}

    def facts_for(self, vulnerability: str) -> list[AdvisoryFacts]:
        """One vulnerability's facts, one entry per package it affects."""
        if not self._has_advisories:
            return []
        rows = self._connection.execute(
            f"{self._ADVISORIES} WHERE vulnerability = ? ORDER BY package", (vulnerability,)
        )
        return [self._facts(r) for r in rows]

    def effective_record(self, vulnerability: str, package: str) -> Record | None:
        """The record as a scan uses it: the stored record with its override applied, or the
        record an override creates. ``record`` gives the stored record alone, as the
        pipeline built it."""
        record = self.record(vulnerability, package)
        override = self.override_for(vulnerability, package)
        if override is None or (record is None and override.mode != "replace"):
            return record
        return apply_override(record, override)

    def effective_records_for(self, vulnerability: str) -> list[Record]:
        """The vulnerability's records as a scan uses them, one per package."""
        packages = {r.package for r in self.records_for(vulnerability)}
        packages |= {p for (v, p) in self.overrides() if v == vulnerability}
        found = (self.effective_record(vulnerability, p) for p in sorted(packages))
        return [r for r in found if r is not None]

    def effective_records(self) -> list[Record]:
        """Every record as a scan uses it, ordered by vulnerability and package."""
        return effective(self.all_records(), self.overrides())

    def build_status(self, vulnerability: str) -> str | None:
        """Why the builder made a vulnerability's records, or none: its ledger status."""
        if not self._has_builds:
            return None
        row = self._connection.execute(
            "SELECT status FROM builds WHERE vulnerability = ?", (vulnerability,)
        ).fetchone()
        return str(row[0]) if row else None

    def identifiers_for(self, vulnerability: str) -> list[str]:
        """Every advisory ID and alias that points at this vulnerability."""
        rows = self._connection.execute(
            "SELECT identifier FROM aliases WHERE vulnerability = ? ORDER BY identifier",
            (vulnerability,),
        ).fetchall()
        return [str(r[0]) for r in rows]

    def records_for(self, vulnerability: str) -> list[Record]:
        """The vulnerability's records, one per affected package."""
        packages = self._connection.execute(
            "SELECT package FROM records WHERE vulnerability = ? ORDER BY package",
            (vulnerability,),
        ).fetchall()
        found = (self.record(vulnerability, str(p[0])) for p in packages)
        return [r for r in found if r is not None]

    def record(self, vulnerability: str, package: str) -> Record | None:
        row = self._connection.execute(
            "SELECT * FROM records WHERE vulnerability = ? AND package = ?",
            (vulnerability, package),
        ).fetchone()
        if row is None:
            return None
        symbols = self._connection.execute(
            "SELECT qualified_name, module, name, kind, path FROM symbols "
            "WHERE vulnerability = ? AND package = ? ORDER BY qualified_name",
            (vulnerability, package),
        ).fetchall()
        provenance = (
            self._connection.execute(
                "SELECT second_opinion_model, tier_reason FROM extraction "
                "WHERE vulnerability = ? AND package = ?",
                (vulnerability, package),
            ).fetchone()
            if self._has_extraction
            else None
        )
        evidence = (
            self._connection.execute(
                "SELECT qualified_name, rationale, hunks FROM evidence "
                "WHERE vulnerability = ? AND package = ? ORDER BY qualified_name",
                (vulnerability, package),
            ).fetchall()
            if self._has_evidence
            else []
        )
        return Record(
            vulnerability=row[0],
            package=row[1],
            confidence=row[2],
            source=row[3],
            import_roots=tuple(json.loads(row[4])),
            entry_points=tuple(json.loads(row[5])),
            fix_commits=tuple(FixCommitRef(**c) for c in json.loads(row[6])),
            model=row[7],
            prompt_version=row[8],
            input_hash=row[9],
            advisory_modified=datetime.fromisoformat(row[10]),
            truncated=bool(row[11]),
            extracted_at=datetime.fromisoformat(row[12]),
            symbols=tuple(
                Symbol(qualified_name=s[0], module=s[1], name=s[2], kind=s[3], path=s[4])
                for s in symbols
            ),
            second_opinion_model=provenance[0] if provenance else None,
            tier_reason=provenance[1] if provenance else None,
            evidence=tuple(
                SymbolEvidence(
                    qualified_name=e[0],
                    rationale=e[1],
                    hunks=tuple(HunkLocation(**h) for h in json.loads(e[2])),
                )
                for e in evidence
            ),
        )
