"""Incremental database update: rebuild only what changed (the core of the nightly run).

The previous database's ``builds`` ledger records every vulnerability its builder
considered, with the hash of the inputs extraction reads (ADR 0001). Against a new snapshot:

* **carried:** the hash is unchanged, so the vulnerability keeps its records exactly as they
  were, LLM tiers and evidence included, and its ledger entry;
* **rebuilt** (hash changed) or **new** (not in the ledger): built again as fallback records,
  and listed for extraction if they have a record;
* **removed:** in the ledger but no longer in the snapshot (withdrawn, or merged into another
  alias group), so it is dropped.

Aliases and advisory facts (ADR 0025) are always recomputed from the new snapshot, so a carried
vulnerability picks up any new alias, severity or fixed version. A database without a ledger
cannot be updated; rebuild it with ``build-db``.

``changed`` says whether anything users can see differs: records, aliases or advisory facts.
"""

from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict

from patchsight.db import BuildEntry, Record, SymbolDatabase
from patchsight.pipeline.build_db import (
    NO_GITHUB_FIX,
    RETRIED,
    fallback_records,
    input_hash,
    statuses_to_rebuild,
    unfixed_outcome,
)
from patchsight.pipeline.callers import DistFetcher
from patchsight.pipeline.diffs.github import GitHubClient
from patchsight.pipeline.ingest.aliases import AliasGroup
from patchsight.pipeline.ingest.osv import Advisory
from patchsight.pipeline.pypi import PyPIClient


class UpdateReport(BaseModel):
    model_config = ConfigDict(frozen=True)

    previous_version: str
    db_version: str
    carried: int
    rebuilt: int
    new: int
    removed: int
    aliases_added: int
    aliases_removed: int
    status: dict[str, int]  # build statuses of the rebuilt and new vulnerabilities
    to_extract: tuple[str, ...]  # rebuilt or new vulnerabilities that have a record
    # Vulnerabilities with no GitHub fix candidate: ledgered and mapped, never built.
    without_fix: int = 0
    # Entries of the advisory facts added, removed or changed (ADR 0025).
    facts_changed: int = 0


def changed(report: "UpdateReport") -> bool:
    """Whether the update differs from the previous database in anything users see."""
    return bool(
        report.rebuilt or report.new or report.removed
        or report.aliases_added or report.aliases_removed or report.facts_changed
    )  # fmt: skip


class NoLedgerError(RuntimeError):
    """The previous database has no builds ledger, so changes cannot be detected."""


def update(
    previous: SymbolDatabase,
    groups: Sequence[AliasGroup],
    by_id: dict[str, Advisory],
    github: GitHubClient,
    pypi: PyPIClient,
    db_version: str,
    now: datetime | None = None,
    progress: Callable[[int, int], None] | None = None,
    unfixed: Sequence[AliasGroup] = (),
    rebuild: frozenset[str] = frozenset(),
    fetcher: DistFetcher | None = None,
) -> tuple[list[Record], dict[str, str], list[BuildEntry], UpdateReport]:
    """``rebuild``: ledger statuses to build again although their inputs are unchanged, after
    the builder learned to handle them (a one-off; the nightly never passes it). A build that
    failed is always tried again, and counts as carried if it fails the same way."""
    ledger = previous.build_ledger()
    if not ledger:
        raise NoLedgerError("the previous database has no builds ledger; run build-db instead")
    revision = int(previous.meta.get("builder_revision", "1"))
    rebuild = rebuild | statuses_to_rebuild(revision) | RETRIED
    now = now or datetime.now(UTC)
    records: list[Record] = []
    aliases: dict[str, str] = {}
    builds: list[BuildEntry] = []
    statuses: Counter[str] = Counter()
    counts: Counter[str] = Counter()
    to_extract: list[str] = []
    ordered = sorted(groups, key=lambda g: g.key)
    changed = {
        g.key
        for g in ordered
        if (entry := ledger.get(g.key)) is None
        or entry.input_hash != input_hash(g, by_id)
        or entry.status in rebuild
    }
    done = 0
    for group in ordered:
        entry = ledger.get(group.key)
        if entry is not None and group.key not in changed:
            kept = previous.records_for(group.key)
            builds.append(entry)
            counts["carried"] += 1
        else:
            kept, outcome = fallback_records(group, by_id, github, pypi, now, fetcher)
            builds.append(
                BuildEntry(
                    vulnerability=group.key, input_hash=outcome.input_hash, status=outcome.status
                )
            )
            same = entry == builds[-1] and outcome.status in RETRIED
            counts["new" if entry is None else "carried" if same else "rebuilt"] += 1
            statuses[outcome.status] += 1
            if kept:
                to_extract.append(group.key)
            done += 1
            if progress is not None:
                progress(done, len(changed))
        records.extend(kept)
        aliases.update(dict.fromkeys(group.identifiers, group.key))
    for group in sorted(unfixed, key=lambda g: g.key):
        # Never built, so nothing to carry: only the ledger entry and the IDs.
        outcome = unfixed_outcome(group, by_id)
        builds.append(
            BuildEntry(vulnerability=group.key, input_hash=outcome.input_hash, status=NO_GITHUB_FIX)
        )
        aliases.update(dict.fromkeys(group.identifiers, group.key))
    current = {g.key for g in ordered} | {g.key for g in unfixed}
    before = previous.alias_map()
    report = UpdateReport(
        previous_version=previous.meta.get("db_version", "?"),
        db_version=db_version,
        carried=counts["carried"],
        rebuilt=counts["rebuilt"],
        new=counts["new"],
        removed=sum(1 for key in ledger if key not in current),
        aliases_added=sum(1 for i, v in aliases.items() if before.get(i) != v),
        aliases_removed=sum(1 for i in before if i not in aliases),
        status=dict(sorted(statuses.items())),
        to_extract=tuple(to_extract),
        without_fix=len(unfixed),
    )
    return records, aliases, builds, report


class NightlyTargets(BaseModel):
    """What a nightly extracts (ADR 0013), for its reports and the operations dashboard."""

    model_config = ConfigDict(frozen=True)

    fresh: int  # the night's rebuilt or new vulnerabilities with a record
    backlog: int  # others still waiting for model picks
    targets: tuple[str, ...]


def extraction_targets(
    report: UpdateReport, limit: int, backlog: Sequence[str] = ()
) -> NightlyTargets:
    """The night's extraction targets (ADR 0013), at most ``limit``: first the rebuilt or new
    vulnerabilities that have a record, in a stable order, then the ``backlog`` in its own
    order. Whatever is left over keeps the fallback, and a later night's backlog has it."""
    fresh = sorted(set(report.to_extract))
    waiting = [v for v in dict.fromkeys(backlog) if v not in set(fresh)]
    return NightlyTargets(
        fresh=len(fresh), backlog=len(waiting), targets=tuple((fresh + waiting)[: max(0, limit)])
    )
