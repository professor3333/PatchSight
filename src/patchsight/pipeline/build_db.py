"""Build the symbol database from normalised advisories.

This first builder writes *fallback* records: every function, method and class a fix
changed, at low confidence (proposal §6, step 5). LLM records replace them as extraction
runs. Low confidence is safe by construction: the scanner lets these symbols raise an alert
to CALLED, but never lower it to IMPORTED_NOT_CALLED.

Fix candidates are used only when they resolve on GitHub, sit on the package's declared
repository (when one is declared), and change Python source. Tag comparisons are not yet
resolved; the build report counts them. A fix that touches more than ``MAX_SYMBOLS``
definitions is reported as ``too_broad`` and gets no record.
"""

import hashlib
import json
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import BaseModel

from patchsight.db import BuildEntry, FixCommitRef, Record, Symbol
from patchsight.names import module_for_path
from patchsight.pipeline.callers import DistFetcher
from patchsight.pipeline.diffs.commits import CommitMapping, map_commit
from patchsight.pipeline.diffs.github import GitHubClient
from patchsight.pipeline.diffs.paths import classify_path
from patchsight.pipeline.fix_sample import package_repos
from patchsight.pipeline.http import CacheMissError, HttpError, NotFoundError, RateLimitError
from patchsight.pipeline.ingest.aliases import AliasGroup
from patchsight.pipeline.ingest.osv import Advisory
from patchsight.pipeline.pypi import PyPIClient
from patchsight.pipeline.release_names import NOT_CACHED, release_names, shipped_share

# Above this many changed definitions a fallback record carries no location signal.
# Set well beyond the 99th percentile (214 in the first full build).
MAX_SYMBOLS = 500
# A vulnerability whose advisories name no fix candidate on GitHub. It is never built, but
# it is ledgered and its IDs are mapped, so a scan shows one alert for it, not one per ID.
NO_GITHUB_FIX = "no_github_fix"
# A fix that changes only module-level code: its records list the definitions those
# changes name (for example registration calls), not a changed definition.
MODULE_LEVEL_REFERENCES = "module_level_references"
# Every linked commit that could be read is outside the package's declared repository, and no
# affected release ships the code they change: usually another project's fix (ADR 0026).
OTHER_REPOSITORY = "other_repository"
# The builder's revision, kept in each database's meta. When the builder learns to build a
# status it could not, the next update rebuilds the vulnerabilities with that status once,
# although their inputs are unchanged (ADR 0001 rebuilds only on input changes otherwise).
BUILDER_REVISION = 3
REBUILT_AT_REVISION: dict[int, frozenset[str]] = {
    2: frozenset({"module_level_only"}),  # records from the definitions a fix names
    3: frozenset({"no_python_fix"}),  # fixes outside the declared repository (ADR 0026)
}
# A failure that may pass, such as an HTTP error after every retry: each update tries again.
RETRIED = frozenset({"error"})

# A fix outside the package's declared repository counts when an affected release defines at
# least this share of the definitions it changes, in the same modules (ADR 0026).
SHIPPED_SHARE = 0.5


def statuses_to_rebuild(previous_revision: int) -> frozenset[str]:
    """Ledger statuses the builder handles better than at ``previous_revision``."""
    return frozenset().union(
        *(s for r, s in REBUILT_AT_REVISION.items() if previous_revision < r <= BUILDER_REVISION)
    )


class BuildOutcome(BaseModel):
    vulnerability: str
    status: str
    input_hash: str = ""
    records: int = 0
    symbols: int = 0
    commits: int = 0


class BuildReport(BaseModel):
    db_version: str
    groups: int
    records: int
    symbols: int
    status: dict[str, int]
    outcomes: tuple[BuildOutcome, ...]


def input_hash(group: AliasGroup, by_id: dict[str, Advisory]) -> str:
    """SHA-256 over only the fields that feed extraction (ADR 0001)."""
    payload = []
    for advisory_id in group.advisory_ids:
        a = by_id[advisory_id]
        payload.append(
            {
                "id": a.id,
                "packages": [p.model_dump(mode="json") for p in a.packages],
                "fix_candidates": sorted(
                    [c.kind, c.repo, c.commit, c.number, c.base, c.head] for c in a.fix_candidates
                ),
                "summary": a.summary,
                "details": a.details,
            }
        )
    canonical = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _python_source(path: str) -> bool:
    return classify_path(path) == "python"


def _fix_commits(
    group: AliasGroup, by_id: dict[str, Advisory], github: GitHubClient
) -> tuple[list[tuple[str, str]], int]:
    """(repo, sha) pairs to map, and how many linked pull requests could not be read. One
    that GitHub does not show says nothing about the other links."""
    found: dict[tuple[str, str], None] = {}
    unreadable = 0
    for advisory_id in group.advisory_ids:
        for c in by_id[advisory_id].fix_candidates:
            if c.kind == "github_commit" and c.repo and c.commit:
                found.setdefault((c.repo, c.commit), None)
            elif c.kind == "github_pull" and c.repo and c.number is not None:
                try:
                    pull = github.pull(c.repo, c.number)
                except (RateLimitError, CacheMissError):
                    raise
                except NotFoundError:
                    unreadable += 1
                    continue
                if pull.merged and pull.merge_commit_sha:
                    found.setdefault((pull.repo, pull.merge_commit_sha), None)
    return list(found), unreadable


@dataclass(frozen=True)
class FixMappings:
    """The mapped fix commits of one vulnerability that change Python definitions.

    ``status`` is ``mapped`` when at least one commit qualifies; otherwise it says why not.
    The fallback builder and LLM extraction both start here, so the model judges exactly
    the definitions a fallback record would list.
    """

    status: str
    packages: tuple[str, ...] = ()
    mappings: tuple[CommitMapping, ...] = ()
    commits: int = 0
    # A module_level_only fix: the commits whose module-level changes name definitions.
    # Only a fallback record uses them; extraction never sees them as candidates.
    referenced: tuple[CommitMapping, ...] = ()


def _shipped(
    outside: Sequence[CommitMapping],
    group: AliasGroup,
    by_id: dict[str, Advisory],
    packages: Sequence[str],
    pypi: PyPIClient,
    fetcher: DistFetcher,
) -> tuple[list[CommitMapping], bool]:
    """The commits outside the declared repository whose changed code an affected release of
    the package ships (ADR 0026), and whether reading a release failed."""
    release = release_names([by_id[i] for i in group.advisory_ids], packages, pypi, fetcher)
    accepted = [m for m in outside if shipped_share(m, release) >= SHIPPED_SHARE]
    if not accepted and NOT_CACHED in release.statuses.values():
        raise CacheMissError(f"{group.key}: an affected release is {NOT_CACHED}")
    return accepted, any(s.startswith("error") for s in release.statuses.values())


def fix_mappings(
    group: AliasGroup,
    by_id: dict[str, Advisory],
    github: GitHubClient,
    pypi: PyPIClient,
    fetcher: DistFetcher | None,
) -> FixMappings:
    """The vulnerability's fix, from the commits on the package's declared repository. When
    none of those touches Python, commits elsewhere count if an affected release ships the
    code they change (ADR 0026); without a ``fetcher`` no release can be read, so none does."""
    try:
        packages, repos = package_repos(group, by_id, github, pypi)
        commits, _ = _fix_commits(group, by_id, github)
    except (RateLimitError, CacheMissError):
        # Never let a missing offline response pass as "no fix": it must stay visible.
        raise
    except (HttpError, KeyError, ValueError):
        return FixMappings(status="error")

    used: list[CommitMapping] = []
    outside: list[CommitMapping] = []
    referencing: list[CommitMapping] = []
    module_level_only = False
    read = failed = own = False
    for repo, sha in commits:
        try:
            mapping = map_commit(github, repo, sha, include=_python_source)
        except (RateLimitError, CacheMissError):
            raise
        except NotFoundError:
            continue
        except (HttpError, KeyError, ValueError):
            failed = True
            continue
        read = True
        if repos and mapping.repo not in repos:
            if mapping.files:
                outside.append(mapping)
            continue
        own = True
        if not any(f.mapping.changed for f in mapping.files):
            # Python changed, but only at module level (for example registration calls):
            # the paper's "vulnerable function unchanged" case.
            module_level_only = module_level_only or any(
                f.mapping.module_level_hunks for f in mapping.files
            )
            if any(f.mapping.referenced for f in mapping.files):
                referencing.append(mapping)
            continue
        used.append(mapping)
    changing = [m for m in outside if any(f.mapping.changed for f in m.files)]
    if not used and not module_level_only and changing and fetcher is not None:
        used, unread = _shipped(changing, group, by_id, packages, pypi, fetcher)
        failed = failed or unread
    if not used:
        if module_level_only:
            return FixMappings(
                status="module_level_only", packages=tuple(packages), commits=len(commits),
                referenced=tuple(referencing),
            )  # fmt: skip
        if failed:
            status = "error"
        elif outside and not own:
            status = OTHER_REPOSITORY
        else:
            status = "no_python_fix" if read else "no_resolvable_commit"
        return FixMappings(status=status, commits=len(commits))
    return FixMappings(
        status="mapped", packages=tuple(packages), mappings=tuple(used), commits=len(commits)
    )


def symbol_for(path: str, name: str, kind: str) -> Symbol:
    """A database symbol for a definition, qualified by its importable module if any."""
    module = module_for_path(path)
    qualified = f"{module}.{name}" if module else name
    return Symbol(qualified_name=qualified, module=module, name=name, kind=kind, path=path)


def changed_symbols(
    mappings: Iterable[CommitMapping], referenced: bool = False
) -> dict[str, Symbol]:
    """Every changed definition, keyed by module-qualified name; with ``referenced``, the
    definitions that changed module-level lines name instead.

    Vulnerable code lives in the pre-fix version, so a definition that existed before the
    fix in a file the fix renamed keeps the old path, and the module users of the
    vulnerable release import."""
    symbols: dict[str, Symbol] = {}
    for mapping in mappings:
        for file in mapping.files:
            found = file.mapping.referenced if referenced else file.mapping.changed
            for definition in found:
                before = file.previous_path and "pre" in definition.sides
                path = file.previous_path if before and file.previous_path else file.mapping.path
                symbol = symbol_for(path, definition.name, definition.kind)
                symbols.setdefault(symbol.qualified_name, symbol)
    return symbols


def fallback_records(
    group: AliasGroup,
    by_id: dict[str, Advisory],
    github: GitHubClient,
    pypi: PyPIClient,
    now: datetime,
    fetcher: DistFetcher | None = None,
) -> tuple[list[Record], BuildOutcome]:
    digest = input_hash(group, by_id)
    fixes = fix_mappings(group, by_id, github, pypi, fetcher)
    from_references = fixes.status == "module_level_only" and bool(fixes.referenced)
    if fixes.status != "mapped" and not from_references:
        return [], BuildOutcome(
            vulnerability=group.key, status=fixes.status, commits=fixes.commits, input_hash=digest
        )
    mappings = fixes.referenced if from_references else fixes.mappings
    symbols = changed_symbols(mappings, referenced=from_references)
    used = [FixCommitRef(repo=m.repo, sha=m.sha) for m in mappings]
    packages = fixes.packages
    if len(symbols) > MAX_SYMBOLS:
        # A fix that touches thousands of functions (usually a refactor shipped with it)
        # says nothing about where the bug is. Publishing it would make almost any use of
        # the package CALLED; without a record the scanner says UNKNOWN, which is honest.
        return [], BuildOutcome(
            vulnerability=group.key, status="too_broad", symbols=len(symbols),
            commits=len(used), input_hash=digest,
        )  # fmt: skip
    roots = tuple(sorted({s.module.split(".")[0] for s in symbols.values() if s.module}))
    modified = max(by_id[i].modified for i in group.advisory_ids)
    records = [
        Record(
            vulnerability=group.key,
            package=package,
            confidence="low",
            source="fallback",
            import_roots=roots,
            entry_points=(),
            symbols=tuple(symbols[k] for k in sorted(symbols)),
            fix_commits=tuple(used),
            model=None,
            prompt_version=None,
            input_hash=digest,
            advisory_modified=modified,
            truncated=False,
            extracted_at=now,
        )
        for package in packages
    ]
    return records, BuildOutcome(
        vulnerability=group.key,
        # Records built from the definitions a module-level fix names say so in the ledger.
        status=MODULE_LEVEL_REFERENCES if from_references else "built",
        records=len(records),
        symbols=len(symbols),
        commits=len(used),
        input_hash=digest,
    )


def unfixed_outcome(group: AliasGroup, by_id: dict[str, Advisory]) -> BuildOutcome:
    """The ledger entry of a vulnerability with no GitHub fix candidate. Its input hash
    changes when an advisory gains one, so the next update builds it."""
    return BuildOutcome(
        vulnerability=group.key, status=NO_GITHUB_FIX, input_hash=input_hash(group, by_id)
    )


def build(
    groups: Sequence[AliasGroup],
    by_id: dict[str, Advisory],
    github: GitHubClient,
    pypi: PyPIClient,
    db_version: str,
    progress: Callable[[int, int], None] | None = None,
    unfixed: Sequence[AliasGroup] = (),
    fetcher: DistFetcher | None = None,
) -> tuple[list[Record], dict[str, str], BuildReport]:
    """Build ``groups``; ledger ``unfixed`` (no GitHub fix candidate) without building.
    Every vulnerability considered gets its IDs mapped, with or without a record."""
    now = datetime.now(UTC)
    records: list[Record] = []
    aliases: dict[str, str] = {}
    outcomes: list[BuildOutcome] = []
    for number, group in enumerate(groups, 1):
        built, outcome = fallback_records(group, by_id, github, pypi, now, fetcher)
        if progress is not None and (number % 100 == 0 or number == len(groups)):
            progress(number, len(groups))
        outcomes.append(outcome)
        records.extend(built)
        aliases.update(dict.fromkeys(group.identifiers, group.key))
    for group in unfixed:
        outcomes.append(unfixed_outcome(group, by_id))
        aliases.update(dict.fromkeys(group.identifiers, group.key))
    return (
        records,
        aliases,
        BuildReport(
            db_version=db_version,
            groups=len(groups) + len(unfixed),
            records=len(records),
            symbols=sum(len(r.symbols) for r in records),
            status=dict(sorted(Counter(o.status for o in outcomes).items())),
            outcomes=tuple(outcomes),
        ),
    )


def jsonl(records: Iterable[Record]) -> str:
    return "".join(r.model_dump_json() + "\n" for r in records)


def ledger(outcomes: Iterable[BuildOutcome]) -> list[BuildEntry]:
    """The builds ledger: every vulnerability considered, with its input hash and status."""
    return [
        BuildEntry(vulnerability=o.vulnerability, input_hash=o.input_hash, status=o.status)
        for o in outcomes
    ]
