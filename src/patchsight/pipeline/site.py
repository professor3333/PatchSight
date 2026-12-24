"""The explorer: a static site for browsing one symbol database release.

``site-build --db <sqlite>`` copies the page in ``site/`` (HTML, one script, one style sheet),
the logo and the link-preview image to an output directory, and writes the release beside it
as JSON:

* ``data/meta.json``: the release and its counts, with what the home page draws: how many
  vulnerabilities each severity has, and the packages with the most vulnerabilities.
* ``data/ids.json``: every advisory ID (GHSA, PYSEC, CVE, ...) -> its vulnerability and the
  shard that holds it.
* ``data/packages.json``: each package -> its vulnerabilities, in brief, worst first; those
  without a record too, where the release stores the advisories' facts (ADR 0025).
* ``data/v/<shard>.json``: the vulnerabilities, 256 shards by the first byte of the SHA-256
  of their ID, each as ``patchsight explain`` shows it: records, symbols, the model's
  rationale with the hunks it cited (linked to the fix commit on GitHub), entry points and
  stored callers; or, without a record, why there is none. Each also has the title, the
  severity and the affected and fixed versions its advisories give.

Everything is the database's own content, which is CC BY 4.0 and holds no third-party source
code (rule 13): names, paths, line ranges and commit links. The output is a pure function of
the database, so a rebuild of the same release gives the same files. The page loads nothing
from another host.
"""

import hashlib
import json
import shutil
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from patchsight.db import Callers, HunkLocation, Record, SymbolDatabase, symbols_digest
from patchsight.facts import SEVERITIES, AdvisoryFacts, severity_rank
from patchsight.scan.explain import caller_order, facts_json
from patchsight.scan.verdicts import NO_DATA, no_data_reason

PAGE = Path("site")
LOGO = Path("docs/assets/patchsight-logo.svg")
PREVIEW = Path("docs/assets/social-preview.png")  # the link preview (og:image)
CALLERS_SHOWN = 50  # per record; the count is always given
TOP_PACKAGES = 10  # the home page's ranking
# How the pages name each build status. The statuses that leave a vulnerability without a
# record use the scanner's own reasons, so the explorer and a scan never disagree.
RECORDED = {
    "built": "built from the definitions the fix changes",
    "module_level_references": "built from the definitions a module-level change references",
}
STATUS_TEXT = {**{s: text for s, text in NO_DATA.items() if s not in RECORDED}, **RECORDED}


def shard(vulnerability: str) -> str:
    return hashlib.sha256(vulnerability.encode()).hexdigest()[:2]


def diff_anchor(hunk: HunkLocation) -> str:
    """The fix commit page's anchor for the hunk: GitHub names a file's diff by the SHA-256
    of its path, and a line by L (before the fix) or R (after)."""
    side, line = ("L", hunk.old_start) if hunk.old_count else ("R", hunk.new_start)
    return f"diff-{hashlib.sha256(hunk.path.encode()).hexdigest()}{side}{line}"


def _callers(record: Record, callers: Callers | None) -> dict[str, Any] | None:
    if callers is None:
        return None
    names = sorted({c for c, _ in callers.callers}, key=caller_order)
    return {
        "status": callers.status,
        "version": callers.version,
        "used": callers.status == "ok" and callers.symbols_digest == symbols_digest(record),
        "count": len(names),
        "shown": names[:CALLERS_SHOWN],
    }


def _record(record: Record, callers: Callers | None) -> dict[str, Any]:
    repos = {c.sha: c.repo for c in record.fix_commits}
    flagged = [
        {
            "name": e.qualified_name,
            "rationale": e.rationale,
            "hunks": [
                {
                    "path": h.path,
                    "commit": h.commit,
                    "repo": repos.get(h.commit),
                    "before": [h.old_start, h.old_count],
                    "after": [h.new_start, h.new_count],
                    "anchor": diff_anchor(h),
                }
                for h in e.hunks
            ],
        }
        for e in sorted(record.evidence, key=lambda e: e.qualified_name)
    ]
    return {
        "package": record.package,
        "confidence": record.confidence,
        "source": record.source,
        "tier_reason": record.tier_reason,
        "model": record.model,
        "second_opinion_model": record.second_opinion_model,
        "prompt_version": record.prompt_version,
        "truncated": record.truncated,
        "advisory_modified": record.advisory_modified.isoformat(),
        "import_roots": list(record.import_roots),
        "entry_points": list(record.entry_points),
        "symbols": [
            {"name": s.qualified_name, "kind": s.kind, "path": s.path}
            for s in sorted(record.symbols, key=lambda s: s.qualified_name)
        ],
        "flagged": flagged,
        "fix_commits": [{"repo": c.repo, "sha": c.sha} for c in record.fix_commits],
        "callers": _callers(record, callers),
    }


def _write_json(path: Path, value: object) -> int:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n", "utf-8")
    return len(text) + 1


def data(database: SymbolDatabase) -> dict[str, Any]:
    """The release as the site's files hold it: {relative path: JSON value}. Each record is
    shown as a scan uses it, with any manual override applied (ADR 0021)."""
    records = database.effective_records()
    callers = database.callers()
    ledger = database.build_ledger()
    aliases = database.alias_map()
    facts = database.advisory_facts()
    described: dict[str, list[AdvisoryFacts]] = {}
    for _, item in sorted(facts.items()):
        described.setdefault(item.vulnerability, []).append(item)
    by_vulnerability: dict[str, list[Record]] = {}
    for record in records:
        by_vulnerability.setdefault(record.vulnerability, []).append(record)
    identifiers: dict[str, list[str]] = {}
    for identifier, vulnerability in aliases.items():
        identifiers.setdefault(vulnerability, []).append(identifier)
    vulnerabilities = sorted(set(ledger) | set(by_vulnerability) | set(identifiers))

    shards: dict[str, dict[str, Any]] = {}
    for vulnerability in vulnerabilities:
        found = sorted(by_vulnerability.get(vulnerability, []), key=lambda r: r.package)
        status = ledger[vulnerability].status if vulnerability in ledger else None
        entry: dict[str, Any] = {
            "ids": sorted(identifiers.get(vulnerability, [vulnerability])),
            "status": status,
            "records": [_record(r, callers.get((r.vulnerability, r.package))) for r in found],
        }
        if about := described.get(vulnerability):
            entry["title"], entry["severity"] = about[0].title, about[0].severity
            entry["advisories"] = [
                {k: e[k] for k in ("package", "affected", "affected_versions", "fixed")}
                for e in facts_json(about)
            ]
        if not found:
            entry["reason"] = no_data_reason(vulnerability, status) if status else None
        shards.setdefault(shard(vulnerability), {})[vulnerability] = entry

    brief = {
        (r.package, r.vulnerability): [
            r.confidence, len(r.symbols), len(r.evidence), len(r.entry_points),
        ]
        for r in records
    }  # fmt: skip
    packages: dict[str, list[list[Any]]] = {}
    for package, vulnerability in brief.keys() | {(p, v) for v, p in facts}:
        said = facts.get((vulnerability, package))
        packages.setdefault(package, []).append(
            [vulnerability, shard(vulnerability),
             *brief.get((package, vulnerability), [None, 0, 0, 0]),
             said.severity if said else None, said.title if said else ""]
        )  # fmt: skip
    for rows in packages.values():
        rows.sort(key=lambda row: (severity_rank(row[6]), row[0]))
    ids = {
        identifier: [vulnerability, shard(vulnerability)]
        for vulnerability in vulnerabilities
        for identifier in identifiers.get(vulnerability, [vulnerability])
    }
    with_callers = sum(
        1 for r in records if (c := callers.get((r.vulnerability, r.package))) and c.status == "ok"
    )
    rated = Counter(about[0].severity for about in described.values())
    ranked = sorted(packages.items(), key=lambda item: (-len(item[1]), item[0]))[:TOP_PACKAGES]
    meta = {
        **{k: database.meta.get(k) for k in ("db_version", "builder", "built_at")},
        "vulnerabilities": len(vulnerabilities),
        "records": len(records),
        "packages": len({r.package for r in records}),
        "with_facts": len(described),
        "identifiers": len(ids),
        "symbols": sum(len(r.symbols) for r in records),
        "with_picks": sum(1 for r in records if r.evidence),
        "with_callers": with_callers,
        "confidence": dict(sorted(Counter(r.confidence for r in records).items())),
        "statuses": dict(sorted(Counter(e.status for e in ledger.values()).items())),
        "status_text": {
            s: STATUS_TEXT.get(s, s.replace("_", " "))
            for s in sorted({e.status for e in ledger.values()})
        },
        "recorded": sorted(RECORDED),  # the statuses that build records
        # Worst first, then those no advisory rates; only severities some vulnerability has.
        "severities": [[s, rated[s]] for s in (*SEVERITIES, None) if rated[s]],
        # [package, vulnerabilities, how many of them have a record]
        "top_packages": [
            [name, len(rows), sum(1 for row in rows if row[2])] for name, rows in ranked
        ],
    }
    files: dict[str, Any] = {
        "data/meta.json": meta,
        "data/ids.json": ids,
        "data/packages.json": packages,
    }
    files.update({f"data/v/{key}.json": value for key, value in sorted(shards.items())})
    return files


def build(root: Path, database: Path, out: Path) -> Mapping[str, int]:
    """Write the site for ``database`` into ``out`` (emptied first); {path: bytes}."""
    opened = SymbolDatabase(database)
    try:
        files = data(opened)
    finally:
        opened.close()
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(root / PAGE, out, ignore=shutil.ignore_patterns("dist", ".*"))
    for asset in (LOGO, PREVIEW):
        shutil.copyfile(root / asset, out / "assets" / asset.name)
    sizes = {path: _write_json(out / path, value) for path, value in files.items()}
    return sizes
