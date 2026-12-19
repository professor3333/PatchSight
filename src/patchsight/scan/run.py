"""One scan: lockfile, then OSV, then the database, then the code. No LLM and no server."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

import httpx

from patchsight.db import SymbolDatabase
from patchsight.facts import AdvisoryFacts, fixed_in
from patchsight.scan import lockfiles, osv_client, upgrades
from patchsight.scan.ast_scanner import scan
from patchsight.scan.verdicts import Alert, decide


class ScanResult(NamedTuple):
    alerts: list[Alert]
    dependencies: list[lockfiles.Dependency]
    database: dict[str, str]  # the database's metadata
    # One per package with alerts; empty for a database without advisory facts (ADR 0025).
    upgrades: list[upgrades.Suggestion]


def run_scan(
    code: Path,
    lockfile: Path,
    database: Path,
    client: httpx.Client | None = None,
) -> ScanResult:
    dependencies = lockfiles.parse(lockfile)
    pinned = [(d.name, d.version) for d in dependencies if d.version]
    # The OSV query waits on the network while the code scan uses the CPU: overlap them.
    with ThreadPoolExecutor(max_workers=1) as pool:
        asked = pool.submit(osv_client.query, [(n, v) for n, v in pinned if v], client=client)
        usage = scan(code)
        matches = asked.result()
    symbols = SymbolDatabase(database)
    try:
        alerts: list[Alert] = []
        suggestions: list[upgrades.Suggestion] = []
        for (package, version), advisory_ids in sorted(matches.items()):
            facts = symbols.facts_for_package(package)
            found: list[tuple[Alert, AdvisoryFacts | None]] = []
            # OSV returns every ID of a vulnerability (GHSA, PYSEC, ...): one alert per
            # vulnerability. IDs the database does not know stay separate.
            groups: dict[str, list[str]] = {}
            for advisory in advisory_ids:
                groups.setdefault(symbols.vulnerability_for(advisory) or advisory, []).append(
                    advisory
                )
            for key, ids in sorted(groups.items()):
                ordered = sorted(ids, key=lambda i: (not i.startswith("GHSA-"), i))
                known = symbols.vulnerability_for(ids[0]) is not None
                # With its manual override applied (ADR 0021), if it has one.
                record = symbols.effective_record(key, package) if known else None
                status = symbols.build_status(key) if known and record is None else None
                callers = symbols.callers_for(key, package) if record else None
                alert = decide(ordered[0], package, version, record, usage, status, callers)
                said = facts.get(key)
                # Added after the verdict, which never depends on them.
                about = (
                    {"title": said.title, "severity": said.severity,
                     "fixed_in": fixed_in(said, version)}
                    if said else {}
                )  # fmt: skip
                found.append(
                    (alert.model_copy(update={"aliases": tuple(ordered[1:]), **about}), said)
                )
            alerts += [alert for alert, _ in found]
            if found and facts:
                suggestions.append(upgrades.suggest(package, version, found, list(facts.values())))
        return ScanResult(alerts, dependencies, symbols.meta, upgrades.order(suggestions))
    finally:
        symbols.close()
