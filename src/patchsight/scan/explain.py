"""``patchsight explain``: why the database lists the symbols it does for an advisory.

Read-only and local, like the scan: no model and no network. It shows each record's
confidence and the reason for it, which models and prompt produced it, the symbols the
model flagged with their one-sentence rationale and the changed lines they cite, and links
to the fix commits. Line ranges and commit links stand in for code, which the database
never holds. Where the database stores a record's callers (ADR 0017), it says how many
there are and names a few: a reference to one marks an alert CALLED too. A record a person
corrected (ADR 0021) is shown as corrected, with who reviewed it and why.
"""

import json
from collections.abc import Mapping, Sequence
from typing import Any

from patchsight.db import Callers, HunkLocation, Record, SymbolDatabase, symbols_digest
from patchsight.facts import AdvisoryFacts
from patchsight.scan.verdicts import no_data_reason

LOW_NOTE = "A low-confidence record can mark an alert CALLED, but never IMPORTED, NOT CALLED."
CALLERS_SHOWN = 5
VERSIONS_SHOWN = 8


def normalise_identifier(identifier: str) -> str:
    """Canonical OSV spelling: ``GHSA-`` with a lower-case suffix; CVE and PYSEC upper case."""
    text = identifier.strip()
    if text.lower().startswith("ghsa-"):
        return "GHSA-" + text[5:].lower()
    return text.upper()


def lookup(database: SymbolDatabase, identifier: str) -> tuple[str, list[str], list[Record]]:
    """(vulnerability, its identifiers, its records as a scan uses them: with any manual
    override applied); records are empty when unknown."""
    canonical = normalise_identifier(identifier)
    vulnerability = database.vulnerability_for(canonical)
    if vulnerability is None:
        return canonical, [], []
    return (
        vulnerability,
        database.identifiers_for(vulnerability),
        database.effective_records_for(vulnerability),
    )


def callers_of(database: SymbolDatabase, records: list[Record]) -> dict[str, Callers]:
    """The records' stored callers, by package; empty for a database without them."""
    found = {}
    for record in records:
        stored = database.callers_for(record.vulnerability, record.package)
        if stored is not None:
            found[record.package] = stored
    return found


def _private(name: str) -> bool:
    return any(p.startswith("_") and not p.endswith("__") for p in name.split("."))


def caller_order(name: str) -> tuple[bool, int, str]:
    """Public names first, then shallower ones: the callers a reader most likely uses."""
    return _private(name), name.count("."), name


def _callers_text(record: Record, callers: Callers) -> str:
    if callers.status != "ok":
        return f"callers: none stored ({callers.status})"
    if callers.symbols_digest != symbols_digest(record):
        return "callers: stored for other symbols than these, so a scan does not use them"
    source = f"read from {record.package} {callers.version}"
    names = sorted((c for c, _ in callers.callers), key=caller_order)
    if not names:
        return f"callers: no other definition reaches these symbols ({source})"
    shown = ", ".join(names[:CALLERS_SHOWN]) + (", ..." if len(names) > CALLERS_SHOWN else "")
    return (
        f"callers ({len(names)}, {source}): a reference to one marks an alert CALLED too: {shown}"
    )


def _lines(hunk: HunkLocation) -> str:
    if hunk.old_count:
        end = hunk.old_start + hunk.old_count - 1
        return f"lines {hunk.old_start}-{end} before the fix"
    end = hunk.new_start + max(hunk.new_count, 1) - 1
    return f"lines {hunk.new_start}-{end} after the fix (added)"


def _commit_url(record: Record, sha: str) -> str:
    repo = next((c.repo for c in record.fix_commits if c.sha == sha), None)
    return f"https://github.com/{repo}/commit/{sha}" if repo else sha


def _record_text(record: Record, callers: Callers | None = None) -> list[str]:
    reason = record.tier_reason or (
        "fallback: every changed definition" if record.source == "fallback" else record.source
    )
    lines = [f"{record.package}: {record.confidence.upper()} confidence ({reason})"]
    if record.model:
        second = (
            f", second opinion {record.second_opinion_model}" if record.second_opinion_model else ""
        )
        lines.append(f"  extracted by {record.model}{second}; prompt {record.prompt_version}")
    if record.truncated:
        lines.append("  the prompt was truncated to the token budget")
    if record.confidence == "low":
        lines.append(f"  {LOW_NOTE}")
    flagged = {e.qualified_name: e for e in record.evidence}
    if flagged:
        title = "vulnerable symbols" if record.confidence == "high" else "the model flagged"
        lines.append(f"  {title} ({len(flagged)}):")
        for name, item in sorted(flagged.items()):
            lines.append(f"    {name}")
            lines.append(f"      why: {item.rationale}")
            for hunk in item.hunks:
                link = _commit_url(record, hunk.commit)
                lines.append(f"      changed: {hunk.path}, {_lines(hunk)} ({link})")
    others = sorted(s.qualified_name for s in record.symbols if s.qualified_name not in flagged)
    if others:
        label = "symbols" if not flagged else "other changed definitions"
        lines.append(f"  {label} ({len(others)}): {', '.join(others)}")
    if record.entry_points:
        lines.append(f"  entry points: {', '.join(record.entry_points)}")
    if callers is not None:
        lines.append(f"  {_callers_text(record, callers)}")
    if not record.fix_commits:
        lines.append("  fix commits: none; the symbol data comes from the manual override")
        return lines
    lines.append("  fix commits:")
    lines.extend(f"    https://github.com/{c.repo}/commit/{c.sha}" for c in record.fix_commits)
    return lines


def _facts_text(facts: Sequence[AdvisoryFacts]) -> list[str]:
    """What the advisories say (ADR 0025): the title and severity, then each package's
    affected and fixed versions."""
    if not facts:
        return []
    severity = facts[0].severity
    lines = ["", facts[0].title, f"severity: {severity.lower() if severity else 'not rated'}"]
    for item in facts:
        affected = list(item.ranges())
        if item.versions:
            shown = ", ".join(item.versions[:VERSIONS_SHOWN])
            more = len(item.versions) - VERSIONS_SHOWN
            affected.append(shown + (f" and {more} more" if more > 0 else ""))
        fixed = ", ".join(item.fixes()) or "none named"
        lines.append(f"{item.package}: affected {'; '.join(affected)}; fixed in: {fixed}")
    return lines


def facts_json(facts: Sequence[AdvisoryFacts]) -> list[dict[str, Any]]:
    """One entry per package, with the ranges as PEP 440 specifiers."""
    return [
        {
            "vulnerability": item.vulnerability,
            "package": item.package,
            "title": item.title,
            "severity": item.severity,
            "affected": list(item.ranges()),
            "affected_versions": list(item.versions),
            "fixed": list(item.fixes()),
        }
        for item in facts
    ]


def render_text(
    identifier: str, vulnerability: str, identifiers: list[str], records: list[Record],
    meta: dict[str, str], status: str | None = None,
    callers: Mapping[str, Callers] | None = None, facts: Sequence[AdvisoryFacts] = (),
) -> str:  # fmt: skip
    db = f"database {meta.get('db_version', '?')} ({meta.get('builder', '?')})"
    if not records:
        why = no_data_reason(identifier, status).removeprefix("no symbol data")
        why = why.removeprefix(" for this advisory").removeprefix(": ")
        also = [i for i in identifiers if i != identifier]
        return "\n".join([
            f"{identifier}: no symbol data in {db}"
            + (f" (also {', '.join(also)})" if also else "")
            + "."
            + (f" Why: {why}." if why else "")
            + " A scan reports its alerts as UNKNOWN; missing data is not evidence of safety.",
            *_facts_text(facts),
        ])  # fmt: skip
    also = [i for i in identifiers if i != vulnerability]
    header = f"{vulnerability}" + (f" (also {', '.join(also)})" if also else "")
    lines = [header, db, *_facts_text(facts)]
    for record in records:
        lines += ["", *_record_text(record, (callers or {}).get(record.package))]
    return "\n".join(lines)


def render_json(
    identifier: str, vulnerability: str, identifiers: list[str], records: list[Record],
    meta: dict[str, str], status: str | None = None,
    callers: Mapping[str, Callers] | None = None, facts: Sequence[AdvisoryFacts] = (),
) -> str:  # fmt: skip
    payload: dict[str, Any] = {
        "identifier": identifier,
        "vulnerability": vulnerability if records else None,
        "identifiers": identifiers,
        "build_status": status,
        "database": {k: meta.get(k) for k in ("db_version", "builder", "schema_version")},
        "records": [r.model_dump(mode="json") for r in records],
    }
    if facts:
        payload["advisories"] = facts_json(facts)
    if callers:
        payload["callers"] = {p: c.model_dump(mode="json") for p, c in sorted(callers.items())}
    return json.dumps(payload, indent=2)
