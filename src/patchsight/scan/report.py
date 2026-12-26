"""Render scan results for the terminal and as JSON."""

import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from patchsight.scan import upgrades as upgrading
from patchsight.scan.lockfiles import Dependency
from patchsight.scan.upgrades import Suggestion
from patchsight.scan.verdicts import DISPLAY_ORDER, Alert, order

STALE_AFTER = timedelta(days=7)
_HEADINGS = {
    "CALLED": "CALLED (fix first)",
    "IMPORTED_NOT_CALLED": "IMPORTED, NOT CALLED",
    "NOT_IMPORTED": "NOT IMPORTED (transitive only)",
    "UNKNOWN": "UNKNOWN (no symbol data, low confidence, or dynamic use)",
}
FOOTNOTE = (
    "'Not called' covers direct, statically resolvable use in your code only. Transitive "
    "use through other dependencies is not analysed, and no alert is hidden."
)


UPGRADES_HEADING = "UPGRADES (versions the advisories name as fixed)"


def _severity_and_fix(alert: Alert) -> str:
    severity = alert.severity.lower() if alert.severity else "not rated"
    fix = f"fixed in {alert.fixed_in}" if alert.fixed_in else "no fixed version named"
    return f"severity: {severity}; {fix}"


def stale_warning(db_meta: dict[str, str], now: datetime | None = None) -> str | None:
    built = db_meta.get("built_at")
    if not built:
        return "the database has no build date; it may be stale"
    age = (now or datetime.now(UTC)) - datetime.fromisoformat(built)
    if age > STALE_AFTER:
        return f"the database is {age.days} days old; download a newer one"
    return None


def render_text(
    alerts: Sequence[Alert],
    dependencies: Sequence[Dependency],
    lockfile: str,
    db_meta: dict[str, str],
    now: datetime | None = None,
    upgrades: Sequence[Suggestion] = (),
) -> str:
    # Releases checked, as OSV is asked: a release locked twice (pdm.lock extras, or one
    # pylock.toml entry per environment) counts once.
    pinned = {(d.name, d.version) for d in dependencies if d.version}
    unpinned = [d for d in dependencies if not d.version]
    lines = [
        f"Lockfile: {lockfile} ({len(pinned)} pinned, {len(unpinned)} unpinned)   "
        f"Alerts: {len(alerts)} ({sum(1 + len(a.aliases) for a in alerts)} advisory IDs)   "
        f"DB: {db_meta.get('db_version', '?')} "
        f"({db_meta.get('builder', '?')})",
    ]
    if warning := stale_warning(db_meta, now):
        lines.append(f"Warning: {warning}")
    ordered = order(alerts)
    for verdict in DISPLAY_ORDER:
        group = [a for a in ordered if a.verdict == verdict]
        lines += ["", f"{_HEADINGS[verdict]}  {len(group)}"]
        for alert in group:
            also = f" (also {', '.join(alert.aliases)})" if alert.aliases else ""
            lines.append(f"  {alert.advisory}{also}  {alert.package} {alert.version}")
            if alert.title:
                lines.append(f"    {alert.title}")
                lines.append(f"    {_severity_and_fix(alert)}")
            lines.append(f"    {alert.reason}")
            if alert.matched:
                lines.append(f"    matched: {', '.join(alert.matched)}")
            if alert.path:
                lines.append(f"    call path: {' -> '.join(alert.path)}")
            if verdict != "CALLED" and alert.referenced:
                lines.append(f"    your code uses: {', '.join(alert.referenced[:8])}")
            if alert.evidence:
                shown = ", ".join(f"{e.path}:{e.line}" for e in alert.evidence[:5])
                more = f" (+{len(alert.evidence) - 5} more)" if len(alert.evidence) > 5 else ""
                lines.append(f"    at: {shown}{more}")
            if alert.confidence:
                lines.append(f"    symbol data: {alert.confidence} confidence")
    if upgrades:
        lines += ["", f"{UPGRADES_HEADING}  {len(upgrades)}"]
        for s in upgrades:
            move = f"{s.package} {s.version}" + (f" -> {s.to}" if s.to else "")
            lines.append(f"  {move}: {upgrading.describe(s)}")
    if unpinned:
        lines += ["", f"Not checked (no exact pin)  {len(unpinned)}"]
        lines += [f"  {d.raw_name}: {d.unpinned_reason} ({d.source}:{d.line})" for d in unpinned]
    lines += ["", FOOTNOTE]
    return "\n".join(lines)


def render_json(
    alerts: Sequence[Alert],
    dependencies: Sequence[Dependency],
    lockfile: str,
    db_meta: dict[str, str],
    upgrades: Sequence[Suggestion] = (),
) -> str:
    return json.dumps(
        {
            "lockfile": lockfile,
            "database": db_meta,
            "alerts": [a.model_dump(mode="json") for a in order(alerts)],
            "upgrades": [s.model_dump(mode="json") for s in upgrades],
            "unpinned": [d.model_dump(mode="json") for d in dependencies if not d.version],
            "note": FOOTNOTE,
        },
        indent=2,
    )


# The first line of every markdown report: the Action finds its own comment by it.
MARKDOWN_MARKER = "<!-- patchsight -->"
# GitHub refuses a comment over 65,536 characters; leave room for the closing lines.
MARKDOWN_LIMIT = 60_000
UPGRADES_SHOWN = 5
_MARKS = {"CALLED": "🔴", "IMPORTED_NOT_CALLED": "🟢", "NOT_IMPORTED": "⚪", "UNKNOWN": "🟡"}


def _cell(text: str) -> str:
    """Safe inside a markdown table cell: no pipe, no line break, no HTML."""
    return " ".join(text.split()).replace("|", "\\|").replace("<", "&lt;")


# What GitHub turns into a mention, an issue link, a web link, maths or an emoji. It does so
# after reading the markdown, where a backslash has no effect, so each one goes between
# invisible word joiners instead.
_LIVE = re.compile(r"[@#$]|:(?=[\w/+-])|\bwww\.|\bgh-(?=\d)", re.IGNORECASE)


def _text(text: str) -> str:
    """Advisory text inside a cell. Anyone can write it, so it must show as plain text: no
    markup, no link of its own, no mention."""
    plain = re.sub(r"([\\`*_{}\[\]()~!])", r"\\\1", text)
    return _LIVE.sub(lambda m: f"\u2060{m.group()}\u2060", _cell(plain))


def _row(alert: Alert, extras: int = 2) -> str:
    """One table row. ``extras`` is what it carries beyond the essentials: 2 for the title
    and the other IDs, 1 for the other IDs alone, 0 for neither."""
    also = f" ({', '.join(alert.aliases)})" if alert.aliases and extras else ""
    where = ", ".join(f"`{_cell(e.path)}:{e.line}`" for e in alert.evidence[:3])
    if len(alert.evidence) > 3:
        where += f" +{len(alert.evidence) - 3}"
    package = f"{alert.package} {alert.version}"
    if alert.fixed_in:
        package += f" → {alert.fixed_in}"
    advisory = _cell(alert.advisory + also)
    if alert.severity:
        advisory += f" · {alert.severity.lower()}"
    if alert.verdict == "CALLED":
        if extras == 2 and alert.title:
            advisory += f" · {_text(alert.title)}"
        detail = ", ".join(f"`{_cell(m)}`" for m in alert.matched[:4]) or "—"
        if alert.path:
            detail += f", which reaches `{_cell(alert.path[-1])}`"
    else:
        detail = _cell(alert.reason)
    return f"| {advisory} | {_cell(package)} | {detail} | {where or '—'} |"


def render_markdown(
    alerts: Sequence[Alert],
    dependencies: Sequence[Dependency],
    lockfile: str,
    db_meta: dict[str, str],
    now: datetime | None = None,
    limit: int = MARKDOWN_LIMIT,
    upgrades: Sequence[Suggestion] = (),
) -> str:
    """A report for a pull-request comment or a job summary. Every verdict is counted; if
    the list would pass ``limit`` characters, the least urgent rows are left out and the
    report says how many, so no alert disappears without a trace."""
    # Releases checked, as OSV is asked: a release locked twice (pdm.lock extras, or one
    # pylock.toml entry per environment) counts once.
    pinned = {(d.name, d.version) for d in dependencies if d.version}
    unpinned = [d for d in dependencies if not d.version]
    ordered = order(alerts)
    groups = {v: [a for a in ordered if a.verdict == v] for v in DISPLAY_ORDER}
    head = [
        MARKDOWN_MARKER,
        f"## PatchSight: {len(alerts)} dependency alert{'s' if len(alerts) != 1 else ''}",
        "",
        "| | Verdict | Alerts |",
        "|:---:|:---|---:|",
        *(f"| {_MARKS[v]} | {_HEADINGS[v]} | {len(groups[v])} |" for v in DISPLAY_ORDER),
        "",
        f"Lockfile `{_cell(lockfile)}` ({len(pinned)} pinned, {len(unpinned)} unpinned) · "
        f"symbol database {_cell(db_meta.get('db_version', '?'))}",
    ]
    if warning := stale_warning(db_meta, now):
        head += ["", f"> [!WARNING]\n> {warning}"]
    moves = [s for s in upgrades if s.to]
    if moves:
        head += [
            "",
            "**Upgrades that clear the most** (versions the advisories name as fixed):",
            "",
        ]
        head += [f"- {_cell(s.package)} {_cell(s.version)} → **{_cell(s.to or '')}**: "
                 f"{upgrading.describe(s)}" for s in moves[:UPGRADES_SHOWN]]  # fmt: skip
        if len(moves) > UPGRADES_SHOWN:
            head.append(f"- and {len(moves) - UPGRADES_SHOWN} more in `patchsight scan`")
    tail = ["", f"*{FOOTNOTE}*", ""]
    closing: list[str] = []  # after the rows: the unpinned packages, then the left-out note
    if unpinned:
        names = ", ".join(_cell(d.raw_name) for d in unpinned[:30])
        more = f" and {len(unpinned) - 30} more" if len(unpinned) > 30 else ""
        closing += ["", f"Not checked, no exact pin: {names}{more}"]

    def note(count: int) -> str:
        return (
            f"{count} alerts are counted above but not listed, to fit GitHub's comment "
            "limit. Every alert is in the SARIF report and in `patchsight scan`."
        )

    def size(lines: Sequence[str]) -> int:
        return sum(len(line) + 1 for line in lines)

    # Every section's skeleton (heading, table header, its "N more" row, its closing tag) is
    # counted before any row is placed, as are the lines after the rows. Rows fill what is
    # left, most urgent first, so the report stays within ``limit`` whenever the skeleton
    # alone fits; the skeleton is never cut, because it counts every alert.
    skeletons = {}
    for verdict in DISPLAY_ORDER:
        group = groups[verdict]
        if not group:
            continue
        title = f"{_MARKS[verdict]} {_HEADINGS[verdict]}: {len(group)}"
        opening = f"### {title}" if verdict == "CALLED" else f"<details><summary>{title}</summary>"
        second = "Matched" if verdict == "CALLED" else "Why"
        section = ["", opening, "", f"| Advisory | Package | {second} | Your code |",
                   "|---|---|---|---|"]  # fmt: skip
        skeletons[verdict] = (section, [] if verdict == "CALLED" else ["", "</details>"])
    used = size(head + tail + closing) + size(["", note(len(alerts))])
    used += sum(size(section + end) + size([f"| … | {len(groups[v])} more | | |"])
                for v, (section, end) in skeletons.items())  # fmt: skip
    # Detail gives way before rows do: the titles first, then the other IDs of each alert.
    extras = next((n for n in (2, 1) if used + size([_row(a, n) for a in ordered]) <= limit), 0)
    body: list[str] = []
    left_out = 0
    for verdict, (section, end) in skeletons.items():
        group = groups[verdict]
        rows = 0
        for alert in group:
            row = _row(alert, extras)
            # Once a row is left out, so is every less urgent one, however short it is.
            if left_out or used + len(row) + 1 > limit:
                break
            section.append(row)
            used += len(row) + 1
            rows += 1
        if rows < len(group):
            section.append(f"| … | {len(group) - rows} more | | |")
            left_out += len(group) - rows
        body += section + end
    body += closing
    if left_out:
        body += ["", note(left_out)]
    return "\n".join(head + body + tail)
