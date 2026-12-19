"""Collect each vulnerability's advisory facts from the OSV snapshot (ADR 0025).

A pure function of the snapshot: no network and no model. Every vulnerability gets facts,
with or without a symbol record, so a scan can name the fix for any alert it knows.

* **Title:** the GHSA summary, else another advisory's, else the start of a description.
  Anyone can write advisory text, and it ends up in terminals, comments and web pages, so
  control and formatting characters are removed and the length is capped.
* **Severity:** GitHub's reviewed label (the worst, if advisories differ), else the band of
  the CVSS v3 base score. A CVSS v4 vector alone gives none.
* **Affected versions:** the union of every advisory's ranges, plus the versions an advisory
  lists outside its ranges. A range with a bound that is not a PEP 440 version cannot be
  ordered, so it counts as affecting everything: too wide, never too narrow.
"""

import unicodedata
from collections.abc import Iterable, Mapping, Sequence

from packaging.version import Version

from patchsight.facts import SEVERITIES, AdvisoryFacts, Severity, Span, parse_version
from patchsight.pipeline.ingest.aliases import AliasGroup
from patchsight.pipeline.ingest.osv import Advisory, AffectedPackage, VersionRange

MAX_TITLE = 160

_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
}
_IMPACT = {"H": 0.56, "L": 0.22, "N": 0.0}
_PRIVILEGES = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}


def _round_up(value: float) -> float:
    """CVSS v3.1's Roundup: the smallest one-decimal number not below ``value``."""
    scaled = round(value * 100_000)
    return scaled / 100_000 if scaled % 10_000 == 0 else (scaled // 10_000 + 1) / 10


def cvss3_base_score(vector: str) -> float | None:
    """The base score of a CVSS v3.0 or v3.1 vector; None if it is not a complete one."""
    prefix, _, rest = vector.partition("/")
    if prefix not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics = dict(part.partition(":")[::2] for part in rest.split("/"))
    try:
        scope = metrics["S"]
        kept = 1.0
        for name in ("C", "I", "A"):
            kept *= 1 - _IMPACT[metrics[name]]
        exploitability = 8.22 * _PRIVILEGES[scope][metrics["PR"]]
        for name, weights in _WEIGHTS.items():
            exploitability *= weights[metrics[name]]
    except KeyError:
        return None
    base = 1 - kept
    if scope == "U":
        impact = 6.42 * base
        total = impact + exploitability
    else:
        impact = 7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15
        total = 1.08 * (impact + exploitability)
    return 0.0 if impact <= 0 else _round_up(min(total, 10.0))


def band(score: float) -> Severity:
    """The CVSS v3 severity band, under GitHub's names; it calls a zero score LOW."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    return "MODERATE" if score >= 4.0 else "LOW"


def severity(advisories: Iterable[Advisory]) -> Severity | None:
    found = list(advisories)
    labels = {a.severity for a in found if a.severity}
    if not labels:
        scores = [s for a in found for v in a.cvss if (s := cvss3_base_score(v)) is not None]
        return band(max(scores)) if scores else None
    return min(labels, key=SEVERITIES.index)


def clean_title(text: str) -> str:
    """One printable line of at most ``MAX_TITLE`` characters: no control characters (a
    terminal would obey them) and no invisible or direction-changing ones."""
    spaced = "".join(" " if c.isspace() else c for c in text)
    visible = "".join(c for c in spaced if not unicodedata.category(c).startswith("C"))
    line = " ".join(visible.split())
    if len(line) <= MAX_TITLE:
        return line
    return line[: MAX_TITLE - 1].rsplit(" ", 1)[0].rstrip(" ,;:.") + "…"


def title(advisories: Sequence[Advisory]) -> str:
    ordered = sorted(advisories, key=lambda a: (a.source != "GHSA", a.id))
    for texts in ([a.summary for a in ordered], [a.details for a in ordered]):
        for text in texts:
            if cleaned := clean_title(text):
                return cleaned
    return ""


def range_spans(version_range: VersionRange) -> list[Span]:
    """The affected runs of one OSV range, its events put in version order first."""
    from_the_start = False  # "0" is OSV's "before every version"
    events: list[tuple[Version, bool, str, str]] = []
    for event in version_range.events:
        for kind in ("introduced", "fixed", "last_affected", "limit"):
            text = getattr(event, kind)
            if kind == "introduced" and text == "0":
                from_the_start = True
            elif text is not None and (kind, text) != ("limit", "*"):  # "*": no limit
                if (version := parse_version(text)) is None:
                    return [Span()]
                events.append((version, kind != "introduced", kind, text))
    spans: list[Span] = []
    is_open, opened = from_the_start, None
    for _, _, kind, text in sorted(events, key=lambda e: e[:2]):
        if kind == "introduced":
            if not is_open:
                is_open, opened = True, text
        elif is_open:
            end = "last_affected" if kind == "last_affected" else "fixed"
            spans.append(Span(introduced=opened, **{end: text}))
            is_open = False
    if is_open:
        spans.append(Span(introduced=opened))
    return spans


def affected(packages: Iterable[AffectedPackage]) -> tuple[tuple[Span, ...], tuple[str, ...]]:
    """(every span, the listed versions no span holds), both without repeats and sorted."""
    entries = list(packages)
    spans = {s for p in entries for r in p.ranges if r.type == "ECOSYSTEM" for s in range_spans(r)}
    outside = {
        text
        for p in entries
        for text in p.versions
        if (v := parse_version(text)) is not None and not any(s.holds(v) for s in spans)
    }
    return (
        tuple(sorted(spans, key=lambda s: (s.introduced or "", s.fixed or "",
                                           s.last_affected or ""))),
        tuple(sorted(outside)),
    )  # fmt: skip


def collect(groups: Iterable[AliasGroup], by_id: Mapping[str, Advisory]) -> list[AdvisoryFacts]:
    """The facts of every vulnerability, one entry per package its advisories affect."""
    found = []
    for group in groups:
        advisories = [by_id[i] for i in group.advisory_ids]
        name, worst = title(advisories), severity(advisories)
        packages: dict[str, list[AffectedPackage]] = {}
        for advisory in advisories:
            for package in advisory.packages:
                packages.setdefault(package.name, []).append(package)
        for package_name, entries in sorted(packages.items()):
            spans, versions = affected(entries)
            found.append(
                AdvisoryFacts(
                    vulnerability=group.key, package=package_name, title=name, severity=worst,
                    spans=spans, versions=versions,
                )
            )  # fmt: skip
    return found


def changed(before: Mapping[tuple[str, str], AdvisoryFacts], after: Iterable[AdvisoryFacts]) -> int:
    """How many entries were added, removed or changed."""
    current = {(f.vulnerability, f.package): f for f in after}
    return sum(1 for key in before.keys() | current.keys() if before.get(key) != current.get(key))
