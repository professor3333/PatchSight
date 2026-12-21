"""What the advisories say about a vulnerability: title, severity and affected versions.

Shared by the offline pipeline, which stores these facts for every vulnerability, and the
scan, which shows them next to an alert and works out which version fixes it (ADR 0025).
They describe the advisory, not the user's code, so no verdict ever reads them.

A vulnerability often has two advisories (GHSA and PYSEC) that disagree on the affected
versions. The facts hold the union, so a version counts as fixed only when no advisory of
the vulnerability lists it as affected.
"""

from collections.abc import Iterable, Sequence
from functools import lru_cache
from typing import Literal

from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, ConfigDict

Severity = Literal["CRITICAL", "HIGH", "MODERATE", "LOW"]
SEVERITIES: tuple[Severity, ...] = ("CRITICAL", "HIGH", "MODERATE", "LOW")  # worst first
# In lists, an entry without a severity ranks above MODERATE: it may be worse, and what is not
# known must not sink to the end of a long list (design rule 3).
_SEVERITY_ORDER: tuple[Severity | None, ...] = (*SEVERITIES[:2], None, *SEVERITIES[2:])


def severity_rank(severity: Severity | None) -> int:
    return _SEVERITY_ORDER.index(severity)


@lru_cache(maxsize=65_536)
def parse_version(text: str) -> Version | None:
    """The PEP 440 version, or None: advisories hold a few strings that are not one."""
    try:
        return Version(text)
    except InvalidVersion:
        return None


def distinct_versions(texts: Iterable[str]) -> list[Version]:
    """The versions, lowest first and each once. Advisories spell one version in several
    ways, such as 26.2 and 26.2.0: the shortest is kept, so every run shows the same one."""
    ordered = sorted(texts, key=lambda text: (len(text), text))
    return sorted(dict.fromkeys(v for text in ordered if (v := parse_version(text))))


class Span(BaseModel):
    """One run of affected versions: from ``introduced`` (None: from the first release) up
    to, not including, ``fixed``, or up to and including ``last_affected``. With neither,
    every later version is affected."""

    model_config = ConfigDict(frozen=True)

    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None

    def holds(self, version: Version) -> bool:
        """A bound that is not a PEP 440 version excludes nothing."""
        start = parse_version(self.introduced) if self.introduced else None
        if start is not None and version < start:
            return False
        end = parse_version(self.fixed) if self.fixed else None
        if end is not None:
            return version < end
        last = parse_version(self.last_affected) if self.last_affected else None
        return last is None or version <= last

    def specifier(self) -> str:
        """As a PEP 440 specifier, such as ``>=2.6.0,<2.6.3``. Like ``holds``, it leaves out
        a bound that is not a version."""
        bounds = ((">=", self.introduced), ("<", self.fixed), ("<=", self.last_affected))
        parts = [f"{sign}{text}" for sign, text in bounds if text and parse_version(text)]
        return ",".join(parts) or "all versions"

    def covers(self, other: "Span") -> bool:
        """Whether every version ``other`` holds is in this span too."""
        start, theirs = (parse_version(s.introduced or "") for s in (self, other))
        if start is not None and (theirs is None or theirs < start):
            return False
        end, their_end = self._end(), other._end()
        return end is None or (their_end is not None and their_end <= end)

    def _end(self) -> tuple[Version, bool] | None:
        """(last bound, whether the bound itself is affected); None when there is none."""
        if (fixed := parse_version(self.fixed or "")) is not None:
            return fixed, False
        last = parse_version(self.last_affected or "")
        return None if last is None else (last, True)


class AdvisoryFacts(BaseModel):
    """One vulnerability in one package, as its advisories describe it."""

    model_config = ConfigDict(frozen=True)

    vulnerability: str
    package: str  # PEP 503
    title: str = ""
    severity: Severity | None = None
    spans: tuple[Span, ...] = ()
    versions: tuple[str, ...] = ()  # listed as affected, and outside every span

    def affects(self, version: Version) -> bool:
        return any(s.holds(version) for s in self.spans) or any(
            parse_version(text) == version for text in self.versions
        )

    def fixed_versions(self) -> set[str]:
        """Every version an advisory names as fixed, whether or not another still lists it."""
        return {s.fixed for s in self.spans if s.fixed}

    def fixes(self) -> tuple[str, ...]:
        """The versions named as fixed that no advisory lists as affected, lowest first."""
        named = distinct_versions(self.fixed_versions())
        return tuple(str(v) for v in named if not self.affects(v))

    def ranges(self) -> tuple[str, ...]:
        """The affected ranges as PEP 440 specifiers, without any that another one covers."""
        kept: list[Span] = []
        for span in self.spans:
            if not any(k.covers(span) for k in kept):
                kept = [k for k in kept if not span.covers(k)] + [span]
        return tuple(s.specifier() for s in kept)


def _lowest(candidates: Iterable[Version]) -> Version | None:
    """The lowest final release, or the lowest pre-release when there is no final one."""
    return min(candidates, key=lambda v: (v.is_prerelease, v), default=None)


def fixed_in(facts: AdvisoryFacts, pinned: str) -> str | None:
    """The lowest version above ``pinned`` that the advisories name as fixed and that none of
    them lists as affected; None when they name none."""
    current = parse_version(pinned)
    if current is None:
        return None
    named = distinct_versions(facts.fixed_versions())
    found = _lowest(v for v in named if v > current and not facts.affects(v))
    return str(found) if found else None


class Upgrade(BaseModel):
    """The version to move a package to. ``remaining`` names the vulnerabilities known to
    affect that version too; it is empty when one version clears them all."""

    model_config = ConfigDict(frozen=True)

    package: str
    version: str
    to: str
    remaining: tuple[str, ...] = ()


def upgrade(
    package: str,
    pinned: str,
    known: Sequence[AdvisoryFacts],
    alerted: Sequence[AdvisoryFacts],
) -> Upgrade | None:
    """The lowest named fix above ``pinned`` that clears at least one of ``alerted`` and that
    the fewest of ``known`` affect. ``known`` is every vulnerability recorded for the package,
    not only those of the pinned version, so an upgrade does not lead into another known
    vulnerability when a clean version is named."""
    current = parse_version(pinned)
    if current is None:
        return None
    named = distinct_versions(text for f in known for text in f.fixed_versions())
    ranked = []
    for candidate in named:
        if candidate > current and not all(f.affects(candidate) for f in alerted):
            remaining = tuple(sorted(f.vulnerability for f in known if f.affects(candidate)))
            ranked.append((len(remaining), candidate.is_prerelease, candidate, remaining))
    if not ranked:
        return None
    _, _, best, remaining = min(ranked, key=lambda r: r[:3])
    return Upgrade(package=package, version=pinned, to=str(best), remaining=remaining)
