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


@lru_cache(maxsize=65_536)
def parse_version(text: str) -> Version | None:
    """The PEP 440 version, or None: advisories hold a few strings that are not one."""
    try:
        return Version(text)
    except InvalidVersion:
        return None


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


def _lowest(candidates: Iterable[Version]) -> Version | None:
    """The lowest final release, or the lowest pre-release when there is no final one."""
    return min(candidates, key=lambda v: (v.is_prerelease, v), default=None)


def fixed_in(facts: AdvisoryFacts, pinned: str) -> str | None:
    """The lowest version above ``pinned`` that the advisories name as fixed and that none of
    them lists as affected; None when they name none."""
    current = parse_version(pinned)
    if current is None:
        return None
    named = {v for text in facts.fixed_versions() if (v := parse_version(text))}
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
    named = {v for f in known for text in f.fixed_versions() if (v := parse_version(text))}
    ranked = []
    for candidate in named:
        if candidate > current and not all(f.affects(candidate) for f in alerted):
            remaining = tuple(sorted(f.vulnerability for f in known if f.affects(candidate)))
            ranked.append((len(remaining), candidate.is_prerelease, candidate, remaining))
    if not ranked:
        return None
    _, _, best, remaining = min(ranked, key=lambda r: r[:3])
    return Upgrade(package=package, version=pinned, to=str(best), remaining=remaining)
