"""Which version to move each alerted package to (ADR 0025).

Works only from the database's advisory facts, so it makes no request. The version is one
the advisories name as fixed; whether it installs in the project is for the reader to check.
"""

from collections.abc import Iterable, Sequence

from packaging.version import Version
from pydantic import BaseModel, ConfigDict

from patchsight.facts import AdvisoryFacts, upgrade
from patchsight.scan.verdicts import Alert


class Suggestion(BaseModel):
    """One pinned package with alerts, and the version that clears the most of them.

    ``to`` is None when the advisories name no version that clears any. ``remaining`` are the
    vulnerabilities known to affect ``to``, including any that the pinned version predates."""

    model_config = ConfigDict(frozen=True)

    package: str
    version: str
    to: str | None
    alerts: int
    clears: int = 0
    clears_called: int = 0
    remaining: tuple[str, ...] = ()


def suggest(
    package: str,
    version: str,
    alerts: Sequence[tuple[Alert, AdvisoryFacts | None]],
    known: Sequence[AdvisoryFacts],
) -> Suggestion:
    """``alerts``: the package's alerts with their facts; an alert without facts is never
    counted as cleared. ``known``: the facts of every vulnerability of the package."""
    nothing = Suggestion(package=package, version=version, to=None, alerts=len(alerts))
    found = upgrade(package, version, known, [facts for _, facts in alerts if facts])
    if found is None:
        return nothing
    target = Version(found.to)
    cleared = [a for a, facts in alerts if facts and not facts.affects(target)]
    return nothing.model_copy(
        update={
            "to": found.to,
            "clears": len(cleared),
            "clears_called": sum(a.verdict == "CALLED" for a in cleared),
            "remaining": found.remaining,
        }
    )


def order(suggestions: Iterable[Suggestion]) -> list[Suggestion]:
    """The upgrades that clear the most CALLED alerts first, then the most alerts."""
    return sorted(suggestions, key=lambda s: (-s.clears_called, -s.clears, s.package, s.version))


def describe(suggestion: Suggestion) -> str:
    """What the upgrade does, in words: ``clears 3 alerts, 2 of them CALLED``."""
    s = suggestion
    if s.to is None:
        return (
            f"no version that the advisories name as fixed clears "
            f"{'its alert' if s.alerts == 1 else f'any of its {s.alerts} alerts'}"
        )
    count = str(s.clears) if s.clears == s.alerts else f"{s.clears} of {s.alerts}"
    text = f"clears {count} alert{'s' if s.alerts != 1 else ''}"
    if s.clears_called:
        text += ", CALLED" if s.clears == s.clears_called == 1 else f", {s.clears_called} CALLED"
    if s.remaining:
        one = len(s.remaining) == 1
        text += (
            f"; {len(s.remaining)} known vulnerabilit{'y' if one else 'ies'} still "
            f"affect{'s' if one else ''} it"
        )
    return text
