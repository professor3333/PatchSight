"""Parse ``pylock.toml`` (PEP 751): every package, with its source when it is not a release.

A package installed from an sdist or wheels carries its release version, from PyPI or another
index. A ``vcs`` or ``directory`` source is a source tree, which PEP 751 locks without a
version, and an ``archive`` is a file named by URL or path rather than a release on an index;
sdists and wheels given only by a local path, with no index, are local files too. All of
those are listed as unpinned, with the reason.

One name may appear more than once, for example once per environment marker: each entry is a
dependency, so every version the lockfile can install is checked.

PEP 751 requires a tool to raise an error on a major ``lock-version`` it does not support, so
a file without ``lock-version = "1.x"`` is refused rather than read in part.
"""

from pathlib import Path
from typing import Any

from patchsight.scan.lockfiles import Dependency, toml_lock

SUPPORTED_MAJOR = "1"


def _check(document: dict[str, Any]) -> str | None:
    version = document.get("lock-version")
    if version is None:
        return "has no lock-version, which a pylock.toml file (PEP 751) must have"
    if not isinstance(version, str) or version.split(".")[0] != SUPPORTED_MAJOR:
        return f"has lock-version {version!r}; PatchSight reads lock-version 1 (PEP 751)"
    if not isinstance(document.get("packages", []), list):
        return "has a 'packages' key that is not an array of tables"
    return None


def _reason(package: dict[str, Any]) -> str | None:
    vcs = package.get("vcs")
    if vcs is not None:
        kind = str(vcs.get("type", "")).strip() if isinstance(vcs, dict) else ""
        return f"{kind or 'VCS'} source"
    if "directory" in package:
        return "local path source"
    archive = package.get("archive")
    if archive is not None:
        url = archive.get("url") if isinstance(archive, dict) else None
        return "URL source" if url else "local file source"
    sdist = package.get("sdist")
    files = ([sdist] if isinstance(sdist, dict) else []) + [
        w for w in package.get("wheels") or [] if isinstance(w, dict)
    ]
    if files and "index" not in package and not any(f.get("url") for f in files):
        return "local file source"
    return None


def parse(path: Path) -> list[Dependency]:
    return toml_lock.parse(path, _reason, table="packages", check=_check)
