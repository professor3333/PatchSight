"""Parse ``pdm.lock``: every package, with its source when it is not a release.

PDM writes a release from an index with its ``files`` and no source key. A VCS source
(``git``, ``hg``, ``svn`` or ``bzr``), a ``path`` and a ``url`` have no PyPI release version,
though PDM still records the version their metadata gives, so they are listed as unpinned.
A package with extras is written again under the same name and version, with ``extras``:
each entry is read, and the scan reports the alerts of that version once.
"""

from pathlib import Path
from typing import Any

from patchsight.scan.lockfiles import Dependency, toml_lock

VCS = ("git", "hg", "svn", "bzr")


def _reason(package: dict[str, Any]) -> str | None:
    for vcs in VCS:
        if vcs in package:
            return f"{vcs} source"
    if "path" in package:
        return "local path source"
    if "url" in package:
        return "local file source" if str(package["url"]).startswith("file:") else "URL source"
    return None


def parse(path: Path) -> list[Dependency]:
    return toml_lock.parse(path, _reason)
