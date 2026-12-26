"""Shared reading for TOML lockfiles that list their packages as an array of tables:
``[[package]]`` in uv.lock, poetry.lock and pdm.lock, ``[[packages]]`` in pylock.toml."""

import re
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from patchsight.names import canonical_package_name
from patchsight.scan.lockfiles import Dependency


def _header(table: str) -> re.Pattern[str]:
    """A ``[[table]]`` header as TOML allows it: spaces inside the brackets, a quoted key, a
    comment."""
    key = re.escape(table)
    return re.compile(rf"""^\s*\[\[\s*(?:{key}|"{key}"|'{key}')\s*\]\]\s*(?:#.*)?$""")


def parse(
    path: Path,
    unpinned_reason: Callable[[dict[str, Any]], str | None],
    table: str = "package",
    check: Callable[[dict[str, Any]], str | None] | None = None,
) -> list[Dependency]:
    """Each ``[[table]]`` as a dependency; ``unpinned_reason`` says why one has no PyPI
    release version (None when it has one). Lines point at each package's header.

    ``check`` reads the whole document first and returns a problem that makes the file
    unreadable (such as an unsupported format version), or None."""
    text = path.read_text(encoding="utf-8")
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"{path} is not valid TOML: {error}") from None
    problem = check(document) if check is not None else None
    if problem is not None:
        raise ValueError(f"{path} {problem}")
    packages = document.get(table, [])
    header = _header(table)
    # TOML ends a line only at "\n" (read_text has turned "\r\n" into it). splitlines() would
    # also break inside a string at U+2028, U+2029 or U+0085, which TOML allows there.
    headers = [n for n, line in enumerate(text.split("\n"), 1) if header.match(line)]
    found: list[Dependency] = []
    for index, package in enumerate(packages):
        name = str(package.get("name", ""))
        version = package.get("version")
        reason = unpinned_reason(package)
        if reason is None and not version:
            reason = "no version in the lockfile"
        found.append(
            Dependency(
                name=canonical_package_name(name),
                raw_name=name,
                version=None if reason else str(version),
                source=path.as_posix(),
                line=headers[index] if index < len(headers) else 0,
                unpinned_reason=reason,
            )
        )
    return found
