"""Parse ``Pipfile.lock`` (pipenv): the packages of ``default`` and then ``develop``.

A release from an index has ``"version": "==X"``. A VCS source (``git``, ``hg``, ``svn`` or
``bzr``), a ``path`` and a ``file`` (a URL or local archive) have no PyPI release version, so
they are listed as unpinned, with the reason. Development packages are read too, as for
the other lockfiles: they are installed wherever tests run.

The file is JSON, whose standard parser does not say where a key is, so ``_key_lines``
walks the text once to find the line of each package's key, however the file is laid out.
"""

import json
import re
from pathlib import Path
from typing import Any

from patchsight.names import canonical_package_name
from patchsight.scan.lockfiles import Dependency

SECTIONS = ("default", "develop")
VCS = ("git", "hg", "svn", "bzr")
_PIN = re.compile(r"==\s*([^\s=*,;]+)")


def _key_lines(text: str) -> dict[tuple[str, str], int]:
    """The line of each key directly inside a top-level ``default`` or ``develop`` object.

    Lines are counted at "\\n" only: JSON allows no raw newline inside a string, and a
    line separator such as U+2028, which it does allow there, ends no line."""
    found: dict[tuple[str, str], int] = {}
    opened: list[str | None] = []  # the key that opened each enclosing object, None for [
    key: str | None = None
    line, index = 1, 0
    while index < len(text):
        char = text[index]
        if char == "\n":
            line += 1
        elif char == '"':
            end = index + 1
            while text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            after = end + 1
            while after < len(text) and text[after] in " \t\r\n":
                after += 1
            if after < len(text) and text[after] == ":":  # a key, not a value
                key = json.loads(text[index : end + 1])
                if len(opened) == 2 and opened[1] in SECTIONS:
                    found.setdefault((opened[1], key), line)
            index = end  # the closing quote; a string holds no newline to count
        elif char in "{[":
            opened.append(key if char == "{" else None)
            key = None
        elif char in "}]":
            opened.pop()
        index += 1
    return found


def _reason(entry: dict[str, Any]) -> str | None:
    for vcs in VCS:
        if vcs in entry:
            return f"{vcs} source"
    if "path" in entry:
        return "local path source"
    if "file" in entry:
        remote = str(entry["file"]).startswith(("http://", "https://"))
        return "URL source" if remote else "local file source"
    return None


def parse(path: Path) -> list[Dependency]:
    text = path.read_text(encoding="utf-8")
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError(f"{path} is not valid JSON: {error}") from None
    if not isinstance(document, dict) or not any(s in document for s in SECTIONS):
        raise ValueError(f"{path} has no 'default' or 'develop' section, as a Pipfile.lock has")
    lines = _key_lines(text)
    found: list[Dependency] = []
    for section in SECTIONS:
        packages = document.get(section, {})
        if not isinstance(packages, dict):
            raise ValueError(f"{path} has a '{section}' section that is not an object")
        for name, entry in packages.items():
            entry = entry if isinstance(entry, dict) else {}
            reason = _reason(entry)
            pin = _PIN.fullmatch(str(entry.get("version", "")).strip())
            if reason is None and pin is None:
                reason = "no exact version in the lockfile"
            found.append(
                Dependency(
                    name=canonical_package_name(name),
                    raw_name=name,
                    version=None if reason or pin is None else pin.group(1),
                    source=path.as_posix(),
                    line=lines.get((section, name), 0),
                    unpinned_reason=reason,
                )
            )
    return found
