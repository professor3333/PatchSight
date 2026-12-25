"""Text files are read and written as UTF-8, never in the platform's encoding.

Without an explicit encoding, Python uses the locale's: cp1252 on most Windows systems. The
reports and evaluation sets are UTF-8 ("—", "→"), so on Windows they would be read wrongly,
and a write could fail outright. ruff's PLW1514 sees only calls on a ``Path(...)`` literal,
so this checks every call on any object, in the code that ships and runs.
"""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKED = ("src", "scripts")
# Modules whose open() is not a text file: a tar mode such as "r:*" has no "b".
NOT_FILES = frozenset({"tarfile", "webbrowser"})


def _mode(node: ast.Call, position: int) -> ast.expr | None:
    given = [k.value for k in node.keywords if k.arg == "mode"]
    if given:
        return given[0]
    return node.args[position] if len(node.args) > position else None


def _text_mode(mode: ast.expr | None) -> bool:
    """No mode, or a literal one without ``b``; a mode computed at run time is not judged."""
    if mode is None:
        return True
    return isinstance(mode, ast.Constant) and isinstance(mode.value, str) and "b" not in mode.value


def _missing(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name):  # open(file, mode, buffering, encoding)
        return func.id == "open" and _text_mode(_mode(node, 1)) and len(node.args) < 4
    if not isinstance(func, ast.Attribute):
        return False
    if func.attr == "read_text":
        return not node.args
    if func.attr == "write_text":
        return len(node.args) < 2
    if func.attr != "open" or (isinstance(func.value, ast.Name) and func.value.id in NOT_FILES):
        return False
    # Path.open(mode, buffering, encoding). Only a literal mode is judged, so zipfile's
    # archive.open(name) and the like are left alone.
    first = node.args[0] if node.args else None
    literal = first is None or isinstance(first, ast.Constant)
    return literal and _text_mode(_mode(node, 0)) and len(node.args) < 3


def unspecified(tree: ast.AST) -> list[int]:
    """Lines of read_text, write_text and open calls in text mode with no encoding."""
    return sorted(
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and not any(k.arg == "encoding" for k in node.keywords)
        and _missing(node)
    )


def test_the_check_finds_each_kind_of_call() -> None:
    source = "\n".join([
        "p.read_text()",
        "p.read_text('utf-8')",
        "p.read_text(encoding='utf-8')",
        "p.write_text(s)",
        "p.write_text(s, 'utf-8')",
        "open(f)",
        "open(f, 'rb')",
        "open(f, 'w', encoding='utf-8')",
        "p.open('w')",
        "p.open('rb')",
        "archive.open(name)",
        "webbrowser.open(url)",
        "tarfile.open(fileobj=f, mode='r:*')",
        "p.write_bytes(b)",
    ])  # fmt: skip
    assert unspecified(ast.parse(source)) == [1, 4, 6, 9]


def test_shipped_code_names_its_text_encoding() -> None:
    found = [
        f"{path.relative_to(ROOT).as_posix()}:{line}"
        for folder in CHECKED
        for path in sorted((ROOT / folder).rglob("*.py"))
        for line in unspecified(ast.parse(path.read_text(encoding="utf-8")))
    ]
    assert found == [], 'pass encoding="utf-8"'
