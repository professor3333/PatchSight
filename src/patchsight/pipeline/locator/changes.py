"""Whether two commits make the same change (ADR 0020), from their diffs alone.

A fix is often committed more than once: to the main branch and, cherry-picked, to a release
branch, or as a branch commit and its squashed merge. Records are built from the definitions a
fix changes, so two such commits give the same record. The test is the share of one commit's
changed lines in non-test Python source (file name, added or removed, the line's text) that
the other makes too.
"""

from patchsight.pipeline.diffs.github import ChangeSet
from patchsight.pipeline.diffs.paths import classify_path

SAME_CHANGE = 0.9  # declared in ADR 0020, before the evaluation it scores

Line = tuple[str, str, str]  # (file name, "+" or "-", the line's text, stripped)


def python_lines(change: ChangeSet) -> frozenset[Line]:
    """The added and removed lines a commit makes in non-test Python source, blank ones left
    out. Files are named by their last path part, so a move between directories still
    matches."""
    lines: set[Line] = set()
    for changed in change.files:
        if classify_path(changed.filename) != "python" or not changed.patch:
            continue
        name = changed.filename.rsplit("/", 1)[-1]
        for line in changed.patch.split("\n"):
            text = line[1:].strip()
            if line[:1] in ("+", "-") and not line.startswith(("+++", "---")) and text:
                lines.add((name, line[0], text))
    return frozenset(lines)


def covers(other: frozenset[Line], reference: frozenset[Line], share: float = SAME_CHANGE) -> bool:
    """Whether ``other`` makes at least ``share`` of the lines ``reference`` changes."""
    return bool(reference) and len(other & reference) >= share * len(reference)
