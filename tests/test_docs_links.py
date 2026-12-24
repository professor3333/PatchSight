"""Every relative link in the committed Markdown resolves: the file exists, and an anchor names
a heading in it, slugged the way GitHub slugs headings.

Links to other hosts are not fetched (tests run offline). The PyPI description, shown away
from the repository, must link only absolute URLs, and those back into the repository must
resolve. Code blocks and inline code are skipped, and so are the reachability and smoke
fixtures, which are programs, not documents.
"""

import re
import shutil
import subprocess
from functools import cache
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parents[1]
SKIP = ("tests/fixtures/",)
LINK = re.compile(
    r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)"  # [text](target "title"), ![alt](target)
    r"|(?:src|href|srcset)=\"([^\"]+)\""  # <img src="...">, <a href="...">, <source srcset>
)
FENCE = re.compile(r"^```.*?^```", re.S | re.M)
INLINE = re.compile(r"`[^`\n]*`")


def _documents() -> list[Path]:
    git = shutil.which("git")
    if git is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    listed = subprocess.run(
        [git, "ls-files", "*.md"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.split()
    return [ROOT / name for name in listed if not name.startswith(SKIP)]


def slug(heading: str) -> str:
    """GitHub's anchor for a heading: links and markup dropped, lower case, punctuation
    removed, spaces to hyphens."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"<[^>]+>", "", text).replace("`", "").replace("*", "").strip().lower()
    return re.sub(r"[^\w\- ]", "", text).replace(" ", "-")


@cache
def anchors(path: Path) -> frozenset[str]:
    text = FENCE.sub("", path.read_text("utf-8"))
    seen: dict[str, int] = {}
    found = set(re.findall(r'<a (?:name|id)="([^"]+)"', text))
    for heading in re.findall(r"^#{1,6}\s+(.*?)\s*#*\s*$", text, re.M):
        base = slug(heading)
        count = seen.get(base, 0)
        seen[base] = count + 1
        found.add(base if count == 0 else f"{base}-{count}")  # GitHub numbers repeats
    return frozenset(found)


def _heading_anchor(destination: Path, fragment: str) -> bool:
    """Whether the fragment should name a heading: a Markdown file's, not a line (L12)."""
    return (
        bool(fragment)
        and destination.suffix == ".md"
        and not re.fullmatch(r"L\d+(-L\d+)?", fragment)
    )


def broken(document: Path) -> list[str]:
    problems = []
    text = INLINE.sub("", FENCE.sub("", document.read_text("utf-8")))
    for match in LINK.finditer(text):
        target = match.group(1) or match.group(2)
        if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("//"):
            continue  # another host, or mailto:
        path, _, fragment = target.partition("#")
        destination = (document.parent / unquote(path)).resolve() if path else document
        if not destination.exists():
            problems.append(f"{target}: no such file")
        elif _heading_anchor(destination, fragment) and fragment not in anchors(destination):
            problems.append(f"{target}: no heading #{fragment}")
    return problems


def test_slugs_follow_github() -> None:
    assert slug("Results at a glance") == "results-at-a-glance"
    assert slug("E7: Locating a fix commit the advisory does not link") == (
        "e7-locating-a-fix-commit-the-advisory-does-not-link"
    )
    assert slug("Review sample (20 of 21, seed 20261121)") == "review-sample-20-of-21-seed-20261121"
    assert slug("`patchsight vex`: OpenVEX") == "patchsight-vex-openvex"
    parked = "amendment-2026-12-17-the-tier-is-parked"
    assert slug("Amendment, 2026-12-17: the tier is parked") == parked


def test_every_relative_link_resolves() -> None:
    documents = _documents()
    assert len(documents) > 100  # the whole set, not an empty listing
    problems = {str(d.relative_to(ROOT)): p for d in documents if (p := broken(d))}
    assert not problems, problems


REPOSITORY = "https://github.com/professor3333/PatchSight"


def repository_link(target: str) -> str | None:
    """Why a link into this repository from outside it would break, or None. A file under
    ``blob/main/`` must exist (with its heading, for an anchor), a bare anchor must name a
    README heading, and a workflow badge or page must name a workflow."""
    rest = target.removeprefix(REPOSITORY)
    path, _, fragment = rest.partition("#")
    if path in ("", "/"):
        destination = ROOT / "README.md"
    elif path.startswith("/blob/main/"):
        destination = ROOT / unquote(path.removeprefix("/blob/main/"))
    elif path.startswith("/actions/workflows/"):
        workflow = path.removeprefix("/actions/workflows/").removesuffix("/badge.svg")
        destination = ROOT / ".github" / "workflows" / workflow
    else:
        return None  # issues, releases: pages GitHub makes, not files
    if not destination.exists():
        return f"{target}: no such file"
    if _heading_anchor(destination, fragment) and fragment not in anchors(destination):
        return f"{target}: no heading #{fragment}"
    return None


def test_the_pypi_description_links_only_absolute_urls_that_resolve() -> None:
    """PyPI shows docs/pypi.md away from the repository, so a relative link there breaks, and a
    link back into the repository must name a file and heading that exist on main."""
    text = INLINE.sub("", FENCE.sub("", (ROOT / "docs" / "pypi.md").read_text("utf-8")))
    targets = [m.group(1) or m.group(2) for m in LINK.finditer(text)]
    assert len(targets) > 20
    assert [t for t in targets if not t.startswith("https://")] == []
    inside = [
        t for t in targets if t == REPOSITORY or t.startswith((f"{REPOSITORY}/", f"{REPOSITORY}#"))
    ]
    assert len(inside) > 10
    assert [problem for t in inside if (problem := repository_link(t))] == []


@pytest.mark.parametrize(
    ("target", "problem"),
    [
        (f"{REPOSITORY}#quick-start", None),
        (f"{REPOSITORY}#no-such-heading", "no heading"),
        (f"{REPOSITORY}/blob/main/docs/evaluation.md#python-gold-set-f1", None),
        (f"{REPOSITORY}/blob/main/docs/gone.md", "no such file"),
        (f"{REPOSITORY}/actions/workflows/ci.yml/badge.svg", None),
        (f"{REPOSITORY}/actions/workflows/gone.yml", "no such file"),
        (f"{REPOSITORY}/releases", None),
    ],
)
def test_repository_links_are_checked(target: str, problem: str | None) -> None:
    found = repository_link(target)
    assert (found is None) if problem is None else (found is not None and problem in found)
