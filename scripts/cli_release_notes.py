"""The GitHub release notes for a CLI version, from its section of CHANGELOG.md.

    python3 -I scripts/cli_release_notes.py 0.14.0 > notes.md

release.yml runs this in its build job, before anything is published, so a tag whose version
has no dated changelog section stops there. Relative links become links into the repository at
the tag, since release notes are read on another page. Stdlib only.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHANGELOG = ROOT / "CHANGELOG.md"
REPOSITORY = "https://github.com/professor3333/PatchSight"
HEADING = re.compile(r"^## \[(?P<version>[^\]]+)\](?: - (?P<date>\d{4}-\d{2}-\d{2}))?$", re.M)
RELATIVE = re.compile(r"\]\((?![a-z][a-z0-9+.-]*:|#)([^)\s]+)\)")


def section(text: str, version: str) -> tuple[str, str]:
    """(date, body) of the version's section; SystemExit when it is missing, undated or empty."""
    headings = list(HEADING.finditer(text))
    for index, heading in enumerate(headings):
        if heading["version"] != version:
            continue
        if not heading["date"]:
            raise SystemExit(f"CHANGELOG.md: the section for {version} has no date")
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        body = text[heading.end() : end]
        body = re.split(r"^\[[^\]]+\]: ", body, maxsplit=1, flags=re.M)[0].strip()
        if not body:
            raise SystemExit(f"CHANGELOG.md: the section for {version} is empty")
        return heading["date"], body
    raise SystemExit(f"CHANGELOG.md has no section for {version}: add one before tagging")


def notes(text: str, version: str) -> str:
    _, body = section(text, version)
    tree = f"{REPOSITORY}/blob/v{version}/"
    body = RELATIVE.sub(lambda m: f"]({tree}{m[1]})", body)
    return (
        f"Install with `pip install patchsight=={version}`, then run `patchsight db update`.\n\n"
        f"{body}\n\n"
        f"Every release is in the [changelog]({tree}CHANGELOG.md).\n"
    )


def main(argv: list[str]) -> None:
    if len(argv) != 1:
        raise SystemExit("usage: cli_release_notes.py <version>")
    sys.stdout.write(notes(CHANGELOG.read_text("utf-8"), argv[0].removeprefix("v")))


if __name__ == "__main__":
    main(sys.argv[1:])
