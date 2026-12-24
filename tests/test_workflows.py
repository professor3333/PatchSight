"""The workflows and the Action keep the supply-chain rules of the architecture doc.

Every third-party action is pinned to a full commit SHA with its release in a comment, so a
moved tag can't change what runs. Every workflow starts with read-only permissions, and each
write permission a job adds says on its line why it needs it.
"""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
FILES = [*sorted((ROOT / ".github" / "workflows").glob("*.yml")), ROOT / "action.yml"]
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<target>\S+)(?P<rest>.*)$")
PINNED = re.compile(r"^[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}$")
WRITE = re.compile(r"^\s+[a-z-]+:\s*write\b(?P<rest>.*)$")


def _document(path: Path) -> dict[Any, Any]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def _steps(document: dict[Any, Any]) -> list[dict[str, Any]]:
    if "jobs" in document:
        return [s for job in document["jobs"].values() for s in job.get("steps", [])]
    return list(document["runs"].get("steps", []))


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_commit(path: Path) -> None:
    lines = [m for line in path.read_text(encoding="utf-8").splitlines() if (m := USES.match(line))]
    # The line scan below reads comments, which YAML drops; check that it saw every step.
    steps = [s["uses"] for s in _steps(_document(path)) if "uses" in s]
    assert [m["target"] for m in lines] == steps
    for match in lines:
        target = match["target"]
        if target.startswith("./"):
            continue  # this repository's own Action, at the commit being tested
        assert PINNED.match(target), f"{target} is not pinned to a full commit SHA"
        assert re.search(r"#\s*v\d", match["rest"]), f"{target} has no release comment"


@pytest.mark.parametrize("path", FILES[:-1], ids=lambda p: p.name)
def test_workflows_start_read_only(path: Path) -> None:
    permissions = _document(path).get("permissions")
    assert isinstance(permissions, dict), "no top-level permissions block"
    assert all(level in {"read", "none"} for level in permissions.values()), permissions


@pytest.mark.parametrize("path", FILES[:-1], ids=lambda p: p.name)
def test_every_write_permission_says_why(path: Path) -> None:
    for line in path.read_text(encoding="utf-8").splitlines():
        if match := WRITE.match(line):
            assert "#" in match["rest"], f"no reason given: {line.strip()}"


def test_the_scorecard_workflow_keeps_the_publishing_rules() -> None:
    # The Scorecard API refuses results from a workflow that breaks these, which would stop
    # the badge from updating; see .github/workflows/scorecard.yml.
    path = ROOT / ".github" / "workflows" / "scorecard.yml"
    document = _document(path)
    assert not {"env", "defaults"} & document.keys()
    assert document["permissions"] == {}
    (job,) = document["jobs"].values()
    assert not {"env", "defaults", "container", "services"} & job.keys()
    assert job["runs-on"] == "ubuntu-latest"
    approved = {
        "actions/checkout",
        "actions/upload-artifact",
        "github/codeql-action/upload-sarif",
        "ossf/scorecard-action",
        "step-security/harden-runner",
    }
    assert all("run" not in step for step in job["steps"])
    assert {step["uses"].split("@")[0] for step in job["steps"]} <= approved
    assert job["permissions"] == {"security-events": "write", "id-token": "write"}


def test_the_architecture_doc_lists_every_workflow() -> None:
    text = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    rows = set(re.findall(r"^\| \[`([\w-]+\.yml)`\]\(\.\./\.github/workflows/\1\)", text, re.M))
    assert rows == {path.name for path in FILES[:-1]}
