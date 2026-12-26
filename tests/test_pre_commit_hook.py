""".pre-commit-hooks.yaml: the hook other repositories use runs a real scan command, on the
files a scan reads. The workflow action-smoke.yml runs it with pre-commit itself."""

import re
import shlex
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from patchsight.cli import app

ROOT = Path(__file__).resolve().parents[1]
# The manifest keys pre-commit reads (https://pre-commit.com/#new-hooks); any other is a typo.
KEYS = {"id", "name", "entry", "language", "files", "exclude", "types", "types_or",
        "exclude_types", "always_run", "fail_fast", "verbose", "pass_filenames",
        "require_serial", "description", "language_version", "minimum_pre_commit_version",
        "args", "stages"}  # fmt: skip


@pytest.fixture(scope="module")
def hook() -> dict[str, Any]:
    hooks = yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    assert [h["id"] for h in hooks] == ["patchsight"]
    found: dict[str, Any] = hooks[0]
    return found


def test_the_hook_uses_only_keys_pre_commit_knows(hook: dict[str, Any]) -> None:
    assert set(hook) <= KEYS
    assert {"id", "name", "entry", "language"} <= set(hook)
    assert hook["language"] == "python"  # installs this package, as pip install would
    assert hook["pass_filenames"] is False  # a scan reads the whole project, not some files


def test_the_entry_and_its_arguments_are_real_scan_options(hook: dict[str, Any]) -> None:
    command = shlex.split(hook["entry"])
    assert command[:2] == ["patchsight", "scan"]
    # Click refuses an unknown option before it prints the help.
    result = CliRunner().invoke(app, [*command[1:], *hook["args"], "--help"])
    assert result.exit_code == 0, result.output
    assert "--update-db" in command
    assert hook["args"] == ["--fail-on", "called"]


@pytest.mark.parametrize(
    ("path", "runs"),
    [
        ("requirements.txt", True),
        ("requirements-dev.txt", True),
        ("requirements/prod.txt", True),
        ("services/api/requirements.txt", True),
        ("uv.lock", True),
        ("poetry.lock", True),
        ("pylock.toml", True),
        ("pylock.dev.toml", True),
        ("services/api/pylock.toml", True),
        ("pdm.lock", True),
        ("services/api/pdm.lock", True),
        ("pylock.toml.bak", False),
        ("pdm.lock.bak", False),
        ("pylock.a.b.toml", False),
        ("app/models.py", True),
        ("README.txt", False),
        ("notes/requirements.md", False),
        ("Pipfile.lock", True),
        ("Pipfile", False),
        ("package-lock.json", False),
        ("app/models.pyc", False),
    ],
)
def test_the_hook_runs_when_a_lockfile_or_python_file_changes(
    hook: dict[str, Any], path: str, runs: bool
) -> None:
    assert bool(re.search(hook["files"], path)) is runs
