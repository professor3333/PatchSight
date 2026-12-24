"""The README documents every command: the CLI's in its usage, the pipeline's in the reference."""

import re
from pathlib import Path
from typing import Any

import typer

from patchsight.cli import app as cli
from patchsight.pipeline.__main__ import app as pipeline

README = (Path(__file__).resolve().parent.parent / "README.md").read_text("utf-8")


def _names(app: typer.Typer) -> list[str]:
    """Every command path, groups spelt out: ``scan``, ``db update``."""
    found = []

    def walk(command: Any, prefix: str) -> None:  # Typer ships its own copy of Click
        if hasattr(command, "commands"):
            for name, sub in command.commands.items():
                walk(sub, f"{prefix}{name} ")
        else:
            found.append(prefix.strip())

    walk(typer.main.get_command(app), "")
    return found


def test_every_cli_command_appears_in_the_usage() -> None:
    commands = _names(cli)
    assert {"scan", "explain", "db update"} <= set(commands)
    for command in commands:
        assert f"patchsight {command} " in README, command


def test_every_pipeline_command_is_in_the_reference() -> None:
    start = README.index("<summary><b>Pipeline command reference</b></summary>")
    reference = README[start : README.index("</details>", start)]
    listed = set(re.findall(r"`([a-z0-9-]+)`", reference))
    commands = _names(pipeline)
    assert len(commands) > 60
    assert sorted(set(commands) - listed) == []
