"""The README's example scan: real ``patchsight scan`` output on a small committed project.

``scan-demo`` copies ``docs/demo/`` to a scratch directory, writes its lockfile out as
requirements.txt, runs the installed ``patchsight scan .`` there against a given database,
and writes the output three ways: ``docs/assets/scan-demo.txt`` as printed,
``docs/assets/scan-demo.svg`` drawn as a terminal window, and the README section between its
markers. The SVG and the README section are pure functions of the text, so a test checks all
three agree without a network or a database. Regenerate at each CLI release.

The scan queries OSV, as every scan does; it sends package names and versions only.
"""

import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
from pathlib import Path
from xml.sax.saxutils import escape

DEMO = Path("docs/demo")
TEXT = Path("docs/assets/scan-demo.txt")
SVG = Path("docs/assets/scan-demo.svg")
README = Path("README.md")
START, END = "<!-- scan-demo:start -->", "<!-- scan-demo:end -->"
COMMAND = "patchsight scan ."

COLUMNS = 110  # a terminal this wide; longer lines wrap at a space
FONT_SIZE = 13
LINE_HEIGHT = 18
CHAR_WIDTH = 7.9  # an upper bound for common monospace fonts at 13 px, so nothing overflows
PAD = 20
TITLE_BAR = 34
FONTS = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"
COLOURS = {"background": "#0d1117", "bar": "#161b22", "text": "#e6edf3", "prompt": "#3fb950"}
DOTS = ("#ff5f57", "#febc2e", "#28c840")


class DemoError(RuntimeError):
    """The demo could not be scanned."""


def scan(root: Path, database: Path, timeout: float = 300) -> str:
    """The text ``patchsight scan .`` prints for the demo project, run with the CLI installed
    next to this interpreter."""
    cli = Path(sys.executable).with_name("patchsight")
    if not cli.exists():
        raise DemoError(f"no patchsight command next to {sys.executable}")
    lockfile = tomllib.loads((root / DEMO / "demo.toml").read_text("utf-8"))["lockfile"]
    with tempfile.TemporaryDirectory(prefix="patchsight-demo-") as scratch:
        project = Path(scratch) / "demo"
        shutil.copytree(root / DEMO, project, ignore=shutil.ignore_patterns("demo.toml"))
        (project / "requirements.txt").write_text(lockfile.lstrip("\n"), "utf-8")
        done = subprocess.run(  # noqa: S603 (a fixed command: this package's own CLI)
            [str(cli), "scan", ".", "--db", str(database.resolve())],
            cwd=project, capture_output=True, text=True, timeout=timeout, check=False,
        )  # fmt: skip
    if done.returncode not in (0, 1):  # 1 is a --fail-on result, not used here
        raise DemoError(f"patchsight scan exited {done.returncode}: {done.stderr.strip()}")
    return done.stdout.rstrip("\n") + "\n"


def wrap(line: str, columns: int = COLUMNS) -> list[str]:
    """A line as a terminal this wide shows it, broken at spaces, continuations indented
    like the line itself."""
    if len(line) <= columns:
        return [line]
    indent = line[: len(line) - len(line.lstrip(" "))]
    return textwrap.wrap(
        line,
        width=columns,
        subsequent_indent=indent,
        break_on_hyphens=False,
        drop_whitespace=True,
    ) or [""]  # only spaces: a blank row


def render_svg(output: str, command: str = COMMAND, columns: int = COLUMNS) -> str:
    """The output in a terminal window, after the command that printed it."""
    lines = [row for line in output.rstrip("\n").split("\n") for row in wrap(line, columns)]
    width = round(2 * PAD + columns * CHAR_WIDTH)
    height = TITLE_BAR + PAD + (len(lines) + 1) * LINE_HEIGHT + PAD
    x, y0 = PAD, TITLE_BAR + PAD + FONT_SIZE
    rows = [
        f'<text x="{x}" y="{y0}"><tspan class="prompt">$</tspan> '
        f'<tspan class="command">{escape(command)}</tspan></text>'
    ]
    for n, line in enumerate(lines, 1):
        if line:
            rows.append(f'<text x="{x}" y="{y0 + n * LINE_HEIGHT}">{escape(line)}</text>')
    dots = "".join(
        f'<circle cx="{PAD + 6 + 20 * i}" cy="{TITLE_BAR // 2}" r="6" fill="{colour}"/>'
        for i, colour in enumerate(DOTS)
    )
    summary = escape(output.split("\n", 1)[0])
    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">',
            f'<title id="title">$ {escape(command)}</title>',
            f'<desc id="desc">PatchSight scan of a small example project. {summary}</desc>',
            "<style>",
            f"text {{ font-family: {FONTS}; font-size: {FONT_SIZE}px; "
            f"fill: {COLOURS['text']}; white-space: pre; }}",
            f".prompt {{ fill: {COLOURS['prompt']}; font-weight: 600; }}",
            ".command { font-weight: 600; }",
            "</style>",
            f'<rect width="{width}" height="{height}" rx="10" fill="{COLOURS["background"]}"/>',
            f'<path d="M0 10a10 10 0 0 1 10-10h{width - 20}a10 10 0 0 1 10 10v{TITLE_BAR - 10}'
            f'h-{width}z" fill="{COLOURS["bar"]}"/>',
            dots,
            f'<g xml:space="preserve">{"".join(rows)}</g>',
            "</svg>",
            "",
        ]
    )


def readme_section(output: str) -> str:
    """What goes between the README's markers: the window, then the same text."""
    return "\n".join(
        [
            START,
            f'<img src="{SVG.as_posix()}" alt="Terminal: patchsight scan of the example project. '
            f'The text follows in the collapsed section below." width="100%">',
            "",
            "<details>",
            "<summary>The same output as text</summary>",
            "",
            "```text",
            output.rstrip("\n"),
            "```",
            "",
            "</details>",
            END,
        ]
    )


def fill(page: str, section: str) -> str:
    """The page with the text between the markers replaced."""
    start, end = page.find(START), page.find(END)
    if start < 0 or end < start:
        raise ValueError(f"the page has no {START} … {END} section")
    return page[:start] + section + page[end + len(END) :]


def write(root: Path, output: str) -> None:
    """The text, the SVG and the README section, from one scan's output."""
    (root / TEXT).write_text(output, "utf-8")
    (root / SVG).write_text(render_svg(output), "utf-8")
    readme = root / README
    readme.write_text(fill(readme.read_text("utf-8"), readme_section(output)), "utf-8")
