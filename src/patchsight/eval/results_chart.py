"""The README's headline chart: F1 on the Dunlap Go benchmark, PatchSight against its baselines.

``results-chart`` reads the committed reports (the extraction run, which carries ChangedFuncs
too, and the keyword baseline) and the paper's published Mixtral result, and draws one
horizontal bar per system as SVG, in a light and a dark variant that the README swaps with
``<picture>``. The SVG is a pure function of those numbers, so a test redraws it from the
committed reports and fails when it is stale.

Design: emphasis, not categories. PatchSight's bar is the accent; the others are context grey.
One value at each bar's tip and a 95% interval where one was measured (the paper published
none). Colours were checked with a palette validator: the accent passes the lightness, chroma
and 3:1 contrast checks on each surface, and the context greys clear 3:1.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from xml.sax.saxutils import escape

from patchsight.eval.metrics import Interval
from patchsight.pipeline.benchmarks import dunlap
from patchsight.pipeline.benchmarks.extraction import ExtractionRun
from patchsight.pipeline.benchmarks.keyword import Report as KeywordReport

REPORTS = Path("docs/reports")
ASSETS = Path("docs/assets")
EXTRACTION = "extraction-dunlap-all-extract-v1-qwen3.8-27b-q4km"  # the headline run
KEYWORD = "keyword-baseline"

Theme = Literal["light", "dark"]
THEMES: tuple[Theme, ...] = ("light", "dark")

# GitHub's own page colours, so the card sits on the README like part of it.
INK = {
    "light": {"surface": "#ffffff", "border": "#d1d9e0", "text": "#1f2328", "muted": "#59636e",
              "grid": "#eaeef2", "baseline": "#c4ccd4", "accent": "#4338ca", "context": "#8c959f"},
    "dark": {"surface": "#0d1117", "border": "#3d444d", "text": "#e6edf3", "muted": "#9198a1",
             "grid": "#21262d", "baseline": "#3d444d", "accent": "#818cf8", "context": "#6e7681"},
}  # fmt: skip
FONT = "system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"

WIDTH = 820
PAD = 24
LABELS = 248  # the column of system names
PLOT_LEFT = PAD + LABELS + 12
PLOT_RIGHT = WIDTH - 84  # room for the value after the longest bar or interval
TOP = 92
ROW = 56
BAR = 20  # thinner than the row: the rest is air
DOMAIN = 0.8  # F1 axis from 0; every value and interval end here is below it
TICKS = (0.0, 0.2, 0.4, 0.6, 0.8)


@dataclass(frozen=True)
class Bar:
    name: str
    note: str
    f1: float
    low: float | None = None  # 95% interval, when one was measured
    high: float | None = None
    ours: bool = False


def bars(root: Path) -> list[Bar]:
    """The systems in the README's headline table, best first, from the committed reports."""
    run = ExtractionRun.model_validate_json(
        (root / REPORTS / f"{EXTRACTION}.json").read_text(encoding="utf-8")
    )
    keyword = KeywordReport.model_validate_json(
        (root / REPORTS / f"{KEYWORD}.json").read_text(encoding="utf-8")
    )
    kw = next(s.keyword for s in keyword.splits if s.benchmark == "dunlap-v1" and s.split == "all")
    ours, base = run.extraction, run.changedfuncs
    found = [
        Bar("PatchSight", "Qwen3.8-27B, 4-bit, prompt not tuned", ours.f1,
            *_interval(ours.f1_ci95), ours=True),
        Bar("Mixtral 8x7B", "best open model in the paper", dunlap.PAPER_BEST_F1),
        Bar("ChangedFuncs", "every changed function, reproduced", base.f1,
            *_interval(base.f1_ci95)),
        Bar("Keyword match", "changed functions the advisory names", kw.f1,
            *_interval(kw.f1_ci95)),
    ]  # fmt: skip
    return sorted(found, key=lambda b: -b.f1)


def _interval(ci: Interval | None) -> tuple[float | None, float | None]:
    return (ci.low, ci.high) if ci is not None else (None, None)


def _described(b: Bar) -> str:
    """The bar as the image's text description says it."""
    text = f"{b.name} ({b.note}) F1 {b.f1:.3f}"
    if b.low is not None and b.high is not None:
        text += f", 95% interval {b.low:.2f} to {b.high:.2f}"
    return text


def _x(value: float) -> float:
    return PLOT_LEFT + (PLOT_RIGHT - PLOT_LEFT) * value / DOMAIN


def _bar_path(x0: float, x1: float, y: float, h: float, r: float = 4) -> str:
    """A bar square at the baseline with 4 px rounded corners at its data end."""
    top, bottom = y, y + h
    return (
        f"M{x0:.1f} {top:.1f}H{x1 - r:.1f}Q{x1:.1f} {top:.1f} {x1:.1f} {top + r:.1f}"
        f"V{bottom - r:.1f}Q{x1:.1f} {bottom:.1f} {x1 - r:.1f} {bottom:.1f}H{x0:.1f}Z"
    )


def render(rows: list[Bar], theme: Theme) -> str:
    """One theme's SVG. Deterministic: the same rows give the same bytes."""
    ink = INK[theme]
    bottom = TOP + ROW * len(rows)
    height = bottom + 84
    description = "; ".join(_described(b) for b in rows)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
        f'viewBox="0 0 {WIDTH} {height}" role="img" aria-labelledby="t d" '
        f'font-family="{FONT}">',
        '<title id="t">F1 on the Dunlap et al. Go benchmark, 280 reports</title>',
        f'<desc id="d">{escape(description)}.</desc>',
        f'<rect x="0.5" y="0.5" width="{WIDTH - 1}" height="{height - 1}" rx="12" '
        f'fill="{ink["surface"]}" stroke="{ink["border"]}"/>',
        f'<text x="{PAD}" y="38" font-size="17" font-weight="600" fill="{ink["text"]}">'
        "Finding the vulnerable functions in a security fix</text>",
        f'<text x="{PAD}" y="61" font-size="13" fill="{ink["muted"]}">'
        "F1 on 280 Go vulnerability reports (Dunlap et al., DIMVA 2024). Higher is better."
        "</text>",
    ]
    for tick in TICKS:  # hairline grid, under the bars
        x = _x(tick)
        colour = ink["baseline"] if tick == 0 else ink["grid"]
        out.append(f'<line x1="{x:.1f}" y1="{TOP - 8}" x2="{x:.1f}" y2="{bottom}" '
                   f'stroke="{colour}" stroke-width="1"/>')  # fmt: skip
        out.append(f'<text x="{x:.1f}" y="{bottom + 20}" font-size="12" text-anchor="middle" '
                   f'fill="{ink["muted"]}" style="font-variant-numeric:tabular-nums">'
                   f"{tick:.1f}</text>")  # fmt: skip
    for i, b in enumerate(rows):
        middle = TOP + ROW * i + ROW / 2 - 4
        weight = "600" if b.ours else "500"
        out.append(f'<text x="{PAD}" y="{middle - 3:.1f}" font-size="14" font-weight="{weight}" '
                   f'fill="{ink["text"]}">{escape(b.name)}</text>')  # fmt: skip
        out.append(f'<text x="{PAD}" y="{middle + 14:.1f}" font-size="12" '
                   f'fill="{ink["muted"]}">{escape(b.note)}</text>')  # fmt: skip
        end = _x(b.f1)
        fill = ink["accent"] if b.ours else ink["context"]
        out.append(f'<path d="{_bar_path(PLOT_LEFT, end, middle - BAR / 2, BAR)}" fill="{fill}"/>')
        reach = end
        if b.low is not None and b.high is not None:
            lo, hi = _x(b.low), _x(b.high)
            reach = max(end, hi)
            whisker = (f"M{lo:.1f} {middle:.1f}H{hi:.1f}M{lo:.1f} {middle - 6:.1f}V{middle + 6:.1f}"
                       f"M{hi:.1f} {middle - 6:.1f}V{middle + 6:.1f}")  # fmt: skip
            # A ring in the surface colour keeps the interval legible where it crosses the bar.
            out.append(f'<path d="{whisker}" fill="none" stroke="{ink["surface"]}" '
                       f'stroke-width="4.5" stroke-linecap="round"/>')  # fmt: skip
            out.append(f'<path d="{whisker}" fill="none" stroke="{ink["text"]}" '
                       f'stroke-width="1.5" stroke-linecap="round"/>')  # fmt: skip
        out.append(f'<text x="{reach + 10:.1f}" y="{middle + 4.5:.1f}" font-size="14" '
                   f'font-weight="{weight}" fill="{ink["text"]}" '
                   f'style="font-variant-numeric:tabular-nums">{b.f1:.3f}</text>')  # fmt: skip
    notes = (
        "Lines: 95% bootstrap intervals, resampling whole reports. Mixtral 8x7B as published,"
        " without an interval.",
        "The other three were measured in this repository; make reproduce rebuilds them offline.",
    )
    for k, note in enumerate(notes):
        out.append(f'<text x="{PAD}" y="{bottom + 50 + 17 * k}" font-size="12" '
                   f'fill="{ink["muted"]}">{escape(note)}</text>')  # fmt: skip
    out.append("</svg>")
    return "\n".join(out) + "\n"


def path(theme: Theme) -> Path:
    return ASSETS / f"results-{theme}.svg"


def write(root: Path) -> list[Path]:
    """Draw both themes from the committed reports; returns the files written."""
    rows = bars(root)
    written = []
    for theme in THEMES:
        target = root / path(theme)
        target.write_text(render(rows, theme), "utf-8")
        written.append(target)
    return written
