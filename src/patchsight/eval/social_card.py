"""The repository's social preview: the picture a shared link to PatchSight shows.

``social-card`` draws ``docs/assets/social-preview.svg`` at 1280 x 640, the size GitHub asks
for, from the same committed numbers as the README's results chart: the name and what it does
on the left, F1 on the Dunlap benchmark on the right. ``scripts/render_social_preview.py``
renders it to the PNG that the repository's settings take, and writes the SVG's SHA-256 into
the PNG, so a test fails when the picture is older than its numbers.

Dark, so it stands out in a feed; the inks and the accent are the dark results chart's, which
passed the palette checks on this surface.
"""

from pathlib import Path
from xml.sax.saxutils import escape

from patchsight.eval.results_chart import ASSETS, FONT, INK, Bar, bars

SVG = ASSETS / "social-preview.svg"
PNG = ASSETS / "social-preview.png"
WIDTH, HEIGHT = 1280, 640
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"
DOMAIN = 0.8  # the results chart's F1 axis
LABEL = {"Mixtral 8x7B": "Mixtral 8x7B, as published"}

# The chart panel, right of the text.
PANEL_X, PANEL_Y, PANEL_W, PANEL_H = 688, 84, 520, 418
PLOT_LEFT, PLOT_RIGHT = PANEL_X + 28, PANEL_X + PANEL_W - 92
ROW, FIRST = 78, 214

# The logo's own drawing (docs/assets/patchsight-logo.svg, a 120 x 120 box), inlined because
# an SVG shown as an image loads nothing else.
LOGO = (
    '<defs><linearGradient id="logo-shield" x1="0" y1="0" x2="0" y2="1">'
    '<stop offset="0" stop-color="#6366F1"/><stop offset="1" stop-color="#4338CA"/>'
    "</linearGradient></defs>"
    '<path d="M60 6 L102 21 V57 C102 85 83 104 60 114 C37 104 18 85 18 57 V21 Z" '
    'fill="url(#logo-shield)"/>'
    '<rect x="34" y="34" width="34" height="7" rx="3.5" fill="#E0E7FF"/>'
    '<rect x="34" y="48" width="26" height="7" rx="3.5" fill="#FCA5A5"/>'
    '<rect x="34" y="62" width="30" height="7" rx="3.5" fill="#6EE7B7"/>'
    '<circle cx="72" cy="66" r="15" fill="none" stroke="#FFFFFF" stroke-width="6"/>'
    '<line x1="83" y1="77" x2="93" y2="87" stroke="#FFFFFF" stroke-width="7" '
    'stroke-linecap="round"/>'
)


def _x(value: float) -> float:
    return PLOT_LEFT + (PLOT_RIGHT - PLOT_LEFT) * value / DOMAIN


def _bar(x0: float, x1: float, y: float, h: float, r: float = 4) -> str:
    """Square at zero, 4 px rounded corners at the data end, as in the results chart."""
    return (
        f"M{x0:.1f} {y:.1f}H{x1 - r:.1f}Q{x1:.1f} {y:.1f} {x1:.1f} {y + r:.1f}"
        f"V{y + h - r:.1f}Q{x1:.1f} {y + h:.1f} {x1 - r:.1f} {y + h:.1f}H{x0:.1f}Z"
    )


def render(rows: list[Bar]) -> str:
    """The card's SVG. Deterministic: the same rows give the same bytes."""
    ink = INK["dark"]
    described = "; ".join(f"{LABEL.get(b.name, b.name)} {b.f1:.3f}" for b in rows)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" '
        f'viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-labelledby="t d" font-family="{FONT}">',
        '<title id="t">PatchSight: know which vulnerable dependencies your code calls</title>',
        f'<desc id="d">F1 on the Dunlap et al. Go benchmark, 280 reports: {escape(described)}.'
        "</desc>",
        '<defs><radialGradient id="glow" cx="0.12" cy="0" r="0.9">'
        f'<stop offset="0" stop-color="{ink["accent"]}" stop-opacity="0.28"/>'
        f'<stop offset="1" stop-color="{ink["accent"]}" stop-opacity="0"/>'
        "</radialGradient></defs>",
        f'<rect width="{WIDTH}" height="{HEIGHT}" fill="{ink["surface"]}"/>',
        f'<rect width="{WIDTH}" height="{HEIGHT}" fill="url(#glow)"/>',
        f'<g transform="translate(64 76) scale(0.9)">{LOGO}</g>',
        f'<text x="72" y="262" font-size="88" font-weight="700" letter-spacing="-1.5" '
        f'fill="{ink["text"]}">PatchSight</text>',
        f'<text font-size="34" font-weight="500" fill="{ink["text"]}">'
        '<tspan x="72" y="326">Know which vulnerable</tspan>'
        '<tspan x="72" y="370">dependencies your code</tspan>'
        '<tspan x="72" y="414">actually calls.</tspan></text>',
        f'<text x="72" y="462" font-size="22" fill="{ink["muted"]}">'
        "Symbol-level vulnerability triage for Python</text>",
        f'<rect x="72" y="500" width="386" height="54" rx="10" fill="#151b23" '
        f'stroke="{ink["border"]}"/>',
        f'<text x="96" y="535" font-size="24" font-family="{MONO}" fill="{ink["text"]}">'
        f'<tspan fill="{ink["accent"]}">$</tspan> pip install patchsight</text>',
        f'<rect x="{PANEL_X}" y="{PANEL_Y}" width="{PANEL_W}" height="{PANEL_H}" rx="16" '
        f'fill="#151b23" stroke="{ink["border"]}"/>',
        f'<text x="{PLOT_LEFT}" y="{PANEL_Y + 50}" font-size="24" font-weight="650" '
        f'fill="{ink["text"]}">Finding the vulnerable functions</text>',
        f'<text x="{PLOT_LEFT}" y="{PANEL_Y + 80}" font-size="17" fill="{ink["muted"]}">'
        "F1 on 280 Go reports, Dunlap et al. (DIMVA 2024)</text>",
        f'<line x1="{PLOT_LEFT}" y1="{FIRST - 34}" x2="{PLOT_LEFT}" '
        f'y2="{FIRST + ROW * (len(rows) - 1) + 30}" stroke="{ink["baseline"]}"/>',
    ]
    for i, b in enumerate(rows):
        top = FIRST + ROW * i
        weight = "650" if b.ours else "500"
        out.append(f'<text x="{PLOT_LEFT + 10}" y="{top - 8}" font-size="19" '
                   f'font-weight="{weight}" fill="{ink["text"]}">'
                   f"{escape(LABEL.get(b.name, b.name))}</text>")  # fmt: skip
        end = _x(b.f1)
        fill = ink["accent"] if b.ours else ink["context"]
        out.append(f'<path d="{_bar(PLOT_LEFT, end, top + 2, 20)}" fill="{fill}"/>')
        out.append(f'<text x="{end + 12:.1f}" y="{top + 19}" font-size="19" '
                   f'font-weight="{weight}" fill="{ink["text"]}" '
                   f'style="font-variant-numeric:tabular-nums">{b.f1:.3f}</text>')  # fmt: skip
    out.append(f'<text x="{PANEL_X + PANEL_W}" y="535" font-size="20" text-anchor="end" '
               f'fill="{ink["muted"]}">github.com/professor3333/PatchSight</text>')  # fmt: skip
    out.append("</svg>")
    return "\n".join(out) + "\n"


def write(root: Path) -> Path:
    target = root / SVG
    target.write_text(render(bars(root)), "utf-8")
    return target
