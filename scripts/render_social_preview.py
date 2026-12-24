"""Render docs/assets/social-preview.svg to the PNG that GitHub's social preview setting takes.

    uv run --no-project --with playwright==1.49.1 python -I scripts/render_social_preview.py

Playwright's Chromium draws the SVG at 1280 x 640. The PNG gets a text chunk holding the
SVG's SHA-256, which tests/test_social_card.py compares with the committed SVG, so a picture
older than its numbers fails CI. Playwright is not a project dependency: the line above runs
it in a throwaway environment.
"""

import base64
import hashlib
import struct
import zlib
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
SVG = ROOT / "docs" / "assets" / "social-preview.svg"
PNG = ROOT / "docs" / "assets" / "social-preview.png"
KEY = b"svg-sha256"


def with_text(png: bytes, key: bytes, value: bytes) -> bytes:
    """The PNG with a tEXt chunk after its header chunk (IHDR, always 25 bytes)."""
    data = key + b"\0" + value
    chunk = struct.pack(">I", len(data)) + b"tEXt" + data
    chunk += struct.pack(">I", zlib.crc32(b"tEXt" + data))
    return png[:33] + chunk + png[33:]


def main() -> None:
    svg = SVG.read_bytes()
    page_html = (
        "<!doctype html><html><body style='margin:0;background:#0d1117'>"
        f"<img src='data:image/svg+xml;base64,{base64.b64encode(svg).decode()}' "
        "width='1280' height='640' style='display:block'>"
        "</body></html>"
    )
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 640})
        page.set_content(page_html)
        page.wait_for_load_state("load")
        shot = page.screenshot(clip={"x": 0, "y": 0, "width": 1280, "height": 640})
        browser.close()
    PNG.write_bytes(with_text(shot, KEY, hashlib.sha256(svg).hexdigest().encode()))
    print(f"wrote {PNG.relative_to(ROOT)} ({PNG.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
