"""Download the published JSON schemas the output tests validate against.

    uv run python -I scripts/fetch_schemas.py

Reads the pins in manifests/output-schemas.json, downloads each schema over HTTPS into
.cache/schemas/ (git-ignored) and refuses a file whose SHA-256 differs from its pin. A file
already there with the right digest is kept, so a second run needs no network. The schemas
are other projects' files, so they are fetched, never committed. Stdlib only.
"""

import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "manifests" / "output-schemas.json"
CACHE = ROOT / ".cache" / "schemas"
TIMEOUT = 30  # seconds


def fetch(url: str) -> bytes:
    if not url.startswith("https://"):
        raise SystemExit(f"refusing a non-HTTPS schema URL: {url}")
    with urllib.request.urlopen(url, timeout=TIMEOUT) as response:  # noqa: S310 (HTTPS only, pinned)
        data: bytes = response.read()
    return data


def main() -> int:
    pins = json.loads(MANIFEST.read_text(encoding="utf-8"))["schemas"]
    CACHE.mkdir(parents=True, exist_ok=True)
    failed = 0
    for pin in pins:
        path = CACHE / pin["file"]
        if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == pin["sha256"]:
            print(f"{pin['name']}: {path.relative_to(ROOT)} (already there)")
            continue
        data = fetch(pin["url"])
        digest = hashlib.sha256(data).hexdigest()
        if digest != pin["sha256"]:
            print(f"{pin['name']}: SHA-256 {digest} from {pin['url']} does not match the pin "
                  f"{pin['sha256']}; the published file changed", file=sys.stderr)  # fmt: skip
            failed += 1
            continue
        partial = path.with_suffix(".part")
        partial.write_bytes(data)
        partial.replace(path)
        print(f"{pin['name']}: {path.relative_to(ROOT)} ({len(data):,} bytes, SHA-256 verified)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
