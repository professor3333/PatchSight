"""Download the published JSON schemas the output tests validate against.

    uv run python -I scripts/fetch_schemas.py

Reads the pins in manifests/output-schemas.json, downloads each schema over HTTPS into
.cache/schemas/ (git-ignored) and refuses a file whose SHA-256 differs from its pin. A file
already there with the right digest is kept, so a second run needs no network. A busy
server (a 5xx or 429 answer) or a dropped connection is tried again, four times in all.
The schemas are other projects' files, so they are fetched, never committed. Stdlib only.
"""

import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "manifests" / "output-schemas.json"
CACHE = ROOT / ".cache" / "schemas"
TIMEOUT = 30  # seconds
TRIES = 4


def _passing(error: OSError) -> bool:
    """Whether trying again may help: a busy server or a dropped connection, not a refusal."""
    if isinstance(error, urllib.error.HTTPError):
        return error.code >= 500 or error.code == 429
    return True  # URLError, a timeout, a reset connection


def fetch(url: str, sleep: Callable[[float], None] = time.sleep) -> bytes:
    if not url.startswith("https://"):
        raise SystemExit(f"refusing a non-HTTPS schema URL: {url}")
    for attempt in range(1, TRIES + 1):
        try:
            with urllib.request.urlopen(url, timeout=TIMEOUT) as response:  # noqa: S310 (HTTPS only, pinned)
                data: bytes = response.read()
            return data
        except OSError as error:
            if attempt == TRIES or not _passing(error):
                tries = f" (tried {attempt} times)" if attempt > 1 else ""
                raise SystemExit(f"{url}: {error}{tries}") from None
            print(f"{url}: {error}; trying again", file=sys.stderr)
            sleep(2 ** (attempt - 1))
    raise AssertionError("unreachable")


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
