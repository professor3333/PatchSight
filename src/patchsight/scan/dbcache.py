"""Fetch and cache the published symbol database.

Releases are immutable files attached to GitHub releases. A small pointer, ``latest.json``,
names the current one with its SHA-256, so rolling back is one commit that moves the pointer
back (ADR 0006). The nightly pipeline keeps it on the ``db-pointer`` branch; the copy at
``releases/latest.json`` on ``main`` is the fallback, and what CLIs before 0.3.0 read.

``update`` downloads over HTTPS only, verifies the SHA-256, checks the schema version by
opening the file, and only then replaces the cached copy, so a failed or tampered download
never takes the place of a working database. A failure that may pass (no connection, a
timeout, a server error or 429) is tried again, up to four times in all; whatever still
fails is a ``DatabaseError`` that names the URL.
"""

import gzip
import hashlib
import os
import shutil
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from patchsight.db import SCHEMA_VERSION, DatabaseError, SymbolDatabase

_RAW = "https://raw.githubusercontent.com/professor3333/PatchSight"
POINTER_URLS = (f"{_RAW}/db-pointer/latest.json", f"{_RAW}/main/releases/latest.json")
POINTER_URL = POINTER_URLS[-1]
_CHUNK = 1 << 20
TRIES = 4


class Pointer(BaseModel):
    model_config = ConfigDict(frozen=True)

    db_version: str
    schema_version: int
    url: str
    sha256: str
    size: int
    built_at: datetime
    records: int


def cache_dir() -> Path:
    configured = os.environ.get("PATCHSIGHT_CACHE")
    return Path(configured) if configured else Path.home() / ".cache" / "patchsight"


def default_db_path() -> Path:
    configured = os.environ.get("PATCHSIGHT_DB")
    return Path(configured) if configured else cache_dir() / "patchsight.sqlite"


def _https(url: str) -> str:
    if not url.startswith("https://"):
        raise DatabaseError(f"refusing a non-HTTPS database URL: {url}")
    return url


class _Retryable(Exception):
    """A failure that may pass: no connection, a timeout, a server error or 429."""


_retrying = retry(
    retry=retry_if_exception_type(_Retryable),
    stop=stop_after_attempt(TRIES),
    wait=wait_exponential(multiplier=1, max=10),
    reraise=True,
)


def _check(response: httpx.Response, url: str) -> None:
    if response.status_code >= 500 or response.status_code == 429:
        raise _Retryable(f"{url} answered HTTP {response.status_code}")
    if response.is_error:
        raise DatabaseError(f"{url} answered HTTP {response.status_code}")


@_retrying
def _get_pointer(client: httpx.Client, url: str) -> httpx.Response | None:
    """The pointer at ``url``, or None if there is none."""
    try:
        response = client.get(url)
    except httpx.TransportError as error:
        raise _Retryable(f"{url}: {error}") from error
    if response.status_code == 404:
        return None
    _check(response, url)
    return response


@_retrying
def _download(client: httpx.Client, url: str, path: Path) -> str:
    """Write ``url`` to ``path`` from the start, and return the SHA-256 of what was written."""
    digest = hashlib.sha256()
    try:
        with client.stream("GET", url) as response:
            _check(response, url)
            with path.open("wb") as handle:
                for chunk in response.iter_bytes(_CHUNK):
                    handle.write(chunk)
                    digest.update(chunk)
    except httpx.TransportError as error:
        raise _Retryable(f"{url}: {error}") from error
    return digest.hexdigest()


def fetch_pointer(client: httpx.Client, urls: str | Sequence[str] = POINTER_URLS) -> Pointer:
    """The first published pointer among ``urls``. Only "not found" moves on to the next;
    any other failure is an error, never a silent fallback: the copy on ``main`` can be
    older than the one on ``db-pointer``."""
    for url in (urls,) if isinstance(urls, str) else urls:
        try:
            response = _get_pointer(client, _https(url))
        except _Retryable as error:
            raise DatabaseError(f"{error}, {TRIES} times") from None
        if response is not None:
            break
    else:
        raise DatabaseError("no database has been published yet")
    pointer = Pointer.model_validate_json(response.content)
    if pointer.schema_version != SCHEMA_VERSION:
        raise DatabaseError(
            f"the published database uses schema {pointer.schema_version}, but this version of "
            f"PatchSight reads schema {SCHEMA_VERSION}; upgrade PatchSight"
        )
    return pointer


def update(
    client: httpx.Client | None = None,
    pointer_url: str | Sequence[str] = POINTER_URLS,
    target: Path | None = None,
) -> tuple[Literal["updated", "current"], Pointer]:
    owns = client is None
    client = client or httpx.Client(
        timeout=httpx.Timeout(60.0, connect=15.0), follow_redirects=True
    )
    target = target or default_db_path()
    record = target.with_name(target.name + ".json")
    try:
        pointer = fetch_pointer(client, pointer_url)
        if target.exists() and record.exists():
            current = Pointer.model_validate_json(record.read_text(encoding="utf-8"))
            if current.sha256 == pointer.sha256:
                return "current", pointer

        target.parent.mkdir(parents=True, exist_ok=True)
        download = target.with_name(target.name + ".download")
        try:
            sha256 = _download(client, _https(pointer.url), download)
        except _Retryable as error:
            download.unlink(missing_ok=True)
            raise DatabaseError(f"{error}, {TRIES} times") from None
        except DatabaseError:
            download.unlink(missing_ok=True)
            raise
        if sha256 != pointer.sha256:
            download.unlink(missing_ok=True)
            raise DatabaseError("the downloaded database does not match the published SHA-256")

        unpacked = target.with_name(target.name + ".new")
        if pointer.url.endswith(".gz"):
            with gzip.open(download, "rb") as source, unpacked.open("wb") as sink:
                shutil.copyfileobj(source, sink)
            download.unlink()
        else:
            download.replace(unpacked)
        try:
            SymbolDatabase(unpacked).close()  # checks the format and schema version
        except DatabaseError:
            unpacked.unlink(missing_ok=True)
            raise
        unpacked.replace(target)
        record.write_text(pointer.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return "updated", pointer
    finally:
        if owns:
            client.close()
