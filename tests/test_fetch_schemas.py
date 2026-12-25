"""scripts/fetch_schemas.py tries a busy server again, and stops at once on a refusal."""

import importlib.util
import io
import urllib.error
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

URL = "https://example.org/schema.json"


def _script() -> ModuleType:
    path = Path(__file__).resolve().parents[1] / "scripts" / "fetch_schemas.py"
    spec = importlib.util.spec_from_file_location("fetch_schemas", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _server(monkeypatch: pytest.MonkeyPatch, answers: list[int | OSError]) -> list[str]:
    """Answer each request with the next status (200 = the schema) or raise the error."""
    asked: list[str] = []

    def urlopen(url: str, timeout: float) -> Any:
        asked.append(url)
        answer = answers.pop(0)
        if isinstance(answer, OSError):
            raise answer
        if answer != 200:
            raise urllib.error.HTTPError(url, answer, "Backend.max_conn reached", {}, None)  # type: ignore[arg-type]
        return io.BytesIO(b'{"type": "object"}')

    monkeypatch.setattr("urllib.request.urlopen", urlopen)
    return asked


def test_a_busy_server_is_tried_again(monkeypatch: pytest.MonkeyPatch) -> None:
    script = _script()
    waits: list[float] = []
    asked = _server(monkeypatch, [503, urllib.error.URLError("reset"), 200])
    assert script.fetch(URL, sleep=waits.append) == b'{"type": "object"}'
    assert asked == [URL] * 3
    assert waits == [1, 2]


@pytest.mark.parametrize(
    ("answers", "message"),
    [
        ([503, 503, 503, 503], f"{URL}: HTTP Error 503: Backend.max_conn reached (tried 4 times)"),
        ([404], f"{URL}: HTTP Error 404: Backend.max_conn reached"),
        ([429, 403], f"{URL}: HTTP Error 403: Backend.max_conn reached (tried 2 times)"),
    ],
)
def test_what_still_fails_is_one_line(
    monkeypatch: pytest.MonkeyPatch, answers: list[int | OSError], message: str
) -> None:
    script = _script()
    asked = _server(monkeypatch, list(answers))
    with pytest.raises(SystemExit) as stopped:
        script.fetch(URL, sleep=lambda seconds: None)
    assert str(stopped.value) == message
    assert len(asked) == len(answers)


def test_only_https_is_fetched() -> None:
    with pytest.raises(SystemExit, match="non-HTTPS"):
        _script().fetch("http://example.org/schema.json")
