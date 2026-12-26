"""The markdown report for a pull-request comment or a job summary."""

from datetime import UTC, datetime

from hypothesis import given
from hypothesis import strategies as st

from patchsight.scan.ast_scanner import Location
from patchsight.scan.lockfiles import Dependency
from patchsight.scan.report import MARKDOWN_MARKER, render_markdown, render_text
from patchsight.scan.verdicts import DISPLAY_ORDER, Alert, Verdict, order

NOW = datetime(2026, 11, 20, tzinfo=UTC)
META = {"db_version": "2026.11.20", "built_at": NOW.isoformat(), "builder": "llm-v1"}
DEPENDENCIES = [
    Dependency(name="pyyaml", raw_name="PyYAML", version="5.3.1", source="requirements.txt",
               line=1),
    Dependency(name="flask", raw_name="flask", version=None, source="requirements.txt", line=2,
               unpinned_reason="no exact pin"),
]  # fmt: skip


def _alert(advisory: str, verdict: str, reason: str = "r", **extra: object) -> Alert:
    return Alert.model_validate(
        {"advisory": advisory, "package": "pyyaml", "version": "5.3.1", "verdict": verdict,
         "reason": reason, **extra}
    )  # fmt: skip


def test_the_report_counts_every_verdict_and_lists_called_then_unknown() -> None:
    alerts = [
        _alert("GHSA-u", "UNKNOWN", "symbol data is low confidence"),
        _alert("GHSA-c", "CALLED", aliases=("CVE-2020-14343",), matched=("yaml.full_load",),
               evidence=(Location(path="app/config.py", line=4),)),
        _alert("GHSA-n", "NOT_IMPORTED", "your code never imports yaml"),
    ]  # fmt: skip
    text = render_markdown(alerts, DEPENDENCIES, "requirements.txt", META, now=NOW)
    assert text.splitlines()[0] == MARKDOWN_MARKER
    assert "## PatchSight: 3 dependency alerts" in text
    for line in ("| 🔴 | CALLED (fix first) | 1 |", "| 🟢 | IMPORTED, NOT CALLED | 0 |",
                 "| ⚪ | NOT IMPORTED (transitive only) | 1 |"):  # fmt: skip
        assert line in text
    assert (
        "| GHSA-c (CVE-2020-14343) | pyyaml 5.3.1 | `yaml.full_load` | `app/config.py:4` |" in text
    )
    # ADR 0022: what may be called comes before what was checked and found not called.
    assert text.index("### 🔴") < text.index("<details><summary>🟡") < text.index("<summary>⚪")
    assert "Not checked, no exact pin: flask" in text
    assert "no alert is hidden" in text


def test_untrusted_text_cannot_break_the_table_or_inject_html() -> None:
    alert = _alert("GHSA-x", "UNKNOWN", "a | b\nc <img src=x onerror=alert(1)>")
    text = render_markdown([alert], DEPENDENCIES, "requirements.txt", META, now=NOW)
    row = next(line for line in text.splitlines() if line.startswith("| GHSA-x"))
    assert "a \\| b c &lt;img" in row
    assert "<img" not in text


def test_a_long_list_stays_under_the_limit_and_says_what_it_left_out() -> None:
    called = [_alert(f"GHSA-c{i:03d}", "CALLED", matched=("yaml.load",)) for i in range(5)]
    unknown = [_alert(f"GHSA-u{i:03d}", "UNKNOWN", "x" * 200) for i in range(300)]
    text = render_markdown(called + unknown, DEPENDENCIES, "requirements.txt", META, now=NOW,
                           limit=8_000)  # fmt: skip
    assert len(text) <= 8_000
    assert all(f"GHSA-c{i:03d}" in text for i in range(5))  # the urgent rows are all kept
    assert "| 🟡 | UNKNOWN (no symbol data, low confidence, or dynamic use) | 300 |" in text
    listed = sum(line.startswith("| GHSA-u") for line in text.splitlines())
    assert 0 < listed < 300
    assert f"| … | {300 - listed} more | | |" in text
    assert f"{300 - listed} alerts are counted above but not listed" in text


def test_alerts_that_may_be_called_are_listed_before_transitive_ones() -> None:
    # ADR 0022: posthog's comment once left out 18 UNKNOWN rows and listed all 51 NOT_IMPORTED.
    unknown = [_alert(f"GHSA-u{i:03d}", "UNKNOWN", "x" * 200) for i in range(20)]
    transitive = [_alert(f"GHSA-n{i:03d}", "NOT_IMPORTED", "y" * 200) for i in range(20)]
    text = render_markdown(transitive + unknown, DEPENDENCIES, "requirements.txt", META,
                           now=NOW, limit=6_500)  # fmt: skip
    assert len(text) <= 6_500
    lines = text.splitlines()
    assert sum(line.startswith("| GHSA-u") for line in lines) == 20  # every UNKNOWN row
    listed = sum(line.startswith("| GHSA-n") for line in lines)
    assert listed < 20
    assert f"| … | {20 - listed} more | | |" in text


@given(
    sizes=st.lists(
        st.tuples(st.sampled_from(DISPLAY_ORDER), st.integers(1, 400)), min_size=4, max_size=30
    ),
    short_by=st.integers(0, 3_000),
)
def test_no_alert_is_listed_after_a_more_urgent_one_was_left_out(
    sizes: list[tuple[Verdict, int]], short_by: int
) -> None:
    alerts = [
        _alert(f"GHSA-{i:03d}", verdict, "x" * size) for i, (verdict, size) in enumerate(sizes)
    ]
    full = render_markdown(alerts, [], "requirements.txt", META, now=NOW)
    text = render_markdown(alerts, [], "requirements.txt", META, now=NOW,
                           limit=len(full) - short_by)  # fmt: skip
    ids = [a.advisory for a in order(alerts)]
    listed = [line[2:10] for line in text.splitlines() if line.startswith("| GHSA-")]
    assert listed == ids[: len(listed)]
    if len(listed) < len(ids):
        assert f"{len(ids) - len(listed)} alerts are counted above but not listed" in text


def test_a_release_locked_twice_is_counted_once() -> None:
    """pdm.lock writes a package with extras again, and a pylock.toml may lock one release
    once per environment: the header counts the releases checked, not the entries."""
    twice = [*DEPENDENCIES, DEPENDENCIES[0].model_copy(update={"line": 9})]
    assert "(1 pinned, 1 unpinned)" in render_text([], twice, "pdm.lock", META, now=NOW)
    assert "(1 pinned, 1 unpinned)" in render_markdown([], twice, "pdm.lock", META, now=NOW)


def test_a_stale_database_is_flagged() -> None:
    old = {**META, "built_at": "2026-11-01T00:00:00+00:00"}
    text = render_markdown([], DEPENDENCIES, "requirements.txt", old, now=NOW)
    assert "> [!WARNING]" in text
    assert "## PatchSight: 0 dependency alerts" in text
