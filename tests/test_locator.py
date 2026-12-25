"""The fix-commit locator's baseline and its masked evaluation, offline."""

from pathlib import Path
from typing import Any

import httpx
import pytest
from packaging.version import Version
from tenacity import wait_none

from conftest import AdvisoryFactory
from patchsight.pipeline.diffs.github import GitHubClient
from patchsight.pipeline.locator import baseline, masked
from patchsight.pipeline.locator.baseline import (
    Located,
    bracket,
    fixed_versions,
    locate,
    rank,
    tag_version,
)
from patchsight.pipeline.pypi import PyPIClient

FIX = "f" * 40
TEST_ONLY = "e" * 40
OTHER = "a" * 40


def test_tags_name_versions_with_common_and_monorepo_prefixes() -> None:
    assert tag_version("1.2.3", "pkg") == Version("1.2.3")
    assert tag_version("v2.0", "pkg") == Version("2.0")
    assert tag_version("release-3.1", "pkg") == Version("3.1")
    assert tag_version("some-pkg==0.3.1", "some-pkg") == Version("0.3.1")
    assert tag_version("some_pkg-v1.0", "some-pkg") == Version("1.0")
    assert tag_version("other-1.0", "pkg") is None
    assert tag_version("nightly", "pkg") is None


def test_the_bracket_is_the_last_release_before_the_fix() -> None:
    tags = {Version(v): f"v{v}" for v in ("4.1.9", "4.2.1", "4.2.2", "4.2.3", "5.0", "4.3rc1")}
    assert bracket(tags, Version("4.2.3")) == ("v4.2.2", "v4.2.3")
    assert bracket(tags, Version("4.1.10")) is None  # no tag for the fixed version
    assert bracket({Version("1.0"): "1.0"}, Version("1.0")) is None  # nothing before it


def test_ranking_prefers_the_advisorys_own_ids() -> None:
    ids = ["CVE-2099-1234", "GHSA-aaaa-bbbb-cccc"]
    assert rank("Bump version", ids, "baseline") is None
    assert rank("Fix typo in docs", ids, "baseline") == 0
    assert rank("Fixed CVE-2099-1234", ids, "ranked") == 0
    assert rank("Prevent SQL injection", ids, "ranked") == 1
    assert rank("fix: handle None", ids, "ranked") == 2
    assert rank("Refactor", ids, "ranked") is None


def test_fixed_versions_come_from_the_ranges(make_advisory: AdvisoryFactory) -> None:
    advisory = make_advisory()
    assert fixed_versions(advisory, "some-pkg") == [Version("1.2")]
    assert fixed_versions(advisory, "other") == []


def _clients(
    tmp_path: Path, commits: list[dict[str, Any]], shown: int | None = None
) -> tuple[GitHubClient, PyPIClient]:
    """``shown``: how many of the newest commits the plain comparison lists, as GitHub lists
    only 250; pages of ``baseline.RANGE_PAGE`` then start from the oldest."""
    files = {
        FIX: [{"filename": "src/some_pkg/loader.py", "status": "modified"}],
        TEST_ONLY: [{"filename": "tests/test_loader.py", "status": "modified"}],
        OTHER: [{"filename": "src/some_pkg/other.py", "status": "modified"}],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.url.host == "pypi.org":
            urls = {"Source": "https://github.com/example/some-pkg"}
            return httpx.Response(200, json={"info": {"project_urls": urls}})
        if path == "/repos/example/some-pkg":
            return httpx.Response(200, json={"full_name": "example/some-pkg"})
        if path == "/repos/example/some-pkg/tags":
            names = ["v1.2", "v1.1", "v1.0", "nightly"]
            return httpx.Response(200, json=[{"name": n} for n in names])
        if path == "/repos/example/some-pkg/compare/v1.1...v1.2":
            listed = commits if shown is None else commits[-shown:]
            if "page" in request.url.params:
                size, page = int(request.url.params["per_page"]), int(request.url.params["page"])
                listed = commits[(page - 1) * size : page * size]
            return httpx.Response(200, json={
                "commits": listed, "total_commits": len(commits), "html_url": "x"})  # fmt: skip
        if path.startswith("/repos/example/some-pkg/commits/"):
            sha = path.rsplit("/", 1)[-1]
            return httpx.Response(200, json={
                "sha": sha, "html_url": f"https://github.com/example/some-pkg/commit/{sha}",
                "parents": [], "files": files[sha],
            })  # fmt: skip
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    github = GitHubClient(tmp_path / "gh", transport=transport, wait=wait_none())
    pypi = PyPIClient(tmp_path / "pypi", transport=transport, wait=wait_none())
    return github, pypi


def _commit(sha: str, message: str) -> dict[str, Any]:
    return {"sha": sha, "commit": {"message": message}}


def test_locate_takes_the_first_matching_commit_that_touches_python_source(
    tmp_path: Path, make_advisory: AdvisoryFactory
) -> None:
    commits = [
        _commit(OTHER, "Bump version"),
        _commit(TEST_ONLY, "Fix flaky test"),  # matches, but the verifier rejects it
        _commit(FIX, "Fix path traversal (CVE-2099-0001)"),
    ]
    github, pypi = _clients(tmp_path, commits)
    advisory = make_advisory()
    found = locate(["GHSA-0000-0000-0000", "CVE-2099-0001"], [advisory], "some-pkg", github, pypi)
    assert (found.commit, found.base, found.head, found.compared) == (FIX, "v1.1", "v1.2", 3)
    assert found.requests > 0
    ranked = locate(["CVE-2099-0001"], [advisory], "some-pkg", github, pypi, "ranked")
    assert ranked.commit == FIX


def test_a_range_longer_than_one_answer_is_read_in_full(
    tmp_path: Path, make_advisory: AdvisoryFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The first matching commit is older than the newest ones the plain answer lists.
    commits = [
        _commit(FIX, "Fix path traversal (CVE-2099-0001)"),
        _commit(OTHER, "Bump version"),
        _commit(TEST_ONLY, "Fix flaky test"),
    ]
    monkeypatch.setattr(baseline, "RANGE_PAGE", 2)
    github, pypi = _clients(tmp_path, commits, shown=2)
    found = locate(["GHSA-0000-0000-0000"], [make_advisory()], "some-pkg", github, pypi)
    assert (found.commit, found.compared) == (FIX, 3)
    # A range longer than the pages read is not guessed at from part of it.
    monkeypatch.setattr(baseline, "MAX_RANGE_PAGES", 1)
    github, pypi = _clients(tmp_path / "again", commits, shown=2)
    found = locate(["GHSA-0000-0000-0000"], [make_advisory()], "some-pkg", github, pypi)
    assert (found.commit, found.reason) == (None, "comparison failed")


def test_locate_abstains_when_nothing_matches(
    tmp_path: Path, make_advisory: AdvisoryFactory
) -> None:
    github, pypi = _clients(tmp_path, [_commit(OTHER, "Bump version")])
    found = locate(["GHSA-0000-0000-0000"], [make_advisory()], "some-pkg", github, pypi)
    assert (found.commit, found.reason) == (None, "no commit message matches")


@pytest.mark.parametrize(
    ("located", "outcome"), [(FIX, "exact"), (OTHER, "wrong"), (None, "abstained")]
)
def test_scoring(located: str | None, outcome: str) -> None:
    case = masked.MaskedCase(
        vulnerability="GHSA-1", advisory_ids=("GHSA-1",), package="p", repo="o/p",
        fixed=("1.2",), truth=(FIX[:7],),  # an abbreviated link still matches
    )  # fmt: skip
    result = masked.score(case, Located(repo="o/p", commit=located, reason="r"))
    assert result.outcome == outcome


def test_the_report_gives_rates_with_intervals_and_abstain_reasons() -> None:
    def result(outcome: str, reason: str = "baseline match") -> masked.CaseResult:
        commit = None if outcome == "abstained" else FIX
        located = Located(repo="o/p", commit=commit, reason=reason, requests=4)
        return masked.CaseResult(vulnerability="v", package="p", located=located, outcome=outcome)

    results = [result("exact"), result("wrong"), result("abstained", "no tag for a fixed version")]
    scores = masked.summarise("baseline", results)
    assert (scores.exact, scores.wrong, scores.abstained) == (1, 1, 1)
    assert scores.abstain_reasons == {"no tag for a fixed version": 1}
    assert scores.wrong_linked_in_range == 0
    report = masked.LocatorReport(
        sample="masked-v1", seed=1, snapshot_sha256="0" * 64, eligible=10, scores=(scores,),
        results={"baseline": tuple(results)},
    )  # fmt: skip
    text = masked.render_markdown(report)
    assert "| `baseline` | 33.3% (1;" in text
    assert "| no tag for a fixed version | 1 |" in text
    assert "| `baseline` | 1 | 0 | 1 |" in text


@pytest.mark.parametrize("name", ["masked-v1", "masked-v2"])
def test_the_committed_report_renders_from_its_json(name: str) -> None:
    reports = Path(__file__).resolve().parents[1] / "docs" / "reports"
    source = reports / f"locator-{name}.json"
    report = masked.LocatorReport.model_validate_json(source.read_text(encoding="utf-8"))
    assert masked.render_markdown(report) == source.with_suffix(".md").read_text(encoding="utf-8")
    sample = Path(__file__).resolve().parents[1] / "benchmarks" / "locator" / f"{name}.json"
    frozen = masked.MaskedSample.model_validate_json(sample.read_text(encoding="utf-8"))
    assert len(frozen.cases) == masked.SAMPLE_SIZE
    assert {c.vulnerability for c in frozen.cases} == {
        r.vulnerability for r in report.results["baseline"]
    }
    assert report.scored_by_change == (name == "masked-v2")  # ADR 0020 scores v2 both ways


def test_masked_v2_shares_no_vulnerability_with_masked_v1() -> None:
    folder = Path(__file__).resolve().parents[1] / "benchmarks" / "locator"
    v1, v2 = (masked.MaskedSample.model_validate_json(
                  (folder / f"masked-v{n}.json").read_text(encoding="utf-8"))
              for n in (1, 2))  # fmt: skip
    assert not {c.vulnerability for c in v1.cases} & {c.vulnerability for c in v2.cases}
    assert (v2.seed, v2.snapshot_sha256) == (20261130, v1.snapshot_sha256)


def _change(*files: tuple[str, str]) -> Any:
    from patchsight.pipeline.diffs.github import ChangedFile, ChangeSet

    return ChangeSet(repo="example/some-pkg", commits=("x",), truncated=False,
                     files=tuple(ChangedFile(filename=f, status="modified", patch=p)
                                 for f, p in files))  # fmt: skip


def test_the_same_change_is_the_lines_not_the_commit() -> None:
    from patchsight.pipeline.locator import changes

    fix = _change(("src/pkg/loader.py", "@@ -1,3 +1,3 @@\n-x = load(p)\n+x = load(safe(p))\n \n+"),
                  ("tests/test_loader.py", "@@ -1 +1 @@\n-old\n+new"))  # fmt: skip
    lines = changes.python_lines(fix)
    # Test files and blank lines don't count; the file is named by its last part.
    assert lines == {("loader.py", "-", "x = load(p)"), ("loader.py", "+", "x = load(safe(p))")}
    moved = _change(("lib/pkg/loader.py", "@@ -7 +7 @@\n-    x = load(p)\n+    x = load(safe(p))"))
    assert changes.covers(changes.python_lines(moved), lines)  # a cherry-pick, moved and indented
    half = _change(("src/pkg/loader.py", "@@ -1 +1 @@\n+x = load(safe(p))"))
    assert not changes.covers(changes.python_lines(half), lines)  # 1 of 2 lines: under 90%
    assert not changes.covers(lines, frozenset())  # nothing to match: never the same change


def test_a_second_sample_leaves_out_the_first_ones_vulnerabilities(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    advisory = SimpleNamespace(fix_candidates=[SimpleNamespace(kind="github_commit")])
    groups = [SimpleNamespace(key=f"GHSA-{i}", advisory_ids=(f"GHSA-{i}",)) for i in range(6)]
    by_id = {g.advisory_ids[0]: advisory for g in groups}

    def eligible(group: Any, *args: Any) -> masked.MaskedCase:
        return masked.MaskedCase(vulnerability=group.key, advisory_ids=group.advisory_ids,
                                 package="p", repo="o/p", fixed=("1.0",),
                                 truth=("a" * 40,))  # fmt: skip

    monkeypatch.setattr(masked, "eligible_case", eligible)
    first = masked.draw(groups, by_id, None, None, "s", size=3, seed=1)  # type: ignore[arg-type]
    second = masked.draw(groups, by_id, None, None, "s", size=3, seed=2, name="masked-v2",  # type: ignore[arg-type]
                         exclude=frozenset(c.vulnerability for c in first.cases))  # fmt: skip
    assert second.name == "masked-v2"
    assert not {c.vulnerability for c in first.cases} & {c.vulnerability for c in second.cases}
    assert len(second.cases) == 3


def test_scored_by_change_a_wrong_commit_that_makes_the_fix_is_found() -> None:
    from types import SimpleNamespace

    from patchsight.pipeline.locator.baseline import Located

    fix = _change(("src/pkg/loader.py", "@@ -1 +1 @@\n-x = load(p)\n+x = load(safe(p))"))
    other = _change(("src/pkg/other.py", "@@ -1 +1 @@\n-y = 1\n+y = 2"))
    commits = {FIX: fix, "b" * 40: fix, OTHER: other}
    github = SimpleNamespace(commit=lambda repo, sha: commits[sha])
    case = masked.MaskedCase(vulnerability="GHSA-0", advisory_ids=("GHSA-0",), package="p",
                             repo="example/some-pkg", fixed=("1.2",), truth=(FIX,))  # fmt: skip
    results = []
    for sha in ("b" * 40, OTHER, FIX, None):  # a cherry-pick, a different change, exact, none
        located = Located(repo="example/some-pkg", commit=sha, reason="r")
        results.append(masked.score_change(case, masked.score(case, located), github))  # type: ignore[arg-type]
    assert [(r.outcome, r.same_change) for r in results] == [
        ("wrong", True), ("wrong", False), ("exact", None), ("abstained", None),
    ]  # fmt: skip
    scores = masked.summarise("agent", results)
    assert (scores.exact, scores.wrong, scores.same_change) == (1, 2, 1)
    table = "\n".join(masked.by_change([scores]))
    assert "| `agent` | 50.0% (2;" in table  # found: exact or the same change, 2 of 4
    assert "| 1 | 25.0% (1;" in table  # 1 the same change; wrong: a different change, 1 of 4
