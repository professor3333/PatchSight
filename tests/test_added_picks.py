"""E19: picks of definitions the fix adds (benchmarks/dunlap-v1/added.json), offline."""

from patchsight.eval.metrics import Interval, score
from patchsight.pipeline.benchmarks import added_picks
from patchsight.pipeline.diffs.commits import CommitMapping, MappedFile
from patchsight.pipeline.diffs.mapping import FileMapping


def _commit(sha: str, files: dict[str, tuple[str, ...]]) -> CommitMapping:
    mapped = tuple(
        MappedFile(
            mapping=FileMapping(
                path=path,
                changed=(),
                module_level_hunks=(),
                parse_errors=False,
                vulnerable_names=before,
            ),
            status="modified",
            previous_path=None,
            diff_source="github_patch",
            hunks=(),
        )
        for path, before in files.items()
    )
    return CommitMapping(repo="o/r", sha=sha, parent="p", files=mapped, skipped=(),
                         truncated=False)  # fmt: skip


def test_a_candidate_is_added_only_when_no_changed_file_defines_it_before_the_fix() -> None:
    fix = _commit("a" * 40, {"a.go": ("Parse", "Reader.Read")})
    moved_to = _commit("b" * 40, {"b.go": ()})  # a file with nothing defined before the fix
    case = added_picks.describe(
        "GO-1", "dev", [fix, moved_to], ["Parse", "Reader.Read", "checkLimit", "Reader.Close"]
    )
    assert case.added == ("Reader.Close", "checkLimit")
    assert case.candidates == 4
    # A function the fix moves into another changed file existed before the fix.
    moved = added_picks.describe("GO-2", "test", [fix, moved_to], ["Parse"])
    assert moved.added == ()


def _run(lost: int, low: float, with_added: int) -> added_picks.RunScores:
    truth = {"r": {"A", "B"}}
    kept = score({"r": {"A", "B", "X"}}, truth)
    dropped = score({"r": {"A", "B"} if not lost else {"A"}}, truth)
    return added_picks.RunScores(
        tag="t", model="m", part="test", reports=1, reports_with_added_pick=with_added,
        added_picks=with_added, kept=kept, dropped=dropped, f1_difference=0.05,
        f1_difference_ci95=Interval(low=low, high=0.1), true_symbols_lost=lost,
    )  # fmt: skip


def test_the_declared_verdict() -> None:
    assert added_picks.verdict(_run(lost=0, low=0.01, with_added=12)).outcome == "pass"
    assert added_picks.verdict(_run(lost=1, low=0.01, with_added=12)).outcome == "fail"
    assert added_picks.verdict(_run(lost=0, low=-0.01, with_added=12)).outcome == "fail"
    inconclusive = added_picks.verdict(_run(lost=0, low=0.01, with_added=9))
    assert inconclusive.outcome == "inconclusive"
    assert "at least 10" in inconclusive.reason
