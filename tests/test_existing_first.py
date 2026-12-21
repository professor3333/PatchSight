"""E20's declared rule, fixed before the model ran (docs/experiments.md)."""

import pytest

from patchsight.pipeline.benchmarks import existing_first as e20

TRUTH = {f"r{i}": {"A", "B"} for i in range(12)}
ALL = frozenset(TRUTH)


def _run(names: set[str], **changes: set[str]) -> dict[str, set[str]]:
    return {**{r: set(names) for r in TRUTH}, **changes}


def _verdict(before: dict[str, set[str]], after: dict[str, set[str]]) -> e20.Verdict:
    return e20.verdict(e20.score_part("test", before, after, TRUTH, ALL))


def test_more_true_functions_at_no_cost_pass() -> None:
    assert _verdict(_run({"A"}), _run({"A"}, r0={"A", "B"})).outcome == "pass"


def test_the_same_answers_fail_because_f1_must_be_higher() -> None:
    result = _verdict(_run({"A"}), _run({"A"}))
    assert result.outcome == "fail"
    assert result.reason.startswith("F1 is not higher")


def test_fewer_true_functions_fail_even_when_f1_rises() -> None:
    before = _run({"A", "X", "Y"}, r0={"A", "B", "X", "Y"})
    result = _verdict(before, _run({"A"}))  # one true function lost, 24 false ones gone
    assert result.outcome == "fail"
    assert result.reason == "finds fewer true functions (13 to 12)"


def test_one_more_missed_report_fails() -> None:
    result = _verdict(_run({"A"}), _run({"A", "B"}, r0=set()))
    assert result.outcome == "fail"
    assert result.reason == "misses more reports (0.0% to 8.3%)"


def test_too_few_changed_prompts_are_inconclusive() -> None:
    changed = frozenset(sorted(ALL)[: e20.MIN_CHANGED - 1])
    part = e20.score_part("test", _run({"A"}), _run({"A"}, r0={"A", "B"}), TRUTH, changed)
    assert part.changed_prompts == e20.MIN_CHANGED - 1
    assert e20.verdict(part).outcome == "inconclusive"


def test_a_run_that_does_not_fit_the_plan_is_refused() -> None:
    before, after = _run({"A"}), _run({"A"}, r0={"B"})
    with pytest.raises(ValueError, match="r0 differs"):
        e20.score_part("test", before, after, TRUTH, frozenset({"r1"}))
    del after["r3"]
    with pytest.raises(ValueError, match=r"lacks 1 reports, e\.g\. r3"):
        e20.score_part("test", before, after, TRUTH, ALL)
