"""Live drift check (ADR 0016): decisions compared with pinned answers, and the verdict."""

import json
from pathlib import Path

import pytest

from patchsight.pipeline import drift
from patchsight.pipeline.drift import CaseResult, Decisions, PinnedCase
from patchsight.pipeline.extract.prompt import Candidate, RenderedPrompt
from patchsight.pipeline.llm.client import LLMRequest

REPO = Path(__file__).resolve().parents[1]


def _answer(vulnerable: set[str], ids: list[str], entry: list[str] | None = None) -> str:
    return json.dumps({
        "items": [{"candidate_id": i, "is_vulnerable": i in vulnerable,
                   "rationale": "free text", "evidence_hunk_ids": ["H1"]} for i in ids],
        "public_entry_points": entry or [],
    })  # fmt: skip


def _prompt(ids: list[str]) -> RenderedPrompt:
    return RenderedPrompt(
        version="extract-v1", messages=(), estimated_tokens=10, truncated=False, dropped=(),
        candidates=tuple(Candidate(id=i, path="pkg/m.py", name=f"f_{i}", hunk_ids=("H1",))
                         for i in ids),
        hunk_ids=("H1",),
    )  # fmt: skip


def _case(vulnerable: tuple[str, ...], entry: tuple[str, ...] = (), n: int = 3) -> PinnedCase:
    return PinnedCase(vulnerability="GHSA-x", request_key="k" * 64, candidates=n,
                      expected=Decisions(vulnerable=vulnerable, entry_points=entry),
                      names={i: f"pkg/m.py:f_{i}" for i in vulnerable})  # fmt: skip


def test_decisions_are_ids_in_number_order_and_entry_points_once_each() -> None:
    ids = [f"F{i}" for i in range(1, 12)]
    got = drift.decisions(_answer({"F10", "F2", "F11"}, ids, ["b.run", "a.load", "b.run"]))
    assert got == Decisions(vulnerable=("F2", "F10", "F11"), entry_points=("a.load", "b.run"))
    assert drift.decisions("not json") is None
    assert drift.decisions(json.dumps({"items": []})) is None  # entry points missing


def test_wording_and_cited_hunks_are_not_compared() -> None:
    """E13: the same prompt can come back reworded with the same decisions."""
    case = _case(("F1",), ("pkg.load",))
    reworded = json.loads(_answer({"F1"}, ["F1", "F2", "F3"], ["pkg.load"]))
    reworded["items"][0]["rationale"] = "said another way"
    reworded["items"][0]["evidence_hunk_ids"] = ["H1", "H2"]
    result = drift.compare(case, json.dumps(reworded), _prompt(["F1", "F2", "F3"]))
    assert result.status == "same"
    assert result.names == {}


def test_a_changed_decision_names_the_candidates_of_both_answers() -> None:
    case = _case(("F1",))
    result = drift.compare(case, _answer({"F2"}, ["F1", "F2", "F3"]), _prompt(["F1", "F2", "F3"]))
    assert result.status == "changed"
    assert result.got == Decisions(vulnerable=("F2",), entry_points=())
    assert result.names == {"F1": "pkg/m.py:f_F1", "F2": "pkg/m.py:f_F2"}
    entry = drift.compare(case, _answer({"F1"}, ["F1"], ["pkg.new"]), _prompt(["F1"]))
    assert entry.status == "changed"  # an entry point alone is a decision too
    assert drift.compare(case, "{", _prompt(["F1"])).status == "invalid"


def test_an_answer_must_judge_every_candidate_once_to_be_pinned() -> None:
    prompt = _prompt(["F1", "F2"])
    assert drift.answers_every_candidate(_answer({"F1"}, ["F2", "F1"]), prompt)
    assert not drift.answers_every_candidate(_answer({"F1"}, ["F1"]), prompt)
    assert not drift.answers_every_candidate(_answer({"F1"}, ["F1", "F1", "F2"]), prompt)


def _results(*statuses: drift.CaseStatus) -> list[CaseResult]:
    return [CaseResult(vulnerability=f"V{i}", status=s) for i, s in enumerate(statuses)]


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        (("same",) * 10, "ok"),
        (("same",) * 4 + ("changed",), "note"),
        (("same",) * 8 + ("changed", "invalid"), "drift"),
        (("changed", "changed") + ("not_run",) * 8, "drift"),  # 2 changes are enough
        (("same",) * 4 + ("input_changed", "rejected", "no_prompt", "not_run"), "inconclusive"),
        (("same", "same", "same", "changed") + ("rejected",) * 6, "inconclusive"),
        # Amendment of 2026-11-30: a prompt answered two ways is a note, never drift.
        (("same",) * 9 + ("unstable",), "note"),
        (("same",) * 8 + ("unstable", "unstable"), "note"),
        (("same",) * 8 + ("unstable", "changed"), "note"),
        (("same",) * 7 + ("unstable", "changed", "changed"), "drift"),
        # Amendment of 2026-12-13: a known answer is compared, and neither a change nor a note.
        (("same",) * 8 + ("known", "known"), "ok"),
        (("same",) * 3 + ("known", "known"), "ok"),  # 5 compared
        (("same",) * 7 + ("known", "changed", "changed"), "drift"),
        (("same",) * 8 + ("known", "unstable"), "note"),
    ],
)
def test_the_declared_verdict(statuses: tuple[drift.CaseStatus, ...], expected: str) -> None:
    assert drift.verdict(_results(*statuses)) == expected


def test_the_draw_is_seeded_and_skips_one_candidate_prompts() -> None:
    pool = [_case(("F1",), n=n).model_copy(update={"vulnerability": f"V{i:02}"})
            for i, n in enumerate([1, 2, 3, 1, 5, 9, 2, 4, 1, 6, 7, 8])]  # fmt: skip
    first = drift.draw(pool, size=5, seed=1)
    assert first == drift.draw(list(reversed(pool)), size=5, seed=1)
    assert [c.vulnerability for c in first] == sorted(c.vulnerability for c in first)
    assert all(c.candidates >= drift.MIN_CANDIDATES for c in first)
    assert len(drift.draw(pool, size=50)) == 9  # every prompt with 2 or more candidates


def test_the_committed_pins_hold_decisions_and_names_only() -> None:
    """Rule 13: no code, no advisory text, no rationale in the pinned file."""
    raw = (REPO / drift.PINNED).read_text()
    pinned = drift.Pinned.model_validate_json(raw)
    assert pinned.name == "drift-pypi-extractor-v1"
    assert len(pinned.cases) == drift.SIZE
    assert all(c.candidates >= drift.MIN_CANDIDATES for c in pinned.cases)
    assert pinned.cases == tuple(sorted(pinned.cases, key=lambda c: c.vulnerability))
    assert "rationale" not in raw
    assert "evidence_hunk_ids" not in raw
    for case in pinned.cases:
        assert set(case.names) == set(case.expected.vulnerable)
        assert len(case.request_key) == 64


def test_the_report_shows_both_answers_for_a_change() -> None:
    pinned = drift.Pinned(name="drift-t", role="extractor", model="m", prompt_version="v",
                          config_sha256="0" * 64, seed=1, pool=1,
                          cases=(_case(("F1",)),))  # fmt: skip
    changed = drift.compare(pinned.cases[0], _answer({"F2"}, ["F1", "F2"]), _prompt(["F1", "F2"]))
    report = drift.report(pinned, "a" * 64, "2026-11-28", [changed])
    assert report.verdict == "inconclusive"
    assert report.counts == {"changed": 1}
    text = drift.render_markdown(report, pinned)
    assert "pinned vulnerable: F1 `pkg/m.py:f_F1`" in text
    assert "tonight vulnerable: F2 `pkg/m.py:f_F2`" in text


def _request(prompt: RenderedPrompt) -> LLMRequest:
    return LLMRequest(model="m", prompt_version=prompt.version,
                      messages=({"role": "user", "content": ",".join(prompt.hunk_ids)},),
                      schema_name="s", response_schema={}, max_tokens=10, seed=0)  # fmt: skip


def _pinned_for(prompt: RenderedPrompt, vulnerability: str) -> PinnedCase:
    return _case(("F1",)).model_copy(
        update={"vulnerability": vulnerability, "request_key": _request(prompt).cache_key()}
    )


def test_check_asks_only_unchanged_prompts_and_stops_at_the_cap(tmp_path: Path) -> None:
    """Each branch, with a fake provider: same, changed input, refusal, no prompt, cap."""
    from patchsight.pipeline.llm.client import (
        LLMClient,
        ProviderRejectedError,
        QuotaExhaustedError,
        RateLimiter,
    )

    # Each pin has its own prompt (one request key each); V1's was edited since.
    prompts = [_prompt(["F1", "F2"]).model_copy(update={"hunk_ids": (f"H{i}",)}) for i in range(6)]
    cases = [_pinned_for(p, f"V{i}") for i, p in enumerate(prompts)]
    edited = prompts[1].model_copy(update={"hunk_ids": ("H1", "H9")})
    asked: list[str] = []

    def backend(request: LLMRequest) -> tuple[str, int, int]:
        asked.append(request.messages[0]["content"])
        if len(asked) == 2:
            raise ProviderRejectedError("Failed to generate JSON; org_123")
        if len(asked) == 3:
            raise QuotaExhaustedError("daily cap")
        return _answer({"F1"}, ["F1", "F2"]), 5, 5

    tonight: dict[str, RenderedPrompt | str] = {
        "V0": prompts[0], "V1": edited, "V2": prompts[2], "V3": "no_python_fix",
        "V4": prompts[4], "V5": prompts[5],
    }  # fmt: skip
    llm = LLMClient(backend, RateLimiter(100_000, 100), tmp_path / "llm")
    results, stopped = drift.check(cases, tonight.__getitem__, _request, llm)
    assert [r.status for r in results] == [
        "same", "input_changed", "rejected", "no_prompt", "not_run", "not_run",
    ]  # fmt: skip
    assert stopped
    assert len(asked) == 3  # the edited prompt is never sent; nothing after the cap
    assert results[3].detail == "no python fix"
    assert "org_123" not in json.dumps([r.model_dump() for r in results])


def test_a_changed_answer_is_asked_again_past_the_cache(tmp_path: Path) -> None:
    """V0 answers two ways (unstable); V1 differs twice (changed); V2 keeps its decisions."""
    from patchsight.pipeline.llm.client import LLMClient, RateLimiter

    prompts = [_prompt(["F1", "F2"]).model_copy(update={"hunk_ids": (f"H{i}",)}) for i in range(3)]
    cases = [_pinned_for(p, f"V{i}") for i, p in enumerate(prompts)]  # each pins F1
    script = {"H0": ["F2", "F1"], "H1": ["F2", "F2"], "H2": ["F1"]}
    asked: list[str] = []

    def backend(request: LLMRequest) -> tuple[str, int, int]:
        hunk = request.messages[0]["content"]
        asked.append(hunk)
        pick = script[hunk][asked.count(hunk) - 1]
        return _answer({pick}, ["F1", "F2"]), 5, 5

    llm = LLMClient(backend, RateLimiter(100_000, 100), tmp_path / "llm")
    tonight = {f"V{i}": p for i, p in enumerate(prompts)}
    results, stopped = drift.check(cases, tonight.__getitem__, _request, llm)
    assert not stopped
    assert [r.status for r in results] == ["unstable", "changed", "same"]
    assert asked == ["H0", "H0", "H1", "H1", "H2"]  # asked again only when it differed
    assert results[0].again == Decisions(vulnerable=("F1",), entry_points=())
    assert results[1].again == Decisions(vulnerable=("F2",), entry_points=())
    assert drift.verdict(results) == "inconclusive"  # 3 compared: fewer than 5

    pinned = drift.Pinned(name="drift-t", role="extractor", model="m", prompt_version="v",
                          config_sha256="0" * 64, seed=1, pool=3, cases=tuple(cases))  # fmt: skip
    text = drift.render_markdown(drift.report(pinned, "a" * 64, "2026-12-03", results), pinned)
    assert "| `V0` | unstable | pinned vulnerable: F1" in text
    assert "asked again: the pinned decisions" in text
    assert "asked again vulnerable: F2 `pkg/m.py:f_F2`" in text


F9 = Decisions(vulnerable=("F9",), entry_points=())


def test_a_known_answer_is_compared_but_not_changed() -> None:
    case = _case(("F1", "F2"), n=9)
    prompt = _prompt([f"F{i}" for i in range(1, 10)])
    ids = [f"F{i}" for i in range(1, 10)]
    known = drift.compare(case, _answer({"F9"}, ids), prompt, frozenset({F9}))
    assert known.status == "known"
    assert known.names["F9"] == "pkg/m.py:f_F9"
    assert drift.compare(case, _answer({"F8"}, ids), prompt, frozenset({F9})).status == "changed"
    assert drift.compare(case, _answer({"F1", "F2"}, ids), prompt, frozenset({F9})).status == (
        "same"
    )


def test_a_second_answer_that_is_known_makes_the_prompt_unstable() -> None:
    case = _case(("F1", "F2"), n=9)
    prompt = _prompt([f"F{i}" for i in range(1, 10)])
    ids = [f"F{i}" for i in range(1, 10)]
    first = drift.compare(case, _answer({"F8"}, ids), prompt, frozenset({F9}))
    again = drift.confirm(first, case, _answer({"F9"}, ids), prompt, frozenset({F9}))
    assert again.status == "unstable"
    still = drift.confirm(first, case, _answer({"F7"}, ids), prompt, frozenset({F9}))
    assert still.status == "changed"


def _night(checked: str, sha: str, *cases: CaseResult) -> drift.DriftReport:
    return drift.DriftReport(pinned="drift-t", pinned_sha256=sha, model="m", checked=checked,
                             verdict="ok", counts={}, cases=cases)  # fmt: skip


def _pins(*cases: PinnedCase) -> drift.Pinned:
    return drift.Pinned(name="drift-t", role="extractor", model="m", prompt_version="v",
                        config_sha256="0" * 64, seed=1, pool=len(cases), cases=cases)  # fmt: skip


def test_an_answer_becomes_known_after_three_nights_on_these_pins() -> None:
    case_a = _case(("F1", "F2")).model_copy(update={"vulnerability": "A", "request_key": "ka"})
    case_b = _case(("F1",)).model_copy(update={"vulnerability": "B", "request_key": "kb"})
    pins = _pins(case_a, case_b)
    f2 = Decisions(vulnerable=("F2",), entry_points=())
    f3 = Decisions(vulnerable=("F3",), entry_points=())

    def seen(
        v: str, status: drift.CaseStatus, got: Decisions | None, again: Decisions | None = None
    ) -> CaseResult:
        return CaseResult(vulnerability=v, status=status, got=got, again=again,
                          names={"F2": "p.py:f2", "F3": "p.py:f3"})  # fmt: skip

    reports = [
        _night("2026-12-01", "s", seen("A", "changed", f2, f2), seen("B", "changed", f3, f3)),
        _night("2026-12-02", "s", seen("A", "unstable", f2, case_a.expected)),  # first answer
        _night("2026-12-03", "s", seen("A", "changed", f3, f2), seen("B", "changed", f3, f3)),
        _night("2026-12-03", "s", seen("A", "changed", f2, f2)),  # a re-run: the same night
        _night("2026-12-04", "other", seen("B", "changed", f3, f3)),  # other pins
        _night("2026-12-05", "s", seen("B", "input_changed", f3)),  # not compared
        _night("2026-12-06", "s", seen("A", "same", case_a.expected)),
    ]
    known = drift.learn(pins, "s", reports)
    assert [(a.vulnerability, a.decisions, a.nights) for a in known.answers] == [
        ("A", f2, ("2026-12-01", "2026-12-02", "2026-12-03")),
    ]  # B's F3: 2 nights on these pins; A's F3: 1
    assert known.answers[0].request_key == "ka"
    assert known.answers[0].names == {"F2": "p.py:f2"}
    assert known.reports == ("2026-12-01", "2026-12-02", "2026-12-03", "2026-12-05",
                             "2026-12-06")  # fmt: skip
    assert drift.known_decisions(known, pins, "s") == {"A": frozenset({f2})}
    assert drift.known_decisions(known, pins, "other") == {}  # the file is for other pins
    repinned = _pins(case_a.model_copy(update={"request_key": "new"}), case_b)
    assert drift.known_decisions(known, repinned, "s") == {}  # a new request: not known


def test_a_known_answer_is_not_asked_again(tmp_path: Path) -> None:
    from patchsight.pipeline.llm.client import LLMClient, RateLimiter

    prompts = [_prompt(["F1", "F2"]).model_copy(update={"hunk_ids": (f"H{i}",)}) for i in range(2)]
    cases = [_pinned_for(p, f"V{i}") for i, p in enumerate(prompts)]  # each pins F1
    asked: list[str] = []

    def backend(request: LLMRequest) -> tuple[str, int, int]:
        asked.append(request.messages[0]["content"])
        return _answer({"F2"}, ["F1", "F2"]), 5, 5

    llm = LLMClient(backend, RateLimiter(100_000, 100), tmp_path / "llm")
    f2 = Decisions(vulnerable=("F2",), entry_points=())
    tonight = {f"V{i}": p for i, p in enumerate(prompts)}
    results, _ = drift.check(cases, tonight.__getitem__, _request, llm, {"V0": frozenset({f2})})
    assert [r.status for r in results] == ["known", "changed"]
    assert asked == ["H0", "H1", "H1"]  # only the unknown answer is asked again
    pinned = drift.Pinned(name="drift-t", role="extractor", model="m", prompt_version="v",
                          config_sha256="0" * 64, seed=1, pool=2, cases=tuple(cases))  # fmt: skip
    text = drift.render_markdown(drift.report(pinned, "a" * 64, "2026-12-13", results), pinned)
    assert "| `V0` | known | a known answer: vulnerable: F2 `pkg/m.py:f_F2`" in text


def test_the_committed_known_answers_belong_to_the_committed_pins() -> None:
    import hashlib

    root = Path(__file__).resolve().parents[1]
    raw = (root / drift.PINNED).read_bytes()
    pins = drift.Pinned.model_validate_json(raw)
    known = drift.Known.model_validate_json((root / drift.KNOWN).read_bytes())
    assert known.pinned_sha256 == hashlib.sha256(raw).hexdigest()
    assert known.min_nights == drift.KNOWN_AFTER
    cases = {c.vulnerability: c for c in pins.cases}
    for a in known.answers:
        assert a.request_key == cases[a.vulnerability].request_key
        assert a.decisions != cases[a.vulnerability].expected
        assert len(set(a.nights)) >= known.min_nights
        assert set(a.nights) <= set(known.reports)
    assert drift.known_decisions(known, pins, known.pinned_sha256).keys() == {
        a.vulnerability for a in known.answers
    }
