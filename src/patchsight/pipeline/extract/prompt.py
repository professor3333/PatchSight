"""Render an extraction prompt: the advisory plus numbered candidates with their hunks.

* Candidates are numbered ``F1..Fn`` and hunks ``H1..Hm``. The model answers with these
  IDs, so validation is a set lookup and invented names cannot get through.
* Untrusted text (the advisory and the code) goes inside tags. Any closing-tag sequence
  inside it is neutralised, so data cannot break out of its tag.
* When the candidates exceed the token budget, or the number of answers that fit the
  output limit, they are ranked by BM25 against the advisory text and kept in rank order
  until either limit is reached. The result records which candidates were dropped, so
  truncation is never silent.
"""

import math
import re
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from patchsight.pipeline.diffs.hunks import Hunk
from patchsight.pipeline.llm.tokens import (
    MESSAGE_OVERHEAD,
    InputLimit,
    TokenCounter,
    input_tokens,
)

_VERSION = re.compile(r"^version:\s*(\S+)\s*$", re.MULTILINE)
_SECTION = re.compile(r"^## (system|user)\s*$", re.MULTILINE)
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


class PromptTemplate(BaseModel):
    model_config = ConfigDict(frozen=True)

    version: str
    system: str
    user: str


class AdvisoryText(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    summary: str
    details: str


class CandidateInput(BaseModel):
    """A changed function and the hunks of its file that touch it."""

    model_config = ConfigDict(frozen=True)

    path: str
    name: str
    kind: str
    hunks: tuple[Hunk, ...]
    # Which commit the hunks come from, so two commits touching one file never collide.
    source: str = ""
    # The fix adds it: no changed file defines it before the fix (``commits.defined_before``).
    added: bool = False


class Candidate(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    path: str
    name: str
    hunk_ids: tuple[str, ...]


class HunkRef(BaseModel):
    """Where a numbered hunk comes from: the commit, the file and both line ranges."""

    model_config = ConfigDict(frozen=True)

    id: str
    source: str
    path: str
    old_start: int
    old_count: int
    new_start: int
    new_count: int


class RenderedPrompt(BaseModel):
    model_config = ConfigDict(frozen=True)

    version: str
    messages: tuple[dict[str, str], ...]
    candidates: tuple[Candidate, ...]
    hunk_ids: tuple[str, ...]
    hunks: tuple[HunkRef, ...] = ()
    estimated_tokens: int
    truncated: bool
    dropped: tuple[str, ...]


def load_template(path: Path) -> PromptTemplate:
    text = path.read_text(encoding="utf-8")
    version = _VERSION.search(text)
    if version is None:
        raise ValueError(f"{path} has no 'version:' line")
    parts = _SECTION.split(text)
    sections = {parts[i]: parts[i + 1].strip() for i in range(1, len(parts) - 1, 2)}
    if set(sections) != {"system", "user"}:
        raise ValueError(f"{path} needs exactly a '## system' and a '## user' section")
    return PromptTemplate(
        version=version.group(1), system=sections["system"], user=sections["user"]
    )


def neutralise(text: str) -> str:
    """Stop untrusted text from closing the tag it sits in, and drop control characters."""
    cleaned = "".join(ch for ch in text if ch in "\n\t" or ch.isprintable())
    return cleaned.replace("</", "<\\/")


def terms(text: str) -> list[str]:
    """Lower-cased word pieces, splitting camelCase and snake_case."""
    found: list[str] = []
    for word in _WORD.findall(text):
        found.extend(piece.lower() for piece in _CAMEL.findall(word) if len(piece) > 1)
    return found


# Scores are compared at this many decimal places, far below any meaningful difference.
SCORE_DECIMALS = 9


def bm25_scores(
    query: str, documents: Sequence[str], k1: float = 1.5, b: float = 0.75
) -> list[float]:
    """Each document's BM25 score against ``query``, rounded so it is the same everywhere.

    The ranking must not depend on the process or the platform (rule 12): it decides which
    candidates a truncated prompt keeps, and so the prompt's cache key. Query terms are
    visited in sorted order, each score is summed exactly (``math.fsum``), and scores are
    rounded, so a last-bit difference between platforms' ``math.log`` cannot reorder a tie.
    """
    tokenised = [terms(doc) for doc in documents]
    count = len(tokenised)
    if not count:
        return []
    average = sum(len(t) for t in tokenised) / count or 1.0
    frequency = Counter(term for t in tokenised for term in set(t))
    query_terms = sorted(set(terms(query)))
    scores = []
    for tokens in tokenised:
        counts = Counter(tokens)
        parts = []
        for term in query_terms:
            tf = counts.get(term, 0)
            if not tf:
                continue
            idf = math.log(1 + (count - frequency[term] + 0.5) / (frequency[term] + 0.5))
            parts.append(idf * tf * (k1 + 1) / (tf + k1 * (1 - b + b * len(tokens) / average)))
        scores.append(round(math.fsum(parts), SCORE_DECIMALS))
    return scores


def bm25_rank(query: str, documents: Sequence[str], k1: float = 1.5, b: float = 0.75) -> list[int]:
    """Document indices, best match first. Ties keep the original order."""
    scores = bm25_scores(query, documents, k1, b)
    return [index for _, index in sorted((-score, index) for index, score in enumerate(scores))]


def _hunk_block(hunk_id: str, hunk: Hunk, max_lines: int) -> str:
    header = f"@@ -{hunk.old_start},{hunk.old_count} +{hunk.new_start},{hunk.new_count} @@"
    lines = list(hunk.lines[:max_lines])
    if len(hunk.lines) > max_lines:
        lines.append(f"[... {len(hunk.lines) - max_lines} more lines not shown]")
    body = neutralise("\n".join([header, *lines]))
    return f'<hunk id="{hunk_id}">\n{body}\n</hunk>'


def _advisory_text(advisory: AdvisoryText, max_chars: int | None = None) -> str:
    """The advisory as the prompt shows it; with ``max_chars``, its details cut to that many
    characters at a word boundary, with a note of what is left out. The summary stays whole."""
    details = advisory.details
    if max_chars is not None and len(details) > max_chars:
        kept = details[:max_chars]
        if (space := kept.rfind(" ")) > 0 and len(details) > max_chars:
            kept = kept[:space]
        details = f"{kept}\n[... {len(details) - len(kept):,} more characters not shown]"
    return neutralise(f"{advisory.summary}\n\n{details}".strip())


def _hunk_ids(inputs: Sequence[CandidateInput]) -> dict[tuple[str, str, int], str]:
    # Hunk IDs are global, in file and hunk order, so a hunk shared by two candidates has
    # one ID that both can cite.
    keys = sorted({(c.source, c.path, h.index) for c in inputs for h in c.hunks})
    return {key: f"H{n}" for n, key in enumerate(keys, 1)}


def _shown(item: CandidateInput, max_hunks: int | None) -> list[Hunk]:
    hunks = sorted(item.hunks, key=lambda h: h.index)
    return hunks if max_hunks is None else hunks[:max_hunks]


def _block(
    cid: str,
    item: CandidateInput,
    hunk_id: dict[tuple[str, str, int], str],
    max_lines: int,
    max_hunks: int | None = None,
) -> str:
    shown = _shown(item, max_hunks)
    blocks = [_hunk_block(hunk_id[(item.source, item.path, h.index)], h, max_lines) for h in shown]
    if len(shown) < len(item.hunks):
        blocks.append(f"[... {len(item.hunks) - len(shown)} more hunks not shown]")
    attributes = f'id="{cid}" file="{neutralise(item.path)}" name="{neutralise(item.name)}"'
    return f'<candidate {attributes} kind="{item.kind}">\n' + "\n".join(blocks) + "\n</candidate>"


class BudgetPlan(BaseModel):
    """What fitting a prompt to its budget works from: the tokens every prompt spends on the
    instructions and the advisory, each candidate's own tokens, and the BM25 rank order."""

    model_config = ConfigDict(frozen=True)

    base_tokens: int
    costs: tuple[int, ...]
    order: tuple[int, ...]  # candidate indices, best match first
    scores: tuple[float, ...]  # each candidate's BM25 score, as ranked


def budget_plan(
    template: PromptTemplate,
    advisory: AdvisoryText,
    inputs: Sequence[CandidateInput],
    counter: TokenCounter,
    max_hunk_lines: int,
    advisory_chars: int | None = None,
    max_hunks: int | None = None,
) -> BudgetPlan:
    """``advisory_chars`` and ``max_hunks`` shorten what the prompt shows (``render``); the
    candidates are ranked against the whole advisory either way."""
    advisory_text = _advisory_text(advisory)
    shown = _advisory_text(advisory, advisory_chars)
    hunk_id = _hunk_ids(inputs)
    base = template.system + template.user.replace("{{advisory}}", shown)
    documents = [f"{i.name} {' '.join(h for x in i.hunks for h in x.lines)}" for i in inputs]
    blocks = [_block("F0000", i, hunk_id, max_hunk_lines, max_hunks) for i in inputs]
    return BudgetPlan(
        base_tokens=counter.count(base) + 2 * MESSAGE_OVERHEAD,
        costs=tuple(counter.count(b) for b in blocks),
        order=tuple(bm25_rank(advisory_text, documents)),
        scores=tuple(bm25_scores(advisory_text, documents)),
    )


CandidateOrder = Literal["bm25", "smallest_first", "existing_first"]
# What a prompt cut to a provider's input limit keeps at least, as long as it can: the first
# characters of the advisory's details, and lines of each hunk.
ADVISORY_FLOOR_CHARS = 2000
HUNK_LINES_FLOOR = 10


def smallest_first(costs: Sequence[int]) -> tuple[int, ...]:
    """Candidate indices by token cost, cheapest first, ties in file order (E10)."""
    return tuple(sorted(range(len(costs)), key=lambda i: (costs[i], i)))


def existing_first(order: Sequence[int], added: Sequence[bool]) -> tuple[int, ...]:
    """``order`` with the candidates the fix adds moved behind the others, each group in the
    order it had (E20): vulnerable code exists before the fix, so new code goes last."""
    return tuple(sorted(order, key=lambda i: added[i]))


def fit(
    order: Sequence[int],
    costs: Sequence[int],
    base_tokens: int,
    budget_tokens: int,
    max_candidates: int | None = None,
) -> set[int]:
    """The candidates a prompt keeps, taken in ``order``: the first always, the others
    while they fit the budget (and, with ``max_candidates``, the output limit)."""
    kept: set[int] = set()
    used = base_tokens
    for index in order:
        full = max_candidates is not None and len(kept) >= max_candidates
        if kept and (full or used + costs[index] > budget_tokens):
            continue
        kept.add(index)
        used += costs[index]
    return kept


def render(
    template: PromptTemplate,
    advisory: AdvisoryText,
    inputs: Sequence[CandidateInput],
    budget_tokens: int,
    counter: TokenCounter,
    max_hunk_lines: int,
    max_candidates: int | None = None,
    candidate_order: CandidateOrder = "bm25",
    input_limit: InputLimit | None = None,
) -> RenderedPrompt:
    """Render the prompt, keeping as many candidates as fit within ``budget_tokens``.

    ``max_candidates`` caps the count as well, so the model's answer fits its output limit.
    ``candidate_order`` decides which are kept when not all fit; a prompt that is not cut is
    the same under every order.

    A prompt always keeps its first candidate, and its advisory whole, so a long advisory or
    one candidate with a very long diff can pass the budget. ``input_limit`` is the
    provider's limit on one request: a prompt above it would never be sent (a dead letter),
    so it is cut to ``input_limit.cut_to`` instead (``_cut``) and marked truncated. A prompt
    within the limit is rendered exactly as before.
    """

    def attempt(chars: int | None, lines: int, hunks: int | None) -> RenderedPrompt:
        return _render(template, advisory, inputs, budget_tokens, counter, lines,
                       max_candidates, candidate_order, chars, hunks)  # fmt: skip

    prompt = attempt(None, max_hunk_lines, None)
    if input_limit is None or input_tokens(counter, prompt.messages) <= input_limit.refused_above:
        return prompt
    cut = _cut(attempt, advisory, inputs, max_hunk_lines, counter, input_limit.cut_to)
    return cut.model_copy(update={"truncated": True})


def _cut(
    attempt: Callable[[int | None, int, int | None], RenderedPrompt],
    advisory: AdvisoryText,
    inputs: Sequence[CandidateInput],
    max_hunk_lines: int,
    counter: TokenCounter,
    target: int,
) -> RenderedPrompt:
    """The prompt cut until it fits ``target``, in this order: the advisory's details, down
    to ``ADVISORY_FLOOR_CHARS``; lines per hunk, halved down to ``HUNK_LINES_FLOOR``; hunks
    per candidate, halved down to one; lines per hunk, down to one. The first that fits is
    kept; if none does, the last, which the client then refuses as before."""

    def fits(prompt: RenderedPrompt) -> bool:
        return input_tokens(counter, prompt.messages) <= target

    # 1. The advisory: the most of its details that fits beside the code, by bisection.
    low, high = min(ADVISORY_FLOOR_CHARS, len(advisory.details)), len(advisory.details)
    if fits(attempt(low, max_hunk_lines, None)):
        while low < high:
            middle = (low + high + 1) // 2
            if fits(attempt(middle, max_hunk_lines, None)):
                low = middle
            else:
                high = middle - 1
        return attempt(low, max_hunk_lines, None)
    chars = low
    # 2. Lines per hunk, then 3. hunks per candidate, then 4. lines again.
    steps: list[tuple[int, int | None]] = []
    lines = max_hunk_lines
    while lines > HUNK_LINES_FLOOR:
        lines = max(HUNK_LINES_FLOOR, lines // 2)
        steps.append((lines, None))
    hunks = max((len(i.hunks) for i in inputs), default=1)
    while hunks > 1:
        hunks = max(1, hunks // 2)
        steps.append((lines, hunks))
    while lines > 1:
        lines = max(1, lines // 2)
        steps.append((lines, 1))
    prompt = attempt(chars, max_hunk_lines, None)
    for step_lines, step_hunks in steps:
        prompt = attempt(chars, step_lines, step_hunks)
        if fits(prompt):
            break
    return prompt


def _render(
    template: PromptTemplate,
    advisory: AdvisoryText,
    inputs: Sequence[CandidateInput],
    budget_tokens: int,
    counter: TokenCounter,
    max_hunk_lines: int,
    max_candidates: int | None,
    candidate_order: CandidateOrder,
    advisory_chars: int | None = None,
    max_hunks: int | None = None,
) -> RenderedPrompt:

    def estimate(text: str) -> int:
        return counter.count(text)

    advisory_text = _advisory_text(advisory, advisory_chars)
    hunk_id = _hunk_ids(inputs)

    def block(cid: str, item: CandidateInput) -> str:
        return _block(cid, item, hunk_id, max_hunk_lines, max_hunks)

    plan = budget_plan(template, advisory, inputs, counter, max_hunk_lines, advisory_chars,
                       max_hunks)  # fmt: skip
    order = plan.order
    if candidate_order == "smallest_first":
        order = smallest_first(plan.costs)
    elif candidate_order == "existing_first":
        order = existing_first(plan.order, [i.added for i in inputs])
    kept = fit(order, plan.costs, plan.base_tokens, budget_tokens, max_candidates)
    kept_in_order = [i for i in range(len(inputs)) if i in kept]

    candidates: list[Candidate] = []
    blocks: list[str] = []
    refs: dict[str, HunkRef] = {}
    for number, index in enumerate(kept_in_order, 1):
        item = inputs[index]
        cid = f"F{number}"
        shown = _shown(item, max_hunks)  # the hunks the prompt shows, so cites
        for h in shown:
            hid = hunk_id[(item.source, item.path, h.index)]
            refs.setdefault(
                hid,
                HunkRef(
                    id=hid, source=item.source, path=item.path, old_start=h.old_start,
                    old_count=h.old_count, new_start=h.new_start, new_count=h.new_count,
                ),
            )  # fmt: skip
        candidates.append(
            Candidate(
                id=cid,
                path=item.path,
                name=item.name,
                hunk_ids=tuple(hunk_id[(item.source, item.path, h.index)] for h in shown),
            )
        )
        blocks.append(block(cid, item))

    user = (
        template.user.replace("{{advisory_id}}", neutralise(advisory.id))
        .replace("{{advisory}}", advisory_text)
        .replace("{{candidates}}", "\n".join(blocks))
    )
    messages = ({"role": "system", "content": template.system}, {"role": "user", "content": user})
    dropped = tuple(inputs[i].name for i in range(len(inputs)) if i not in kept)
    return RenderedPrompt(
        version=template.version,
        messages=messages,
        candidates=tuple(candidates),
        hunk_ids=tuple(
            sorted({h for c in candidates for h in c.hunk_ids}, key=lambda x: int(x[1:]))
        ),
        estimated_tokens=estimate(template.system) + estimate(user) + 2 * MESSAGE_OVERHEAD,
        truncated=bool(dropped),
        dropped=dropped,
        hunks=tuple(sorted(refs.values(), key=lambda r: int(r.id[1:]))),
    )
