"""Load provider, model and budget settings from ``configs/llm.toml``."""

import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, model_validator

from patchsight.pipeline.llm.tokens import InputLimit, TokenizerConfig

# The note a repair round adds to the prompt and the failed answer, in tokens at most.
REPAIR_NOTE = 400


class ProviderConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    base_url: str
    api_key_env: str
    tokens_per_minute: int
    requests_per_day: int
    tokens_per_day: int | None = None
    # A separate cap on input tokens per minute, which one request must also fit under.
    input_tokens_per_minute: int | None = None


class ModelConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    provider: str
    model: str
    max_output_tokens: int
    seed: int
    extra: dict[str, Any] = {}
    # Output tokens per minute the provider allows this model, when it enforces a limit of
    # its own. A request whose output allowance exceeds it is refused outright, so
    # max_output_tokens must fit; the client also paces requests to stay under it.
    output_tokens_per_minute: int | None = None
    # This role's own output-capacity cap, in place of budget.output_tokens_per_candidate:
    # a prompt holds at most max_output_tokens // this many candidates.
    output_tokens_per_candidate: int | None = None

    @model_validator(mode="after")
    def _output_fits(self) -> "ModelConfig":
        limit = self.output_tokens_per_minute
        if limit is not None and self.max_output_tokens > limit:
            raise ValueError(
                f"{self.model}: max_output_tokens {self.max_output_tokens} exceeds the "
                f"provider's {limit} output tokens per minute, so every request would be refused"
            )
        return self


class BudgetConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    max_prompt_tokens: int
    max_hunk_lines: int
    # Output tokens one answered candidate needs (verdict, rationale, citations, and for
    # reasoning models their reasoning). When set, a prompt holds at most
    # max_output_tokens // this many candidates, so the answer fits the output limit.
    output_tokens_per_candidate: int | None = None
    # How candidates are ordered when a prompt must be cut to its budget (experiment E10):
    # BM25 against the advisory; the smallest first, which kept more true functions but gave
    # no better picks (E12); or BM25 with the definitions the fix adds last (E20).
    candidate_order: Literal["bm25", "smallest_first", "existing_first"] = "bm25"
    # When output_tokens_per_candidate applies: to every prompt, or only to a second try
    # after a prompt with more candidates got no valid answer (E12: cutting every prompt
    # left vulnerable functions out). A role's own output_tokens_per_candidate, set for a
    # provider's output limit, always applies.
    output_cap: Literal["always", "retry"] = "always"


class ValidationConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    # Accept an entry point that matches no definition exactly but exactly one on a dotted
    # boundary (``SetValue`` for ``Paved.SetValue``), kept as that definition's name.
    dotted_entry_points: bool = False
    # Which definitions an entry point may name (rule 5; #193, experiment E18):
    # - "both_sides": every definition in a changed file, before or after the fix, so a
    #   function or class the fix itself adds passes;
    # - "before_fix": those at the fix commit's parent, plus methods the fix adds to a class
    #   that existed. Held: the parent is a wrong stand-in for the vulnerable version when the
    #   linked commit is not the one the vulnerable releases lack (owner's review);
    # - "affected_release": a name that exists before the fix or in the newest affected
    #   release (release_names.py), so only a name neither has is dropped; both sides where no
    #   release can be read or matched.
    entry_point_definitions: Literal["both_sides", "before_fix", "affected_release"] = "both_sides"


class LLMConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    providers: dict[str, ProviderConfig]
    models: dict[str, ModelConfig]
    budget: BudgetConfig
    tokenizer: TokenizerConfig
    validation: ValidationConfig = ValidationConfig()

    def prompt_budget(self, role: str) -> int:
        """Largest prompt, in exact tokens, that still fits the repair round under the caps.

        A repair round sends the prompt, the previous answer (up to ``max_output_tokens``)
        and a short repair note, and asks for another ``max_output_tokens``.
        """
        model = self.models[role]
        provider = self.providers[model.provider]
        limits = [self.budget.max_prompt_tokens, self._repair_fits(role)]
        if provider.input_tokens_per_minute is not None:
            limits.append(provider.input_tokens_per_minute - model.max_output_tokens - REPAIR_NOTE)
        return max(0, min(limits))

    def _repair_fits(self, role: str) -> int:
        model = self.models[role]
        provider = self.providers[model.provider]
        return provider.tokens_per_minute - 2 * model.max_output_tokens - REPAIR_NOTE

    def input_bounds(self, role: str) -> InputLimit | None:
        """For a provider with a request input limit: the limit, and the size a prompt over
        it is cut to, so that its repair round fits as well. None without a limit."""
        limit = self.input_limit(role)
        if limit is None:
            return None
        repair = limit - self.models[role].max_output_tokens - REPAIR_NOTE
        return InputLimit(refused_above=limit, cut_to=max(1, min(repair, self._repair_fits(role))))

    def input_limit(self, role: str) -> int | None:
        """The most input tokens the role's provider accepts in one request, or None.

        The prompt budget keeps prompts under it, except where the top candidate alone is
        larger (a prompt keeps at least one); the client then refuses to send it."""
        return self.providers[self.models[role].provider].input_tokens_per_minute

    def candidate_limit(self, role: str) -> int | None:
        """Most candidates a prompt holds so its answer fits the role's output limit, or
        None for no limit. A role's own ``output_tokens_per_candidate`` takes the place of
        the budget's, which applies here only with ``output_cap = "always"``."""
        model = self.models[role]
        if model.output_tokens_per_candidate is not None:
            return max(1, model.max_output_tokens // model.output_tokens_per_candidate)
        if self.budget.output_cap == "always":
            return self._budget_limit(role)
        return None

    def retry_candidate_limit(self, role: str) -> int | None:
        """With ``output_cap = "retry"``: the most candidates a second try holds after a
        prompt got no valid answer. None when the cap already applies to every prompt."""
        if self.models[role].output_tokens_per_candidate is not None:
            return None
        return self._budget_limit(role) if self.budget.output_cap == "retry" else None

    def _budget_limit(self, role: str) -> int | None:
        per_candidate = self.budget.output_tokens_per_candidate
        if per_candidate is None:
            return None
        return max(1, self.models[role].max_output_tokens // per_candidate)


def load_config(path: Path) -> LLMConfig:
    return LLMConfig.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))
