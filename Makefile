.PHONY: help install lint format typecheck test check reproduce ci figures

help: ## List the targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  make %-10s %s\n", $$1, $$2}'

install: ## Install every dependency, the pipeline's included
	uv sync --all-extras

lint: ## ruff: lint and format check
	uv run ruff check .
	uv run ruff format --check .

format: ## ruff: fix what it can, then format
	uv run ruff check --fix .
	uv run ruff format .

typecheck: ## mypy, strict, on src/
	uv run mypy src/

test: ## The offline tests: no network, no keys
	uv run pytest -m "not live and not slow"

check: lint typecheck test ## lint, typecheck and test

reproduce: ## Recompute the benchmark tables from committed files: no network, no API key
	uv run python -m patchsight.pipeline reproduce

ci: ## Everything the ci check runs, except the Docker build
	uv sync --locked --all-extras
	uv run python -I scripts/fetch_schemas.py
	PATCHSIGHT_REQUIRE_SCHEMAS=1 $(MAKE) check
	$(MAKE) reproduce
	uv run python -m patchsight.pipeline regression-check
	uv run python -m patchsight.pipeline eval-sets

figures: ## Redraw the results chart, the social card and the scorecard from the committed reports
	uv run python -m patchsight.pipeline results-chart
	uv run python -m patchsight.pipeline social-card
	uv run python -m patchsight.pipeline scorecard
	@echo "Re-render the social preview PNG if the card changed:"
	@echo "  uv run --no-project --with playwright==1.49.1 python -I scripts/render_social_preview.py"
