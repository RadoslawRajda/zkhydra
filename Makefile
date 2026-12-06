.PHONY: all prereg-check format lint check test clean install-hooks help

help:  ## Show this help message
	@echo 'Usage: make [target]'
	@echo ''
	@echo 'Available targets:'
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

format:  ## Format code with black and isort
	@echo "Running black..."
	@uv run black zkhydra/
	@echo "Running isort..."
	@uv run isort zkhydra/ --profile black
	@echo "✅ Formatting complete!"

lint:  ## Run ruff linter and fix issues
	@echo "Running ruff..."
	@uv run ruff check zkhydra/ --fix
	@echo "✅ Linting complete!"

check:  ## Check code without making changes
	@echo "Checking with ruff..."
	@uv run ruff check zkhydra/
	@echo "Checking format with black..."
	@uv run black zkhydra/ --check
	@echo "Checking imports with isort..."
	@uv run isort zkhydra/ --check-only --profile black
	@echo "✅ All checks passed!"

prereg-check:  ## Enforce the preregistration artifact and hypothesis freeze gate
	@sh scripts/check_prereg.sh

# Keep the gate and all checks in this recipe: parallel prerequisites could run first.
CASES_META ?= data/cases_meta.csv
RUNS_FINAL ?= results/runs_final.csv
ANALYSIS_OUT ?= results/phase5
RAW_SOURCE ?=

all:  ## Reproduce the frozen thesis analysis from the external raw snapshot
	@sh scripts/check_prereg.sh
	@git rev-parse --verify 'refs/tags/hypotheses-frozen^{commit}' >/dev/null 2>&1 || { echo 'Missing hypotheses-frozen tag' >&2; exit 1; }
	@test -f "$(CASES_META)" || { echo 'Missing final case metadata: $(CASES_META)' >&2; exit 1; }
	@test -f "$(RUNS_FINAL)" || { echo 'Missing final adjudicated runs: $(RUNS_FINAL)' >&2; exit 1; }
	@test -n "$(RAW_SOURCE)" || { echo 'Set RAW_SOURCE to the full immutable data/raw snapshot' >&2; exit 1; }
	@python3 scripts/detection_gap/reproduce.py --raw-source "$(RAW_SOURCE)" --cases "$(CASES_META)" --runs-final "$(RUNS_FINAL)" --analysis-out "$(ANALYSIS_OUT)"

install-hooks:  ## Install pre-commit git hooks
	@echo "Installing pre-commit hooks..."
	@uv pip install pre-commit
	@pre-commit install
	@echo "✅ Pre-commit hooks installed! Checks will run automatically on git commit."

clean:  ## Remove generated files and caches
	@find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	@find . -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true
	@find . -type f -name "*.pyc" -delete
	@find . -type f -name "*.pyo" -delete
	@echo "✅ Cleaned up!"
