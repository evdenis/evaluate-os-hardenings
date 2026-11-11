# Development targets for the evaluate-os skill.
#
# RESEARCH points at a checkout of the research repository that owns the
# authoritative catalogue. When the skill is mounted as its submodule
# (.claude/skills/evaluate-os) the default below finds it; override otherwise.

RESEARCH ?= $(firstword $(wildcard ../../.. ../os-hardening-evaluation-research))

.PHONY: test lint format check catalog-sync catalog-check

test:
	uv run python -m unittest discover -s tests -t .

lint:
	npx --yes markdownlint-cli2 "**/*.md"
	uv run ruff check evalos tests
	uv run ruff format --check evalos tests
	uv run ty check evalos tests

format:
	uv run ruff check --fix evalos tests
	uv run ruff format evalos tests

catalog-sync:
	uv run python -m evalos catalog sync --from $(RESEARCH)

catalog-check:
	uv run python -m evalos catalog check --from $(RESEARCH)

check: lint test
