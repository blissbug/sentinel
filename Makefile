.PHONY: up down test lint typecheck migrate accept-r01

up:
	docker compose up -d --build
down:
	docker compose down
test:
	uv run python -m pytest
lint:
	uv run ruff check .
	uv run lint-imports
typecheck:
	uv run mypy sentinel
migrate:
	uv run alembic upgrade head
accept-r01:
	uv run python tools/check_fr_coverage.py --release 0.1
	uv run python tools/check_invariants.py --release 0.1
	uv run python tools/check_claims.py
