.PHONY: install format lint types test check run openapi db-up migrate revision

install:
	pip install -e ".[dev]"

format:
	ruff check --fix .
	ruff format .

lint:
	ruff check .
	ruff format --check .

types:
	mypy .

test:
	pytest

check: lint types test

run:
	uvicorn app.main:create_app --reload --factory

openapi:
	python -m app.openapi > openapi.json

db-up:
	docker compose -f compose.dev.yml up -d

migrate:
	alembic upgrade head

revision:
	alembic revision --autogenerate -m "$(m)"
