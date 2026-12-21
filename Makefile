.PHONY: install format lint types test check run worker openapi db-up migrate revision checklist-import checklist-export make-admin deploy-validate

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

worker:
	python worker.py

# Runs with ENVIRONMENT=test so no secrets are needed. Writes to a temporary file
# and moves it over openapi.json only on success, so a failure never empties it.
openapi:
	ENVIRONMENT=test python -m app.openapi > openapi.json.tmp || { rm -f openapi.json.tmp; exit 1; }
	mv openapi.json.tmp openapi.json

db-up:
	docker compose -f compose.dev.yml up -d

migrate:
	alembic upgrade head

revision:
	alembic revision --autogenerate -m "$(m)"

checklist-import:
	python -m app.checks.cli import checklist

checklist-export:
	python -m app.checks.cli export checklist

make-admin:
	python -m app.auth.cli make-admin "$(EMAIL)"

deploy-validate:
	docker compose -f deploy/docker-compose.yml --env-file deploy/.env.example config -q
