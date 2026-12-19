.PHONY: install format lint types test check run openapi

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
