import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "Dockerfile").read_text()
DOCKERIGNORE = (ROOT / ".dockerignore").read_text().splitlines()


def test_uses_the_python_slim_base_image_in_every_stage() -> None:
    images = re.findall(r"^FROM (\S+)", DOCKERFILE, flags=re.MULTILINE)
    assert images == ["python:3.14-slim", "python:3.14-slim"]


def test_runtime_stage_runs_as_a_non_root_user() -> None:
    users = re.findall(r"^USER (\S+)", DOCKERFILE, flags=re.MULTILINE)
    assert users
    assert users[-1] not in {"root", "0"}


def test_no_env_file_is_copied() -> None:
    assert ".env" not in DOCKERFILE


def test_migrations_are_included() -> None:
    assert "alembic.ini" in DOCKERFILE
    assert "COPY alembic ./alembic" in DOCKERFILE


def test_default_command_runs_uvicorn_behind_a_proxy() -> None:
    assert "--proxy-headers" in DOCKERFILE
    assert '"uvicorn"' in DOCKERFILE


def test_dockerignore_excludes_secrets_history_and_tests() -> None:
    assert {".env*", ".git", "tests/"} <= set(DOCKERIGNORE)
