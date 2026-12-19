import json
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import get_settings
from app.main import create_app
from app.openapi import build_schema

COMMITTED_SCHEMA = Path(__file__).parent.parent / "openapi.json"


async def test_docs_are_served_outside_production(client: AsyncClient) -> None:
    assert (await client.get("/api/openapi.json")).status_code == 200
    assert (await client.get("/api/docs")).status_code == 200


@pytest.mark.parametrize("path", ["/api/openapi.json", "/api/docs"])
async def test_docs_are_hidden_in_production(monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SECRET_KEY", "a-production-secret")
    get_settings.cache_clear()
    transport = ASGITransport(app=create_app())

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get(path)).status_code == 404


def test_committed_schema_matches_the_app() -> None:
    committed = json.loads(COMMITTED_SCHEMA.read_text())

    assert committed == build_schema(), "openapi.json is out of date: run `make openapi`"
