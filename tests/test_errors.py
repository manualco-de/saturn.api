from collections.abc import Callable

from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import BaseModel

from app.core.errors import AppError


class Payload(BaseModel):
    hostname: str


def add_test_routes(app: FastAPI) -> None:
    @app.get("/api/test/app-error")
    async def raise_app_error() -> None:
        raise AppError(404, "thing_not_found", "Thing not found.")

    @app.post("/api/test/validate")
    async def validate(payload: Payload) -> None:
        return None

    @app.get("/api/test/boom")
    async def boom() -> None:
        raise RuntimeError("secret detail")


async def test_app_error_uses_envelope(app: FastAPI, client: AsyncClient) -> None:
    add_test_routes(app)

    response = await client.get("/api/test/app-error")

    assert response.status_code == 404
    assert response.json() == {
        "error": {"code": "thing_not_found", "message": "Thing not found.", "fields": None}
    }


async def test_validation_error_keys_fields_by_name(app: FastAPI, client: AsyncClient) -> None:
    add_test_routes(app)

    response = await client.post("/api/test/validate", json={})

    body = response.json()
    assert response.status_code == 422
    assert body["error"]["code"] == "validation_error"
    assert list(body["error"]["fields"]) == ["hostname"]


async def test_unknown_route_uses_envelope(client: AsyncClient) -> None:
    response = await client.get("/api/nope")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "http_error"


async def test_unhandled_exception_hides_details(
    app: FastAPI, make_client: Callable[[FastAPI], AsyncClient]
) -> None:
    add_test_routes(app)

    async with make_client(app) as client:
        response = await client.get("/api/test/boom")

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert "secret detail" not in response.text
