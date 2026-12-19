from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient


def add_routes(app: FastAPI) -> None:
    @app.post("/api/test/change")
    async def change() -> dict[str, bool]:
        return {"changed": True}

    @app.get("/api/test/read")
    async def read() -> dict[str, bool]:
        return {"read": True}


async def test_post_without_the_header_is_blocked(app: FastAPI) -> None:
    add_routes(app)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/api/test/change")

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_header_missing"


async def test_post_with_the_header_passes(app: FastAPI, client: AsyncClient) -> None:
    add_routes(app)

    response = await client.post("/api/test/change")

    assert response.status_code == 200


async def test_get_without_the_header_is_not_blocked(app: FastAPI) -> None:
    add_routes(app)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/api/test/read")

    assert response.status_code == 200
