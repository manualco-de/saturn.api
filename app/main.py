from fastapi import APIRouter, FastAPI

from app.auth import router as auth_router
from app.checks import router as checks_router
from app.core import health
from app.core.config import get_settings
from app.core.csrf import CsrfMiddleware
from app.core.errors import register_error_handlers
from app.enquiries import router as enquiries_router
from app.scans import router as scans_router
from app.targets import router as targets_router


def create_app() -> FastAPI:
    is_production = get_settings().environment == "production"
    app = FastAPI(
        title="Saturn API",
        openapi_url=None if is_production else "/api/openapi.json",
        docs_url=None if is_production else "/api/docs",
        redoc_url=None,
    )
    register_error_handlers(app)
    app.add_middleware(CsrfMiddleware)

    api_router = APIRouter(prefix="/api")
    api_router.include_router(health.router)
    api_router.include_router(auth_router.router)
    api_router.include_router(targets_router.router)
    api_router.include_router(scans_router.router)
    api_router.include_router(checks_router.router)
    api_router.include_router(enquiries_router.router)
    app.include_router(api_router)
    return app
