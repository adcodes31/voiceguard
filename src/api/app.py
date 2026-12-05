"""FastAPI application factory, exception handlers, lifespan, and static UI serving."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from src.api.container import AppContainer, build_container
from src.api.routes.analytics import router as analytics_router
from src.api.routes.audits import router as audits_router
from src.api.routes.batches import router as batches_router
from src.api.routes.health import router as health_router
from src.api.routes.policies import router as policies_router
from src.core.config import Settings
from src.core.exceptions import VoiceGuardError


def create_app(settings: Settings | None = None) -> FastAPI:
    container: AppContainer = build_container(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.container = container
        container.startup()
        try:
            yield
        finally:
            container.shutdown()

    app = FastAPI(
        title="VoiceGuard API",
        version=container.settings.app_version,
        description="Autonomous Voice Agent Safety & Compliance Verification Platform",
        lifespan=lifespan,
    )
    app.state.container = container

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(VoiceGuardError)
    async def voiceguard_error_handler(_request: Request, exc: VoiceGuardError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error_code": exc.error_code,
                "message": exc.message,
                "details": exc.details,
            },
        )

    @app.exception_handler(RequestValidationError)
    async def request_validation_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error_code": "INVALID_TRANSCRIPT",
                "message": "Malformed JSON or invalid request schema.",
                "details": {"errors": jsonable_encoder(exc.errors())},
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={
                "error_code": "INTERNAL_ERROR",
                "message": "Unexpected internal error; check structured server logs.",
                "details": {"error_type": type(exc).__name__},
            },
        )

    app.include_router(health_router)
    app.include_router(audits_router)
    app.include_router(batches_router)
    app.include_router(policies_router)
    app.include_router(analytics_router)

    # Serve compiled React frontend if built into frontend/dist
    dist_dir = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if dist_dir.exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str):
            if full_path.startswith("api/") or full_path == "metrics":
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            candidate = dist_dir / full_path
            if full_path and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(dist_dir / "index.html")

    return app


app = create_app()
