from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.api.routes import router
from app.configuration.logging import configure_logging
from app.configuration.settings import get_settings
from app.db.session import get_db_manager
from app.interceptor.gateway import AgentShieldGateway

configure_logging()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db_mgr = get_db_manager()
    db_mgr.init_db()
    gw = AgentShieldGateway()
    with db_mgr.session() as db:
        gw.bootstrap_defaults(db)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="AgentShield Security Gateway API",
        version="0.1.0",
        description="Persistent Provenance-Aware Security Gateway for Autonomous AI Agents",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(router)

    static_dir = settings.frontend_static_dir
    if static_dir.exists() and static_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(static_dir), html=True), name="frontend-ui")

    return app


app = create_app()
