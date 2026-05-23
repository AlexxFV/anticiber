from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from app.api.router import api_router
from app.core.config import get_settings
from app.db.base import Base
from app.db.session import SessionLocal, engine
from app.services.config_service import apply_stored_configs_to_runtime
from app.services.demo_data_service import seed_demo_data
from app.services.scheduler_service import start_scheduler, stop_scheduler
from app.services.sync_service import sync_all_feeds

settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        apply_stored_configs_to_runtime(db)
        if settings.demo_mode:
            seed_demo_data(db)
        if settings.initial_sync_on_startup and "PYTEST_CURRENT_TEST" not in os.environ:
            try:
                await sync_all_feeds(db)
            except Exception:
                # Startup must continue even if external feeds fail.
                pass
    scheduler_started = False
    if "PYTEST_CURRENT_TEST" not in os.environ:
        start_scheduler(interval_seconds=1800)
        scheduler_started = True
    yield
    if scheduler_started:
        await stop_scheduler()


app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list or ["*"],
    allow_origin_regex=r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts_list + ["testserver"])


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response

app.include_router(api_router, prefix=settings.api_prefix)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "app": settings.app_name, "demo_mode": settings.demo_mode}


@app.get(f"{settings.api_prefix}/health")
def api_health() -> dict:
    return health()
