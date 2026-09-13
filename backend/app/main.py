"""FastAPI application entrypoint."""

from __future__ import annotations

from fastapi import FastAPI

from .api.routes import router as api_router
from .config import get_settings
from .database import init_db

app = FastAPI(title="AI Software Security Auditor", version="0.1.0")
app.include_router(api_router)


@app.on_event("startup")
def _startup() -> None:
    init_db()
    get_settings()


@app.get("/api/health")
def health() -> dict:
    s = get_settings()
    return {"status": "ok", "llm_model": s.llm_model, "sandbox_mode": s.sandbox_mode}


def create_app() -> FastAPI:
    return app