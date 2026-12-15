from __future__ import annotations

from fastapi import Header, HTTPException

from ..config import get_settings


def require_api_key(x_api_key: str | None = Header(default=None), authorization: str | None = Header(default=None)) -> None:
    expected = get_settings().api_key.strip()
    if not expected:
        return
    provided = (x_api_key or "").strip()
    if not provided and authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()
    if provided != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
