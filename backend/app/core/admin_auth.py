"""Admin token resolution and request authentication for the API and WebSockets."""

from __future__ import annotations

import asyncio
import hmac
import logging
import re
import secrets
from urllib.parse import unquote

from fastapi import HTTPException, Request

from app.core.config import get_settings
from app.core.security import SecretVault
from app.db.session import dispose_db, get_session_factory, init_db
from app.models.entities import AdminToken

logger = logging.getLogger("aisec.auth")

TOKEN_COOKIE = "aisec_admin_token"
_DOWNLOAD_PATH = re.compile(r"^/api/scans/[^/]+/documents/[^/]+/download$")
_generated_token = ""


def active_admin_token() -> str:
    """The configured token, else the generated one unless the operator opted out of auth."""
    settings = get_settings()
    configured = settings.AISEC_ADMIN_TOKEN.strip()
    if configured:
        return configured
    return "" if settings.AISEC_ALLOW_UNAUTHENTICATED else _generated_token


def auth_required() -> bool:
    settings = get_settings()
    return bool(settings.AISEC_ADMIN_TOKEN.strip()) or not settings.AISEC_ALLOW_UNAUTHENTICATED


def token_matches(supplied: str) -> bool:
    token = active_admin_token()
    if not token or not supplied:
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8"))


def supplied_token(request: Request) -> str:
    header = request.headers.get("X-AISec-Token", "").strip()
    if header:
        return header
    authorization = request.headers.get("Authorization", "").strip()
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    # Download links and the noVNC iframe cannot set headers, so these read-only routes accept a cookie.
    path = request.scope["path"]
    if request.method == "GET" and (path.startswith("/api/browser/novnc/client/") or _DOWNLOAD_PATH.match(path)):
        return unquote(request.cookies.get(TOKEN_COOKIE, ""))
    return ""


def require_admin_token(request: Request) -> None:
    """Dependency for routes that run commands: never available on an open dashboard."""
    if not token_matches(supplied_token(request)):
        raise HTTPException(
            status_code=403,
            detail="This action requires an admin token. Set AISEC_ADMIN_TOKEN and send it as X-AISec-Token.",
        )


async def ensure_admin_token() -> None:
    """Give an install without AISEC_ADMIN_TOKEN (e.g. an upgraded .env) a persisted token."""
    global _generated_token
    _generated_token = ""
    settings = get_settings()
    if settings.AISEC_ADMIN_TOKEN.strip():
        return
    if settings.AISEC_ALLOW_UNAUTHENTICATED:
        logger.warning("AISEC_ALLOW_UNAUTHENTICATED=true: the API is open to anyone who can reach it.")
        return

    vault = SecretVault()
    async with get_session_factory()() as db:
        row = await db.get(AdminToken, 1)
        if row is not None:
            try:
                _generated_token = vault.decrypt_dict(row.token_encrypted)["token"]
            except Exception:
                logger.warning("Stored admin token cannot be decrypted (encryption key changed); replacing it.")
                await db.delete(row)
                await db.flush()
        if not _generated_token:
            _generated_token = secrets.token_urlsafe(32)
            db.add(AdminToken(id=1, token_encrypted=vault.encrypt_dict({"token": _generated_token})))
            await db.commit()
            logger.warning(
                "No AISEC_ADMIN_TOKEN was configured, so one was generated. SAVE THIS, it is printed once: %s "
                "(enter it in the dashboard, or set your own AISEC_ADMIN_TOKEN in .env).",
                _generated_token,
            )
            return
    logger.warning(
        "Using the generated admin token. Show it with: docker compose exec backend python -m app.core.admin_auth"
    )


async def _print_token() -> None:
    await init_db()
    await ensure_admin_token()
    print(active_admin_token() or "No token: AISEC_ALLOW_UNAUTHENTICATED=true")
    await dispose_db()


if __name__ == "__main__":
    asyncio.run(_print_token())
