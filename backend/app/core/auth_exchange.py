"""Automated form/JSON login exchange helper for Crucial Key username/password credentials."""

from __future__ import annotations

from typing import Any

import httpx

from app.core.scope_guard import ScopeGuard, is_blocked_address
from app.core.security import LogRedactor

TOKEN_KEYS = ("access_token", "token", "jwt", "id_token", "auth_token")


def _extract_token_from_json(obj: Any) -> str | None:
    if isinstance(obj, dict):
        for key in TOKEN_KEYS:
            val = obj.get(key)
            if isinstance(val, str) and len(val) >= 8:
                return val
        for val in obj.values():
            found = _extract_token_from_json(val)
            if found:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _extract_token_from_json(item)
            if found:
                return found
    return None


async def exchange_login_credentials(
    login_url: str,
    username: str,
    password: str,
    scope_guard: ScopeGuard,
    redactor: LogRedactor,
    username_field: str = "username",
    password_field: str = "password",
    login_mode: str = "auto",
) -> dict[str, Any]:
    """POST credentials to an in-scope login endpoint and extract bearer token / session cookies."""
    if not scope_guard.is_url_in_scope(login_url):
        return {"ok": False, "error": "Login endpoint is outside authorized target scope."}

    redactor.register(password)
    redactor.register(username)

    payload = {username_field: username, password_field: password}
    modes_to_try = ["json", "form"] if login_mode == "auto" else [login_mode]

    async def block_metadata_redirect(request: httpx.Request) -> None:
        if is_blocked_address(request.url.host):
            raise httpx.RequestError("Redirect to a link-local or metadata address blocked.", request=request)

    async with httpx.AsyncClient(
        timeout=12.0, follow_redirects=True, event_hooks={"request": [block_metadata_redirect]}
    ) as client:
        last_status = 0
        for mode in modes_to_try:
            try:
                await scope_guard.throttle()
                if mode == "form":
                    resp = await client.post(login_url, data=payload)
                else:
                    resp = await client.post(login_url, json=payload)
                last_status = resp.status_code

                if resp.status_code in {400, 415, 422} and login_mode == "auto" and mode == "json":
                    continue

                if resp.status_code >= 400:
                    return {"ok": False, "error": f"Login endpoint returned HTTP {resp.status_code}"}

                extracted_token: str | None = None
                try:
                    extracted_token = _extract_token_from_json(resp.json())
                except Exception:
                    extracted_token = None

                # Also check Authorization response header
                if not extracted_token:
                    auth_hdr = resp.headers.get("authorization", "")
                    if auth_hdr.lower().startswith("bearer "):
                        extracted_token = auth_hdr[7:].strip()

                cookies_str = "; ".join(f"{k}={v}" for k, v in client.cookies.items())

                if extracted_token:
                    redactor.register(extracted_token)
                if cookies_str:
                    redactor.register(cookies_str)
                    for cv in client.cookies.values():
                        redactor.register(cv)

                return {
                    "ok": True,
                    "status_code": resp.status_code,
                    "bearer_token": extracted_token,
                    "cookie": cookies_str or None,
                }
            except Exception as exc:
                return {"ok": False, "error": f"Login request error: {exc}"}

    return {"ok": False, "error": f"Login failed with HTTP {last_status}"}
