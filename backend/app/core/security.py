"""Cryptographic secret vault (AES-256-GCM), Ephemeral key store, and LogRedactor."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings

logger = logging.getLogger("aisec.security")
REDACTED_MARKER = "***REDACTED***"


def sanitize_pg_text(value: str) -> str:
    """Remove NUL (0x00) bytes and repair lone surrogates before PostgreSQL UTF-8 persistence."""
    if not value:
        return value
    cleaned = value.replace("\x00", "")
    try:
        cleaned.encode("utf-8")
        return cleaned
    except UnicodeEncodeError:
        return cleaned.encode("utf-8", errors="replace").decode("utf-8")


def sanitize_pg_obj(data: Any) -> Any:
    """Recursively strip 0x00 NUL bytes from strings, lists, tuples, and dict keys/values."""
    if isinstance(data, str):
        return sanitize_pg_text(data)
    if isinstance(data, list):
        return [sanitize_pg_obj(item) for item in data]
    if isinstance(data, tuple):
        return [sanitize_pg_obj(item) for item in data]
    if isinstance(data, dict):
        return {
            (sanitize_pg_text(k) if isinstance(k, str) else k): sanitize_pg_obj(v)
            for k, v in data.items()
        }
    return data
_WARNED_DEFAULT_KEY = False


def _derive_key(raw_key: str | None) -> bytes:
    """Return a 32-byte AES-256 key from config or a cluster-consistent fallback key."""
    global _WARNED_DEFAULT_KEY
    if not raw_key or raw_key.startswith("CHANGE_ME"):
        settings = get_settings()
        if not _WARNED_DEFAULT_KEY:
            logger.warning(
                "AISEC_ENCRYPTION_KEY is not configured; deriving fallback key from cluster config. "
                "Set AISEC_ENCRYPTION_KEY in .env for production."
            )
            _WARNED_DEFAULT_KEY = True
        material = f"aisec-fallback|{settings.AISEC_RUNNER_TOKEN}|{settings.DATABASE_URL}"
        return hashlib.sha256(material.encode("utf-8")).digest()
    try:
        decoded = base64.urlsafe_b64decode(raw_key.encode("utf-8"))
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    return hashlib.sha256(raw_key.encode("utf-8")).digest()


class SecretVault:
    """Encrypts and decrypts Crucial Key payloads using AES-256-GCM."""

    def __init__(self, key_material: str | None = None) -> None:
        settings = get_settings()
        self._key = _derive_key(key_material if key_material is not None else settings.AISEC_ENCRYPTION_KEY)
        self._aesgcm = AESGCM(self._key)

    def encrypt_dict(self, payload: dict[str, Any]) -> str:
        nonce = os.urandom(12)
        plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, None)
        return base64.urlsafe_b64encode(nonce + ciphertext).decode("utf-8")

    def decrypt_dict(self, token: str) -> dict[str, Any]:
        raw = base64.urlsafe_b64decode(token.encode("utf-8"))
        nonce, ciphertext = raw[:12], raw[12:]
        plaintext = self._aesgcm.decrypt(nonce, ciphertext, None)
        return json.loads(plaintext.decode("utf-8"))


class EphemeralKeyStore:
    """Stores Crucial Keys temporarily (Redis TTL or in-memory) and wipes them after scan completion."""

    def __init__(self, vault: SecretVault | None = None) -> None:
        self._vault = vault or SecretVault()
        self._memory_store: dict[str, str] = {}
        self._redis = None

    async def _get_redis(self):
        if self._redis is not None:
            return self._redis
        settings = get_settings()
        if settings.ENVIRONMENT == "test" or not settings.REDIS_URL:
            return None
        try:
            import redis.asyncio as aioredis

            client = aioredis.from_url(
                settings.REDIS_URL,
                decode_responses=True,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
            )
            await client.ping()
            self._redis = client
            return self._redis
        except Exception:
            return None

    async def put(self, scan_id: str, credentials: dict[str, Any], ttl_seconds: int | None = None) -> None:
        settings = get_settings()
        ttl = ttl_seconds or settings.AISEC_EPHEMERAL_TTL_SECONDS
        encrypted = self._vault.encrypt_dict(credentials)
        redis_client = await self._get_redis()
        if redis_client is not None:
            await redis_client.setex(f"aisec:ephemeral:{scan_id}", ttl, encrypted)
        else:
            self._memory_store[scan_id] = encrypted

    async def get(self, scan_id: str) -> dict[str, Any] | None:
        redis_client = await self._get_redis()
        encrypted: str | None = None
        if redis_client is not None:
            encrypted = await redis_client.get(f"aisec:ephemeral:{scan_id}")
        else:
            encrypted = self._memory_store.get(scan_id)
        if not encrypted:
            return None
        return self._vault.decrypt_dict(encrypted)

    async def wipe(self, scan_id: str) -> None:
        """Immediately erase ephemeral credentials from Redis and local memory."""
        if scan_id in self._memory_store:
            self._memory_store[scan_id] = ""
            del self._memory_store[scan_id]
        redis_client = await self._get_redis()
        if redis_client is not None:
            try:
                await redis_client.delete(f"aisec:ephemeral:{scan_id}")
            except Exception:
                pass


class LogRedactor:
    """Masks Crucial Key secrets and auth headers across logs, network traces, and AI payloads."""

    _HEADER_PATTERNS = [
        re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s\r\n]+"),
        re.compile(r"(?i)(authorization\s*:\s*basic\s+)[^\s\r\n]+"),
        re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+"),
        re.compile(r"(?i)(set-cookie\s*:\s*)[^\r\n]+"),
        re.compile(r"(?i)(x-api-key\s*:\s*)[^\s\r\n]+"),
        re.compile(r'(?i)("?(?:password|passwd|secret|token|api_key|apikey|access_token)"?\s*[:=]\s*"?)([^"\s,&\r\n}]+)'),
    ]

    def __init__(self, secrets: list[str] | None = None, enabled: bool = True) -> None:
        self.enabled = enabled
        self._secrets: list[str] = []
        if secrets:
            self.register_many(secrets)

    def register(self, value: str | None) -> None:
        if not value:
            return
        cleaned = value.strip()
        if len(cleaned) >= 3 and cleaned not in self._secrets:
            self._secrets.append(cleaned)
            # Sort longest first so partial substrings do not leak remainder
            self._secrets.sort(key=len, reverse=True)

    def register_many(self, values: list[str | None]) -> None:
        for val in values:
            self.register(val)

    _NON_SECRET_META_KEYS = {"login_endpoint", "username_field", "password_field", "login_mode"}

    def register_credentials(self, creds: dict[str, Any] | None) -> None:
        if not creds:
            return
        for key, val in creds.items():
            if str(key).lower() in self._NON_SECRET_META_KEYS:
                continue
            if isinstance(val, str):
                self.register(val)
                if str(key).lower() == "bearer_token" and val.lower().startswith("bearer "):
                    self.register(val[7:].strip())
                elif str(key).lower() == "cookie":
                    for part in val.split(";"):
                        if "=" in part:
                            cval = part.split("=", 1)[1].strip()
                            if len(cval) >= 6:
                                self.register(cval)
            elif isinstance(val, dict):
                for sub_val in val.values():
                    if isinstance(sub_val, str):
                        self.register(sub_val)

    def redact_text(self, text: str) -> str:
        if not self.enabled or not text:
            return text
        masked = text
        for secret in self._secrets:
            if secret in masked:
                masked = masked.replace(secret, REDACTED_MARKER)
        for idx, pattern in enumerate(self._HEADER_PATTERNS):
            if idx == 5:
                masked = pattern.sub(rf"\1{REDACTED_MARKER}", masked)
            else:
                masked = pattern.sub(rf"\1{REDACTED_MARKER}", masked)
        return masked

    def redact_obj(self, data: Any) -> Any:
        if not self.enabled:
            return data
        if isinstance(data, str):
            return self.redact_text(data)
        if isinstance(data, list):
            return [self.redact_obj(item) for item in data]
        if isinstance(data, dict):
            sensitive_keys = {"password", "token", "bearer_token", "cookie", "api_key", "secret", "authorization"}
            out: dict[str, Any] = {}
            for k, v in data.items():
                if str(k).lower() in sensitive_keys and isinstance(v, str) and v:
                    out[k] = REDACTED_MARKER
                else:
                    out[k] = self.redact_obj(v)
            return out
        return data
