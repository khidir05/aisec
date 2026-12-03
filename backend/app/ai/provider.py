"""Unified AI endpoint provider supporting Cloud APIs and Local OpenAI-compatible endpoints."""

from __future__ import annotations

from typing import Any

import httpx


class AIProviderError(RuntimeError):
    """Raised when the configured AI endpoint fails to respond cleanly."""


class AIProvider:
    """Connects to any OpenAI-compatible /chat/completions endpoint (Cloud or Local Ollama/LM Studio)."""

    def __init__(self, base_url: str, api_key: str = "", model: str = "llama3.1", temperature: float = 0.2) -> None:
        self.base_url = base_url.strip().rstrip("/")
        self.api_key = api_key.strip()
        self.model = model.strip()
        self.temperature = temperature

    def _chat_url(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        if self.base_url.endswith("/v1") or self.base_url.endswith("/openai"):
            return f"{self.base_url}/chat/completions"
        return f"{self.base_url}/v1/chat/completions"

    async def generate_markdown(self, system_prompt: str, user_prompt: str, timeout_s: float = 90.0) -> str:
        if not self.base_url:
            raise AIProviderError("AI endpoint base_url is not configured.")

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload: dict[str, Any] = {
            "model": self.model,
            "temperature": self.temperature,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        try:
            async with httpx.AsyncClient(timeout=timeout_s) as client:
                resp = await client.post(self._chat_url(), json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            raise AIProviderError(f"Failed calling AI endpoint ({self.base_url}): {exc}") from exc

        choices = data.get("choices") or []
        if not choices:
            raise AIProviderError("AI endpoint returned empty choices.")
        content = choices[0].get("message", {}).get("content", "")
        if not content:
            raise AIProviderError("AI endpoint returned empty message content.")
        return content.strip()

    async def test_connection(self) -> dict[str, Any]:
        """Verify reachability of the configured AI endpoint."""
        if not self.base_url:
            return {"ok": False, "detail": "Base URL is empty"}
        headers: dict[str, str] = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        models_url = self.base_url if self.base_url.endswith("/models") else f"{self.base_url}/models"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(models_url, headers=headers)
                if resp.status_code < 400:
                    return {"ok": True, "detail": f"Connected (HTTP {resp.status_code})"}
                # Some providers don't expose /models; try minimal chat probe
                probe = await self.generate_markdown("Reply with OK.", "Ping", timeout_s=15.0)
                return {"ok": True, "detail": f"Chat endpoint responded: {probe[:60]}"}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}
