"""Local AI runtime detection (Ollama / OpenAI-compatible endpoints) and model pull/install manager."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

MODEL_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,119}$")

RECOMMENDED_LOCAL_MODELS: list[dict[str, str]] = [
    {
        "id": "qwen2.5:3b",
        "label": "Qwen 2.5 (3B) - Fast Lightweight",
        "family": "qwen2.5",
        "size_hint": "~1.9 GB",
        "recommended_for": "Low-RAM laptops & quick report drafts",
    },
    {
        "id": "qwen2.5:7b",
        "label": "Qwen 2.5 (7B) - Recommended Local Security AI",
        "family": "qwen2.5",
        "size_hint": "~4.7 GB",
        "recommended_for": "Balanced reasoning & Bahasa/English reporting",
    },
    {
        "id": "qwen2.5-coder:7b",
        "label": "Qwen 2.5 Coder (7B) - Payload & Code Review",
        "family": "qwen2.5-coder",
        "size_hint": "~4.7 GB",
        "recommended_for": "Exploit evidence & secure code remediation",
    },
    {
        "id": "qwen2.5:14b",
        "label": "Qwen 2.5 (14B) - High Accuracy",
        "family": "qwen2.5",
        "size_hint": "~9.0 GB",
        "recommended_for": "16GB+ VRAM / 24GB+ RAM workstations",
    },
    {
        "id": "llama3.2:3b",
        "label": "Llama 3.2 (3B) - Fast General",
        "family": "llama3.2",
        "size_hint": "~2.0 GB",
        "recommended_for": "Fast local summaries",
    },
    {
        "id": "llama3.1",
        "label": "Llama 3.1 (8B) - Standard",
        "family": "llama3.1",
        "size_hint": "~4.9 GB",
        "recommended_for": "General security report synthesis",
    },
    {
        "id": "deepseek-r1:7b",
        "label": "DeepSeek R1 (7B) - Deep Reasoning",
        "family": "deepseek-r1",
        "size_hint": "~4.7 GB",
        "recommended_for": "Step-by-step triage reasoning",
    },
    {
        "id": "mistral:7b",
        "label": "Mistral (7B)",
        "family": "mistral",
        "size_hint": "~4.1 GB",
        "recommended_for": "Concise English summaries",
    },
    {
        "id": "gemma2:9b",
        "label": "Gemma 2 (9B)",
        "family": "gemma2",
        "size_hint": "~5.4 GB",
        "recommended_for": "Structured technical writing",
    },
]

_PULL_LOCK = asyncio.Lock()
_PULL_TASK: asyncio.Task[None] | None = None
_PULL_STATE: dict[str, Any] = {
    "active": False,
    "model": None,
    "status": "idle",
    "completed_bytes": 0,
    "total_bytes": 0,
    "percent": 0,
    "error": None,
    "finished_at": None,
}

_INSTALL_TASK: asyncio.Task[None] | None = None
_INSTALL_STATE: dict[str, Any] = {
    "active": False,
    "status": "idle",
    "method": None,
    "log": "",
    "error": None,
    "finished_at": None,
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _format_bytes(num_bytes: int) -> str:
    if num_bytes <= 0:
        return "0 B"
    units = ("B", "KB", "MB", "GB", "TB")
    val = float(num_bytes)
    for unit in units:
        if val < 1024.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num_bytes} B"


def _strip_openai_suffix(base_url: str) -> str:
    clean = (base_url or "").strip().rstrip("/")
    for suffix in ("/chat/completions", "/v1", "/openai"):
        if clean.endswith(suffix):
            clean = clean[: -len(suffix)].rstrip("/")
    return clean


def _is_local_or_private_endpoint(base_url: str) -> bool:
    try:
        host = (urlparse(base_url).hostname or "").lower()
    except Exception:
        return False
    return host in {"localhost", "127.0.0.1", "host.docker.internal", "ollama", "::1"} or host.startswith("192.168.") or host.startswith("10.")


def _ollama_candidate_roots(configured_base_url: str = "") -> list[str]:
    candidates: list[str] = []
    if configured_base_url and _is_local_or_private_endpoint(configured_base_url):
        root = _strip_openai_suffix(configured_base_url)
        if root:
            candidates.append(root)
    for default_root in (
        "http://ollama:11434",
        "http://host.docker.internal:11434",
        "http://127.0.0.1:11434",
        "http://localhost:11434",
    ):
        if default_root not in candidates:
            candidates.append(default_root)
    return candidates


def _matches_installed(catalog_id: str, installed_names: set[str]) -> bool:
    low = catalog_id.lower()
    if low in installed_names:
        return True
    if ":" not in low and f"{low}:latest" in installed_names:
        return True
    base = low.split(":", 1)[0]
    return low == f"{base}:latest" and base in installed_names


async def _probe_single_ollama(root: str) -> dict[str, Any] | None:
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(1.2, connect=0.9)) as client:
            ver_resp = await client.get(f"{root}/api/version")
            if ver_resp.status_code >= 400:
                return None
            ver_data = ver_resp.json()
            version = str(ver_data.get("version") or "").strip()
            if not version:
                return None
            tags_resp = await client.get(f"{root}/api/tags")
            raw_models = tags_resp.json().get("models", []) if tags_resp.status_code < 400 else []
            models: list[dict[str, Any]] = []
            for m in raw_models:
                name = str(m.get("name") or m.get("model") or "").strip()
                if not name:
                    continue
                size_b = int(m.get("size") or 0)
                details = m.get("details") or {}
                models.append(
                    {
                        "name": name,
                        "size_bytes": size_b,
                        "size_label": _format_bytes(size_b),
                        "family": str(details.get("family") or ""),
                        "parameter_size": str(details.get("parameter_size") or ""),
                        "modified_at": str(m.get("modified_at") or ""),
                    }
                )
            return {"root": root, "version": version, "models": models}
    except Exception:
        return None


async def _probe_openai_models(base_url: str) -> list[str]:
    clean = (base_url or "").strip().rstrip("/")
    if not clean or not _is_local_or_private_endpoint(clean):
        return []
    models_url = clean if clean.endswith("/models") else f"{clean}/models"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(1.2, connect=0.9)) as client:
            resp = await client.get(models_url)
            if resp.status_code >= 400:
                return []
            data = resp.json().get("data") or []
            return [str(item.get("id")).strip() for item in data if item.get("id")]
    except Exception:
        return []


def _detect_local_cli() -> tuple[bool, str | None]:
    cli = shutil.which("ollama")
    if not cli:
        return False, None
    try:
        out = subprocess.run([cli, "--version"], capture_output=True, text=True, timeout=2, check=False)
        txt = (out.stdout or out.stderr or "").strip()
        m = re.search(r"(\d+\.\d+\.\d+[\w.-]*)", txt)
        return True, m.group(1) if m else (txt[:48] or "installed")
    except Exception:
        return True, None


async def probe_local_ai(configured_base_url: str = "") -> dict[str, Any]:
    """Detect running Ollama/local AI endpoint, version, installed models, and setup commands."""
    in_docker = Path("/.dockerenv").exists()
    roots = _ollama_candidate_roots(configured_base_url)

    cli_installed, cli_version = _detect_local_cli()
    probe_results, openai_ids = await asyncio.gather(
        asyncio.gather(*(_probe_single_ollama(r) for r in roots)),
        _probe_openai_models(configured_base_url),
    )

    active_ollama = next((res for res in probe_results if res is not None), None)
    installed_models: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    if active_ollama:
        for m in active_ollama["models"]:
            installed_models.append(m)
            seen_names.add(m["name"].lower())

    for oid in openai_ids:
        if oid.lower() not in seen_names:
            seen_names.add(oid.lower())
            installed_models.append(
                {
                    "name": oid,
                    "size_bytes": 0,
                    "size_label": "endpoint",
                    "family": "",
                    "parameter_size": "",
                    "modified_at": "",
                }
            )

    catalog = [
        {**item, "installed": _matches_installed(item["id"], seen_names)}
        for item in RECOMMENDED_LOCAL_MODELS
    ]

    ollama_running = active_ollama is not None
    ollama_installed = ollama_running or cli_installed
    ollama_version = active_ollama["version"] if active_ollama else cli_version
    ollama_url = active_ollama["root"] if active_ollama else None

    return {
        "environment": {
            "in_docker": in_docker,
            "platform": sys.platform,
            "can_auto_install_runtime": not in_docker,
        },
        "ollama": {
            "installed": ollama_installed,
            "running": ollama_running,
            "version": ollama_version,
            "url": ollama_url,
            "openai_base_url": f"{ollama_url}/v1" if ollama_url else None,
            "cli_detected": cli_installed,
            "checked_roots": roots,
        },
        "installed_models": installed_models,
        "recommended_models": catalog,
        "pull_state": dict(_PULL_STATE),
        "install_state": dict(_INSTALL_STATE),
        "setup_commands": {
            "docker_compose": "docker compose --profile local-ai up -d ollama",
            "linux_host": "curl -fsSL https://ollama.com/install.sh | sh && OLLAMA_HOST=0.0.0.0:11434 ollama serve",
            "pull_qwen": "ollama pull qwen2.5:7b",
        },
    }


def get_pull_status() -> dict[str, Any]:
    return {"pull_state": dict(_PULL_STATE), "install_state": dict(_INSTALL_STATE)}


async def start_ollama_pull(model_name: str, configured_base_url: str = "") -> dict[str, Any]:
    """Start pulling a model via Ollama HTTP /api/pull in a background task."""
    global _PULL_TASK
    clean_model = (model_name or "").strip()
    if not MODEL_NAME_RE.match(clean_model):
        raise ValueError("Invalid model name format. Use e.g. 'qwen2.5:7b' or 'llama3.1'.")

    probe = await probe_local_ai(configured_base_url)
    ollama_url = probe["ollama"]["url"]
    if not ollama_url:
        raise RuntimeError("No running Ollama server detected. Start or install Ollama first.")

    async with _PULL_LOCK:
        if _PULL_STATE.get("active"):
            return dict(_PULL_STATE)

        _PULL_STATE.update(
            {
                "active": True,
                "model": clean_model,
                "status": "starting pull",
                "completed_bytes": 0,
                "total_bytes": 0,
                "percent": 0,
                "error": None,
                "finished_at": None,
            }
        )

        async def _pull_worker() -> None:
            try:
                async with httpx.AsyncClient(timeout=httpx.Timeout(1800.0, connect=5.0)) as client:
                    async with client.stream(
                        "POST",
                        f"{ollama_url}/api/pull",
                        json={"name": clean_model, "stream": True},
                    ) as resp:
                        if resp.status_code >= 400:
                            body = await resp.aread()
                            raise RuntimeError(f"Ollama returned HTTP {resp.status_code}: {body.decode('utf-8', errors='replace')[:300]}")

                        async for line in resp.aiter_lines():
                            if not line.strip():
                                continue
                            try:
                                evt = json.loads(line)
                            except Exception:
                                continue
                            if evt.get("error"):
                                raise RuntimeError(str(evt["error"]))
                            total = int(evt.get("total") or 0)
                            completed = int(evt.get("completed") or 0)
                            pct = int(round((completed / total) * 100)) if total > 0 else _PULL_STATE["percent"]
                            _PULL_STATE.update(
                                {
                                    "status": str(evt.get("status") or _PULL_STATE["status"]),
                                    "completed_bytes": completed,
                                    "total_bytes": total,
                                    "percent": max(0, min(100, pct)),
                                }
                            )
                _PULL_STATE.update(
                    {
                        "active": False,
                        "status": "success",
                        "percent": 100,
                        "error": None,
                        "finished_at": _utc_now_iso(),
                    }
                )
            except Exception as exc:
                _PULL_STATE.update(
                    {
                        "active": False,
                        "status": "failed",
                        "error": str(exc),
                        "finished_at": _utc_now_iso(),
                    }
                )

        _PULL_TASK = asyncio.create_task(_pull_worker())
        return dict(_PULL_STATE)


async def install_or_start_ollama(configured_base_url: str = "") -> dict[str, Any]:
    """Start Ollama if CLI exists on direct host, or run OS installer when not inside Docker."""
    global _INSTALL_TASK
    probe = await probe_local_ai(configured_base_url)
    if probe["ollama"]["running"]:
        return {"ok": True, "action": "already_running", "ollama": probe["ollama"], "install_state": dict(_INSTALL_STATE)}

    if probe["environment"]["in_docker"]:
        return {
            "ok": False,
            "supported_in_container": False,
            "action": "manual_host_or_compose",
            "detail": "aisec is running inside a Docker container and cannot install systemd services directly on the host OS. Start the bundled Ollama service or install Ollama on your host.",
            "setup_commands": probe["setup_commands"],
            "install_state": dict(_INSTALL_STATE),
        }

    if _INSTALL_STATE.get("active"):
        return {"ok": True, "action": "in_progress", "install_state": dict(_INSTALL_STATE)}

    cli = shutil.which("ollama")
    if cli:
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
        else:
            popen_kwargs["start_new_session"] = True
        subprocess.Popen([cli, "serve"], **popen_kwargs)
        for _ in range(10):
            await asyncio.sleep(0.4)
            recheck = await _probe_single_ollama("http://127.0.0.1:11434")
            if recheck:
                return {"ok": True, "action": "started", "ollama": {"installed": True, "running": True, "version": recheck["version"], "url": recheck["root"]}}
        return {"ok": True, "action": "start_requested", "detail": "Launched 'ollama serve'; refresh detection in a few seconds."}

    if sys.platform == "win32" and shutil.which("winget"):
        cmd = ["winget", "install", "-e", "--id", "Ollama.Ollama", "--accept-source-agreements", "--accept-package-agreements"]
        method = "winget"
    elif sys.platform.startswith("linux") and shutil.which("curl") and shutil.which("sh"):
        cmd = ["sh", "-c", "curl -fsSL https://ollama.com/install.sh | sh"]
        method = "official_install_sh"
    else:
        return {
            "ok": False,
            "supported_in_container": False,
            "action": "manual_install",
            "detail": "Automatic installer unavailable on this host; install Ollama manually from https://ollama.com/download.",
            "setup_commands": probe["setup_commands"],
        }

    _INSTALL_STATE.update(
        {
            "active": True,
            "status": f"Installing Ollama via {method}...",
            "method": method,
            "log": "",
            "error": None,
            "finished_at": None,
        }
    )

    async def _install_worker() -> None:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=600)
            out_txt = out_b.decode("utf-8", errors="replace")[-2000:]
            if proc.returncode != 0:
                raise RuntimeError(f"Installer exited with code {proc.returncode}: {out_txt}")
            _INSTALL_STATE.update(
                {
                    "active": False,
                    "status": "installed",
                    "log": out_txt,
                    "error": None,
                    "finished_at": _utc_now_iso(),
                }
            )
        except Exception as exc:
            _INSTALL_STATE.update(
                {
                    "active": False,
                    "status": "failed",
                    "error": str(exc),
                    "finished_at": _utc_now_iso(),
                }
            )

    _INSTALL_TASK = asyncio.create_task(_install_worker())
    return {"ok": True, "action": "installing", "install_state": dict(_INSTALL_STATE)}
