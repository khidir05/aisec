"""Local AI runtime detection (Ollama / OpenAI-compatible endpoints) and model pull/install manager."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

MODEL_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,119}$")

# Pinned to a release tag and verified before execution; bump version and checksum together.
OLLAMA_INSTALL_VERSION = "0.40.25"
OLLAMA_INSTALL_SCRIPT_URL = (
    f"https://raw.githubusercontent.com/ollama/ollama/v{OLLAMA_INSTALL_VERSION}/scripts/install.sh"
)
OLLAMA_INSTALL_SCRIPT_SHA256 = "17659c2456c9e65a3b11056b76da51774911cb822f47bf44f7f3ecc0c40528a8"

TERMINAL_COMMANDS: tuple[tuple[str, ...], ...] = (
    ("ollama", "--version"),
    ("ollama", "list"),
    ("ollama", "ps"),
    ("which", "ollama", "python3", "pip", "uv"),
    ("pip", "install", "vllm"),
    ("pip", "install", "llama-cpp-python[server]"),
    ("winget", "install", "-e", "--id", "Ollama.Ollama", "--accept-source-agreements", "--accept-package-agreements"),
)
_SECRET_ENV_PREFIXES = ("AISEC_", "POSTGRES_", "ZAP_", "BURP_")
_SECRET_ENV_NAMES = {"DATABASE_URL", "REDIS_URL", "AI_DEFAULT_API_KEY"}

RECOMMENDED_LOCAL_MODELS: list[dict[str, str]] = [
    {
        "id": "qwen3:8b",
        "label": "Qwen 3 (8B) - Latest Reasoning & Chat",
        "family": "qwen3",
        "size_hint": "~5.2 GB",
        "recommended_for": "Top-tier local report analysis",
    },
    {
        "id": "qwen2.5:7b",
        "label": "Qwen 2.5 (7B) - Recommended Security AI",
        "family": "qwen2.5",
        "size_hint": "~4.7 GB",
        "recommended_for": "Balanced reasoning & Bahasa/English reporting",
    },
    {
        "id": "qwen2.5:3b",
        "label": "Qwen 2.5 (3B) - Fast Lightweight",
        "family": "qwen2.5",
        "size_hint": "~1.9 GB",
        "recommended_for": "Low-RAM laptops & quick drafts",
    },
    {
        "id": "qwen2.5-coder:7b",
        "label": "Qwen 2.5 Coder (7B) - Payload & Code Review",
        "family": "qwen2.5-coder",
        "size_hint": "~4.7 GB",
        "recommended_for": "Exploit evidence & secure code remediation",
    },
    {
        "id": "deepseek-r1:7b",
        "label": "DeepSeek R1 (7B) - Deep Reasoning",
        "family": "deepseek-r1",
        "size_hint": "~4.7 GB",
        "recommended_for": "Step-by-step vulnerability triage",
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
        "id": "gemma3:4b",
        "label": "Gemma 3 (4B) - Compact Google AI",
        "family": "gemma3",
        "size_hint": "~3.3 GB",
        "recommended_for": "Efficient structured summaries",
    },
    {
        "id": "mistral:7b",
        "label": "Mistral (7B)",
        "family": "mistral",
        "size_hint": "~4.1 GB",
        "recommended_for": "Concise technical writing",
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
    return host in {"localhost", "127.0.0.1", "host.docker.internal", "ollama", "backend", "::1"} or host.startswith("192.168.") or host.startswith("10.")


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
        "http://backend:11434",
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
    worker_reachable_url = ollama_url
    if in_docker and ollama_url in {"http://127.0.0.1:11434", "http://localhost:11434"}:
        worker_reachable_url = "http://backend:11434"

    return {
        "environment": {
            "in_docker": in_docker,
            "platform": sys.platform,
            "can_auto_install_runtime": bool(cli_installed or sys.platform.startswith("linux") or (sys.platform == "win32" and shutil.which("winget"))),
        },
        "ollama": {
            "installed": ollama_installed,
            "running": ollama_running,
            "version": ollama_version,
            "url": ollama_url,
            "openai_base_url": f"{worker_reachable_url}/v1" if worker_reachable_url else None,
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


async def _spawn_ollama_daemon() -> dict[str, Any] | None:
    cli = shutil.which("ollama")
    if not cli:
        return None
    env = os.environ.copy()
    env["OLLAMA_HOST"] = "0.0.0.0:11434"
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "env": env,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    else:
        popen_kwargs["start_new_session"] = True
    subprocess.Popen([cli, "serve"], **popen_kwargs)
    for _ in range(30):
        await asyncio.sleep(0.5)
        recheck = await _probe_single_ollama("http://127.0.0.1:11434")
        if recheck:
            return recheck
    return None


async def start_ollama_pull(model_name: str, configured_base_url: str = "") -> dict[str, Any]:
    """Pull a model via an already-installed Ollama server without ever auto-installing Ollama."""
    global _PULL_TASK
    clean_model = (model_name or "").strip()
    if not MODEL_NAME_RE.match(clean_model):
        raise ValueError("Invalid model name format. Use e.g. 'qwen2.5:7b' or 'llama3.1'.")

    probe = await probe_local_ai(configured_base_url)
    ollama_url = probe["ollama"]["url"]
    if not ollama_url and shutil.which("ollama"):
        started = await _spawn_ollama_daemon()
        if started:
            ollama_url = str(started["root"])
    if not ollama_url:
        raise RuntimeError(
            "Ollama is not installed/running yet. Click Install on the Ollama item first, or use 'No Listed' terminal."
        )

    async with _PULL_LOCK:
        if _PULL_STATE.get("active"):
            return dict(_PULL_STATE)

        _PULL_STATE.update(
            {
                "active": True,
                "model": clean_model,
                "status": f"pulling {clean_model}...",
                "completed_bytes": 0,
                "total_bytes": 0,
                "percent": 1,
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


async def _fetch_verified_install_script() -> bytes:
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        resp = await client.get(OLLAMA_INSTALL_SCRIPT_URL)
        resp.raise_for_status()
    digest = hashlib.sha256(resp.content).hexdigest()
    if digest != OLLAMA_INSTALL_SCRIPT_SHA256:
        raise RuntimeError(
            f"Ollama install script checksum mismatch (got {digest}); refusing to execute it."
        )
    return resp.content


async def install_or_start_ollama(configured_base_url: str = "") -> dict[str, Any]:
    """Start Ollama if CLI exists, or run OS installer cleanly when missing."""
    global _INSTALL_TASK
    probe = await probe_local_ai(configured_base_url)
    if probe["ollama"]["running"]:
        return {"ok": True, "action": "already_running", "ollama": probe["ollama"], "install_state": dict(_INSTALL_STATE)}

    if _INSTALL_STATE.get("active"):
        return {"ok": True, "action": "in_progress", "install_state": dict(_INSTALL_STATE)}

    if shutil.which("ollama"):
        recheck = await _spawn_ollama_daemon()
        if recheck:
            return {
                "ok": True,
                "action": "started",
                "ollama": {"installed": True, "running": True, "version": recheck["version"], "url": recheck["root"]},
            }
        return {"ok": True, "action": "start_requested", "detail": "Launched 'ollama serve'; refresh detection in a few seconds."}

    if Path("/.dockerenv").exists():
        return {
            "ok": False,
            "supported_in_container": False,
            "action": "manual_install",
            "detail": "Start the bundled Ollama service from the install directory on the host: "
            "docker compose --profile local-ai up -d ollama",
            "setup_commands": probe["setup_commands"],
        }

    if sys.platform == "win32" and shutil.which("winget"):
        method = "winget"
    elif sys.platform.startswith("linux") and shutil.which("sh"):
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
            script: bytes | None = None
            env = os.environ.copy()
            if method == "winget":
                cmd = ["winget", "install", "-e", "--id", "Ollama.Ollama", "--accept-source-agreements", "--accept-package-agreements"]
            else:
                script = await _fetch_verified_install_script()
                cmd = ["sh", "-s"]
                env["OLLAMA_VERSION"] = OLLAMA_INSTALL_VERSION
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE if script else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                env=env,
            )
            out_b, _ = await asyncio.wait_for(proc.communicate(script), timeout=600)
            out_txt = out_b.decode("utf-8", errors="replace")[-2000:]
            if proc.returncode != 0:
                raise RuntimeError(f"Installer exited with code {proc.returncode}: {out_txt}")
            await _spawn_ollama_daemon()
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


ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")

_TERM_LOCK = asyncio.Lock()
_TERM_PROC: asyncio.subprocess.Process | None = None
_TERM_TASK: asyncio.Task[None] | None = None
_TERM_STATE: dict[str, Any] = {
    "running": False,
    "cwd": str(Path.home() if Path.home().exists() else Path.cwd()),
    "last_command": None,
    "exit_code": None,
    "output": "",
    "started_at": None,
    "finished_at": None,
}


def _clean_terminal_chunk(raw: str) -> str:
    no_ansi = ANSI_ESCAPE_RE.sub("", raw or "")
    return no_ansi.replace("\r\n", "\n").replace("\r", "\n")


def _append_term_output(chunk: str) -> None:
    cleaned = _clean_terminal_chunk(chunk)
    if not cleaned:
        return
    combined = f"{_TERM_STATE['output']}{cleaned}"
    if len(combined) > 96_000:
        combined = combined[-96_000:]
    _TERM_STATE["output"] = combined


def get_terminal_status(enabled: bool = True) -> dict[str, Any]:
    return {
        **dict(_TERM_STATE),
        "enabled": enabled,
        "in_docker": Path("/.dockerenv").exists(),
        "platform": sys.platform,
        "shell": "allowlisted commands",
    }


def clear_terminal_output(enabled: bool = True) -> dict[str, Any]:
    _TERM_STATE["output"] = ""
    return get_terminal_status(enabled=enabled)


async def stop_terminal_command(enabled: bool = True) -> dict[str, Any]:
    global _TERM_PROC
    proc = _TERM_PROC
    if proc is not None and proc.returncode is None:
        try:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
        except Exception:
            pass
        _append_term_output("\n[Process stopped by user]\n")
        _TERM_STATE.update(
            {
                "running": False,
                "exit_code": proc.returncode if proc.returncode is not None else -15,
                "finished_at": _utc_now_iso(),
            }
        )
    return get_terminal_status(enabled=enabled)


def parse_terminal_command(raw_cmd: str) -> list[str]:
    """Return the argv for an allowlisted command; nothing is ever passed to a shell."""
    try:
        argv = shlex.split(raw_cmd)
    except ValueError as exc:
        raise ValueError(f"Could not parse command: {exc}") from exc
    if tuple(argv) in TERMINAL_COMMANDS:
        return argv
    if len(argv) == 3 and argv[:2] in (["ollama", "pull"], ["ollama", "show"]) and MODEL_NAME_RE.match(argv[2]):
        return argv
    if argv and argv[0] == "echo":
        return argv
    allowed = [shlex.join(cmd) for cmd in TERMINAL_COMMANDS] + ["ollama pull <model>", "ollama show <model>", "echo <text>"]
    raise ValueError("Command not allowed. Allowed commands: " + "; ".join(allowed))


async def exec_terminal_command(command: str, enabled: bool = True) -> dict[str, Any]:
    """Run an allowlisted command in the Local AI setup terminal and stream stdout/stderr."""
    global _TERM_PROC, _TERM_TASK
    if not enabled:
        raise PermissionError("Web terminal is disabled (AISEC_ENABLE_WEB_TERMINAL=false).")

    raw_cmd = (command or "").strip()
    if not raw_cmd:
        raise ValueError("Command cannot be empty.")

    if raw_cmd in {"clear", "cls"}:
        return clear_terminal_output(enabled=enabled)
    argv = parse_terminal_command(raw_cmd)

    async with _TERM_LOCK:
        if _TERM_STATE.get("running"):
            raise RuntimeError("Another command is still running. Click Stop before running a new command.")

        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(_SECRET_ENV_PREFIXES) and k not in _SECRET_ENV_NAMES
        }
        env["TERM"] = "xterm-256color"
        env["PYTHONUNBUFFERED"] = "1"
        env["DEBIAN_FRONTEND"] = "noninteractive"

        _append_term_output(f"\n$ {raw_cmd}\n")
        _TERM_STATE.update(
            {
                "running": True,
                "last_command": raw_cmd,
                "exit_code": None,
                "started_at": _utc_now_iso(),
                "finished_at": None,
            }
        )

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                cwd=_TERM_STATE["cwd"] if Path(_TERM_STATE["cwd"]).is_dir() else None,
                env=env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
        except FileNotFoundError:
            _append_term_output(f"{argv[0]}: command not found\n")
            _TERM_STATE.update({"running": False, "exit_code": 127, "finished_at": _utc_now_iso()})
            return get_terminal_status(enabled=enabled)
        _TERM_PROC = proc

        async def _stream_worker() -> None:
            global _TERM_PROC
            try:
                assert proc.stdout is not None
                deadline = asyncio.get_running_loop().time() + 900.0
                while True:
                    remaining = deadline - asyncio.get_running_loop().time()
                    if remaining <= 0:
                        proc.kill()
                        _append_term_output("\n[Command timed out after 900s]\n")
                        break
                    try:
                        chunk = await asyncio.wait_for(proc.stdout.read(2048), timeout=min(5.0, remaining))
                    except asyncio.TimeoutError:
                        continue
                    if not chunk:
                        break
                    _append_term_output(chunk.decode("utf-8", errors="replace"))
                rc = await proc.wait()
                _TERM_STATE.update(
                    {
                        "running": False,
                        "exit_code": rc,
                        "finished_at": _utc_now_iso(),
                    }
                )
            except Exception as exc:
                _append_term_output(f"\n[Terminal error: {exc}]\n")
                _TERM_STATE.update(
                    {
                        "running": False,
                        "exit_code": -1,
                        "finished_at": _utc_now_iso(),
                    }
                )
            finally:
                if _TERM_PROC is proc:
                    _TERM_PROC = None

        _TERM_TASK = asyncio.create_task(_stream_worker())
        return get_terminal_status(enabled=enabled)
