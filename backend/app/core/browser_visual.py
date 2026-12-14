"""Optional visual browser manager: lightweight CDP screencast defaults + on-demand noVNC remote display."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

NOVNC_WEB_DIRS = ("/usr/share/novnc", "/usr/share/noVNC")
NOVNC_WS_PORT = 17495
NOVNC_VNC_PORT = 5999
NOVNC_DISPLAY = ":99"

_NOVNC_PROCS: list[subprocess.Popen[Any]] = []
_NOVNC_INSTALL_TASK: asyncio.Task[None] | None = None
_NOVNC_INSTALL_STATE: dict[str, Any] = {
    "active": False,
    "status": "idle",
    "error": None,
    "finished_at": None,
}


def _find_novnc_web_dir() -> str | None:
    for d in NOVNC_WEB_DIRS:
        p = Path(d)
        if p.is_dir() and ((p / "vnc.html").exists() or (p / "vnc_lite.html").exists()):
            return d
    return None


def is_port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def resolve_novnc_upstream() -> tuple[str, int]:
    """Locate active noVNC websockify server (worker container or local process)."""
    if is_port_open("worker", NOVNC_WS_PORT, timeout=0.3):
        return "worker", NOVNC_WS_PORT
    if is_port_open("127.0.0.1", NOVNC_WS_PORT, timeout=0.3):
        return "127.0.0.1", NOVNC_WS_PORT
    if Path("/.dockerenv").exists():
        # Prefer worker hostname inside Docker network when reachable
        return "worker", NOVNC_WS_PORT
    return "127.0.0.1", NOVNC_WS_PORT


def get_novnc_capabilities() -> dict[str, Any]:
    """Report real local noVNC/Xvfb/x11vnc package installation and daemon status."""
    xvfb = shutil.which("Xvfb")
    x11vnc = shutil.which("x11vnc")
    websockify = shutil.which("websockify")
    web_dir = _find_novnc_web_dir()

    missing: list[str] = []
    if not xvfb:
        missing.append("xvfb")
    if not x11vnc:
        missing.append("x11vnc")
    if not websockify:
        missing.append("websockify")
    if not web_dir:
        missing.append("novnc")

    installed = sys.platform.startswith("linux") and len(missing) == 0
    running_local = is_port_open("127.0.0.1", NOVNC_WS_PORT, timeout=0.25)
    running_worker = is_port_open("worker", NOVNC_WS_PORT, timeout=0.25)

    return {
        "installed": installed,
        "running": running_local or running_worker,
        "platform": sys.platform,
        "in_docker": Path("/.dockerenv").exists(),
        "supports_native_desktop": sys.platform == "win32",
        "missing_packages": missing,
        "web_dir": web_dir,
        "ws_port": NOVNC_WS_PORT,
        "install_state": dict(_NOVNC_INSTALL_STATE),
    }


def ensure_novnc_running(display: str = NOVNC_DISPLAY, ws_port: int = NOVNC_WS_PORT, vnc_port: int = NOVNC_VNC_PORT) -> dict[str, Any]:
    """Start Xvfb + optional fluxbox + x11vnc + websockify when installed; no-op if already up."""
    if not sys.platform.startswith("linux"):
        return {"ok": False, "error": "noVNC virtual X11 display is only supported on Linux/Docker."}

    caps = get_novnc_capabilities()
    if not caps["installed"]:
        return {
            "ok": False,
            "error": f"Interactive noVNC packages are not installed yet (missing: {', '.join(caps['missing_packages'])}).",
        }

    if is_port_open("127.0.0.1", ws_port, timeout=0.3):
        return {"ok": True, "display": display, "ws_port": ws_port, "already_running": True}

    env = os.environ.copy()
    env["DISPLAY"] = display

    lock_file = Path(f"/tmp/.X{display.lstrip(':')}-lock")
    if not lock_file.exists():
        _NOVNC_PROCS.append(
            subprocess.Popen(
                ["Xvfb", display, "-screen", "0", "1280x800x24", "-ac", "-nolisten", "tcp"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        )
        import time

        for _ in range(20):
            if lock_file.exists():
                break
            time.sleep(0.15)

    if shutil.which("fluxbox"):
        _NOVNC_PROCS.append(
            subprocess.Popen(
                ["fluxbox"],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        )

    if not is_port_open("127.0.0.1", vnc_port, timeout=0.2):
        _NOVNC_PROCS.append(
            subprocess.Popen(
                ["x11vnc", "-display", display, "-forever", "-shared", "-nopw", "-rfbport", str(vnc_port), "-localhost"],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        )

    if not is_port_open("127.0.0.1", ws_port, timeout=0.2):
        web_dir = caps["web_dir"] or "/usr/share/novnc"
        _NOVNC_PROCS.append(
            subprocess.Popen(
                ["websockify", "--web", web_dir, f"0.0.0.0:{ws_port}", f"127.0.0.1:{vnc_port}"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        )

    import time

    for _ in range(20):
        if is_port_open("127.0.0.1", ws_port, timeout=0.2):
            return {"ok": True, "display": display, "ws_port": ws_port}
        time.sleep(0.2)

    return {"ok": False, "error": "Started Xvfb/x11vnc, but websockify did not become ready in time."}


async def run_novnc_apt_install() -> None:
    """Install xvfb, x11vnc, novnc, websockify, fluxbox on-demand (~50 MB) inside current container."""
    if not sys.platform.startswith("linux") or not shutil.which("apt-get"):
        raise RuntimeError("On-demand noVNC installation requires Debian/Ubuntu Linux with apt-get.")
    if os.geteuid() != 0 and not shutil.which("sudo"):
        raise RuntimeError("Root or sudo privileges are required to install noVNC packages.")

    prefix = "" if os.geteuid() == 0 else "sudo -n "
    cmd = (
        f"{prefix}apt-get update -qq && "
        f"DEBIAN_FRONTEND=noninteractive {prefix}apt-get install -y -qq --no-install-recommends "
        "xvfb x11vnc novnc websockify fluxbox"
    )
    proc = await asyncio.create_subprocess_exec(
        "sh",
        "-c",
        cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=600)
    if proc.returncode != 0:
        raise RuntimeError(f"apt-get failed (exit {proc.returncode}): {out_b.decode('utf-8', errors='replace')[-400:]}")


async def install_novnc_runtime(dispatch_worker_cb: Any = None) -> dict[str, Any]:
    """Explicitly triggered installer from Settings -> Visual Browser (noVNC)."""
    global _NOVNC_INSTALL_TASK
    caps = get_novnc_capabilities()
    if caps["installed"]:
        return {"ok": True, "action": "already_installed", "capabilities": caps}

    if not sys.platform.startswith("linux") or not shutil.which("apt-get"):
        return {
            "ok": False,
            "action": "unsupported_os",
            "detail": "noVNC packages are only needed on Linux/Docker. On Windows local runs, selecting Interactive opens Edge/Chromium on your desktop.",
            "capabilities": caps,
        }

    if _NOVNC_INSTALL_STATE.get("active"):
        return {"ok": True, "action": "in_progress", "install_state": dict(_NOVNC_INSTALL_STATE)}

    _NOVNC_INSTALL_STATE.update(
        {
            "active": True,
            "status": "Installing xvfb, x11vnc, novnc, websockify...",
            "error": None,
            "finished_at": None,
        }
    )

    async def _worker() -> None:
        try:
            if dispatch_worker_cb is not None:
                await dispatch_worker_cb()
            await run_novnc_apt_install()
            _NOVNC_INSTALL_STATE.update(
                {
                    "active": False,
                    "status": "installed",
                    "error": None,
                    "finished_at": datetime.now(timezone.utc).isoformat(),
                }
            )
        except Exception as exc:
            _NOVNC_INSTALL_STATE.update(
                {
                    "active": False,
                    "status": "failed",
                    "error": str(exc),
                    "finished_at": datetime.now(timezone.utc).isoformat(),
                }
            )

    _NOVNC_INSTALL_TASK = asyncio.create_task(_worker())
    return {"ok": True, "action": "installing", "install_state": dict(_NOVNC_INSTALL_STATE)}


def publish_worker_caps_cache(caps: dict[str, Any]) -> str:
    return json.dumps(caps)
