"""GPU hardware detection (Intel Iris, NVIDIA, AMD) and Playwright Chromium acceleration flags."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

_CACHED_GPU_INFO: dict[str, Any] | None = None

PCI_VENDORS = {
    "0x8086": "Intel",
    "0x10de": "NVIDIA",
    "0x1002": "AMD",
}


def _infer_vendor(name: str) -> str:
    low = name.lower()
    if "intel" in low or "iris" in low or "uhd" in low or "arc" in low:
        return "Intel"
    if "nvidia" in low or "geforce" in low or "rtx" in low or "gtx" in low or "quadro" in low or "tesla" in low:
        return "NVIDIA"
    if "amd" in low or "radeon" in low or "vega" in low:
        return "AMD"
    return "Generic"


def _detect_linux_gpu() -> dict[str, Any]:
    render_nodes = sorted(str(p) for p in Path("/dev/dri").glob("renderD*")) if Path("/dev/dri").exists() else []
    nvidia_nodes = sorted(str(p) for p in Path("/dev").glob("nvidia[0-9]*")) if Path("/dev").exists() else []
    detected_names: list[str] = []
    vendor = "None"

    if shutil.which("nvidia-smi"):
        try:
            out = subprocess.run(
                ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if out.returncode == 0 and out.stdout.strip():
                names = [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
                detected_names.extend(names)
                vendor = "NVIDIA"
        except Exception:
            pass

    drm_dir = Path("/sys/class/drm")
    if drm_dir.exists():
        for card in sorted(drm_dir.glob("card[0-9]*")):
            if "-" in card.name:
                continue
            v_file = card / "device" / "vendor"
            u_file = card / "device" / "uevent"
            try:
                v_hex = v_file.read_text(encoding="utf-8").strip().lower() if v_file.exists() else ""
                v_label = PCI_VENDORS.get(v_hex, "Generic")
                if vendor == "None" and v_label != "Generic":
                    vendor = v_label
                desc = v_label
                if u_file.exists():
                    for line in u_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                        if line.startswith("DRIVER="):
                            drv = line.split("=", 1)[1].strip()
                            desc = f"{v_label} ({drv})"
                            break
                if desc not in detected_names:
                    detected_names.append(desc)
            except Exception:
                pass

    available = bool(render_nodes or nvidia_nodes or detected_names)
    return {
        "available": available,
        "vendor": vendor if available else "None",
        "device_name": ", ".join(detected_names) if detected_names else ("GPU DRI Device" if render_nodes else "None detected"),
        "dri_render_nodes": render_nodes,
        "nvidia_nodes": nvidia_nodes,
    }


def _detect_windows_gpu() -> dict[str, Any]:
    detected_names: list[str] = []
    if shutil.which("nvidia-smi"):
        try:
            out = subprocess.run(
                ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if out.returncode == 0 and out.stdout.strip():
                detected_names.extend(ln.strip() for ln in out.stdout.splitlines() if ln.strip())
        except Exception:
            pass

    if not detected_names:
        try:
            out = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "(Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name) -join '|'",
                ],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if out.returncode == 0 and out.stdout.strip():
                for item in out.stdout.strip().split("|"):
                    clean = item.strip()
                    if clean and "basic display" not in clean.lower() and "indirect" not in clean.lower():
                        detected_names.append(clean)
        except Exception:
            pass

    available = bool(detected_names)
    vendor = _infer_vendor(detected_names[0]) if available else "None"
    return {
        "available": available,
        "vendor": vendor,
        "device_name": ", ".join(detected_names) if detected_names else "None detected",
        "dri_render_nodes": [],
        "nvidia_nodes": [],
    }


def detect_gpu_hardware(refresh: bool = False) -> dict[str, Any]:
    """Detect available GPU hardware (Intel Iris, NVIDIA, AMD) cleanly and cache result."""
    global _CACHED_GPU_INFO
    if _CACHED_GPU_INFO is not None and not refresh:
        return dict(_CACHED_GPU_INFO)

    if sys.platform.startswith("linux"):
        info = _detect_linux_gpu()
    elif sys.platform == "win32":
        info = _detect_windows_gpu()
    else:
        info = {
            "available": False,
            "vendor": "None",
            "device_name": "None detected",
            "dri_render_nodes": [],
            "nvidia_nodes": [],
        }

    _CACHED_GPU_INFO = info
    return dict(info)


def build_chromium_launch_profile(gpu_mode: str = "auto") -> dict[str, Any]:
    """Build Chromium launch args using GPU acceleration when available, plus safe CPU fallback args."""
    mode = (gpu_mode or "auto").strip().lower()
    if mode not in {"auto", "gpu", "cpu"}:
        mode = "auto"

    gpu_info = detect_gpu_hardware()
    has_gpu = bool(gpu_info.get("available"))
    use_gpu = (mode == "gpu") or (mode == "auto" and has_gpu)

    cpu_args = [
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--renderer-process-limit=2",
    ]

    if not use_gpu:
        return {
            "use_gpu": False,
            "backend": "cpu_software",
            "args": cpu_args,
            "cpu_fallback_args": cpu_args,
            "gpu_info": gpu_info,
        }

    gpu_args = [
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--enable-webgl",
        "--ignore-gpu-blocklist",
        "--enable-gpu-rasterization",
        "--enable-zero-copy",
        "--renderer-process-limit=2",
    ]
    if sys.platform == "win32":
        gpu_args.extend(["--use-gl=angle", "--use-angle=d3d11"])
        backend = "d3d11_angle"
    else:
        has_vulkan = Path("/usr/share/vulkan/icd.d").exists() and any(Path("/usr/share/vulkan/icd.d").iterdir())
        if has_vulkan:
            gpu_args.extend(["--use-gl=angle", "--use-angle=vulkan", "--enable-features=Vulkan,VaapiVideoDecoder"])
            backend = "vulkan_vaapi"
        else:
            gpu_args.extend(["--use-gl=angle", "--use-angle=gl-egl", "--enable-features=VaapiVideoDecoder"])
            backend = "egl_vaapi"

    return {
        "use_gpu": True,
        "backend": backend,
        "args": gpu_args,
        "cpu_fallback_args": cpu_args,
        "gpu_info": gpu_info,
    }
