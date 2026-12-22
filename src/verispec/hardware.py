"""Hardware, compiler, acceleration-backend, disk, and model capability detection."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path
from typing import Any

from .ast_lock import find_clangxx, find_libtooling_binary
from .gguf_meta import inspect_gguf_file
from .sandbox import find_cpp_compiler


def _run_short(command: list[str], timeout: float = 3.0) -> tuple[int, str]:
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout, shell=False, check=False)
        return completed.returncode, (completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""


@lru_cache(maxsize=1)
def _detect_cpu_details() -> dict[str, Any]:
    details: dict[str, Any] = {
        "architecture": platform.machine(),
        "logical_cores": os.cpu_count(),
        "physical_cores": None,
        "model_name": platform.processor() or None,
        "avx2": None,
        "avx512f": None,
        "detection_note": "ISA flags checked dynamically; AVX-512 is never assumed.",
    }
    try:
        import psutil
        details["physical_cores"] = psutil.cpu_count(logical=False)
    except ImportError:
        pass
    if platform.system() == "Linux" and Path("/proc/cpuinfo").is_file():
        text = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if line.startswith("model name") and ":" in line:
                details["model_name"] = line.split(":", 1)[1].strip()
            elif line.startswith("flags") and ":" in line:
                flags = set(line.split(":", 1)[1].split())
                details["avx2"] = "avx2" in flags
                details["avx512f"] = "avx512f" in flags
                break
    elif platform.system() == "Windows":
        code, output = _run_short(
            ["powershell", "-NoProfile", "-Command",
             "Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name"],
            timeout=5.0,
        )
        if code == 0 and output.strip():
            details["model_name"] = output.strip().splitlines()[0].strip()
        try:
            import ctypes
            windll = getattr(ctypes, "windll", None)
            if windll is not None:
                kernel32 = windll.kernel32
                # PF_AVX2_INSTRUCTIONS_AVAILABLE = 40, PF_AVX512F_INSTRUCTIONS_AVAILABLE = 41
                details["avx2"] = bool(kernel32.IsProcessorFeaturePresent(40))
                details["avx512f"] = bool(kernel32.IsProcessorFeaturePresent(41))
        except (AttributeError, OSError):
            pass
    return details


@lru_cache(maxsize=4)
def _detect_gpu_and_backends(llama_server: str | None) -> dict[str, Any]:
    adapters: list[dict[str, Any]] = []
    if platform.system() == "Windows":
        code, output = _run_short(
            ["powershell", "-NoProfile", "-Command",
             "Get-CimInstance Win32_VideoController | ForEach-Object { \"$($_.Name)|$($_.AdapterRAM)|$($_.DriverVersion)\" }"],
            timeout=5.0,
        )
        if code == 0:
            for line in output.splitlines():
                parts = line.strip().split("|")
                if len(parts) == 3 and parts[0]:
                    raw_ram = int(parts[1]) if parts[1].isdigit() else None
                    adapters.append({
                        "name": parts[0],
                        "reported_adapter_ram_bytes": raw_ram,
                        "driver_version": parts[2] or None,
                        "shared_apu_warning": (
                            "Integrated graphics adapter RAM reported by OS does not represent dedicated VRAM."
                            if "radeon" in parts[0].lower() or (raw_ram and raw_ram <= 4_294_967_296) else None
                        ),
                    })
    elif platform.system() == "Linux":
        if shutil.which("lspci"):
            code, output = _run_short(["lspci"])
            if code == 0:
                for line in output.splitlines():
                    if any(tag in line.lower() for tag in ("vga", "display", "3d")):
                        adapters.append({"name": line.strip()})
        if Path("/dev/dxg").exists():
            adapters.append({"name": "WSL2 /dev/dxg DirectX compute bridge"})

    llama_devices: list[str] = []
    vulkan_available = False
    cpu_backend_detected = platform.machine().lower() in {"x86_64", "amd64", "aarch64", "arm64"}
    if llama_server and Path(llama_server).is_file():
        code, output = _run_short([llama_server, "--list-devices"], timeout=5.0)
        if code == 0:
            for line in output.splitlines():
                stripped = line.strip()
                if stripped and (":" in stripped or "vulkan" in stripped.lower() or "cuda" in stripped.lower()):
                    if not stripped.lower().startswith("available devices"):
                        llama_devices.append(stripped)
                if "vulkan" in stripped.lower():
                    vulkan_available = True
                if "cpu" in stripped.lower():
                    cpu_backend_detected = True

    rocm_available = bool(shutil.which("rocminfo") or Path("/opt/rocm").exists())
    return {
        "adapters": adapters,
        "llama_server_devices": llama_devices,
        "backends": {
            "cpu": cpu_backend_detected,
            "vulkan": vulkan_available,
            "rocm": rocm_available,
            "cuda": any("cuda" in d.lower() for d in llama_devices),
        },
        "notes": [
            "CPU inference is the baseline backend.",
            "Do not assume 4 GB AdapterRAM on an APU is dedicated VRAM.",
        ],
    }


@lru_cache(maxsize=8)
def _detect_compilers_and_tools_cached(env_key: tuple[str, str, str, str]) -> dict[str, Any]:
    versions: dict[str, Any] = {}
    for name, command in (
        ("cmake", ["cmake", "--version"]),
        ("clang++", ["clang++", "--version"]),
        ("g++", ["g++", "--version"]),
        ("git", ["git", "--version"]),
        ("node", ["node", "--version"]),
        ("bwrap", ["bwrap", "--version"]),
        ("prlimit", ["prlimit", "--version"]),
        ("systemd-run", ["systemd-run", "--version"]),
    ):
        exe = shutil.which(command[0])
        if not exe:
            versions[name] = None
            continue
        code, output = _run_short(command)
        versions[name] = (output.splitlines()[0].strip() if code == 0 and output.strip() else "detected")
    versions["cpp_compiler"] = find_cpp_compiler()
    versions["clang++_configured"] = find_clangxx()
    versions["ast_lock_binary"] = find_libtooling_binary()
    versions["clang_tidy"] = shutil.which("clang-tidy")
    versions["mull"] = shutil.which("mull-runner") or shutil.which("mull-cxx")
    try:
        import z3
        versions["z3"] = z3.get_version_string()
    except ImportError:
        versions["z3"] = None
    return versions


def _detect_compilers_and_tools() -> dict[str, Any]:
    return _detect_compilers_and_tools_cached((
        os.getenv("PATH", ""),
        os.getenv("VERISPEC_CPP_COMPILER", ""),
        os.getenv("VERISPEC_CLANGXX", ""),
        os.getenv("VERISPEC_AST_LOCK_BIN", ""),
    ))


def detect_hardware_capabilities(
    *,
    model_path: str | None = None,
    server_path: str | None = None,
    workspace_path: str | Path | None = None,
) -> dict[str, Any]:
    """Return a structured report of CPU, RAM, GPU, acceleration, compilers, disk, and model fit."""
    model_cfg = model_path if model_path is not None else os.getenv("VERISPEC_MODEL_PATH", "")
    server_cfg = server_path if server_path is not None else os.getenv("VERISPEC_LLAMA_SERVER", "")
    target_root = Path(workspace_path or Path.cwd()).resolve()

    memory: dict[str, Any]
    try:
        import psutil
        vm = psutil.virtual_memory()
        memory = {
            "total_bytes": int(vm.total),
            "available_bytes": int(vm.available),
            "used_percent": float(vm.percent),
        }
    except ImportError:
        memory = {"total_bytes": None, "available_bytes": None, "reason": "psutil not installed"}

    disk = shutil.disk_usage(target_root)
    gguf_info = inspect_gguf_file(model_cfg) if model_cfg else {"compatible": False, "reason": "VERISPEC_MODEL_PATH is unset."}
    model_size = gguf_info.get("size_bytes")
    available_ram = memory.get("available_bytes")
    estimated_cpu_ram = int(model_size * 1.15 + 1_500_000_000) if isinstance(model_size, int) else None
    fits_cpu_ram = (available_ram >= estimated_cpu_ram) if (isinstance(available_ram, int) and isinstance(estimated_cpu_ram, int)) else None

    gpu_backends = _detect_gpu_and_backends(server_cfg or shutil.which("llama-server"))
    tools = _detect_compilers_and_tools()
    sandbox_ready = bool(
        platform.system() == "Linux"
        and shutil.which("bwrap")
        and shutil.which("prlimit")
        and shutil.which("systemd-run")
        and tools.get("cpp_compiler")
        and getattr(os, "geteuid", lambda: 1)() != 0
    )

    return {
        "os": platform.platform(),
        "system": platform.system(),
        "python": platform.python_version(),
        "cpu": _detect_cpu_details(),
        "memory": memory,
        "disk": {
            "path": str(target_root),
            "total_bytes": int(disk.total),
            "used_bytes": int(disk.used),
            "free_bytes": int(disk.free),
        },
        "gpu_and_acceleration": gpu_backends,
        "tools": tools,
        "model": {
            "configured_path": model_cfg or None,
            "server_path": server_cfg or None,
            "file_size_bytes": model_size,
            "gguf": gguf_info,
            "estimated_cpu_runtime_ram_bytes": estimated_cpu_ram,
            "fits_available_cpu_ram": fits_cpu_ram,
            "ram_claim_note": "GGUF file size on disk is smaller than complete runtime memory (KV cache + runtime buffers).",
        },
        "capabilities": {
            "cpu_inference_baseline": bool(server_cfg and Path(server_cfg).is_file() and gguf_info.get("compatible")),
            "vulkan_acceleration": gpu_backends["backends"]["vulkan"],
            "sandbox_execution_ready": sandbox_ready,
            "libtooling_ast_ready": bool(tools.get("clang++_configured") or tools.get("ast_lock_binary")),
            "z3_formal_ready": bool(tools.get("z3")),
        },
    }
