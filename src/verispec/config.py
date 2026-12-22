"""Validated YAML + environment configuration loader for VeriSpec."""
from __future__ import annotations

import logging
import os
import platform
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Literal

import yaml
from dotenv import dotenv_values
from pydantic import BaseModel, ConfigDict, Field, model_validator


def configure_logging(app_cfg: AppConfig) -> logging.Logger:
    """Wire configured app.log_level and app.log_dir with bounded rotation (non-fatal on read-only paths)."""
    logger = logging.getLogger("verispec")
    level_name = str(app_cfg.log_level or "INFO").strip().upper()
    if level_name not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ValueError(f"Unsupported app.log_level: {app_cfg.log_level!r}")
    level = getattr(logging, level_name, logging.INFO)
    logger.setLevel(level)
    for handler in logger.handlers:
        handler.setLevel(level)
    logging.getLogger().setLevel(level)
    if app_cfg.log_dir:
        try:
            log_dir = Path(app_cfg.log_dir)
            log_dir.mkdir(parents=True, exist_ok=True)
            log_file = (log_dir / "verispec.log").resolve()
            has_handler = any(
                isinstance(h, RotatingFileHandler) and Path(getattr(h, "baseFilename", "")) == log_file
                for h in logger.handlers
            )
            if not has_handler:
                handler = RotatingFileHandler(log_file, maxBytes=5_000_000, backupCount=3, encoding="utf-8")
                handler.setLevel(level)
                handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
                logger.addHandler(handler)
        except OSError:
            pass
    return logger


def load_workspace_dotenv(dotenv_path: Path | None = None) -> None:
    """Load local .env settings without poisoning POSIX runs with Windows host paths."""
    if os.getenv("PYTHON_DOTENV_DISABLED") == "1":
        return
    path = dotenv_path or (Path.cwd() / ".env")
    if not path.is_file():
        return
    on_windows = platform.system() == "Windows"
    for key, value in dotenv_values(path).items():
        if not key or value is None or key in os.environ:
            continue
        trimmed = value.strip()
        if not on_windows:
            is_win_drive = len(trimmed) >= 3 and trimmed[0].isalpha() and trimmed[1] == ":" and trimmed[2] in ("/", "\\")
            if is_win_drive or trimmed.lower().endswith(".exe"):
                continue
        os.environ[key] = value


class SpeculativeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    draft_model_path: str = ""
    draft_max: int = Field(default=8, ge=1, le=64)
    draft_min: int = Field(default=1, ge=0, le=32)
    draft_p_min: float = Field(default=0.75, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def ordered_draft_bounds(self) -> SpeculativeConfig:
        if self.draft_min > self.draft_max:
            raise ValueError("speculative_decoding.draft_min must be <= draft_max.")
        return self


class ModelConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    runtime: Literal["llama.cpp"] = "llama.cpp"
    host: Literal["127.0.0.1"] = "127.0.0.1"
    port: int = Field(default=8081, ge=1024, le=65535)
    context_size: int = Field(default=8192, ge=512, le=131_072)
    threads: int = Field(default=6, ge=1, le=64)
    gpu_layers: int = Field(default=0, ge=0, le=256)
    parallel_slots: int = Field(default=1, ge=1, le=4)
    batch_size: int = Field(default=256, ge=16, le=4096)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=1, le=16_384)
    start_timeout_seconds: int = Field(default=180, ge=10, le=1200)
    speculative_decoding: SpeculativeConfig = Field(default_factory=SpeculativeConfig)


class VerificationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cpp_standard: Literal["C++17"] = "C++17"
    default_time_budget_seconds: int = Field(default=600, ge=1, le=3600)
    max_repair_attempts: int = Field(default=3, ge=1, le=3)
    ast_lock_timeout_seconds: int = Field(default=10, ge=1, le=30)
    repograph_max_files: int = Field(default=2000, ge=1, le=20_000)
    proofcraft_timeout_ms: int = Field(default=1000, ge=1, le=30_000)
    fuzz_default_duration_seconds: int = Field(default=30, ge=1, le=300)
    mutation_default_limit: int = Field(default=25, ge=1, le=100)
    minimization_default_budget: int = Field(default=80, ge=1, le=500)


class SandboxConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    require_linux: bool = True
    require_bubblewrap: bool = True
    require_systemd_scope: bool = True
    disallow_root: bool = True
    network_isolated: bool = True
    memory_limit_bytes: int = Field(default=2_000_000_000, ge=134_217_728)
    sanitizer_address_space_bytes: int = Field(default=70_368_744_177_664, ge=2_000_000_000)
    compiler_file_size_limit_bytes: int = Field(default=67_108_864, ge=1_048_576)
    runtime_file_size_limit_bytes: int = Field(default=2_000_000, ge=65_536)
    tasks_max: int = Field(default=64, ge=8, le=512)
    nofile_limit: int = Field(default=64, ge=16, le=1024)


class AppConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = "VeriSpec"
    version: str = "0.1.0"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1024, le=65535)
    db_path: str = "./data/verispec.sqlite3"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_dir: str = "./artifacts/logs"


class ResourcesConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_parallel_verification: int = Field(default=1, ge=1, le=8)
    min_available_memory_bytes: int = Field(default=1_500_000_000, ge=0)


class VeriSpecConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    app: AppConfig = Field(default_factory=AppConfig)
    resources: ResourcesConfig = Field(default_factory=ResourcesConfig)
    model: ModelConfig = Field(default_factory=ModelConfig)
    verification: VerificationConfig = Field(default_factory=VerificationConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Configuration file {path} must contain a top-level mapping.")
    return loaded


def load_config(config_dir: str | Path | None = None) -> VeriSpecConfig:
    """Load YAML configuration files and overlay explicit VERISPEC_* environment variables."""
    root = Path(config_dir) if config_dir else Path(__file__).resolve().parents[2] / "config"
    merged: dict[str, Any] = {}
    for filename in ("default.yaml", "model.yaml", "verification.yaml", "sandbox.yaml"):
        merged.update(_read_yaml(root / filename))

    app = dict(merged.get("app") or {})
    resources = dict(merged.get("resources") or {})
    model = dict(merged.get("model") or {})
    speculative = dict(model.get("speculative_decoding") or {})
    verification = dict(merged.get("verification") or {})
    sandbox = dict(merged.get("sandbox") or {})

    if os.getenv("VERISPEC_HOST"):
        app["host"] = os.environ["VERISPEC_HOST"].strip()
    if os.getenv("VERISPEC_PORT"):
        app["port"] = int(os.environ["VERISPEC_PORT"])
    if os.getenv("VERISPEC_DB_PATH"):
        app["db_path"] = os.getenv("VERISPEC_DB_PATH")
    raw_log_lvl = os.getenv("VERISPEC_LOG_LEVEL")
    if raw_log_lvl:
        app["log_level"] = raw_log_lvl.strip().upper()
    if os.getenv("VERISPEC_LOG_DIR"):
        app["log_dir"] = os.getenv("VERISPEC_LOG_DIR")
    if os.getenv("VERISPEC_MAX_VERIFICATION_JOBS"):
        resources["max_parallel_verification"] = int(os.environ["VERISPEC_MAX_VERIFICATION_JOBS"])
    if os.getenv("VERISPEC_MIN_AVAILABLE_MEMORY_BYTES"):
        resources["min_available_memory_bytes"] = int(os.environ["VERISPEC_MIN_AVAILABLE_MEMORY_BYTES"])

    if os.getenv("VERISPEC_MODEL_PORT"):
        model["port"] = int(os.environ["VERISPEC_MODEL_PORT"])
    if os.getenv("VERISPEC_MODEL_CONTEXT"):
        model["context_size"] = int(os.environ["VERISPEC_MODEL_CONTEXT"])
    if os.getenv("VERISPEC_MODEL_THREADS"):
        model["threads"] = int(os.environ["VERISPEC_MODEL_THREADS"])
    if os.getenv("VERISPEC_MODEL_GPU_LAYERS"):
        model["gpu_layers"] = int(os.environ["VERISPEC_MODEL_GPU_LAYERS"])
    if os.getenv("VERISPEC_MODEL_PARALLEL_SLOTS"):
        model["parallel_slots"] = int(os.environ["VERISPEC_MODEL_PARALLEL_SLOTS"])
    if os.getenv("VERISPEC_MODEL_BATCH_SIZE"):
        model["batch_size"] = int(os.environ["VERISPEC_MODEL_BATCH_SIZE"])
    if os.getenv("VERISPEC_MODEL_TEMPERATURE"):
        model["temperature"] = float(os.environ["VERISPEC_MODEL_TEMPERATURE"])
    if os.getenv("VERISPEC_MODEL_MAX_TOKENS"):
        model["max_tokens"] = int(os.environ["VERISPEC_MODEL_MAX_TOKENS"])
    if os.getenv("VERISPEC_MODEL_START_TIMEOUT_SECONDS"):
        model["start_timeout_seconds"] = int(os.environ["VERISPEC_MODEL_START_TIMEOUT_SECONDS"])
    if os.getenv("VERISPEC_DRAFT_MODEL_PATH"):
        speculative["draft_model_path"] = os.environ["VERISPEC_DRAFT_MODEL_PATH"]
    if os.getenv("VERISPEC_SPECULATIVE_DECODING"):
        speculative["enabled"] = os.environ["VERISPEC_SPECULATIVE_DECODING"].strip().lower() in {"1", "true", "yes"}
    model["speculative_decoding"] = speculative

    repair_env = os.getenv("VERISPEC_VERIFICATION_MAX_REPAIR_ATTEMPTS") or os.getenv("VERISPEC_MAX_REPAIR_ATTEMPTS")
    if repair_env:
        verification["max_repair_attempts"] = int(repair_env)
    if os.getenv("VERISPEC_VERIFICATION_DEFAULT_TIME_BUDGET_SECONDS"):
        verification["default_time_budget_seconds"] = int(os.environ["VERISPEC_VERIFICATION_DEFAULT_TIME_BUDGET_SECONDS"])
    if os.getenv("VERISPEC_AST_LOCK_TIMEOUT_SECONDS"):
        verification["ast_lock_timeout_seconds"] = int(os.environ["VERISPEC_AST_LOCK_TIMEOUT_SECONDS"])
    if os.getenv("VERISPEC_REPOGRAPH_MAX_FILES"):
        verification["repograph_max_files"] = int(os.environ["VERISPEC_REPOGRAPH_MAX_FILES"])
    if os.getenv("VERISPEC_PROOFCRAFT_TIMEOUT_MS"):
        verification["proofcraft_timeout_ms"] = int(os.environ["VERISPEC_PROOFCRAFT_TIMEOUT_MS"])
    if os.getenv("VERISPEC_FUZZ_DEFAULT_DURATION_SECONDS"):
        verification["fuzz_default_duration_seconds"] = int(os.environ["VERISPEC_FUZZ_DEFAULT_DURATION_SECONDS"])
    if os.getenv("VERISPEC_MUTATION_DEFAULT_LIMIT"):
        verification["mutation_default_limit"] = int(os.environ["VERISPEC_MUTATION_DEFAULT_LIMIT"])
    if os.getenv("VERISPEC_MINIMIZATION_DEFAULT_BUDGET"):
        verification["minimization_default_budget"] = int(os.environ["VERISPEC_MINIMIZATION_DEFAULT_BUDGET"])

    mem_cap_env = os.getenv("VERISPEC_SANDBOX_MEMORY_LIMIT_BYTES") or os.getenv("VERISPEC_MEMORY_LIMIT_BYTES")
    if mem_cap_env:
        sandbox["memory_limit_bytes"] = int(mem_cap_env)
    if os.getenv("VERISPEC_SANITIZER_ADDRESS_SPACE_BYTES"):
        sandbox["sanitizer_address_space_bytes"] = int(os.environ["VERISPEC_SANITIZER_ADDRESS_SPACE_BYTES"])
    if os.getenv("VERISPEC_COMPILER_FILE_SIZE_LIMIT_BYTES"):
        sandbox["compiler_file_size_limit_bytes"] = int(os.environ["VERISPEC_COMPILER_FILE_SIZE_LIMIT_BYTES"])
    if os.getenv("VERISPEC_RUNTIME_FILE_SIZE_LIMIT_BYTES"):
        sandbox["runtime_file_size_limit_bytes"] = int(os.environ["VERISPEC_RUNTIME_FILE_SIZE_LIMIT_BYTES"])
    if os.getenv("VERISPEC_SANDBOX_TASKS_MAX"):
        sandbox["tasks_max"] = int(os.environ["VERISPEC_SANDBOX_TASKS_MAX"])
    if os.getenv("VERISPEC_SANDBOX_NOFILE_LIMIT"):
        sandbox["nofile_limit"] = int(os.environ["VERISPEC_SANDBOX_NOFILE_LIMIT"])

    return VeriSpecConfig.model_validate({
        "app": app,
        "resources": resources,
        "model": model,
        "verification": verification,
        "sandbox": sandbox,
    })
