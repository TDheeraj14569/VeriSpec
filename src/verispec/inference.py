from __future__ import annotations

import hashlib
import http.client
import json
import math
import os
import socket
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import uuid4

from .gguf_meta import inspect_gguf_file


class ModelUnavailable(RuntimeError):
    pass


class GenerationCancelled(RuntimeError):
    pass


class InferenceAdapter(ABC):
    """Abstract local LLM inference runtime interface."""

    @abstractmethod
    def status(self) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def load_model(self) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def unload_model(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def get_model_info(self) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def get_health(self) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def estimate_context_usage(self, prompt: str) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def measure_performance(self) -> dict[str, Any] | None:
        raise NotImplementedError

    @abstractmethod
    def cancel_generation(self, request_id: str) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def generate(
        self,
        prompt: str,
        *,
        max_tokens: int = 2048,
        temperature: float = 0.1,
        timeout_seconds: int = 180,
        json_mode: bool = False,
        request_id: str | None = None,
        on_chunk: Callable[[str], None] | None = None,
        stream: bool = False,
        seed: int | None = None,
    ) -> dict[str, Any]:
        raise NotImplementedError


class LlamaCppAdapter(InferenceAdapter):
    """Owns a local llama.cpp server process and accepts loopback-only requests."""

    def __init__(self, model_path: str | None = None, server_path: str | None = None,
                 context_size: int | None = None, threads: int | None = None, port: int | None = None,
                 gpu_layers: int | None = None, parallel_slots: int | None = None,
                 batch_size: int | None = None, draft_model_path: str | None = None,
                 speculative_enabled: bool | None = None, draft_max: int = 8,
                 draft_min: int = 1, draft_p_min: float = 0.75,
                 default_temperature: float | None = None,
                 max_tokens: int | None = None,
                 start_timeout_seconds: int | None = None,
                 log_dir: str | Path | None = None):
        self.model_path = model_path if model_path is not None else os.getenv("VERISPEC_MODEL_PATH", "")
        self.server_path = server_path if server_path is not None else os.getenv("VERISPEC_LLAMA_SERVER", "")
        self.context_size = int(os.getenv("VERISPEC_MODEL_CONTEXT", "8192")) if context_size is None else int(context_size)
        self.threads = int(os.getenv("VERISPEC_MODEL_THREADS", "6")) if threads is None else int(threads)
        self.port = int(os.getenv("VERISPEC_MODEL_PORT", "8081")) if port is None else int(port)
        self.gpu_layers = int(os.getenv("VERISPEC_MODEL_GPU_LAYERS", "0")) if gpu_layers is None else int(gpu_layers)
        self.parallel_slots = int(os.getenv("VERISPEC_MODEL_PARALLEL_SLOTS", "1")) if parallel_slots is None else int(parallel_slots)
        self.batch_size = int(os.getenv("VERISPEC_MODEL_BATCH_SIZE", "256")) if batch_size is None else int(batch_size)
        self.default_temperature = (
            default_temperature if default_temperature is not None
            else float(os.getenv("VERISPEC_MODEL_TEMPERATURE", "0.1"))
        )
        self.max_tokens = int(os.getenv("VERISPEC_MODEL_MAX_TOKENS", "4096")) if max_tokens is None else int(max_tokens)
        self.start_timeout_seconds = (
            int(os.getenv("VERISPEC_MODEL_START_TIMEOUT_SECONDS", "180"))
            if start_timeout_seconds is None
            else int(start_timeout_seconds)
        )
        self.configured_log_dir = str(log_dir) if log_dir is not None else None
        self.draft_model_path = (
            draft_model_path if draft_model_path is not None
            else os.getenv("VERISPEC_DRAFT_MODEL_PATH", "")
        )
        env_spec = os.getenv("VERISPEC_SPECULATIVE_DECODING", "").strip().lower() in {"1", "true", "yes"}
        self.speculative_enabled = speculative_enabled if speculative_enabled is not None else env_spec
        self.draft_max = draft_max
        self.draft_min = draft_min
        self.draft_p_min = draft_p_min
        if not 512 <= self.context_size <= 131_072 or not 1 <= self.threads <= 64:
            raise ValueError("Model context or thread count is outside configured bounds.")
        if not 0 <= self.gpu_layers <= 256 or not 1 <= self.parallel_slots <= 4:
            raise ValueError("Model GPU-layer or parallel-slot configuration is outside configured bounds.")
        if not 1 <= self.max_tokens <= 16_384 or not 10 <= self.start_timeout_seconds <= 1200:
            raise ValueError("Model max_tokens or start_timeout_seconds is outside configured bounds.")
        if not math.isfinite(self.default_temperature) or not 0 <= self.default_temperature <= 2:
            raise ValueError("Default model temperature must be a finite value from zero to two.")
        self.process: subprocess.Popen | None = None
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.started_at: float | None = None
        self.load_seconds: float | None = None
        self.model_sha256: str | None = None
        self.model_gguf: dict[str, Any] | None = None
        self.draft_gguf: dict[str, Any] | None = None
        self.peak_rss_bytes: int | None = None
        self.log_path: str | None = None
        self._log_handle: Any = None
        self._active: dict[str, http.client.HTTPConnection] = {}
        self._cancelled: set[str] = set()
        self._active_lock = threading.Lock()
        self._last_metrics: dict[str, Any] | None = None
        self._last_cancel_latency_seconds: float | None = None

    def _resolved_paths(self) -> tuple[Path, Path]:
        model = Path(self.model_path).expanduser().resolve() if self.model_path else Path()
        server = Path(self.server_path).expanduser().resolve() if self.server_path else Path()
        return model, server

    def _configured_model_identity(self) -> str | None:
        model, _ = self._resolved_paths()
        return model.name if self.model_path and model.is_file() else None

    def status(self) -> dict[str, Any]:
        model, server = self._resolved_paths()
        proc = self.process
        running = proc is not None and proc.poll() is None
        if running and proc is not None:
            try:
                import psutil
                rss = int(psutil.Process(proc.pid).memory_info().rss)
                self.peak_rss_bytes = max(self.peak_rss_bytes or 0, rss)
            except (ImportError, OSError):
                pass
        with self._active_lock:
            active_ids = list(self._active)
        return {"available": running, "runtime": "llama.cpp server",
                "model_path_configured": bool(self.model_path),
                "model_file_present": bool(self.model_path and model.is_file()),
                "model_size_bytes": model.stat().st_size if self.model_path and model.is_file() else None,
                "model_identity": self._configured_model_identity(),
                "model_sha256": self.model_sha256,
                "model_gguf": self.model_gguf,
                "server_path_configured": bool(self.server_path),
                "server_file_present": bool(self.server_path and server.is_file()),
                "endpoint": self.base_url, "pid": proc.pid if (running and proc is not None) else None,
                "context_size": self.context_size, "threads": self.threads,
                "gpu_layers": self.gpu_layers, "parallel_slots": self.parallel_slots,
                "batch_size": self.batch_size,
                "default_temperature": self.default_temperature,
                "speculative_enabled": self.speculative_enabled,
                "draft_model_configured": bool(self.draft_model_path),
                "draft_gguf": self.draft_gguf,
                "load_seconds": self.load_seconds, "peak_rss_bytes": self.peak_rss_bytes,
                "active_generation_ids": active_ids,
                "last_generation_metrics": self._last_metrics,
                "last_cancel_latency_seconds": self._last_cancel_latency_seconds,
                "server_log_path": self.log_path}

    def get_model_info(self) -> dict[str, Any]:
        return {**self.status(), "server_version": self._server_version()}

    def _server_version(self) -> str | None:
        server = Path(self.server_path).expanduser() if self.server_path else None
        if not server or not server.is_file():
            return None
        try:
            result = subprocess.run([str(server), "--version"], capture_output=True, text=True,
                                    timeout=5, shell=False, check=False)
            lines = (result.stdout or result.stderr).splitlines()
            return lines[0] if result.returncode == 0 and lines else None
        except (OSError, subprocess.TimeoutExpired):
            return None

    def _server_help(self) -> str:
        server = Path(self.server_path).expanduser() if self.server_path else None
        if not server or not server.is_file():
            return ""
        try:
            result = subprocess.run([str(server), "--help"], capture_output=True, text=True,
                                    timeout=5, shell=False, check=False)
            return (result.stdout or "") + "\n" + (result.stderr or "")
        except (OSError, subprocess.TimeoutExpired):
            return ""

    def _hash_model(self, model: Path) -> str:
        digest = hashlib.sha256()
        with model.open("rb") as stream:
            for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()

    def load_model(self) -> dict[str, Any]:
        if self.process and self.process.poll() is None:
            return self.status()
        model, server = self._resolved_paths()
        if not self.model_path or not model.is_file():
            raise ModelUnavailable("Configure VERISPEC_MODEL_PATH to an existing local GGUF file.")
        if not self.server_path or not server.is_file():
            raise ModelUnavailable("Configure VERISPEC_LLAMA_SERVER to a local llama-server executable.")

        gguf = inspect_gguf_file(model)
        if not gguf.get("compatible"):
            raise ModelUnavailable(f"GGUF validation failed: {gguf.get('reason')}")
        if not gguf.get("inference_ready", False):
            missing_str = ", ".join(str(k) for k in (gguf.get("missing_metadata") or [])) or "required metadata"
            raise ModelUnavailable(
                f"GGUF file lacks required inference metadata ({missing_str}); metadata_status={gguf.get('metadata_status', 'UNKNOWN')}."
            )
        trained_ctx = gguf.get("trained_context_length")
        if isinstance(trained_ctx, int) and self.context_size > trained_ctx:
            raise ModelUnavailable(
                f"Configured context {self.context_size} exceeds model trained context length {trained_ctx}."
            )
        self.model_gguf = gguf

        expected_hash = os.getenv("VERISPEC_MODEL_SHA256", "").strip().lower()
        self.model_sha256 = self._hash_model(model)
        if expected_hash and self.model_sha256 != expected_hash:
            raise ModelUnavailable("The configured GGUF SHA-256 does not match the pinned model checksum.")

        draft_path: Path | None = None
        extra_draft_args: list[str] = []
        if self.speculative_enabled:
            if not self.draft_model_path:
                raise ModelUnavailable("Speculative decoding is enabled but VERISPEC_DRAFT_MODEL_PATH is empty.")
            draft_path = Path(self.draft_model_path).expanduser().resolve()
            if not draft_path.is_file():
                raise ModelUnavailable(f"Configured draft model file does not exist: {draft_path}")
            draft_gguf = inspect_gguf_file(draft_path)
            if not draft_gguf.get("compatible"):
                raise ModelUnavailable(f"Draft GGUF validation failed: {draft_gguf.get('reason')}")
            if not draft_gguf.get("inference_ready", False):
                raise ModelUnavailable("Draft GGUF file lacks complete architecture, tokenizer, or context metadata.")
            main_tok_model = gguf.get("tokenizer_model")
            draft_tok_model = draft_gguf.get("tokenizer_model")
            main_tok_pre = gguf.get("tokenizer_pre")
            draft_tok_pre = draft_gguf.get("tokenizer_pre")
            if (
                not isinstance(main_tok_model, str)
                or not main_tok_model.strip()
                or not isinstance(draft_tok_model, str)
                or not draft_tok_model.strip()
                or draft_tok_model != main_tok_model
                or draft_tok_pre != main_tok_pre
            ):
                raise ModelUnavailable(
                    "Draft model tokenizer metadata is incomplete or incompatible with the target GGUF model."
                )
            self.draft_gguf = draft_gguf
            help_text = self._server_help()
            if "--spec-draft-n-max" in help_text:
                extra_draft_args = [
                    "--spec-draft-model", str(draft_path),
                    "--spec-draft-n-max", str(self.draft_max),
                    "--spec-draft-n-min", str(self.draft_min),
                    "--spec-draft-p-min", str(self.draft_p_min),
                    "--spec-draft-ngl", str(self.gpu_layers),
                ]
            else:
                extra_draft_args = [
                    "--model-draft", str(draft_path),
                    "--draft-max", str(self.draft_max),
                    "--draft-min", str(self.draft_min),
                    "--draft-p-min", str(self.draft_p_min),
                    "--gpu-layers-draft", str(self.gpu_layers),
                ]
        else:
            self.draft_gguf = None

        try:
            import psutil
            available = int(psutil.virtual_memory().available)
            total_model_bytes = model.stat().st_size + (draft_path.stat().st_size if draft_path else 0)
            required = int(total_model_bytes * (0.4 if self.gpu_layers else 1.15) + 1_500_000_000)
            if available < required:
                raise ModelUnavailable(
                    f"Insufficient available system memory: {available} bytes available; approximately {required} bytes required."
                )
        except ImportError:
            pass

        args = [str(server), "--model", str(model), "--host", "127.0.0.1", "--port", str(self.port),
                "--ctx-size", str(self.context_size), "--threads", str(self.threads),
                "--n-gpu-layers", str(self.gpu_layers), "--parallel", str(self.parallel_slots),
                "--batch-size", str(self.batch_size), "--no-webui", *extra_draft_args]
        raw_log_dir = self.configured_log_dir or os.getenv("VERISPEC_LOG_DIR", "./artifacts/logs")
        log_dir = Path(raw_log_dir).resolve()
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "llama-server.log"
        try:
            if log_path.is_file() and log_path.stat().st_size > 10_000_000:
                rotated = log_dir / "llama-server.log.1"
                if rotated.is_file():
                    rotated.unlink()
                log_path.rename(rotated)
        except OSError:
            pass
        self._log_handle = log_path.open("ab", buffering=0)
        self.log_path = str(log_path)
        started = time.perf_counter()
        try:
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            self.process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=self._log_handle,
                                             stderr=subprocess.STDOUT, shell=False,
                                             creationflags=creation_flags)
        except OSError as exc:
            self._close_log()
            self.process = None
            raise ModelUnavailable(f"Local llama-server could not start ({type(exc).__name__}).") from exc
        deadline = time.monotonic() + self.start_timeout_seconds
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self.process = None
                self._close_log()
                raise ModelUnavailable("llama-server exited during startup; inspect the local llama-server log.")
            try:
                connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                connection.request("GET", "/health")
                response = connection.getresponse()
                response.read(64_000)
                connection.close()
                if response.status == 200:
                    self.started_at = time.monotonic()
                    self.load_seconds = time.perf_counter() - started
                    return self.status()
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.25)
        self.unload_model()
        raise ModelUnavailable("llama-server did not become healthy within the configured startup limit.")

    def load(self) -> dict[str, Any]:
        return self.load_model()

    def unload_model(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                try:
                    self.process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pass
        self.process = None
        self._close_log()

    def unload(self) -> None:
        self.unload_model()

    def _close_log(self) -> None:
        if self._log_handle:
            try:
                self._log_handle.close()
            finally:
                self._log_handle = None

    def get_health(self) -> dict[str, Any]:
        status = self.status()
        if not status["available"]:
            return {"healthy": False, "reason": "llama-server process is not running."}
        try:
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
            connection.request("GET", "/health")
            response = connection.getresponse()
            body = response.read(64_000).decode("utf-8", errors="replace")
            connection.close()
            return {"healthy": response.status == 200, "status_code": response.status, "body": body[:4000]}
        except (OSError, http.client.HTTPException) as exc:
            return {"healthy": False, "reason": type(exc).__name__}

    @staticmethod
    def _validated_token_count(raw: Any) -> int | None:
        return raw if type(raw) is int and raw >= 0 else None

    def count_tokens_exact(self, prompt: str, *, timeout_seconds: float | None = None) -> int | None:
        """Query the local llama-server /tokenize endpoint when loaded within the bounded remaining time."""
        if not (self.process and self.process.poll() is None):
            return None
        eff_timeout = 5.0 if timeout_seconds is None else max(0.01, min(5.0, float(timeout_seconds)))
        try:
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=eff_timeout)
            body = json.dumps({"content": prompt}).encode("utf-8")
            connection.request("POST", "/tokenize", body=body, headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(2_000_000)
            connection.close()
            if response.status == 200:
                parsed = json.loads(raw)
                tokens = parsed.get("tokens")
                if isinstance(tokens, list):
                    return len(tokens)
        except (OSError, TimeoutError, http.client.HTTPException, json.JSONDecodeError):
            return None
        return None

    def estimate_context_usage(self, prompt: str, *, deadline: float | None = None) -> dict[str, Any]:
        tok_timeout: float | None = None
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                raise ModelUnavailable("Local llama.cpp generation exceeded wall-clock deadline.")
            tok_timeout = min(5.0, rem)
        exact = self.count_tokens_exact(prompt, timeout_seconds=tok_timeout)
        if deadline is not None and time.monotonic() >= deadline:
            raise ModelUnavailable("Local llama.cpp generation exceeded wall-clock deadline.")
        if exact is not None:
            estimated_tokens = exact
            method = "llama-server /tokenize endpoint (exact tokenizer count)"
        else:
            estimated_tokens = max(1, (len(prompt.encode("utf-8")) + 3) // 4)
            method = "UTF-8 bytes divided by four; approximate, not tokenizer-measured"
        return {"estimated_prompt_tokens": estimated_tokens, "context_size": self.context_size,
                "estimated_total_tokens": estimated_tokens,
                "available_generation_tokens": max(0, self.context_size - estimated_tokens - 64),
                "fits_configured_context": estimated_tokens + 64 < self.context_size,
                "method": method}

    def measure_performance(self) -> dict[str, Any] | None:
        return dict(self._last_metrics) if self._last_metrics else None

    def cancel_generation(self, request_id: str) -> dict[str, Any]:
        started = time.perf_counter()
        with self._active_lock:
            connection = self._active.get(request_id)
            if connection is None:
                return {"cancelled": False, "reason": "No active local generation has that request id."}
            self._cancelled.add(request_id)
        try:
            if connection.sock:
                connection.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        connection.close()
        self._last_cancel_latency_seconds = time.perf_counter() - started
        return {"cancelled": True, "request_id": request_id,
                "cancel_latency_seconds": self._last_cancel_latency_seconds}

    def _prepare_generation_params(
        self,
        prompt: str,
        *,
        max_tokens: int,
        temperature: float | None,
        timeout_seconds: int | float,
        deadline: float | None = None,
    ) -> tuple[float, int, dict[str, Any], float]:
        effective_temp = self.default_temperature if temperature is None else temperature
        if not (self.process and self.process.poll() is None):
            raise ModelUnavailable("The configured local model is not loaded.")
        if len(prompt.encode("utf-8")) > 2_000_000 or not 1 <= max_tokens <= 16_384:
            raise ModelUnavailable("Prompt or generation token limit exceeds configured bounds.")
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds) or not 0.05 <= float(timeout_seconds) <= 3600:
            raise ModelUnavailable("Generation timeout exceeds configured bounds.")
        eff_deadline = deadline if deadline is not None else (time.monotonic() + float(timeout_seconds))
        context = self.estimate_context_usage(prompt, deadline=eff_deadline)
        if not context["fits_configured_context"]:
            raise ModelUnavailable("Prompt exceeds the configured context window.")
        eff_max = min(int(max_tokens), self.max_tokens, int(context["available_generation_tokens"]))
        if eff_max < 1:
            raise ModelUnavailable("No generation tokens remain within the configured context window.")
        if not math.isfinite(effective_temp) or not 0 <= effective_temp <= 2:
            raise ModelUnavailable("Temperature must be a finite value from zero to two.")
        context["effective_max_tokens"] = eff_max
        return float(effective_temp), eff_max, context, eff_deadline

    def generate(self, prompt: str, *, max_tokens: int = 2048, temperature: float | None = None,
                 timeout_seconds: int | float = 180, json_mode: bool = False,
                 request_id: str | None = None,
                 on_chunk: Callable[[str], None] | None = None,
                 stream: bool = False, seed: int | None = None) -> dict[str, Any]:
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds) or not 0.05 <= float(timeout_seconds) <= 3600:
            raise ModelUnavailable("Generation timeout exceeds configured bounds.")
        deadline = time.monotonic() + float(timeout_seconds)
        effective_temp, max_tokens, context, deadline = self._prepare_generation_params(
            prompt, max_tokens=max_tokens, temperature=temperature,
            timeout_seconds=timeout_seconds, deadline=deadline,
        )
        if stream or on_chunk:
            return self._generate_stream_prepared(
                prompt,
                effective_temp=effective_temp,
                max_tokens=max_tokens,
                context=context,
                deadline=deadline,
                timeout_seconds=timeout_seconds,
                json_mode=json_mode,
                request_id=request_id,
                on_chunk=on_chunk,
                seed=seed,
            )
        identifier = request_id or str(uuid4())
        payload: dict[str, Any] = {
            "messages": [{"role": "user", "content": prompt}],
            "temperature": effective_temp,
            "max_tokens": max_tokens,
            "stream": False,
        }
        if seed is not None:
            payload["seed"] = int(seed)
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        return self._request_json(payload, timeout_seconds, identifier, context, effective_temp, deadline=deadline)

    @staticmethod
    def _remaining_wall_clock(deadline: float, connection: http.client.HTTPConnection | None = None) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise TimeoutError("Local llama.cpp generation exceeded wall-clock deadline.")
        if connection is not None and getattr(connection, "sock", None) is not None:
            try:
                connection.sock.settimeout(remaining)
            except OSError:
                pass
        return remaining

    def _read_bounded_with_deadline(self, response: Any, connection: http.client.HTTPConnection,
                                    deadline: float, max_bytes: int) -> bytes:
        buf = bytearray()
        reader = getattr(response, "read1", None) or response.read
        while len(buf) <= max_bytes:
            self._remaining_wall_clock(deadline, connection)
            chunk = reader(min(8192, max_bytes + 1 - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ModelUnavailable("llama.cpp response exceeded the 8 MB limit.")
        return bytes(buf)

    def _request_json(self, payload: dict[str, Any], timeout_seconds: int | float,
                      request_id: str, context: dict[str, Any], temperature: float,
                      *, deadline: float | None = None) -> dict[str, Any]:
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds) or not 0.05 <= float(timeout_seconds) <= 3600:
            raise ModelUnavailable("Generation timeout exceeds configured bounds.")
        eff_deadline = deadline if deadline is not None else (time.monotonic() + float(timeout_seconds))
        rem_start = eff_deadline - time.monotonic()
        if rem_start <= 0.0:
            raise ModelUnavailable("Local llama.cpp request exceeded wall-clock deadline.")
        remaining_connect = max(0.01, min(float(timeout_seconds), rem_start))
        deadline = eff_deadline
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=remaining_connect)
        body = json.dumps(payload).encode("utf-8")
        with self._active_lock:
            if request_id in self._cancelled:
                connection.close()
                raise GenerationCancelled("Local generation was interrupted.")
            if request_id in self._active:
                connection.close()
                raise ModelUnavailable("Duplicate active local generation request id.")
            self._active[request_id] = connection
        started = time.perf_counter()
        response: http.client.HTTPResponse | None = None
        try:
            self._remaining_wall_clock(deadline, connection)
            connection.connect()
            self._remaining_wall_clock(deadline, connection)
            connection.request("POST", "/v1/chat/completions", body=body,
                               headers={"Content-Type": "application/json"})
            self._remaining_wall_clock(deadline, connection)
            response = connection.getresponse()
            data = self._read_bounded_with_deadline(response, connection, deadline, 8_000_000)
            if response.status >= 400:
                raise ModelUnavailable(f"llama.cpp returned HTTP {response.status}; inspect local runtime diagnostics.")
            result = json.loads(data)
        except ModelUnavailable:
            raise
        except (OSError, TimeoutError, http.client.HTTPException, json.JSONDecodeError) as exc:
            with self._active_lock:
                was_cancelled = request_id in self._cancelled
            if isinstance(exc, OSError) and was_cancelled:
                raise GenerationCancelled("Local generation was interrupted.") from exc
            if isinstance(exc, TimeoutError) or time.monotonic() >= deadline:
                raise ModelUnavailable("Local llama.cpp request exceeded wall-clock deadline.") from exc
            raise ModelUnavailable(f"Local llama.cpp request failed ({type(exc).__name__}).") from exc
        finally:
            if response is not None:
                try:
                    response.close()
                except OSError:
                    pass
            try:
                connection.close()
            finally:
                with self._active_lock:
                    self._active.pop(request_id, None)
                    cancelled = request_id in self._cancelled
                    self._cancelled.discard(request_id)
        if cancelled:
            raise GenerationCancelled("Local generation was interrupted.")
        elapsed = time.perf_counter() - started
        if not isinstance(result, dict):
            raise ModelUnavailable("llama.cpp returned a non-object JSON chat-completions payload.")
        choices = result.get("choices")
        if (
            not isinstance(choices, list)
            or not choices
            or not isinstance(choices[0], dict)
            or not isinstance(choices[0].get("message"), dict)
            or not isinstance(choices[0]["message"].get("content"), str)
        ):
            raise ModelUnavailable("llama.cpp returned a malformed chat-completions response.")
        raw_usage = result.get("usage")
        usage = raw_usage if isinstance(raw_usage, dict) else {}
        completion_tokens = self._validated_token_count(usage.get("completion_tokens"))
        prompt_tokens = self._validated_token_count(usage.get("prompt_tokens"))
        metrics = {"elapsed_seconds": elapsed, "time_to_first_token_seconds": None,
                   "prompt_tokens": prompt_tokens, "generated_tokens": completion_tokens,
                   "tokens_per_second": completion_tokens / elapsed if completion_tokens and elapsed else None,
                   "generated_characters": len(choices[0]["message"]["content"]),
                   "temperature": temperature,
                   "speculative_decoding": self.speculative_enabled,
                   "model": result.get("model") or self._configured_model_identity(),
                   "model_identity": self._configured_model_identity(), "model_sha256": self.model_sha256,
                   "context_estimate": context,
                   "request_id": request_id, "streaming": False}
        self._last_metrics = metrics
        return {"text": choices[0]["message"]["content"], **metrics}

    def generate_stream(self, prompt: str, *, max_tokens: int = 2048, temperature: float | None = None,
                        timeout_seconds: int | float = 180, json_mode: bool = False,
                        request_id: str | None = None,
                        on_chunk: Callable[[str], None] | None = None,
                        seed: int | None = None) -> dict[str, Any]:
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds) or not 0.05 <= float(timeout_seconds) <= 3600:
            raise ModelUnavailable("Generation timeout exceeds configured bounds.")
        deadline = time.monotonic() + float(timeout_seconds)
        effective_temp, max_tokens, context, deadline = self._prepare_generation_params(
            prompt, max_tokens=max_tokens, temperature=temperature,
            timeout_seconds=timeout_seconds, deadline=deadline,
        )
        return self._generate_stream_prepared(
            prompt,
            effective_temp=effective_temp,
            max_tokens=max_tokens,
            context=context,
            deadline=deadline,
            timeout_seconds=timeout_seconds,
            json_mode=json_mode,
            request_id=request_id,
            on_chunk=on_chunk,
            seed=seed,
        )

    def _generate_stream_prepared(
        self,
        prompt: str,
        *,
        effective_temp: float,
        max_tokens: int,
        context: dict[str, Any],
        deadline: float,
        timeout_seconds: int | float,
        json_mode: bool,
        request_id: str | None,
        on_chunk: Callable[[str], None] | None,
        seed: int | None,
    ) -> dict[str, Any]:
        identifier = request_id or str(uuid4())
        payload: dict[str, Any] = {"messages": [{"role": "user", "content": prompt}],
            "temperature": effective_temp, "max_tokens": max_tokens, "stream": True,
            "stream_options": {"include_usage": True}}
        if seed is not None:
            payload["seed"] = int(seed)
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        rem_start = deadline - time.monotonic()
        if rem_start <= 0.0:
            raise ModelUnavailable("Streaming llama.cpp request exceeded wall-clock deadline.")
        remaining_connect = max(0.01, min(float(timeout_seconds), rem_start))
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=remaining_connect)
        body = json.dumps(payload).encode("utf-8")
        with self._active_lock:
            if identifier in self._cancelled:
                connection.close()
                raise GenerationCancelled("Local generation was interrupted.")
            if identifier in self._active:
                connection.close()
                raise ModelUnavailable("Duplicate active local generation request id.")
            self._active[identifier] = connection
        started = time.perf_counter()
        first_token_at: float | None = None
        chunks: list[str] = []
        generated_characters = 0
        usage: dict[str, Any] = {}
        response: http.client.HTTPResponse | None = None
        try:
            self._remaining_wall_clock(deadline, connection)
            connection.connect()
            self._remaining_wall_clock(deadline, connection)
            connection.request("POST", "/v1/chat/completions", body=body,
                               headers={"Content-Type": "application/json"})
            self._remaining_wall_clock(deadline, connection)
            response = connection.getresponse()
            if response.status >= 400:
                error_body = self._read_bounded_with_deadline(response, connection, deadline, 4000).decode("utf-8", errors="replace")
                raise ModelUnavailable(f"llama.cpp returned HTTP {response.status}: {error_body[:1000]}")
            pending_buf = bytearray()
            reader = getattr(response, "read1", None) or response.read
            done_seen = False
            while not done_seen:
                self._remaining_wall_clock(deadline, connection)
                piece = reader(4096)
                if not piece:
                    lines = [bytes(pending_buf)] if pending_buf else []
                    pending_buf.clear()
                    eof_reached = True
                else:
                    eof_reached = False
                    pending_buf.extend(piece)
                    if len(pending_buf) > 2_000_000:
                        raise ModelUnavailable("Streaming buffer exceeded the 2 MB line limit.")
                    raw_lines = bytes(pending_buf).split(b"\n")
                    pending_buf = bytearray(raw_lines[-1])
                    lines = raw_lines[:-1]
                for line in lines:
                    if not line.startswith(b"data:"):
                        continue
                    raw_data = line[5:].strip()
                    if not raw_data:
                        continue
                    if raw_data == b"[DONE]":
                        done_seen = True
                        break
                    try:
                        event = json.loads(raw_data)
                    except json.JSONDecodeError as exc:
                        raise ModelUnavailable("llama.cpp emitted malformed JSON in SSE stream.") from exc
                    if not isinstance(event, dict):
                        raise ModelUnavailable("llama.cpp emitted a non-object JSON payload in SSE stream.")
                    raw_ev_usage = event.get("usage")
                    if raw_ev_usage is not None and not isinstance(raw_ev_usage, dict):
                        raise ModelUnavailable("llama.cpp emitted malformed usage payload in SSE stream.")
                    if isinstance(raw_ev_usage, dict):
                        usage = raw_ev_usage
                    raw_choices = event.get("choices")
                    if raw_choices is None:
                        choices: list[Any] = []
                    elif not isinstance(raw_choices, list):
                        raise ModelUnavailable("llama.cpp emitted a malformed choices payload in SSE stream.")
                    else:
                        choices = raw_choices
                    if choices and not isinstance(choices[0], dict):
                        raise ModelUnavailable("llama.cpp emitted a malformed choice item in SSE stream.")
                    first_choice = choices[0] if choices else None
                    fragment: Any = None
                    if first_choice is not None:
                        delta = first_choice.get("delta") if "delta" in first_choice else {}
                        if not isinstance(delta, dict):
                            raise ModelUnavailable("Malformed SSE delta payload.")
                        fragment = delta.get("content")
                        if fragment is not None and not isinstance(fragment, str):
                            raise ModelUnavailable("Malformed SSE content payload.")
                    if isinstance(fragment, str) and fragment:
                        if first_token_at is None:
                            first_token_at = time.perf_counter()
                        generated_characters += len(fragment)
                        if generated_characters > 1_000_000:
                            raise ModelUnavailable("Streaming response exceeded the 1 MB generation limit.")
                        chunks.append(fragment)
                        if on_chunk:
                            on_chunk(fragment)
                if eof_reached:
                    break
            if not done_seen:
                raise ModelUnavailable("Local llama.cpp stream ended before completion marker [DONE].")
        except ModelUnavailable:
            raise
        except (OSError, TimeoutError, http.client.HTTPException) as exc:
            with self._active_lock:
                cancelled = identifier in self._cancelled
            if cancelled:
                raise GenerationCancelled("Local generation was interrupted.") from exc
            if isinstance(exc, TimeoutError) or time.monotonic() >= deadline:
                raise ModelUnavailable("Streaming llama.cpp request exceeded wall-clock deadline.") from exc
            raise ModelUnavailable(f"Streaming llama.cpp request failed ({type(exc).__name__}).") from exc
        finally:
            if response is not None:
                try:
                    response.close()
                except OSError:
                    pass
            try:
                connection.close()
            finally:
                with self._active_lock:
                    self._active.pop(identifier, None)
                    cancelled = identifier in self._cancelled
                    self._cancelled.discard(identifier)
        if cancelled:
            raise GenerationCancelled("Local generation was interrupted.")
        elapsed = time.perf_counter() - started
        first_token_seconds = first_token_at - started if first_token_at else None
        text = "".join(chunks)
        generated_tokens = self._validated_token_count(usage.get("completion_tokens"))
        prompt_tokens = self._validated_token_count(usage.get("prompt_tokens"))
        metrics = {"elapsed_seconds": elapsed, "time_to_first_token_seconds": first_token_seconds,
                   "prompt_tokens": prompt_tokens, "generated_tokens": generated_tokens,
                   "tokens_per_second": generated_tokens / elapsed if generated_tokens and elapsed else None,
                   "generated_characters": len(text),
                   "temperature": effective_temp,
                   "speculative_decoding": self.speculative_enabled,
                   "model": usage.get("model") or self._configured_model_identity(),
                   "model_identity": self._configured_model_identity(), "model_sha256": self.model_sha256,
                   "context_estimate": context, "request_id": identifier, "streaming": True}
        self._last_metrics = metrics
        return {"text": text, **metrics}
