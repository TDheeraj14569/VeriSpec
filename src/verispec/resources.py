from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any


class ResourceUnavailable(RuntimeError):
    pass


class ResourceCoordinator:
    """Serializes local verification by default and records verification-only process-tree RSS peaks."""

    def __init__(self, *, max_parallel: int = 1, minimum_available_bytes: int = 1_500_000_000,
                 sample_interval: float = 0.1,
                 excluded_pids_provider: Callable[[], set[int]] | None = None):
        self.max_parallel = max(1, min(int(max_parallel), 8))
        self.minimum_available_bytes = max(0, int(minimum_available_bytes))
        self.sample_interval = max(0.05, min(float(sample_interval), 2.0))
        self._excluded_pids_provider = excluded_pids_provider
        self._slots = threading.BoundedSemaphore(self.max_parallel)
        self._lock = threading.Lock()
        self._active: dict[str, str] = {}

    def _available_memory(self) -> int | None:
        try:
            import psutil
            return int(psutil.virtual_memory().available)
        except ImportError:
            return None

    def state(self) -> dict[str, Any]:
        with self._lock:
            active = list(self._active.values())
        return {"max_parallel_verification": self.max_parallel,
                "active_verifications": len(active), "active_tools": active,
                "minimum_available_memory_bytes": self.minimum_available_bytes,
                "available_memory_bytes": self._available_memory()}

    @contextmanager
    def track(self, name: str, *, cancel_event: threading.Event | None = None,
              wait_timeout_seconds: float = 0.0) -> Iterator[dict[str, Any]]:
        deadline = time.monotonic() + max(0.0, wait_timeout_seconds)
        acquired = False
        while not acquired:
            if cancel_event and cancel_event.is_set():
                raise ResourceUnavailable("Operation was cancelled before resource admission.")
            acquired = self._slots.acquire(timeout=0.1 if wait_timeout_seconds > 0 else 0)
            if acquired:
                break
            if time.monotonic() >= deadline:
                raise ResourceUnavailable("Verification capacity is busy; retry after the active run completes.")
        available = self._available_memory()
        if available is not None and available < self.minimum_available_bytes:
            self._slots.release()
            raise ResourceUnavailable("Insufficient available memory for another verification run.")
        import uuid
        token = str(uuid.uuid4())
        started = time.perf_counter()
        stop = threading.Event()
        measure: dict[str, Any] = {"tool": name, "peak_process_tree_rss_bytes": None,
                                    "peak_child_rss_bytes": None}

        def monitor() -> None:
            try:
                import psutil
                parent = psutil.Process(os.getpid())
            except (ImportError, OSError):
                return
            while not stop.is_set():
                try:
                    excluded = set(self._excluded_pids_provider()) if self._excluded_pids_provider else set()
                    children = parent.children(recursive=True)
                    # Exclude separately accounted background model server PIDs and their subtrees.
                    skip_pids: set[int] = set(excluded)
                    changed = True
                    while changed:
                        changed = False
                        for child in children:
                            try:
                                if child.pid not in skip_pids and child.ppid() in skip_pids:
                                    skip_pids.add(child.pid)
                                    changed = True
                            except psutil.Error:
                                continue
                    child_rss = 0
                    for child in children:
                        try:
                            if child.pid not in skip_pids and child.is_running():
                                child_rss += child.memory_info().rss
                        except psutil.Error:
                            continue
                    total = parent.memory_info().rss + child_rss
                    measure["peak_process_tree_rss_bytes"] = max(measure["peak_process_tree_rss_bytes"] or 0, total)
                    measure["peak_child_rss_bytes"] = max(measure["peak_child_rss_bytes"] or 0, child_rss)
                except (OSError, RuntimeError, psutil.Error):
                    pass
                stop.wait(self.sample_interval)

        with self._lock:
            self._active[token] = name
        sampler = threading.Thread(target=monitor, name=f"verispec-rss-{token[:8]}", daemon=True)
        sampler.start()
        try:
            yield measure
        finally:
            stop.set()
            sampler.join(timeout=1)
            measure["elapsed_seconds"] = time.perf_counter() - started
            with self._lock:
                self._active.pop(token, None)
            self._slots.release()
