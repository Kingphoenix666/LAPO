"""Debounced background review scheduler.

Only committed file changes, verification results, and phase-completion proposals
schedule work. Token/delta events are deliberately ignored.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple


class ReviewScheduler:
    def __init__(
        self,
        callback: Callable[[int, str], Any],
        *,
        debounce_seconds: float = 6.0,
        min_interval_seconds: float = 30.0,
        max_pending_phases: int = 8,
    ) -> None:
        self.callback = callback
        self.debounce_seconds = max(0.0, min(float(debounce_seconds), 120.0))
        self.min_interval_seconds = max(0.0, min(float(min_interval_seconds), 600.0))
        self.max_pending_phases = max(1, min(int(max_pending_phases), 64))
        self._condition = threading.Condition()
        self._pending: Dict[int, Tuple[float, str]] = {}
        self._last_dispatched: Dict[int, float] = {}
        self._stopping = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        with self._condition:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stopping = False
            self._thread = threading.Thread(target=self._worker, name="LAPO-ReviewScheduler", daemon=True)
            self._thread.start()

    def schedule(self, phase_id: int, reason: str, *, immediate: bool = False) -> bool:
        try:
            phase = int(phase_id)
        except (TypeError, ValueError):
            return False
        if phase < 1:
            return False
        now = time.monotonic()
        due = now if immediate else now + self.debounce_seconds
        with self._condition:
            if self._stopping:
                return False
            if not immediate and phase in self._last_dispatched:
                due = max(due, self._last_dispatched[phase] + self.min_interval_seconds)
            if phase not in self._pending and len(self._pending) >= self.max_pending_phases:
                # Keep the most recent phase signals bounded; do not grow memory under event storms.
                oldest = min(self._pending, key=lambda key: self._pending[key][0])
                self._pending.pop(oldest, None)
            old = self._pending.get(phase)
            if old is not None:
                due = min(old[0], due) if immediate else max(old[0], due)
                reason = old[1] + "," + str(reason)
            self._pending[phase] = (due, str(reason)[:160])
            self._condition.notify_all()
        return True

    def cancel(self, phase_id: int) -> None:
        with self._condition:
            self._pending.pop(int(phase_id), None)
            self._condition.notify_all()

    def has_pending(self, phase_id: int) -> bool:
        with self._condition:
            return int(phase_id) in self._pending

    def on_event(self, event: Any) -> None:
        event_type = getattr(getattr(event, "type", None), "value", getattr(event, "type", ""))
        data = getattr(event, "data", {}) or {}
        phase_id = data.get("phase_id") or data.get("active_phase_id")
        if not phase_id:
            return
        # File commits are sourced from ActivityJournal directly by ObserverRunner's
        # cursor watcher so external MCP writes are not missed. EventBus handles the
        # in-process verification and completion lifecycle signals.
        if event_type == "verification_result":
            self.schedule(int(phase_id), "verification_result")
        elif event_type == "phase_completion_proposed":
            self.schedule(int(phase_id), "phase_completion_proposed", immediate=True)

    def stop(self, *, join_timeout: float = 2.0) -> None:
        with self._condition:
            self._stopping = True
            self._pending.clear()
            self._condition.notify_all()
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.0, float(join_timeout)))
        with self._condition:
            self._thread = None

    def _worker(self) -> None:
        while True:
            with self._condition:
                while not self._stopping and not self._pending:
                    self._condition.wait()
                if self._stopping:
                    return
                phase_id, (due, reason) = min(self._pending.items(), key=lambda item: item[1][0])
                wait_s = due - time.monotonic()
                if wait_s > 0:
                    self._condition.wait(timeout=wait_s)
                    continue
                self._pending.pop(phase_id, None)
                self._last_dispatched[phase_id] = time.monotonic()
            try:
                self.callback(phase_id, reason)
            except Exception:
                # Scheduler failures are isolated from the Executor lifecycle.
                continue
