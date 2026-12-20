"""
Durable, sequence-numbered Activity Journal, File Revision store, and bounded
Unified Diff service for LAPO multi-agent supervision (Phase 2).

Design invariants:
- Append-only JSONL event log (`activity.jsonl`) with monotonic `event_seq`
  persisted across process restarts for lossless observer cursor replay.
- Commit-verified file revisions with SHA-256 hashes, optional bounded snapshots,
  and bounded unified diffs stored inside LAPO's decoupled state directory.
- Zero hidden chain-of-thought (`THINKING_DELTA` / `reasoning_content` / `thought`)
  and zero unredacted credentials ever persisted to disk.
- Zero dependency on Strata or the `mcp` SDK; runs identically on Python >= 3.10.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import threading
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from lapo.adapters.provider_compat import redact_secrets
from lapo.events import EventBus, EventType, OrchestratorEvent
from lapo.models import atomic_write_json, atomic_write_text, read_json_safe, sha256_bytes, utc_now_iso
from lapo.review.models import (
    ACTIVITY_SCHEMA_VERSION,
    VISIBILITY_INTERNAL_ONLY,
    VISIBILITY_OBSERVER_SAFE,
    ActivityEvent,
    FileDiffRecord,
    FileRevisionRecord,
)
from lapo.tools.tool_schemas import is_sensitive_file_name

DEFAULT_MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024  # 2 MiB cap per text snapshot
DEFAULT_MAX_DIFF_CHARS = 32_000
DEFAULT_MAX_SUMMARY_CHARS = 600
DEFAULT_MAX_METADATA_STR_CHARS = 1200

_FORBIDDEN_METADATA_KEYS = frozenset(
    {
        "reasoning",
        "reasoning_content",
        "thinking",
        "thought",
        "thoughts",
        "chain_of_thought",
        "cot",
        "hidden_reasoning",
        "api_key",
        "apikey",
        "api-key",
        "token",
        "auth_token",
        "access_token",
        "refresh_token",
        "bearer_token",
        "secret",
        "secret_key",
        "password",
        "passwd",
        "authorization",
        "private_key",
        "cookie",
        "set-cookie",
        "raw_headers",
    }
)

_PROVIDER_KEY_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\blapo_mcp_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
)


def _normalize_rel_posix(raw_path: str) -> str:
    cleaned = str(raw_path or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.strip("/")


def scrub_text_for_journal(text: Any, *, max_chars: int = DEFAULT_MAX_SUMMARY_CHARS) -> str:
    """Redact credentials/tokens and clamp string length for durable journal records."""
    raw = str(text or "")
    if not raw:
        return ""
    cleaned = redact_secrets(raw)
    for pat in _PROVIDER_KEY_PATTERNS:
        cleaned = pat.sub("***REDACTED***", cleaned)
    if max_chars > 0 and len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "...[truncated]"
    return cleaned


def sanitize_metadata_for_journal(
    obj: Any,
    *,
    depth: int = 0,
    max_depth: int = 5,
    max_str_chars: int = DEFAULT_MAX_METADATA_STR_CHARS,
) -> Any:
    """Recursively strip CoT/secret keys and redact strings before journaling."""
    if depth > max_depth:
        return "[nested_truncated]"
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, str):
        return scrub_text_for_journal(obj, max_chars=max_str_chars)
    if isinstance(obj, (list, tuple)):
        return [
            sanitize_metadata_for_journal(item, depth=depth + 1, max_depth=max_depth, max_str_chars=max_str_chars)
            for item in list(obj)[:50]
        ]
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            key = str(k)
            low = key.strip().lower()
            if low in _FORBIDDEN_METADATA_KEYS or low.startswith("_"):
                continue
            if any(bad in low for bad in ("password", "secret", "api_key", "apikey", "auth_token", "access_token")):
                continue
            out[key] = sanitize_metadata_for_journal(
                v, depth=depth + 1, max_depth=max_depth, max_str_chars=max_str_chars
            )
        return out
    return scrub_text_for_journal(str(obj), max_chars=max_str_chars)


def _compute_bounded_unified_diff(
    rel_path: str,
    old_text: str,
    new_text: str,
    *,
    from_label: str,
    to_label: str,
    max_chars: int = DEFAULT_MAX_DIFF_CHARS,
) -> Tuple[str, bool, int, int]:
    old_lines = old_text.splitlines(keepends=True) if old_text else []
    new_lines = new_text.splitlines(keepends=True) if new_text else []
    diff_iter = difflib.unified_diff(
        old_lines,
        new_lines,
        fromfile=f"a/{rel_path} ({from_label})",
        tofile=f"b/{rel_path} ({to_label})",
        n=3,
    )
    lines_added = 0
    lines_removed = 0
    chunks: List[str] = []
    used_chars = 0
    truncated = False
    for line in diff_iter:
        if line.startswith("+") and not line.startswith("+++"):
            lines_added += 1
        elif line.startswith("-") and not line.startswith("---"):
            lines_removed += 1
        if not truncated:
            if max_chars > 0 and used_chars + len(line) > max_chars:
                remaining = max(0, max_chars - used_chars)
                if remaining > 0:
                    chunks.append(line[:remaining])
                chunks.append(f"\n...[DIFF TRUNCATED AT {max_chars} CHARS]...\n")
                truncated = True
            else:
                chunks.append(line)
                used_chars += len(line)
    diff_text = "".join(chunks)
    if diff_text:
        diff_text = redact_secrets(diff_text)
        for pat in _PROVIDER_KEY_PATTERNS:
            diff_text = pat.sub("***REDACTED***", diff_text)
    return diff_text, truncated, lines_added, lines_removed


class _JournalDirLock:
    """
    Reentrant per-directory lock combining a process-wide RLock with an optional
    OS-level inter-process file lock (`.journal.lock`).

    Shared across all `ActivityJournal` instances pointing to the same `journal_dir`,
    preventing duplicate `event_seq` or lost updates under concurrent MCP requests.
    """

    def __init__(self, lock_file: Path) -> None:
        self._lock_file = lock_file
        self._rlock = threading.RLock()
        self._depth = 0
        self._fh: Optional[Any] = None

    def _acquire_file_lock(self) -> None:
        try:
            self._lock_file.parent.mkdir(parents=True, exist_ok=True)
            fh = self._lock_file.open("a+b")
        except OSError:
            self._fh = None
            return
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"\0")
                fh.flush()
            fh.seek(0)
            if os.name == "nt":
                import msvcrt

                deadline = time.monotonic() + 10.0
                while True:
                    try:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            fh.close()
                            self._fh = None
                            return
                        time.sleep(0.005)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            self._fh = fh
        except Exception:
            try:
                fh.close()
            except Exception:
                pass
            self._fh = None

    def _release_file_lock(self) -> None:
        fh = self._fh
        self._fh = None
        if fh is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        finally:
            try:
                fh.close()
            except Exception:
                pass

    def __enter__(self) -> "_JournalDirLock":
        self._rlock.acquire()
        if self._depth == 0:
            self._acquire_file_lock()
        self._depth += 1
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._depth = max(0, self._depth - 1)
        if self._depth == 0:
            self._release_file_lock()
        self._rlock.release()


_JOURNAL_DIR_LOCKS_GUARD = threading.Lock()
_JOURNAL_DIR_LOCKS: Dict[str, _JournalDirLock] = {}


def shared_interprocess_lock(lock_file: Path) -> _JournalDirLock:
    """Return a shared reentrant thread + OS inter-process file lock for `lock_file`."""
    resolved = Path(lock_file).expanduser().resolve()
    key = str(resolved)
    if os.name == "nt":
        key = key.lower()
    with _JOURNAL_DIR_LOCKS_GUARD:
        lock = _JOURNAL_DIR_LOCKS.get(key)
        if lock is None:
            lock = _JournalDirLock(resolved)
            _JOURNAL_DIR_LOCKS[key] = lock
        return lock


def _shared_journal_lock(journal_dir: Path) -> _JournalDirLock:
    return shared_interprocess_lock(journal_dir / ".journal.lock")


class ActivityJournal:
    """
    Durable, thread-safe Activity Journal + File Revision & Diff store.

    Directory layout inside `journal_dir` (typically `<state_dir>/review_journal`):
      - `activity.jsonl`        Append-only JSONL of `ActivityEvent`
      - `revisions_index.json`  Atomic index of `FileRevisionRecord` + per-path history
      - `snapshots/<rev_id>.txt` Bounded text snapshot of committed non-sensitive files
      - `diffs/<rev_id>.diff`   Bounded unified diff against prior revision
    """

    def __init__(
        self,
        journal_dir: str | Path,
        *,
        project_id: str = "default",
        run_id: Optional[str] = None,
        max_snapshot_bytes: int = DEFAULT_MAX_SNAPSHOT_BYTES,
        max_diff_chars: int = DEFAULT_MAX_DIFF_CHARS,
    ) -> None:
        self.journal_dir = Path(journal_dir).expanduser().resolve()
        self.journal_dir.mkdir(parents=True, exist_ok=True)
        self.activity_path = self.journal_dir / "activity.jsonl"
        self.revisions_index_path = self.journal_dir / "revisions_index.json"
        self.snapshots_dir = self.journal_dir / "snapshots"
        self.diffs_dir = self.journal_dir / "diffs"
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        self.diffs_dir.mkdir(parents=True, exist_ok=True)

        self.project_id = str(project_id or "default").strip() or "default"
        self.run_id = str(run_id or f"run_{uuid.uuid4().hex[:12]}").strip()
        self.max_snapshot_bytes = max(1024, int(max_snapshot_bytes))
        self.max_diff_chars = max(512, int(max_diff_chars))

        self._lock = _shared_journal_lock(self.journal_dir)
        self._last_activity_sig: Optional[Tuple[int, int]] = None
        with self._lock:
            self._last_event_seq = self._recover_last_event_seq()
            self._rev_index = self._load_revisions_index()

    # ------------------------------------------------------------------
    # Persistence recovery
    # ------------------------------------------------------------------
    def _activity_file_signature(self) -> Optional[Tuple[int, int]]:
        try:
            st = self.activity_path.stat()
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def _recover_last_event_seq(self) -> int:
        sig = self._activity_file_signature()
        if sig is None:
            self._last_activity_sig = None
            return 0
        last_seq = 0
        try:
            with self.activity_path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    raw = line.strip()
                    if not raw:
                        continue
                    try:
                        rec = json.loads(raw)
                        seq = int(rec.get("event_seq") or 0)
                        if seq > last_seq:
                            last_seq = seq
                    except Exception:
                        continue
        except OSError:
            return 0
        self._last_activity_sig = sig
        return last_seq

    def _load_revisions_index(self) -> Dict[str, Any]:
        raw = read_json_safe(self.revisions_index_path, default=None)
        if isinstance(raw, dict) and isinstance(raw.get("revisions"), dict) and isinstance(raw.get("by_path"), dict):
            return {
                "schema_version": ACTIVITY_SCHEMA_VERSION,
                "last_revision_seq": int(raw.get("last_revision_seq") or len(raw["revisions"])),
                "revisions": dict(raw["revisions"]),
                "by_path": {str(k): list(v) for k, v in raw["by_path"].items() if isinstance(v, list)},
            }
        return {
            "schema_version": ACTIVITY_SCHEMA_VERSION,
            "last_revision_seq": 0,
            "revisions": {},
            "by_path": {},
        }

    def _save_revisions_index(self) -> None:
        atomic_write_json(self.revisions_index_path, self._rev_index)

    @property
    def last_event_seq(self) -> int:
        with self._lock:
            sig = self._activity_file_signature()
            if sig != self._last_activity_sig:
                self._last_event_seq = self._recover_last_event_seq()
            return self._last_event_seq

    # ------------------------------------------------------------------
    # Activity Event Append & Replay
    # ------------------------------------------------------------------
    def find_event_by_idempotency_key(self, idempotency_key: str) -> Optional[ActivityEvent]:
        """Return an already-journaled event matching `idempotency_key`, if present."""
        clean_key = str(idempotency_key or "").strip()[:160]
        if not clean_key:
            return None
        with self._lock:
            if not self.activity_path.is_file():
                return None
            try:
                with self.activity_path.open("r", encoding="utf-8", errors="replace") as fh:
                    for raw_line in fh:
                        text = raw_line.strip()
                        if not text:
                            continue
                        try:
                            rec = json.loads(text)
                        except Exception:
                            continue
                        if not isinstance(rec, dict):
                            continue
                        meta = rec.get("metadata")
                        if isinstance(meta, dict) and str(meta.get("idempotency_key") or "").strip() == clean_key:
                            return ActivityEvent.from_dict(rec)
            except OSError:
                return None
        return None

    def append_event(
        self,
        event_type: str,
        summary: str,
        *,
        phase_id: Optional[int] = None,
        actor_id: str = "system:lapo",
        actor_role: str = "system",
        evidence_refs: Optional[Iterable[str]] = None,
        file_revision_ids: Optional[Iterable[str]] = None,
        correlation_id: Optional[str] = None,
        causation_id: Optional[str] = None,
        visibility_class: str = VISIBILITY_OBSERVER_SAFE,
        metadata: Optional[Dict[str, Any]] = None,
        run_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> ActivityEvent:
        """Append a single durable, redacted activity event with monotonic `event_seq`."""
        with self._lock:
            clean_idem = str(idempotency_key or "").strip()[:160] if idempotency_key else ""
            if clean_idem:
                existing = self.find_event_by_idempotency_key(clean_idem)
                if existing is not None:
                    return existing

            # Re-sync from disk if another process appended in the meantime
            disk_seq = self._recover_last_event_seq()
            base_seq = max(self._last_event_seq, disk_seq)
            seq = base_seq + 1

            vis = (
                visibility_class
                if visibility_class in (VISIBILITY_OBSERVER_SAFE, VISIBILITY_INTERNAL_ONLY)
                else VISIBILITY_OBSERVER_SAFE
            )
            meta_input = dict(metadata or {})
            if clean_idem:
                meta_input["idempotency_key"] = clean_idem
            evt = ActivityEvent(
                event_id=f"evt_{seq:06d}_{uuid.uuid4().hex[:8]}",
                event_seq=seq,
                timestamp_utc=utc_now_iso(),
                project_id=self.project_id,
                run_id=str(run_id or self.run_id),
                phase_id=int(phase_id) if phase_id is not None else None,
                actor_id=str(actor_id or "system:lapo").strip(),
                actor_role=str(actor_role or "system").strip().lower(),
                event_type=str(event_type or "executor.task_updated").strip(),
                summary=scrub_text_for_journal(summary, max_chars=DEFAULT_MAX_SUMMARY_CHARS),
                evidence_refs=[scrub_text_for_journal(x, max_chars=240) for x in (evidence_refs or ()) if str(x)],
                file_revision_ids=[str(x).strip() for x in (file_revision_ids or ()) if str(x).strip()],
                correlation_id=str(correlation_id).strip() if correlation_id else None,
                causation_id=str(causation_id).strip() if causation_id else None,
                visibility_class=vis,
                payload_schema_version=ACTIVITY_SCHEMA_VERSION,
                metadata=sanitize_metadata_for_journal(meta_input),
            )

            line = json.dumps(evt.to_dict(), ensure_ascii=False) + "\n"
            self.activity_path.parent.mkdir(parents=True, exist_ok=True)
            with self.activity_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
            self._last_event_seq = seq
            self._last_activity_sig = self._activity_file_signature()
            return evt

    def read_events(
        self,
        *,
        after_seq: int = 0,
        limit: int = 100,
        phase_id: Optional[int] = None,
        event_types: Optional[Sequence[str]] = None,
        observer_safe_only: bool = True,
    ) -> Dict[str, Any]:
        """Replay durable activity events strictly after `after_seq` with stable cursor pagination."""
        cursor = max(0, int(after_seq or 0))
        cap = max(1, min(int(limit or 100), 500))
        allowed_types = {str(t).strip() for t in (event_types or ()) if str(t).strip()}

        matched: List[Dict[str, Any]] = []
        latest_disk_seq = 0
        has_more = False

        with self._lock:
            if self.activity_path.is_file():
                with self.activity_path.open("r", encoding="utf-8", errors="replace") as fh:
                    for raw_line in fh:
                        text = raw_line.strip()
                        if not text:
                            continue
                        try:
                            rec = json.loads(text)
                        except Exception:
                            continue
                        seq = int(rec.get("event_seq") or 0)
                        if seq > latest_disk_seq:
                            latest_disk_seq = seq
                        if seq <= cursor:
                            continue
                        if observer_safe_only and rec.get("visibility_class") != VISIBILITY_OBSERVER_SAFE:
                            continue
                        if phase_id is not None and rec.get("phase_id") != int(phase_id):
                            continue
                        if allowed_types and rec.get("event_type") not in allowed_types:
                            continue
                        if len(matched) < cap:
                            matched.append(rec)
                        else:
                            has_more = True
                            break
            if latest_disk_seq > self._last_event_seq:
                self._last_event_seq = latest_disk_seq

        next_cursor = matched[-1]["event_seq"] if matched else max(cursor, latest_disk_seq)
        return {
            "ok": True,
            "schema_version": ACTIVITY_SCHEMA_VERSION,
            "project_id": self.project_id,
            "after_seq": cursor,
            "next_cursor": next_cursor,
            "latest_seq": latest_disk_seq,
            "has_more": has_more,
            "count": len(matched),
            "events": matched,
        }

    # ------------------------------------------------------------------
    # Committed File Revisions & Bounded Unified Diffs
    # ------------------------------------------------------------------
    def record_file_revision(
        self,
        rel_path: str,
        *,
        operation: str,
        new_content: Optional[str],
        previous_content: Optional[str] = None,
        phase_id: Optional[int] = None,
        actor_id: str = "executor:local",
        actor_role: str = "executor",
        source: str = "",
        deleted: bool = False,
        emit_event: bool = True,
        correlation_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> FileRevisionRecord:
        """
        Record an actual committed workspace file change (write/patch/delete/restore),
        persist its bounded snapshot + unified diff, and optionally append a normalized event.
        """
        norm_path = _normalize_rel_posix(rel_path)
        if not norm_path:
            raise ValueError("rel_path must be a non-empty workspace-relative path.")

        sensitive = is_sensitive_file_name(PurePosixPath(norm_path).name)
        op = str(operation or "write").strip().lower()
        clean_idem = str(idempotency_key or "").strip()[:160] if idempotency_key else ""

        with self._lock:
            self._rev_index = self._load_revisions_index()
            if clean_idem:
                existing_evt = self.find_event_by_idempotency_key(clean_idem)
                if existing_evt is not None and existing_evt.file_revision_ids:
                    existing_rev_raw = self._rev_index["revisions"].get(existing_evt.file_revision_ids[0])
                    if isinstance(existing_rev_raw, dict):
                        return FileRevisionRecord.from_dict(existing_rev_raw)
            prev_ids = list(self._rev_index["by_path"].get(norm_path) or [])
            prev_rev_id = prev_ids[-1] if prev_ids else None
            prev_rec_raw = self._rev_index["revisions"].get(prev_rev_id) if prev_rev_id else None
            prev_hash = prev_rec_raw.get("content_hash") if isinstance(prev_rec_raw, dict) else None

            if previous_content is None and prev_rev_id and not sensitive:
                prev_snap = self.snapshots_dir / f"{prev_rev_id}.txt"
                if prev_snap.is_file():
                    try:
                        previous_content = prev_snap.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        previous_content = None

            if deleted or new_content is None:
                committed_text = ""
                content_bytes = b""
                content_hash = ""
                line_count = 0
            else:
                committed_text = str(new_content)
                content_bytes = committed_text.encode("utf-8")
                content_hash = sha256_bytes(content_bytes)
                line_count = len(committed_text.splitlines())

            rev_seq = int(self._rev_index.get("last_revision_seq") or 0) + 1
            short_hash = content_hash[:12] if content_hash else "deleted"
            rev_id = f"rev_{rev_seq:06d}_{short_hash}"

            snapshot_stored = False
            if not sensitive and not deleted and len(content_bytes) <= self.max_snapshot_bytes:
                atomic_write_text(self.snapshots_dir / f"{rev_id}.txt", committed_text)
                snapshot_stored = True

            has_diff = False
            diff_truncated = False
            lines_added = 0
            lines_removed = 0
            if not sensitive:
                old_for_diff = "" if previous_content is None else str(previous_content)
                new_for_diff = "" if deleted else committed_text
                diff_text, diff_truncated, lines_added, lines_removed = _compute_bounded_unified_diff(
                    norm_path,
                    old_for_diff,
                    new_for_diff,
                    from_label=prev_rev_id or "initial",
                    to_label=rev_id,
                    max_chars=self.max_diff_chars,
                )
                if diff_text:
                    atomic_write_text(self.diffs_dir / f"{rev_id}.diff", diff_text)
                    has_diff = True

            rec = FileRevisionRecord(
                file_revision_id=rev_id,
                revision_seq=rev_seq,
                path=norm_path,
                operation=op,
                content_hash=content_hash,
                previous_revision_id=prev_rev_id,
                previous_content_hash=prev_hash,
                size_bytes=len(content_bytes),
                line_count=line_count,
                phase_id=int(phase_id) if phase_id is not None else None,
                run_id=self.run_id,
                actor_id=str(actor_id or "executor:local"),
                source=str(source or op),
                deleted=bool(deleted),
                snapshot_stored=snapshot_stored,
                has_diff=has_diff,
                diff_truncated=diff_truncated,
                lines_added=lines_added,
                lines_removed=lines_removed,
            )

            self._rev_index["last_revision_seq"] = rev_seq
            self._rev_index["revisions"][rev_id] = rec.to_dict()
            self._rev_index["by_path"].setdefault(norm_path, []).append(rev_id)
            self._save_revisions_index()

            if emit_event:
                if deleted or op in ("delete", "mcp_delete"):
                    evt_type = "file.delete.committed"
                    verb = "Deleted"
                elif op in ("patch", "multi_patch", "mcp_patch"):
                    evt_type = "file.patch.committed"
                    verb = "Patched"
                else:
                    evt_type = "file.write.committed"
                    verb = "Committed"

                self.append_event(
                    evt_type,
                    f"{verb} '{norm_path}' ({rev_id}, +{lines_added}/-{lines_removed} lines)",
                    phase_id=phase_id,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    evidence_refs=[f"file:{norm_path}", f"revision:{rev_id}"],
                    file_revision_ids=[rev_id],
                    correlation_id=correlation_id,
                    visibility_class=VISIBILITY_INTERNAL_ONLY if sensitive else VISIBILITY_OBSERVER_SAFE,
                    metadata={
                        "path": norm_path,
                        "operation": op,
                        "file_revision_id": rev_id,
                        "content_hash": content_hash,
                        "previous_revision_id": prev_rev_id,
                        "size_bytes": len(content_bytes),
                        "line_count": line_count,
                        "lines_added": lines_added,
                        "lines_removed": lines_removed,
                        "deleted": bool(deleted),
                        "source": source or op,
                    },
                    idempotency_key=clean_idem or None,
                )
        return rec

    def get_latest_revision_for_path(self, rel_path: str) -> Optional[FileRevisionRecord]:
        norm = _normalize_rel_posix(rel_path)
        with self._lock:
            self._rev_index = self._load_revisions_index()
            ids = self._rev_index["by_path"].get(norm) or []
            if not ids:
                return None
            raw = self._rev_index["revisions"].get(ids[-1])
            return FileRevisionRecord.from_dict(raw) if isinstance(raw, dict) else None

    def list_file_revisions(
        self,
        *,
        rel_path: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        cap = max(1, min(int(limit or 50), 500))
        with self._lock:
            self._rev_index = self._load_revisions_index()
            if rel_path:
                norm = _normalize_rel_posix(rel_path)
                ids = list(self._rev_index["by_path"].get(norm) or [])
                items = [
                    self._rev_index["revisions"][rid]
                    for rid in ids
                    if rid in self._rev_index["revisions"]
                ]
            else:
                items = list(self._rev_index["revisions"].values())
            items.sort(key=lambda r: int(r.get("revision_seq") or 0), reverse=True)
            return items[:cap]

    def find_resumable_run_id(
        self,
        *,
        plan_id: Optional[str] = None,
        phase_id: Optional[int] = None,
    ) -> Optional[str]:
        """
        Resolve the logical `run_id` that owns the active phase's committed revisions
        (or matching `plan_id` session) so `Recover / Resume` preserves Review Room
        and Observer Runner continuity instead of orphaning prior phase commits.
        """
        target_plan = str(plan_id or "").strip()
        with self._lock:
            self._rev_index = self._load_revisions_index()
            revs = list(self._rev_index.get("revisions", {}).values())
            revs.sort(key=lambda r: int(r.get("revision_seq") or 0), reverse=True)
            if phase_id is not None:
                for rec in revs:
                    if not isinstance(rec, dict):
                        continue
                    if (
                        int(rec.get("phase_id") or -1) == int(phase_id)
                        and not rec.get("deleted")
                        and str(rec.get("run_id") or "").strip()
                    ):
                        return str(rec["run_id"]).strip()
            # Fallback: inspect activity.jsonl for the latest matching plan_id run
            if self.activity_path.is_file():
                matched_plan_run: Optional[str] = None
                latest_any_run: Optional[str] = None
                try:
                    with self.activity_path.open("r", encoding="utf-8", errors="replace") as fh:
                        for raw_line in fh:
                            text = raw_line.strip()
                            if not text:
                                continue
                            try:
                                evt = json.loads(text)
                            except Exception:
                                continue
                            if not isinstance(evt, dict):
                                continue
                            rid = str(evt.get("run_id") or "").strip()
                            if not rid:
                                continue
                            latest_any_run = rid
                            if target_plan:
                                meta = evt.get("metadata")
                                if (
                                    isinstance(meta, dict)
                                    and str(meta.get("plan_id") or "").strip() == target_plan
                                ):
                                    matched_plan_run = rid
                except OSError:
                    pass
                if matched_plan_run:
                    return matched_plan_run
                if latest_any_run:
                    return latest_any_run
            for rec in revs:
                if isinstance(rec, dict) and str(rec.get("run_id") or "").strip():
                    return str(rec["run_id"]).strip()
        return None

    def get_file_revision(
        self,
        file_revision_id: str,
        *,
        start_line: Optional[int] = None,
        end_line: Optional[int] = None,
        max_chars: int = 24_000,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve a committed file revision's metadata and bounded line-numbered content."""
        rid = str(file_revision_id or "").strip()
        if not rid:
            return None
        with self._lock:
            self._rev_index = self._load_revisions_index()
            raw = self._rev_index["revisions"].get(rid)
            if not isinstance(raw, dict):
                return None
            rec = FileRevisionRecord.from_dict(raw)

        if is_sensitive_file_name(PurePosixPath(rec.path).name):
            return {
                "ok": False,
                "error": f"Revision '{rid}' references a sensitive file and cannot be exposed.",
                "revision": rec.to_dict(),
            }

        snap_path = self.snapshots_dir / f"{rec.file_revision_id}.txt"
        if rec.deleted:
            return {
                "ok": True,
                "revision": rec.to_dict(),
                "content": "",
                "total_lines": 0,
                "truncated": False,
            }
        if not snap_path.is_file():
            return {
                "ok": True,
                "revision": rec.to_dict(),
                "content": None,
                "snapshot_available": False,
                "truncated": False,
            }

        text = snap_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines(keepends=True)
        total_lines = len(lines)
        s_idx = max(1, int(start_line or 1)) - 1
        e_idx = min(total_lines, int(end_line)) if end_line is not None else total_lines

        numbered: List[str] = []
        used = 0
        truncated = False
        cap = max(256, int(max_chars or 24_000))
        for line_no, raw_ln in enumerate(lines[s_idx:e_idx], start=s_idx + 1):
            formatted = f"{line_no} | {raw_ln}"
            if used + len(formatted) > cap:
                truncated = True
                break
            numbered.append(formatted)
            used += len(formatted)

        return {
            "ok": True,
            "revision": rec.to_dict(),
            "snapshot_available": True,
            "start_line": s_idx + 1,
            "end_line": min(e_idx, s_idx + len(numbered)),
            "total_lines": total_lines,
            "truncated": truncated,
            "content": "".join(numbered),
        }

    def get_file_diff(
        self,
        *,
        path: Optional[str] = None,
        from_revision_id: Optional[str] = None,
        to_revision_id: Optional[str] = None,
        max_chars: int = DEFAULT_MAX_DIFF_CHARS,
    ) -> Optional[FileDiffRecord]:
        """
        Return a bounded unified diff for:
        - `to_revision_id` against its immediate parent (or `from_revision_id` if given), OR
        - the latest committed revision of `path`.
        """
        with self._lock:
            self._rev_index = self._load_revisions_index()
            revs = self._rev_index["revisions"]

            target_raw: Optional[Dict[str, Any]] = None
            if to_revision_id:
                target_raw = revs.get(str(to_revision_id).strip())
            elif path:
                norm = _normalize_rel_posix(path)
                ids = self._rev_index["by_path"].get(norm) or []
                if ids:
                    target_raw = revs.get(ids[-1])
            if not isinstance(target_raw, dict):
                return None

            to_rec = FileRevisionRecord.from_dict(target_raw)
            if is_sensitive_file_name(PurePosixPath(to_rec.path).name):
                return None

            from_id = str(from_revision_id).strip() if from_revision_id else to_rec.previous_revision_id
            from_raw = revs.get(from_id) if from_id else None
            from_rec = FileRevisionRecord.from_dict(from_raw) if isinstance(from_raw, dict) else None

        cap = max(512, int(max_chars or self.max_diff_chars))

        # Fast path: precomputed diff for immediate parent
        if (
            from_revision_id is None
            and to_rec.has_diff
            and (self.diffs_dir / f"{to_rec.file_revision_id}.diff").is_file()
        ):
            stored = (self.diffs_dir / f"{to_rec.file_revision_id}.diff").read_text(encoding="utf-8", errors="replace")
            truncated = to_rec.diff_truncated
            if len(stored) > cap:
                stored = stored[:cap] + f"\n...[DIFF TRUNCATED AT {cap} CHARS]...\n"
                truncated = True
            return FileDiffRecord(
                path=to_rec.path,
                from_revision_id=to_rec.previous_revision_id,
                to_revision_id=to_rec.file_revision_id,
                from_hash=to_rec.previous_content_hash,
                to_hash=to_rec.content_hash,
                unified_diff=stored,
                truncated=truncated,
                lines_added=to_rec.lines_added,
                lines_removed=to_rec.lines_removed,
                max_diff_chars=cap,
            )

        # Dynamic diff between arbitrary two revisions
        old_text = ""
        if from_rec is not None and not from_rec.deleted:
            old_snap = self.snapshots_dir / f"{from_rec.file_revision_id}.txt"
            if old_snap.is_file():
                old_text = old_snap.read_text(encoding="utf-8", errors="replace")

        new_text = ""
        if not to_rec.deleted:
            new_snap = self.snapshots_dir / f"{to_rec.file_revision_id}.txt"
            if new_snap.is_file():
                new_text = new_snap.read_text(encoding="utf-8", errors="replace")

        diff_text, truncated, added, removed = _compute_bounded_unified_diff(
            to_rec.path,
            old_text,
            new_text,
            from_label=from_rec.file_revision_id if from_rec else "initial",
            to_label=to_rec.file_revision_id,
            max_chars=cap,
        )
        return FileDiffRecord(
            path=to_rec.path,
            from_revision_id=from_rec.file_revision_id if from_rec else None,
            to_revision_id=to_rec.file_revision_id,
            from_hash=from_rec.content_hash if from_rec else None,
            to_hash=to_rec.content_hash,
            unified_diff=diff_text,
            truncated=truncated,
            lines_added=added,
            lines_removed=removed,
            max_diff_chars=cap,
        )

    # ------------------------------------------------------------------
    # Provider-Neutral EventBus Subscriber Bridge
    # ------------------------------------------------------------------
    def attach_event_bus(
        self,
        event_bus: EventBus,
        *,
        get_active_phase_id: Optional[Callable[[], Optional[int]]] = None,
        executor_actor_id: str = "executor:local",
    ) -> Callable[[OrchestratorEvent], None]:
        """
        Subscribe to LAPO's `EventBus` and persist normalized, provider-neutral
        events into this journal. Never records `THINKING_DELTA` or `CONTENT_DELTA`.
        """

        def _safe_phase_id(data: Dict[str, Any]) -> Optional[int]:
            for key in ("phase_id", "active_phase_id", "target_phase_id"):
                val = data.get(key)
                if val is not None:
                    try:
                        return int(val)
                    except (TypeError, ValueError):
                        pass
            if get_active_phase_id is not None:
                try:
                    return get_active_phase_id()
                except Exception:
                    return None
            return None

        def _on_event(evt: OrchestratorEvent) -> None:
            etype = evt.type
            # Strictly never persist raw streaming reasoning or token deltas
            if etype in (
                EventType.THINKING_DELTA,
                EventType.CONTENT_DELTA,
                EventType.CONTEXT_UPDATE,
                EventType.LOG,
                EventType.STATUS,
            ):
                return

            data = evt.data if isinstance(evt.data, dict) else {}
            if data.get("_journaled"):
                return

            phase_id = _safe_phase_id(data)
            actor_id = str(data.get("actor_id") or executor_actor_id)
            actor_role = str(data.get("actor_role") or "executor")
            file_rev_ids: List[str] = []
            if data.get("file_revision_id"):
                file_rev_ids.append(str(data["file_revision_id"]))

            mapped: Optional[Tuple[str, str, str]] = None  # (event_type, actor_id, actor_role)
            if etype == EventType.PROJECT_STARTED:
                mapped = ("project.started", "system:lapo", "system")
            elif etype == EventType.PHASE_CHANGED:
                mapped = ("phase.started", "system:lapo", "system")
            elif etype == EventType.TOOL_CALL:
                mapped = ("tool.call.started", actor_id, actor_role)
            elif etype == EventType.TOOL_RESULT:
                mapped = ("tool.call.completed", actor_id, actor_role)
            elif etype == EventType.FILE_COMMITTED:
                op = str(data.get("operation") or "write").lower()
                if op in ("delete", "mcp_delete"):
                    norm_ev = "file.delete.committed"
                elif op in ("patch", "multi_patch", "mcp_patch"):
                    norm_ev = "file.patch.committed"
                else:
                    norm_ev = "file.write.committed"
                mapped = (norm_ev, actor_id, actor_role)
            elif etype == EventType.TERMINAL_EXECUTED:
                mapped = ("terminal.command.completed", actor_id, actor_role)
            elif etype == EventType.VERIFICATION_STARTED:
                mapped = ("verification.started", "system:lapo", "system")
            elif etype == EventType.VERIFICATION_RESULT:
                mapped = ("verification.completed", "system:lapo", "system")
            elif etype == EventType.LIVE_REQUEST_RECEIVED:
                mapped = ("live_request.created", str(data.get("actor_id") or "user"), str(data.get("actor_role") or "user"))
            elif etype == EventType.LIVE_REQUEST_DELIVERED:
                mapped = ("live_request.delivered", "system:lapo", "system")
            elif etype == EventType.LIVE_REQUEST_RESOLVED:
                mapped = ("live_request.resolved", actor_id, actor_role)
            elif etype == EventType.PHASE_COMPLETION_PROPOSED:
                mapped = ("phase.completion.proposed", actor_id, actor_role)
            elif etype == EventType.PHASE_COMPLETED:
                mapped = ("phase.completed", "system:lapo", "system")
            elif etype == EventType.PHASE_BLOCKED:
                mapped = ("phase.blocked", "system:lapo", "system")
            elif etype == EventType.BACKUP_CREATED:
                mapped = ("snapshot.created", "system:lapo", "system")
            elif etype == EventType.EXECUTOR_INTERRUPTED:
                mapped = ("executor.interrupted", "system:lapo", "system")
            elif etype == EventType.LOCK_UPDATED:
                mapped = ("lock.updated", "system:lapo", "system")
            elif etype == EventType.SESSION_COMPLETED:
                mapped = ("session.completed", "system:lapo", "system")
            elif etype == EventType.ERROR:
                mapped = ("error.recorded", "system:lapo", "system")

            if mapped is None:
                return

            norm_type, eff_actor, eff_role = mapped
            summary = evt.message or norm_type
            evidence_refs: List[str] = []
            if data.get("path"):
                evidence_refs.append(f"file:{_normalize_rel_posix(str(data['path']))}")
            if data.get("file_revision_id"):
                evidence_refs.append(f"revision:{data['file_revision_id']}")
            if data.get("request_id"):
                evidence_refs.append(f"live_request:{data['request_id']}")
            if data.get("snapshot_id"):
                evidence_refs.append(f"snapshot:{data['snapshot_id']}")

            self.append_event(
                norm_type,
                summary,
                phase_id=phase_id,
                actor_id=eff_actor,
                actor_role=eff_role,
                evidence_refs=evidence_refs,
                file_revision_ids=file_rev_ids,
                metadata=data,
            )

        event_bus.subscribe(_on_event)
        return _on_event
