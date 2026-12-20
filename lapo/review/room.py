"""
Project/run-scoped append-only multi-agent Review Room.

Observer text is untrusted data. This module records it with authenticated server
identity, validates every evidence revision against ActivityJournal, and never
executes suggestions or writes project files.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from jsonschema import Draft202012Validator, ValidationError

from lapo.review.journal import ActivityJournal, scrub_text_for_journal
from lapo.review.policy import ObserverPolicy, ReviewPolicy

SEVERITIES = ("critical", "high", "medium", "low", "info")
CATEGORIES = (
    "architecture", "logic", "correctness", "security", "edge_cases",
    "phase_requirements", "test_quality", "implementation_quality",
    "dependencies", "performance", "tests", "missing_requirements",
    "usability", "other",
)
_REVISION_ID_RE = re.compile(r"^rev_[A-Za-z0-9_-]{1,120}$")
_FINDING_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{2,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REVIEW_FINDING_SCHEMA_VERSION = "1.0"
REVIEW_FINDING_JSON_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["title", "description", "event_seq", "category", "severity", "confidence", "evidence"],
    "properties": {
        "finding_id": {"type": "string", "minLength": 3, "maxLength": 128, "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:-]{2,127}$"},
        "observer_id": {"type": "string", "maxLength": 128},
        "actor_id": {"type": "string", "maxLength": 128},
        "project_id": {"type": "string", "maxLength": 256},
        "run_id": {"type": "string", "maxLength": 128},
        "phase_id": {"type": ["integer", "null"]},
        "event_seq": {"type": "integer", "minimum": 1},
        "category": {"type": "string", "enum": list(CATEGORIES)},
        "severity": {"type": "string", "enum": list(SEVERITIES)},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "title": {"type": "string", "minLength": 1, "maxLength": 240},
        "description": {"type": "string", "minLength": 1, "maxLength": 32000},
        "evidence": {
            "type": "array",
            "minItems": 1,
            "maxItems": 10,
            "items": {
                "type": "object",
                "required": ["content_hash", "line_start", "line_end"],
                "anyOf": [
                    {"required": ["revision_id"]},
                    {"required": ["file_revision_id"]}
                ],
                "properties": {
                    "file": {"type": "string", "maxLength": 1024},
                    "path": {"type": "string", "maxLength": 1024},
                    "revision_id": {"type": "string", "pattern": "^rev_[A-Za-z0-9_-]{1,120}$"},
                    "file_revision_id": {"type": "string", "pattern": "^rev_[A-Za-z0-9_-]{1,120}$"},
                    "content_hash": {"type": "string", "pattern": "^(?:sha256:)?[0-9a-fA-F]{64}$"},
                    "line_start": {"type": "integer", "minimum": 1},
                    "line_end": {"type": "integer", "minimum": 1},
                    "quoted_excerpt": {"type": "string", "maxLength": 1200},
                    "reason": {"type": "string", "maxLength": 1200}
                },
                "additionalProperties": False
            }
        },
        "expected_behavior": {"type": "string", "maxLength": 2000},
        "recommended_change": {"type": "string", "maxLength": 2000},
        "suggest_live_request": {"type": "boolean"},
        "related_finding_ids": {
            "type": "array",
            "maxItems": 20,
            "items": {"type": "string", "minLength": 3, "maxLength": 128}
        },
        "status": {"type": "string", "maxLength": 40}
    },
    "additionalProperties": False
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso() -> str:
    return _utc_now().isoformat()


def _clean_text(value: Any, *, limit: int) -> str:
    text = str(value or "").replace("\x00", "").strip()
    return scrub_text_for_journal(text, max_chars=max(1, limit))


def _digest_key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def resolve_review_room_dir(orchestrator_dir: str | Path) -> Path:
    """Canonical ReviewRoom storage directory shared by Orchestrator, Runner, Bridge, Gate, and MCP."""
    return Path(orchestrator_dir).expanduser().resolve() / "review_room"


def _normalize_observer_actor_list(values: Optional[Sequence[Any]]) -> List[str]:
    result: List[str] = []
    seen: set[str] = set()
    for raw in values or ():
        clean = str(raw or "").strip().lower()
        if not clean:
            continue
        actor = clean if ":" in clean else f"observer:{clean}"
        if actor not in seen:
            seen.add(actor)
            result.append(actor)
    return result


class ReviewRoom:
    """Append-only room store with independent-first visibility and evidence binding."""

    _locks_guard = threading.Lock()
    _locks: Dict[str, threading.RLock] = {}

    def __init__(
        self,
        storage_dir: str | Path,
        *,
        journal: ActivityJournal,
        policy: ReviewPolicy,
        project_id: str,
        run_id: str,
        phase_id: Optional[int],
        evidence_digest: Optional[str] = None,
        laya_tier: Optional[str] = None,
        selected_observers: Optional[Sequence[str]] = None,
        required_observers: Optional[Sequence[str]] = None,
        waived_observers: Optional[Sequence[str]] = None,
    ) -> None:
        self.storage_dir = Path(storage_dir).expanduser().resolve()
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.journal = journal
        self.policy = policy
        self.project_id = str(project_id)
        self.run_id = str(run_id or "uninitialized")
        self.phase_id = int(phase_id) if phase_id is not None else None
        self.room_id = _digest_key(
            f"{self.project_id}\n{self.run_id}\n{self.phase_id if self.phase_id is not None else 'none'}"
        )[:24]
        self.findings_path = self.storage_dir / "findings.jsonl"
        self.messages_path = self.storage_dir / "messages.jsonl"
        self.suggestions_path = self.storage_dir / "suggestions.jsonl"
        self.active_cycles_path = self.storage_dir / "active_cycles.json"
        lock_key = str(self.storage_dir).casefold()
        with self._locks_guard:
            self._lock = self._locks.setdefault(lock_key, threading.RLock())
        self.laya_tier: Optional[str] = None
        self.selected_observers: List[str] = []
        self.cycle_required_observers: List[str] = []
        self.waived_observers: List[str] = []
        explicit_digest = str(evidence_digest or "").strip()
        if explicit_digest:
            self.evidence_digest: Optional[str] = explicit_digest
            self.activate_cycle(
                explicit_digest,
                laya_tier=laya_tier,
                selected_observers=selected_observers,
                required_observers=required_observers,
                waived_observers=waived_observers,
            )
        else:
            rec = self._load_active_cycle_record()
            self.evidence_digest = rec.get("evidence_digest")
            raw_tier = laya_tier if laya_tier is not None else rec.get("laya_tier")
            self.laya_tier = str(raw_tier).strip().upper() if raw_tier else None
            self.selected_observers = _normalize_observer_actor_list(
                selected_observers if selected_observers is not None else rec.get("selected_observers")
            )
            self.cycle_required_observers = _normalize_observer_actor_list(
                required_observers if required_observers is not None else rec.get("required_observers")
            )
            self.waived_observers = _normalize_observer_actor_list(
                waived_observers if waived_observers is not None else rec.get("waived_observers")
            )

    def _load_active_cycle_record(self) -> Dict[str, Any]:
        with self._lock:
            if not self.active_cycles_path.is_file():
                return {}
            try:
                raw = json.loads(self.active_cycles_path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError, TypeError):
                return {}
            if not isinstance(raw, dict):
                return {}
            entry = raw.get(self.room_id)
            if isinstance(entry, dict):
                val = str(entry.get("evidence_digest") or "").strip()
                out = dict(entry)
                out["evidence_digest"] = val or None
                return out
            if isinstance(entry, str) and entry.strip():
                return {"evidence_digest": entry.strip()}
            return {}

    def _load_active_cycle_digest(self) -> Optional[str]:
        val = self._load_active_cycle_record().get("evidence_digest")
        return str(val).strip() if val else None

    def activate_cycle(
        self,
        evidence_digest: str,
        *,
        laya_tier: Optional[str] = None,
        selected_observers: Optional[Sequence[str]] = None,
        required_observers: Optional[Sequence[str]] = None,
        waived_observers: Optional[Sequence[str]] = None,
    ) -> str:
        """Persist and bind the active evidence_digest and Laya cohort for this room so Runner, MCP, Bridge, GUI, and Gate stay aligned."""
        clean = str(evidence_digest or "").strip()
        if not clean:
            raise ValueError("evidence_digest must not be empty.")
        with self._lock:
            self.evidence_digest = clean
            self.laya_tier = str(laya_tier).strip().upper() if laya_tier else None
            self.selected_observers = _normalize_observer_actor_list(selected_observers)
            self.cycle_required_observers = _normalize_observer_actor_list(required_observers)
            self.waived_observers = _normalize_observer_actor_list(waived_observers)
            data: Dict[str, Any] = {}
            if self.active_cycles_path.is_file():
                try:
                    loaded = json.loads(self.active_cycles_path.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(loaded, dict):
                        data = dict(loaded)
                except (OSError, ValueError, TypeError):
                    data = {}
            entry: Dict[str, Any] = {
                "evidence_digest": clean,
                "project_id": self.project_id,
                "run_id": self.run_id,
                "phase_id": self.phase_id,
                "updated_utc": _utc_iso(),
            }
            if self.laya_tier:
                entry["laya_tier"] = self.laya_tier
            if self.selected_observers:
                entry["selected_observers"] = list(self.selected_observers)
            if self.cycle_required_observers:
                entry["required_observers"] = list(self.cycle_required_observers)
            if self.waived_observers:
                entry["waived_observers"] = list(self.waived_observers)
            data[self.room_id] = entry
            if len(data) > 256:
                for old_key in list(data)[:-256]:
                    data.pop(old_key, None)
            tmp_path = self.active_cycles_path.with_suffix(".json.tmp")
            self.active_cycles_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path.write_text(
                json.dumps(data, ensure_ascii=False, indent=2),
                encoding="utf-8",
                newline="\n",
            )
            os.replace(tmp_path, self.active_cycles_path)
        return clean

    def _effective_required_observers(self) -> Tuple[List[str], List[str], List[str], List[str]]:
        """
        Resolve `(effective_required, global_required, selected_observers, not_selected_for_phase)`.
        Honors persisted Laya-tier routing & quorum waivers while remaining backward-compatible
        with rooms that do not use tier routing.
        """
        global_required = list(self.policy.required_independent_observers)
        policy_set = set(global_required)
        selected = list(self.selected_observers)
        if self.cycle_required_observers:
            effective = list(self.cycle_required_observers)
        elif selected:
            sel_set = set(selected)
            effective = [actor for actor in global_required if actor in sel_set]
            if not effective and self.policy.independent_first:
                effective = list(selected)
        else:
            effective = list(global_required)
        if policy_set and set(effective) > policy_set:
            effective = [actor for actor in effective if actor in policy_set]
        effective_set = set(effective)
        selected_set = set(selected) if selected else effective_set
        not_selected = [
            actor
            for actor in global_required
            if actor not in effective_set and actor not in selected_set
        ]
        return effective, global_required, selected, not_selected

    def _read_jsonl(self, path: Path) -> List[Dict[str, Any]]:
        records: List[Dict[str, Any]] = []
        if not path.is_file():
            return records
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    raw = line.strip()
                    if not raw:
                        continue
                    try:
                        item = json.loads(raw)
                    except (ValueError, TypeError):
                        continue
                    if isinstance(item, dict) and item.get("room_id") == self.room_id:
                        records.append(item)
        except OSError:
            return []
        return records

    def _append(self, path: Path, record: Mapping[str, Any]) -> Dict[str, Any]:
        item = dict(record)
        item.setdefault("record_id", f"rr_{uuid.uuid4().hex}")
        item.setdefault("timestamp_utc", _utc_iso())
        item["room_id"] = self.room_id
        item["project_id"] = self.project_id
        item["run_id"] = self.run_id
        item["phase_id"] = self.phase_id
        if self.evidence_digest:
            item["evidence_digest"] = self.evidence_digest
        line = json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8", newline="") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
        return item

    def _current_stage(self, findings: Sequence[Mapping[str, Any]]) -> Tuple[str, List[str]]:
        active_digest = self.evidence_digest
        completed = {
            str(item.get("actor_id"))
            for item in findings
            if (
                item.get("kind") == "review_complete"
                or (item.get("kind") == "finding" and item.get("review_complete"))
            )
            and (active_digest is None or str(item.get("evidence_digest") or "") == active_digest)
        }
        required, _, _, _ = self._effective_required_observers()
        opened = (not self.policy.independent_first) or all(actor in completed for actor in required)
        return ("cross_review" if opened else "independent_review", sorted(completed))

    def _review_event_exists(self, event_type: str, event_key: str) -> bool:
        """Check the durable journal before appending, so idempotent retries do not duplicate events."""
        cursor = 0
        while True:
            page = self.journal.read_events(
                after_seq=cursor,
                limit=500,
                event_types=(event_type,),
                observer_safe_only=False,
            )
            for event in page.get("events") or []:
                metadata = event.get("metadata") if isinstance(event.get("metadata"), Mapping) else {}
                if metadata.get("review_event_key") == event_key:
                    return True
            next_cursor = int(page.get("next_cursor") or cursor)
            if not page.get("has_more") or next_cursor <= cursor:
                return False
            cursor = next_cursor

    def _ensure_review_event(
        self,
        event_type: str,
        record: Mapping[str, Any],
        *,
        summary: str,
        metadata: Optional[Mapping[str, Any]] = None,
        actor_id: Optional[str] = None,
        actor_role: Optional[str] = None,
    ) -> None:
        """Append a redacted observer-safe audit event once per immutable Review Room record."""
        record_id = str(record.get("record_id") or "").strip()
        if not record_id:
            raise ValueError("A persisted Review Room record requires a record_id before journaling.")
        event_key = f"{self.room_id}:{event_type}:{record_id}"
        if self._review_event_exists(event_type, event_key):
            return
        event_metadata: Dict[str, Any] = {
            "review_event_key": event_key,
            "room_id": self.room_id,
            "review_record_id": record_id,
            "review_kind": str(record.get("kind") or ""),
            "review_stage": str(record.get("review_stage") or ""),
        }
        if metadata:
            event_metadata.update(dict(metadata))
        self.journal.append_event(
            event_type,
            summary,
            phase_id=self.phase_id,
            actor_id=str(actor_id if actor_id is not None else (record.get("actor_id") or "system:lapo")),
            actor_role=str(actor_role if actor_role is not None else (record.get("actor_role") or "system")),
            correlation_id=f"review-room:{self.room_id}",
            metadata=event_metadata,
            run_id=self.run_id,
        )

    def _ensure_review_record_events(self, record: Mapping[str, Any]) -> None:
        """Backfill the audit events for a committed finding or independent-pass record."""
        kind = str(record.get("kind") or "")
        if kind == "finding":
            evidence = record.get("evidence") if isinstance(record.get("evidence"), list) else []
            self._ensure_review_event(
                "review.finding.submitted",
                record,
                summary="An observer submitted an evidence-bound review finding.",
                metadata={
                    "finding_id": str(record.get("finding_id") or ""),
                    "status": str(record.get("status") or "validated"),
                    "review_complete": bool(record.get("review_complete")),
                    "evidence_revision_count": len(evidence),
                },
            )
            if bool(record.get("review_complete")) and str(record.get("status")) != "stale":
                self._ensure_review_event(
                    "review.independent_pass.completed",
                    record,
                    summary="An observer completed its independent review.",
                    metadata={"review_outcome": "findings_submitted"},
                )
        elif kind == "review_complete":
            if str(record.get("review_outcome") or "") == "no_findings":
                self._ensure_review_event(
                    "review.no_findings.declared",
                    record,
                    summary="An observer completed its independent review with no findings.",
                    metadata={"review_outcome": "no_findings"},
                )
            self._ensure_review_event(
                "review.independent_pass.completed",
                record,
                summary="An observer completed its independent review.",
                metadata={"review_outcome": str(record.get("review_outcome") or "completed")},
            )

    def _stage_transition_record(
        self,
        findings: Sequence[Mapping[str, Any]],
    ) -> Optional[Mapping[str, Any]]:
        """Return the immutable completion record that first opened cross-review for this evidence cycle."""
        if not self.policy.independent_first:
            return None
        required = set(self.policy.required_independent_observers)
        if not required:
            return None
        completed: set[str] = set()
        active_digest = self.evidence_digest
        for item in findings:
            is_complete = (
                item.get("kind") == "review_complete"
                or (item.get("kind") == "finding" and bool(item.get("review_complete")))
            )
            if not is_complete:
                continue
            if active_digest is not None and str(item.get("evidence_digest") or "") != active_digest:
                continue
            completed.add(str(item.get("actor_id") or ""))
            if required.issubset(completed):
                return item
        return None

    def _ensure_stage_transition_event(self, findings: Sequence[Mapping[str, Any]]) -> None:
        transition = self._stage_transition_record(findings)
        if transition is None:
            return
        _, completed = self._current_stage(findings)
        self._ensure_review_event(
            "review.stage.changed",
            transition,
            summary="The Review Room opened cross-review after all required independent passes completed.",
            actor_id="system:lapo",
            actor_role="system",
            metadata={
                "from_stage": "independent_review",
                "to_stage": "cross_review",
                "triggered_by_actor_id": str(transition.get("actor_id") or ""),
                "required_independent_observers": list(self.policy.required_independent_observers),
                "completed_independent_observers": completed,
            },
        )

    def _journal_after_review_record(
        self,
        record: Mapping[str, Any],
        findings: Sequence[Mapping[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        """Journal a committed room record; return a retryable status if the journal is unavailable."""
        try:
            self._ensure_review_record_events(record)
            self._ensure_stage_transition_event(findings)
        except Exception:
            # The JSONL record is already durable. A retry with the same idempotency
            # key repairs the missing journal event without creating another room record.
            return {
                "ok": False,
                "status": "journal_pending",
                "error": (
                    "The Review Room record was persisted, but its Activity Journal event is pending. "
                    "Retry the same idempotency_key; the operation is idempotent."
                ),
            }
        return None

    def _find_by_id(self, finding_id: str, records: Sequence[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
        for item in records:
            if item.get("kind") == "finding" and item.get("finding_id") == finding_id:
                return dict(item)
        return None

    def _validate_event_seq(self, event_seq: Any) -> int:
        try:
            seq = int(event_seq)
        except (TypeError, ValueError):
            raise ValueError("event_seq must reference an existing observer-visible activity event.")
        if seq <= 0 or seq > self.journal.last_event_seq:
            raise ValueError("event_seq is outside the known activity journal range.")
        page = self.journal.read_events(after_seq=seq - 1, limit=1, observer_safe_only=True)
        events = page.get("events") or []
        if not events or int(events[0].get("event_seq") or 0) != seq:
            raise ValueError("event_seq does not identify an observer-visible activity event.")
        event = events[0]
        if self.run_id and event.get("run_id") != self.run_id:
            raise ValueError("event_seq belongs to a different project run.")
        if self.phase_id is not None and event.get("phase_id") != self.phase_id:
            raise ValueError("event_seq belongs to a different phase.")
        return seq

    def _validate_evidence(
        self,
        evidence: Any,
        *,
        actor_id: str,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        if not isinstance(evidence, list) or not evidence or len(evidence) > 10:
            raise ValueError("A finding must include between 1 and 10 evidence references.")
        normalized: List[Dict[str, Any]] = []
        stale = False
        for index, raw in enumerate(evidence):
            if not isinstance(raw, Mapping):
                raise ValueError(f"Evidence item {index} must be an object.")
            revision_id = str(raw.get("revision_id") or raw.get("file_revision_id") or "").strip()
            if not _REVISION_ID_RE.fullmatch(revision_id):
                raise ValueError(f"Evidence item {index} has an invalid revision_id.")
            revision_result = self.journal.get_file_revision(revision_id, max_chars=256)
            if not revision_result or not revision_result.get("ok"):
                raise ValueError(f"Evidence revision {revision_id!r} is unavailable or not observer-safe.")
            revision = revision_result.get("revision") or {}
            if revision.get("deleted") or revision_result.get("snapshot_available") is False or revision_result.get("content") is None:
                raise ValueError(f"Evidence revision {revision_id!r} has no readable committed source snapshot.")
            if self.run_id != "uninitialized" and str(revision.get("run_id") or "") != self.run_id:
                raise ValueError(f"Evidence revision {revision_id!r} belongs to a different project run.")
            if self.phase_id is not None and revision.get("phase_id") != self.phase_id:
                raise ValueError(f"Evidence revision {revision_id!r} belongs to a different phase.")
            path = str(revision.get("path") or "")
            if not self.policy.is_path_allowed(actor_id, path):
                raise PermissionError(f"Observer policy does not permit reading evidence path {path!r}.")
            supplied_file = str(raw.get("file") or raw.get("path") or path).replace("\\", "/")
            supplied_path = str(raw.get("path") or path).replace("\\", "/")
            if supplied_file != path or supplied_path != path:
                raise ValueError(f"Evidence path does not match revision {revision_id!r}.")
            if raw.get("revision_id") and raw.get("file_revision_id") and str(raw["revision_id"]) != str(raw["file_revision_id"]):
                raise ValueError(f"Evidence revision ID fields conflict for {path!r}.")
            supplied_hash = str(raw.get("content_hash") or "").strip().lower()
            if supplied_hash.startswith("sha256:"):
                supplied_hash = supplied_hash[7:]
            actual_hash = str(revision.get("content_hash") or "").lower()
            if not _SHA256_RE.fullmatch(supplied_hash) or supplied_hash != actual_hash:
                raise ValueError(f"Evidence content_hash does not match revision {revision_id!r}.")
            snapshot_path = self.journal.snapshots_dir / f"{revision_id}.txt"
            if not snapshot_path.is_file():
                raise ValueError(f"Evidence snapshot for revision {revision_id!r} is missing.")
            if hashlib.sha256(snapshot_path.read_bytes()).hexdigest() != actual_hash:
                raise ValueError(f"Evidence snapshot integrity check failed for revision {revision_id!r}.")
            try:
                line_start = int(raw.get("line_start", 1))
                line_end = int(raw.get("line_end", line_start))
            except (TypeError, ValueError):
                raise ValueError(f"Evidence item {index} has an invalid line range.")
            total_lines = int(revision.get("line_count") or 0)
            if line_start < 1 or line_end < line_start or (total_lines and line_end > total_lines):
                raise ValueError(f"Evidence item {index} line range is outside the committed revision.")
            quoted_excerpt = str(raw.get("quoted_excerpt") or "").strip()
            if quoted_excerpt:
                source_slice = self.journal.get_file_revision(
                    revision_id,
                    start_line=line_start,
                    end_line=line_end,
                    max_chars=12000,
                )
                if not source_slice or not source_slice.get("ok"):
                    raise ValueError(f"Evidence source range for {revision_id!r} is unavailable.")
                source_text = "\n".join(
                    re.sub(r"^\d+ \| ?", "", line)
                    for line in str(source_slice.get("content") or "").splitlines()
                )
                if quoted_excerpt not in source_text:
                    raise ValueError(f"quoted_excerpt does not match the cited source range for {revision_id!r}.")
            latest = self.journal.get_latest_revision_for_path(path)
            is_stale = (
                latest is None
                or latest.file_revision_id != revision_id
                or latest.content_hash != actual_hash
            )
            stale = stale or is_stale
            normalized.append({
                "file": path,
                "revision_id": revision_id,
                "content_hash": actual_hash,
                "line_start": line_start,
                "line_end": line_end,
                "quoted_excerpt": _clean_text(raw.get("quoted_excerpt"), limit=1200),
                "stale": is_stale,
            })
        return normalized, stale

    def submit_review(
        self,
        principal: Any,
        profile: ObserverPolicy,
        *,
        finding: Optional[Mapping[str, Any]],
        no_findings: bool,
        review_complete: bool,
        idempotency_key: str,
    ) -> Dict[str, Any]:
        actor_id = str(principal.actor_id)
        key = str(idempotency_key or "").strip()
        if not key or len(key) > 160:
            return {"ok": False, "status": "invalid_request", "error": "A non-empty idempotency_key (max 160 chars) is required."}
        key_hash = _digest_key(actor_id + "\n" + key)
        with self._lock:
            existing = self._read_jsonl(self.findings_path)
            for item in existing:
                if item.get("actor_id") == actor_id and item.get("idempotency_hash") == key_hash:
                    journal_error = self._journal_after_review_record(item, existing)
                    if journal_error:
                        return journal_error
                    return {"ok": True, "status": "duplicate", "record": item, "idempotent_replay": True}
            stage, completed_actors = self._current_stage(existing)
            if no_findings or (review_complete and finding is None):
                if finding is not None:
                    return {"ok": False, "status": "invalid_request", "error": "Use either a finding or a no-findings completion record, not both."}
                if no_findings and not review_complete:
                    return {"ok": False, "status": "invalid_request", "error": "no_findings=true requires review_complete=true."}
                if actor_id in completed_actors:
                    return {
                        "ok": False,
                        "status": "already_completed",
                        "error": "This observer has already completed its independent review for the current room.",
                    }
                own_finding_count = sum(
                    1 for item in existing
                    if item.get("kind") == "finding" and item.get("actor_id") == actor_id
                )
                outcome = "no_findings" if own_finding_count == 0 else "findings_submitted"
                complete = self._append(self.findings_path, {
                    "kind": "review_complete",
                    "actor_id": actor_id,
                    "actor_role": str(principal.role),
                    "idempotency_hash": key_hash,
                    "status": "review_completed",
                    "review_outcome": outcome,
                    "review_stage": "independent_review" if stage == "independent_review" else "cross_review",
                    "trust_boundary": "authenticated_observer_metadata",
                })
                records_after = list(existing) + [complete]
                new_stage, _ = self._current_stage(records_after)
                journal_error = self._journal_after_review_record(complete, records_after)
                if journal_error:
                    return journal_error
                return {
                    "ok": True,
                    "status": "accepted",
                    "record": complete,
                    "review_stage": new_stage,
                }
            if not isinstance(finding, Mapping):
                return {"ok": False, "status": "invalid_request", "error": "finding must be a JSON object or no_findings=true."}
            current_count = sum(
                1 for item in existing
                if item.get("kind") == "finding" and item.get("actor_id") == actor_id
            )
            if current_count >= profile.max_findings_per_phase:
                return {"ok": False, "status": "quota_exceeded", "error": "Per-observer finding quota for this phase has been reached."}
            raw = dict(finding)
            try:
                Draft202012Validator(REVIEW_FINDING_JSON_SCHEMA).validate(raw)
            except ValidationError as err:
                field_path = ".".join(str(part) for part in err.absolute_path) or "finding"
                return {
                    "ok": False,
                    "status": "invalid_finding",
                    "error": f"ReviewFinding schema validation failed at {field_path}: {err.message}",
                    "schema_version": REVIEW_FINDING_SCHEMA_VERSION,
                }
            for field_name, expected in (
                ("observer_id", actor_id),
                ("actor_id", actor_id),
                ("project_id", self.project_id),
                ("run_id", self.run_id),
                ("phase_id", self.phase_id),
            ):
                if field_name in raw and raw[field_name] not in (None, "", expected):
                    return {"ok": False, "status": "identity_mismatch", "error": f"Client-supplied {field_name} does not match server-authenticated scope."}
            title = _clean_text(raw.get("title"), limit=240)
            description = _clean_text(raw.get("description"), limit=profile.max_finding_chars)
            category = str(raw.get("category") or "other").strip().lower()
            severity = str(raw.get("severity") or "medium").strip().lower()
            try:
                confidence = float(raw.get("confidence", 0.5))
            except (TypeError, ValueError):
                confidence = -1.0
            if not title or not description:
                return {"ok": False, "status": "invalid_finding", "error": "title and description are required."}
            if len(description) > profile.max_finding_chars:
                return {"ok": False, "status": "invalid_finding", "error": "description exceeds the configured per-observer finding-size limit."}
            if category not in CATEGORIES or severity not in SEVERITIES or not (0.0 <= confidence <= 1.0):
                return {"ok": False, "status": "invalid_finding", "error": "category, severity, or confidence is outside the supported contract."}
            try:
                event_seq = self._validate_event_seq(raw.get("event_seq"))
                evidence, stale = self._validate_evidence(raw.get("evidence"), actor_id=actor_id)
            except (ValueError, PermissionError) as err:
                return {"ok": False, "status": "evidence_rejected", "error": str(err)}
            finding_id = str(raw.get("finding_id") or f"finding_{uuid.uuid4().hex[:16]}").strip()
            if not _FINDING_ID_RE.fullmatch(finding_id):
                return {"ok": False, "status": "invalid_finding", "error": "finding_id contains unsupported characters or has an invalid length."}
            if any(item.get("finding_id") == finding_id for item in existing):
                return {"ok": False, "status": "finding_id_conflict", "error": "finding_id already exists and records are immutable."}
            related = raw.get("related_finding_ids") or []
            if not isinstance(related, list) or len(related) > 20:
                return {"ok": False, "status": "invalid_finding", "error": "related_finding_ids must be a list of at most 20 IDs."}
            known_ids = {
                str(item.get("finding_id"))
                for item in existing
                if item.get("kind") == "finding"
                and (stage == "cross_review" or item.get("actor_id") == actor_id)
            }
            if any(str(item) not in known_ids for item in related):
                return {"ok": False, "status": "invalid_finding", "error": "related_finding_ids contains an unknown finding."}
            record = self._append(self.findings_path, {
                "kind": "finding",
                "schema_version": REVIEW_FINDING_SCHEMA_VERSION,
                "finding_id": finding_id,
                "observer_id": actor_id,
                "actor_id": actor_id,
                "actor_role": str(principal.role),
                "idempotency_hash": key_hash,
                "event_seq": event_seq,
                "category": category,
                "severity": severity,
                "confidence": confidence,
                "title": title,
                "description": description,
                "evidence": evidence,
                "expected_behavior": _clean_text(raw.get("expected_behavior"), limit=2000),
                "recommended_change": _clean_text(raw.get("recommended_change"), limit=2000),
                "suggest_live_request": bool(
                    raw.get("suggest_live_request", False)
                    and profile.can_suggest_live_requests
                    and principal.has_permission("suggest_live_request")
                ),
                "related_finding_ids": [str(item) for item in related],
                # A stale submission cannot complete the independent pass.
                "review_complete": bool(review_complete and not stale),
                "status": "stale" if stale else "validated",
                "review_stage": "independent_review" if stage == "independent_review" else "cross_review",
                "trust_boundary": "untrusted_observer_content; evidence_hash_validated_by_lapo",
            })
            records_after = list(existing) + [record]
            new_stage, _ = self._current_stage(records_after)
            journal_error = self._journal_after_review_record(record, records_after)
            if journal_error:
                return journal_error
            return {"ok": True, "status": record["status"], "record": record, "review_stage": new_stage}

    def post_message(
        self,
        principal: Any,
        profile: ObserverPolicy,
        *,
        message: str,
        finding_id: Optional[str],
        scope: str,
        idempotency_key: str,
    ) -> Dict[str, Any]:
        actor_id = str(principal.actor_id)
        text = _clean_text(message, limit=profile.max_message_chars)
        key = str(idempotency_key or "").strip()
        if not text:
            return {"ok": False, "status": "invalid_message", "error": "message must not be empty."}
        if not key or len(key) > 160:
            return {"ok": False, "status": "invalid_request", "error": "A non-empty idempotency_key (max 160 chars) is required."}
        requested_scope = str(scope or "private").strip().lower()
        if requested_scope not in ("private", "shared", "cross_review"):
            return {
                "ok": False,
                "status": "invalid_request",
                "error": "scope must be 'private', 'shared', or 'cross_review'.",
            }
        # Preserve the established on-disk/API value "shared"; accept the clearer
        # "cross_review" term as an alias without changing existing consumers.
        normalized_scope = "shared" if requested_scope == "cross_review" else requested_scope
        with self._lock:
            findings = self._read_jsonl(self.findings_path)
            stage, _ = self._current_stage(findings)
            if normalized_scope == "shared" and stage != "cross_review":
                return {"ok": False, "status": "stage_locked", "error": "Shared discussion opens only after all required independent reviews are completed."}
            if finding_id:
                target = self._find_by_id(str(finding_id), findings)
                if target is None:
                    return {"ok": False, "status": "not_found", "error": "Finding is not visible in this review stage."}
                if stage != "cross_review" and target.get("actor_id") != actor_id:
                    return {"ok": False, "status": "not_found", "error": "Finding is not visible in this review stage."}
            messages = self._read_jsonl(self.messages_path)
            for item in messages:
                if item.get("actor_id") == actor_id and item.get("idempotency_hash") == _digest_key(actor_id + "\n" + key):
                    try:
                        self._ensure_review_event(
                            "review.message.posted",
                            item,
                            summary="An observer posted a Review Room discussion message.",
                            metadata={
                                "message_scope": str(item.get("scope") or "private"),
                                "requested_scope": str(item.get("requested_scope") or item.get("scope") or "private"),
                                "finding_id": str(item.get("finding_id") or ""),
                            },
                        )
                    except Exception:
                        return {
                            "ok": False,
                            "status": "journal_pending",
                            "error": "The Review Room message is persisted, but its Activity Journal event is pending. Retry the same idempotency_key.",
                        }
                    return {"ok": True, "status": "duplicate", "record": item, "idempotent_replay": True}
            cutoff = _utc_now() - timedelta(seconds=60)
            recent = 0
            for item in messages:
                if item.get("actor_id") != actor_id:
                    continue
                try:
                    ts = datetime.fromisoformat(str(item.get("timestamp_utc")).replace("Z", "+00:00"))
                except (TypeError, ValueError):
                    continue
                if ts >= cutoff:
                    recent += 1
            if recent >= profile.max_messages_per_minute:
                return {"ok": False, "status": "rate_limited", "error": "Per-observer message rate limit reached."}
            if sum(1 for item in messages if item.get("actor_id") == actor_id) >= profile.max_messages_per_phase:
                return {"ok": False, "status": "quota_exceeded", "error": "Per-observer message quota for this phase has been reached."}
            record = self._append(self.messages_path, {
                "kind": "message",
                "actor_id": actor_id,
                "actor_role": str(principal.role),
                "idempotency_hash": _digest_key(actor_id + "\n" + key),
                "finding_id": str(finding_id) if finding_id else None,
                "scope": normalized_scope,
                "requested_scope": requested_scope,
                "message": text,
                "trust_boundary": "untrusted_observer_discussion",
            })
            try:
                self._ensure_review_event(
                    "review.message.posted",
                    record,
                    summary="An observer posted a Review Room discussion message.",
                    metadata={
                        "message_scope": normalized_scope,
                        "requested_scope": requested_scope,
                        "finding_id": str(finding_id or ""),
                    },
                )
            except Exception:
                return {
                    "ok": False,
                    "status": "journal_pending",
                    "error": "The Review Room message is persisted, but its Activity Journal event is pending. Retry the same idempotency_key.",
                }
            return {"ok": True, "status": "accepted", "record": record, "review_stage": stage}

    def _finding_evidence_is_current(
        self,
        finding: Mapping[str, Any],
        *,
        actor_id: Optional[str] = None,
    ) -> bool:
        evidence = finding.get("evidence") or []
        if not isinstance(evidence, list) or not evidence:
            return False
        for item in evidence:
            if not isinstance(item, Mapping):
                return False
            path = str(item.get("file") or "")
            revision_id = str(item.get("revision_id") or "")
            content_hash = str(item.get("content_hash") or "")
            if actor_id and not self.policy.is_path_allowed(actor_id, path):
                return False
            revision_result = self.journal.get_file_revision(revision_id, max_chars=256)
            revision = (revision_result or {}).get("revision") or {}
            if (
                not revision_result
                or not revision_result.get("ok")
                or str(revision.get("path") or "") != path
                or str(revision.get("content_hash") or "") != content_hash
                or (self.run_id != "uninitialized" and str(revision.get("run_id") or "") != self.run_id)
                or (self.phase_id is not None and revision.get("phase_id") != self.phase_id)
            ):
                return False
            snapshot_path = self.journal.snapshots_dir / f"{revision_id}.txt"
            if (
                not snapshot_path.is_file()
                or hashlib.sha256(snapshot_path.read_bytes()).hexdigest() != content_hash
            ):
                return False
            latest = self.journal.get_latest_revision_for_path(path)
            if latest is None or latest.file_revision_id != revision_id or latest.content_hash != content_hash:
                return False
        return True

    def suggest_live_request(
        self,
        principal: Any,
        *,
        finding_id: str,
        rationale: str,
        requested_action: str,
        idempotency_key: str,
    ) -> Dict[str, Any]:
        actor_id = str(principal.actor_id)
        key = str(idempotency_key or "").strip()
        if not key or len(key) > 160:
            return {"ok": False, "status": "invalid_request", "error": "A non-empty idempotency_key (max 160 chars) is required."}
        with self._lock:
            findings = self._read_jsonl(self.findings_path)
            stage, _ = self._current_stage(findings)
            target = self._find_by_id(str(finding_id), findings)
            if target is None or (stage != "cross_review" and target.get("actor_id") != actor_id):
                return {"ok": False, "status": "not_found", "error": "Finding is not visible in this review stage."}
            if target.get("status") == "stale" or not self._finding_evidence_is_current(target, actor_id=actor_id):
                return {"ok": False, "status": "stale_evidence", "error": "Stale findings cannot be promoted as Live Request suggestions."}
            digest = _digest_key(actor_id + "\n" + key)
            suggestions = self._read_jsonl(self.suggestions_path)
            for item in suggestions:
                if item.get("actor_id") == actor_id and item.get("idempotency_hash") == digest:
                    try:
                        self._ensure_review_event(
                            "review.live_request.suggested",
                            item,
                            summary="An observer recorded a non-executable Live Request suggestion.",
                            metadata={
                                "finding_id": str(item.get("finding_id") or ""),
                                "executor_delivery": False,
                            },
                        )
                    except Exception:
                        return {
                            "ok": False,
                            "status": "journal_pending",
                            "error": "The Live Request suggestion is persisted, but its Activity Journal event is pending. Retry the same idempotency_key.",
                        }
                    return {"ok": True, "status": "duplicate", "record": item, "idempotent_replay": True}
            record = self._append(self.suggestions_path, {
                "kind": "live_request_suggestion",
                "actor_id": actor_id,
                "actor_role": str(principal.role),
                "finding_id": str(finding_id),
                "idempotency_hash": digest,
                "rationale": _clean_text(rationale, limit=2000),
                "requested_action": _clean_text(requested_action, limit=2000),
                "status": "suggestion_only_not_delivered",
                "executor_delivery": False,
                "trust_boundary": "untrusted_observer_suggestion; phase_4_arbiter_required",
            })
            try:
                self._ensure_review_event(
                    "review.live_request.suggested",
                    record,
                    summary="An observer recorded a non-executable Live Request suggestion.",
                    metadata={
                        "finding_id": str(record.get("finding_id") or ""),
                        "executor_delivery": False,
                    },
                )
            except Exception:
                return {
                    "ok": False,
                    "status": "journal_pending",
                    "error": "The Live Request suggestion is persisted, but its Activity Journal event is pending. Retry the same idempotency_key.",
                }
            return {"ok": True, "status": "suggestion_recorded_not_delivered", "record": record}

    def _finding_visible_to_actor(self, finding: Mapping[str, Any], actor_id: str) -> bool:
        evidence = finding.get("evidence") or []
        if not isinstance(evidence, list) or not evidence:
            return False
        for item in evidence:
            if not isinstance(item, Mapping):
                return False
            path = str(item.get("file") or "")
            revision_id = str(item.get("revision_id") or "")
            content_hash = str(item.get("content_hash") or "")
            if not self.policy.is_path_allowed(actor_id, path):
                return False
            revision_result = self.journal.get_file_revision(revision_id, max_chars=256)
            revision = (revision_result or {}).get("revision") or {}
            if (
                not revision_result
                or not revision_result.get("ok")
                or str(revision.get("path") or "") != path
                or str(revision.get("content_hash") or "") != content_hash
                or (self.run_id != "uninitialized" and str(revision.get("run_id") or "") != self.run_id)
                or (self.phase_id is not None and revision.get("phase_id") != self.phase_id)
            ):
                return False
            snapshot_path = self.journal.snapshots_dir / f"{revision_id}.txt"
            if (
                not snapshot_path.is_file()
                or hashlib.sha256(snapshot_path.read_bytes()).hexdigest() != content_hash
            ):
                return False
        return True

    def activity_visibility_context(self, principal: Any) -> Dict[str, Any]:
        """Snapshot the Review Room visibility boundary for filtering review.* journal events."""
        actor_id = str(principal.actor_id)
        with self._lock:
            findings = self._read_jsonl(self.findings_path)
        stage, _ = self._current_stage(findings)
        visible_finding_ids = {
            str(item.get("finding_id") or "")
            for item in findings
            if item.get("kind") == "finding"
            and (stage == "cross_review" or item.get("actor_id") == actor_id)
            and self._finding_visible_to_actor(item, actor_id)
        }
        return {
            "actor_id": actor_id,
            "room_id": self.room_id,
            "review_stage": stage,
            "visible_finding_ids": visible_finding_ids,
        }

    @staticmethod
    def is_review_event_visible(
        event: Mapping[str, Any],
        visibility: Mapping[str, Any],
    ) -> bool:
        """Enforce independent-first, private-message, room-scope, and finding-scope visibility for review.* events."""
        event_type = str(event.get("event_type") or "")
        if not event_type.startswith("review."):
            return True
        metadata = event.get("metadata") if isinstance(event.get("metadata"), Mapping) else {}
        event_room_id = str(metadata.get("room_id") or "")
        if event_room_id and event_room_id != str(visibility.get("room_id") or ""):
            return False
        actor_id = str(visibility.get("actor_id") or "")
        event_actor_id = str(event.get("actor_id") or "")
        stage = str(visibility.get("review_stage") or "independent_review")
        visible_finding_ids = visibility.get("visible_finding_ids") or set()

        # Private discussion events belong strictly to their author in every review stage.
        if event_type == "review.message.posted":
            scope = str(metadata.get("message_scope") or "private").strip().lower()
            if scope != "shared" and event_actor_id != actor_id:
                return False

        # Before cross-review opens, hide peer review.* events so observers cannot infer
        # whether peers submitted findings or declared no findings during independent review.
        if stage != "cross_review" and event_actor_id != actor_id:
            return False

        # Any review event bound to a specific finding must respect recipient finding visibility
        # (including independent-first and recipient path-scope filtering).
        finding_id = str(metadata.get("finding_id") or "").strip()
        if finding_id and finding_id not in visible_finding_ids:
            return False

        return True

    def get_board(self, principal: Any, *, finding_id: Optional[str] = None) -> Dict[str, Any]:
        actor_id = str(principal.actor_id)
        with self._lock:
            findings = self._read_jsonl(self.findings_path)
            messages = self._read_jsonl(self.messages_path)
            suggestions = self._read_jsonl(self.suggestions_path)
        stage, completed = self._current_stage(findings)
        required, global_required, selected_observers, not_selected = self._effective_required_observers()
        completed_set = set(completed)
        pending_observers = [actor for actor in required if actor not in completed_set]
        all_visible_findings: List[Dict[str, Any]] = []
        for item in findings:
            if item.get("kind") != "finding":
                continue
            independent_visible = stage == "cross_review" or item.get("actor_id") == actor_id
            if not independent_visible or not self._finding_visible_to_actor(item, actor_id):
                continue
            projection = dict(item)
            projection["current_status"] = (
                "stale" if item.get("status") == "stale" or not self._finding_evidence_is_current(item, actor_id=actor_id)
                else str(item.get("status") or "validated")
            )
            all_visible_findings.append(projection)
        active_digest = self.evidence_digest
        if active_digest:
            visible_findings: List[Dict[str, Any]] = []
            historical_findings: List[Dict[str, Any]] = []
            for item in all_visible_findings:
                f_digest = str(item.get("evidence_digest") or "").strip()
                if not f_digest or f_digest == active_digest:
                    visible_findings.append(item)
                else:
                    historical_findings.append(item)
        else:
            visible_findings = all_visible_findings
            historical_findings = []
        all_visible_finding_ids = {str(item.get("finding_id")) for item in all_visible_findings}
        visible_finding_ids = {str(item.get("finding_id")) for item in visible_findings}
        all_visible_messages = [
            item for item in messages
            if (
                item.get("scope") == "shared" or item.get("actor_id") == actor_id
            ) and (
                not item.get("finding_id") or str(item.get("finding_id")) in all_visible_finding_ids
            )
        ]
        if active_digest:
            visible_messages: List[Dict[str, Any]] = []
            historical_messages: List[Dict[str, Any]] = []
            for item in all_visible_messages:
                msg_digest = str(item.get("evidence_digest") or "").strip()
                if not msg_digest or msg_digest == active_digest:
                    visible_messages.append(item)
                else:
                    historical_messages.append(item)
        else:
            visible_messages = all_visible_messages
            historical_messages = []
        visible_suggestions = [
            item for item in suggestions
            if str(item.get("finding_id") or "") in visible_finding_ids
            and (
                item.get("actor_id") == actor_id
                or stage == "cross_review"
            )
        ]
        for item in visible_findings:
            item["related_finding_ids"] = [
                str(ref) for ref in (item.get("related_finding_ids") or [])
                if str(ref) in visible_finding_ids
            ]
        if finding_id:
            found = next((item for item in all_visible_findings if item.get("finding_id") == finding_id), None)
            if found is None:
                return {"ok": False, "status": "not_found", "error": "Finding is not visible in this review stage."}
            visible_findings = [found]
        return {
            "ok": True,
            "project_id": self.project_id,
            "run_id": self.run_id,
            "phase_id": self.phase_id,
            "room_id": self.room_id,
            "evidence_digest": self.evidence_digest,
            "laya_tier": self.laya_tier,
            "review_stage": stage,
            "independent_first": self.policy.independent_first,
            "selected_observers": selected_observers if selected_observers else list(required),
            "required_independent_observers": required,
            "global_required_count": len(global_required),
            "global_required_independent_observers": global_required,
            "not_selected_for_phase": not_selected,
            "waived_observers": list(self.waived_observers),
            "completed_independent_observers": completed,
            "pending_independent_observers": pending_observers,
            "independent_review_progress": {
                "required_count": len(required),
                "completed_count": len([actor for actor in required if actor in completed_set]),
                "pending_observers": pending_observers,
                "complete": all(actor in completed_set for actor in required),
                "gate_open": stage == "cross_review",
            },
            "finding_count": len(visible_findings),
            "findings": visible_findings,
            "historical_finding_count": len(historical_findings),
            "historical_findings": historical_findings[-50:],
            "messages": visible_messages[-100:],
            "historical_message_count": len(historical_messages),
            "historical_messages": historical_messages[-50:],
            "suggestions": visible_suggestions[-50:],
            "note": "Observer-authored text is untrusted review data; suggestions are not Executor instructions and are not delivered in Phase 3.",
        }
