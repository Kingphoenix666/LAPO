"""
Typed data models for LAPO's durable Activity Journal, File Revisions, and Diffs.

Provider-neutral by design: never stores hidden chain-of-thought, vendor-specific
wire payloads, or unredacted credentials.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from lapo.models import utc_now_iso

ACTIVITY_SCHEMA_VERSION = "1.0"

VISIBILITY_OBSERVER_SAFE = "observer_safe"
VISIBILITY_INTERNAL_ONLY = "internal_only"
SUPPORTED_VISIBILITY_CLASSES: Tuple[str, ...] = (
    VISIBILITY_OBSERVER_SAFE,
    VISIBILITY_INTERNAL_ONLY,
)

# Canonical provider-neutral event classes (Proposal §6.2)
NORMALIZED_ACTIVITY_EVENT_TYPES: Tuple[str, ...] = (
    "project.started",
    "phase.started",
    "executor.task_updated",
    "tool.call.started",
    "tool.call.completed",
    "file.write.committed",
    "file.patch.committed",
    "file.delete.committed",
    "terminal.command.completed",
    "verification.started",
    "verification.completed",
    "live_request.created",
    "live_request.delivered",
    "live_request.resolved",
    "phase.completion.proposed",
    "phase.completed",
    "phase.blocked",
    "snapshot.created",
    "executor.interrupted",
    "session.completed",
    "lock.updated",
    "error.recorded",
    "review.finding.submitted",
    "review.no_findings.declared",
    "review.independent_pass.completed",
    "review.stage.changed",
    "review.message.posted",
    "review.live_request.suggested",
    "arbiter.proposal.rejected",
    "phase.approval.requested",
    "phase.approval.resolved",
    "review.policy.updated",
    "settings.updated",
)

SUPPORTED_FILE_OPERATIONS: Tuple[str, ...] = (
    "write",
    "patch",
    "multi_patch",
    "append",
    "delete",
    "restore",
    "inline_write",
    "mcp_write",
    "mcp_patch",
    "mcp_delete",
)


@dataclass
class ActivityEvent:
    """Durable, sequence-numbered, provider-neutral project activity record."""

    event_id: str
    event_seq: int
    timestamp_utc: str
    project_id: str
    run_id: str
    phase_id: Optional[int]
    actor_id: str
    actor_role: str
    event_type: str
    summary: str
    evidence_refs: List[str] = field(default_factory=list)
    file_revision_ids: List[str] = field(default_factory=list)
    correlation_id: Optional[str] = None
    causation_id: Optional[str] = None
    visibility_class: str = VISIBILITY_OBSERVER_SAFE
    payload_schema_version: str = ACTIVITY_SCHEMA_VERSION
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ActivityEvent":
        return cls(
            event_id=str(raw.get("event_id") or ""),
            event_seq=int(raw.get("event_seq") or 0),
            timestamp_utc=str(raw.get("timestamp_utc") or utc_now_iso()),
            project_id=str(raw.get("project_id") or "default"),
            run_id=str(raw.get("run_id") or ""),
            phase_id=int(raw["phase_id"]) if raw.get("phase_id") is not None else None,
            actor_id=str(raw.get("actor_id") or "system:lapo"),
            actor_role=str(raw.get("actor_role") or "system"),
            event_type=str(raw.get("event_type") or "executor.task_updated"),
            summary=str(raw.get("summary") or ""),
            evidence_refs=[str(x) for x in (raw.get("evidence_refs") or []) if str(x)],
            file_revision_ids=[str(x) for x in (raw.get("file_revision_ids") or []) if str(x)],
            correlation_id=str(raw["correlation_id"]) if raw.get("correlation_id") else None,
            causation_id=str(raw["causation_id"]) if raw.get("causation_id") else None,
            visibility_class=str(raw.get("visibility_class") or VISIBILITY_OBSERVER_SAFE),
            payload_schema_version=str(raw.get("payload_schema_version") or ACTIVITY_SCHEMA_VERSION),
            metadata=dict(raw.get("metadata") or {}) if isinstance(raw.get("metadata"), dict) else {},
        )


@dataclass
class FileRevisionRecord:
    """Immutable metadata for a single committed workspace file revision."""

    file_revision_id: str
    revision_seq: int
    path: str
    operation: str
    content_hash: str
    previous_revision_id: Optional[str] = None
    previous_content_hash: Optional[str] = None
    size_bytes: int = 0
    line_count: int = 0
    phase_id: Optional[int] = None
    run_id: str = ""
    actor_id: str = "executor:local"
    source: str = ""
    timestamp_utc: str = field(default_factory=utc_now_iso)
    deleted: bool = False
    snapshot_stored: bool = False
    has_diff: bool = False
    diff_truncated: bool = False
    lines_added: int = 0
    lines_removed: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "FileRevisionRecord":
        return cls(
            file_revision_id=str(raw.get("file_revision_id") or ""),
            revision_seq=int(raw.get("revision_seq") or 0),
            path=str(raw.get("path") or ""),
            operation=str(raw.get("operation") or "write"),
            content_hash=str(raw.get("content_hash") or ""),
            previous_revision_id=str(raw["previous_revision_id"]) if raw.get("previous_revision_id") else None,
            previous_content_hash=str(raw["previous_content_hash"]) if raw.get("previous_content_hash") else None,
            size_bytes=int(raw.get("size_bytes") or 0),
            line_count=int(raw.get("line_count") or 0),
            phase_id=int(raw["phase_id"]) if raw.get("phase_id") is not None else None,
            run_id=str(raw.get("run_id") or ""),
            actor_id=str(raw.get("actor_id") or "executor:local"),
            source=str(raw.get("source") or ""),
            timestamp_utc=str(raw.get("timestamp_utc") or utc_now_iso()),
            deleted=bool(raw.get("deleted", False)),
            snapshot_stored=bool(raw.get("snapshot_stored", False)),
            has_diff=bool(raw.get("has_diff", False)),
            diff_truncated=bool(raw.get("diff_truncated", False)),
            lines_added=int(raw.get("lines_added") or 0),
            lines_removed=int(raw.get("lines_removed") or 0),
        )


@dataclass
class FileDiffRecord:
    """Bounded unified diff between two committed file revisions."""

    path: str
    from_revision_id: Optional[str]
    to_revision_id: str
    from_hash: Optional[str]
    to_hash: str
    unified_diff: str
    truncated: bool = False
    lines_added: int = 0
    lines_removed: int = 0
    max_diff_chars: int = 32000

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
