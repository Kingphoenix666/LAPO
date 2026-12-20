"""
Finding Arbiter, Authority Gating, Conflict Detection & Anti-Flood Controls
for LAPO's Multi-Agent Supervision Upgrade (Phase 4).

Strictly isolated from `lapo.supervision` (Laya), the MCP SDK, and Strata
telemetry. Compatible with Python >= 3.10.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from lapo.models import atomic_write_json, read_json_safe
from lapo.review.journal import ActivityJournal

ARBITER_SCHEMA_VERSION = "1.0"

AUTHORITY_MODE_USER_ONLY = "user_only"
AUTHORITY_MODE_SINGLE_OWNER = "single_owner"
AUTHORITY_MODE_PRIMARY_WITH_FALLBACK = "primary_with_fallback"
AUTHORITY_MODE_CONSENSUS = "consensus"
AUTHORITY_MODE_COORDINATOR_ONLY = "coordinator_only"
AUTHORITY_MODE_MANUAL_APPROVAL = "manual_approval"
AUTHORITY_MODE_DISABLED = "disabled"

VALID_AUTHORITY_MODES = frozenset({
    AUTHORITY_MODE_USER_ONLY,
    AUTHORITY_MODE_SINGLE_OWNER,
    AUTHORITY_MODE_PRIMARY_WITH_FALLBACK,
    AUTHORITY_MODE_CONSENSUS,
    AUTHORITY_MODE_COORDINATOR_ONLY,
    AUTHORITY_MODE_MANUAL_APPROVAL,
    AUTHORITY_MODE_DISABLED,
})

VALID_DELIVERY_POLICIES = frozenset({
    "safe_tool_boundary",
    "after_current_turn",
    "before_phase_completion",
    "manual",
})

VALID_STALE_POLICIES = frozenset({"revalidate", "drop"})

SEVERITY_RANK: Dict[str, int] = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}

# Non-blocking cosmetic / nitpick categories that must NEVER trigger phase-closure loops
NON_BLOCKING_COSMETIC_CATEGORIES = frozenset({
    "style",
    "formatting",
    "cosmetic",
    "nitpick",
    "naming",
    "refactor",
})

_DISAGREE_HINTS = (
    "disagree",
    "contradict",
    "conflict",
    "not a bug",
    "not a defect",
    "false positive",
    "do not change",
    "should not change",
    "reject this finding",
    "incorrect finding",
    "oppose",
)

_POSITIVE_ACTION_HINTS = ("add ", "keep ", "enable ", "enforce ", "require ", "retain ", "allow ", "preserve ")
_NEGATIVE_ACTION_HINTS = ("remove ", "delete ", "disable ", "drop ", "revert ", "forbid ", "block ", "avoid ")


def _utc_now(now_utc: Optional[datetime] = None) -> datetime:
    if now_utc is not None:
        return now_utc if now_utc.tzinfo is not None else now_utc.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def _utc_iso(dt: Optional[datetime] = None) -> str:
    return _utc_now(dt).isoformat().replace("+00:00", "Z")


def _parse_iso(raw: Any) -> Optional[datetime]:
    if not raw or not isinstance(raw, str):
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _normalize_actor_ref(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    cleaned = str(raw).strip().lower()
    if not cleaned:
        return None
    if ":" not in cleaned and cleaned != "admin":
        return f"observer:{cleaned}"
    return cleaned


def _normalize_text_key(text: str) -> str:
    lowered = re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).strip()
    return " ".join(lowered.split()[:12])


def _truncate_text(text: Any, limit: int) -> str:
    cleaned = str(text or "").replace("\r\n", "\n").strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(0, limit - 3)].rstrip() + "..."


def _sha256_short(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


@dataclass(frozen=True)
class ArbiterPolicy:
    """Validated, fail-closed LAPO authority and anti-flood policy for FindingArbiter."""

    authority_mode: str = AUTHORITY_MODE_USER_ONLY
    primary_owner: Optional[str] = None
    fallback_owner: Optional[str] = None
    min_consensus_observers: int = 2
    min_severity: str = "medium"
    min_confidence: float = 0.6
    require_evidence: bool = True
    merge_similar_findings: bool = True
    stale_finding_policy: str = "revalidate"
    delivery_policy: str = "safe_tool_boundary"
    interrupt_executor: bool = False
    max_in_flight: int = 1
    max_queued_per_phase: int = 5
    max_requests_per_phase: int = 4
    max_requests_per_project: int = 20
    per_observer_max_requests_per_phase: int = 4
    cooldown_seconds: float = 45.0
    debounce_seconds: float = 0.0
    max_prompt_chars: int = 1800
    pause_observer_requests: bool = False
    block_cosmetic_findings: bool = True
    max_review_cycles_per_phase: int = 2
    delta_only_after_cycle: int = 1
    policy_id: str = "default"

    def __post_init__(self) -> None:
        if self.authority_mode not in VALID_AUTHORITY_MODES:
            raise ValueError(f"Unsupported authority_mode: {self.authority_mode!r}")
        if self.min_severity not in SEVERITY_RANK:
            raise ValueError(f"Unsupported min_severity: {self.min_severity!r}")
        if self.delivery_policy not in VALID_DELIVERY_POLICIES:
            raise ValueError(f"Unsupported delivery_policy: {self.delivery_policy!r}")
        if self.stale_finding_policy not in VALID_STALE_POLICIES:
            raise ValueError(f"Unsupported stale_finding_policy: {self.stale_finding_policy!r}")
        if self.authority_mode == AUTHORITY_MODE_SINGLE_OWNER and not self.primary_owner:
            raise ValueError("single_owner authority_mode requires primary_owner.")
        if self.authority_mode == AUTHORITY_MODE_PRIMARY_WITH_FALLBACK and not self.primary_owner:
            raise ValueError("primary_with_fallback authority_mode requires primary_owner.")

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ArbiterPolicy":
        cfg = raw.get("multi_agent_review", raw) if isinstance(raw, Mapping) else {}
        if not isinstance(cfg, Mapping):
            raise ValueError("Arbiter policy config must be a JSON object.")
        lr_cfg = cfg.get("live_request_policy", {})
        auth_cfg = cfg.get("authority", {})
        if not isinstance(lr_cfg, Mapping) or not isinstance(auth_cfg, Mapping):
            raise ValueError("live_request_policy and authority blocks must be JSON objects.")

        merged: Dict[str, Any] = {}
        merged.update(lr_cfg)
        merged.update(auth_cfg)
        # Allow flat dict construction directly as well
        for key in (
            "authority_mode",
            "primary_owner",
            "fallback_owner",
            "min_consensus_observers",
            "min_severity",
            "min_confidence",
            "require_evidence",
            "merge_similar_findings",
            "stale_finding_policy",
            "delivery_policy",
            "deliver_at",
            "interrupt_executor",
            "max_in_flight",
            "max_queued_per_phase",
            "max_requests_per_phase",
            "max_requests_per_project",
            "per_observer_max_requests_per_phase",
            "cooldown_seconds",
            "debounce_seconds",
            "max_prompt_chars",
            "pause_observer_requests",
            "block_cosmetic_findings",
            "max_review_cycles_per_phase",
            "delta_only_after_cycle",
            "policy_id",
        ):
            if key in cfg and key not in merged:
                merged[key] = cfg[key]

        authority_mode = str(merged.get("authority_mode") or AUTHORITY_MODE_USER_ONLY).strip().lower()
        delivery_policy = str(
            merged.get("delivery_policy") or merged.get("deliver_at") or "safe_tool_boundary"
        ).strip().lower()
        min_severity = str(merged.get("min_severity") or "medium").strip().lower()
        stale_policy = str(merged.get("stale_finding_policy") or "revalidate").strip().lower()

        # Hard single-writer cap: never allow > 1 in-flight observer request per project
        raw_in_flight = int(merged.get("max_in_flight", 1))
        max_in_flight = max(1, min(raw_in_flight, 1))

        return cls(
            authority_mode=authority_mode,
            primary_owner=_normalize_actor_ref(merged.get("primary_owner")),
            fallback_owner=_normalize_actor_ref(merged.get("fallback_owner")),
            min_consensus_observers=max(2, min(int(merged.get("min_consensus_observers", 2)), 10)),
            min_severity=min_severity,
            min_confidence=max(0.0, min(float(merged.get("min_confidence", 0.6)), 1.0)),
            require_evidence=bool(merged.get("require_evidence", True)),
            merge_similar_findings=bool(merged.get("merge_similar_findings", True)),
            stale_finding_policy=stale_policy,
            delivery_policy=delivery_policy,
            interrupt_executor=bool(merged.get("interrupt_executor", False)),
            max_in_flight=max_in_flight,
            max_queued_per_phase=max(1, min(int(merged.get("max_queued_per_phase", 5)), 50)),
            max_requests_per_phase=max(1, min(int(merged.get("max_requests_per_phase", 4)), 50)),
            max_requests_per_project=max(1, min(int(merged.get("max_requests_per_project", 20)), 200)),
            per_observer_max_requests_per_phase=max(
                1, min(int(merged.get("per_observer_max_requests_per_phase", 4)), 50)
            ),
            cooldown_seconds=max(0.0, min(float(merged.get("cooldown_seconds", 45.0)), 3600.0)),
            debounce_seconds=max(0.0, min(float(merged.get("debounce_seconds", 0.0)), 600.0)),
            max_prompt_chars=max(256, min(int(merged.get("max_prompt_chars", 1800)), 8000)),
            pause_observer_requests=bool(merged.get("pause_observer_requests", False)),
            block_cosmetic_findings=bool(merged.get("block_cosmetic_findings", True)),
            max_review_cycles_per_phase=max(1, min(int(merged.get("max_review_cycles_per_phase", 2)), 10)),
            delta_only_after_cycle=max(1, min(int(merged.get("delta_only_after_cycle", 1)), 10)),
            policy_id=str(merged.get("policy_id") or authority_mode).strip() or "default",
        )

    @classmethod
    def load(cls, path: str | Path) -> "ArbiterPolicy":
        p = Path(path)
        if not p.is_file():
            return cls()
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, Mapping):
            raise ValueError("Review policy root must be a JSON object.")
        return cls.from_dict(raw)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "authority_mode": self.authority_mode,
            "primary_owner": self.primary_owner,
            "fallback_owner": self.fallback_owner,
            "min_consensus_observers": self.min_consensus_observers,
            "min_severity": self.min_severity,
            "min_confidence": self.min_confidence,
            "require_evidence": self.require_evidence,
            "merge_similar_findings": self.merge_similar_findings,
            "stale_finding_policy": self.stale_finding_policy,
            "delivery_policy": self.delivery_policy,
            "interrupt_executor": self.interrupt_executor,
            "max_in_flight": self.max_in_flight,
            "max_queued_per_phase": self.max_queued_per_phase,
            "max_requests_per_phase": self.max_requests_per_phase,
            "max_requests_per_project": self.max_requests_per_project,
            "per_observer_max_requests_per_phase": self.per_observer_max_requests_per_phase,
            "cooldown_seconds": self.cooldown_seconds,
            "debounce_seconds": self.debounce_seconds,
            "max_prompt_chars": self.max_prompt_chars,
            "pause_observer_requests": self.pause_observer_requests,
            "block_cosmetic_findings": self.block_cosmetic_findings,
            "max_review_cycles_per_phase": self.max_review_cycles_per_phase,
            "delta_only_after_cycle": self.delta_only_after_cycle,
            "policy_id": self.policy_id,
        }


def save_live_request_policy(policy_path: str | Path, policy: ArbiterPolicy) -> Path:
    """
    Atomically persist `policy` into `<orchestrator_dir>/review_policy.json`
    under `multi_agent_review.live_request_policy`, preserving all other sections
    (such as `review_room`, `observers`, and `required_independent_observers`).
    """
    target = Path(policy_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    existing: Dict[str, Any] = {}
    if target.is_file():
        loaded = read_json_safe(target, default={})
        if isinstance(loaded, dict):
            existing = dict(loaded)
    mar = existing.get("multi_agent_review")
    if isinstance(mar, dict):
        mar_copy = dict(mar)
    else:
        mar_copy = {"enabled": True}
    mar_copy["live_request_policy"] = policy.to_dict()
    existing["multi_agent_review"] = mar_copy
    atomic_write_json(target, existing)
    return target


@dataclass
class MergedFindingGroup:
    """One deduplicated root-cause group combining compatible findings from >= 1 observer."""

    dedupe_key: str
    phase_id: int
    primary_file: str
    line_start: int
    line_end: int
    category: str
    severity: str
    confidence: float
    title: str
    summary: str
    recommended_actions: List[str]
    finding_ids: List[str]
    observer_ids: List[str]
    suggesting_observers: List[str]
    evidence: List[Dict[str, Any]]
    evidence_revision_ids: List[str]
    earliest_event_seq: int
    conflict_reasons: List[str] = field(default_factory=list)

    @property
    def has_conflict(self) -> bool:
        return bool(self.conflict_reasons)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dedupe_key": self.dedupe_key,
            "phase_id": self.phase_id,
            "primary_file": self.primary_file,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "title": self.title,
            "summary": self.summary,
            "recommended_actions": list(self.recommended_actions),
            "finding_ids": list(self.finding_ids),
            "observer_ids": list(self.observer_ids),
            "suggesting_observers": list(self.suggesting_observers),
            "evidence": list(self.evidence),
            "evidence_revision_ids": list(self.evidence_revision_ids),
            "earliest_event_seq": self.earliest_event_seq,
            "conflict_reasons": list(self.conflict_reasons),
        }


@dataclass
class ArbitrationDecision:
    """Structured outcome produced by FindingArbiter for a single merged candidate."""

    decision_id: str
    status: str  # "approved" | "needs_user_decision" | "pending_manual_approval" | "awaiting_user_authorization" | "deferred" | "rejected" | "stale"
    reason: str
    dedupe_key: str
    phase_id: int
    priority: str
    authority_policy_id: str
    finding_ids: List[str]
    observer_ids: List[str]
    evidence_revision_ids: List[str]
    title: str
    prompt: str
    delivery_policy: str
    owner_actor_id: Optional[str] = None
    created_utc: str = field(default_factory=_utc_iso)
    request_id: Optional[str] = None
    conflict_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "status": self.status,
            "reason": self.reason,
            "dedupe_key": self.dedupe_key,
            "phase_id": self.phase_id,
            "priority": self.priority,
            "authority_policy_id": self.authority_policy_id,
            "finding_ids": list(self.finding_ids),
            "observer_ids": list(self.observer_ids),
            "evidence_revision_ids": list(self.evidence_revision_ids),
            "title": self.title,
            "prompt": self.prompt,
            "delivery_policy": self.delivery_policy,
            "owner_actor_id": self.owner_actor_id,
            "created_utc": self.created_utc,
            "request_id": self.request_id,
            "conflict_reasons": list(self.conflict_reasons),
        }


class FindingArbiter:
    """
    Single-writer Finding Arbiter with authority gating, root-cause merging,
    conflict detection, evidence freshness verification, and anti-flood controls.
    """

    def __init__(
        self,
        state_dir: str | Path,
        *,
        journal: ActivityJournal,
        policy: Optional[ArbiterPolicy] = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.journal = journal
        self.policy = policy or ArbiterPolicy()
        self.state_path = self.state_dir / "arbiter_state.json"
        self.audit_path = self.state_dir / "arbiter_decisions.jsonl"
        self._lock = threading.RLock()
        self._state = self._load_state()

    def _default_state(self) -> Dict[str, Any]:
        return {
            "schema_version": ARBITER_SCHEMA_VERSION,
            "paused": bool(self.policy.pause_observer_requests),
            "last_delivery_utc": None,
            "total_project_requests": 0,
            "phase_request_counts": {},
            "observer_phase_request_counts": {},
            "delivered_dedupe_keys": {},
            "request_to_findings": {},
            "resolved_finding_ids": [],
            "rejected_finding_ids": [],
            "stale_finding_ids": [],
            "dismissed_signatures": {},  # signature -> {"reason": ..., "dismissed_utc": ...}
            "proposals": {},  # decision_id -> decision dict (manual_approval / user_only / needs_user_decision)
            "pending_journal_events": [],  # durable outbox for exactly-once ActivityJournal replay
        }

    def _load_state(self) -> Dict[str, Any]:
        raw = read_json_safe(self.state_path, default=None)
        base = self._default_state()
        if isinstance(raw, dict):
            base.update(raw)
        return base

    def _save_state_locked(self) -> None:
        atomic_write_json(self.state_path, self._state)

    def _append_audit_locked(self, entry: Dict[str, Any]) -> None:
        record = dict(entry)
        record.setdefault("timestamp_utc", _utc_iso())
        with self.audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    # ------------------------------------------------------------------
    # Pause / Resume Controls
    # ------------------------------------------------------------------
    @property
    def is_paused(self) -> bool:
        with self._lock:
            return bool(self._state.get("paused", False)) or bool(self.policy.pause_observer_requests)

    def set_paused(self, paused: bool, *, actor_id: str = "user") -> bool:
        with self._lock:
            self._state["paused"] = bool(paused)
            self._save_state_locked()
            self._append_audit_locked({
                "kind": "pause_toggled",
                "paused": bool(paused),
                "actor_id": str(actor_id or "user"),
            })
            return bool(paused)

    def dismiss_signature(
        self,
        *,
        phase_id: int,
        primary_file: str,
        line_start: int,
        category: str,
        reason: str = "non_blocking_nitpick",
        actor_id: str = "lead_reviewer",
    ) -> str:
        """Record a dismissed nitpick signature so repeated observer suggestions cannot cause a loop."""
        norm_file = str(primary_file or "").replace("\\", "/")
        sig_key = f"{int(phase_id)}|{norm_file}|{max(0, int(line_start)) // 10}|{str(category or 'other').strip().lower()}"
        with self._lock:
            bucket = self._state.setdefault("dismissed_signatures", {})
            bucket[sig_key] = {
                "reason": str(reason or "non_blocking_nitpick")[:240],
                "actor_id": str(actor_id or "lead_reviewer"),
                "dismissed_utc": _utc_iso(),
            }
            self._save_state_locked()
            self._append_audit_locked({
                "kind": "signature_dismissed",
                "signature": sig_key,
                "reason": reason,
                "actor_id": actor_id,
            })
        return sig_key

    def update_policy(self, new_policy: ArbiterPolicy, *, actor_id: str = "user") -> ArbiterPolicy:
        """Atomically update the active in-memory ArbiterPolicy and log an audit record."""
        if not isinstance(new_policy, ArbiterPolicy):
            raise TypeError("new_policy must be an ArbiterPolicy instance.")
        with self._lock:
            old_mode = self.policy.authority_mode
            self.policy = new_policy
            self._append_audit_locked({
                "kind": "policy_updated",
                "actor_id": str(actor_id or "user"),
                "old_authority_mode": old_mode,
                "new_authority_mode": new_policy.authority_mode,
                "primary_owner": new_policy.primary_owner,
                "fallback_owner": new_policy.fallback_owner,
                "delivery_policy": new_policy.delivery_policy,
            })
            return self.policy

    # ------------------------------------------------------------------
    # Evidence Freshness & Snapshot Integrity Verification
    # ------------------------------------------------------------------
    def verify_evidence_current(self, evidence: Sequence[Mapping[str, Any]]) -> Tuple[bool, str, Optional[datetime]]:
        """
        Verify every evidence item against ActivityJournal snapshot hash and latest revision.
        Returns (is_current, reason, latest_revision_timestamp_utc).
        """
        if not evidence:
            if self.policy.require_evidence:
                return False, "missing_evidence", None
            return True, "ok", None

        latest_ts: Optional[datetime] = None
        for item in evidence:
            if not isinstance(item, Mapping):
                return False, "invalid_evidence_item", None
            path = str(item.get("file") or "").strip().replace("\\", "/")
            rev_id = str(item.get("revision_id") or "").strip()
            content_hash = str(item.get("content_hash") or "").strip()
            if not path or not rev_id or not content_hash:
                return False, "incomplete_evidence_reference", None

            rev_res = self.journal.get_file_revision(rev_id, max_chars=256)
            rev = (rev_res or {}).get("revision") or {}
            if (
                not rev_res
                or not rev_res.get("ok")
                or str(rev.get("path") or "").replace("\\", "/") != path
                or str(rev.get("content_hash") or "") != content_hash
            ):
                return False, f"revision_mismatch:{rev_id}", None

            snap = self.journal.snapshots_dir / f"{rev_id}.txt"
            if not snap.is_file() or hashlib.sha256(snap.read_bytes()).hexdigest() != content_hash:
                return False, f"snapshot_integrity_failed:{rev_id}", None

            latest = self.journal.get_latest_revision_for_path(path)
            if latest is None or latest.file_revision_id != rev_id or latest.content_hash != content_hash:
                return False, f"stale_revision:{path}", None

            ts = _parse_iso(rev.get("timestamp_utc") or getattr(latest, "timestamp_utc", None))
            if ts is not None and (latest_ts is None or ts > latest_ts):
                latest_ts = ts

        return True, "ok", latest_ts

    def are_revision_ids_current(self, revision_ids: Sequence[str]) -> Tuple[bool, str]:
        """Revalidate a queued observer request's evidence_revision_ids right before delivery."""
        if not revision_ids:
            return (False, "missing_evidence") if self.policy.require_evidence else (True, "ok")
        for rev_id in revision_ids:
            rid = str(rev_id or "").strip()
            if not rid:
                return False, "empty_revision_id"
            rev_res = self.journal.get_file_revision(rid, max_chars=256)
            rev = (rev_res or {}).get("revision") or {}
            if not rev_res or not rev_res.get("ok"):
                return False, f"unknown_revision:{rid}"
            path = str(rev.get("path") or "").replace("\\", "/")
            content_hash = str(rev.get("content_hash") or "")
            latest = self.journal.get_latest_revision_for_path(path)
            if latest is None or latest.file_revision_id != rid or latest.content_hash != content_hash:
                return False, f"stale_revision:{path}"
        return True, "ok"

    # ------------------------------------------------------------------
    # Deduplication, Root-Cause Grouping & Conflict Detection
    # ------------------------------------------------------------------
    @staticmethod
    def _primary_evidence_coords(finding: Mapping[str, Any]) -> Tuple[str, int, int, Tuple[str, ...]]:
        ev = finding.get("evidence") or []
        if isinstance(ev, list) and ev and isinstance(ev[0], Mapping):
            first = ev[0]
            path = str(first.get("file") or "").strip().replace("\\", "/")
            ls = int(first.get("line_start") or 1)
            le = int(first.get("line_end") or ls)
            hashes = tuple(
                sorted({
                    str(item.get("content_hash") or "")
                    for item in ev
                    if isinstance(item, Mapping) and item.get("content_hash")
                })
            )
            return path, ls, le, hashes
        return "", 1, 1, ()

    @staticmethod
    def _lines_overlap_or_near(a_start: int, a_end: int, b_start: int, b_end: int, tolerance: int = 5) -> bool:
        return not (a_end + tolerance < b_start or b_end + tolerance < a_start)

    @staticmethod
    def _action_polarity(text: str) -> Optional[str]:
        low = " " + str(text or "").lower().strip() + " "
        has_pos = any(h in low for h in _POSITIVE_ACTION_HINTS)
        has_neg = any(h in low for h in _NEGATIVE_ACTION_HINTS)
        if has_pos and not has_neg:
            return "positive"
        if has_neg and not has_pos:
            return "negative"
        return None

    def _detect_conflicts(
        self,
        group_findings: Sequence[Mapping[str, Any]],
        messages: Sequence[Mapping[str, Any]],
    ) -> List[str]:
        reasons: List[str] = []
        fids = {str(f.get("finding_id") or "") for f in group_findings}

        # 1. Explicit challenge / disagreement messages in ReviewRoom targeting these findings
        for msg in messages:
            if not isinstance(msg, Mapping):
                continue
            target_fid = str(msg.get("finding_id") or "")
            if target_fid and target_fid in fids:
                body = str(msg.get("message") or "").lower()
                if any(hint in body for hint in _DISAGREE_HINTS):
                    actor = str(msg.get("actor_id") or "observer")
                    reasons.append(f"discussion_disagreement:{actor}:{target_fid}")

        # 2. Opposing recommended_change directives from distinct observers on the same file/range
        polarities_by_actor: Dict[str, str] = {}
        for f in group_findings:
            actor = str(f.get("actor_id") or f.get("observer_id") or "")
            pol = self._action_polarity(str(f.get("recommended_change") or ""))
            if actor and pol:
                polarities_by_actor[actor] = pol
        if len(set(polarities_by_actor.values())) > 1:
            reasons.append("opposing_recommended_changes")

        return sorted(set(reasons))

    def _build_groups(
        self,
        phase_id: int,
        valid_findings: Sequence[Mapping[str, Any]],
        suggestions: Sequence[Mapping[str, Any]],
        messages: Sequence[Mapping[str, Any]],
    ) -> List[MergedFindingGroup]:
        # Map finding_id -> set of actors who explicitly suggested a live request
        suggested_by: Dict[str, set[str]] = {}
        for sug in suggestions:
            if not isinstance(sug, Mapping):
                continue
            fid = str(sug.get("finding_id") or "").strip()
            actor = str(sug.get("actor_id") or "").strip().lower()
            if fid and actor:
                suggested_by.setdefault(fid, set()).add(actor)

        buckets: List[List[Mapping[str, Any]]] = []
        for finding in valid_findings:
            path, ls, le, _ = self._primary_evidence_coords(finding)
            cat = str(finding.get("category") or "other").strip().lower()
            title_key = _normalize_text_key(str(finding.get("title") or ""))

            placed = False
            if self.policy.merge_similar_findings:
                for bucket in buckets:
                    rep = bucket[0]
                    r_path, r_ls, r_le, _ = self._primary_evidence_coords(rep)
                    r_cat = str(rep.get("category") or "other").strip().lower()
                    r_title = _normalize_text_key(str(rep.get("title") or ""))
                    same_file = bool(path and path == r_path)
                    near_lines = self._lines_overlap_or_near(ls, le, r_ls, r_le, tolerance=5)
                    if same_file and near_lines and (cat == r_cat or title_key == r_title):
                        bucket.append(finding)
                        placed = True
                        break
            if not placed:
                buckets.append([finding])

        groups: List[MergedFindingGroup] = []
        for bucket in buckets:
            # Sort bucket deterministically by severity desc, confidence desc, finding_id asc
            ordered = sorted(
                bucket,
                key=lambda f: (
                    -SEVERITY_RANK.get(str(f.get("severity") or "info").lower(), 1),
                    -float(f.get("confidence", 0.0)),
                    str(f.get("finding_id") or ""),
                ),
            )
            rep = ordered[0]
            primary_file, ls, le, _ = self._primary_evidence_coords(rep)
            min_ls = ls
            max_le = le
            all_evidence: List[Dict[str, Any]] = []
            seen_ev_keys: set[Tuple[str, str, int, int]] = set()
            rev_ids: List[str] = []
            hashes: set[str] = set()
            finding_ids: List[str] = []
            observer_ids: List[str] = []
            suggesting_observers: List[str] = []
            actions: List[str] = []
            earliest_seq = 10**12

            for f in ordered:
                fid = str(f.get("finding_id") or "").strip()
                actor = str(f.get("actor_id") or f.get("observer_id") or "").strip().lower()
                if fid and fid not in finding_ids:
                    finding_ids.append(fid)
                if actor and actor not in observer_ids:
                    observer_ids.append(actor)
                if f.get("suggest_live_request") and actor and actor not in suggesting_observers:
                    suggesting_observers.append(actor)
                for s_actor in sorted(suggested_by.get(fid, set())):
                    if s_actor not in suggesting_observers:
                        suggesting_observers.append(s_actor)

                rec_act = _truncate_text(f.get("recommended_change"), 500)
                if rec_act and rec_act not in actions:
                    actions.append(rec_act)
                seq_val = int(f.get("event_seq") or 0)
                if seq_val < earliest_seq:
                    earliest_seq = seq_val

                for ev in f.get("evidence") or []:
                    if not isinstance(ev, Mapping):
                        continue
                    epath = str(ev.get("file") or "").replace("\\", "/")
                    erev = str(ev.get("revision_id") or "")
                    ehash = str(ev.get("content_hash") or "")
                    els = int(ev.get("line_start") or 1)
                    ele = int(ev.get("line_end") or els)
                    if epath == primary_file:
                        min_ls = min(min_ls, els)
                        max_le = max(max_le, ele)
                    ekey = (epath, erev, els, ele)
                    if ekey not in seen_ev_keys:
                        seen_ev_keys.add(ekey)
                        all_evidence.append(dict(ev))
                    if erev and erev not in rev_ids:
                        rev_ids.append(erev)
                    if ehash:
                        hashes.add(ehash)

            category = str(rep.get("category") or "other").strip().lower()
            severity = str(rep.get("severity") or "medium").strip().lower()
            confidence = max(float(f.get("confidence", 0.0)) for f in ordered)
            line_bucket = min_ls // 10
            dedupe_material = "|".join([
                str(phase_id),
                primary_file,
                category,
                str(line_bucket),
                ",".join(sorted(hashes)),
            ])
            dedupe_key = f"grp-{_sha256_short(dedupe_material)}"
            conflicts = self._detect_conflicts(ordered, messages)

            groups.append(
                MergedFindingGroup(
                    dedupe_key=dedupe_key,
                    phase_id=phase_id,
                    primary_file=primary_file,
                    line_start=min_ls,
                    line_end=max_le,
                    category=category,
                    severity=severity,
                    confidence=confidence,
                    title=_truncate_text(rep.get("title"), 180),
                    summary=_truncate_text(rep.get("description"), 600),
                    recommended_actions=actions[:3],
                    finding_ids=finding_ids,
                    observer_ids=observer_ids,
                    suggesting_observers=suggesting_observers,
                    evidence=all_evidence[:6],
                    evidence_revision_ids=rev_ids,
                    earliest_event_seq=0 if earliest_seq == 10**12 else earliest_seq,
                    conflict_reasons=conflicts,
                )
            )

        # Priority order: severity desc -> observer agreement desc -> confidence desc -> earliest seq asc
        groups.sort(
            key=lambda g: (
                -SEVERITY_RANK.get(g.severity, 1),
                -len(g.observer_ids),
                -g.confidence,
                g.earliest_event_seq,
                g.dedupe_key,
            )
        )
        return groups

    # ------------------------------------------------------------------
    # Compact Prompt Assembly
    # ------------------------------------------------------------------
    def build_compact_prompt(self, group: MergedFindingGroup) -> str:
        lines: List[str] = [
            f"[{group.severity.upper()} | {group.category}] {group.title}",
            f"Summary: {group.summary}",
        ]
        if group.recommended_actions:
            lines.append("Recommended action:")
            for act in group.recommended_actions:
                lines.append(f"- {act}")
        if group.evidence:
            lines.append("Evidence:")
            for ev in group.evidence[:4]:
                lines.append(
                    f"- {ev.get('file')}:{ev.get('line_start')}-{ev.get('line_end')} "
                    f"(rev={ev.get('revision_id')}, hash={str(ev.get('content_hash') or '')[:12]})"
                )
        lines.append(
            f"Reviewers: {', '.join(group.observer_ids)} | Findings: {', '.join(group.finding_ids)}"
        )
        lines.append(
            "Verify this against the current workspace files before applying changes, then run phase checks."
        )
        return _truncate_text("\n".join(lines), self.policy.max_prompt_chars)

    # ------------------------------------------------------------------
    # Authority Evaluation
    # ------------------------------------------------------------------
    def _evaluate_authority(
        self,
        group: MergedFindingGroup,
        *,
        primary_available: bool,
    ) -> Tuple[str, str, Optional[str]]:
        """
        Return (status, reason, owner_actor_id) where status is one of:
        'approved', 'awaiting_user_authorization', 'pending_manual_approval', 'rejected'.
        """
        mode = self.policy.authority_mode
        if mode == AUTHORITY_MODE_DISABLED:
            return "rejected", "authority_disabled", None

        # Anti-Loop Layer 1: Cosmetic / style / nitpick categories never block phase completion
        if self.policy.block_cosmetic_findings and group.category in NON_BLOCKING_COSMETIC_CATEGORIES:
            return "rejected", f"non_blocking_cosmetic_nitpick:{group.category}", None

        # Anti-Loop Layer 5: Previously dismissed (file + line_bucket + category) signature stays dismissed
        dismissed_map = self._state.get("dismissed_signatures") or {}
        sig_key = f"{group.phase_id}|{group.primary_file}|{group.line_start // 10}|{group.category}"
        if sig_key in dismissed_map:
            return "rejected", f"previously_dismissed_signature:{sig_key}", None

        # Minimum severity & confidence gate
        if SEVERITY_RANK.get(group.severity, 1) < SEVERITY_RANK.get(self.policy.min_severity, 3):
            return "rejected", f"below_min_severity:{group.severity}<{self.policy.min_severity}", None
        if group.confidence < self.policy.min_confidence:
            return "rejected", f"below_min_confidence:{group.confidence:.2f}<{self.policy.min_confidence:.2f}", None

        if mode == AUTHORITY_MODE_USER_ONLY:
            return "awaiting_user_authorization", "user_only_policy", None

        if mode == AUTHORITY_MODE_MANUAL_APPROVAL:
            return "pending_manual_approval", "manual_approval_required", None

        if mode == AUTHORITY_MODE_SINGLE_OWNER:
            owner = self.policy.primary_owner
            if owner and (owner in group.observer_ids or owner in group.suggesting_observers):
                return "approved", "single_owner_authorized", owner
            return "rejected", f"not_authorized_by_primary_owner:{owner}", None

        if mode == AUTHORITY_MODE_PRIMARY_WITH_FALLBACK:
            primary = self.policy.primary_owner
            fallback = self.policy.fallback_owner
            if primary and (primary in group.observer_ids or primary in group.suggesting_observers):
                return "approved", "primary_owner_authorized", primary
            if not primary_available and fallback and (
                fallback in group.observer_ids or fallback in group.suggesting_observers
            ):
                return "approved", "fallback_owner_authorized", fallback
            if primary_available:
                return "rejected", f"primary_owner_required_while_available:{primary}", None
            return "rejected", f"fallback_owner_not_present:{fallback}", None

        if mode == AUTHORITY_MODE_CONSENSUS:
            distinct_count = len(set(group.observer_ids))
            if distinct_count >= self.policy.min_consensus_observers:
                return "approved", f"consensus_reached:{distinct_count}", "arbiter:consensus"
            return (
                "rejected",
                f"insufficient_consensus:{distinct_count}<{self.policy.min_consensus_observers}",
                None,
            )

        if mode == AUTHORITY_MODE_COORDINATOR_ONLY:
            return "approved", "coordinator_policy_approved", "arbiter:coordinator"

        return "rejected", f"unknown_authority_mode:{mode}", None

    # ------------------------------------------------------------------
    # Main Arbitration Entrypoint
    # ------------------------------------------------------------------
    def arbitrate(
        self,
        *,
        phase_id: int,
        findings: Sequence[Mapping[str, Any]],
        messages: Sequence[Mapping[str, Any]] = (),
        suggestions: Sequence[Mapping[str, Any]] = (),
        in_flight_observer_count: int = 0,
        primary_available: bool = True,
        now_utc: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Evaluate current Review Room findings and return at most ONE approved decision
        (enforcing single-writer max-1-in-flight) plus full diagnostics for all groups.
        """
        now = _utc_now(now_utc)
        with self._lock:
            resolved_fids = set(self._state.get("resolved_finding_ids") or [])
            rejected_fids = set(self._state.get("rejected_finding_ids") or [])
            delivered_dedupes: Dict[str, Any] = dict(self._state.get("delivered_dedupe_keys") or {})

            valid_findings: List[Mapping[str, Any]] = []
            stale_finding_ids: List[str] = []
            latest_rev_ts_by_fid: Dict[str, Optional[datetime]] = {}

            for item in findings:
                if not isinstance(item, Mapping) or item.get("kind") != "finding":
                    continue
                fid = str(item.get("finding_id") or "").strip()
                if not fid or fid in resolved_fids or fid in rejected_fids:
                    continue
                if item.get("status") == "stale":
                    stale_finding_ids.append(fid)
                    continue
                is_cur, _, rev_ts = self.verify_evidence_current(item.get("evidence") or [])
                if not is_cur:
                    stale_finding_ids.append(fid)
                    continue
                valid_findings.append(item)
                latest_rev_ts_by_fid[fid] = rev_ts

            if stale_finding_ids:
                known_stale = set(self._state.get("stale_finding_ids") or [])
                known_stale.update(stale_finding_ids)
                self._state["stale_finding_ids"] = sorted(known_stale)

            groups = self._build_groups(phase_id, valid_findings, suggestions, messages)
            decisions: List[ArbitrationDecision] = []
            selected: Optional[ArbitrationDecision] = None

            phase_key = str(phase_id)
            phase_count = int((self._state.get("phase_request_counts") or {}).get(phase_key, 0))
            project_count = int(self._state.get("total_project_requests", 0))
            last_delivery = _parse_iso(self._state.get("last_delivery_utc"))
            obs_phase_counts: Dict[str, int] = dict(self._state.get("observer_phase_request_counts") or {})

            for group in groups:
                # Skip already-delivered dedupe key for this exact revision hash set
                if group.dedupe_key in delivered_dedupes:
                    decisions.append(
                        ArbitrationDecision(
                            decision_id=f"dec-{uuid.uuid4().hex[:12]}",
                            status="rejected",
                            reason="already_delivered_dedupe_key",
                            dedupe_key=group.dedupe_key,
                            phase_id=phase_id,
                            priority=group.severity,
                            authority_policy_id=self.policy.policy_id,
                            finding_ids=group.finding_ids,
                            observer_ids=group.observer_ids,
                            evidence_revision_ids=group.evidence_revision_ids,
                            title=group.title,
                            prompt=self.build_compact_prompt(group),
                            delivery_policy=self.policy.delivery_policy,
                        )
                    )
                    continue

                compact_prompt = self.build_compact_prompt(group)

                # Conflict detection -> escalate to needs_user_decision
                if group.has_conflict:
                    dec = ArbitrationDecision(
                        decision_id=f"prop-{_sha256_short(group.dedupe_key + ':conflict')}",
                        status="needs_user_decision",
                        reason="conflicting_observer_recommendations",
                        dedupe_key=group.dedupe_key,
                        phase_id=phase_id,
                        priority=group.severity,
                        authority_policy_id=self.policy.policy_id,
                        finding_ids=group.finding_ids,
                        observer_ids=group.observer_ids,
                        evidence_revision_ids=group.evidence_revision_ids,
                        title=group.title,
                        prompt=compact_prompt,
                        delivery_policy=self.policy.delivery_policy,
                        conflict_reasons=list(group.conflict_reasons),
                    )
                    self._state["proposals"][dec.decision_id] = dec.to_dict()
                    decisions.append(dec)
                    continue

                auth_status, auth_reason, owner_id = self._evaluate_authority(
                    group, primary_available=primary_available
                )
                if auth_status in ("awaiting_user_authorization", "pending_manual_approval"):
                    dec = ArbitrationDecision(
                        decision_id=f"prop-{_sha256_short(group.dedupe_key + ':' + auth_status)}",
                        status=auth_status,
                        reason=auth_reason,
                        dedupe_key=group.dedupe_key,
                        phase_id=phase_id,
                        priority=group.severity,
                        authority_policy_id=self.policy.policy_id,
                        finding_ids=group.finding_ids,
                        observer_ids=group.observer_ids,
                        evidence_revision_ids=group.evidence_revision_ids,
                        title=group.title,
                        prompt=compact_prompt,
                        delivery_policy=self.policy.delivery_policy,
                        owner_actor_id=owner_id,
                    )
                    self._state["proposals"][dec.decision_id] = dec.to_dict()
                    decisions.append(dec)
                    continue

                if auth_status != "approved":
                    decisions.append(
                        ArbitrationDecision(
                            decision_id=f"dec-{uuid.uuid4().hex[:12]}",
                            status="rejected",
                            reason=auth_reason,
                            dedupe_key=group.dedupe_key,
                            phase_id=phase_id,
                            priority=group.severity,
                            authority_policy_id=self.policy.policy_id,
                            finding_ids=group.finding_ids,
                            observer_ids=group.observer_ids,
                            evidence_revision_ids=group.evidence_revision_ids,
                            title=group.title,
                            prompt=compact_prompt,
                            delivery_policy=self.policy.delivery_policy,
                            owner_actor_id=owner_id,
                        )
                    )
                    continue

                # Anti-flood & single-writer gates
                defer_reason: Optional[str] = None
                if self.is_paused:
                    defer_reason = "observer_requests_paused"
                elif selected is not None or in_flight_observer_count >= self.policy.max_in_flight:
                    defer_reason = "max_in_flight_reached"
                elif project_count >= self.policy.max_requests_per_project:
                    defer_reason = "project_request_budget_exhausted"
                elif phase_count >= self.policy.max_requests_per_phase:
                    defer_reason = "phase_request_budget_exhausted"
                elif owner_id and owner_id.startswith("observer:"):
                    obs_key = f"{phase_key}:{owner_id}"
                    if int(obs_phase_counts.get(obs_key, 0)) >= self.policy.per_observer_max_requests_per_phase:
                        defer_reason = f"observer_phase_quota_exhausted:{owner_id}"

                if defer_reason is None and last_delivery is not None and self.policy.cooldown_seconds > 0:
                    elapsed = (now - last_delivery).total_seconds()
                    if elapsed < self.policy.cooldown_seconds:
                        defer_reason = f"cooldown_active:{self.policy.cooldown_seconds - elapsed:.1f}s"

                if defer_reason is None and self.policy.debounce_seconds > 0:
                    group_rev_ts = [
                        latest_rev_ts_by_fid.get(fid)
                        for fid in group.finding_ids
                        if latest_rev_ts_by_fid.get(fid) is not None
                    ]
                    if group_rev_ts:
                        newest_rev = max(group_rev_ts)  # type: ignore[type-var]
                        since_write = (now - newest_rev).total_seconds()
                        if since_write < self.policy.debounce_seconds:
                            defer_reason = f"debounce_active:{self.policy.debounce_seconds - since_write:.1f}s"

                if defer_reason is not None:
                    decisions.append(
                        ArbitrationDecision(
                            decision_id=f"dec-{uuid.uuid4().hex[:12]}",
                            status="deferred",
                            reason=defer_reason,
                            dedupe_key=group.dedupe_key,
                            phase_id=phase_id,
                            priority=group.severity,
                            authority_policy_id=self.policy.policy_id,
                            finding_ids=group.finding_ids,
                            observer_ids=group.observer_ids,
                            evidence_revision_ids=group.evidence_revision_ids,
                            title=group.title,
                            prompt=compact_prompt,
                            delivery_policy=self.policy.delivery_policy,
                            owner_actor_id=owner_id,
                        )
                    )
                    continue

                approved = ArbitrationDecision(
                    decision_id=f"dec-{uuid.uuid4().hex[:12]}",
                    status="approved",
                    reason=auth_reason,
                    dedupe_key=group.dedupe_key,
                    phase_id=phase_id,
                    priority=group.severity,
                    authority_policy_id=self.policy.policy_id,
                    finding_ids=group.finding_ids,
                    observer_ids=group.observer_ids,
                    evidence_revision_ids=group.evidence_revision_ids,
                    title=group.title,
                    prompt=compact_prompt,
                    delivery_policy=self.policy.delivery_policy,
                    owner_actor_id=owner_id,
                )
                selected = approved
                decisions.append(approved)

            self._save_state_locked()
            return {
                "ok": True,
                "phase_id": phase_id,
                "authority_mode": self.policy.authority_mode,
                "paused": self.is_paused,
                "selected": selected.to_dict() if selected is not None else None,
                "decisions": [d.to_dict() for d in decisions],
                "stale_finding_ids": stale_finding_ids,
                "merged_group_count": len(groups),
            }

    # ------------------------------------------------------------------
    # State Recording, Manual Approvals & Resolution Tracking
    # ------------------------------------------------------------------
    def record_enqueued(
        self,
        decision: Mapping[str, Any],
        *,
        request_id: str,
        now_utc: Optional[datetime] = None,
    ) -> None:
        now_iso = _utc_iso(now_utc)
        with self._lock:
            phase_key = str(decision.get("phase_id", "active"))
            self._state["last_delivery_utc"] = now_iso
            self._state["total_project_requests"] = int(self._state.get("total_project_requests", 0)) + 1
            p_counts = dict(self._state.get("phase_request_counts") or {})
            p_counts[phase_key] = int(p_counts.get(phase_key, 0)) + 1
            self._state["phase_request_counts"] = p_counts

            owner = str(decision.get("owner_actor_id") or "")
            if owner.startswith("observer:"):
                o_counts = dict(self._state.get("observer_phase_request_counts") or {})
                okey = f"{phase_key}:{owner}"
                o_counts[okey] = int(o_counts.get(okey, 0)) + 1
                self._state["observer_phase_request_counts"] = o_counts

            dedupe_key = str(decision.get("dedupe_key") or "")
            if dedupe_key:
                delivered = dict(self._state.get("delivered_dedupe_keys") or {})
                delivered[dedupe_key] = {
                    "request_id": request_id,
                    "timestamp_utc": now_iso,
                    "finding_ids": list(decision.get("finding_ids") or []),
                }
                self._state["delivered_dedupe_keys"] = delivered

            req_map = dict(self._state.get("request_to_findings") or {})
            req_map[request_id] = list(decision.get("finding_ids") or [])
            self._state["request_to_findings"] = req_map

            dec_id = str(decision.get("decision_id") or "")
            if dec_id and dec_id in self._state.get("proposals", {}):
                self._state["proposals"].pop(dec_id, None)

            self._save_state_locked()
            self._append_audit_locked({
                "kind": "request_enqueued",
                "request_id": request_id,
                "decision_id": dec_id,
                "dedupe_key": dedupe_key,
                "phase_id": decision.get("phase_id"),
                "priority": decision.get("priority"),
                "finding_ids": list(decision.get("finding_ids") or []),
                "owner_actor_id": owner or None,
                "authority_policy_id": decision.get("authority_policy_id"),
            })

    def approve_proposal(
        self,
        proposal_id: str,
        *,
        approver_id: str = "user",
    ) -> Tuple[Optional[Dict[str, Any]], str]:
        """Explicitly approve a queued proposal after revalidating its evidence freshness."""
        pid = str(proposal_id or "").strip()
        with self._lock:
            proposal = (self._state.get("proposals") or {}).get(pid)
            if not isinstance(proposal, dict):
                return None, "proposal_not_found"
            is_cur, reason = self.are_revision_ids_current(proposal.get("evidence_revision_ids") or [])
            if not is_cur:
                self._state["proposals"].pop(pid, None)
                known_stale = set(self._state.get("stale_finding_ids") or [])
                known_stale.update(str(f) for f in (proposal.get("finding_ids") or []))
                self._state["stale_finding_ids"] = sorted(known_stale)
                self._save_state_locked()
                self._append_audit_locked({
                    "kind": "proposal_rejected_stale",
                    "proposal_id": pid,
                    "approver_id": approver_id,
                    "reason": reason,
                })
                return None, f"stale_evidence:{reason}"
            approved = dict(proposal)
            approved["status"] = "approved"
            approved["reason"] = f"manually_approved_by:{approver_id}"
            approved["owner_actor_id"] = approver_id
            # Override manual delivery policy so approved request delivers at next safe tool boundary
            if approved.get("delivery_policy") == "manual":
                approved["delivery_policy"] = "safe_tool_boundary"
            return approved, "approved"

    def get_proposal(self, proposal_id: str) -> Optional[Dict[str, Any]]:
        """Return a defensive copy of one pending proposal for audit provenance."""
        pid = str(proposal_id or "").strip()
        with self._lock:
            proposal = (self._state.get("proposals") or {}).get(pid)
            return copy.deepcopy(proposal) if isinstance(proposal, dict) else None

    def reject_proposal(
        self,
        proposal_id: str,
        *,
        approver_id: str = "user",
        reason: str = "rejected_by_user",
        pending_journal_event: Optional[Mapping[str, Any]] = None,
    ) -> bool:
        pid = str(proposal_id or "").strip()
        with self._lock:
            proposal = (self._state.get("proposals") or {}).pop(pid, None)
            if not isinstance(proposal, dict):
                return False
            rejected = set(self._state.get("rejected_finding_ids") or [])
            rejected.update(str(f) for f in (proposal.get("finding_ids") or []))
            self._state["rejected_finding_ids"] = sorted(rejected)
            if isinstance(pending_journal_event, Mapping):
                idem_key = str(pending_journal_event.get("idempotency_key") or "").strip()
                if idem_key:
                    outbox = list(self._state.get("pending_journal_events") or [])
                    if not any(
                        isinstance(item, dict) and str(item.get("idempotency_key") or "").strip() == idem_key
                        for item in outbox
                    ):
                        outbox.append(copy.deepcopy(dict(pending_journal_event)))
                        self._state["pending_journal_events"] = outbox
            self._save_state_locked()
            self._append_audit_locked({
                "kind": "proposal_rejected",
                "proposal_id": pid,
                "approver_id": approver_id,
                "reason": reason,
                "finding_ids": list(proposal.get("finding_ids") or []),
            })
            return True

    def list_pending_journal_events(self) -> List[Dict[str, Any]]:
        """Return defensive copies of pending ActivityJournal outbox records."""
        with self._lock:
            raw = self._state.get("pending_journal_events") or []
            return [copy.deepcopy(item) for item in raw if isinstance(item, dict)]

    def enqueue_pending_journal_event(self, event_record: Mapping[str, Any]) -> bool:
        """Persist a journal outbox event idempotently by `idempotency_key`."""
        idem_key = str(event_record.get("idempotency_key") or "").strip()
        if not idem_key:
            return False
        with self._lock:
            outbox = list(self._state.get("pending_journal_events") or [])
            if any(
                isinstance(item, dict) and str(item.get("idempotency_key") or "").strip() == idem_key
                for item in outbox
            ):
                return False
            outbox.append(copy.deepcopy(dict(event_record)))
            self._state["pending_journal_events"] = outbox
            self._save_state_locked()
            return True

    def ack_pending_journal_event(self, idempotency_key: str) -> bool:
        """Remove a successfully journaled outbox event by `idempotency_key`."""
        clean_key = str(idempotency_key or "").strip()
        if not clean_key:
            return False
        with self._lock:
            outbox = list(self._state.get("pending_journal_events") or [])
            remaining = [
                item for item in outbox
                if not (isinstance(item, dict) and str(item.get("idempotency_key") or "").strip() == clean_key)
            ]
            if len(remaining) == len(outbox):
                return False
            self._state["pending_journal_events"] = remaining
            self._save_state_locked()
            return True

    def mark_requests_resolved(self, request_ids: Sequence[str]) -> List[str]:
        resolved_findings: List[str] = []
        with self._lock:
            req_map: Dict[str, List[str]] = dict(self._state.get("request_to_findings") or {})
            known_resolved = set(self._state.get("resolved_finding_ids") or [])
            changed = False
            for rid in request_ids:
                clean = str(rid or "").strip()
                fids = req_map.get(clean)
                if not fids:
                    continue
                for fid in fids:
                    if fid not in known_resolved:
                        known_resolved.add(fid)
                        resolved_findings.append(fid)
                        changed = True
                self._append_audit_locked({
                    "kind": "request_resolved",
                    "request_id": clean,
                    "finding_ids": list(fids),
                })
            if changed:
                self._state["resolved_finding_ids"] = sorted(known_resolved)
                self._save_state_locked()
            return resolved_findings

    def get_status_board(self) -> Dict[str, Any]:
        with self._lock:
            proposals = list((self._state.get("proposals") or {}).values())
            needs_user = [p for p in proposals if p.get("status") == "needs_user_decision"]
            pending_manual = [
                p for p in proposals if p.get("status") in ("pending_manual_approval", "awaiting_user_authorization")
            ]
            request_to_findings = self._state.get("request_to_findings") or {}
            promoted_finding_ids = sorted({
                str(fid)
                for finding_ids in request_to_findings.values()
                for fid in (finding_ids or [])
                if str(fid)
            })
            return {
                "schema_version": ARBITER_SCHEMA_VERSION,
                "policy": self.policy.to_dict(),
                "paused": self.is_paused,
                "last_delivery_utc": self._state.get("last_delivery_utc"),
                "total_project_requests": int(self._state.get("total_project_requests", 0)),
                "phase_request_counts": dict(self._state.get("phase_request_counts") or {}),
                "delivered_count": len(self._state.get("delivered_dedupe_keys") or {}),
                "promoted_finding_ids": promoted_finding_ids,
                "promoted_request_count": len(request_to_findings),
                "resolved_finding_ids": list(self._state.get("resolved_finding_ids") or []),
                "rejected_finding_ids": list(self._state.get("rejected_finding_ids") or []),
                "stale_finding_ids": list(self._state.get("stale_finding_ids") or []),
                "needs_user_decision": needs_user,
                "pending_proposals": pending_manual,
            }
