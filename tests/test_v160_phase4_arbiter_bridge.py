"""Phase 4 tests: FindingArbiter, ReviewLiveRequestBridge, authority modes & anti-flood controls."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from lapo.config import RuntimeConfig
from lapo.core.live_request_manager import LiveRequestManager
from lapo.core.orchestrator_session import inject_live_requests_if_any
from lapo.events import EventBus, EventType
from lapo.models import LiveUserRequest
from lapo.review.arbiter import (
    AUTHORITY_MODE_CONSENSUS,
    AUTHORITY_MODE_COORDINATOR_ONLY,
    AUTHORITY_MODE_DISABLED,
    AUTHORITY_MODE_MANUAL_APPROVAL,
    AUTHORITY_MODE_PRIMARY_WITH_FALLBACK,
    AUTHORITY_MODE_SINGLE_OWNER,
    AUTHORITY_MODE_USER_ONLY,
    ArbiterPolicy,
    FindingArbiter,
)
from lapo.review.bridge import ReviewLiveRequestBridge
from lapo.review.journal import ActivityJournal
from lapo.review.policy import ReviewPolicy
from lapo.review.room import ReviewRoom


@dataclass
class _DummyPrincipal:
    actor_id: str
    role: str = "observer"

    def has_permission(self, _perm: str) -> bool:
        return True


def _make_review_env(
    tmp_path: Path,
    arbiter_policy: Optional[ArbiterPolicy] = None,
    *,
    independent_first: bool = False,
) -> Tuple[RuntimeConfig, EventBus, ActivityJournal, ReviewRoom, LiveRequestManager, ReviewLiveRequestBridge]:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = RuntimeConfig(workspace_dir=ws)
    cfg.ensure_orchestrator_dirs()
    bus = EventBus()
    journal = ActivityJournal(
        cfg.orchestrator_dir / "review_journal",
        project_id=ws.name,
        run_id="run_test_p4",
    )

    review_policy = ReviewPolicy.from_dict({
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:gpt", "observer:gemini"],
            "review_room": {
                "enabled": True,
                "independent_first": independent_first,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "observers": {
                "gpt": {
                    "enabled": True,
                    "can_read_source": True,
                    "can_submit_findings": True,
                    "can_discuss": True,
                    "can_suggest_live_requests": True,
                    "allowed_paths": ["**"],
                },
                "gemini": {
                    "enabled": True,
                    "can_read_source": True,
                    "can_submit_findings": True,
                    "can_discuss": True,
                    "can_suggest_live_requests": True,
                    "allowed_paths": ["**"],
                },
            },
        }
    })
    room = ReviewRoom(
        cfg.orchestrator_dir / "review_room",
        journal=journal,
        policy=review_policy,
        project_id=ws.name,
        run_id="run_test_p4",
        phase_id=1,
    )
    lrm = LiveRequestManager(cfg, event_bus=bus)
    arbiter = FindingArbiter(
        cfg.orchestrator_dir / "review_arbiter",
        journal=journal,
        policy=arbiter_policy or ArbiterPolicy(),
    )
    bridge = ReviewLiveRequestBridge(
        review_room_dir=cfg.orchestrator_dir / "review_room",
        arbiter=arbiter,
        live_request_manager=lrm,
        journal=journal,
    )
    return cfg, bus, journal, room, lrm, bridge


def _record_file_revision(
    journal: ActivityJournal,
    rel_path: str,
    content: str,
    *,
    phase_id: int = 1,
) -> Tuple[int, str, str]:
    rev = journal.record_file_revision(
        rel_path,
        operation="write",
        new_content=content,
        phase_id=phase_id,
        actor_id="executor:local",
        source="phase4_test",
        emit_event=True,
    )
    return journal.last_event_seq, rev.file_revision_id, rev.content_hash


def _submit_finding(
    room: ReviewRoom,
    actor_id: str,
    *,
    event_seq: int,
    file_path: str,
    revision_id: str,
    content_hash: str,
    title: str = "Relative path ignores workspace root",
    description: str = "Loader joins path against process cwd instead of workspace root.",
    category: str = "correctness",
    severity: str = "high",
    confidence: float = 0.9,
    line_start: int = 1,
    line_end: int = 1,
    recommended_change: str = "Use workspace_root.joinpath(rel_path) for safe resolution.",
    suggest_live_request: bool = True,
    idempotency_key: str = "k1",
) -> Dict[str, Any]:
    principal = _DummyPrincipal(actor_id=actor_id)
    profile = room.policy.observer_policy(actor_id)
    assert profile is not None
    res = room.submit_review(
        principal,
        profile,
        finding={
            "event_seq": event_seq,
            "category": category,
            "severity": severity,
            "confidence": confidence,
            "title": title,
            "description": description,
            "recommended_change": recommended_change,
            "suggest_live_request": suggest_live_request,
            "evidence": [
                {
                    "file": file_path,
                    "revision_id": revision_id,
                    "content_hash": content_hash,
                    "line_start": line_start,
                    "line_end": line_end,
                }
            ],
        },
        no_findings=False,
        review_complete=False,
        idempotency_key=idempotency_key,
    )
    assert res["ok"], res
    return res["record"]


# ----------------------------------------------------------------------
# 1. Backward Compatibility & user_request.json Isolation
# ----------------------------------------------------------------------
def test_live_user_request_backward_compatibility():
    legacy_dict = {
        "request_id": "req-legacy-1",
        "phase": "2",
        "prompt": "Fix the button color",
        "timestamp": "2026-01-01T00:00:00Z",
        "source_file": "user_request.json",
        "archived_file": "",
        "delivered_to_model": True,
        "resolved": False,
        "resolved_at": None,
    }
    req = LiveUserRequest.from_dict(legacy_dict)
    assert req.origin_type == "user"
    assert req.finding_ids == []
    assert req.delivery_state == "delivered"
    assert req.delivery_policy == "safe_tool_boundary"

    serialized = req.to_dict()
    assert serialized["origin_type"] == "user"
    assert serialized["priority"] == "normal"


def test_arbiter_channel_never_touches_user_request_json(tmp_path: Path):
    policy = ArbiterPolicy(
        authority_mode=AUTHORITY_MODE_SINGLE_OWNER,
        primary_owner="observer:gpt",
        cooldown_seconds=0,
    )
    cfg, _bus, journal, room, lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/loader.py", "def load(): pass\n")
    _submit_finding(room, "observer:gpt", event_seq=seq, file_path="src/loader.py", revision_id=rev_id, content_hash=chash)

    res = bridge.evaluate_and_enqueue(phase_id=1, run_id="run_test_p4")
    assert res["enqueued_request"] is not None
    assert not lrm.canonical_request_file.exists()

    # User request submitted separately must coexist cleanly and deliver regardless of observer state
    lrm.canonical_request_file.parent.mkdir(parents=True, exist_ok=True)
    lrm.canonical_request_file.write_text(
        json.dumps({"request_id": "user-1", "phase": "1", "prompt": "Also log errors"}),
        encoding="utf-8",
    )
    lrm.poll_once()
    batch = lrm.pop_undelivered_for_phase(1, boundary="safe_tool_boundary")
    ids = {r.request_id for r in batch}
    assert "user-1" in ids
    assert res["enqueued_request"]["request_id"] in ids


# ----------------------------------------------------------------------
# 2. All 7 Authority Modes
# ----------------------------------------------------------------------
def test_authority_mode_user_only_creates_proposal_and_allows_explicit_approval(tmp_path: Path):
    policy = ArbiterPolicy(authority_mode=AUTHORITY_MODE_USER_ONLY, cooldown_seconds=0)
    _cfg, _bus, journal, room, lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/a.py", "x = 1\n")
    _submit_finding(room, "observer:gpt", event_seq=seq, file_path="src/a.py", revision_id=rev_id, content_hash=chash)

    res = bridge.evaluate_and_enqueue(phase_id=1)
    assert res["enqueued_request"] is None
    assert res["arbitration"]["decisions"][0]["status"] == "awaiting_user_authorization"
    proposal_id = res["arbitration"]["decisions"][0]["decision_id"]

    # Explicit user approval enqueues it
    approved = bridge.approve_proposal_and_enqueue(proposal_id, approver_id="user:mohsen")
    assert approved["ok"] is True
    assert approved["enqueued_request"]["origin_actor_id"] == "user:mohsen"
    assert lrm.has_in_flight_observer_request(1)


def test_authority_mode_single_owner_blocks_non_owner(tmp_path: Path):
    policy = ArbiterPolicy(
        authority_mode=AUTHORITY_MODE_SINGLE_OWNER,
        primary_owner="observer:gpt",
        cooldown_seconds=0,
    )
    _cfg, _bus, journal, room, _lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/a.py", "x = 1\n")
    _submit_finding(
        room, "observer:gemini", event_seq=seq, file_path="src/a.py", revision_id=rev_id, content_hash=chash, idempotency_key="g1"
    )

    res = bridge.evaluate_and_enqueue(phase_id=1)
    assert res["enqueued_request"] is None
    assert "not_authorized_by_primary_owner" in res["arbitration"]["decisions"][0]["reason"]


def test_authority_mode_primary_with_fallback(tmp_path: Path):
    policy = ArbiterPolicy(
        authority_mode=AUTHORITY_MODE_PRIMARY_WITH_FALLBACK,
        primary_owner="observer:gpt",
        fallback_owner="observer:gemini",
        cooldown_seconds=0,
    )
    _cfg, _bus, journal, room, _lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/a.py", "x = 1\n")
    _submit_finding(
        room, "observer:gemini", event_seq=seq, file_path="src/a.py", revision_id=rev_id, content_hash=chash, idempotency_key="g1"
    )

    # Primary available -> fallback blocked
    r1 = bridge.evaluate_and_enqueue(phase_id=1, primary_available=True)
    assert r1["enqueued_request"] is None
    assert "primary_owner_required_while_available" in r1["arbitration"]["decisions"][0]["reason"]

    # Primary unavailable -> fallback authorized
    r2 = bridge.evaluate_and_enqueue(phase_id=1, primary_available=False)
    assert r2["enqueued_request"] is not None
    assert r2["enqueued_request"]["origin_actor_id"] == "observer:gemini"


def test_authority_mode_consensus_requires_two_distinct_observers(tmp_path: Path):
    policy = ArbiterPolicy(
        authority_mode=AUTHORITY_MODE_CONSENSUS,
        min_consensus_observers=2,
        cooldown_seconds=0,
    )
    _cfg, _bus, journal, room, _lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/a.py", "x = 1\n")
    f1 = _submit_finding(
        room, "observer:gpt", event_seq=seq, file_path="src/a.py", revision_id=rev_id, content_hash=chash, idempotency_key="k1"
    )

    r1 = bridge.evaluate_and_enqueue(phase_id=1)
    assert r1["enqueued_request"] is None
    assert "insufficient_consensus" in r1["arbitration"]["decisions"][0]["reason"]

    # Second observer corroborates same root cause -> merged & approved
    f2 = _submit_finding(
        room, "observer:gemini", event_seq=seq, file_path="src/a.py", revision_id=rev_id, content_hash=chash, line_start=1, line_end=1, idempotency_key="k2"
    )
    r2 = bridge.evaluate_and_enqueue(phase_id=1)
    assert r2["enqueued_request"] is not None
    assert set(r2["enqueued_request"]["finding_ids"]) == {f1["finding_id"], f2["finding_id"]}


def test_authority_mode_coordinator_manual_and_disabled(tmp_path: Path):
    # coordinator_only
    p_coord = ArbiterPolicy(authority_mode=AUTHORITY_MODE_COORDINATOR_ONLY, cooldown_seconds=0)
    _, _, j1, r1, _, b1 = _make_review_env(tmp_path / "coord", p_coord)
    seq, rev_id, chash = _record_file_revision(j1, "src/c.py", "y = 2\n")
    coord_finding = _submit_finding(
        r1, "observer:gemini", event_seq=seq, file_path="src/c.py", revision_id=rev_id, content_hash=chash
    )
    assert b1.evaluate_and_enqueue(phase_id=1)["enqueued_request"] is not None
    promoted_board = b1.get_status_board()
    assert promoted_board["promoted_finding_ids"] == [coord_finding["finding_id"]]
    assert promoted_board["promoted_request_count"] == 1

    # manual_approval + reject
    p_man = ArbiterPolicy(authority_mode=AUTHORITY_MODE_MANUAL_APPROVAL, cooldown_seconds=0)
    _, _, j2, r2, _, b2 = _make_review_env(tmp_path / "manual", p_man)
    seq2, rev_id2, chash2 = _record_file_revision(j2, "src/m.py", "z = 3\n")
    manual_finding = _submit_finding(
        r2, "observer:gpt", event_seq=seq2, file_path="src/m.py", revision_id=rev_id2, content_hash=chash2
    )
    res_man = b2.evaluate_and_enqueue(phase_id=1)
    assert res_man["enqueued_request"] is None
    assert res_man["arbitration"]["decisions"][0]["status"] == "pending_manual_approval"
    pid = res_man["arbitration"]["decisions"][0]["decision_id"]
    before_reject_seq = j2.last_event_seq
    assert b2.reject_proposal(pid, approver_id="user") is True
    assert j2.last_event_seq == before_reject_seq + 1
    rejected_events = j2.read_events(after_seq=before_reject_seq, observer_safe_only=True)["events"]
    assert len(rejected_events) == 1
    rejected_event = rejected_events[0]
    assert rejected_event["event_type"] == "arbiter.proposal.rejected"
    assert rejected_event["actor_id"] == "user"
    assert rejected_event["actor_role"] == "user"
    rejected_meta = rejected_event["metadata"]
    assert rejected_meta["proposal_id"] == pid
    assert rejected_meta["finding_id"] == manual_finding["finding_id"]
    assert rejected_meta["room_id"] == r2.room_id
    assert rejected_meta["phase"] == 1
    assert rejected_meta["authority_policy_id"] == b2.arbiter.policy.policy_id
    assert "prompt" not in rejected_meta and "message" not in rejected_meta
    # Rejected finding is never re-proposed
    res_after = b2.evaluate_and_enqueue(phase_id=1)
    assert res_after["arbitration"]["merged_group_count"] == 0

    # disabled
    p_dis = ArbiterPolicy(authority_mode=AUTHORITY_MODE_DISABLED, cooldown_seconds=0)
    _, _, j3, r3, _, b3 = _make_review_env(tmp_path / "disabled", p_dis)
    seq3, rev_id3, chash3 = _record_file_revision(j3, "src/d.py", "w = 4\n")
    _submit_finding(r3, "observer:gpt", event_seq=seq3, file_path="src/d.py", revision_id=rev_id3, content_hash=chash3)
    res_dis = b3.evaluate_and_enqueue(phase_id=1)
    assert res_dis["enqueued_request"] is None
    assert res_dis["arbitration"]["decisions"][0]["reason"] == "authority_disabled"


# ----------------------------------------------------------------------
# 3. Conflict Detection -> needs_user_decision
# ----------------------------------------------------------------------
def test_conflicting_recommendations_escalate_to_needs_user_decision(tmp_path: Path):
    policy = ArbiterPolicy(authority_mode=AUTHORITY_MODE_COORDINATOR_ONLY, cooldown_seconds=0)
    _cfg, _bus, journal, room, _lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/auth.py", "def check(): return True\n")

    _submit_finding(
        room,
        "observer:gpt",
        event_seq=seq,
        file_path="src/auth.py",
        revision_id=rev_id,
        content_hash=chash,
        recommended_change="Add strict token expiration check in check().",
        idempotency_key="c1",
    )
    _submit_finding(
        room,
        "observer:gemini",
        event_seq=seq,
        file_path="src/auth.py",
        revision_id=rev_id,
        content_hash=chash,
        recommended_change="Remove token expiration check from check().",
        idempotency_key="c2",
    )

    res = bridge.evaluate_and_enqueue(phase_id=1)
    assert res["enqueued_request"] is None
    dec = res["arbitration"]["decisions"][0]
    assert dec["status"] == "needs_user_decision"
    assert "opposing_recommended_changes" in dec["conflict_reasons"]
    board = bridge.get_status_board()
    assert len(board["needs_user_decision"]) == 1


# ----------------------------------------------------------------------
# 4. Stale Evidence Rejection & Pre-Delivery Superseding
# ----------------------------------------------------------------------
def test_stale_evidence_rejected_and_queued_request_superseded_on_file_change(tmp_path: Path):
    policy = ArbiterPolicy(authority_mode=AUTHORITY_MODE_COORDINATOR_ONLY, cooldown_seconds=0)
    _cfg, _bus, journal, room, lrm, bridge = _make_review_env(tmp_path, policy)
    seq1, rev1, hash1 = _record_file_revision(journal, "src/app.py", "v1\n")
    _submit_finding(room, "observer:gpt", event_seq=seq1, file_path="src/app.py", revision_id=rev1, content_hash=hash1)

    res = bridge.evaluate_and_enqueue(phase_id=1)
    req_id = res["enqueued_request"]["request_id"]
    assert lrm.has_in_flight_observer_request(1)

    # File changes before request is delivered -> queued request must be superseded
    _record_file_revision(journal, "src/app.py", "v2_fixed\n")
    superseded = bridge.revalidate_in_flight_requests(active_phase_id=1)
    assert req_id in superseded
    assert not lrm.has_in_flight_observer_request(1)


# ----------------------------------------------------------------------
# 5. Anti-Flood Controls (Max-1 In-Flight, Cooldown, Debounce, Budgets, Pause, Prompt Cap)
# ----------------------------------------------------------------------
def test_anti_flood_single_in_flight_cooldown_budget_and_pause(tmp_path: Path):
    policy = ArbiterPolicy(
        authority_mode=AUTHORITY_MODE_COORDINATOR_ONLY,
        cooldown_seconds=60.0,
        max_requests_per_phase=2,
        max_prompt_chars=300,
    )
    _cfg, _bus, journal, room, lrm, bridge = _make_review_env(tmp_path, policy)
    seq1, rev1, hash1 = _record_file_revision(journal, "src/f1.py", "a = 1\n")
    seq2, rev2, hash2 = _record_file_revision(journal, "src/f2.py", "b = 2\n")
    seq3, rev3, hash3 = _record_file_revision(journal, "src/f3.py", "c = 3\n")

    _submit_finding(
        room, "observer:gpt", event_seq=seq1, file_path="src/f1.py", revision_id=rev1, content_hash=hash1,
        severity="critical", description="Long description " * 40, idempotency_key="f1"
    )
    _submit_finding(
        room, "observer:gpt", event_seq=seq2, file_path="src/f2.py", revision_id=rev2, content_hash=hash2,
        severity="high", idempotency_key="f2"
    )
    _submit_finding(
        room, "observer:gpt", event_seq=seq3, file_path="src/f3.py", revision_id=rev3, content_hash=hash3,
        severity="medium", idempotency_key="f3"
    )

    t0 = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    # Pause blocks delivery
    bridge.pause()
    r_paused = bridge.evaluate_and_enqueue(phase_id=1, now_utc=t0)
    assert r_paused["enqueued_request"] is None
    assert r_paused["arbitration"]["decisions"][0]["reason"] == "observer_requests_paused"
    bridge.resume()

    # First evaluation enqueues ONLY the highest priority (critical) and caps prompt length
    r1 = bridge.evaluate_and_enqueue(phase_id=1, now_utc=t0)
    assert r1["enqueued_request"] is not None
    assert r1["enqueued_request"]["priority"] == "critical"
    assert len(r1["enqueued_request"]["prompt"]) <= 300
    assert len(lrm.get_in_flight_observer_requests(1)) == 1

    # While first is in-flight, second is deferred
    r2 = bridge.evaluate_and_enqueue(phase_id=1, now_utc=t0 + timedelta(seconds=120))
    assert r2["enqueued_request"] is None

    # Resolve first request
    req1_id = r1["enqueued_request"]["request_id"]
    accepted, _ = lrm.acknowledge_requests(1, [req1_id])
    assert accepted == [req1_id]
    bridge.on_requests_resolved(accepted)

    # Cooldown active at t0 + 10s -> deferred
    r_cool = bridge.evaluate_and_enqueue(phase_id=1, now_utc=t0 + timedelta(seconds=10))
    assert r_cool["enqueued_request"] is None
    assert r_cool["arbitration"]["decisions"][0]["reason"].startswith("cooldown_active:")

    # After cooldown (t0 + 65s) -> second finding enqueued
    r3 = bridge.evaluate_and_enqueue(phase_id=1, now_utc=t0 + timedelta(seconds=65))
    assert r3["enqueued_request"] is not None
    assert r3["enqueued_request"]["priority"] == "high"
    req2_id = r3["enqueued_request"]["request_id"]
    lrm.acknowledge_requests(1, [req2_id])
    bridge.on_requests_resolved([req2_id])

    # Phase budget (max_requests_per_phase=2) now exhausted -> third finding deferred
    r4 = bridge.evaluate_and_enqueue(phase_id=1, now_utc=t0 + timedelta(seconds=200))
    assert r4["enqueued_request"] is None
    assert r4["arbitration"]["decisions"][0]["reason"] == "phase_request_budget_exhausted"


# ----------------------------------------------------------------------
# 6. Safe Delivery Boundary (before_phase_completion vs safe_tool_boundary)
# ----------------------------------------------------------------------
def test_delivery_policy_before_phase_completion_waits_for_gate_boundary(tmp_path: Path):
    policy = ArbiterPolicy(
        authority_mode=AUTHORITY_MODE_COORDINATOR_ONLY,
        delivery_policy="before_phase_completion",
        cooldown_seconds=0,
    )
    _cfg, bus, journal, room, lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/b.py", "v = 1\n")
    _submit_finding(room, "observer:gpt", event_seq=seq, file_path="src/b.py", revision_id=rev_id, content_hash=chash)

    res = bridge.evaluate_and_enqueue(phase_id=1)
    assert res["enqueued_request"] is not None

    # Regular safe_tool_boundary does NOT pop a before_phase_completion observer request
    assert lrm.pop_undelivered_for_phase(1, boundary="safe_tool_boundary") == []

    # before_phase_completion boundary DOES pop it and emits LIVE_REQUEST_DELIVERED
    delivered_events: List[Any] = []
    bus.subscribe(lambda ev: delivered_events.append(ev) if ev.type == EventType.LIVE_REQUEST_DELIVERED else None)
    batch = lrm.pop_undelivered_for_phase(1, boundary="before_phase_completion")
    assert len(batch) == 1
    assert batch[0].delivery_state == "delivered"
    assert len(delivered_events) == 1


def test_get_proposal_returns_deep_copy_of_nested_provenance(tmp_path: Path):
    policy = ArbiterPolicy(authority_mode=AUTHORITY_MODE_MANUAL_APPROVAL, cooldown_seconds=0)
    _cfg, _bus, journal, room, _lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/deep_copy.py", "value = 1\n")
    finding = _submit_finding(
        room, "observer:gpt", event_seq=seq, file_path="src/deep_copy.py",
        revision_id=rev_id, content_hash=chash,
    )
    result = bridge.evaluate_and_enqueue(phase_id=1)
    proposal_id = result["arbitration"]["decisions"][0]["decision_id"]

    proposal = bridge.arbiter.get_proposal(proposal_id)
    proposal["finding_ids"].clear()
    proposal["observer_ids"].append("observer:injected")
    proposal["evidence_revision_ids"].clear()

    persisted_view = bridge.arbiter.get_proposal(proposal_id)
    assert persisted_view["finding_ids"] == [finding["finding_id"]]
    assert "observer:injected" not in persisted_view["observer_ids"]
    assert persisted_view["evidence_revision_ids"]


def test_reject_proposal_reports_activity_journal_write_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    policy = ArbiterPolicy(authority_mode=AUTHORITY_MODE_MANUAL_APPROVAL, cooldown_seconds=0)
    _cfg, _bus, journal, room, _lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/reject_audit.py", "value = 2\n")
    _submit_finding(
        room, "observer:gpt", event_seq=seq, file_path="src/reject_audit.py",
        revision_id=rev_id, content_hash=chash,
    )
    result = bridge.evaluate_and_enqueue(phase_id=1)
    proposal_id = result["arbitration"]["decisions"][0]["decision_id"]
    before_seq = journal.last_event_seq

    def fail_journal(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(journal, "append_event", fail_journal)
    with pytest.raises(RuntimeError, match="ActivityJournal event could not be written"):
        bridge.reject_proposal(proposal_id, approver_id="user")

    # The Arbiter's durable state change is explicit, even though observer journal parity failed.
    assert bridge.arbiter.get_proposal(proposal_id) is None
    assert journal.last_event_seq == before_seq


def test_reject_unknown_proposal_does_not_append_journal_event(tmp_path: Path):
    policy = ArbiterPolicy(authority_mode=AUTHORITY_MODE_MANUAL_APPROVAL, cooldown_seconds=0)
    _cfg, _bus, journal, _room, _lrm, bridge = _make_review_env(tmp_path, policy)
    before_seq = journal.last_event_seq
    assert bridge.reject_proposal("proposal-does-not-exist", approver_id="user") is False
    assert journal.last_event_seq == before_seq


def test_inject_live_requests_if_any_uses_review_bridge_cleanly(tmp_path: Path):
    policy = ArbiterPolicy(authority_mode=AUTHORITY_MODE_COORDINATOR_ONLY, cooldown_seconds=0)
    _cfg, _bus, journal, room, lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/inj.py", "val = 1\n")
    _submit_finding(room, "observer:gpt", event_seq=seq, file_path="src/inj.py", revision_id=rev_id, content_hash=chash)

    class _FakePhase:
        id = 1

    class _FakePlan:
        plan_id = "run_test_p4"

    class _FakePM:
        plan = _FakePlan()
        def get_active_phase(self):
            return _FakePhase()

    class _FakeRec:
        saved = False
        def save_journal(self, _msgs):
            self.saved = True

    class _FakeOrch:
        phase_manager = _FakePM()
        live_request_manager = lrm
        review_bridge = bridge
        recovery_manager = _FakeRec()

    messages: List[Dict[str, Any]] = []
    inject_live_requests_if_any(_FakeOrch(), messages, boundary="safe_tool_boundary")
    assert len(messages) == 1
    assert "multi_agent_review" in messages[0]["content"]
    assert _FakeOrch.recovery_manager.saved is True


def test_def01_final_phase_verification_race_blocks_closure_and_fail_closed_preserves_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from lapo.core.orchestrator import ProjectOrchestrator
    from lapo.core.phase_gate import execute_phase_completion_gate
    from lapo.models import VerificationSuiteResult
    from lapo.review.arbiter import save_live_request_policy

    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws = tmp_path / "ws_def01"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = RuntimeConfig(workspace_dir=ws, model_name="qwen4-test")
    cfg.ensure_orchestrator_dirs()

    policy = ArbiterPolicy(authority_mode=AUTHORITY_MODE_MANUAL_APPROVAL, cooldown_seconds=0)
    save_live_request_policy(cfg.orchestrator_dir / "review_policy.json", policy)

    orch = ProjectOrchestrator(cfg)
    orch.phase_manager.create_plan([{"name": "Final Phase", "prompt": "Complete task"}])

    # Seed a validated finding and produce a pending proposal in manual_approval mode.
    review_policy = ReviewPolicy.from_dict(
        {
            "multi_agent_review": {
                "enabled": True,
                "required_independent_observers": ["observer:gpt"],
                "review_room": {"enabled": True, "independent_first": False, "workspace_isolation": True},
                "observers": {"gpt": {"enabled": True, "allowed_paths": ["**"]}},
            }
        }
    )
    room = ReviewRoom(
        cfg.orchestrator_dir / "review_room",
        journal=orch.activity_journal,
        policy=review_policy,
        project_id=ws.name,
        run_id=orch.activity_journal.run_id,
        phase_id=1,
    )
    seq1, rev1, hash1 = _record_file_revision(orch.activity_journal, "src/final_mod.py", "x = 1\n")
    _submit_finding(
        room, "observer:gpt", event_seq=seq1, file_path="src/final_mod.py",
        revision_id=rev1, content_hash=hash1, idempotency_key="def01-f1",
    )
    eval_res = orch.review_bridge.evaluate_and_enqueue(phase_id=1)
    pid = eval_res["arbitration"]["decisions"][0]["decision_id"]

    # Simulate an active Executor loop executing final phase verification.
    with orch._get_executor_lifecycle_lock():
        orch._running = True
        orch._project_finished = False
        orch._accepting_observer_requests = True

    enqueue_outcome: Dict[str, Any] = {}

    def _mock_run_checks(phase_id, commands, modified_files=None, is_final_phase=False):
        # Deterministic race: approve & enqueue right in the middle of final-phase verification.
        enqueue_outcome.update(orch.review_bridge.approve_proposal_and_enqueue(pid, approver_id="user"))
        return VerificationSuiteResult(
            phase_id=phase_id,
            status="passed",
            worktree_fingerprint="fp-def01-1",
            command_results=[],
        )

    monkeypatch.setattr(orch.verification_manager, "run_phase_checks", _mock_run_checks)
    gate_res = execute_phase_completion_gate(orch, {"summary": "final check"})

    # Forbidden state: project_finished=True while an undelivered/unresolved live request exists.
    unresolved = orch.live_request_manager.get_unresolved_for_phase(1)
    assert not (orch._project_finished and any(not r.delivered_to_model and not r.resolved for r in unresolved))

    # Valid outcome 1: enqueue succeeded during verification -> final gate MUST block closure.
    assert enqueue_outcome.get("ok") is True
    assert gate_res["accepted"] is False
    assert gate_res["reason"] == "UNRESOLVED_LIVE_USER_REQUESTS"
    assert orch._project_finished is False

    # Now resolve the request and let final phase close cleanly.
    req_id = enqueue_outcome["enqueued_request"]["request_id"]
    monkeypatch.setattr(
        orch.verification_manager,
        "run_phase_checks",
        lambda phase_id, commands, modified_files=None, is_final_phase=False: VerificationSuiteResult(
            phase_id=phase_id,
            status="passed",
            worktree_fingerprint="fp-def01-2",
            command_results=[],
        ),
    )
    close_res = execute_phase_completion_gate(
        orch, {"summary": "resolved and finished", "resolved_request_ids": [req_id]}
    )
    assert close_res["accepted"] is True
    assert close_res["project_finished"] is True
    assert orch._project_finished is True
    assert orch.has_active_executor_loop is False

    # Valid outcome 2: once closed, new manual approval fails closed and keeps the proposal pending.
    seq2, rev2, hash2 = _record_file_revision(orch.activity_journal, "src/late_mod.py", "y = 2\n")
    _submit_finding(
        room, "observer:gpt", event_seq=seq2, file_path="src/late_mod.py",
        revision_id=rev2, content_hash=hash2, idempotency_key="def01-f2",
    )
    late_eval = orch.review_bridge.evaluate_and_enqueue(phase_id=1)
    late_pid = late_eval["arbitration"]["decisions"][0]["decision_id"]
    late_approve = orch.review_bridge.approve_proposal_and_enqueue(late_pid, approver_id="user")
    assert late_approve["ok"] is False
    assert late_approve["status"] == "executor_not_accepting_requests"
    assert orch.review_bridge.arbiter.get_proposal(late_pid) is not None


def test_def02_outbox_and_journal_idempotency_guarantee_exactly_once_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    policy = ArbiterPolicy(authority_mode=AUTHORITY_MODE_MANUAL_APPROVAL, cooldown_seconds=0)
    _cfg, _bus, journal, room, _lrm, bridge = _make_review_env(tmp_path, policy)
    seq, rev_id, chash = _record_file_revision(journal, "src/outbox_target.py", "val = 10\n")
    _submit_finding(
        room, "observer:gpt", event_seq=seq, file_path="src/outbox_target.py",
        revision_id=rev_id, content_hash=chash, idempotency_key="def02-outbox-1",
    )
    eval_res = bridge.evaluate_and_enqueue(phase_id=1)
    proposal_id = eval_res["arbitration"]["decisions"][0]["decision_id"]
    before_seq = journal.last_event_seq
    real_append = journal.append_event

    def fail_append(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(journal, "append_event", fail_append)
    with pytest.raises(RuntimeError, match="ActivityJournal event could not be written"):
        bridge.reject_proposal(proposal_id, approver_id="user", reason="wont_fix")

    # Arbiter persisted the rejection + durable outbox atomically; journal has not advanced.
    assert bridge.arbiter.get_proposal(proposal_id) is None
    assert journal.last_event_seq == before_seq
    pending_outbox = bridge.arbiter.list_pending_journal_events()
    assert len(pending_outbox) == 1
    idem_key = pending_outbox[0]["idempotency_key"]

    # Restore writable journal and replay outbox.
    monkeypatch.setattr(journal, "append_event", real_append)
    flush1 = bridge.flush_pending_journal_events()
    assert flush1["ok"] is True
    assert flush1["replayed"] == [idem_key]
    assert flush1["remaining"] == 0

    # Re-flushing or re-appending with the same idempotency_key must never duplicate the event.
    flush2 = bridge.flush_pending_journal_events()
    assert flush2["replayed"] == []
    dup_evt = journal.append_event(
        "arbiter.proposal.rejected",
        "Duplicate replay attempt",
        phase_id=1,
        actor_id="user",
        actor_role="user",
        visibility_class="observer_safe",
        metadata={"proposal_id": proposal_id},
        idempotency_key=idem_key,
    )
    events = journal.read_events(after_seq=0, event_types=["arbiter.proposal.rejected"])["events"]
    assert len(events) == 1
    assert events[0]["event_id"] == dup_evt.event_id
    assert events[0]["metadata"]["proposal_id"] == proposal_id
