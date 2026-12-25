"""
End-to-End Multi-Agent Observer Smoke Test & Live Provider Pre-Flight Health Checker.

Exercises the UNMODIFIED LAPO review stack (`ObserverRunner`, `OpenAIObserverProvider`,
`ReviewRoom`, `FindingArbiter`, `ReviewLiveRequestBridge`, `PhaseReviewGate`,
`LiveRequestManager`, `ProjectOrchestrator`, `fetch_provider_models`) over real
localhost HTTP against `MockObserverServer` — zero external APIs, zero cost, zero
changes to `lapo/`.

Modes:
    1. `--mode mock` (default): Runs 9 deterministic end-to-end simulation & chaos scenarios
       against the local MockObserverServer.
    2. `--mode live`: Probes every enabled observer configured in a real workspace's
       `review_policy.json` using LAPO's real providers & encrypted CredentialStore so
       broken/404/403/429 endpoints are detected in seconds BEFORE starting a long run.
    3. `serve`: Starts the interactive MockObserverServer for LAPO Desktop testing.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

# Ensure repo root is importable when executed directly
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from lapo.config import RuntimeConfig, StateStorageConfig, load_user_settings
from lapo.core.live_request_manager import LiveRequestManager
from lapo.core.orchestrator import ProjectOrchestrator
from lapo.core.phase_manager import PhaseManager
from lapo.mcp.credentials import CredentialStore
from lapo.models import read_json_safe
from lapo.review.arbiter import ArbiterPolicy
from lapo.review.bridge import ReviewLiveRequestBridge
from lapo.review.gate import PhaseReviewGate
from lapo.review.journal import ActivityJournal
from lapo.review.providers import (
    VALID_LAYA_TIERS,
    GeminiObserverProvider,
    ObserverProviderConfig,
    OpenAIObserverProvider,
    fetch_provider_models,
)
from lapo.review.runner import ObserverRunner
from tools.observer_smoke.mock_server import MOCK_OBSERVER_CATALOG, MockObserverServer


class _LocalNoKeyCredentialStore:
    """In-memory credential stub returning `local-no-key` for local mock HTTP endpoints."""

    def get_secret(self, category: str, key_id: str) -> Optional[str]:
        if category == "provider_api_keys" and key_id:
            return "local-no-key"
        return None


@dataclass
class SmokeScenarioResult:
    scenario_id: str
    title: str
    passed: bool
    duration_s: float
    detail: str
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _build_policy_dict(
    base_url: str,
    providers: Mapping[str, Tuple[str, Dict[str, Any]]],
    *,
    lead_observer: str = "lead",
    authority_mode: str = "single_owner",
    approval_timeout_s: float = 15.0,
    max_review_cycles: int = 2,
    debounce_seconds: float = 0.05,
    min_interval_seconds: float = 0.05,
) -> Dict[str, Any]:
    required_actors = [f"observer:{k}" for k in providers.keys()]
    prov_entries: Dict[str, Any] = {}
    observer_entries: Dict[str, Any] = {}
    for key, (model_id, extra) in providers.items():
        cfg = {
            "enabled": True,
            "provider_type": "openai_compatible",
            "base_url": base_url,
            "model": model_id,
            "credential_key_id": "provider-mock-local",
            "timeout_s": float(extra.get("timeout_s", 10.0)),
            "max_retries": int(extra.get("max_retries", 1)),
            "max_output_tokens": int(extra.get("max_output_tokens", 2048)),
            "use_proxy": False,
            "laya_tiers": list(extra.get("laya_tiers", VALID_LAYA_TIERS)),
        }
        prov_entries[key] = cfg
        observer_entries[key] = {
            "enabled": True,
            "can_read_source": True,
            "can_submit_findings": True,
            "can_discuss": True,
            "can_suggest_live_requests": True,
            "allowed_paths": ["**"],
        }
    return {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": required_actors,
            "observers": observer_entries,
            "review_room": {
                "enabled": True,
                "independent_first": True,
                "workspace_isolation": True,
            },
            "live_request_policy": {
                "authority_mode": authority_mode,
                "primary_owner": f"observer:{lead_observer}",
                "fallback_owner": None,
                "min_severity": "medium",
                "min_confidence": 0.5,
                "delivery_policy": "safe_tool_boundary",
                "cooldown_seconds": 0,
                "max_requests_per_phase": 5,
                "max_requests_per_observer_per_phase": 5,
                "max_requests_per_project": 20,
            },
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": f"observer:{lead_observer}",
                "max_review_cycles_per_phase": max_review_cycles,
                "approval_timeout_s": approval_timeout_s,
                "keep_alive_interval_s": 30.0,
            },
            "observer_runner": {
                "enabled": True,
                "scheduler": {
                    "debounce_seconds": debounce_seconds,
                    "min_interval_seconds": min_interval_seconds,
                },
                "providers": prov_entries,
            },
        }
    }


def _make_stack(
    tmp_dir: Path,
    base_url: str,
    providers: Mapping[str, Tuple[str, Dict[str, Any]]],
    *,
    lead_observer: str = "lead",
    authority_mode: str = "single_owner",
    approval_timeout_s: float = 15.0,
    max_review_cycles: int = 2,
    laya_tier: Optional[str] = "COMPLEX",
) -> Dict[str, Any]:
    ws = tmp_dir / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = RuntimeConfig(workspace_dir=ws, route_api_via_proxy=False)
    cfg.ensure_orchestrator_dirs()
    pm = PhaseManager(cfg)
    pm.create_plan(
        [
            {"name": "Phase 1: Core", "prompt": "Build core module cleanly.", "verification_commands": []},
            {"name": "Phase 2: UI", "prompt": "Build UI shell.", "verification_commands": []},
        ]
    )
    policy_dict = _build_policy_dict(
        base_url,
        providers,
        lead_observer=lead_observer,
        authority_mode=authority_mode,
        approval_timeout_s=approval_timeout_s,
        max_review_cycles=max_review_cycles,
    )
    policy_path = cfg.orchestrator_dir / "review_policy.json"
    policy_path.write_text(json.dumps(policy_dict, indent=2), encoding="utf-8")

    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id="smoke-sim")
    lrm = LiveRequestManager(cfg)
    bridge = ReviewLiveRequestBridge.from_orchestrator_dir(
        cfg.orchestrator_dir,
        live_request_manager=lrm,
        journal=journal,
        policy=ArbiterPolicy.load(policy_path),
    )
    runner = ObserverRunner(
        orchestrator_dir=cfg.orchestrator_dir,
        journal=journal,
        review_bridge=bridge,
        runtime_config=cfg,
        phase_manager=pm,
        credential_store=_LocalNoKeyCredentialStore(),
        get_phase_complexity=(lambda _pid: laya_tier) if laya_tier else None,
    )
    gate = PhaseReviewGate(
        cfg.orchestrator_dir,
        journal=journal,
        review_bridge=bridge,
        observer_runner=runner,
    )
    return {
        "ws": ws,
        "cfg": cfg,
        "pm": pm,
        "journal": journal,
        "lrm": lrm,
        "bridge": bridge,
        "runner": runner,
        "gate": gate,
    }


def _run_scenario(
    scenario_id: str,
    title: str,
    fn: Callable[[MockObserverServer, Path], Tuple[str, Dict[str, Any]]],
    server: MockObserverServer,
) -> SmokeScenarioResult:
    t0 = time.monotonic()
    server.state.reset()
    try:
        with tempfile.TemporaryDirectory(prefix=f"lapo_smoke_{scenario_id}_") as tmp:
            detail, metrics = fn(server, Path(tmp))
        return SmokeScenarioResult(
            scenario_id=scenario_id,
            title=title,
            passed=True,
            duration_s=round(time.monotonic() - t0, 3),
            detail=detail,
            metrics=metrics,
        )
    except Exception as exc:
        return SmokeScenarioResult(
            scenario_id=scenario_id,
            title=title,
            passed=False,
            duration_s=round(time.monotonic() - t0, 3),
            detail=f"{type(exc).__name__}: {exc}",
            metrics={},
        )


# ----------------------------------------------------------------------
# Individual End-to-End Smoke Scenarios (Real Localhost HTTP -> Unmodified LAPO)
# ----------------------------------------------------------------------
def scenario_s1_catalog_discovery(server: MockObserverServer, _tmp: Path) -> Tuple[str, Dict[str, Any]]:
    models = fetch_provider_models(
        provider_type="openai_compatible",
        base_url=server.base_url,
        api_key="local-no-key",
        use_proxy=False,
    )
    found_ids = {str(m.get("id") or "") for m in models}
    expected_ids = {spec.model_id for spec in MOCK_OBSERVER_CATALOG}
    missing = sorted(expected_ids - found_ids)
    assert not missing, f"Missing catalog models: {missing}"
    api_ctx_count = sum(1 for m in models if m.get("context_source") == "api" and int(m.get("context_length") or 0) == 131_072)
    assert api_ctx_count == len(MOCK_OBSERVER_CATALOG), f"Expected API context_length for all models, got {api_ctx_count}"
    return (
        f"Discovered all {len(models)} simulated personas via /v1/models with API context_length=128K.",
        {"discovered_count": len(models)},
    )


def scenario_s2_clean_phase_auto_approve(server: MockObserverServer, tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _make_stack(
        tmp,
        server.base_url,
        {
            "lead": ("sim-lead-clean", {}),
            "peer1": ("sim-reviewer-clean", {}),
            "peer2": ("sim-reviewer-clean-2", {}),
        },
    )
    try:
        stack["journal"].record_file_revision(
            "src/core/math.js",
            operation="write",
            new_content="export function clamp(v, lo, hi) { return Math.min(hi, Math.max(lo, v)); }\n",
            phase_id=1,
            emit_event=True,
        )
        res = stack["gate"].wait_for_lead_reviewer_approval(
            1,
            summary="Phase 1 clean implementation",
            has_open_live_requests=lambda: bool(stack["lrm"].get_unresolved_for_phase(1)),
            poll_interval_s=0.05,
        )
        assert res.get("accepted") is True, f"Expected auto-approve, got {res}"
        assert res.get("status") == "lead_reviewer_approved"
        stats = server.state.snapshot_stats()
        assert stats["total_requests"] >= 6, f"Expected Independent + Cross-Review HTTP calls (>=6), got {stats['total_requests']}"
        return (
            f"3/3 observers completed Independent + Cross-Review over HTTP ({stats['total_requests']} calls) and auto-approved Phase 1.",
            {"http_requests": stats["total_requests"]},
        )
    finally:
        stack["runner"].stop()


def scenario_s3_defect_live_request_fix_loop(server: MockObserverServer, tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _make_stack(
        tmp,
        server.base_url,
        {
            "lead": ("sim-lead-defect-once", {}),
            "peer1": ("sim-reviewer-clean", {}),
            "peer2": ("sim-reviewer-clean-2", {}),
        },
        authority_mode="single_owner",
        lead_observer="lead",
    )
    try:
        # Cycle 1: commit file containing SIM_DEFECT marker
        stack["journal"].record_file_revision(
            "src/core/math.js",
            operation="write",
            new_content="export function safeDiv(a, b) {\n  // SIM_DEFECT: missing zero check\n  return a / b;\n}\n",
            phase_id=1,
            emit_event=True,
        )
        cycle1 = stack["gate"].wait_for_lead_reviewer_approval(
            1,
            summary="Phase 1 initial commit",
            has_open_live_requests=lambda: bool(stack["lrm"].get_unresolved_for_phase(1)),
            poll_interval_s=0.05,
        )
        assert cycle1.get("accepted") is False, f"Cycle 1 should block on defect, got {cycle1}"
        assert cycle1.get("reason") == "LEAD_REVIEWER_REQUESTED_CHANGES", f"Unexpected reason: {cycle1}"
        open_reqs = stack["lrm"].get_unresolved_for_phase(1)
        assert len(open_reqs) == 1, f"Expected 1 enqueued Live Request, got {len(open_reqs)}"

        # Simulate Executor acknowledging the Live Request and committing the fix
        # (Acknowledge before recording the new revision so a fast background ObserverRunner
        # cannot race and supersede the stale request prior to acknowledge_requests.)
        req_id = open_reqs[0].request_id
        accepted_ids, remaining_reqs = stack["lrm"].acknowledge_requests(1, [req_id])
        assert accepted_ids == [req_id] and remaining_reqs == [], (
            f"Expected request {req_id} acknowledged, got accepted={accepted_ids}, remaining={remaining_reqs}"
        )
        stack["bridge"].on_requests_resolved(accepted_ids)
        stack["journal"].record_file_revision(
            "src/core/math.js",
            operation="patch",
            new_content="export function safeDiv(a, b) {\n  return b === 0 ? 0 : a / b;\n}\n",
            phase_id=1,
            emit_event=True,
        )

        # Cycle 2: Delta re-review passes cleanly and auto-approves
        cycle2 = stack["gate"].wait_for_lead_reviewer_approval(
            1,
            summary="Phase 1 fixed defect",
            has_open_live_requests=lambda: bool(stack["lrm"].get_unresolved_for_phase(1)),
            poll_interval_s=0.05,
        )
        assert cycle2.get("accepted") is True, f"Cycle 2 should auto-approve after fix, got {cycle2}"
        assert cycle2.get("status") == "lead_reviewer_approved"
        return (
            f"Cycle 1 enqueued Live Request ({req_id}); after Executor fix, Cycle 2 Delta re-review auto-approved cleanly.",
            {"live_request_id": req_id, "http_requests": server.state.snapshot_stats()["total_requests"]},
        )
    finally:
        stack["runner"].stop()


def scenario_s4_flaky_429_auto_retry(server: MockObserverServer, tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _make_stack(
        tmp,
        server.base_url,
        {
            "lead": ("sim-lead-clean", {}),
            "flaky": ("sim-flaky-429-recover", {"max_retries": 2}),
            "peer2": ("sim-reviewer-clean", {}),
        },
    )
    try:
        stack["journal"].record_file_revision(
            "src/app.js",
            operation="write",
            new_content="export const VERSION = '1.0.0';\n",
            phase_id=1,
            emit_event=True,
        )
        res = stack["runner"].run_phase(1, reason="phase_approval_request")
        assert res.get("ok") is True and res.get("status") == "reviewed", f"Unexpected runner result: {res}"
        assert res.get("quorum_waived_observers") == [], f"Flaky observer should have recovered without waiver: {res}"
        stats = server.state.snapshot_stats()
        assert int(stats["by_status"].get("429", 0)) >= 2, f"Expected >=2 simulated HTTP 429s (Ind+Cross), got {stats['by_status']}"
        assert int(stats["by_status"].get("200", 0)) >= 6
        return (
            f"Provider automatically retried {stats['by_status'].get('429', 0)} HTTP 429(s) (Retry-After) and finished with 0 waivers.",
            {"status_counts": stats["by_status"]},
        )
    finally:
        stack["runner"].stop()


def scenario_s5_quorum_waives_faulty_non_lead(server: MockObserverServer, tmp: Path) -> Tuple[str, Dict[str, Any]]:
    fault_models = [
        ("404_not_found", "sim-not-found-404"),
        ("403_forbidden", "sim-forbidden-403"),
        ("malformed_json", "sim-malformed-json"),
        ("truncated_length", "sim-truncated-length"),
    ]
    verified_modes: List[str] = []
    for label, bad_model in fault_models:
        sub_dir = tmp / label
        sub_dir.mkdir(parents=True, exist_ok=True)
        stack = _make_stack(
            sub_dir,
            server.base_url,
            {
                "lead": ("sim-lead-clean", {"max_retries": 0}),
                "peer": ("sim-reviewer-clean", {"max_retries": 0}),
                "broken": (bad_model, {"max_retries": 0}),
            },
        )
        try:
            stack["journal"].record_file_revision(
                "src/main.js",
                operation="write",
                new_content=f"export const MODE = '{label}';\n",
                phase_id=1,
                emit_event=True,
            )
            gate_res = stack["gate"].wait_for_lead_reviewer_approval(
                1,
                summary=f"Quorum test {label}",
                has_open_live_requests=lambda: False,
                poll_interval_s=0.05,
            )
            assert gate_res.get("accepted") is True, f"[{label}] Expected quorum auto-approve, got {gate_res}"
            runner_res = gate_res.get("runner") or {}
            assert "broken" in (runner_res.get("quorum_waived_observers") or []), (
                f"[{label}] Expected 'broken' in quorum_waived_observers, got {runner_res}"
            )
            verified_modes.append(label)
        finally:
            stack["runner"].stop()
    return (
        f"Majority quorum (2/3 + Lead OK) waived faulty non-lead observer across all {len(verified_modes)} fault modes: {', '.join(verified_modes)}.",
        {"verified_fault_modes": verified_modes},
    )


def scenario_s6_lead_failure_fails_closed(server: MockObserverServer, tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _make_stack(
        tmp,
        server.base_url,
        {
            "lead": ("sim-rate-limited-429", {"max_retries": 0}),
            "peer1": ("sim-reviewer-clean", {"max_retries": 0}),
            "peer2": ("sim-reviewer-clean-2", {"max_retries": 0}),
        },
        approval_timeout_s=0.45,
    )
    try:
        stack["journal"].record_file_revision(
            "src/core.js",
            operation="write",
            new_content="export const OK = true;\n",
            phase_id=1,
            emit_event=True,
        )
        gate_res = stack["gate"].wait_for_lead_reviewer_approval(
            1,
            summary="Lead failure fail-closed check",
            has_open_live_requests=lambda: False,
            poll_interval_s=0.05,
        )
        assert gate_res.get("accepted") is False, f"Lead failure must NOT blind-approve: {gate_res}"
        assert gate_res.get("reason") == "LEAD_REVIEWER_PROVIDER_FAILED", f"Unexpected reason: {gate_res}"
        last_res = getattr(stack["runner"], "_last_result", {}) or {}
        assert last_res.get("status") == "independent_review_pending", f"Expected independent_review_pending, got {last_res}"
        return (
            "Lead Reviewer HTTP 429 held Independent Review (no blind auto-approve) and failed fast with LEAD_REVIEWER_PROVIDER_FAILED.",
            {"runner_status": last_res.get("status"), "gate_reason": gate_res.get("reason")},
        )
    finally:
        stack["runner"].stop()


def scenario_s7_slow_observer_extends_gate_deadline(server: MockObserverServer, tmp: Path) -> Tuple[str, Dict[str, Any]]:
    # Each stage takes ~0.45s (Independent + Cross-Review >= 0.90s), while initial gate timeout is only 0.35s.
    server.state.set_override("sim-slow-reviewer", delay_s=0.45)
    stack = _make_stack(
        tmp,
        server.base_url,
        {
            "lead": ("sim-slow-reviewer", {"max_retries": 0}),
            "peer1": ("sim-reviewer-clean", {"max_retries": 0}),
            "peer2": ("sim-reviewer-clean-2", {"max_retries": 0}),
        },
        approval_timeout_s=0.35,
    )
    try:
        stack["journal"].record_file_revision(
            "src/slow.js",
            operation="write",
            new_content="export const SLOW = 1;\n",
            phase_id=1,
            emit_event=True,
        )
        t0 = time.monotonic()
        gate_res = stack["gate"].wait_for_lead_reviewer_approval(
            1,
            summary="Slow live review extension test",
            has_open_live_requests=lambda: False,
            poll_interval_s=0.05,
        )
        elapsed = time.monotonic() - t0
        assert gate_res.get("accepted") is True, f"Gate should extend deadline while runner active, got {gate_res}"
        assert elapsed >= 0.70, f"Expected real slow HTTP execution (>=0.7s), elapsed={elapsed:.2f}s"
        return (
            f"Gate extended past initial 0.35s timeout while live review ran ({elapsed:.2f}s) and auto-approved cleanly.",
            {"elapsed_s": round(elapsed, 3)},
        )
    finally:
        stack["runner"].stop()


def scenario_s8_outage_recovery_auto_resume(server: MockObserverServer, tmp: Path) -> Tuple[str, Dict[str, Any]]:
    ws = tmp / "ws_orch"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = RuntimeConfig(workspace_dir=ws, route_api_via_proxy=False)
    cfg.ensure_orchestrator_dirs()
    pm = PhaseManager(cfg)
    pm.create_plan([{"name": "Phase 1", "prompt": "Build", "verification_commands": []}])

    policy_dict = _build_policy_dict(
        server.base_url,
        {
            "lead": ("sim-lead-clean", {"max_retries": 0}),
            "peer1": ("sim-reviewer-clean", {"max_retries": 0}),
            "peer2": ("sim-reviewer-clean-2", {"max_retries": 0}),
        },
        approval_timeout_s=0.35,
    )
    (cfg.orchestrator_dir / "review_policy.json").write_text(json.dumps(policy_dict, indent=2), encoding="utf-8")

    # Inject total outage on all 3 personas
    for mid in ("sim-lead-clean", "sim-reviewer-clean", "sim-reviewer-clean-2"):
        server.state.set_override(mid, behavior="always_500")

    orch = ProjectOrchestrator(cfg)
    orch.observer_runner.credential_store = _LocalNoKeyCredentialStore()
    try:
        orch.activity_journal.record_file_revision(
            "src/index.js",
            operation="write",
            new_content="export const ready = true;\n",
            phase_id=1,
            emit_event=True,
        )
        gate_res = orch.review_gate.wait_for_lead_reviewer_approval(
            1,
            summary="Outage test",
            has_open_live_requests=lambda: False,
            poll_interval_s=0.05,
        )
        assert gate_res.get("accepted") is False
        assert gate_res.get("reason") == "LEAD_REVIEWER_PROVIDER_FAILED", f"Unexpected reason: {gate_res}"

        # Simulate PhaseGate auto-pause on provider outage
        orch._running = True
        orch.pause(
            "Auto-paused: Phase 1 failed fast on provider outage (LEAD_REVIEWER_PROVIDER_FAILED).",
            reason_code="LEAD_REVIEWER_PROVIDER_FAILED",
            phase_id=1,
        )
        assert orch.is_paused is True

        # Recover simulated upstream providers and run review cycle -> Orchestrator must Auto-resume!
        for mid in ("sim-lead-clean", "sim-reviewer-clean", "sim-reviewer-clean-2"):
            server.state.clear_override(mid)

        rec_res = orch.observer_runner.run_phase(1, reason="manual")
        assert rec_res.get("ok") is True and rec_res.get("status") == "reviewed", f"Recovery failed: {rec_res}"
        assert orch.is_paused is False, "Orchestrator failed to auto-resume after timeout recovery!"
        assert orch.review_gate.list_approval_requests() == [], "Timeout escalation should be cleared on auto-resume."
        return (
            "Full 500 outage escalated & auto-paused; once mock providers recovered, Orchestrator cleared escalation and auto-resumed.",
            {"recovery_status": rec_res.get("status")},
        )
    finally:
        orch.observer_runner.stop()


def scenario_s9_conflict_detection_and_transient_filter(server: MockObserverServer, tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _make_stack(
        tmp,
        server.base_url,
        {
            "lead": ("sim-lead-defect-once", {"max_retries": 0}),
            "challenger": ("sim-conflict-disagree", {"max_retries": 0}),
            "peer": ("sim-reviewer-clean", {"max_retries": 0}),
        },
        authority_mode="single_owner",
        lead_observer="lead",
    )
    try:
        # Part A: transient scratch file must NEVER schedule a review or trigger HTTP traffic
        scheduled: List[Any] = []
        stack["runner"].scheduler = SimpleNamespace(schedule=lambda pid, reason: scheduled.append((pid, reason)) or True)
        stack["journal"].record_file_revision(
            ".tmp-phase2-check.mjs",
            operation="write",
            new_content="console.log('scratch');\n",
            phase_id=1,
            emit_event=True,
        )
        stack["runner"]._poll_journal_once()
        assert scheduled == [], f"Transient scratch file triggered scheduler: {scheduled}"
        assert server.state.snapshot_stats()["total_requests"] == 0

        # Part B: opposing recommendations on the same line -> FindingArbiter escalates to needs_user_decision
        stack["journal"].record_file_revision(
            "src/engine.js",
            operation="write",
            new_content="export function step(dt) {\n  // SIM_DEFECT: unbounded dt\n  return dt * 60;\n}\n",
            phase_id=1,
            emit_event=True,
        )
        res = stack["runner"].run_phase(1, reason="phase_approval_request")
        assert res.get("ok") is True and res.get("status") == "reviewed", f"Unexpected runner result: {res}"
        board = stack["bridge"].get_status_board()
        needs_user = list(board.get("needs_user_decision") or [])
        assert len(needs_user) >= 1, f"Expected FindingArbiter conflict -> needs_user_decision, got {board}"
        conflict_reasons = list(needs_user[0].get("conflict_reasons") or [])
        assert "opposing_recommended_changes" in conflict_reasons, f"Expected opposing_recommended_changes, got {conflict_reasons}"
        return (
            "Transient '.tmp-phase2-check.mjs' ignored (0 HTTP calls); opposing peer recommendations triggered Arbiter conflict escalation.",
            {"needs_user_decision_count": len(needs_user), "conflict_reasons": conflict_reasons},
        )
    finally:
        stack["runner"].stop()


ALL_SCENARIOS: Tuple[Tuple[str, str, Callable[[MockObserverServer, Path], Tuple[str, Dict[str, Any]]]], ...] = (
    ("S1", "Catalog Discovery (/v1/models + Context Detection)", scenario_s1_catalog_discovery),
    ("S2", "Clean Phase End-to-End (Independent -> Cross-Review -> Auto-Approve)", scenario_s2_clean_phase_auto_approve),
    ("S3", "Defect -> Live Request -> Executor Fix -> Delta Re-Review Auto-Approve", scenario_s3_defect_live_request_fix_loop),
    ("S4", "Transient HTTP 429 Automatic Retry & Recovery", scenario_s4_flaky_429_auto_retry),
    ("S5", "Majority Quorum Waives Faulty Non-Lead (404 / 403 / Malformed / Truncated)", scenario_s5_quorum_waives_faulty_non_lead),
    ("S6", "Lead Reviewer Outage Fails Closed (No Blind Auto-Approve)", scenario_s6_lead_failure_fails_closed),
    ("S7", "Slow Live Review Extends Gate Deadline Automatically", scenario_s7_slow_observer_extends_gate_deadline),
    ("S8", "Full Outage Auto-Pause -> Provider Recovery -> Auto-Resume", scenario_s8_outage_recovery_auto_resume),
    ("S9", "Transient Scratch File Filter + Cross-Review Conflict Escalation", scenario_s9_conflict_detection_and_transient_filter),
)


def run_all_smoke_scenarios(
    *,
    only: Optional[Sequence[str]] = None,
    verbose_server: bool = False,
) -> List[SmokeScenarioResult]:
    wanted = {str(x).strip().upper() for x in (only or ()) if str(x).strip()}
    results: List[SmokeScenarioResult] = []
    with MockObserverServer(port=0, verbose=verbose_server) as server:
        for sid, title, fn in ALL_SCENARIOS:
            if wanted and sid.upper() not in wanted:
                continue
            results.append(_run_scenario(sid, title, fn, server))
    return results


# ----------------------------------------------------------------------
# Live Provider Pre-Flight Health Checker (`--mode live`)
# ----------------------------------------------------------------------
def _count_enabled_providers_in_policy(policy_file: Path) -> int:
    raw = read_json_safe(policy_file, default={})
    if not isinstance(raw, dict):
        return 0
    mar = raw.get("multi_agent_review") if isinstance(raw.get("multi_agent_review"), dict) else {}
    runner = mar.get("observer_runner") if isinstance(mar.get("observer_runner"), dict) else {}
    providers = runner.get("providers") if isinstance(runner.get("providers"), dict) else {}
    return sum(1 for item in providers.values() if isinstance(item, dict) and bool(item.get("enabled")))


def _build_live_runtime_config(ws_dir: Optional[Path], state_dir: Path, user_settings: Any) -> RuntimeConfig:
    ws_resolved = ws_dir or state_dir.parent
    saved = read_json_safe(state_dir / "project_settings.json", default=None)
    cfg: RuntimeConfig
    if isinstance(saved, dict):
        saved_copy = dict(saved)
        saved_copy["workspace_dir"] = str(ws_resolved)
        try:
            cfg = RuntimeConfig.from_dict(saved_copy)
        except Exception:
            cfg = RuntimeConfig(workspace_dir=ws_resolved)
    else:
        cfg = RuntimeConfig(workspace_dir=ws_resolved)

    # Inherit global UserSettings proxy routing when project_settings.json is absent or leaves proxies unset
    if user_settings is not None:
        if not cfg.primary_proxy and getattr(user_settings, "last_primary_proxy", None):
            cfg.primary_proxy = user_settings.last_primary_proxy
        if not cfg.fallback_proxy and getattr(user_settings, "last_fallback_proxy", None):
            cfg.fallback_proxy = user_settings.last_fallback_proxy
        if not cfg.route_api_via_proxy and bool(getattr(user_settings, "last_route_api_via_proxy", False)):
            cfg.route_api_via_proxy = True
    return cfg


def _resolve_live_policy_and_runtime(
    *,
    workspace: Optional[str] = None,
    policy_path: Optional[str] = None,
) -> Tuple[Path, Optional[RuntimeConfig]]:
    try:
        user_settings = load_user_settings()
    except Exception:
        user_settings = None

    if policy_path:
        p = Path(policy_path).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Policy file not found: {p}")
        ws_dir = p.parent.parent if p.parent.name == ".orchestrator" else None
        cfg = _build_live_runtime_config(ws_dir, p.parent, user_settings)
        return p, cfg

    if not workspace:
        raise ValueError("Provide either --workspace <dir> or --policy <path-to-review_policy.json> in live mode.")
    ws_path = Path(workspace).expanduser().resolve()

    # Collect candidate state directories in priority order (workspace .orchestrator, UserSettings default,
    # MCP-registered custom state_dir, and default lapo_data AppData folder).
    candidate_dirs: List[Path] = []
    seen_dirs: set[str] = set()

    def _add_dir(d: Optional[Path]) -> None:
        if d is None:
            return
        try:
            resolved = Path(d).expanduser().resolve()
        except Exception:
            return
        key = str(resolved).lower()
        if key not in seen_dirs:
            seen_dirs.add(key)
            candidate_dirs.append(resolved)

    # 1. Workspace-local .orchestrator (most direct when custom/workspace storage points here)
    _add_dir(ws_path / ".orchestrator")
    # 2. UserSettings configured default_state_storage
    if user_settings is not None:
        try:
            st_cfg = getattr(user_settings, "default_state_storage", None)
            if isinstance(st_cfg, StateStorageConfig):
                _add_dir(RuntimeConfig(workspace_dir=ws_path, state_storage=st_cfg).orchestrator_dir)
        except Exception:
            pass
        # 3. MCP workspace registry custom state_dir (if registered)
        try:
            mcp_cfg = getattr(user_settings, "default_mcp", None)
            for entry in getattr(mcp_cfg, "workspaces", ()) or ():
                epath = getattr(entry, "workspace_dir", None)
                if epath and Path(str(epath)).expanduser().resolve() == ws_path:
                    esd = getattr(entry, "state_dir", None)
                    if esd:
                        _add_dir(Path(str(esd)))
        except Exception:
            pass
    # 4. Default RuntimeConfig (lapo_data)
    _add_dir(RuntimeConfig(workspace_dir=ws_path).orchestrator_dir)

    existing: List[Tuple[int, float, Path]] = []
    for d in candidate_dirs:
        pf = d / "review_policy.json"
        if pf.is_file():
            enabled_cnt = _count_enabled_providers_in_policy(pf)
            try:
                mtime = pf.stat().st_mtime
            except OSError:
                mtime = 0.0
            existing.append((1 if enabled_cnt > 0 else 0, mtime, pf))

    if not existing:
        checked = ", ".join(str(d / "review_policy.json") for d in candidate_dirs)
        raise FileNotFoundError(f"review_policy.json not found in any candidate state dir: {checked}")

    # Prefer policies that actually define enabled observers, then newest modification time.
    existing.sort(key=lambda item: (item[0], item[1]), reverse=True)
    chosen_policy = existing[0][2]
    cfg = _build_live_runtime_config(ws_path, chosen_policy.parent, user_settings)
    return chosen_policy, cfg


def probe_live_policy_observers(
    *,
    workspace: Optional[str] = None,
    policy_path: Optional[str] = None,
    timeout_s: float = 25.0,
) -> Dict[str, Any]:
    """
    Send a tiny (~80 token) JSON health probe to every enabled observer in `review_policy.json`
    using LAPO's real providers + encrypted CredentialStore, and summarize per-tier quorum readiness.
    """
    p_path, runtime_cfg = _resolve_live_policy_and_runtime(workspace=workspace, policy_path=policy_path)
    raw = read_json_safe(p_path, default={})
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid review_policy.json at {p_path}")
    mar = raw.get("multi_agent_review") if isinstance(raw.get("multi_agent_review"), dict) else {}
    runner = mar.get("observer_runner") if isinstance(mar.get("observer_runner"), dict) else {}
    gate = mar.get("review_gate") if isinstance(mar.get("review_gate"), dict) else {}
    providers_raw = runner.get("providers") if isinstance(runner.get("providers"), dict) else {}

    lead_raw = str(gate.get("lead_reviewer_actor_id") or "").strip().lower()
    lead_key = lead_raw[9:].strip() if lead_raw.startswith("observer:") else lead_raw

    configs: Dict[str, ObserverProviderConfig] = {}
    for k, item in providers_raw.items():
        if not isinstance(item, dict):
            continue
        obs_id = str(k or "").strip().lower()
        if obs_id.startswith("observer:"):
            obs_id = obs_id[9:].strip()
        cfg_obj = ObserverProviderConfig.from_dict(obs_id, item)
        if cfg_obj.enabled:
            # Cap timeout and retries for a crisp pre-flight check
            configs[obs_id] = ObserverProviderConfig(
                provider_id=cfg_obj.provider_id,
                provider_type=cfg_obj.provider_type,
                model=cfg_obj.model,
                credential_key_id=cfg_obj.credential_key_id,
                base_url=cfg_obj.base_url,
                enabled=True,
                timeout_s=max(5.0, min(float(timeout_s), float(cfg_obj.timeout_s))),
                max_retries=0,
                max_output_tokens=min(512, cfg_obj.max_output_tokens),
                context_window=cfg_obj.context_window,
                reset_threshold_pct=cfg_obj.reset_threshold_pct,
                use_proxy=cfg_obj.use_proxy,
                laya_tiers=cfg_obj.laya_tiers,
            )

    vault = CredentialStore()
    probe_sys = 'Return exactly one JSON object: {"summary": "ok", "findings": []}.'
    probe_user = '{"stage":"health_probe","instructions":"Respond with valid JSON only: {\\"summary\\":\\"ok\\",\\"findings\\":[]}"}'

    def _probe_one(obs_id: str, obs_cfg: ObserverProviderConfig) -> Dict[str, Any]:
        t0 = time.monotonic()
        provider = (
            OpenAIObserverProvider(obs_cfg, vault, runtime_cfg)
            if obs_cfg.provider_type == "openai"
            else GeminiObserverProvider(obs_cfg, vault, runtime_cfg)
        )
        try:
            resp = provider.complete_json(probe_sys, probe_user)
            elapsed = round(time.monotonic() - t0, 2)
            has_findings_list = isinstance(resp, dict) and isinstance(resp.get("findings"), list)
            return {
                "observer_id": obs_id,
                "model": obs_cfg.model,
                "is_lead": obs_id == lead_key,
                "laya_tiers": list(obs_cfg.laya_tiers),
                "ok": bool(has_findings_list),
                "category": "ok" if has_findings_list else "invalid_schema",
                "elapsed_s": elapsed,
                "route": str(getattr(provider, "last_route", "") or ""),
                "detail": "Valid ReviewRoom JSON" if has_findings_list else "JSON lacked 'findings' array",
            }
        except Exception as exc:
            elapsed = round(time.monotonic() - t0, 2)
            return {
                "observer_id": obs_id,
                "model": obs_cfg.model,
                "is_lead": obs_id == lead_key,
                "laya_tiers": list(obs_cfg.laya_tiers),
                "ok": False,
                "category": str(getattr(exc, "category", type(exc).__name__)),
                "elapsed_s": elapsed,
                "route": str(getattr(provider, "last_route", "") or ""),
                "detail": str(exc)[:200],
            }

    probes: List[Dict[str, Any]] = []
    if configs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(configs))) as pool:
            futs = [pool.submit(_probe_one, k, c) for k, c in configs.items()]
            for fut in concurrent.futures.as_completed(futs):
                probes.append(fut.result())
    probes.sort(key=lambda r: (not r["is_lead"], r["observer_id"]))

    # Compute per-Laya-tier quorum readiness
    tier_readiness: Dict[str, Dict[str, Any]] = {}
    for tier in VALID_LAYA_TIERS:
        assigned = [p for p in probes if tier in p["laya_tiers"]]
        healthy = [p for p in assigned if p["ok"]]
        lead_assigned = any(p["is_lead"] for p in assigned)
        lead_ok = (not lead_assigned) or any(p["is_lead"] and p["ok"] for p in assigned)
        needed = len(assigned) if len(assigned) < 3 else (len(assigned) // 2) + 1
        ready = bool(assigned) and len(healthy) >= needed and lead_ok
        tier_readiness[tier] = {
            "assigned": len(assigned),
            "healthy": len(healthy),
            "quorum_needed": needed,
            "lead_assigned": lead_assigned,
            "lead_ok": lead_ok,
            "ready": ready,
        }

    return {
        "policy_path": str(p_path),
        "lead_reviewer": lead_key or None,
        "observers": probes,
        "tier_readiness": tier_readiness,
    }


def _format_mock_table(results: Sequence[SmokeScenarioResult], *, markdown: bool = False) -> str:
    passed = sum(1 for r in results if r.passed)
    total = len(results)
    lines: List[str] = []
    if markdown:
        lines.append("| ID | Scenario | Status | Time | Detail |")
        lines.append("| --- | --- | --- | ---: | --- |")
        for r in results:
            st = "PASS" if r.passed else "FAIL"
            lines.append(f"| `{r.scenario_id}` | {r.title} | **{st}** | {r.duration_s:.2f}s | {r.detail} |")
        lines.append("")
        lines.append(f"**Summary:** {passed}/{total} scenarios passed.")
    else:
        lines.append("=" * 88)
        lines.append(f"LAPO Multi-Agent Observer Smoke Simulation ({passed}/{total} PASSED)")
        lines.append("=" * 88)
        for r in results:
            tag = "[PASS]" if r.passed else "[FAIL]"
            lines.append(f"{tag} {r.scenario_id} ({r.duration_s:.2f}s) - {r.title}")
            lines.append(f"       {r.detail}")
        lines.append("=" * 88)
    return "\n".join(lines)


def _format_live_report(report: Mapping[str, Any], *, markdown: bool = False) -> str:
    lines: List[str] = []
    observers = list(report.get("observers") or [])
    tiers = dict(report.get("tier_readiness") or {})
    if markdown:
        lines.append(f"### Live Observer Pre-Flight Health Check (`{report.get('policy_path')}`)")
        lines.append("")
        lines.append("| Observer | Role | Model | Status | Latency | Route | Detail |")
        lines.append("| --- | --- | --- | --- | ---: | --- | --- |")
        for o in observers:
            role = "Lead" if o.get("is_lead") else "Peer"
            st = "**OK**" if o.get("ok") else f"**FAIL ({o.get('category')})**"
            lines.append(
                f"| `{o['observer_id']}` | {role} | `{o['model']}` | {st} | {o['elapsed_s']:.2f}s | {o.get('route') or '-'} | {o.get('detail')} |"
            )
    else:
        lines.append("=" * 88)
        lines.append(f"LAPO Live Observer Pre-Flight Health Check ({report.get('policy_path')})")
        lines.append("=" * 88)
        for o in observers:
            tag = "[ OK ]" if o.get("ok") else "[FAIL]"
            role = " (LEAD)" if o.get("is_lead") else ""
            lines.append(
                f"{tag} {o['observer_id']}{role} | model={o['model']} | {o['elapsed_s']:.2f}s | {o.get('category')} | {o.get('route') or 'default'}"
            )
            if not o.get("ok"):
                lines.append(f"       -> {o.get('detail')}")
        lines.append("-" * 88)
        lines.append("Laya Tier Quorum Readiness:")
        for t_name, info in tiers.items():
            t_tag = "READY" if info.get("ready") else "BLOCKED"
            lead_note = "Lead=OK" if info.get("lead_ok") else "Lead=FAILED"
            lines.append(
                f"  {t_name:<8}: {t_tag:<7} ({info.get('healthy')}/{info.get('assigned')} healthy, quorum>={info.get('quorum_needed')}, {lead_note})"
            )
        lines.append("=" * 88)
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "serve":
        from tools.observer_smoke.mock_server import serve_cli
        return serve_cli(argv[1:])

    parser = argparse.ArgumentParser(
        prog="python -m tools.observer_smoke",
        description="LAPO Multi-Agent Observer Smoke Test Suite & Live Provider Pre-Flight Health Checker.",
    )
    parser.add_argument(
        "--mode",
        choices=("mock", "live", "strata-e2e"),
        default="mock",
        help=(
            "mock = fast deterministic localhost simulation (default); "
            "live = probe real workspace review_policy.json observers; "
            "strata-e2e = run all 6 real-Strata end-to-end scenarios headlessly with MockObserverServer"
        ),
    )
    parser.add_argument("--only", nargs="*", help="Filter scenario IDs (e.g. --only S2 S3 or --only E1 E4 E6)")
    parser.add_argument("--workspace", help="Workspace directory containing .orchestrator/review_policy.json (live mode)")
    parser.add_argument("--policy", help="Explicit path to review_policy.json (live mode)")
    parser.add_argument("--timeout", type=float, default=25.0, help="Per-observer timeout in seconds for live mode (default: 25)")
    parser.add_argument("--work-root", default="H:\\TEST_FOLDER_LAPO\\SMOKE_TESTS", help="Output root for strata-e2e workspaces & logs")
    parser.add_argument("--api-url", help="Strata API base URL for strata-e2e (default: local port 47831 /v1)")
    parser.add_argument("--api-key", default="strata-local", help="Strata API key for strata-e2e (default: strata-local)")
    parser.add_argument("--model", help="Strata model ID for strata-e2e (default: auto-detect active loaded model)")
    parser.add_argument("--slow-delay", type=float, default=8.0, help="Per-stage delay in seconds for E3 slow reviewer (default: 8)")
    parser.add_argument("--scenario-timeout", type=float, default=360.0, help="Per-scenario wall-clock watchdog in seconds for strata-e2e (default: 360)")
    parser.add_argument("--reasoning-effort", default="medium", help="Reasoning effort for strata-e2e (default: medium; use 'none' to omit)")
    parser.add_argument("--no-qwen4-profile", action="store_true", help="Disable qwen4_sampling_profile in strata-e2e")
    parser.add_argument("--laya", choices=("disabled", "shadow", "active"), default="disabled", help="Laya mode for strata-e2e (default: disabled)")
    parser.add_argument("--markdown", action="store_true", help="Output GitHub-flavored Markdown table")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    parser.add_argument("--verbose-server", action="store_true", help="Print every simulated HTTP request in mock mode")
    args = parser.parse_args(argv)

    if args.mode == "mock":
        results = run_all_smoke_scenarios(only=args.only, verbose_server=args.verbose_server)
        if args.json:
            print(json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False))
        else:
            print(_format_mock_table(results, markdown=args.markdown))
        return 0 if all(r.passed for r in results) else 1

    if args.mode == "strata-e2e":
        from tools.observer_smoke.strata_e2e import run_strata_e2e_suite

        eff = None if str(args.reasoning_effort or "").strip().lower() in ("", "none", "inherit") else args.reasoning_effort
        summary = run_strata_e2e_suite(
            work_root=Path(args.work_root),
            api_url=args.api_url,
            api_key=args.api_key,
            model_name=args.model,
            only=args.only,
            slow_delay_s=args.slow_delay,
            scenario_timeout_s=args.scenario_timeout,
            reasoning_effort=eff,
            qwen4_sampling_profile=not args.no_qwen4_profile,
            laya_mode=args.laya,
        )
        if args.json:
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        elif args.markdown:
            print((Path(summary["run_root"]) / "summary.md").read_text(encoding="utf-8"))
        else:
            print("\n" + "=" * 88)
            print(f"STRATA E2E SUMMARY: {summary['passed_count']}/{summary['total_count']} PASSED")
            print(f"Summary JSON : {Path(summary['run_root']) / 'summary.json'}")
            print(f"Summary MD   : {Path(summary['run_root']) / 'summary.md'}")
            print("=" * 88)
            for item in summary["results"]:
                tag = "[PASS]" if item["passed"] else "[FAIL]"
                print(f"{tag} {item['scenario_id']} ({item['duration_s']:.1f}s) - {item['title']}")
                print(f"       {item['detail']}")
                print(f"       Log: {item['log_file']}")
            print("=" * 88)
        return 0 if summary["passed_count"] == summary["total_count"] and summary["total_count"] > 0 else 1

    report = probe_live_policy_observers(
        workspace=args.workspace,
        policy_path=args.policy,
        timeout_s=args.timeout,
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(_format_live_report(report, markdown=args.markdown))
    tiers = report.get("tier_readiness") or {}
    any_assigned = any(int(v.get("assigned") or 0) > 0 for v in tiers.values())
    all_assigned_ready = all(v.get("ready") for v in tiers.values() if int(v.get("assigned") or 0) > 0)
    return 0 if (any_assigned and all_assigned_ready) else 1


if __name__ == "__main__":
    raise SystemExit(main())
