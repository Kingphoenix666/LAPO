"""
End-to-End Multi-Agent Observer Simulation & Fault-Injection Smoke Suite.

Runs the UNMODIFIED LAPO review stack (`ObserverRunner`, `OpenAIObserverProvider`,
`ReviewRoom`, `FindingArbiter`, `ReviewLiveRequestBridge`, `PhaseReviewGate`,
`ProjectOrchestrator`, `fetch_provider_models`) over real localhost HTTP against
`tools.observer_smoke.MockObserverServer`.

Zero external APIs, zero flaky free-tier rate limits, zero modifications to `lapo/`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tools.observer_smoke.mock_server import MockObserverServer
from tools.observer_smoke.runner import (
    scenario_s1_catalog_discovery,
    scenario_s2_clean_phase_auto_approve,
    scenario_s3_defect_live_request_fix_loop,
    scenario_s4_flaky_429_auto_retry,
    scenario_s5_quorum_waives_faulty_non_lead,
    scenario_s6_lead_failure_fails_closed,
    scenario_s7_slow_observer_extends_gate_deadline,
    scenario_s8_outage_recovery_auto_resume,
    scenario_s9_conflict_detection_and_transient_filter,
)


@pytest.fixture()
def mock_observer_server():
    with MockObserverServer(port=0, verbose=False) as server:
        yield server


def test_s1_catalog_discovery(mock_observer_server: MockObserverServer, tmp_path: Path) -> None:
    detail, metrics = scenario_s1_catalog_discovery(mock_observer_server, tmp_path)
    assert metrics["discovered_count"] >= 10
    assert "context_length=128K" in detail


def test_s2_clean_phase_auto_approve(mock_observer_server: MockObserverServer, tmp_path: Path) -> None:
    _, metrics = scenario_s2_clean_phase_auto_approve(mock_observer_server, tmp_path)
    assert metrics["http_requests"] >= 6


def test_s3_defect_live_request_fix_loop(mock_observer_server: MockObserverServer, tmp_path: Path) -> None:
    _, metrics = scenario_s3_defect_live_request_fix_loop(mock_observer_server, tmp_path)
    assert metrics["live_request_id"]


def test_s4_flaky_429_auto_retry(mock_observer_server: MockObserverServer, tmp_path: Path) -> None:
    _, metrics = scenario_s4_flaky_429_auto_retry(mock_observer_server, tmp_path)
    assert int(metrics["status_counts"].get("429", 0)) >= 2
    assert int(metrics["status_counts"].get("200", 0)) >= 6


def test_s5_quorum_waives_faulty_non_lead(mock_observer_server: MockObserverServer, tmp_path: Path) -> None:
    _, metrics = scenario_s5_quorum_waives_faulty_non_lead(mock_observer_server, tmp_path)
    assert set(metrics["verified_fault_modes"]) == {
        "404_not_found",
        "403_forbidden",
        "malformed_json",
        "truncated_length",
    }


def test_s6_lead_failure_fails_closed(mock_observer_server: MockObserverServer, tmp_path: Path) -> None:
    _, metrics = scenario_s6_lead_failure_fails_closed(mock_observer_server, tmp_path)
    assert metrics["runner_status"] == "independent_review_pending"
    assert metrics["gate_reason"] == "REVIEW_APPROVAL_TIMEOUT_ESCALATED_TO_OWNER"


def test_s7_slow_observer_extends_gate_deadline(mock_observer_server: MockObserverServer, tmp_path: Path) -> None:
    _, metrics = scenario_s7_slow_observer_extends_gate_deadline(mock_observer_server, tmp_path)
    assert metrics["elapsed_s"] >= 0.70


def test_s8_outage_recovery_auto_resume(mock_observer_server: MockObserverServer, tmp_path: Path) -> None:
    _, metrics = scenario_s8_outage_recovery_auto_resume(mock_observer_server, tmp_path)
    assert metrics["recovery_status"] == "reviewed"


def test_s9_conflict_detection_and_transient_filter(mock_observer_server: MockObserverServer, tmp_path: Path) -> None:
    _, metrics = scenario_s9_conflict_detection_and_transient_filter(mock_observer_server, tmp_path)
    assert metrics["needs_user_decision_count"] >= 1
    assert "opposing_recommended_changes" in metrics["conflict_reasons"]
