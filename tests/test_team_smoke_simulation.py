"""
End-to-End LAPO TeamHub Local TLS 1.3 & Multi-Client Security Smoke Suite.

Runs the UNMODIFIED LAPO TeamHub & MCP security stack over real localhost TCP + TLS 1.3
sockets (ECDSA P-256) with zero external services, zero edits to `lapo/`, and complete
isolation inside `tmp_path`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tools.team_smoke.runner import (
    _has_tls_generator,
    scenario_t1_auto_tls_pinning_zero_leak_and_rotation,
    scenario_t2_wrong_tokens_legacy_block_and_proxy_spoof,
    scenario_t3_invite_lifecycle_pairing_replay_expiry_and_revoke,
    scenario_t4_immediate_revocation_http_and_sse,
    scenario_t5_ip_allowlist_and_transport_guards,
    scenario_t6_rbac_and_workspace_isolation,
    scenario_t7_llm_egress_policy_matrix,
    scenario_t8_phase_c2_session_lease_and_promotion_over_tls,
    scenario_t9_pull_mirror_opt_in_and_sha_integrity,
    scenario_t10_concurrent_multi_client_and_attackers,
    scenario_t11_remote_ai_helper_assists_host_and_enforces_egress,
    scenario_t12_multi_member_ai_helpers_consensus_on_host,
)

pytestmark = pytest.mark.skipif(
    not _has_tls_generator(),
    reason="Requires Python 'cryptography' or 'openssl' CLI for ECDSA P-256 Auto-TLS certificate generation.",
)


def test_t1_auto_tls_pinning_zero_leak_and_rotation(tmp_path: Path) -> None:
    detail, metrics = scenario_t1_auto_tls_pinning_zero_leak_and_rotation(tmp_path)
    assert "1.3" in metrics["tls_version"]
    assert "0 leaked bytes" in detail


def test_t2_wrong_tokens_legacy_block_and_proxy_spoof(tmp_path: Path) -> None:
    _, metrics = scenario_t2_wrong_tokens_legacy_block_and_proxy_spoof(tmp_path)
    assert metrics["wrong_token_status"] == 401
    assert metrics["legacy_status"] == 401
    assert metrics["owner_status"] == 200


def test_t3_invite_lifecycle_pairing_replay_expiry_and_revoke(tmp_path: Path) -> None:
    _, metrics = scenario_t3_invite_lifecycle_pairing_replay_expiry_and_revoke(tmp_path)
    assert metrics["device_id"].startswith("dev_")
    assert "1.3" in metrics["tls_version"]


def test_t4_immediate_revocation_http_and_sse(tmp_path: Path) -> None:
    _, metrics = scenario_t4_immediate_revocation_http_and_sse(tmp_path)
    assert metrics["post_revoke_status"] == 401


def test_t5_ip_allowlist_and_transport_guards(tmp_path: Path) -> None:
    _, metrics = scenario_t5_ip_allowlist_and_transport_guards(tmp_path)
    assert metrics["blocked_ip_status"] == 403
    assert set(metrics["valid_modes"]) == {"behind_tls_proxy_loopback", "auto_tls_ecdsa_p256"}


def test_t6_rbac_and_workspace_isolation(tmp_path: Path) -> None:
    _, metrics = scenario_t6_rbac_and_workspace_isolation(tmp_path)
    assert metrics["visible_workspaces"] == ["team_proj"]
    assert metrics["blocked_routes_verified"] >= 7


def test_t7_llm_egress_policy_matrix(tmp_path: Path) -> None:
    _, metrics = scenario_t7_llm_egress_policy_matrix(tmp_path)
    assert metrics["cases_verified"] >= 7


def test_t8_phase_c2_session_lease_and_promotion_over_tls(tmp_path: Path) -> None:
    _, metrics = scenario_t8_phase_c2_session_lease_and_promotion_over_tls(tmp_path)
    assert metrics["fencing_token"] >= 1
    assert metrics["promotion_id"]


def test_t9_pull_mirror_opt_in_and_sha_integrity(tmp_path: Path) -> None:
    _, metrics = scenario_t9_pull_mirror_opt_in_and_sha_integrity(tmp_path)
    assert metrics["mirrored_files"] >= 3


def test_t10_concurrent_multi_client_and_attackers(tmp_path: Path) -> None:
    _, metrics = scenario_t10_concurrent_multi_client_and_attackers(tmp_path)
    assert metrics["concurrent_tasks"] == 12
    assert metrics["connected_devices"] == 3


def test_t11_remote_ai_helper_assists_host_and_enforces_egress(tmp_path: Path) -> None:
    _, metrics = scenario_t11_remote_ai_helper_assists_host_and_enforces_egress(tmp_path)
    assert metrics["egress_blocked"] is True
    assert metrics["queued_live_requests"] >= 1


def test_t12_multi_member_ai_helpers_consensus_on_host(tmp_path: Path) -> None:
    _, metrics = scenario_t12_multi_member_ai_helpers_consensus_on_host(tmp_path)
    assert metrics["before_consensus"] == 0
    assert metrics["after_consensus"] >= 1
    assert metrics["connected_devices"] == 2
