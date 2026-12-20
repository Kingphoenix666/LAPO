"""
Phase B1 Regression Suite — LAPO MCP Contract 1.1:
- CAS-01 / CAS-02: Optimistic concurrency (expected_sha256 / expected_revision_id) & mandatory Remote CAS
- IDEM-01 / IDEM-02: Durable Idempotency Store replay & payload-conflict rejection
- ExecutionBridge: Symlink-safe state-dir IPC, TTL expiry, dedup, single-executor guard
- Contract 1.1 Control/Review/Snapshot tools & server-side permission isolation + approval digest binding
- SSE-01 / SSE-02: Pure ASGI `/events` stream, Last-Event-ID precedence, resync_required, and live token revocation
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest

from lapo.config import RuntimeConfig, StateStorageConfig
from lapo.core.execution_bridge import ExecutionBridge
from lapo.mcp.events_stream import ActivitySseRouter, parse_sse_cursor
from lapo.mcp.http_auth import BearerTokenAuthMiddleware
from lapo.mcp.idempotency import compute_payload_digest
from lapo.mcp.identities import (
    MCP_ROLE_ADMIN,
    MCP_ROLE_EXECUTOR,
    MCP_ROLE_OBSERVER,
    McpIdentityRegistry,
    McpPrincipal,
    make_builtin_principal,
)
from lapo.mcp.policies import McpWorkspaceEntry, resolve_rule_profile
from lapo.mcp.registry import MultiWorkspaceMcpRegistry
from lapo.mcp.service import (
    LAPO_MCP_CONTRACT_EXTENSION_VERSION,
    LAPO_MCP_CONTRACT_VERSION,
    LapoMcpService,
)
from lapo.models import sha256_bytes
from lapo.review.arbiter import AUTHORITY_MODE_MANUAL_APPROVAL, ArbiterPolicy, save_live_request_policy
from lapo.review.bridge import ReviewLiveRequestBridge
from lapo.review.journal import ActivityJournal
from lapo.review.policy import ReviewPolicy
from lapo.review.room import ReviewRoom


def _make_env(tmp_path: Path) -> RuntimeConfig:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    cfg = RuntimeConfig(
        workspace_dir=ws,
        state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=st),
    )
    cfg.ensure_orchestrator_dirs()
    return cfg


def test_cas01_and_cas02_optimistic_concurrency_and_mandatory_remote_cas(tmp_path: Path) -> None:
    cfg = _make_env(tmp_path)
    exec_p = make_builtin_principal("executor:local")
    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="team_ws",
                workspace_dir=cfg.workspace_dir,
                state_dir=cfg.orchestrator_dir,
                rule_name="workspace_full_access",
            )
        ],
        enforce_remote_cas=True,
    )
    _, _, svc = reg.resolve("team_ws", principal=exec_p)
    assert svc.require_cas_for_writes is True

    # CAS-02: Remote write without CAS precondition MUST be rejected.
    no_cas = svc.write_file("src/a.py", "v1\n", approved=True)
    assert no_cas["ok"] is False
    assert no_cas["status"] == "cas_required"
    assert not (cfg.workspace_dir / "src/a.py").exists()

    # Create with explicit absence assertion succeeds.
    created = svc.write_file("src/a.py", "v1\n", approved=True, expected_sha256="__absent__")
    assert created["ok"] is True
    sha_v1 = created["content_hash"]
    rev_v1 = created["file_revision_id"]

    # Re-creating with absence assertion now fails with base_revision_mismatch.
    dup_create = svc.write_file("src/a.py", "overwrite\n", approved=True, expected_sha256="")
    assert dup_create["ok"] is False
    assert dup_create["status"] == "base_revision_mismatch"
    assert dup_create["file_exists"] is True
    assert dup_create["current_sha256"] == sha_v1
    assert (cfg.workspace_dir / "src/a.py").read_text(encoding="utf-8") == "v1\n"

    # Patch with valid dual preconditions (both sha256 AND revision_id) succeeds.
    patched = svc.patch_file(
        "src/a.py",
        "v1",
        "v2",
        approved=True,
        expected_sha256=sha_v1,
        expected_revision_id=rev_v1,
    )
    assert patched["ok"] is True
    sha_v2 = patched["content_hash"]
    rev_v2 = patched["file_revision_id"]

    # CAS-01: Stale patch using old sha_v1 MUST fail closed without modifying disk.
    stale_patch = svc.patch_file(
        "src/a.py",
        "v2",
        "v3_stale",
        approved=True,
        expected_sha256=sha_v1,
    )
    assert stale_patch["ok"] is False
    assert stale_patch["status"] == "base_revision_mismatch"
    assert stale_patch["current_sha256"] == sha_v2
    assert (cfg.workspace_dir / "src/a.py").read_text(encoding="utf-8") == "v2\n"

    # Dual check: right sha + wrong revision_id MUST also fail (both must match).
    half_bad = svc.patch_file(
        "src/a.py",
        "v2",
        "v3_bad_rev",
        approved=True,
        expected_sha256=sha_v2,
        expected_revision_id=rev_v1,
    )
    assert half_bad["ok"] is False
    assert half_bad["status"] == "base_revision_mismatch"
    assert half_bad["current_revision_id"] == rev_v2

    # Delete requires matching CAS too.
    bad_del = svc.delete_file("src/a.py", approved=True, expected_sha256=sha_v1)
    assert bad_del["ok"] is False
    assert bad_del["status"] == "base_revision_mismatch"
    ok_del = svc.delete_file("src/a.py", approved=True, expected_sha256=sha_v2, expected_revision_id=rev_v2)
    assert ok_del["ok"] is True
    assert not (cfg.workspace_dir / "src/a.py").exists()


def test_idem01_and_idem02_idempotent_replay_and_payload_conflict(tmp_path: Path) -> None:
    cfg = _make_env(tmp_path)
    exec_p = make_builtin_principal("executor:local")
    svc = LapoMcpService(
        cfg.workspace_dir,
        workspace_alias="idem_ws",
        state_dir=cfg.orchestrator_dir,
        rule_profile=resolve_rule_profile("workspace_full_access"),
        principal=exec_p,
    )

    r1 = svc.write_file("src/idem.py", "X = 1\n", approved=True, idempotency_key="k-write-1")
    assert r1["ok"] is True
    assert r1.get("idempotent_replay") is not True

    # IDEM-01: Identical retry replays stored result without creating a second revision.
    r2 = svc.write_file("src/idem.py", "X = 1\n", approved=True, idempotency_key="k-write-1")
    assert r2["ok"] is True
    assert r2["idempotent_replay"] is True
    assert r2["file_revision_id"] == r1["file_revision_id"]

    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=cfg.workspace_dir.name)
    assert len(journal.list_file_revisions(rel_path="src/idem.py")) == 1

    # IDEM-02: Same key with DIFFERENT payload must fail with idempotency_key_conflict.
    r_conflict = svc.write_file("src/idem.py", "X = 2\n", approved=True, idempotency_key="k-write-1")
    assert r_conflict["ok"] is False
    assert r_conflict["status"] == "idempotency_key_conflict"
    assert (cfg.workspace_dir / "src/idem.py").read_text(encoding="utf-8") == "X = 1\n"


def test_execution_bridge_ownership_ttl_dedup_and_validation(tmp_path: Path) -> None:
    cfg = _make_env(tmp_path)
    bridge = ExecutionBridge(cfg.orchestrator_dir)

    # Invalid command rejected cleanly.
    bad = bridge.issue_command(command="rm -rf /", actor_id="admin")
    assert bad["ok"] is False
    assert bad["status"] == "invalid_command"

    # Acquire ownership by PID 1111 -> duplicate start blocked.
    acquired, _st = bridge.acquire_executor_ownership(run_id="run_1", owner_pid=1111, active_phase_id=1)
    assert acquired is True
    acquired2, _ = bridge.acquire_executor_ownership(run_id="run_2", owner_pid=2222, active_phase_id=1)
    assert acquired2 is False

    dup_start = bridge.issue_command(command="start", actor_id="admin")
    assert dup_start["ok"] is False
    assert dup_start["status"] == "executor_already_running"

    # Issue pause with idempotency_key -> deduped on replay, conflict on different command.
    t0 = datetime(2026, 12, 18, 8, 0, 0, tzinfo=timezone.utc)
    c1 = bridge.issue_command(command="pause", actor_id="admin", idempotency_key="cmd-1", ttl_seconds=30, now_utc=t0)
    assert c1["ok"] is True
    c1_replay = bridge.issue_command(command="pause", actor_id="admin", idempotency_key="cmd-1", ttl_seconds=30, now_utc=t0)
    assert c1_replay["ok"] is True and c1_replay.get("idempotent_replay") is True
    assert c1_replay["command_record"]["request_id"] == c1["command_record"]["request_id"]

    c1_conflict = bridge.issue_command(command="stop", actor_id="admin", idempotency_key="cmd-1", now_utc=t0)
    assert c1_conflict["ok"] is False and c1_conflict["status"] == "idempotency_key_conflict"

    # Non-owner PID sees no pending commands; owner PID sees and acks once.
    assert bridge.poll_pending_commands(owner_pid=9999, now_utc=t0 + timedelta(seconds=5)) == []
    pending = bridge.poll_pending_commands(owner_pid=1111, now_utc=t0 + timedelta(seconds=5))
    assert len(pending) == 1
    assert pending[0]["command"] == "pause"
    acked = bridge.ack_command(pending[0]["request_id"], outcome="paused", now_utc=t0 + timedelta(seconds=6))
    assert acked is not None and acked["status"] == "consumed"
    assert bridge.poll_pending_commands(owner_pid=1111, now_utc=t0 + timedelta(seconds=7)) == []

    # Expired command is marked expired and never executed.
    c_exp = bridge.issue_command(command="resume", actor_id="admin", ttl_seconds=10, now_utc=t0)
    assert c_exp["ok"] is True
    assert bridge.poll_pending_commands(owner_pid=1111, now_utc=t0 + timedelta(seconds=60)) == []


def test_contract11_control_tools_permissions_and_approval_digest_binding(tmp_path: Path) -> None:
    cfg = _make_env(tmp_path)
    full_rule = resolve_rule_profile("workspace_full_access")
    obs = make_builtin_principal("observer:gpt")
    admin = make_builtin_principal("admin")

    svc_obs = LapoMcpService(
        cfg.workspace_dir, workspace_alias="ctrl_ws", state_dir=cfg.orchestrator_dir,
        rule_profile=full_rule, principal=obs, transport="streamable-http",
    )
    svc_admin = LapoMcpService(
        cfg.workspace_dir, workspace_alias="ctrl_ws", state_dir=cfg.orchestrator_dir,
        rule_profile=full_rule, principal=admin, transport="streamable-http",
    )

    # Capabilities advertise 1.0 base + 1.1 extension cleanly.
    caps_admin = svc_admin.get_capabilities()
    assert caps_admin["lapo_contract"] == LAPO_MCP_CONTRACT_VERSION
    assert LAPO_MCP_CONTRACT_EXTENSION_VERSION in caps_admin["supported_contracts"]
    assert caps_admin["event_stream_path"] == "/events"
    assert caps_admin["capabilities"]["sse_event_stream"] is True
    assert caps_admin["capabilities"]["control_tools"] is True

    # Observer is strictly denied all control/snapshot tools even under workspace_full_access.
    assert svc_obs.submit_live_request(prompt="do X")["status"] == "denied"
    assert svc_obs.review_action(action="reject_proposal", target_id="prop-1")["status"] == "denied"
    assert svc_obs.execution_control(command="pause")["status"] == "denied"
    assert svc_obs.list_snapshots()["status"] == "denied"
    # But observer CAN read workspace activity.
    assert svc_obs.get_workspace_activity()["ok"] is True

    # Admin can submit live requests, list snapshots, and issue execution control commands.
    lr = svc_admin.submit_live_request(prompt="Check edge cases", phase="1", idempotency_key="lr-1")
    assert lr["ok"] is True
    assert lr["request"]["origin_actor_id"] == "admin"
    assert svc_admin.list_snapshots()["ok"] is True
    ec = svc_admin.execution_control(command="pause", reason="operator pause", idempotency_key="ec-1")
    assert ec["ok"] is True and ec["status"] == "queued"

    # Approval digest binding on review_action(approve_proposal).
    policy = ArbiterPolicy(authority_mode=AUTHORITY_MODE_MANUAL_APPROVAL, cooldown_seconds=0)
    save_live_request_policy(cfg.orchestrator_dir / "review_policy.json", policy)
    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=cfg.workspace_dir.name)
    rev = journal.record_file_revision(
        "src/target.py", operation="write", new_content="x = 1\n", phase_id=1, actor_id="executor:local"
    )
    rp = ReviewPolicy.from_dict(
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
        journal=journal,
        policy=rp,
        project_id=cfg.workspace_dir.name,
        run_id=journal.run_id,
        phase_id=1,
    )
    prof = rp.observer_policy("observer:gpt")
    sub_res = room.submit_review(
        obs,
        prof,
        finding={
            "event_seq": journal.last_event_seq,
            "category": "correctness",
            "severity": "high",
            "confidence": 0.95,
            "title": "Fix edge case",
            "description": "Edge case issue",
            "recommended_change": "Handle None",
            "suggest_live_request": True,
            "evidence": [
                {
                    "file": "src/target.py",
                    "revision_id": rev.file_revision_id,
                    "content_hash": rev.content_hash,
                    "line_start": 1,
                    "line_end": 1,
                }
            ],
        },
        no_findings=False,
        review_complete=True,
        idempotency_key="b1-finding-1",
    )
    assert sub_res["ok"] is True, sub_res
    from lapo.core.live_request_manager import LiveRequestManager

    rbridge = ReviewLiveRequestBridge.from_orchestrator_dir(
        cfg.orchestrator_dir, live_request_manager=LiveRequestManager(cfg), journal=journal
    )
    ev = rbridge.evaluate_and_enqueue(phase_id=1)
    pid = ev["arbitration"]["decisions"][0]["decision_id"]

    # Wrong digest MUST be rejected before approving.
    wrong_digest = svc_admin.review_action(
        action="approve_proposal", target_id=pid, expected_digest="0000bad"
    )
    assert wrong_digest["ok"] is False
    assert wrong_digest["status"] == "approval_digest_mismatch"

    # Matching digest succeeds.
    prop = rbridge.arbiter.get_proposal(pid)
    assert prop is not None
    good_digest = compute_payload_digest(
        {
            "decision_id": prop.get("decision_id"),
            "finding_ids": list(prop.get("finding_ids") or []),
            "evidence_revision_ids": list(prop.get("evidence_revision_ids") or []),
            "prompt": str(prop.get("prompt") or ""),
        }
    )
    ok_app = svc_admin.review_action(
        action="approve_proposal", target_id=pid, expected_digest=good_digest, idempotency_key="app-1"
    )
    assert ok_app["ok"] is True


def test_sse01_and_sse02_cursor_precedence_resync_and_live_revocation(tmp_path: Path) -> None:
    cfg = _make_env(tmp_path)
    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=cfg.workspace_dir.name)
    e1 = journal.append_event("phase.started", "Phase 1 started", phase_id=1)
    e2 = journal.append_event("file.write.committed", "Wrote a.py", phase_id=1, metadata={"path": "src/a.py"})
    e3 = journal.append_event("verification.completed", "Tests passed", phase_id=1)
    assert (e1.event_seq, e2.event_seq, e3.event_seq) == (1, 2, 3)

    # Cursor parser unit check: Last-Event-ID strictly wins over query after_seq.
    assert parse_sse_cursor("2", "0") == (2, "last_event_id")
    assert parse_sse_cursor("evt_000002_deadbeef", "0") == (2, "last_event_id")
    assert parse_sse_cursor("", "1") == (1, "query")

    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="sse_ws",
                workspace_dir=cfg.workspace_dir,
                state_dir=cfg.orchestrator_dir,
                rule_name="read_only",
            )
        ]
    )
    id_reg = McpIdentityRegistry()
    admin_p = id_reg.register_builtin("admin", "tok-sse-admin")

    async def _fallback(_scope, _receive, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"not found", "more_body": False})

    sse_router = ActivitySseRouter(
        _fallback,
        registry=reg,
        identity_registry=id_reg,
        poll_interval_s=0.05,
        heartbeat_interval_s=0.2,
    )
    app = BearerTokenAuthMiddleware(
        sse_router,
        identity_registry=id_reg,
        require_auth=True,
        allow_legacy_tokens=False,
    )

    async def _run_sse_request(
        query: str,
        *,
        token: str,
        last_event_id: str = "",
        revoke_after_chunks: int | None = None,
    ) -> tuple[int, str]:
        headers = [(b"authorization", f"Bearer {token}".encode("utf-8"))]
        if last_event_id:
            headers.append((b"last-event-id", last_event_id.encode("utf-8")))
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/events",
            "query_string": query.encode("utf-8"),
            "headers": headers,
            "client": ("127.0.0.1", 5555),
        }
        status_holder = {"status": 0}
        chunks: List[bytes] = []
        done_evt = asyncio.Event()

        async def _receive():
            await done_evt.wait()
            return {"type": "http.disconnect"}

        async def _send(msg):
            if msg["type"] == "http.response.start":
                status_holder["status"] = msg["status"]
            elif msg["type"] == "http.response.body":
                body = msg.get("body") or b""
                if body:
                    chunks.append(body)
                if revoke_after_chunks is not None and len(chunks) == revoke_after_chunks:
                    id_reg.revoke_session(admin_p.session_id)
                if not msg.get("more_body", False):
                    done_evt.set()

        await app(scope, _receive, _send)
        return status_holder["status"], b"".join(chunks).decode("utf-8", errors="replace")

    # SSE-01a: Reconnect with Last-Event-ID=1 (even if after_seq=0) delivers ONLY seq 2 and 3.
    st, body = asyncio.run(_run_sse_request("workspace=sse_ws&after_seq=0&once=1", token="tok-sse-admin", last_event_id="1"))
    assert st == 200
    assert "event: connected" in body
    assert "id: 1\n" not in body
    assert "id: 2\n" in body
    assert "id: 3\n" in body
    assert ": heartbeat" in body
    # Heartbeats must NEVER be written to ActivityJournal.
    assert journal.last_event_seq == 3

    # SSE-01b: Cursor ahead of journal head triggers resync_required cleanly.
    st_resync, body_resync = asyncio.run(
        _run_sse_request("workspace=sse_ws&after_seq=99&once=1", token="tok-sse-admin")
    )
    assert st_resync == 200
    assert "event: resync_required" in body_resync

    # SSE-02: Revoking token mid-stream terminates open stream with `event: revoked`.
    st_rev, body_rev = asyncio.run(
        _run_sse_request("workspace=sse_ws&after_seq=0&max_ticks=20", token="tok-sse-admin", revoke_after_chunks=2)
    )
    assert st_rev == 200
    assert "event: revoked" in body_rev


def test_contract11_workspace_revision_http_endpoint_works_for_non_observer_and_enforces_globs(
    tmp_path: Path,
) -> None:
    from lapo.mcp.policies import McpRuleProfile

    cfg = _make_env(tmp_path)
    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=cfg.workspace_dir.name)
    rev_ok = journal.record_file_revision(
        "src/app.py", operation="mcp_write", new_content="print('hi')\n", phase_id=1, actor_id="external_mcp_client"
    )
    rev_denied = journal.record_file_revision(
        "private/internal.txt", operation="mcp_write", new_content="secret-ish\n", phase_id=1, actor_id="external_mcp_client"
    )

    scoped_rule = McpRuleProfile(
        name="custom_scoped",
        allowed_tools=["lapo_get_capabilities", "lapo_get_status", "lapo_read_file"],
        read_deny_globs=["private/**"],
    )
    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="rev_ws",
                workspace_dir=cfg.workspace_dir,
                state_dir=cfg.orchestrator_dir,
                rule_name="custom_scoped",
            )
        ],
        custom_rules={"custom_scoped": scoped_rule},
    )

    async def _fallback(_scope, _receive, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"not found", "more_body": False})

    router = ActivitySseRouter(_fallback, registry=reg)
    app = BearerTokenAuthMiddleware(router, tokens=("legacy-tok-123",), require_auth=True, allow_legacy_tokens=True)

    async def _get_rev(rev_id: str) -> tuple[int, dict]:
        scope = {
            "type": "http",
            "method": "GET",
            "path": f"/revisions/{rev_id}",
            "query_string": b"workspace=rev_ws",
            "headers": [(b"authorization", b"Bearer legacy-tok-123")],
            "client": ("127.0.0.1", 5556),
        }
        status_holder = {"status": 0}
        chunks: List[bytes] = []

        async def _receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg):
            if msg["type"] == "http.response.start":
                status_holder["status"] = msg["status"]
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body") or b"")

        await app(scope, _receive, _send)
        return status_holder["status"], json.loads(b"".join(chunks).decode("utf-8"))

    st_ok, data_ok = asyncio.run(_get_rev(rev_ok.file_revision_id))
    assert st_ok == 200
    assert data_ok["ok"] is True
    assert "print('hi')" in data_ok["content"]

    st_denied, data_denied = asyncio.run(_get_rev(rev_denied.file_revision_id))
    assert st_denied == 403
    assert data_denied["ok"] is False
    assert data_denied["status"] == "denied"
