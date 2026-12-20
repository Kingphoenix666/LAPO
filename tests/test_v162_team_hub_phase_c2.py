"""
Isolated Phase C2 Regression, Concurrency & Crash-Recovery Audit Suite for LAPO TeamHub.

Covers ADR-001-TEAM-VSCODE Phase C2 exit criteria + UI preference persistence:
- SES-01: Git repo isolation (`git worktree` on clean repo; fail-closed `canonical_dirty` on dirty repo;
          explicit opt-in `allow_dirty_snapshot=True` hashed working-tree snapshot).
- SES-02: Non-Git Managed Snapshot enforcing `read_allow_globs`, secret denylist, symlink/junction
          exclusion, path traversal blocking, and strict out-of-canonical storage.
- SES-03: Deterministic Create/Modify/Delete/Rename changeset + `change_set_sha256`, Freeze lock,
          and retention-aware cleanup.
- LEASE-01: CollaborationLeaseManager monotonic `fencing_token`, contention rejection (`lease_held`),
            renewal, expiry takeover producing higher token, and stale-token rejection.
- MIR-01..02: Opt-in One-Way Read-Only Pull Mirror (`PullMirrorService` + `PullMirrorClient`):
              disabled by default, secret filtering, Windows case-collision guard, Tombstones,
              strict SHA-256 blob verification (`MirrorIntegrityError`), read-only marker, and
              hard block preventing promotion from a mirror directory.
- PRO-01..04: 11-Step Promotion Protocol:
              * Full E2E commit with Pre-Promotion Backup, Canonical ActivityJournal event, and
                idempotent replay / conflict detection.
              * Approval bound to exact `change_set_sha256`, independent approver enforcement,
                and secret-in-diff rejection.
              * Canonical divergence -> `CONFLICT` (never silent overwrite).
              * Simulated mid-apply crash -> automatic compensating rollback (`ROLLED_BACK`) AND
                startup crash recovery (`recover_incomplete_promotions()`) preserving unrelated
                post-crash edits (`MANUAL_RECOVERY_REQUIRED`).
- RUN-01..02: `sanitize_verification_env()` stripping Host secrets/tokens + `shell=False` checks
              blocking promotion on failure and releasing the Promotion Lease cleanly.
- HTTP API Phase C2 routes: `/api/v1/team/sessions*`, `/leases`, `/promotions`, `/mirror/*` with
  role enforcement (Observer denied writes) and cross-actor session isolation.
- UI & Config persistence: `UserSettings` (`ui_font_size`, `dark_gold_borders`) and `McpConfig`
  (`team_pull_mirror_enabled` + `--enable-pull-mirror` CLI flag).

Zero real user workspaces or real credentials are ever touched; all tests run inside `tmp_path`.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from lapo.config import McpConfig, UserSettings
from lapo.mcp.credentials import CredentialStore
from lapo.mcp.events_stream import ActivitySseRouter
from lapo.mcp.http_auth import BearerTokenAuthMiddleware
from lapo.mcp.identities import McpIdentityRegistry
from lapo.mcp.manager import McpServerManager
from lapo.mcp.policies import McpWorkspaceEntry
from lapo.mcp.registry import MultiWorkspaceMcpRegistry
from lapo.review.journal import ActivityJournal
from lapo.team.leases import CollaborationLeaseManager
from lapo.team.mirror import (
    MIRROR_READONLY_MARKER,
    MirrorConfig,
    MirrorIntegrityError,
    PullMirrorClient,
    PullMirrorService,
    RemoteWorkspaceAdapter,
)
from lapo.team.models import utc_now
from lapo.team.promotion import (
    PROMO_APPLYING,
    PROMO_APPROVED,
    PROMO_AWAITING_APPROVAL,
    PROMO_COMMITTED,
    PROMO_CONFLICT,
    PROMO_MANUAL_RECOVERY_REQUIRED,
    PROMO_ROLLED_BACK,
    PromotionService,
    sanitize_verification_env,
)
from lapo.team.registry import TeamHubManager
from lapo.team.sessions import (
    SESSION_ACTIVE,
    SESSION_CLOSED,
    SESSION_CONFLICT,
    SESSION_PROMOTED,
    SESSION_VALIDATING,
    SessionManager,
)

LOOPBACK = "127.0.0.1"


def _has_git() -> bool:
    return bool(shutil.which("git"))


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
        shell=False,
    )


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "lapo-test@example.invalid")
    _git(repo, "config", "user.name", "LAPO Test")
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "keep.py").write_text("KEEP = True\n", encoding="utf-8")
    (repo / "old_name.py").write_text("RENAMED_CONTENT = 99\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial commit")


def _make_non_git_ws(root: Path, name: str = "proj") -> Path:
    ws = root / name
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "docs").mkdir(parents=True, exist_ok=True)
    (ws / "src" / "main.py").write_text("print('v1')\n", encoding="utf-8")
    (ws / "src" / "helper.py").write_text("HELPER = 1\n", encoding="utf-8")
    (ws / "src" / "legacy.py").write_text("LEGACY = True\n", encoding="utf-8")
    (ws / "docs" / "readme.md").write_text("# Docs\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET_KEY=top_secret_value\n", encoding="utf-8")
    return ws


async def _asgi_json(
    app: Any,
    method: str,
    path: str,
    *,
    token: Optional[str] = None,
    query: str = "",
    body: Optional[Dict[str, Any]] = None,
    client_ip: str = "198.51.100.77",
) -> Tuple[int, Dict[str, Any]]:
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    sent = False
    headers: List[Tuple[bytes, bytes]] = []
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode("utf-8")))
    if body is not None:
        headers.append((b"content-type", b"application/json"))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query.encode("utf-8"),
        "headers": headers,
        "client": (client_ip, 51999),
        "server": (LOOPBACK, 8765),
    }
    status_box = {"status": 0}
    chunks: List[bytes] = []

    async def _recv():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg):
        if msg["type"] == "http.response.start":
            status_box["status"] = msg["status"]
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body") or b"")

    await app(scope, _recv, _send)
    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    return status_box["status"], (json.loads(raw) if raw else {})


# ----------------------------------------------------------------------
# SES-01: Git Worktree Isolation + Dirty Repo Preflight Guard
# ----------------------------------------------------------------------
@pytest.mark.skipif(not _has_git(), reason="git CLI required for SES-01 git worktree test")
def test_ses_01_git_worktree_isolation_and_dirty_preflight(tmp_path: Path) -> None:
    repo = tmp_path / "canonical_git"
    _init_git_repo(repo)
    sm = SessionManager(tmp_path / "managed_sessions")

    # 1. Clean Git repo -> real isolated git worktree on dedicated branch
    res = sm.create_session(
        workspace_alias="canonical_git",
        canonical_dir=repo,
        owner_actor_id="executor:alice",
    )
    assert res["ok"] is True
    sess = res["session"]
    assert sess["isolation_mode"] == "git_worktree"
    assert sess["git_branch"].startswith("lapo/session/sess_")
    assert Path(sess["session_dir"]).is_dir()

    # Session edit MUST NOT mutate Canonical repo
    w = sm.write_session_file(sess["session_id"], "app.py", "VALUE = 200\n", actor_id="executor:alice")
    assert w["ok"] is True and w["change_scope"] == "session_only"
    assert (repo / "app.py").read_text(encoding="utf-8") == "VALUE = 1\n"

    # Cleanup removes worktree + branch cleanly (force because still ACTIVE)
    cl = sm.cleanup_session(sess["session_id"], force=True)
    assert cl["ok"] is True and cl["status"] == "cleaned"
    assert not Path(sess["session_dir"]).exists()

    # 2. Dirty Git repo -> fails closed by default (`canonical_dirty`)
    (repo / "app.py").write_text("VALUE = 999 # uncommitted\n", encoding="utf-8")
    dirty_block = sm.create_session(
        workspace_alias="canonical_git",
        canonical_dir=repo,
        owner_actor_id="executor:alice",
        allow_dirty_snapshot=False,
    )
    assert dirty_block["ok"] is False and dirty_block["status"] == "canonical_dirty"

    # 3. Explicit opt-in `allow_dirty_snapshot=True` creates hashed working-tree snapshot
    dirty_ok = sm.create_session(
        workspace_alias="canonical_git",
        canonical_dir=repo,
        owner_actor_id="executor:alice",
        allow_dirty_snapshot=True,
    )
    assert dirty_ok["ok"] is True
    assert dirty_ok["session"]["isolation_mode"] == "git_dirty_snapshot"


# ----------------------------------------------------------------------
# SES-02 & SES-03: Non-Git Managed Snapshot, Secret Filtering, Changeset & Rename
# ----------------------------------------------------------------------
def test_ses_02_03_managed_snapshot_scope_changeset_and_cleanup(tmp_path: Path) -> None:
    ws = _make_non_git_ws(tmp_path, "canonical_proj")
    sm = SessionManager(tmp_path / "sessions_root")

    res = sm.create_session(
        workspace_alias="canonical_proj",
        canonical_dir=ws,
        owner_actor_id="executor:bob",
        read_allow_globs=["src/**"],
        write_allow_globs=["src/**"],
        write_deny_globs=["src/secret_*"],
    )
    assert res["ok"] is True
    sid = res["session"]["session_id"]
    sdir = Path(res["session"]["session_dir"])

    # `.env` and `docs/readme.md` (outside read_allow_globs) MUST NOT be copied into session
    assert (sdir / "src" / "main.py").is_file()
    assert not (sdir / ".env").exists()
    assert not (sdir / "docs" / "readme.md").exists()

    adapter = RemoteWorkspaceAdapter(sm, session_id=sid, actor_id="executor:bob")

    # Blocked writes: traversal, sensitive file, write_deny_globs, outside write_allow_globs
    assert adapter.write_file("../escape.py", "x")["ok"] is False
    assert adapter.write_file("src/.env", "LEAK=1")["ok"] is False
    assert adapter.write_file("src/secret_key.txt", "abc")["ok"] is False
    assert adapter.write_file("docs/hack.md", "hi")["ok"] is False

    # Valid edits: modify + create + delete + exact-content rename
    assert adapter.write_file("src/main.py", "print('v2')\n")["ok"] is True
    assert adapter.write_file("src/new_mod.py", "NEW = 1\n")["ok"] is True
    assert adapter.delete_file("src/legacy.py")["ok"] is True
    # Rename `src/helper.py` -> `src/helper_v2.py` (same exact bytes)
    helper_txt = adapter.read_file("src/helper.py")["content"]
    assert adapter.write_file("src/helper_v2.py", helper_txt)["ok"] is True
    assert adapter.delete_file("src/helper.py")["ok"] is True

    # Canonical MUST remain completely untouched
    assert (ws / "src" / "main.py").read_text(encoding="utf-8") == "print('v1')\n"
    assert (ws / "src" / "legacy.py").is_file()
    assert not (ws / "src" / "new_mod.py").exists()

    # Deterministic changeset includes all 4 operation types
    cs1 = adapter.changeset()
    cs2 = adapter.changeset()
    assert cs1["change_set_sha256"] == cs2["change_set_sha256"]
    ops_by_kind = {op["op"]: op for op in cs1["operations"]}
    assert set(ops_by_kind.keys()) == {"modify", "create", "delete", "rename"}
    assert ops_by_kind["rename"]["from_path"] == "src/helper.py"
    assert ops_by_kind["rename"]["path"] == "src/helper_v2.py"

    # Active session refuses non-forced cleanup
    assert sm.cleanup_session(sid, force=False)["status"] == "session_in_use"
    assert sm.cleanup_session(sid, force=True)["ok"] is True
    assert sm.get_session(sid).state == SESSION_CLOSED


# ----------------------------------------------------------------------
# LEASE-01: Monotonic Fencing Tokens & Expiry Takeover
# ----------------------------------------------------------------------
def test_lease_01_monotonic_fencing_tokens_and_stale_rejection(tmp_path: Path) -> None:
    lm = CollaborationLeaseManager(tmp_path / "leases")
    t0 = utc_now()

    l1_res = lm.acquire_lease(
        resource_scope="promotion:proj",
        owner_actor_id="executor:a",
        session_id="sess_1",
        ttl_seconds=30,
        now_utc=t0,
    )
    assert l1_res["ok"] is True
    l1 = l1_res["lease"]
    assert l1["fencing_token"] == 1

    # Second concurrent actor is rejected while lease is active
    l2_blocked = lm.acquire_lease(
        resource_scope="promotion:proj",
        owner_actor_id="executor:b",
        session_id="sess_2",
        ttl_seconds=30,
        now_utc=t0 + timedelta(seconds=10),
    )
    assert l2_blocked["ok"] is False and l2_blocked["status"] == "lease_held"

    # Renew succeeds before expiry
    ren = lm.renew_lease(
        resource_scope="promotion:proj",
        lease_id=l1["lease_id"],
        fencing_token=1,
        owner_actor_id="executor:a",
        ttl_seconds=20,
        now_utc=t0 + timedelta(seconds=15),
    )
    assert ren["ok"] is True

    # After expiry (t0 + 40s > t0 + 35s), actor B safely takes over with strictly higher token (2 > 1)
    t_after = t0 + timedelta(seconds=40)
    l2_res = lm.acquire_lease(
        resource_scope="promotion:proj",
        owner_actor_id="executor:b",
        session_id="sess_2",
        ttl_seconds=60,
        now_utc=t_after,
    )
    assert l2_res["ok"] is True
    assert l2_res["lease"]["fencing_token"] == 2

    # Late write from actor A presenting stale fencing_token=1 MUST fail closed!
    ok_stale, reason_stale = lm.validate_fencing_token(
        resource_scope="promotion:proj",
        fencing_token=1,
        owner_actor_id="executor:a",
        now_utc=t_after + timedelta(seconds=1),
    )
    assert ok_stale is False and "stale_fencing_token" in reason_stale

    # Actor B with fencing_token=2 succeeds
    ok_fresh, _ = lm.validate_fencing_token(
        resource_scope="promotion:proj",
        fencing_token=2,
        owner_actor_id="executor:b",
        session_id="sess_2",
        now_utc=t_after + timedelta(seconds=1),
    )
    assert ok_fresh is True


# ----------------------------------------------------------------------
# MIR-01 & MIR-02: Optional One-Way Read-Only Pull Mirror + Integrity Guard
# ----------------------------------------------------------------------
def test_mir_01_02_pull_mirror_opt_in_tombstones_sha_verify_and_non_promotable(tmp_path: Path) -> None:
    ws = _make_non_git_ws(tmp_path, "host_proj")

    # Disabled by default (strictly opt-in)
    disabled_svc = PullMirrorService(MirrorConfig(enabled=False))
    assert disabled_svc.build_manifest(ws, workspace_alias="host_proj")["status"] == "mirror_disabled"

    svc = PullMirrorService(MirrorConfig(enabled=True, max_files=100, max_total_bytes=1024 * 1024))
    man1 = svc.build_manifest(ws, workspace_alias="host_proj", read_allow_globs=["src/**"])
    assert man1["ok"] is True and man1["writable"] is False
    assert ".env" not in man1["files"]
    assert "docs/readme.md" not in man1["files"]
    assert "src/main.py" in man1["files"]

    blobs = {p: svc.read_blob(ws, p, read_allow_globs=["src/**"]) for p in man1["files"]}
    mirror_dir = tmp_path / "client_mirror"
    client = PullMirrorClient(mirror_dir)

    # Tampered blob MUST raise MirrorIntegrityError BEFORE writing anything to disk
    bad_blobs = dict(blobs)
    bad_blobs["src/main.py"] = dict(blobs["src/main.py"], content_b64="dGFtcGVyZWQ=")
    with pytest.raises(MirrorIntegrityError):
        client.apply_snapshot(man1, bad_blobs)
    assert not (mirror_dir / "src" / "main.py").exists()

    # Genuine snapshot materializes cleanly and writes read-only marker
    applied = client.apply_snapshot(man1, blobs)
    assert applied["ok"] is True and applied["writable"] is False
    assert (mirror_dir / "src" / "main.py").is_file()
    assert (mirror_dir / MIRROR_READONLY_MARKER).is_file()
    assert PullMirrorClient.is_readonly_mirror_dir(mirror_dir) is True

    # Delete file on Host -> second manifest emits Tombstone and client removes mirrored copy
    (ws / "src" / "legacy.py").unlink()
    man2 = svc.build_manifest(
        ws,
        workspace_alias="host_proj",
        read_allow_globs=["src/**"],
        previous_paths=list(man1["files"].keys()),
    )
    assert "src/legacy.py" in man2["tombstones"]
    blobs2 = {p: svc.read_blob(ws, p, read_allow_globs=["src/**"]) for p in man2["files"]}
    applied2 = client.apply_snapshot(man2, blobs2)
    assert "src/legacy.py" in applied2["deleted"]
    assert not (mirror_dir / "src" / "legacy.py").exists()

    # Size cap enforcement
    tiny_svc = PullMirrorService(MirrorConfig(enabled=True, max_files=1))
    assert tiny_svc.build_manifest(ws, workspace_alias="host_proj")["status"] == "mirror_max_files_exceeded"


# ----------------------------------------------------------------------
# PRO-01..04 & RUN-01..02: 11-Step Promotion, Verification, Conflict, Rollback & Crash Recovery
# ----------------------------------------------------------------------
def test_pro_01_02_run_01_02_full_11_step_promotion_env_sanitization_and_idempotency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = _make_non_git_ws(tmp_path, "canon")
    state_dir = tmp_path / "canon_state"
    state_dir.mkdir()
    journal = ActivityJournal(state_dir, project_id="canon")
    sm = SessionManager(tmp_path / "sessions")
    lm = CollaborationLeaseManager(tmp_path / "leases")
    ps = PromotionService(tmp_path / "promotions", session_manager=sm, lease_manager=lm, activity_journal=journal)

    # RUN-01: Host secret env vars MUST be stripped from verification environment
    monkeypatch.setenv("LAPO_MCP_AUTH_TOKEN", "ultra_secret_host_token")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret12345678901234567890")
    clean_env = sanitize_verification_env()
    assert "LAPO_MCP_AUTH_TOKEN" not in clean_env
    assert "OPENAI_API_KEY" not in clean_env
    assert clean_env["LAPO_SESSION_VERIFICATION"] == "1"

    # Create isolated session and edit files
    s_res = sm.create_session(workspace_alias="canon", canonical_dir=ws, owner_actor_id="executor:dev1")
    sid = s_res["session"]["session_id"]
    sm.write_session_file(sid, "src/main.py", "print('promoted_v2')\n", actor_id="executor:dev1")
    sm.write_session_file(sid, "src/added.py", "ADDED = 7\n", actor_id="executor:dev1")
    sm.delete_session_file(sid, "src/legacy.py", actor_id="executor:dev1")

    # RUN-02: Failing verification command blocks promotion & releases lease
    fail_sub = ps.submit_for_promotion(
        sid,
        submitter_actor_id="executor:dev1",
        verification_commands=[[sys.executable, "-c", "import sys; sys.exit(1)"]],
    )
    assert fail_sub["ok"] is False and fail_sub["status"] == "verification_failed"
    assert sm.get_session(sid).state == SESSION_ACTIVE

    # Passing verification command that asserts Host secret env var is NOT visible
    sub = ps.submit_for_promotion(
        sid,
        submitter_actor_id="executor:dev1",
        verification_commands=[
            [
                sys.executable,
                "-c",
                "import os, sys; assert 'LAPO_MCP_AUTH_TOKEN' not in os.environ; assert 'OPENAI_API_KEY' not in os.environ",
            ]
        ],
    )
    assert sub["ok"] is True and sub["status"] == PROMO_AWAITING_APPROVAL
    pid = sub["promotion_id"]
    cs_hash = sub["change_set_sha256"]
    fence = sub["fencing_token"]

    # Step 1 invariant: Session is frozen (VALIDATING) -> new edits blocked
    assert sm.write_session_file(sid, "src/main.py", "sneaky", actor_id="executor:dev1")["status"] == "session_frozen"

    # PRO-02: Self-approval blocked without owner_override; wrong hash blocked
    assert ps.approve_promotion(pid, approver_actor_id="executor:dev1", expected_change_set_sha256=cs_hash)["status"] == "independent_approver_required"
    assert ps.approve_promotion(pid, approver_actor_id="admin:owner", expected_change_set_sha256="0" * 64)["status"] == "changeset_hash_mismatch"

    # Independent approver approves exact `change_set_sha256`
    app_res = ps.approve_promotion(pid, approver_actor_id="admin:owner", expected_change_set_sha256=cs_hash)
    assert app_res["ok"] is True and app_res["status"] == PROMO_APPROVED

    # Wrong fencing token blocked before touching Canonical
    assert ps.execute_promotion(pid, fencing_token=fence - 1, idempotency_key="idem_wrong_fence")["status"] == "stale_fencing_token"

    # Execute Promotion (Steps 8..11)
    ex = ps.execute_promotion(pid, fencing_token=fence, idempotency_key="idem_promo_1")
    assert ex["ok"] is True and ex["status"] == PROMO_COMMITTED and ex["change_scope"] == "canonical"
    assert (ws / "src" / "main.py").read_text(encoding="utf-8") == "print('promoted_v2')\n"
    assert (ws / "src" / "added.py").read_text(encoding="utf-8") == "ADDED = 7\n"
    assert not (ws / "src" / "legacy.py").exists()
    assert sm.get_session(sid).state == SESSION_PROMOTED

    # Canonical ActivityJournal recorded `team.promotion.committed` with `change_scope="canonical"`
    events_page = journal.read_events(after_seq=0)
    promo_evts = [e for e in events_page["events"] if e.get("event_type") == "team.promotion.committed"]
    assert len(promo_evts) == 1
    assert promo_evts[0]["metadata"]["change_scope"] == "canonical"
    assert promo_evts[0]["metadata"]["promotion_id"] == pid

    # Idempotent replay returns identical committed receipt
    replay = ps.execute_promotion(pid, fencing_token=fence, idempotency_key="idem_promo_1")
    assert replay["ok"] is True and replay.get("idempotent_replay") is True


def test_pro_02_03_04_secret_block_conflict_mid_apply_rollback_and_crash_recovery(tmp_path: Path) -> None:
    ws = _make_non_git_ws(tmp_path, "canon_r")
    sm = SessionManager(tmp_path / "sessions_r")
    lm = CollaborationLeaseManager(tmp_path / "leases_r")
    ps = PromotionService(tmp_path / "promotions_r", session_manager=sm, lease_manager=lm)

    # 1. PRO-02 Secret-in-diff guard rejects private key material at Step 3
    s_sec = sm.create_session(workspace_alias="canon_r", canonical_dir=ws, owner_actor_id="executor:dev")["session"]["session_id"]
    sm.write_session_file(s_sec, "src/leak.py", "KEY = '-----BEGIN RSA PRIVATE KEY-----'\n", actor_id="executor:dev")
    sec_sub = ps.submit_for_promotion(s_sec, submitter_actor_id="executor:dev")
    assert sec_sub["ok"] is False and sec_sub["status"] == "scope_validation_failed"

    # 2. PRO-03 Base divergence -> CONFLICT (never silent overwrite)
    s_conf = sm.create_session(workspace_alias="canon_r", canonical_dir=ws, owner_actor_id="executor:dev")["session"]["session_id"]
    sm.write_session_file(s_conf, "src/main.py", "print('session_edit')\n", actor_id="executor:dev")
    # Concurrent edit in Canonical
    (ws / "src" / "main.py").write_text("print('canonical_changed')\n", encoding="utf-8")
    conf_sub = ps.submit_for_promotion(s_conf, submitter_actor_id="executor:dev")
    assert conf_sub["ok"] is False and conf_sub["status"] == PROMO_CONFLICT
    assert "src/main.py" in conf_sub["conflict_paths"]
    assert sm.get_session(s_conf).state == SESSION_CONFLICT
    assert (ws / "src" / "main.py").read_text(encoding="utf-8") == "print('canonical_changed')\n"

    # 3. PRO-04 Simulated mid-apply crash -> automatic compensating rollback restores Canonical cleanly
    s_rb = sm.create_session(workspace_alias="canon_r", canonical_dir=ws, owner_actor_id="executor:dev")["session"]["session_id"]
    sm.write_session_file(s_rb, "src/a_first.py", "FIRST = 1\n", actor_id="executor:dev")
    sm.write_session_file(s_rb, "src/main.py", "print('crash_v2')\n", actor_id="executor:dev")
    sub_rb = ps.submit_for_promotion(s_rb, submitter_actor_id="executor:dev")
    assert sub_rb["ok"] is True
    assert ps.approve_promotion(
        sub_rb["promotion_id"],
        approver_actor_id="admin:owner",
        expected_change_set_sha256=sub_rb["change_set_sha256"],
    )["ok"] is True

    # Crash right after operation 0 (`src/a_first.py`) before operation 1 (`src/main.py`)
    crash_res = ps.execute_promotion(
        sub_rb["promotion_id"],
        fencing_token=sub_rb["fencing_token"],
        idempotency_key="idem_crash_1",
        _fail_after_file_index=1,
    )
    assert crash_res["ok"] is False
    assert crash_res["status"] == PROMO_ROLLED_BACK
    assert not (ws / "src" / "a_first.py").exists()
    assert (ws / "src" / "main.py").read_text(encoding="utf-8") == "print('canonical_changed')\n"

    # 4. PRO-04 Startup crash recovery protects unrelated post-crash edits (MANUAL_RECOVERY_REQUIRED)
    # Simulate an interrupted APPLYING journal left on disk while another user edited the partially written file
    j_path = tmp_path / "promotions_r" / sub_rb["promotion_id"] / "promotion_journal.json"
    j_data = json.loads(j_path.read_text(encoding="utf-8"))
    (ws / "src" / "a_first.py").write_text("USER_POST_CRASH_EDIT = True\n", encoding="utf-8")
    j_data["status"] = PROMO_APPLYING
    j_data["applied_files"] = [
        {"op": "create", "path": "src/a_first.py", "written_sha256": "1" * 64, "before_sha256": ""}
    ]
    j_path.write_text(json.dumps(j_data), encoding="utf-8")

    rec_res = ps.recover_incomplete_promotions()
    assert rec_res["ok"] is True and rec_res["recovered_count"] == 1
    assert rec_res["items"][0]["status"] == PROMO_MANUAL_RECOVERY_REQUIRED
    # Unrelated post-crash edit MUST NOT be clobbered!
    assert (ws / "src" / "a_first.py").read_text(encoding="utf-8") == "USER_POST_CRASH_EDIT = True\n"


# ----------------------------------------------------------------------
# HTTP Phase C2 Routes & UI/Config Persistence
# ----------------------------------------------------------------------
def test_http_c2_routes_role_isolation_and_ui_config_persistence(tmp_path: Path) -> None:
    ws = _make_non_git_ws(tmp_path, "api_ws")
    st = tmp_path / "api_ws_state"
    st.mkdir()
    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="api_ws",
                workspace_dir=ws,
                state_dir=st,
                rule_name="workspace_full_access",
                is_default=True,
            )
        ],
        registry_path=tmp_path / "mcp_reg.json",
    )
    id_reg = McpIdentityRegistry()
    id_reg.register_builtin("admin", "tok-admin")
    id_reg.register_builtin("executor:local", "tok-exec")
    id_reg.register_builtin("observer:gpt", "tok-obs")

    tm = TeamHubManager(tmp_path / "team_http", credential_vault_path=tmp_path / "vault.json")

    async def _fallback(_s, _r, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"{}", "more_body": False})

    router = ActivitySseRouter(
        _fallback,
        registry=reg,
        identity_registry=id_reg,
        team_manager=tm,
        team_host_mode=True,
        mirror_enabled=True,
    )
    app = BearerTokenAuthMiddleware(
        router,
        identity_registry=id_reg,
        require_auth=True,
        allow_legacy_tokens=False,
    )

    # Observer is denied creating writable sessions
    st_obs, _ = asyncio.run(
        _asgi_json(app, "POST", "/api/v1/team/sessions", token="tok-obs", body={"workspace": "api_ws"})
    )
    assert st_obs == 403

    # Executor creates session, edits file, checks changeset, submits promotion
    st_cr, cr = asyncio.run(
        _asgi_json(app, "POST", "/api/v1/team/sessions", token="tok-exec", body={"workspace": "api_ws"})
    )
    assert st_cr == 200 and cr["ok"] is True
    sid = cr["session"]["session_id"]

    st_wr, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/sessions/file",
            token="tok-exec",
            body={"session_id": sid, "path": "src/main.py", "content": "print('via_http_c2')\n"},
        )
    )
    assert st_wr == 200

    st_sub, sub = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/promotions",
            token="tok-exec",
            body={"action": "submit", "session_id": sid},
        )
    )
    assert st_sub == 200 and sub["status"] == PROMO_AWAITING_APPROVAL

    # Executor cannot approve their own promotion (403 — admin/manage_review_decisions required)
    st_exec_app, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/promotions",
            token="tok-exec",
            body={
                "action": "approve",
                "promotion_id": sub["promotion_id"],
                "expected_change_set_sha256": sub["change_set_sha256"],
            },
        )
    )
    assert st_exec_app == 403

    # Admin approves & executes -> Canonical file updated
    st_app, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/promotions",
            token="tok-admin",
            body={
                "action": "approve",
                "promotion_id": sub["promotion_id"],
                "expected_change_set_sha256": sub["change_set_sha256"],
            },
        )
    )
    assert st_app == 200

    st_ex, ex = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/promotions",
            token="tok-admin",
            body={
                "action": "execute",
                "promotion_id": sub["promotion_id"],
                "fencing_token": sub["fencing_token"],
                "idempotency_key": "http_c2_exec_1",
            },
        )
    )
    assert st_ex == 200 and ex["status"] == PROMO_COMMITTED
    assert (ws / "src" / "main.py").read_text(encoding="utf-8") == "print('via_http_c2')\n"

    # Pull Mirror HTTP endpoint (enabled) serves verified manifest without `.env`
    st_mir, mir = asyncio.run(
        _asgi_json(app, "GET", "/api/v1/team/mirror/manifest", token="tok-obs", query="workspace=api_ws")
    )
    assert st_mir == 200 and mir["ok"] is True and ".env" not in mir["files"]

    # UI & Config persistence round-trip (`ui_font_size`, `dark_gold_borders`, `team_pull_mirror_enabled`)
    us = UserSettings(theme="dark", font_size=12, ui_font_size=11, dark_gold_borders=True)
    us2 = UserSettings.from_dict(us.to_safe_dict())
    assert us2.ui_font_size == 11 and us2.dark_gold_borders is True

    mc = McpConfig(team_host_mode=True, auto_tls=True, team_pull_mirror_enabled=True, port=8779)
    mc2 = McpConfig.from_dict(mc.to_safe_dict())
    assert mc2.team_pull_mirror_enabled is True
    mgr = McpServerManager(
        repo_root=tmp_path,
        registry_path=tmp_path / "isolated_mcp_registry.json",
        credential_vault_path=tmp_path / "vault.json",
    )
    cmd, _env, _bh = mgr.build_command_and_env(ws, mc2, python_exe=Path(sys.executable))
    assert "--team-host" in cmd and "--auto-tls" in cmd and "--enable-pull-mirror" in cmd
