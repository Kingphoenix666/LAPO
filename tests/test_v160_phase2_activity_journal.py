"""
Phase 2 Tests — Durable Activity Journal, Commit-Verified File Revisions,
Bounded Unified Diffs, CoT/Secret Scrubbing, and Provider-Neutral Event Parity.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from lapo.config import RuntimeConfig, StateStorageConfig
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.verification_manager import VerificationManager
from lapo.events import EventBus, EventType
from lapo.mcp.identities import make_builtin_principal
from lapo.mcp.policies import resolve_rule_profile
from lapo.mcp.service import LapoMcpService
from lapo.models import sha256_bytes
from lapo.review.journal import ActivityJournal
from lapo.review.models import ACTIVITY_SCHEMA_VERSION, VISIBILITY_INTERNAL_ONLY, VISIBILITY_OBSERVER_SAFE
from lapo.tools.workspace_tools import WorkspaceTools


def _make_workspace_cfg(tmp_path: Path) -> RuntimeConfig:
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


def test_journal_monotonic_seq_and_cursor_replay_across_restart(tmp_path: Path) -> None:
    jdir = tmp_path / "review_journal"
    j1 = ActivityJournal(jdir, project_id="demo_proj", run_id="run_1")
    e1 = j1.append_event("project.started", "Started demo_proj", phase_id=1)
    e2 = j1.append_event("phase.started", "Entered Phase 1", phase_id=1)
    assert (e1.event_seq, e2.event_seq) == (1, 2)

    # Simulate process restart with a fresh ActivityJournal instance on same directory
    j2 = ActivityJournal(jdir, project_id="demo_proj", run_id="run_2")
    e3 = j2.append_event("verification.started", "Running checks", phase_id=1)
    e4 = j2.append_event("phase.completed", "Phase 1 done", phase_id=1)
    assert (e3.event_seq, e4.event_seq) == (3, 4)

    page1 = j2.read_events(after_seq=0, limit=2)
    assert page1["ok"] is True
    assert page1["schema_version"] == ACTIVITY_SCHEMA_VERSION
    assert page1["count"] == 2
    assert page1["has_more"] is True
    assert [ev["event_seq"] for ev in page1["events"]] == [1, 2]
    assert page1["next_cursor"] == 2

    page2 = j2.read_events(after_seq=page1["next_cursor"], limit=10)
    assert page2["count"] == 2
    assert page2["has_more"] is False
    assert [ev["event_seq"] for ev in page2["events"]] == [3, 4]
    assert page2["latest_seq"] == 4


def test_journal_scrubs_cot_and_secrets_and_drops_streaming_deltas(tmp_path: Path) -> None:
    jdir = tmp_path / "review_journal"
    journal = ActivityJournal(jdir, project_id="sec_proj")
    bus = EventBus()
    journal.attach_event_bus(bus, get_active_phase_id=lambda: 1)

    # Raw streaming deltas MUST NEVER be persisted
    bus.emit(EventType.THINKING_DELTA, "secret hidden chain of thought", data={"reasoning_content": "private"})
    bus.emit(EventType.CONTENT_DELTA, "partial token stream")
    bus.emit(EventType.LOG, "noisy log line")
    assert journal.last_event_seq == 0

    # Allowed event with forbidden metadata keys & inline API keys MUST be scrubbed
    bus.emit(
        EventType.TOOL_CALL,
        "Called tool with sk-proj-ABCDEF1234567890SECRET and lapo_mcp_1234567890abcdef",
        data={
            "tool": "read_file",
            "reasoning_content": "SHOULD_BE_DROPPED",
            "thought": "SHOULD_BE_DROPPED",
            "api_key": "AIzaSyD-1234567890123456789012345",
            "authorization": "Bearer super_secret_token",
            "safe_note": "ok value",
        },
    )

    res = journal.read_events(after_seq=0, limit=10)
    assert res["count"] == 1
    ev = res["events"][0]
    assert ev["event_type"] == "tool.call.started"
    assert "sk-proj-" not in ev["summary"]
    assert "lapo_mcp_" not in ev["summary"]
    assert "***REDACTED***" in ev["summary"]
    meta = ev["metadata"]
    assert "reasoning_content" not in meta
    assert "thought" not in meta
    assert "api_key" not in meta
    assert "authorization" not in meta
    assert meta.get("safe_note") == "ok value"


def test_file_revisions_hashes_snapshots_and_bounded_diffs(tmp_path: Path) -> None:
    jdir = tmp_path / "review_journal"
    journal = ActivityJournal(jdir, project_id="diff_proj", max_diff_chars=600)

    v1 = "line1\nline2\nline3\n"
    r1 = journal.record_file_revision("src/app.py", operation="write", new_content=v1, previous_content=None, phase_id=1)
    assert r1.content_hash == sha256_bytes(v1.encode("utf-8"))
    assert r1.previous_revision_id is None
    assert r1.snapshot_stored is True

    v2 = "line1\nline2_modified\nline3\nline4_added\n"
    r2 = journal.record_file_revision("src/app.py", operation="patch", new_content=v2, phase_id=1)
    assert r2.previous_revision_id == r1.file_revision_id
    assert r2.previous_content_hash == r1.content_hash
    assert r2.lines_added >= 2
    assert r2.lines_removed >= 1

    snap = journal.get_file_revision(r2.file_revision_id, start_line=1, end_line=2)
    assert snap is not None and snap["ok"] is True
    assert "1 | line1" in snap["content"]
    assert "2 | line2_modified" in snap["content"]

    diff = journal.get_file_diff(path="src/app.py")
    assert diff is not None
    assert diff.from_revision_id == r1.file_revision_id
    assert diff.to_revision_id == r2.file_revision_id
    assert "-line2" in diff.unified_diff
    assert "+line2_modified" in diff.unified_diff

    # Large diff MUST be bounded/truncated cleanly
    big_v3 = "\n".join(f"new_line_{i}_" + ("x" * 40) for i in range(60)) + "\n"
    r3 = journal.record_file_revision("src/app.py", operation="write", new_content=big_v3, phase_id=1)
    big_diff = journal.get_file_diff(to_revision_id=r3.file_revision_id, max_chars=512)
    assert big_diff is not None
    assert big_diff.truncated is True
    assert "DIFF TRUNCATED" in big_diff.unified_diff

    # Sensitive files MUST NOT store snapshots/diffs or appear in observer-safe feed
    r_env = journal.record_file_revision(".env", operation="write", new_content="SECRET_KEY=abc123", phase_id=1)
    assert r_env.snapshot_stored is False
    assert r_env.has_diff is False
    assert journal.get_file_diff(to_revision_id=r_env.file_revision_id) is None
    safe_events = journal.read_events(after_seq=0, limit=50, observer_safe_only=True)["events"]
    assert all(ev["metadata"].get("path") != ".env" for ev in safe_events)
    all_events = journal.read_events(after_seq=0, limit=50, observer_safe_only=False)["events"]
    assert any(
        ev["metadata"].get("path") == ".env" and ev["visibility_class"] == VISIBILITY_INTERNAL_ONLY
        for ev in all_events
    )


def test_workspace_tools_commit_verified_and_no_double_emission_or_failed_writes(tmp_path: Path) -> None:
    cfg = _make_workspace_cfg(tmp_path)
    bus = EventBus()
    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id="ws_proj")
    journal.attach_event_bus(bus, get_active_phase_id=lambda: 1)

    lock_mgr = FileLockManager(cfg, event_bus=bus)
    vm = VerificationManager(cfg, event_bus=bus)
    tools = WorkspaceTools(cfg, lock_mgr, vm, event_bus=bus, activity_journal=journal)

    # 1. Successful write emits exactly ONE file.write.committed event + revision
    out = json.loads(tools.execute("write_file", {"path": "hello.py", "content": "print('v1')\n"}))
    assert out["status"] == "ok"
    assert out.get("file_revision_id")
    events_after_write = journal.read_events(after_seq=0, limit=50)["events"]
    write_events = [e for e in events_after_write if e["event_type"] == "file.write.committed"]
    assert len(write_events) == 1
    assert write_events[0]["file_revision_ids"] == [out["file_revision_id"]]

    # 2. Failed patch (missing target_snippet) MUST NOT create revision or emit file.patch.committed
    rev_count_before = len(journal.list_file_revisions())
    bad_patch = json.loads(
        tools.execute(
            "patch_file",
            {
                "path": "hello.py",
                "target_snippet": "DOES_NOT_EXIST",
                "replacement_snippet": "print('v2')",
            },
        )
    )
    assert "error" in bad_patch
    assert len(journal.list_file_revisions()) == rev_count_before
    events_after_fail = journal.read_events(after_seq=0, limit=50)["events"]
    assert not any(e["event_type"] == "file.patch.committed" for e in events_after_fail)

    # 3. Successful patch emits exactly ONE file.patch.committed with linked diff
    ok_patch = json.loads(
        tools.execute(
            "patch_file",
            {
                "path": "hello.py",
                "target_snippet": "print('v1')",
                "replacement_snippet": "print('v2')",
            },
        )
    )
    assert ok_patch["status"] == "patched"
    assert ok_patch.get("file_revision_id")
    diff = journal.get_file_diff(path="hello.py")
    assert diff is not None
    assert "-print('v1')" in diff.unified_diff
    assert "+print('v2')" in diff.unified_diff


def test_mcp_service_writes_record_revisions_and_advertise_capability(tmp_path: Path) -> None:
    cfg = _make_workspace_cfg(tmp_path)
    principal = make_builtin_principal("executor:local")
    svc = LapoMcpService(
        workspace_dir=cfg.workspace_dir,
        workspace_alias="demo",
        rule_profile=resolve_rule_profile("workspace_full_access"),
        state_dir=cfg.orchestrator_dir,
        principal=principal,
    )

    caps = svc.get_capabilities()
    assert caps["ok"] is True
    assert caps["capabilities"]["activity_journal"] is True

    w = svc.write_file("notes.txt", "alpha\nbeta\n", approved=True)
    assert w["ok"] is True
    assert w.get("file_revision_id")

    p = svc.patch_file("notes.txt", "beta", "gamma", approved=True)
    assert p["ok"] is True
    assert p.get("file_revision_id")

    d = svc.delete_file("notes.txt", approved=True)
    assert d["ok"] is True
    assert d.get("file_revision_id")

    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=cfg.workspace_dir.name)
    revs = journal.list_file_revisions(rel_path="notes.txt")
    assert len(revs) == 3
    events = journal.read_events(after_seq=0, limit=20)["events"]
    assert [e["event_type"] for e in events] == [
        "file.write.committed",
        "file.patch.committed",
        "file.delete.committed",
    ]
    assert all(e["actor_id"] == "executor:local" for e in events)
    assert all(e["visibility_class"] == VISIBILITY_OBSERVER_SAFE for e in events)


def test_review_package_has_no_strata_or_mcp_sdk_dependency() -> None:
    # Importing lapo.review must remain strictly provider-neutral and Python 3.10+ safe
    import lapo.review  # noqa: F401
    import lapo.review.journal as jmod

    src = Path(jmod.__file__).read_text(encoding="utf-8")
    # Match actual identifiers/imports, not generic prose mentions of "multi-agent supervision" or "phase 2"
    assert "from lapo.supervision" not in src
    assert "import lapo.supervision" not in src
    assert "from mcp" not in src
    assert "import mcp" not in src
    assert "lapo.review" in sys.modules


def test_con03_concurrent_mcp_writes_preserve_monotonic_seq_and_fail_closed_on_audit_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from lapo.mcp.policies import McpWorkspaceEntry
    from lapo.mcp.registry import MultiWorkspaceMcpRegistry

    cfg = _make_workspace_cfg(tmp_path)
    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="concurrent_ws",
                workspace_dir=cfg.workspace_dir,
                state_dir=cfg.orchestrator_dir,
                rule_name="workspace_full_access",
            )
        ]
    )
    principal = make_builtin_principal("executor:local")

    def _do_write(idx: int) -> dict:
        _, _, svc = reg.resolve("concurrent_ws", principal=principal)
        return svc.write_file(f"src/mod_{idx:02d}.py", f"VALUE = {idx}\n", approved=True)

    worker_count = 20
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_do_write, range(worker_count)))

    assert all(r.get("ok") is True and r.get("journal_written") is True for r in results)
    rev_ids = [r["file_revision_id"] for r in results]
    assert len(set(rev_ids)) == worker_count

    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=cfg.workspace_dir.name)
    revs = journal.list_file_revisions(limit=100)
    assert len(revs) == worker_count
    events = journal.read_events(after_seq=0, limit=100)["events"]
    seqs = [int(e["event_seq"]) for e in events]
    assert seqs == list(range(1, worker_count + 1))

    # Audit write failure must NEVER return ok=True silently.
    def _fail_record(*_args, **_kwargs):
        raise OSError("disk full during audit")

    monkeypatch.setattr(ActivityJournal, "record_file_revision", _fail_record)
    _, _, svc_fail = reg.resolve("concurrent_ws", principal=principal)
    fail_res = svc_fail.write_file("src/unaudited.py", "X = 1\n", approved=True)
    assert fail_res["ok"] is False
    assert fail_res["status"] == "audit_write_failed"
    assert fail_res["file_mutated"] is True
    assert fail_res["journal_written"] is False
    assert fail_res["reconciliation_required"] is True
    assert fail_res.get("operation_id")
    assert "ActivityJournal" in fail_res["error"]


def test_con_proc_01_multiprocess_mcp_writes_preserve_monotonic_seq_and_revisions(tmp_path: Path) -> None:
    import os
    import subprocess

    cfg = _make_workspace_cfg(tmp_path)
    repo_root = Path(__file__).resolve().parents[1]
    worker_code = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from lapo.mcp.identities import make_builtin_principal\n"
        "from lapo.mcp.policies import resolve_rule_profile\n"
        "from lapo.mcp.service import LapoMcpService\n"
        "ws = Path(sys.argv[1]); st = Path(sys.argv[2]); wid = int(sys.argv[3]); n = int(sys.argv[4])\n"
        "svc = LapoMcpService(ws, workspace_alias='mp_ws', state_dir=st, "
        "rule_profile=resolve_rule_profile('workspace_full_access'), principal=make_builtin_principal('executor:local'))\n"
        "out = []\n"
        "for i in range(n):\n"
        "    res = svc.write_file(f'src/p{wid}_f{i}.py', f'W={wid}; I={i}\\n', approved=True)\n"
        "    assert res.get('ok') is True and res.get('journal_written') is True, res\n"
        "    out.append(res['file_revision_id'])\n"
        "print(json.dumps(out))\n"
    )
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", worker_code, str(cfg.workspace_dir), str(cfg.orchestrator_dir), str(wid), "4"],
            cwd=str(repo_root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for wid in range(4)
    ]
    all_rev_ids: list[str] = []
    for p in procs:
        stdout, stderr = p.communicate(timeout=30)
        assert p.returncode == 0, f"Worker failed (rc={p.returncode}): {stderr}"
        all_rev_ids.extend(json.loads(stdout.strip()))

    expected_total = 16
    assert len(all_rev_ids) == expected_total
    assert len(set(all_rev_ids)) == expected_total

    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=cfg.workspace_dir.name)
    revs = journal.list_file_revisions(limit=100)
    assert len(revs) == expected_total
    events = journal.read_events(after_seq=0, limit=100)["events"]
    assert [int(e["event_seq"]) for e in events] == list(range(1, expected_total + 1))

    # Every line in activity.jsonl must be valid JSON (no torn/interleaved writes).
    raw_lines = [ln for ln in journal.activity_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(raw_lines) == expected_total
    for ln in raw_lines:
        assert isinstance(json.loads(ln), dict)


def test_con_crash_01_pending_audit_reconciliation_recovers_exactly_once_without_clobbering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_workspace_cfg(tmp_path)
    principal = make_builtin_principal("executor:local")
    svc = LapoMcpService(
        workspace_dir=cfg.workspace_dir,
        workspace_alias="crash_ws",
        rule_profile=resolve_rule_profile("workspace_full_access"),
        state_dir=cfg.orchestrator_dir,
        principal=principal,
    )

    orig_record = ActivityJournal.record_file_revision

    def _boom(*_args, **_kwargs):
        raise OSError("simulated disk full after file mutation")

    # 1) Mutation succeeds on disk, but ActivityJournal fails -> pending audit record persisted.
    monkeypatch.setattr(ActivityJournal, "record_file_revision", _boom)
    res = svc.write_file("src/recovered.py", "VAL = 99\n", approved=True)
    assert res["ok"] is False
    assert res["status"] == "audit_write_failed"
    assert res["reconciliation_required"] is True
    op_id = res["operation_id"]
    assert (cfg.workspace_dir / "src/recovered.py").read_text(encoding="utf-8") == "VAL = 99\n"

    # 2) Simulate a crash BEFORE disk mutation (prepared record whose file never changed).
    pre_crash_op = svc._prepare_pending_audit(
        cfg,
        rel_posix="src/never_written.py",
        operation="mcp_write",
        expected_sha256=sha256_bytes(b"NEVER\n"),
        previous_sha256=None,
        deleted=False,
    )

    # 3) Simulate a diverged file (newer external edit on disk must NEVER be clobbered).
    (cfg.workspace_dir / "src/diverged.py").write_text("NEWER_EXTERNAL = 2\n", encoding="utf-8")
    diverged_op = svc._prepare_pending_audit(
        cfg,
        rel_posix="src/diverged.py",
        operation="mcp_write",
        expected_sha256=sha256_bytes(b"STALE_EXPECTED = 1\n"),
        previous_sha256=sha256_bytes(b"OLD_PREV = 0\n"),
        deleted=False,
    )

    # 4) Restore journal storage and run reconciliation on a fresh LapoMcpService instance.
    monkeypatch.setattr(ActivityJournal, "record_file_revision", orig_record)
    fresh_svc = LapoMcpService(
        workspace_dir=cfg.workspace_dir,
        workspace_alias="crash_ws",
        rule_profile=resolve_rule_profile("workspace_full_access"),
        state_dir=cfg.orchestrator_dir,
        principal=principal,
    )
    rec1 = fresh_svc.reconcile_pending_audits()
    assert rec1["reconciled"] == [op_id]
    assert rec1["aborted_pre_mutation"] == [pre_crash_op]
    assert len(rec1["manual_review"]) == 1
    assert rec1["manual_review"][0]["operation_id"] == diverged_op
    assert rec1["remaining"] == 1
    # Newer external disk edit MUST remain completely untouched.
    assert (cfg.workspace_dir / "src/diverged.py").read_text(encoding="utf-8") == "NEWER_EXTERNAL = 2\n"

    # 5) Reconciled event is recorded exactly once; re-reconciling does not duplicate it.
    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=cfg.workspace_dir.name)
    evts = journal.read_events(after_seq=0, limit=50)["events"]
    assert len(evts) == 1
    assert evts[0]["metadata"]["path"] == "src/recovered.py"
    assert evts[0]["metadata"]["idempotency_key"] == f"mcp_op:{op_id}"

    rec2 = fresh_svc.reconcile_pending_audits()
    assert rec2["reconciled"] == []
    assert len(journal.read_events(after_seq=0, limit=50)["events"]) == 1
