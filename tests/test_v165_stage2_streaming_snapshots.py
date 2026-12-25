"""
Stage 2 regression & security hardening tests for LAPO v1.6.5:
- Streaming chunked disk I/O & SHA-256 for canonical locked-file snapshots (zero full-file RAM buffering)
- Streaming SHA-256 for `snapshot_workspace_files` and `compute_worktree_fingerprint`
- Coverage of large locked files exceeding `max_file_size_bytes` (no silent skip)
- Fail-closed behavior on missing locked files, pre-execution hash mismatches, unreadable files/IO errors,
  tampered/missing manifests, and corrupted snapshot blobs (forbids restoring from unverified snapshots)
- Guaranteed cleanup of temporary `_lock_snapshots/` directories after success, restore, or error
- End-to-end `WorkspaceTools.execute("run_terminal", ...)` integration tests (`auto_restore` & `quarantine`)
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from lapo.config import RuntimeConfig, TerminalConfig
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.verification_manager import VerificationManager
from lapo.core.worktree_inspector import compute_worktree_fingerprint, snapshot_workspace_files
from lapo.events import EventBus
from lapo.models import sha256_file
from lapo.tools.workspace_security import (
    LOCK_SNAPSHOT_DIRNAME,
    LockedFileSnapshot,
    LockedFileSnapshotError,
    snapshot_locked_files,
    verify_and_guard_locked_files,
)
from lapo.tools.workspace_tools import WorkspaceTools


def _make_workspace(
    tmp_path: Path,
    *,
    locked_file_policy: str = "auto_restore",
    max_file_size_bytes: int = 1024 * 1024,
) -> tuple[RuntimeConfig, FileLockManager, WorkspaceTools]:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = RuntimeConfig(
        workspace_dir=ws,
        max_file_size_bytes=max_file_size_bytes,
        terminal=TerminalConfig(
            profile="trusted_full_access",
            trusted_full_access_acknowledged=True,
            shell="powershell" if sys.platform == "win32" else "bash",
            locked_file_policy=locked_file_policy,
            command_timeout_s=30,
        ),
    )
    cfg.ensure_orchestrator_dirs()
    events = EventBus()
    lock_mgr = FileLockManager(cfg, event_bus=events)
    ver_mgr = VerificationManager(cfg, event_bus=events)
    tools = WorkspaceTools(
        config=cfg,
        lock_manager=lock_mgr,
        verification_manager=ver_mgr,
        event_bus=events,
    )
    return cfg, lock_mgr, tools


# ---------------------------------------------------------------------------
# 1. Streaming I/O guarantee: never calls Path.read_bytes()
# ---------------------------------------------------------------------------
def test_streaming_snapshots_and_worktree_never_call_read_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, lock_mgr, _ = _make_workspace(tmp_path)
    target = cfg.workspace_dir / "data.bin"
    payload = b"LAPO_STREAM_BLOCK_" * 12000  # ~216 KB (> 3 chunks of 64 KiB)
    target.write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()
    lock_mgr.commit_phase_locks(phase_id=1, explicit_files=["data.bin"])

    def _forbid_read_bytes(self: Path) -> bytes:
        raise AssertionError(f"Full-file RAM buffering forbidden: Path.read_bytes() called on {self}")

    monkeypatch.setattr(Path, "read_bytes", _forbid_read_bytes)

    # Worktree helpers must stream
    ws_snap = snapshot_workspace_files(cfg.workspace_dir)
    assert ws_snap["data.bin"] == expected_sha
    fp = compute_worktree_fingerprint(cfg.workspace_dir)
    assert fp.startswith("sha256:")

    # Locked-file snapshot + verify + restore must stream
    snap = snapshot_locked_files(cfg, cfg.workspace_dir, lock_mgr)
    try:
        assert isinstance(snap, LockedFileSnapshot)
        assert "data.bin" in snap.entries
        assert snap.entries["data.bin"].expected_sha256 == expected_sha

        # Mutate the locked file on disk
        with target.open("wb") as fh:
            fh.write(b"MUTATED_BY_ROGUE_CMD")

        report = verify_and_guard_locked_files(cfg, EventBus(), snap)
        assert report is not None
        assert report["auto_restored"] is True
        assert sha256_file(target) == expected_sha
    finally:
        snap.cleanup()


# ---------------------------------------------------------------------------
# 2. Large locked files exceeding max_file_size_bytes are NOT silently skipped
# ---------------------------------------------------------------------------
def test_large_locked_file_exceeding_max_file_size_is_snapshotted_and_restored(
    tmp_path: Path,
) -> None:
    # Set max_file_size_bytes small (64 KiB) and lock a ~512 KiB binary file
    cfg, lock_mgr, _ = _make_workspace(tmp_path, max_file_size_bytes=64 * 1024)
    big_file = cfg.workspace_dir / "assets" / "model.bin"
    big_file.parent.mkdir(parents=True, exist_ok=True)
    raw = bytes(range(256)) * 2048  # 512 KiB
    big_file.write_bytes(raw)
    expected_sha = hashlib.sha256(raw).hexdigest()

    lock_mgr.commit_phase_locks(phase_id=1, explicit_files=["assets/model.bin"])

    snap = snapshot_locked_files(cfg, cfg.workspace_dir, lock_mgr)
    try:
        assert "assets/model.bin" in snap.entries
        assert snap.entries["assets/model.bin"].size_bytes == len(raw)

        # Delete the large locked file
        big_file.unlink()
        report = verify_and_guard_locked_files(cfg, EventBus(), snap)
        assert report is not None
        assert report["locked_files_altered"][0]["change"] == "deleted"
        assert report["locked_files_altered"][0]["auto_restored"] is True
        assert big_file.is_file()
        assert sha256_file(big_file) == expected_sha
    finally:
        snap.cleanup()


# ---------------------------------------------------------------------------
# 3. Fail-closed on missing locked file or pre-existing integrity mismatch
# ---------------------------------------------------------------------------
def test_fail_closed_when_locked_file_missing_before_snapshot(tmp_path: Path) -> None:
    cfg, lock_mgr, tools = _make_workspace(tmp_path)
    target = cfg.workspace_dir / "core.py"
    target.write_text("x = 1\n", encoding="utf-8")
    lock_mgr.commit_phase_locks(phase_id=1, explicit_files=["core.py"])

    # Remove locked file prior to terminal run
    target.unlink()

    with pytest.raises(LockedFileSnapshotError, match="LOCK_SNAPSHOT_MISSING_FILE"):
        snapshot_locked_files(cfg, cfg.workspace_dir, lock_mgr)

    # Via WorkspaceTools.execute("run_terminal") -> fails closed and does not execute command
    marker = cfg.workspace_dir / "should_not_exist.txt"
    cmd = f'python -c "open(\'{marker.name}\', \'w\').write(\'ran\')"'
    out = json.loads(tools.execute("run_terminal", {"command": cmd}))
    assert "error" in out
    assert "LOCK_SNAPSHOT_MISSING_FILE" in out["error"]
    assert not marker.exists()


def test_fail_closed_when_locked_file_already_tampered_before_snapshot(tmp_path: Path) -> None:
    cfg, lock_mgr, _ = _make_workspace(tmp_path)
    target = cfg.workspace_dir / "core.py"
    target.write_text("x = 1\n", encoding="utf-8")
    lock_mgr.commit_phase_locks(phase_id=1, explicit_files=["core.py"])

    # Externally tamper before snapshot
    target.write_text("x = 999\n", encoding="utf-8")

    with pytest.raises(LockedFileSnapshotError, match="LOCK_SNAPSHOT_INTEGRITY_MISMATCH"):
        snapshot_locked_files(cfg, cfg.workspace_dir, lock_mgr)

    # Ensure no orphaned snapshot directory remains
    snaps_root = cfg.orchestrator_dir / LOCK_SNAPSHOT_DIRNAME
    if snaps_root.exists():
        assert list(snaps_root.iterdir()) == []


def test_fail_closed_on_storage_io_error_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, lock_mgr, _ = _make_workspace(tmp_path)
    target = cfg.workspace_dir / "core.py"
    target.write_text("x = 1\n", encoding="utf-8")
    lock_mgr.commit_phase_locks(phase_id=1, explicit_files=["core.py"])

    import lapo.tools.workspace_security as ws_sec

    def _boom(*_args: Any, **_kwargs: Any) -> tuple[str, int]:
        raise OSError("Simulated ENOSPC disk full")

    monkeypatch.setattr(ws_sec, "_stream_copy_and_hash", _boom)

    with pytest.raises(LockedFileSnapshotError, match="LOCK_SNAPSHOT_IO_ERROR"):
        snapshot_locked_files(cfg, cfg.workspace_dir, lock_mgr)

    snaps_root = cfg.orchestrator_dir / LOCK_SNAPSHOT_DIRNAME
    if snaps_root.exists():
        assert list(snaps_root.iterdir()) == []


# ---------------------------------------------------------------------------
# 4. Fail-closed on tampered manifest or corrupted snapshot blob (no unverified restore)
# ---------------------------------------------------------------------------
def test_fail_closed_forbids_restore_from_corrupted_snapshot_blob(tmp_path: Path) -> None:
    cfg, lock_mgr, _ = _make_workspace(tmp_path)
    target = cfg.workspace_dir / "locked.py"
    target.write_text("original = True\n", encoding="utf-8")
    lock_mgr.commit_phase_locks(phase_id=1, explicit_files=["locked.py"])

    snap = snapshot_locked_files(cfg, cfg.workspace_dir, lock_mgr)
    try:
        # Corrupt the on-disk snapshot blob AND mutate the workspace file
        blob_path = snap.entries["locked.py"].snapshot_path
        blob_path.write_bytes(b"CORRUPTED_SNAPSHOT_BYTES")
        target.write_text("mutated = True\n", encoding="utf-8")

        with pytest.raises(LockedFileSnapshotError, match="LOCK_SNAPSHOT_PAYLOAD_CORRUPT"):
            verify_and_guard_locked_files(cfg, EventBus(), snap)

        # Workspace file must NOT have been overwritten with the corrupted snapshot bytes
        assert target.read_text(encoding="utf-8") == "mutated = True\n"
    finally:
        snap.cleanup()


def test_fail_closed_forbids_restore_from_tampered_or_missing_manifest(tmp_path: Path) -> None:
    cfg, lock_mgr, _ = _make_workspace(tmp_path)
    target = cfg.workspace_dir / "locked.py"
    target.write_text("original = True\n", encoding="utf-8")
    lock_mgr.commit_phase_locks(phase_id=1, explicit_files=["locked.py"])

    snap = snapshot_locked_files(cfg, cfg.workspace_dir, lock_mgr)
    try:
        assert snap.manifest_path is not None
        # Tamper with manifest.json
        snap.manifest_path.write_text('{"schema_version": 1, "entries": {}}', encoding="utf-8")
        target.write_text("mutated = True\n", encoding="utf-8")

        with pytest.raises(LockedFileSnapshotError, match="LOCK_SNAPSHOT_MANIFEST_TAMPERED"):
            verify_and_guard_locked_files(cfg, EventBus(), snap)

        # Remove manifest.json entirely
        snap.manifest_path.unlink()
        with pytest.raises(LockedFileSnapshotError, match="LOCK_SNAPSHOT_MANIFEST_MISSING"):
            verify_and_guard_locked_files(cfg, EventBus(), snap)
    finally:
        snap.cleanup()


# ---------------------------------------------------------------------------
# 5. End-to-end integration: run_terminal auto_restore, quarantine & cleanup
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("policy", ["auto_restore", "quarantine"])
def test_run_terminal_e2e_locked_file_restore_and_snapshot_cleanup(
    tmp_path: Path, policy: str
) -> None:
    cfg, lock_mgr, tools = _make_workspace(tmp_path, locked_file_policy=policy)
    target = cfg.workspace_dir / "app.py"
    original_text = "VALUE = 'canonical_v1'\n"
    target.write_text(original_text, encoding="utf-8")
    expected_sha = sha256_file(target)
    lock_mgr.commit_phase_locks(phase_id=1, explicit_files=["app.py"])

    # Execute a real terminal command that mutates the locked file
    py_script = "open('app.py', 'w', encoding='utf-8').write('VALUE = 42\\n')"
    if sys.platform == "win32":
        cmd = f'& "{sys.executable}" -c "{py_script}"'
    else:
        cmd = f'"{sys.executable}" -c "{py_script}"'
    raw_out = tools.execute("run_terminal", {"command": cmd})
    res = json.loads(raw_out)

    assert "locked_file_guard" in res
    guard = res["locked_file_guard"]
    assert guard["policy"] == policy
    assert guard["auto_restored"] is True
    assert guard["locked_files_altered"][0]["path"] == "app.py"
    assert guard["locked_files_altered"][0]["auto_restored"] is True

    # Locked file is restored byte-for-byte
    assert target.read_text(encoding="utf-8") == original_text
    assert sha256_file(target) == expected_sha

    if policy == "quarantine":
        q_rel = guard["locked_files_altered"][0]["quarantined_path"]
        assert q_rel and q_rel.startswith(".orchestrator/quarantine/")
        q_file = cfg.orchestrator_dir / "quarantine" / Path(q_rel).name
        assert q_file.is_file()
        assert q_file.read_text(encoding="utf-8") == "VALUE = 42\n"

    # Snapshot directory must be cleaned up automatically
    snaps_root = cfg.orchestrator_dir / LOCK_SNAPSHOT_DIRNAME
    if snaps_root.exists():
        assert list(snaps_root.iterdir()) == []
