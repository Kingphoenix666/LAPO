"""
11-Step Promotion Protocol with `change_set_sha256`-bound Approval, Fencing Token Lease,
Pre-Promotion Backup, Staged Apply + Compensating Rollback, and Host Startup Crash Recovery
(Phase C2 — PRO-01..04, RUN-01..02).

Follows ADR-001-TEAM-VSCODE §2.6 #16 step-by-step:
 1. Freeze:             Session `ACTIVE -> VALIDATING`; blocks new session writes.
 2. Manifest:           Compute deterministic Create/Modify/Delete/Rename manifest + `change_set_sha256`.
 3. Scope Validation:   Enforce allowlist/denylist, symlink/junction rejection, Windows case-collision
                        check, and secret scan on added/modified file content.
 4. Promotion Lock:     Acquire Canonical Promotion Lease with strictly monotonic `fencing_token`.
 5. Base Revalidation:  Verify Canonical base hashes match Session base; any mismatch -> `CONFLICT`.
 6. Verification:       Run allowlisted verification commands inside Session Workspace (`shell=False`,
                        sanitized env stripping Host secrets/tokens, timeout; explicit non-sandbox note).
 7. Approval Binding:   Authorized Approver (distinct from Submitter unless `owner_override=True` audited)
                        signs off on exact `change_set_sha256` + verification evidence.
 8. Pre-Promotion Bkp:  Capture recoverable `pre_promotion` backup of all affected Canonical files.
 9. Prepare Journal:    Persist `promotion_journal.json` (`PREPARED`, `promotion_id`, `change_set_sha256`,
                        `base_revision`, `backup_id`, `fencing_token`, `idempotency_key`).
10. Staged Apply/Ver:   Apply staged files sequentially with per-file progress journaling + short Windows
                        handle retry; verify post-apply SHA-256. On mid-apply failure, run compensating
                        rollback (never clobbering unrelated post-crash edits) or mark `FAILED_RECOVERABLE`.
11. Finalize:           Record Canonical `ActivityJournal` revision/event (`change_scope="canonical"`),
                        mark Promotion `COMMITTED` & Session `PROMOTED`, release Lease.

Host Startup Recovery (`recover_incomplete_promotions()`):
Inspects `PREPARED`, `APPLYING`, and `FAILED_RECOVERABLE` journals and safely rolls back or
escalates to `MANUAL_RECOVERY_REQUIRED` without overwriting unrelated edits.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from lapo.config import atomic_write_json, read_json_safe
from lapo.mcp.policies import match_glob_patterns
from lapo.review.journal import ActivityJournal, shared_interprocess_lock
from lapo.team.leases import CollaborationLeaseManager
from lapo.team.mirror import PullMirrorClient
from lapo.team.models import utc_now_iso
from lapo.team.sessions import (
    SESSION_ACTIVE,
    SESSION_APPROVED,
    SESSION_CONFLICT,
    SESSION_PROMOTED,
    SESSION_REJECTED,
    SESSION_VALIDATING,
    SessionManager,
    SessionRecord,
    _SKIP_DIR_NAMES,
    _is_symlink_or_junction,
    _normalize_rel_posix,
    _sha256_bytes,
    _sha256_file,
)
from lapo.tools.tool_schemas import is_sensitive_file_name

# Promotion states
PROMO_PREPARING = "PREPARING"
PROMO_AWAITING_APPROVAL = "AWAITING_APPROVAL"
PROMO_APPROVED = "APPROVED"
PROMO_PREPARED = "PREPARED"
PROMO_APPLYING = "APPLYING"
PROMO_COMMITTED = "COMMITTED"
PROMO_ROLLED_BACK = "ROLLED_BACK"
PROMO_FAILED_RECOVERABLE = "FAILED_RECOVERABLE"
PROMO_MANUAL_RECOVERY_REQUIRED = "MANUAL_RECOVERY_REQUIRED"
PROMO_CONFLICT = "CONFLICT"
PROMO_REJECTED = "REJECTED"

# Secret patterns stripped from verification subprocess environment & scanned in diffs
_SECRET_ENV_SUBSTRINGS = (
    "TOKEN",
    "SECRET",
    "API_KEY",
    "APIKEY",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH",
    "COOKIE",
    "AWS_",
    "OPENAI_",
    "GEMINI_",
    "ANTHROPIC_",
    "CLOUDFLARE_",
)

_SECRET_CONTENT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{24,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)


def sanitize_verification_env(base_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Build a sanitized environment stripping all Host secrets/tokens before running session checks."""
    src = dict(os.environ if base_env is None else base_env)
    clean: Dict[str, str] = {}
    for k, v in src.items():
        ku = k.upper()
        if any(sub in ku for sub in _SECRET_ENV_SUBSTRINGS):
            continue
        clean[k] = v
    clean["LAPO_SESSION_VERIFICATION"] = "1"
    clean["PYTHONUTF8"] = "1"
    return clean


def _scan_secret_content(rel_path: str, raw_bytes: bytes) -> Optional[str]:
    try:
        text = raw_bytes.decode("utf-8", errors="ignore")
    except Exception:
        return None
    for label, rx in _SECRET_CONTENT_PATTERNS:
        if rx.search(text):
            return f"Detected potential secret ({label}) in '{rel_path}'."
    return None


def _write_bytes_with_windows_retry(dst: Path, data: bytes, *, attempts: int = 4, delay_s: float = 0.05) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    last_err: Optional[Exception] = None
    for i in range(max(1, attempts)):
        try:
            dst.write_bytes(data)
            return
        except PermissionError as err:
            last_err = err
            if i + 1 < attempts:
                time.sleep(delay_s * (i + 1))
    if last_err is not None:
        raise last_err


def _unlink_with_windows_retry(dst: Path, *, attempts: int = 4, delay_s: float = 0.05) -> None:
    last_err: Optional[Exception] = None
    for i in range(max(1, attempts)):
        try:
            dst.unlink(missing_ok=True)
            return
        except PermissionError as err:
            last_err = err
            if i + 1 < attempts:
                time.sleep(delay_s * (i + 1))
    if last_err is not None:
        raise last_err


class PromotionService:
    """
    Implements the ADR-001-TEAM-VSCODE 11-step Promotion Protocol with crash recovery.
    """

    def __init__(
        self,
        promotions_root: str | Path,
        *,
        session_manager: SessionManager,
        lease_manager: CollaborationLeaseManager,
        activity_journal: Optional[ActivityJournal] = None,
    ) -> None:
        self.promotions_root = Path(promotions_root).expanduser().resolve()
        self.promotions_root.mkdir(parents=True, exist_ok=True)
        self.session_manager = session_manager
        self.lease_manager = lease_manager
        self.activity_journal = activity_journal
        self.idempotency_path = self.promotions_root / "idempotency_index.json"
        self.lock_path = self.promotions_root / ".promotions.lock"
        self._lock = threading.RLock()

    def _promo_dir(self, promotion_id: str) -> Path:
        return self.promotions_root / promotion_id

    def _journal_path(self, promotion_id: str) -> Path:
        return self._promo_dir(promotion_id) / "promotion_journal.json"

    def _load_journal(self, promotion_id: str) -> Optional[Dict[str, Any]]:
        data = read_json_safe(self._journal_path(promotion_id), default=None)
        return data if isinstance(data, dict) else None

    def _save_journal(self, promotion_id: str, journal: Dict[str, Any]) -> None:
        journal["updated_utc"] = utc_now_iso()
        atomic_write_json(self._journal_path(promotion_id), journal)

    def _load_idem_locked(self) -> Dict[str, Any]:
        raw = read_json_safe(self.idempotency_path, default=None)
        return raw if isinstance(raw, dict) else {}

    def _save_idem_locked(self, data: Dict[str, Any]) -> None:
        atomic_write_json(self.idempotency_path, data)

    def _scope_for_workspace(self, workspace_alias: str) -> str:
        return f"promotion:{workspace_alias}"

    # ------------------------------------------------------------------
    # Steps 1..6: Freeze, Manifest, Scope Validation, Lease, Base Revalidation, Verification
    # ------------------------------------------------------------------
    def submit_for_promotion(
        self,
        session_id: str,
        *,
        submitter_actor_id: str,
        device_id: str = "",
        verification_commands: Sequence[Sequence[str]] = (),
        verification_timeout_s: float = 60.0,
        lease_ttl_seconds: int = 300,
        require_independent_approval: bool = True,
    ) -> Dict[str, Any]:
        """
        Execute Promotion Steps 1 through 6 and transition the Promotion to `AWAITING_APPROVAL`.
        """
        rec = self.session_manager.get_session(session_id)
        if rec is None:
            return {"ok": False, "status": "session_not_found", "error": f"Unknown session '{session_id}'."}

        # Guard: Never promote from a Read-Only Pull Mirror directory
        if PullMirrorClient.is_readonly_mirror_dir(rec.session_dir):
            return {
                "ok": False,
                "status": "mirror_not_promotable",
                "error": "One-Way Read-Only Pull Mirror directories can never be promoted to Canonical.",
            }

        if rec.state != SESSION_ACTIVE:
            return {
                "ok": False,
                "status": "invalid_session_state",
                "error": f"Session '{session_id}' is in state '{rec.state}', expected '{SESSION_ACTIVE}'.",
            }

        # Step 1: Freeze session (`ACTIVE -> VALIDATING`) so no further writes can race manifest/checks
        self.session_manager.update_session_state(session_id, SESSION_VALIDATING)

        # Step 2: Compute complete Create/Modify/Delete/Rename manifest & `change_set_sha256`
        cs = self.session_manager.compute_changeset(session_id)
        ops: List[Dict[str, Any]] = list(cs["operations"])
        change_set_sha256 = str(cs["change_set_sha256"])
        if not ops:
            self.session_manager.update_session_state(session_id, SESSION_ACTIVE)
            return {"ok": False, "status": "empty_changeset", "error": "Session contains no changes to promote."}

        # Step 3: Scope validation, symlink/junction rejection, Windows case-collision check, secret scan
        scope_ok, scope_err = self._validate_changeset_scope(rec, ops)
        if not scope_ok:
            self.session_manager.update_session_state(session_id, SESSION_REJECTED)
            return {"ok": False, "status": "scope_validation_failed", "error": scope_err}

        # Step 4: Acquire Canonical Promotion Lease with monotonic `fencing_token`
        lease_scope = self._scope_for_workspace(rec.workspace_alias)
        lease_res = self.lease_manager.acquire_lease(
            resource_scope=lease_scope,
            owner_actor_id=submitter_actor_id,
            device_id=device_id or rec.device_id,
            session_id=session_id,
            ttl_seconds=lease_ttl_seconds,
        )
        if not lease_res.get("ok"):
            self.session_manager.update_session_state(session_id, SESSION_ACTIVE)
            return {
                "ok": False,
                "status": str(lease_res.get("status") or "lease_held"),
                "error": str(lease_res.get("error") or "Failed to acquire promotion lease."),
                "holder": lease_res.get("holder"),
            }
        lease = lease_res["lease"]

        # Step 5: Base Revalidation against live Canonical Project Folder (NEVER silent overwrite)
        conflicts = self._revalidate_canonical_base(rec, ops)
        if conflicts:
            self.lease_manager.release_lease(
                resource_scope=lease_scope,
                lease_id=lease["lease_id"],
                fencing_token=lease["fencing_token"],
            )
            self.session_manager.update_session_state(
                session_id,
                SESSION_CONFLICT,
                last_change_set_sha256=change_set_sha256,
                conflict_paths=conflicts,
            )
            return {
                "ok": False,
                "status": PROMO_CONFLICT,
                "error": f"Canonical base diverged for {len(conflicts)} file(s): {', '.join(conflicts[:5])}",
                "conflict_paths": conflicts,
            }

        # Step 6: Run allowlisted verification commands inside Session Workspace (shell=False, sanitized env)
        ver_ok, ver_results = self._run_session_verification(
            Path(rec.session_dir),
            verification_commands,
            timeout_s=verification_timeout_s,
        )
        ver_digest = _sha256_bytes(
            str([(r["command"], r["returncode"]) for r in ver_results]).encode("utf-8")
        )
        if not ver_ok:
            self.lease_manager.release_lease(
                resource_scope=lease_scope,
                lease_id=lease["lease_id"],
                fencing_token=lease["fencing_token"],
            )
            self.session_manager.update_session_state(session_id, SESSION_ACTIVE)
            return {
                "ok": False,
                "status": "verification_failed",
                "error": "Session verification checks failed; promotion blocked.",
                "verification_results": ver_results,
            }

        promotion_id = f"promo_{secrets.token_hex(8)}"
        promo_dir = self._promo_dir(promotion_id)
        promo_dir.mkdir(parents=True, exist_ok=True)
        journal: Dict[str, Any] = {
            "schema_version": 1,
            "promotion_id": promotion_id,
            "session_id": session_id,
            "workspace_alias": rec.workspace_alias,
            "canonical_dir": rec.canonical_dir,
            "session_dir": rec.session_dir,
            "submitter_actor_id": submitter_actor_id,
            "status": PROMO_AWAITING_APPROVAL,
            "base_manifest_sha256": rec.base_manifest_sha256,
            "base_commit": rec.base_commit,
            "change_set_sha256": change_set_sha256,
            "operations": ops,
            "lease": lease,
            "fencing_token": int(lease["fencing_token"]),
            "require_independent_approval": bool(require_independent_approval),
            "verification": {
                "passed": True,
                "digest": ver_digest,
                "non_sandbox_disclosure": (
                    "Verification ran with shell=False and stripped secret env vars inside the isolated "
                    "Session Workspace (OS process-level non-sandbox boundary)."
                ),
                "results": ver_results,
            },
            "approval": None,
            "backup_id": None,
            "idempotency_key": None,
            "applied_files": [],
            "created_utc": utc_now_iso(),
        }
        self._save_journal(promotion_id, journal)
        self.session_manager.update_session_state(
            session_id,
            SESSION_VALIDATING,
            last_change_set_sha256=change_set_sha256,
            last_promotion_id=promotion_id,
        )
        return {
            "ok": True,
            "status": PROMO_AWAITING_APPROVAL,
            "promotion_id": promotion_id,
            "session_id": session_id,
            "change_set_sha256": change_set_sha256,
            "fencing_token": int(lease["fencing_token"]),
            "operation_count": len(ops),
            "operations": ops,
            "verification": journal["verification"],
        }

    # ------------------------------------------------------------------
    # Step 7: Approval Binding to Exact `change_set_sha256`
    # ------------------------------------------------------------------
    def approve_promotion(
        self,
        promotion_id: str,
        *,
        approver_actor_id: str,
        expected_change_set_sha256: str,
        owner_override: bool = False,
        reason: str = "",
    ) -> Dict[str, Any]:
        with self._lock, shared_interprocess_lock(self.lock_path):
            journal = self._load_journal(promotion_id)
            if journal is None:
                return {"ok": False, "status": "promotion_not_found", "error": f"Unknown promotion '{promotion_id}'."}
            if journal["status"] != PROMO_AWAITING_APPROVAL:
                return {
                    "ok": False,
                    "status": "invalid_promotion_state",
                    "error": f"Promotion '{promotion_id}' is in state '{journal['status']}', expected '{PROMO_AWAITING_APPROVAL}'.",
                }
            # Verify exact `change_set_sha256` binding AND recompute session changeset to catch any sneaky edits
            if str(expected_change_set_sha256 or "").strip() != journal["change_set_sha256"]:
                return {
                    "ok": False,
                    "status": "changeset_hash_mismatch",
                    "error": "Approval change_set_sha256 does not match the prepared promotion manifest.",
                }
            live_cs = self.session_manager.compute_changeset(journal["session_id"])
            if live_cs["change_set_sha256"] != journal["change_set_sha256"]:
                journal["status"] = PROMO_REJECTED
                self._save_journal(promotion_id, journal)
                self.session_manager.update_session_state(journal["session_id"], SESSION_REJECTED)
                return {
                    "ok": False,
                    "status": "changeset_mutated_after_freeze",
                    "error": "Session contents changed after freeze; approval invalidated.",
                }
            # Independent Approver check (ADR §2.6 #16 Step 7)
            if (
                journal.get("require_independent_approval", True)
                and approver_actor_id == journal["submitter_actor_id"]
                and not owner_override
            ):
                return {
                    "ok": False,
                    "status": "independent_approver_required",
                    "error": (
                        f"Approver '{approver_actor_id}' cannot self-approve their own submission "
                        "without explicit audited owner_override=True."
                    ),
                }

            journal["approval"] = {
                "approver_actor_id": approver_actor_id,
                "approved_change_set_sha256": journal["change_set_sha256"],
                "verification_digest": journal["verification"]["digest"],
                "owner_override": bool(owner_override),
                "reason": str(reason or "")[:300],
                "approved_utc": utc_now_iso(),
            }
            journal["status"] = PROMO_APPROVED
            self._save_journal(promotion_id, journal)
            self.session_manager.update_session_state(journal["session_id"], SESSION_APPROVED)
            return {
                "ok": True,
                "status": PROMO_APPROVED,
                "promotion_id": promotion_id,
                "approval": journal["approval"],
            }

    # ------------------------------------------------------------------
    # Steps 8..11: Pre-Promotion Backup, Prepare Journal, Staged Apply + Rollback, Finalize
    # ------------------------------------------------------------------
    def execute_promotion(
        self,
        promotion_id: str,
        *,
        fencing_token: int,
        idempotency_key: str,
        _fail_after_file_index: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Execute Steps 8 through 11 atomically with Pre-Promotion Backup, Staged Apply,
        Compensating Rollback on failure, and Canonical ActivityJournal Finalize.
        """
        clean_idem = str(idempotency_key or "").strip()
        if not clean_idem:
            return {"ok": False, "status": "invalid_request", "error": "idempotency_key is required for promotion apply."}

        with self._lock, shared_interprocess_lock(self.lock_path):
            journal = self._load_journal(promotion_id)
            if journal is None:
                return {"ok": False, "status": "promotion_not_found", "error": f"Unknown promotion '{promotion_id}'."}

            # Idempotency check
            idem_index = self._load_idem_locked()
            idem_key_full = f"{journal['workspace_alias']}:{clean_idem}"
            if idem_key_full in idem_index:
                prev = idem_index[idem_key_full]
                if prev.get("change_set_sha256") == journal["change_set_sha256"]:
                    return dict(prev["result"], idempotent_replay=True)
                return {
                    "ok": False,
                    "status": "idempotency_key_conflict",
                    "error": "Idempotency key was already used for a different change_set_sha256.",
                }

            if journal["status"] != PROMO_APPROVED or not isinstance(journal.get("approval"), dict):
                return {
                    "ok": False,
                    "status": "approval_required",
                    "error": f"Promotion '{promotion_id}' must be APPROVED before execution (current: {journal['status']}).",
                }

            # Verify Approval Binding STILL matches live session content (Step 7 invariant)
            live_cs = self.session_manager.compute_changeset(journal["session_id"])
            if live_cs["change_set_sha256"] != journal["approval"]["approved_change_set_sha256"]:
                return {
                    "ok": False,
                    "status": "approval_invalidated",
                    "error": "Session content diverged from approved change_set_sha256; re-approval required.",
                }

            # Enforce strictly monotonic Fencing Token Lease before touching Canonical!
            lease_scope = self._scope_for_workspace(journal["workspace_alias"])
            f_ok, f_reason = self.lease_manager.validate_fencing_token(
                resource_scope=lease_scope,
                fencing_token=int(fencing_token),
                owner_actor_id=journal["submitter_actor_id"],
                session_id=journal["session_id"],
            )
            if not f_ok:
                return {
                    "ok": False,
                    "status": "stale_fencing_token",
                    "error": f_reason,
                }

            # Re-verify Canonical base hashes immediately prior to Step 8/10 (zero TOCTOU silent overwrite)
            rec = self.session_manager.get_session(journal["session_id"])
            if rec is None:
                return {"ok": False, "status": "session_not_found", "error": "Session missing."}
            conflicts = self._revalidate_canonical_base(rec, journal["operations"])
            if conflicts:
                journal["status"] = PROMO_CONFLICT
                journal["conflict_paths"] = conflicts
                self._save_journal(promotion_id, journal)
                self.session_manager.update_session_state(rec.session_id, SESSION_CONFLICT, conflict_paths=conflicts)
                self.lease_manager.release_lease(resource_scope=lease_scope, fencing_token=int(fencing_token), force=True)
                return {
                    "ok": False,
                    "status": PROMO_CONFLICT,
                    "error": f"Canonical diverged before apply: {', '.join(conflicts[:5])}",
                    "conflict_paths": conflicts,
                }

            # Step 8: Pre-Promotion Backup (recoverable snapshot of all affected Canonical paths)
            backup_id, backup_manifest = self._capture_pre_promotion_backup(
                promotion_id,
                Path(journal["canonical_dir"]),
                journal["operations"],
            )

            # Step 9: Persist `PREPARED` Promotion Journal BEFORE mutating Canonical
            journal["backup_id"] = backup_id
            journal["backup_manifest"] = backup_manifest
            journal["idempotency_key"] = clean_idem
            journal["status"] = PROMO_PREPARED
            journal["prepared_utc"] = utc_now_iso()
            self._save_journal(promotion_id, journal)

            # Step 10: Staged Apply & Post-Apply SHA-256 Verification
            journal["status"] = PROMO_APPLYING
            self._save_journal(promotion_id, journal)

            canonical_dir = Path(journal["canonical_dir"]).resolve()
            session_dir = Path(journal["session_dir"]).resolve()
            applied_records: List[Dict[str, Any]] = []

            try:
                for idx, op in enumerate(journal["operations"]):
                    if _fail_after_file_index is not None and idx == _fail_after_file_index:
                        raise IOError(f"Simulated mid-apply crash at operation index {idx} ({op['path']}).")

                    kind = op["op"]
                    rel_path = op["path"]
                    dst = canonical_dir / rel_path

                    if kind in ("create", "modify"):
                        src_bytes = (session_dir / rel_path).read_bytes()
                        if _sha256_bytes(src_bytes) != op["after_sha256"]:
                            raise IOError(f"Staged source hash drift on '{rel_path}'.")
                        _write_bytes_with_windows_retry(dst, src_bytes)
                        post_sha = _sha256_file(dst)
                        if post_sha != op["after_sha256"]:
                            raise IOError(f"Post-apply SHA-256 verification failed on '{rel_path}'.")
                        applied_records.append(
                            {
                                "op": kind,
                                "path": rel_path,
                                "written_sha256": post_sha,
                                "before_sha256": op["before_sha256"],
                            }
                        )
                    elif kind == "delete":
                        _unlink_with_windows_retry(dst)
                        applied_records.append(
                            {
                                "op": "delete",
                                "path": rel_path,
                                "written_sha256": "",
                                "before_sha256": op["before_sha256"],
                            }
                        )
                    elif kind == "rename":
                        from_path = op["from_path"]
                        src_bytes = (session_dir / rel_path).read_bytes()
                        _write_bytes_with_windows_retry(dst, src_bytes)
                        post_sha = _sha256_file(dst)
                        if post_sha != op["after_sha256"]:
                            raise IOError(f"Post-apply SHA-256 verification failed on renamed '{rel_path}'.")
                        _unlink_with_windows_retry(canonical_dir / from_path)
                        applied_records.append(
                            {
                                "op": "rename",
                                "from_path": from_path,
                                "path": rel_path,
                                "written_sha256": post_sha,
                                "before_sha256": op["before_sha256"],
                            }
                        )

                    journal["applied_files"] = list(applied_records)
                    self._save_journal(promotion_id, journal)

            except Exception as apply_err:
                # Mid-apply failure -> mark FAILED_RECOVERABLE then attempt safe compensating rollback
                journal["status"] = PROMO_FAILED_RECOVERABLE
                journal["failure_error"] = str(apply_err)
                journal["applied_files"] = list(applied_records)
                self._save_journal(promotion_id, journal)
                rb = self._run_compensating_rollback(promotion_id, journal)
                self.lease_manager.release_lease(
                    resource_scope=lease_scope,
                    fencing_token=int(fencing_token),
                    force=True,
                )
                return {
                    "ok": False,
                    "status": rb["status"],
                    "promotion_id": promotion_id,
                    "backup_id": backup_id,
                    "error": str(apply_err),
                    "rollback": rb,
                }

            # Step 11: Finalize — record Canonical ActivityJournal revisions/event, mark COMMITTED & PROMOTED, release Lease
            canonical_rev_ids: List[str] = []
            if self.activity_journal is not None:
                for op in journal["operations"]:
                    rel_p = op["path"]
                    is_del = op["op"] == "delete"
                    new_txt = "" if is_del else (canonical_dir / rel_p).read_text(encoding="utf-8", errors="replace")
                    rev_rec = self.activity_journal.record_file_revision(
                        rel_p,
                        operation="delete" if is_del else "write",
                        new_content=new_txt,
                        deleted=is_del,
                        actor_id=journal["submitter_actor_id"],
                        actor_role="team_member",
                        source=f"team_promotion:{promotion_id}",
                        idempotency_key=f"promo:{promotion_id}:{rel_p}",
                    )
                    canonical_rev_ids.append(rev_rec.file_revision_id)
                self.activity_journal.append_event(
                    "team.promotion.committed",
                    f"Promoted session '{journal['session_id']}' ({len(journal['operations'])} file(s)) to Canonical",
                    actor_id=journal["approval"]["approver_actor_id"],
                    actor_role="admin",
                    file_revision_ids=canonical_rev_ids,
                    visibility_class="observer_safe",
                    metadata={
                        "change_scope": "canonical",
                        "promotion_id": promotion_id,
                        "session_id": journal["session_id"],
                        "submitter_actor_id": journal["submitter_actor_id"],
                        "approver_actor_id": journal["approval"]["approver_actor_id"],
                        "change_set_sha256": journal["change_set_sha256"],
                        "backup_id": backup_id,
                        "fencing_token": int(fencing_token),
                    },
                )

            journal["status"] = PROMO_COMMITTED
            journal["committed_utc"] = utc_now_iso()
            journal["canonical_revision_ids"] = canonical_rev_ids
            self._save_journal(promotion_id, journal)
            self.session_manager.update_session_state(
                journal["session_id"],
                SESSION_PROMOTED,
                last_change_set_sha256=journal["change_set_sha256"],
                last_promotion_id=promotion_id,
            )
            self.lease_manager.release_lease(
                resource_scope=lease_scope,
                fencing_token=int(fencing_token),
                force=True,
            )

            result = {
                "ok": True,
                "status": PROMO_COMMITTED,
                "change_scope": "canonical",
                "promotion_id": promotion_id,
                "session_id": journal["session_id"],
                "change_set_sha256": journal["change_set_sha256"],
                "backup_id": backup_id,
                "fencing_token": int(fencing_token),
                "applied_count": len(applied_records),
                "canonical_revision_ids": canonical_rev_ids,
            }
            idem_index[idem_key_full] = {
                "promotion_id": promotion_id,
                "change_set_sha256": journal["change_set_sha256"],
                "result": result,
                "recorded_utc": utc_now_iso(),
            }
            self._save_idem_locked(idem_index)
            return result

    # ------------------------------------------------------------------
    # Host Startup Crash Recovery (ADR §2.6 #16)
    # ------------------------------------------------------------------
    def recover_incomplete_promotions(self) -> Dict[str, Any]:
        """
        Inspect all promotion journals on Host startup for `PREPARED`, `APPLYING`, or
        `FAILED_RECOVERABLE` states. Safely rolls back partial writes without clobbering
        any unrelated post-crash edits (escalating diverged files to `MANUAL_RECOVERY_REQUIRED`).
        """
        recovered: List[Dict[str, Any]] = []
        with self._lock, shared_interprocess_lock(self.lock_path):
            for pdir in sorted(self.promotions_root.iterdir()):
                if not pdir.is_dir():
                    continue
                jpath = pdir / "promotion_journal.json"
                if not jpath.is_file():
                    continue
                journal = read_json_safe(jpath, default=None)
                if not isinstance(journal, dict):
                    continue
                st = str(journal.get("status") or "")
                if st not in (PROMO_PREPARED, PROMO_APPLYING, PROMO_FAILED_RECOVERABLE):
                    continue
                pid = str(journal.get("promotion_id") or pdir.name)
                rb = self._run_compensating_rollback(pid, journal)
                lease_scope = self._scope_for_workspace(str(journal.get("workspace_alias") or ""))
                self.lease_manager.release_lease(resource_scope=lease_scope, force=True)
                recovered.append({"promotion_id": pid, "previous_status": st, **rb})
        return {"ok": True, "recovered_count": len(recovered), "items": recovered}

    def list_promotions(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        with self._lock:
            for pdir in sorted(self.promotions_root.iterdir()):
                if not pdir.is_dir():
                    continue
                j = read_json_safe(pdir / "promotion_journal.json", default=None)
                if isinstance(j, dict):
                    out.append(
                        {
                            "promotion_id": j.get("promotion_id"),
                            "session_id": j.get("session_id"),
                            "workspace_alias": j.get("workspace_alias"),
                            "submitter_actor_id": j.get("submitter_actor_id"),
                            "status": j.get("status"),
                            "change_set_sha256": j.get("change_set_sha256"),
                            "fencing_token": j.get("fencing_token"),
                            "backup_id": j.get("backup_id"),
                            "operation_count": len(j.get("operations") or []),
                            "created_utc": j.get("created_utc"),
                            "updated_utc": j.get("updated_utc"),
                        }
                    )
        return out

    # ------------------------------------------------------------------
    # Internal Helpers (Scope, Base Revalidation, Verification, Backup, Rollback)
    # ------------------------------------------------------------------
    def _validate_changeset_scope(self, rec: SessionRecord, ops: List[Dict[str, Any]]) -> Tuple[bool, str]:
        session_root = Path(rec.session_dir).resolve()
        seen_lower: Dict[str, str] = {}
        for op in ops:
            paths_to_check = [op["path"]]
            if op.get("from_path"):
                paths_to_check.append(op["from_path"])
            for raw_p in paths_to_check:
                try:
                    norm = _normalize_rel_posix(raw_p)
                except PermissionError as err:
                    return False, str(err)
                parts = norm.split("/")
                if parts[0] in _SKIP_DIR_NAMES or is_sensitive_file_name(parts[-1]):
                    return False, f"Protected or sensitive file blocked from promotion: '{norm}'."
                if rec.write_deny_globs and match_glob_patterns(norm, rec.write_deny_globs):
                    return False, f"Path '{norm}' matches write_deny_globs."
                if rec.write_allow_globs and not match_glob_patterns(norm, rec.write_allow_globs):
                    return False, f"Path '{norm}' is outside write_allow_globs."
                low = norm.lower()
                if low in seen_lower and seen_lower[low] != norm:
                    return False, f"Windows case-collision blocked: '{seen_lower[low]}' vs '{norm}'."
                seen_lower[low] = norm

            if op["op"] in ("create", "modify", "rename"):
                fpath = session_root / op["path"]
                if _is_symlink_or_junction(fpath):
                    return False, f"Symlink/junction blocked from promotion: '{op['path']}'."
                if fpath.is_file():
                    secret_hit = _scan_secret_content(op["path"], fpath.read_bytes())
                    if secret_hit:
                        return False, secret_hit
        return True, "ok"

    def _revalidate_canonical_base(self, rec: SessionRecord, ops: List[Dict[str, Any]]) -> List[str]:
        canonical_root = Path(rec.canonical_dir).resolve()
        conflicts: List[str] = []
        for op in ops:
            kind = op["op"]
            if kind == "create":
                if (canonical_root / op["path"]).exists():
                    conflicts.append(op["path"])
            elif kind in ("modify", "delete"):
                target = canonical_root / op["path"]
                if not target.is_file() or _sha256_file(target) != op["before_sha256"]:
                    conflicts.append(op["path"])
            elif kind == "rename":
                src = canonical_root / op["from_path"]
                dst = canonical_root / op["path"]
                if not src.is_file() or _sha256_file(src) != op["before_sha256"] or dst.exists():
                    conflicts.append(f"{op['from_path']} -> {op['path']}")
        return conflicts

    def _run_session_verification(
        self,
        session_dir: Path,
        commands: Sequence[Sequence[str]],
        *,
        timeout_s: float = 60.0,
    ) -> Tuple[bool, List[Dict[str, Any]]]:
        if not commands:
            return True, []
        clean_env = sanitize_verification_env()
        results: List[Dict[str, Any]] = []
        all_ok = True
        for raw_cmd in commands:
            cmd = [str(part) for part in raw_cmd if str(part)]
            if not cmd:
                continue
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(session_dir),
                    env=clean_env,
                    capture_output=True,
                    text=True,
                    timeout=max(5.0, float(timeout_s)),
                    shell=False,
                )
                ok = proc.returncode == 0
                if not ok:
                    all_ok = False
                results.append(
                    {
                        "command": cmd,
                        "returncode": int(proc.returncode),
                        "passed": ok,
                        "stdout_tail": (proc.stdout or "")[-2000:],
                        "stderr_tail": (proc.stderr or "")[-2000:],
                    }
                )
            except Exception as exc:
                all_ok = False
                results.append(
                    {
                        "command": cmd,
                        "returncode": -1,
                        "passed": False,
                        "stdout_tail": "",
                        "stderr_tail": str(exc),
                    }
                )
        return all_ok, results

    def _capture_pre_promotion_backup(
        self,
        promotion_id: str,
        canonical_dir: Path,
        ops: List[Dict[str, Any]],
    ) -> Tuple[str, Dict[str, Any]]:
        backup_id = f"bkp_prepromo_{secrets.token_hex(6)}"
        bkp_root = self._promo_dir(promotion_id) / "pre_promotion_backup" / backup_id
        bkp_files_dir = bkp_root / "files"
        bkp_files_dir.mkdir(parents=True, exist_ok=True)

        entries: Dict[str, Dict[str, Any]] = {}
        affected_paths = set()
        for op in ops:
            affected_paths.add(op["path"])
            if op.get("from_path"):
                affected_paths.add(op["from_path"])

        for rel in sorted(affected_paths):
            src = canonical_dir / rel
            if src.is_file():
                dst = bkp_files_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                entries[rel] = {"existed": True, "sha256": _sha256_file(src)}
            else:
                entries[rel] = {"existed": False, "sha256": ""}

        manifest = {
            "backup_id": backup_id,
            "promotion_id": promotion_id,
            "created_utc": utc_now_iso(),
            "files_dir": str(bkp_files_dir),
            "entries": entries,
        }
        atomic_write_json(bkp_root / "backup_manifest.json", manifest)
        return backup_id, manifest

    def _run_compensating_rollback(self, promotion_id: str, journal: Dict[str, Any]) -> Dict[str, Any]:
        """
        Restore pre-promotion files ONLY when the current Canonical file still matches what this
        promotion wrote (NEVER overwrites unrelated post-crash edits by another user/process).
        """
        canonical_dir = Path(journal["canonical_dir"]).resolve()
        backup_manifest = journal.get("backup_manifest") or {}
        bkp_files_dir = Path(str(backup_manifest.get("files_dir") or ""))
        bkp_entries = backup_manifest.get("entries") or {}
        applied_files: List[Dict[str, Any]] = list(journal.get("applied_files") or [])

        diverged: List[str] = []
        restored: List[str] = []

        for item in reversed(applied_files):
            kind = item.get("op")
            rel = str(item.get("path") or "")
            written_sha = str(item.get("written_sha256") or "")
            target = canonical_dir / rel

            if kind in ("create", "modify", "rename"):
                if target.is_file():
                    curr_sha = _sha256_file(target)
                    if written_sha and curr_sha != written_sha:
                        # Unrelated post-crash edit detected — NEVER clobber!
                        diverged.append(rel)
                        continue
                bkp_entry = bkp_entries.get(rel) or {"existed": False}
                if bkp_entry.get("existed"):
                    src_bkp = bkp_files_dir / rel
                    if src_bkp.is_file():
                        _write_bytes_with_windows_retry(target, src_bkp.read_bytes())
                        restored.append(rel)
                else:
                    _unlink_with_windows_retry(target)
                    restored.append(rel)

                if kind == "rename":
                    from_p = str(item.get("from_path") or "")
                    from_dst = canonical_dir / from_p
                    src_from_bkp = bkp_files_dir / from_p
                    if from_dst.exists():
                        diverged.append(from_p)
                    elif src_from_bkp.is_file():
                        _write_bytes_with_windows_retry(from_dst, src_from_bkp.read_bytes())
                        restored.append(from_p)
            elif kind == "delete":
                if target.exists():
                    diverged.append(rel)
                    continue
                src_bkp = bkp_files_dir / rel
                if src_bkp.is_file():
                    _write_bytes_with_windows_retry(target, src_bkp.read_bytes())
                    restored.append(rel)

        if diverged:
            journal["status"] = PROMO_MANUAL_RECOVERY_REQUIRED
            journal["recovery_diverged_paths"] = diverged
            journal["recovery_restored_paths"] = restored
            self._save_journal(promotion_id, journal)
            return {
                "status": PROMO_MANUAL_RECOVERY_REQUIRED,
                "restored": restored,
                "diverged": diverged,
            }

        journal["status"] = PROMO_ROLLED_BACK
        journal["recovery_restored_paths"] = restored
        self._save_journal(promotion_id, journal)
        return {
            "status": PROMO_ROLLED_BACK,
            "restored": restored,
            "diverged": [],
        }
