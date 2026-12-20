"""
CLI subcommands (`lapo review ...`) for inspecting and controlling LAPO's
Multi-Agent Review Arbiter, Authority Policy, Proposals, and Pause/Resume state.

Strictly isolated from `lapo.supervision` (Laya), Strata telemetry, and MCP SDK.
Compatible with Python >= 3.10.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Optional

from lapo.cli_config import _load_workspace_config
from lapo.core.live_request_manager import LiveRequestManager
from lapo.models import read_json_safe
from lapo.review.arbiter import (
    SEVERITY_RANK,
    VALID_AUTHORITY_MODES,
    VALID_DELIVERY_POLICIES,
    ArbiterPolicy,
)
from lapo.review.bridge import ReviewLiveRequestBridge
from lapo.review.journal import ActivityJournal


def _latest_journal_run_id(journal_dir: Path) -> Optional[str]:
    """Restore the newest persisted run_id from activity.jsonl so CLI matches MCP & GUI."""
    activity_path = journal_dir / "activity.jsonl"
    if not activity_path.is_file():
        return None
    try:
        with activity_path.open("rb") as handle:
            handle.seek(max(0, activity_path.stat().st_size - 32768))
            lines = handle.read().decode("utf-8", errors="replace").splitlines()
        for line in reversed(lines[-200:]):
            try:
                record = json.loads(line)
            except (ValueError, TypeError):
                continue
            candidate = str(record.get("run_id") or "") if isinstance(record, dict) else ""
            if (
                candidate
                and len(candidate) <= 128
                and candidate.replace("_", "").replace("-", "").replace(".", "").replace(":", "").isalnum()
            ):
                return candidate
    except OSError:
        return None
    return None


def _build_review_bridge(workspace: str) -> ReviewLiveRequestBridge:
    cfg = _load_workspace_config(workspace)
    orch_dir = cfg.orchestrator_dir
    journal_dir = orch_dir / "review_journal"
    run_id = _latest_journal_run_id(journal_dir)
    journal = ActivityJournal(journal_dir, project_id=cfg.workspace_dir.name, run_id=run_id)
    live_mgr = LiveRequestManager(cfg)
    return ReviewLiveRequestBridge.from_orchestrator_dir(
        orch_dir,
        live_request_manager=live_mgr,
        journal=journal,
    )


def _resolve_active_phase_id(workspace: str, explicit_phase: Optional[int]) -> int:
    if explicit_phase is not None and explicit_phase >= 1:
        return int(explicit_phase)
    cfg = _load_workspace_config(workspace)
    session_state = read_json_safe(cfg.orchestrator_dir / "session_state.json", default={})
    if isinstance(session_state, dict):
        for key in ("current_phase_id", "active_phase_id"):
            val = session_state.get(key)
            if isinstance(val, int) and val >= 1:
                return val
    return 1


def _print_json(payload: Dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def register_review_subparser(subparsers: argparse._SubParsersAction) -> None:
    """Register `lapo review <action>` under the main CLI parser."""
    p_rev = subparsers.add_parser(
        "review",
        help="Inspect and control Multi-Agent Review arbitration, proposals, and authority policy.",
    )
    rev_sub = p_rev.add_subparsers(dest="review_command", required=True)

    # lapo review status
    p_status = rev_sub.add_parser("status", help="Show Multi-Agent Review arbiter status board.")
    p_status.add_argument("--workspace", required=True, help="Target workspace directory")
    p_status.add_argument("--json", action="store_true", help="Output status board as JSON")

    # lapo review proposals
    p_props = rev_sub.add_parser(
        "proposals", help="List pending manual-approval proposals and observer conflicts."
    )
    p_props.add_argument("--workspace", required=True, help="Target workspace directory")
    p_props.add_argument("--json", action="store_true", help="Output proposals as JSON")

    # lapo review evaluate
    p_eval = rev_sub.add_parser(
        "evaluate", help="Run arbitration over current Review Room findings for a phase."
    )
    p_eval.add_argument("--workspace", required=True, help="Target workspace directory")
    p_eval.add_argument("--phase", type=int, default=None, help="Target phase ID (defaults to active phase)")
    p_eval.add_argument("--json", action="store_true", help="Output evaluation result as JSON")

    # lapo review approve
    p_approve = rev_sub.add_parser(
        "approve", help="Approve a pending proposal or conflict after evidence freshness check."
    )
    p_approve.add_argument("--workspace", required=True, help="Target workspace directory")
    p_approve.add_argument("--proposal", required=True, help="Proposal ID (e.g. prop-...)")
    p_approve.add_argument("--actor", default="user", help="Approver actor ID (default: user)")
    p_approve.add_argument("--json", action="store_true", help="Output approval result as JSON")

    # lapo review reject
    p_reject = rev_sub.add_parser("reject", help="Reject a pending proposal or conflict.")
    p_reject.add_argument("--workspace", required=True, help="Target workspace directory")
    p_reject.add_argument("--proposal", required=True, help="Proposal ID (e.g. prop-...)")
    p_reject.add_argument("--reason", default="rejected_by_user", help="Rejection reason")
    p_reject.add_argument("--actor", default="user", help="Actor ID (default: user)")
    p_reject.add_argument("--json", action="store_true", help="Output rejection result as JSON")

    # lapo review pause
    p_pause = rev_sub.add_parser("pause", help="Pause automatic observer-originated live requests.")
    p_pause.add_argument("--workspace", required=True, help="Target workspace directory")
    p_pause.add_argument("--actor", default="user", help="Actor ID (default: user)")
    p_pause.add_argument("--json", action="store_true", help="Output result as JSON")

    # lapo review resume
    p_resume = rev_sub.add_parser("resume", help="Resume automatic observer-originated live requests.")
    p_resume.add_argument("--workspace", required=True, help="Target workspace directory")
    p_resume.add_argument("--actor", default="user", help="Actor ID (default: user)")
    p_resume.add_argument("--json", action="store_true", help="Output result as JSON")

    # lapo review authority
    p_auth = rev_sub.add_parser(
        "authority", help="Update and persist the Multi-Agent Review authority and delivery policy."
    )
    p_auth.add_argument("--workspace", required=True, help="Target workspace directory")
    p_auth.add_argument(
        "--mode",
        choices=sorted(VALID_AUTHORITY_MODES),
        default=None,
        help="Authority mode (e.g. user_only, single_owner, consensus, manual_approval, disabled)",
    )
    p_auth.add_argument("--primary", default=None, help="Primary owner actor ID (e.g. observer:gpt)")
    p_auth.add_argument("--fallback", default=None, help="Fallback owner actor ID (e.g. observer:gemini)")
    p_auth.add_argument(
        "--delivery",
        choices=sorted(VALID_DELIVERY_POLICIES),
        default=None,
        help="Delivery boundary policy",
    )
    p_auth.add_argument(
        "--min-severity",
        choices=sorted(SEVERITY_RANK.keys(), key=lambda s: -SEVERITY_RANK[s]),
        default=None,
        help="Minimum finding severity",
    )
    p_auth.add_argument("--min-confidence", type=float, default=None, help="Minimum confidence [0.0..1.0]")
    p_auth.add_argument("--cooldown", type=float, default=None, help="Cooldown seconds between observer requests")
    p_auth.add_argument("--max-per-phase", type=int, default=None, help="Max observer requests per phase")
    p_auth.add_argument("--max-per-project", type=int, default=None, help="Max observer requests per project")
    p_auth.add_argument("--actor", default="user", help="Actor ID recorded in audit log (default: user)")
    p_auth.add_argument("--json", action="store_true", help="Output updated policy as JSON")


def cmd_review(args: argparse.Namespace) -> int:
    action = getattr(args, "review_command", "")
    json_mode = bool(getattr(args, "json", False))

    try:
        bridge = _build_review_bridge(args.workspace)
    except Exception as exc:
        if json_mode:
            _print_json({"ok": False, "error": str(exc)})
        else:
            print(f"[ERROR] Could not initialize review bridge: {exc}")
        return 1

    if action == "status":
        board = bridge.get_status_board()
        if json_mode:
            _print_json(board)
            return 0
        pol = board.get("policy") or {}
        print("=== LAPO Multi-Agent Review Status ===")
        print(f"Authority Mode   : {pol.get('authority_mode')}")
        if pol.get("primary_owner"):
            print(f"Primary Owner    : {pol.get('primary_owner')}")
        if pol.get("fallback_owner"):
            print(f"Fallback Owner   : {pol.get('fallback_owner')}")
        print(f"Delivery Policy  : {pol.get('delivery_policy')}")
        print(f"Paused           : {board.get('paused')}")
        print(f"Total Requests   : {board.get('total_project_requests')} (delivered={board.get('delivered_count')})")
        print(f"In-Flight        : {len(board.get('in_flight_observer_requests') or [])}")
        print(f"Pending Proposals: {len(board.get('pending_proposals') or [])}")
        print(f"Conflicts        : {len(board.get('needs_user_decision') or [])}")
        print(
            f"Findings Tracked : resolved={len(board.get('resolved_finding_ids') or [])}, "
            f"rejected={len(board.get('rejected_finding_ids') or [])}, "
            f"stale={len(board.get('stale_finding_ids') or [])}"
        )
        return 0

    if action == "proposals":
        board = bridge.get_status_board()
        conflicts = list(board.get("needs_user_decision") or [])
        pending = list(board.get("pending_proposals") or [])
        payload = {
            "ok": True,
            "authority_mode": (board.get("policy") or {}).get("authority_mode"),
            "paused": bool(board.get("paused", False)),
            "needs_user_decision": conflicts,
            "pending_proposals": pending,
        }
        if json_mode:
            _print_json(payload)
            return 0
        all_items = conflicts + pending
        if not all_items:
            print("No pending proposals or conflicts.")
            return 0
        print(f"=== Pending Review Proposals & Conflicts ({len(all_items)}) ===")
        for item in all_items:
            pid = item.get("decision_id", "")
            status = item.get("status", "")
            sev = item.get("priority", "")
            phase = item.get("phase_id", "")
            title = item.get("title", "")
            obs = ", ".join(item.get("observer_ids") or []) or "-"
            print(f"  - [{status}] {pid} | Phase {phase} | {sev} | observers: {obs}")
            print(f"      title : {title}")
            reasons = item.get("conflict_reasons") or []
            if reasons:
                print(f"      conflict: {'; '.join(reasons)}")
        return 0

    if action == "evaluate":
        phase_id = _resolve_active_phase_id(args.workspace, getattr(args, "phase", None))
        res = bridge.evaluate_and_enqueue(phase_id=phase_id)
        if json_mode:
            _print_json(res)
            return 0
        arb = res.get("arbitration") or {}
        enq = res.get("enqueued_request")
        print(
            f"Evaluated Phase {phase_id}: mode={arb.get('authority_mode')}, "
            f"groups={arb.get('merged_group_count')}, "
            f"decisions={len(arb.get('decisions') or [])}, "
            f"stale={len(arb.get('stale_finding_ids') or [])}"
        )
        if isinstance(enq, dict):
            print(f"Enqueued Observer Live Request: {enq.get('request_id')} ({res.get('enqueue_status')})")
        else:
            print(f"Enqueue Status: {res.get('enqueue_status')}")
        return 0

    if action == "approve":
        res = bridge.approve_proposal_and_enqueue(args.proposal, approver_id=args.actor)
        if json_mode:
            _print_json(res)
        elif res.get("ok"):
            req = res.get("enqueued_request") or {}
            print(f"Approved proposal '{args.proposal}' -> queued request '{req.get('request_id')}'.")
        else:
            print(f"[ERROR] Could not approve proposal '{args.proposal}': {res.get('status')}")
        return 0 if res.get("ok") else 1

    if action == "reject":
        try:
            ok = bridge.reject_proposal(args.proposal, approver_id=args.actor, reason=args.reason)
        except RuntimeError as exc:
            payload = {
                "ok": False,
                "proposal_id": args.proposal,
                "reason": args.reason,
                "arbiter_rejected": True,
                "journal_written": False,
                "recovery_queued": True,
                "error": str(exc),
            }
            if json_mode:
                _print_json(payload)
            else:
                print(
                    f"[ERROR] Proposal '{args.proposal}' rejected in Arbiter, "
                    f"but ActivityJournal write failed (queued for replay): {exc}"
                )
            return 1
        payload = {
            "ok": ok,
            "proposal_id": args.proposal,
            "reason": args.reason,
            "arbiter_rejected": ok,
            "journal_written": ok,
        }
        if json_mode:
            _print_json(payload)
        elif ok:
            print(f"Rejected proposal '{args.proposal}' (reason: {args.reason}).")
        else:
            print(f"[ERROR] Proposal '{args.proposal}' not found.")
        return 0 if ok else 1

    if action == "pause":
        paused = bridge.pause(actor_id=args.actor)
        payload = {"ok": True, "paused": paused}
        if json_mode:
            _print_json(payload)
        else:
            print("Observer live requests PAUSED.")
        return 0

    if action == "resume":
        paused = bridge.resume(actor_id=args.actor)
        payload = {"ok": True, "paused": paused}
        if json_mode:
            _print_json(payload)
        else:
            print("Observer live requests RESUMED.")
        return 0

    if action == "authority":
        cur = bridge.arbiter.policy.to_dict()
        if args.mode is not None:
            cur["authority_mode"] = args.mode
        if args.primary is not None:
            cur["primary_owner"] = args.primary or None
        if args.fallback is not None:
            cur["fallback_owner"] = args.fallback or None
        if args.delivery is not None:
            cur["delivery_policy"] = args.delivery
        if args.min_severity is not None:
            cur["min_severity"] = args.min_severity
        if args.min_confidence is not None:
            cur["min_confidence"] = args.min_confidence
        if args.cooldown is not None:
            cur["cooldown_seconds"] = args.cooldown
        if args.max_per_phase is not None:
            cur["max_requests_per_phase"] = args.max_per_phase
        if args.max_per_project is not None:
            cur["max_requests_per_project"] = args.max_per_project
        cur["policy_id"] = cur["authority_mode"]

        try:
            new_policy = ArbiterPolicy.from_dict(cur)
            updated = bridge.update_policy(new_policy, persist=True, actor_id=args.actor)
        except Exception as exc:
            if json_mode:
                _print_json({"ok": False, "error": str(exc)})
            else:
                print(f"[ERROR] Invalid authority policy: {exc}")
            return 1

        payload = {
            "ok": True,
            "policy_path": str(bridge.policy_path) if bridge.policy_path else None,
            "policy": updated.to_dict(),
        }
        if json_mode:
            _print_json(payload)
        else:
            print(
                f"Updated review authority policy -> mode={updated.authority_mode}, "
                f"primary={updated.primary_owner or '-'}, "
                f"fallback={updated.fallback_owner or '-'}, "
                f"delivery={updated.delivery_policy}"
            )
        return 0

    print(f"[ERROR] Unknown review subcommand: {action}")
    return 1
