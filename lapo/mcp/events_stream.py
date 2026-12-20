"""
Pure ASGI Server-Sent Events (SSE) Activity Stream router for LAPO Contract 1.1.

Mounted inside `BearerTokenAuthMiddleware` alongside the MCP Streamable HTTP endpoint:
- Endpoint: `GET /events?workspace=<alias>&after_seq=<N>&phase_id=<P>`
- Supports standard `Last-Event-ID` header (takes precedence over `after_seq`).
- Cursor is workspace-scoped (`ActivityJournal.event_seq`).
- Deduplicates by `(event_id, event_seq)` and emits `event: resync_required` when
  a client cursor is invalid/ahead of journal head or overflows bounded backpressure.
- Revalidates credential/session active status on every heartbeat tick and immediately
  emits `event: revoked` and terminates the stream if the token is revoked or expired.
- Heartbeats (`: heartbeat`) are never persisted to `ActivityJournal`.
- Enforces `observe_project` permission, workspace scope, `observer_safe` visibility,
  and `read_deny_globs` redaction.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qs

from lapo.mcp.identities import McpIdentityRegistry, McpPrincipal, get_current_mcp_principal
from lapo.mcp.policies import _missing_principal_permission, evaluate_workspace_manage_access
from lapo.mcp.registry import MultiWorkspaceMcpRegistry

logger = logging.getLogger("lapo.mcp.sse")

ASGIApp = Callable[
    [dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]],
    Awaitable[None],
]

SSE_EVENT_SCHEMA_VERSION = "1.1"
_EVT_ID_SEQ_RE = re.compile(r"^evt_(\d+)_")


def _extract_header(scope: dict[str, Any], target_name: bytes) -> str:
    for raw_k, raw_v in scope.get("headers") or ():
        if raw_k.lower() == target_name:
            return raw_v.decode("latin-1", errors="ignore").strip()
    return ""


def parse_sse_cursor(last_event_id: str, query_after_seq: Optional[str]) -> Tuple[int, str]:
    """
    Resolve starting `after_seq` cursor with strict `Last-Event-ID` precedence.

    Returns `(cursor_seq, source)` where source is `"last_event_id"`, `"query"`, or `"default"`.
    """
    raw_hdr = str(last_event_id or "").strip()
    if raw_hdr:
        if raw_hdr.isdigit():
            return max(0, int(raw_hdr)), "last_event_id"
        m = _EVT_ID_SEQ_RE.match(raw_hdr)
        if m:
            return max(0, int(m.group(1))), "last_event_id"
    raw_q = str(query_after_seq or "").strip()
    if raw_q:
        try:
            return max(0, int(raw_q)), "query"
        except ValueError:
            return 0, "default"
    return 0, "default"


def format_sse_frame(
    event_name: str,
    payload: Dict[str, Any],
    *,
    event_id: Optional[str] = None,
) -> bytes:
    """Format a single standards-compliant UTF-8 SSE frame."""
    lines = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event_name}")
    lines.append(f"data: {json.dumps(payload, ensure_ascii=False, separators=(',', ':'))}")
    return ("\n".join(lines) + "\n\n").encode("utf-8")


async def _send_json_error(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status: int,
    payload: Dict[str, Any],
) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": int(status),
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _read_json_body(
    receive: Callable[[], Awaitable[dict[str, Any]]],
    *,
    max_bytes: int = 262144,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    chunks: list[bytes] = []
    total = 0
    while True:
        msg = await receive()
        if msg.get("type") != "http.request":
            break
        part = msg.get("body") or b""
        if part:
            total += len(part)
            if total > max_bytes:
                return None, f"Request body exceeds maximum size ({max_bytes} bytes)."
            chunks.append(part)
        if not msg.get("more_body", False):
            break
    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    if not raw:
        return {}, None
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return None, "Request body must be a JSON object."
        return parsed, None
    except ValueError as err:
        return None, f"Invalid JSON request body: {err}"


def _status_code_for_result(result: Dict[str, Any]) -> int:
    if result.get("ok"):
        return 200
    st = str(result.get("status") or "").lower()
    if st in ("denied", "forbidden"):
        return 403
    if st in ("not_found", "workspace_not_found"):
        return 404
    if st in (
        "already_running",
        "executor_already_running",
        "alias_conflict",
        "idempotency_key_conflict",
        "registry_conflict",
    ):
        return 409
    if st in ("invalid_request", "cannot_remove_last", "cannot_disable_last"):
        return 400
    return 200


class ActivitySseRouter:
    """Pure ASGI router intercepting `/events`, `/revisions/*`, and `/api/v1/*` and delegating all other routes."""

    def __init__(
        self,
        inner_app: ASGIApp,
        *,
        registry: MultiWorkspaceMcpRegistry,
        identity_registry: Optional[McpIdentityRegistry] = None,
        credential_vault_path: Optional[Path] = None,
        team_manager: Optional[Any] = None,
        team_host_mode: bool = False,
        tls_cert_sha256: str = "",
        session_manager: Optional[Any] = None,
        lease_manager: Optional[Any] = None,
        promotion_service: Optional[Any] = None,
        mirror_enabled: bool = False,
        events_path: str = "/events",
        poll_interval_s: float = 0.25,
        heartbeat_interval_s: float = 15.0,
        max_events_per_tick: int = 100,
    ) -> None:
        self.inner_app = inner_app
        self.registry = registry
        self.identity_registry = identity_registry
        self.credential_vault_path = Path(credential_vault_path).expanduser().resolve() if credential_vault_path else None
        self.team_manager = team_manager
        self.team_host_mode = bool(team_host_mode)
        self.tls_cert_sha256 = str(tls_cert_sha256 or "").strip().lower()
        self.session_manager = session_manager
        self.lease_manager = lease_manager
        self.promotion_service = promotion_service
        self.mirror_enabled = bool(mirror_enabled)
        self._startup_recovery_done = False
        self.events_path = "/" + str(events_path or "/events").strip().lstrip("/")
        self.poll_interval_s = max(0.05, float(poll_interval_s))
        self.heartbeat_interval_s = max(0.2, float(heartbeat_interval_s))
        self.max_events_per_tick = max(1, min(int(max_events_per_tick), 500))

    def _is_principal_still_active(self, principal: Optional[McpPrincipal]) -> bool:
        if principal is None:
            return True
        if not principal.is_active():
            return False
        if principal.actor_id == "local:owner" and principal.session_id == "local-owner-loopback":
            return True
        if self.identity_registry is not None and not principal.is_legacy_token:
            return self.identity_registry.is_session_active(principal.session_id)
        return True

    async def _handle_revision_get(
        self,
        scope: dict[str, Any],
        send: Callable[[dict[str, Any]], Awaitable[None]],
        revision_id: str,
    ) -> None:
        method = str(scope.get("method") or "GET").upper()
        if method != "GET":
            await _send_json_error(
                send,
                405,
                {"ok": False, "status": "method_not_allowed", "error": "Only GET is supported on /revisions."},
            )
            return

        principal = get_current_mcp_principal() or scope.get("lapo_mcp_principal")
        if not self._is_principal_still_active(principal):
            await _send_json_error(
                send,
                401,
                {"ok": False, "status": "unauthenticated", "error": "Authenticated session is no longer active."},
            )
            return

        raw_qs = (scope.get("query_string") or b"").decode("latin-1", errors="ignore")
        params = parse_qs(raw_qs, keep_blank_values=False)
        workspace = (params.get("workspace") or [None])[0]
        try:
            _entry, _rule, svc = self.registry.resolve(workspace, principal=principal)
        except PermissionError as err:
            await _send_json_error(send, 403, {"ok": False, "status": "forbidden", "error": str(err)})
            return
        except ValueError as err:
            await _send_json_error(send, 404, {"ok": False, "status": "workspace_not_found", "error": str(err)})
            return

        result = svc.get_workspace_revision(revision_id)
        status_code = 200
        if not result.get("ok"):
            st = str(result.get("status") or "")
            if st == "denied":
                status_code = 403
            elif st == "not_found":
                status_code = 404
            elif st == "invalid_request":
                status_code = 400
        await _send_json_error(send, status_code, result)

    def _emit_registry_change_event(
        self,
        *,
        event_type: str,
        summary: str,
        principal: Optional[McpPrincipal],
        metadata: Dict[str, Any],
        target_aliases: Sequence[Optional[str]] = (),
    ) -> None:
        """Append a non-secret registry change event to ActivityJournal(s) so SSE clients refresh."""
        actor_id = principal.actor_id if principal is not None else "admin"
        actor_role = principal.role if principal is not None else "admin"
        seen: Set[str] = set()
        candidates: list[Optional[str]] = list(target_aliases) + [None]
        for alias in candidates:
            try:
                entry, _rule, svc = self.registry.resolve(alias, principal=principal)
            except Exception:
                continue
            if entry.alias in seen:
                continue
            seen.add(entry.alias)
            try:
                cfg = svc._load_config()
                journal = svc._open_activity_journal(cfg)
                journal.append_event(
                    event_type,
                    summary,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    visibility_class="observer_safe",
                    metadata=dict(metadata),
                )
            except Exception:
                continue

    def _trigger_review_bridge_evaluation(
        self,
        svc: Any,
        *,
        phase_id: Optional[int] = None,
        run_id: Optional[str] = None,
    ) -> None:
        """Best-effort evaluation of newly submitted remote observer findings/suggestions via ReviewLiveRequestBridge."""
        try:
            from lapo.core.live_request_manager import LiveRequestManager
            from lapo.review.bridge import ReviewLiveRequestBridge

            cfg = svc._load_config()
            journal = svc._open_activity_journal(cfg)
            lrm = LiveRequestManager(cfg)
            bridge = ReviewLiveRequestBridge.from_orchestrator_dir(
                cfg.orchestrator_dir,
                live_request_manager=lrm,
                journal=journal,
            )
            target_phase = phase_id
            if target_phase is None:
                status = svc.get_status()
                sess = status.get("session") if isinstance(status, dict) else {}
                if isinstance(sess, dict) and sess.get("active_phase_id") is not None:
                    target_phase = int(sess["active_phase_id"])
            if target_phase is not None:
                bridge.evaluate_and_enqueue(phase_id=int(target_phase), run_id=run_id or journal.run_id)
        except Exception:
            pass

    def _get_team_manager(self) -> Any:
        if self.team_manager is not None:
            return self.team_manager
        from lapo.team.registry import TeamHubManager

        self.team_manager = TeamHubManager(credential_vault_path=self.credential_vault_path)
        return self.team_manager

    def _get_team_c2_services(self, *, workspace_alias: Optional[str] = None, principal: Optional[McpPrincipal] = None) -> Tuple[Any, Any, Any, Any]:
        """Lazily initialize Phase C2 SessionManager, LeaseManager, PromotionService, and PullMirrorService."""
        tm = self._get_team_manager()
        base_dir = Path(tm.team_dir)
        if self.session_manager is None:
            from lapo.team.sessions import SessionManager

            self.session_manager = SessionManager(base_dir / "sessions")
        if self.lease_manager is None:
            from lapo.team.leases import CollaborationLeaseManager

            self.lease_manager = CollaborationLeaseManager(base_dir / "leases")
        if self.promotion_service is None:
            from lapo.team.promotion import PromotionService

            journal = None
            try:
                _entry, _rule, svc = self.registry.resolve(workspace_alias, principal=principal)
                journal = svc._open_activity_journal(svc._load_config())
            except Exception:
                journal = None
            self.promotion_service = PromotionService(
                base_dir / "promotions",
                session_manager=self.session_manager,
                lease_manager=self.lease_manager,
                activity_journal=journal,
            )
            if not self._startup_recovery_done:
                self._startup_recovery_done = True
                try:
                    self.promotion_service.recover_incomplete_promotions()
                except Exception:
                    pass
        from lapo.team.mirror import MirrorConfig, PullMirrorService

        mirror_svc = PullMirrorService(MirrorConfig(enabled=bool(self.mirror_enabled)))
        return self.session_manager, self.lease_manager, self.promotion_service, mirror_svc

    async def _handle_team_api(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
        subpath: str,
        principal: Optional[McpPrincipal],
    ) -> None:
        method = str(scope.get("method") or "GET").upper()
        client = scope.get("client")
        client_ip = str(client[0]) if isinstance(client, (tuple, list)) and client else ""

        # Public single-use pairing endpoint (ONLY active when Team Host mode is enabled)
        if subpath == "/team/pair":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            if not self.team_host_mode:
                await _send_json_error(
                    send,
                    403,
                    {"ok": False, "status": "team_host_disabled", "error": "TeamHub Host mode is not enabled on this server."},
                )
                return
            body, err = await _read_json_body(receive)
            if err or body is None:
                await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": err})
                return
            tm = self._get_team_manager()
            res = tm.redeem_invite(
                invite_id=str(body.get("invite_id") or ""),
                pairing_token=str(body.get("pairing_token") or ""),
                device_name=str(body.get("device_name") or "Remote LAPO Client"),
                display_name=str(body.get("display_name") or ""),
                client_ip=client_ip,
                cert_fingerprint=self.tls_cert_sha256,
            )
            if res.get("ok") and self.identity_registry is not None:
                try:
                    self.identity_registry.reload_from_credential_store(force=True)
                except Exception:
                    pass
            status = 200 if res.get("ok") else (400 if res.get("status") == "invalid_request" else 403)
            await _send_json_error(send, status, res)
            return

        # All other `/api/v1/team/*` routes require an active authenticated principal
        if principal is None or not self._is_principal_still_active(principal):
            await _send_json_error(
                send,
                401,
                {"ok": False, "status": "unauthenticated", "error": "Authenticated session required."},
            )
            return

        tm = self._get_team_manager()

        if subpath == "/team/status":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            missing = _missing_principal_permission(principal, "lapo_get_status")
            if missing is not None:
                await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": f"Missing '{missing}'."})
                return
            snap = tm.get_snapshot(cert_sha256=self.tls_cert_sha256, host_mode=self.team_host_mode)
            await _send_json_error(
                send,
                200,
                {
                    "ok": True,
                    "phase": snap["phase"],
                    "team_host_mode": snap["team_host_mode"],
                    "cert_sha256": snap["cert_sha256"],
                    "counts": snap["counts"],
                },
            )
            return

        if subpath == "/team/presence":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            missing = _missing_principal_permission(principal, "lapo_get_status")
            if missing is not None:
                await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": f"Missing '{missing}'."})
                return
            await _send_json_error(send, 200, {"ok": True, "devices": tm.list_presence()})
            return

        if subpath == "/team/heartbeat":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            body, err = await _read_json_body(receive)
            if err or body is None:
                body = {}
            res = tm.record_heartbeat(
                actor_id=principal.actor_id,
                device_id=str(body.get("device_id") or ""),
                workspace_alias=str(body.get("workspace") or ""),
                active_phase_id=int(body["active_phase_id"]) if body.get("active_phase_id") is not None else None,
                status_note=str(body.get("status_note") or ""),
                client_ip=client_ip,
            )
            await _send_json_error(send, 200 if res.get("ok") else 403, res)
            return

        raw_qs = (scope.get("query_string") or b"").decode("latin-1", errors="ignore")
        params = parse_qs(raw_qs, keep_blank_values=False)
        q_ws = (params.get("workspace") or [None])[0]
        is_admin_actor = principal.role == "admin"

        # Phase C2: Isolated Session Workspaces (`/api/v1/team/sessions*`)
        if subpath == "/team/sessions":
            sm, _lm, _ps, _ms = self._get_team_c2_services(workspace_alias=q_ws, principal=principal)
            if method == "GET":
                sessions = sm.list_sessions(workspace_alias=q_ws)
                if not is_admin_actor:
                    sessions = [s for s in sessions if s.get("owner_actor_id") == principal.actor_id]
                await _send_json_error(send, 200, {"ok": True, "sessions": sessions})
                return
            if method == "POST":
                body, err = await _read_json_body(receive)
                if err or body is None:
                    await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": err})
                    return
                action = str(body.get("action") or "create").strip().lower()
                if action == "cleanup":
                    sid = str(body.get("session_id") or "").strip()
                    rec = sm.get_session(sid)
                    if rec is None:
                        await _send_json_error(send, 404, {"ok": False, "status": "not_found", "error": "Session not found."})
                        return
                    if not is_admin_actor and rec.owner_actor_id != principal.actor_id:
                        await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": "Session belongs to another actor."})
                        return
                    res = sm.cleanup_session(sid, force=bool(body.get("force", False) and is_admin_actor))
                    await _send_json_error(send, 200 if res.get("ok") else 409, res)
                    return

                # Create isolated session (observers cannot create writable sessions)
                if principal.is_observer() or not (is_admin_actor or principal.has_permission("write_workspace")):
                    await _send_json_error(
                        send,
                        403,
                        {"ok": False, "status": "denied", "error": "Write-capable role required to create isolated edit sessions."},
                    )
                    return
                ws_alias = str(body.get("workspace") or q_ws or "").strip() or None
                try:
                    entry, rule, _svc = self.registry.resolve(ws_alias, principal=principal)
                except Exception as exc:
                    await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": str(exc)})
                    return
                res = sm.create_session(
                    workspace_alias=entry.alias,
                    canonical_dir=entry.workspace_dir,
                    owner_actor_id=principal.actor_id,
                    device_id=str(body.get("device_id") or ""),
                    read_allow_globs=list(body.get("read_allow_globs") or []),
                    write_allow_globs=list(rule.write_allow_globs or ()),
                    write_deny_globs=list(rule.write_deny_globs or ()),
                    allow_dirty_snapshot=bool(body.get("allow_dirty_snapshot", False)),
                )
                await _send_json_error(send, 200 if res.get("ok") else 409, res)
                return
            await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET or POST."})
            return

        if subpath == "/team/sessions/file":
            sm, _lm, _ps, _ms = self._get_team_c2_services(workspace_alias=q_ws, principal=principal)
            if method == "GET":
                sid = (params.get("session_id") or [""])[0]
                rel_p = (params.get("path") or [""])[0]
                rec = sm.get_session(sid)
                if rec is None:
                    await _send_json_error(send, 404, {"ok": False, "status": "session_not_found", "error": "Session not found."})
                    return
                if not is_admin_actor and rec.owner_actor_id != principal.actor_id:
                    await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": "Session belongs to another actor."})
                    return
                res = sm.read_session_file(sid, rel_p)
                await _send_json_error(send, 200 if res.get("ok") else 403, res)
                return
            if method == "POST":
                if principal.is_observer() or not (is_admin_actor or principal.has_permission("write_workspace")):
                    await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": "Observer role cannot mutate sessions."})
                    return
                body, err = await _read_json_body(receive)
                if err or body is None:
                    await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": err})
                    return
                sid = str(body.get("session_id") or "").strip()
                rel_p = str(body.get("path") or "").strip()
                action = str(body.get("action") or "write").strip().lower()
                if action == "delete":
                    res = sm.delete_session_file(sid, rel_p, actor_id=principal.actor_id)
                else:
                    res = sm.write_session_file(sid, rel_p, str(body.get("content") or ""), actor_id=principal.actor_id)
                status = 200 if res.get("ok") else (409 if res.get("status") == "session_frozen" else 403)
                await _send_json_error(send, status, res)
                return
            await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET or POST."})
            return

        if subpath == "/team/sessions/changeset":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            sm, _lm, _ps, _ms = self._get_team_c2_services(workspace_alias=q_ws, principal=principal)
            sid = (params.get("session_id") or [""])[0]
            rec = sm.get_session(sid)
            if rec is None:
                await _send_json_error(send, 404, {"ok": False, "status": "session_not_found", "error": "Session not found."})
                return
            if not is_admin_actor and rec.owner_actor_id != principal.actor_id:
                await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": "Session belongs to another actor."})
                return
            await _send_json_error(send, 200, sm.compute_changeset(sid))
            return

        if subpath == "/team/leases":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            _sm, lm, _ps, _ms = self._get_team_c2_services(workspace_alias=q_ws, principal=principal)
            await _send_json_error(send, 200, {"ok": True, "leases": lm.list_leases()})
            return

        if subpath == "/team/promotions":
            sm, _lm, ps, _ms = self._get_team_c2_services(workspace_alias=q_ws, principal=principal)
            if method == "GET":
                items = ps.list_promotions()
                if not is_admin_actor:
                    items = [p for p in items if p.get("submitter_actor_id") == principal.actor_id]
                await _send_json_error(send, 200, {"ok": True, "promotions": items})
                return
            if method == "POST":
                body, err = await _read_json_body(receive)
                if err or body is None:
                    await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": err})
                    return
                action = str(body.get("action") or "submit").strip().lower()
                if action == "submit":
                    if principal.is_observer() or not (is_admin_actor or principal.has_permission("write_workspace")):
                        await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": "Observer role cannot submit promotions."})
                        return
                    sid = str(body.get("session_id") or "").strip()
                    rec = sm.get_session(sid)
                    if rec is None:
                        await _send_json_error(send, 404, {"ok": False, "status": "session_not_found", "error": "Session not found."})
                        return
                    if not is_admin_actor and rec.owner_actor_id != principal.actor_id:
                        await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": "Cannot submit another actor's session."})
                        return
                    res = ps.submit_for_promotion(
                        sid,
                        submitter_actor_id=principal.actor_id,
                        device_id=str(body.get("device_id") or ""),
                        require_independent_approval=bool(body.get("require_independent_approval", True)),
                    )
                    await _send_json_error(send, 200 if res.get("ok") else 409, res)
                    return

                # Approve / Execute / Recover require review/admin authority
                if not (is_admin_actor or principal.has_permission("manage_review_decisions")):
                    await _send_json_error(
                        send,
                        403,
                        {"ok": False, "status": "denied", "error": "Admin or manage_review_decisions permission required."},
                    )
                    return
                if action == "approve":
                    res = ps.approve_promotion(
                        str(body.get("promotion_id") or ""),
                        approver_actor_id=principal.actor_id,
                        expected_change_set_sha256=str(body.get("expected_change_set_sha256") or ""),
                        owner_override=bool(body.get("owner_override", False) and is_admin_actor),
                        reason=str(body.get("reason") or ""),
                    )
                    await _send_json_error(send, 200 if res.get("ok") else 409, res)
                    return
                if action == "execute":
                    res = ps.execute_promotion(
                        str(body.get("promotion_id") or ""),
                        fencing_token=int(body.get("fencing_token") or 0),
                        idempotency_key=str(body.get("idempotency_key") or ""),
                    )
                    await _send_json_error(send, 200 if res.get("ok") else 409, res)
                    return
                if action == "recover":
                    res = ps.recover_incomplete_promotions()
                    await _send_json_error(send, 200, res)
                    return
                await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": f"Unknown promotion action '{action}'."})
                return
            await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET or POST."})
            return

        if subpath in ("/team/mirror/manifest", "/team/mirror/blob"):
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            if not (is_admin_actor or principal.has_permission("read_source")):
                await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": "Missing 'read_source' permission."})
                return
            _sm, _lm, _ps, ms = self._get_team_c2_services(workspace_alias=q_ws, principal=principal)
            try:
                entry, _rule, _svc = self.registry.resolve(q_ws, principal=principal)
            except Exception as exc:
                await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": str(exc)})
                return
            if subpath == "/team/mirror/manifest":
                res = ms.build_manifest(entry.workspace_dir, workspace_alias=entry.alias)
            else:
                rel_p = (params.get("path") or [""])[0]
                res = ms.read_blob(entry.workspace_dir, rel_p)
            await _send_json_error(send, 200 if res.get("ok") else 403, res)
            return

        # Admin-only TeamHub management endpoints (`members`, `invites`, `revoke`)
        allowed_admin, deny_reason = evaluate_workspace_manage_access(principal, action="add")
        if not allowed_admin:
            await _send_json_error(send, 403, {"ok": False, "status": "denied", "error": deny_reason})
            return

        if subpath == "/team/members":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            snap = tm.get_snapshot(cert_sha256=self.tls_cert_sha256, host_mode=self.team_host_mode)
            await _send_json_error(send, 200, snap)
            return

        if subpath == "/team/invites":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            body, err = await _read_json_body(receive)
            if err or body is None:
                await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": err})
                return
            action = str(body.get("action") or "create").strip().lower()
            if action == "revoke":
                res = tm.revoke_invite(
                    str(body.get("invite_id") or ""),
                    actor_id=principal.actor_id,
                    reason=str(body.get("reason") or ""),
                )
                await _send_json_error(send, 200 if res.get("ok") else 404, res)
                return
            try:
                res = tm.create_invite(
                    host=str(body.get("host") or "127.0.0.1"),
                    port=int(body.get("port") or 8765),
                    cert_sha256=str(body.get("cert_sha256") or self.tls_cert_sha256),
                    scheme=str(body.get("scheme") or "https"),
                    mcp_path=str(body.get("mcp_path") or "/mcp"),
                    display_name_hint=str(body.get("display_name_hint") or ""),
                    role=str(body.get("role") or "observer"),
                    allowed_workspaces=list(body.get("allowed_workspaces") or []),
                    llm_egress_policy=body.get("llm_egress_policy"),
                    ttl_seconds=int(body["ttl_seconds"]) if body.get("ttl_seconds") is not None else None,
                    created_by=principal.actor_id,
                )
            except Exception as exc:
                await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": str(exc)})
                return
            await _send_json_error(send, 200, res)
            return

        if subpath == "/team/revoke":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            body, err = await _read_json_body(receive)
            if err or body is None:
                await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": err})
                return
            target_type = str(body.get("target_type") or "device").strip().lower()
            target_id = str(body.get("target_id") or "").strip()
            reason = str(body.get("reason") or "revoked_by_owner")
            if target_type == "member":
                res = tm.revoke_member(target_id, actor_id=principal.actor_id, reason=reason)
            else:
                res = tm.revoke_device(target_id, actor_id=principal.actor_id, reason=reason)
            if res.get("ok") and self.identity_registry is not None:
                try:
                    self.identity_registry.reload_from_credential_store(force=True)
                except Exception:
                    pass
            await _send_json_error(send, 200 if res.get("ok") else 404, res)
            return

        await _send_json_error(send, 404, {"ok": False, "status": "not_found", "error": f"Unknown TeamHub endpoint '{subpath}'."})

    async def _handle_ide_api(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
        subpath: str,
    ) -> None:
        method = str(scope.get("method") or "GET").upper()
        principal = get_current_mcp_principal() or scope.get("lapo_mcp_principal")

        # 0. TeamHub Phase C1 routes (`/api/v1/team/*`)
        if subpath.startswith("/team/"):
            await self._handle_team_api(scope, receive, send, subpath, principal)
            return

        if not self._is_principal_still_active(principal):
            await _send_json_error(
                send,
                401,
                {"ok": False, "status": "unauthenticated", "error": "Authenticated session is no longer active."},
            )
            return

        raw_qs = (scope.get("query_string") or b"").decode("latin-1", errors="ignore")
        params = parse_qs(raw_qs, keep_blank_values=False)
        workspace = (params.get("workspace") or [None])[0]
        vault_path = self.credential_vault_path

        # 1. Multi-Workspace inventory & live registration (/api/v1/workspaces)
        if subpath == "/workspaces":
            if method == "GET":
                result = self.registry.list_workspaces(principal=principal)
                await _send_json_error(send, 200, result)
                return
            if method == "POST":
                body, err = await _read_json_body(receive)
                if err or body is None:
                    await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": err})
                    return
                action = str(body.get("action") or "add").strip().lower()
                target_alias = str(body.get("alias") or "").strip() or None
                allowed, deny_reason = evaluate_workspace_manage_access(
                    principal,
                    action=action,
                    target_alias=target_alias,
                )
                if not allowed:
                    await _send_json_error(
                        send,
                        403,
                        {
                            "ok": False,
                            "status": "denied",
                            "error": deny_reason,
                        },
                    )
                    return

                expected_rev = body.get("expected_revision")
                if action in ("add", "register"):
                    result = self.registry.add_or_update_workspace(
                        body.get("workspace_dir") or "",
                        alias=body.get("alias"),
                        rule_name=str(body.get("rule_name") or "workspace_full_access"),
                        enabled=bool(body.get("enabled", True)),
                        set_default=bool(body.get("set_default", False)),
                        description=str(body.get("description") or ""),
                        state_dir=body.get("state_dir"),
                        expected_revision=expected_rev,
                    )
                    if result.get("ok"):
                        ws_obj = result.get("workspace") or {}
                        new_alias = str(ws_obj.get("alias") or "")
                        self._emit_registry_change_event(
                            event_type="workspace.added" if result.get("status") == "registered" else "workspace.updated",
                            summary=f"Workspace '{new_alias}' registered (rule={ws_obj.get('rule_name')}).",
                            principal=principal,
                            metadata={
                                "alias": new_alias,
                                "rule_name": ws_obj.get("rule_name"),
                                "enabled": ws_obj.get("enabled", True),
                                "default_workspace": result.get("default_workspace"),
                                "registry_revision": result.get("registry_revision"),
                            },
                            target_aliases=(new_alias, workspace),
                        )
                elif action == "update":
                    result = self.registry.update_workspace_by_alias(
                        str(body.get("alias") or ""),
                        rule_name=body.get("rule_name"),
                        enabled=body.get("enabled") if "enabled" in body else None,
                        set_default=body.get("set_default") if "set_default" in body else None,
                        description=body.get("description") if "description" in body else None,
                        expected_revision=expected_rev,
                    )
                    if result.get("ok"):
                        ws_obj = result.get("workspace") or {}
                        upd_alias = str(ws_obj.get("alias") or target_alias or "")
                        ev_name = "workspace.default_changed" if result.get("default_changed") else "workspace.updated"
                        self._emit_registry_change_event(
                            event_type=ev_name,
                            summary=f"Workspace '{upd_alias}' updated (rule={ws_obj.get('rule_name')}, enabled={ws_obj.get('enabled')}).",
                            principal=principal,
                            metadata={
                                "alias": upd_alias,
                                "rule_name": ws_obj.get("rule_name"),
                                "enabled": ws_obj.get("enabled", True),
                                "default_workspace": result.get("default_workspace"),
                                "registry_revision": result.get("registry_revision"),
                            },
                            target_aliases=(upd_alias, workspace),
                        )
                elif action == "remove":
                    result = self.registry.remove_workspace(
                        str(body.get("alias") or ""),
                        expected_revision=expected_rev,
                    )
                    if result.get("ok"):
                        rem_alias = str(result.get("removed_alias") or target_alias or "")
                        self._emit_registry_change_event(
                            event_type="workspace.removed",
                            summary=f"Workspace '{rem_alias}' removed from MCP registry.",
                            principal=principal,
                            metadata={
                                "alias": rem_alias,
                                "default_workspace": result.get("default_workspace"),
                                "registry_revision": result.get("registry_revision"),
                            },
                            target_aliases=(result.get("default_workspace"), workspace),
                        )
                else:
                    result = {
                        "ok": False,
                        "status": "invalid_request",
                        "error": f"Unsupported workspace action '{action}'. Use add, update, or remove.",
                    }
                await _send_json_error(send, _status_code_for_result(result), result)
                return
            await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET or POST."})
            return

        # Resolve target workspace service for all workspace-scoped IDE API routes
        body: Dict[str, Any] = {}
        if method == "POST":
            parsed_body, err = await _read_json_body(receive)
            if err or parsed_body is None:
                await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": err})
                return
            body = parsed_body
            if not workspace and isinstance(body.get("workspace"), str) and body["workspace"].strip():
                workspace = body["workspace"].strip()

        try:
            _entry, _rule, svc = self.registry.resolve(workspace, principal=principal)
        except PermissionError as err:
            await _send_json_error(send, 403, {"ok": False, "status": "forbidden", "error": str(err)})
            return
        except ValueError as err:
            await _send_json_error(send, 404, {"ok": False, "status": "workspace_not_found", "error": str(err)})
            return

        if subpath == "/settings":
            if method == "GET":
                result = svc.get_runtime_settings(credential_vault_path=vault_path)
            elif method == "POST":
                updates = body.get("settings") if isinstance(body.get("settings"), dict) else body
                result = svc.update_runtime_settings(updates, credential_vault_path=vault_path)
            else:
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET or POST."})
                return
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/review-policy":
            if method == "GET":
                result = svc.get_review_policy(credential_vault_path=vault_path)
            elif method == "POST":
                updates = body.get("policy") if isinstance(body.get("policy"), dict) else body
                result = svc.update_review_policy(updates, credential_vault_path=vault_path)
            else:
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET or POST."})
                return
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/review-policy/discover-models":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            raw_use_proxy = body.get("use_proxy")
            use_proxy_val = raw_use_proxy if isinstance(raw_use_proxy, bool) else None
            result = await asyncio.to_thread(
                svc.discover_observer_models,
                provider_type=str(body.get("provider_type") or "openai_compatible"),
                base_url=str(body.get("base_url") or ""),
                credential_key_id=str(body.get("credential_key_id") or ""),
                api_key=body.get("api_key"),
                save_key=bool(body.get("save_key", True)),
                use_proxy=use_proxy_val,
                credential_vault_path=vault_path,
            )
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/review/action":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            result = svc.review_action(
                action=str(body.get("action") or ""),
                target_id=str(body.get("target_id") or ""),
                reason=str(body.get("reason") or ""),
                expected_digest=body.get("expected_digest"),
                approved=bool(body.get("approved", True)),
                idempotency_key=body.get("idempotency_key"),
            )
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/review/board":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            fid = (params.get("finding_id") or [None])[0]
            result = svc.get_review_board(finding_id=fid)
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/review/activity":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            try:
                after_seq = int((params.get("after_seq") or ["0"])[0])
            except ValueError:
                after_seq = 0
            try:
                limit = int((params.get("limit") or ["100"])[0])
            except ValueError:
                limit = 100
            raw_pid = (params.get("phase_id") or [None])[0]
            phase_filter = None
            if raw_pid is not None and str(raw_pid).strip():
                try:
                    phase_filter = int(raw_pid)
                except ValueError:
                    await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": "phase_id must be an integer."})
                    return
            result = svc.get_activity(after_seq=after_seq, limit=limit, phase_id=phase_filter)
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/review/phase-plan":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            access_chk = svc.authorize_review_resource()
            if not access_chk.get("ok"):
                await _send_json_error(send, _status_code_for_result(access_chk), access_chk)
                return
            result = svc.get_phase_plan(include_prompts=True, include_verification_history=False)
            if isinstance(result, dict):
                result.pop("workspace_dir", None)
                result.setdefault("ok", True)
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/review/file-revision":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            rev_id = str((params.get("revision_id") or params.get("file_revision_id") or [""])[0]).strip()
            s_raw = (params.get("start_line") or [None])[0]
            e_raw = (params.get("end_line") or [None])[0]
            try:
                s_line = int(s_raw) if s_raw is not None and str(s_raw).strip() else None
                e_line = int(e_raw) if e_raw is not None and str(e_raw).strip() else None
            except ValueError:
                await _send_json_error(send, 400, {"ok": False, "status": "invalid_request", "error": "Invalid line range."})
                return
            result = svc.get_file_revision(rev_id, start_line=s_line, end_line=e_line)
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/review/findings":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            result = svc.submit_review_finding(
                finding=body.get("finding") if isinstance(body.get("finding"), dict) else None,
                no_findings=bool(body.get("no_findings", False)),
                review_complete=bool(body.get("review_complete", False)),
                idempotency_key=str(body.get("idempotency_key") or ""),
            )
            if result.get("ok"):
                rec = result.get("record") if isinstance(result.get("record"), dict) else {}
                self._trigger_review_bridge_evaluation(
                    svc,
                    phase_id=rec.get("phase_id") if rec.get("phase_id") is not None else result.get("phase_id"),
                    run_id=rec.get("run_id") or result.get("run_id"),
                )
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/review/messages":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            result = svc.post_review_message(
                message=str(body.get("message") or ""),
                idempotency_key=str(body.get("idempotency_key") or ""),
                finding_id=str(body["finding_id"]).strip() if body.get("finding_id") else None,
                scope=str(body.get("scope") or "private"),
            )
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/review/suggestions":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            result = svc.suggest_live_request(
                finding_id=str(body.get("finding_id") or ""),
                rationale=str(body.get("rationale") or ""),
                requested_action=str(body.get("requested_action") or ""),
                idempotency_key=str(body.get("idempotency_key") or ""),
            )
            if result.get("ok"):
                rec = result.get("record") if isinstance(result.get("record"), dict) else {}
                self._trigger_review_bridge_evaluation(
                    svc,
                    phase_id=rec.get("phase_id") if rec.get("phase_id") is not None else result.get("phase_id"),
                    run_id=rec.get("run_id") or result.get("run_id"),
                )
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/models/discover":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            result = await asyncio.to_thread(
                svc.discover_models,
                api_base_url=body.get("api_base_url"),
                api_key=body.get("api_key"),
                credential_vault_path=vault_path,
            )
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/prompt/run":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            result = svc.run_prompt(
                prompt=str(body.get("prompt") or ""),
                mode=str(body.get("mode") or "task"),
                model_name=body.get("model_name"),
                api_base_url=body.get("api_base_url"),
                verification_commands=body.get("verification_commands") if isinstance(body.get("verification_commands"), list) else None,
                resume=bool(body.get("resume", False)),
                idempotency_key=body.get("idempotency_key"),
                credential_vault_path=vault_path,
            )
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/prompt/status":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            result = svc.get_prompt_status()
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/execution/control":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            result = svc.execution_control(
                command=str(body.get("command") or "status"),
                reason=str(body.get("reason") or ""),
                idempotency_key=body.get("idempotency_key"),
            )
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/live-request":
            if method != "POST":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use POST."})
                return
            result = svc.submit_live_request(
                prompt=str(body.get("prompt") or ""),
                phase=str(body.get("phase") or "active"),
                idempotency_key=body.get("idempotency_key"),
            )
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        if subpath == "/activity":
            if method != "GET":
                await _send_json_error(send, 405, {"ok": False, "status": "method_not_allowed", "error": "Use GET."})
                return
            try:
                after_seq = int((params.get("after_seq") or ["0"])[0])
            except ValueError:
                after_seq = 0
            try:
                limit = int((params.get("limit") or ["50"])[0])
            except ValueError:
                limit = 50
            result = svc.get_workspace_activity(after_seq=after_seq, limit=limit)
            await _send_json_error(send, _status_code_for_result(result), result)
            return

        await _send_json_error(send, 404, {"ok": False, "status": "not_found", "error": f"Unknown IDE API endpoint '{subpath}'."})

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        req_path = str(scope.get("path") or "")
        if scope.get("type") == "http" and req_path.startswith("/api/v1/"):
            subpath = req_path[len("/api/v1") :].rstrip("/") or "/"
            await self._handle_ide_api(scope, receive, send, subpath)
            return
        if scope.get("type") == "http" and req_path.startswith("/revisions/"):
            rev_id = req_path[len("/revisions/") :].strip().strip("/")
            await self._handle_revision_get(scope, send, rev_id)
            return
        if scope.get("type") != "http" or req_path != self.events_path:
            await self.inner_app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        if method != "GET":
            await _send_json_error(
                send,
                405,
                {"ok": False, "status": "method_not_allowed", "error": "Only GET is supported on /events."},
            )
            return

        principal = get_current_mcp_principal() or scope.get("lapo_mcp_principal")
        if not self._is_principal_still_active(principal):
            await _send_json_error(
                send,
                401,
                {"ok": False, "status": "unauthenticated", "error": "Authenticated session is no longer active."},
            )
            return

        missing_perm = _missing_principal_permission(principal, "lapo_get_workspace_activity")
        if missing_perm is not None:
            await _send_json_error(
                send,
                403,
                {
                    "ok": False,
                    "status": "forbidden",
                    "error": f"Identity lacks required permission '{missing_perm}' for SSE activity stream.",
                },
            )
            return

        raw_qs = (scope.get("query_string") or b"").decode("latin-1", errors="ignore")
        params = parse_qs(raw_qs, keep_blank_values=False)
        workspace = (params.get("workspace") or [None])[0]
        raw_after_seq = (params.get("after_seq") or [None])[0]
        raw_phase = (params.get("phase_id") or [None])[0]
        once_mode = str((params.get("once") or ["0"])[0]).strip().lower() in ("1", "true", "yes")
        raw_max_ticks = (params.get("max_ticks") or [None])[0]
        max_ticks: Optional[int] = None
        if raw_max_ticks is not None:
            try:
                max_ticks = max(1, min(int(raw_max_ticks), 1000))
            except ValueError:
                max_ticks = None

        phase_id: Optional[int] = None
        if raw_phase is not None and str(raw_phase).strip():
            try:
                phase_id = int(raw_phase)
            except ValueError:
                await _send_json_error(
                    send,
                    400,
                    {"ok": False, "status": "invalid_request", "error": "phase_id must be an integer."},
                )
                return

        try:
            entry, _rule, svc = self.registry.resolve(workspace, principal=principal)
        except PermissionError as err:
            await _send_json_error(send, 403, {"ok": False, "status": "forbidden", "error": str(err)})
            return
        except ValueError as err:
            await _send_json_error(send, 404, {"ok": False, "status": "workspace_not_found", "error": str(err)})
            return

        last_event_id_hdr = _extract_header(scope, b"last-event-id")
        cursor, cursor_src = parse_sse_cursor(last_event_id_hdr, raw_after_seq)
        if cursor_src == "last_event_id" and raw_after_seq is not None and str(raw_after_seq).strip() != str(cursor):
            logger.info(
                "SSE /events Last-Event-ID (%s) took precedence over after_seq (%s) on workspace=%s",
                cursor,
                raw_after_seq,
                entry.alias,
            )

        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"text/event-stream; charset=utf-8"),
                    (b"cache-control", b"no-cache, no-store"),
                    (b"connection", b"keep-alive"),
                    (b"x-accel-buffering", b"no"),
                ],
            }
        )

        # Track client disconnects concurrently without blocking polling
        disconnected = False

        async def _watch_disconnect() -> None:
            nonlocal disconnected
            try:
                while not disconnected:
                    msg = await receive()
                    if msg.get("type") == "http.disconnect":
                        disconnected = True
                        break
            except Exception:
                disconnected = True

        watch_task = asyncio.create_task(_watch_disconnect())
        seen_keys: Set[Tuple[str, int]] = set()
        ticks = 0
        elapsed_since_heartbeat = 0.0
        last_registry_rev = self.registry.registry_revision

        try:
            # Initial hello frame announcing schema version, effective cursor & registry revision
            hello_chunk = format_sse_frame(
                "connected",
                {
                    "schema_version": SSE_EVENT_SCHEMA_VERSION,
                    "workspace": entry.alias,
                    "cursor": cursor,
                    "cursor_source": cursor_src,
                    "registry_revision": last_registry_rev,
                },
            )
            await send({"type": "http.response.body", "body": hello_chunk, "more_body": True})

            while not disconnected:
                ticks += 1
                if not self._is_principal_still_active(principal):
                    revoked_chunk = format_sse_frame(
                        "revoked",
                        {
                            "schema_version": SSE_EVENT_SCHEMA_VERSION,
                            "workspace": entry.alias,
                            "reason": "credential_revoked_or_expired",
                        },
                    )
                    await send({"type": "http.response.body", "body": revoked_chunk, "more_body": False})
                    return

                # Push real-time `registry_changed` frame whenever mcp_registry.json changes
                # (whether edited by Desktop GUI, another VS Code window, CLI, or API).
                self.registry.reload_if_changed()
                cur_registry_rev = self.registry.registry_revision
                if cur_registry_rev != last_registry_rev:
                    last_registry_rev = cur_registry_rev
                    listed = self.registry.list_workspaces(principal=principal)
                    reg_frame = format_sse_frame(
                        "registry_changed",
                        {
                            "schema_version": SSE_EVENT_SCHEMA_VERSION,
                            "workspace": entry.alias,
                            "registry_revision": cur_registry_rev,
                            "default_workspace": listed.get("default_workspace"),
                            "workspaces": listed.get("workspaces") or [],
                        },
                    )
                    await send({"type": "http.response.body", "body": reg_frame, "more_body": True})
                    try:
                        entry, _rule, svc = self.registry.resolve(entry.alias, principal=principal)
                    except Exception:
                        pass

                page = svc.get_workspace_activity(
                    after_seq=cursor,
                    limit=self.max_events_per_tick,
                    phase_id=phase_id,
                )
                if not page.get("ok"):
                    err_chunk = format_sse_frame(
                        "error",
                        {
                            "schema_version": SSE_EVENT_SCHEMA_VERSION,
                            "workspace": entry.alias,
                            "status": page.get("status") or "error",
                            "error": page.get("error") or "Activity stream access denied.",
                        },
                    )
                    await send({"type": "http.response.body", "body": err_chunk, "more_body": False})
                    return

                latest_seq = int(page.get("latest_seq") or 0)
                if cursor > latest_seq and latest_seq >= 0:
                    resync_chunk = format_sse_frame(
                        "resync_required",
                        {
                            "schema_version": SSE_EVENT_SCHEMA_VERSION,
                            "workspace": entry.alias,
                            "reason": "cursor_ahead_of_journal_head",
                            "requested_cursor": cursor,
                            "latest_seq": latest_seq,
                        },
                    )
                    await send({"type": "http.response.body", "body": resync_chunk, "more_body": False})
                    return

                events = list(page.get("events") or [])
                for ev in events:
                    seq = int(ev.get("event_seq") or 0)
                    ev_id = str(ev.get("event_id") or f"seq-{seq}")
                    dedupe = (ev_id, seq)
                    if dedupe in seen_keys:
                        continue
                    seen_keys.add(dedupe)
                    if len(seen_keys) > 4096:
                        seen_keys.clear()
                    payload = {
                        "schema_version": SSE_EVENT_SCHEMA_VERSION,
                        "workspace": entry.alias,
                        "event": ev,
                    }
                    frame = format_sse_frame("activity", payload, event_id=str(seq))
                    await send({"type": "http.response.body", "body": frame, "more_body": True})
                    if seq > cursor:
                        cursor = seq

                next_cur = int(page.get("next_cursor") or cursor)
                if next_cur > cursor:
                    cursor = next_cur

                # Backpressure guard: if a huge backlog remains beyond single-tick cap in once/stream,
                # continue draining or advise resync if caller explicitly capped ticks.
                if once_mode and not page.get("has_more"):
                    await send({"type": "http.response.body", "body": b": heartbeat\n\n", "more_body": False})
                    return

                if max_ticks is not None and ticks >= max_ticks:
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
                    return

                if elapsed_since_heartbeat >= self.heartbeat_interval_s:
                    await send({"type": "http.response.body", "body": b": heartbeat\n\n", "more_body": True})
                    elapsed_since_heartbeat = 0.0

                await asyncio.sleep(self.poll_interval_s)
                elapsed_since_heartbeat += self.poll_interval_s

            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            disconnected = True
            if not watch_task.done():
                watch_task.cancel()
                try:
                    await watch_task
                except BaseException:
                    pass
