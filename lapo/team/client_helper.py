"""
Remote TeamHub AI Helper Loop (`TeamClientHelper`) for LAPO v1.6.0+.

Allows any paired team member running their own local/LAN AI model (Strata, LM Studio,
Ollama, vLLM, or OpenAI-compatible endpoint) inside LAPO Desktop to click
"Start Assisting Host" and actively collaborate on a running TeamHub Host project:

1. Loads paired host credentials (`host`, `port`, `cert_sha256`, `device_id`, `actor_id`,
   `llm_egress_policy`, and encrypted `device_token`) from LAPO's `CredentialStore`.
2. Strictly enforces the Host's `llm_egress_policy` (`local_only`, `lan_private`, `any`)
   on the helper's configured AI inference endpoint BEFORE transmitting any source code.
3. Connects over pinned TLS 1.3 (`PinnedTlsHttpClient`) — never sends tokens to an
   unverified or mismatched certificate.
4. Sends live presence heartbeats (`POST /api/v1/team/heartbeat`), watches committed
   Host file revisions (`GET /api/v1/review/activity`), fetches bounded snapshots
   (`GET /api/v1/review/file-revision`), reviews them with the member's own AI model,
   and submits evidence-bound findings (`POST /api/v1/review/findings`) + Live Request
   suggestions (`POST /api/v1/review/suggestions`) directly into the Host's ReviewRoom
   and FindingArbiter so the Host's Executor receives actionable corrections!
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlencode

from lapo.mcp.credentials import CredentialStore, get_default_credential_vault_path
from lapo.review.providers import ObserverProviderConfig, OpenAIObserverProvider
from lapo.review.runner import _SYSTEM_PROMPT, _is_transient_review_path
from lapo.team.models import LLM_EGRESS_LOCAL_ONLY, utc_now_iso
from lapo.team.tls import PinnedTlsHttpClient, validate_llm_egress_endpoint


class _InlineApiKeyStore:
    """In-memory single-key store for the client's local LLM endpoint (never written to disk)."""

    def __init__(self, api_key: str = "") -> None:
        self._api_key = str(api_key or "").strip() or "local-no-key"

    def get_secret(self, category: str, key_id: str) -> Optional[str]:
        if category == "provider_api_keys" and key_id:
            return self._api_key
        return None


@dataclass(frozen=True)
class PairedTeamHostInfo:
    """Secret-free summary of a paired remote TeamHub Host stored in the client Vault."""

    vault_key_id: str
    host: str
    port: int
    cert_sha256: str
    actor_id: str
    role: str
    device_id: str
    member_id: str
    llm_egress_policy: str = LLM_EGRESS_LOCAL_ONLY
    mcp_path: str = "/mcp"
    allowed_workspaces: Tuple[str, ...] = ()

    @property
    def display_label(self) -> str:
        ws_part = f" [{','.join(self.allowed_workspaces)}]" if self.allowed_workspaces else ""
        return f"{self.host}:{self.port} ({self.actor_id}, egress={self.llm_egress_policy}){ws_part}"

    def to_safe_dict(self) -> Dict[str, Any]:
        return asdict(self)


def list_paired_team_hosts(
    credential_vault_path: Optional[str | Path] = None,
) -> List[PairedTeamHostInfo]:
    """Enumerate all active paired remote TeamHub Host entries in the client's CredentialStore."""
    vault = CredentialStore(credential_vault_path or get_default_credential_vault_path())
    out: List[PairedTeamHostInfo] = []
    for item in vault.list_records("mcp_tokens", include_revoked=False):
        if item.get("revoked"):
            continue
        key_id = str(item.get("key_id") or "").strip()
        if not key_id.startswith("team_client_"):
            continue
        meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        if meta.get("enabled") is False:
            continue
        host = str(meta.get("host") or "").strip()
        cert_sha = str(meta.get("cert_sha256") or "").strip().lower().replace(":", "")
        try:
            port = int(meta.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not host or port <= 0 or len(cert_sha) != 64:
            continue
        raw_ws = meta.get("allowed_workspaces")
        ws_tuple = tuple(str(x).strip() for x in (raw_ws or ()) if str(x).strip())
        out.append(
            PairedTeamHostInfo(
                vault_key_id=key_id,
                host=host,
                port=port,
                cert_sha256=cert_sha,
                actor_id=str(meta.get("actor_id") or f"observer:{key_id}"),
                role=str(meta.get("role") or "observer"),
                device_id=str(meta.get("device_id") or key_id[len("team_client_") :]),
                member_id=str(meta.get("member_id") or ""),
                llm_egress_policy=str(meta.get("llm_egress_policy") or LLM_EGRESS_LOCAL_ONLY),
                mcp_path=str(meta.get("mcp_path") or "/mcp"),
                allowed_workspaces=ws_tuple,
            )
        )
    out.sort(key=lambda x: (x.host, x.port, x.device_id))
    return out


def _normalize_severity(raw: Any) -> str:
    s = str(raw or "medium").strip().lower()
    if s in ("critical", "high", "medium", "low", "info"):
        return s
    return "medium"


def _normalize_category(raw: Any) -> str:
    c = str(raw or "correctness").strip().lower()
    allowed = {
        "architecture",
        "logic",
        "correctness",
        "security",
        "edge_cases",
        "phase_requirements",
        "test_quality",
        "implementation_quality",
        "dependencies",
        "performance",
        "tests",
        "missing_requirements",
        "usability",
        "other",
    }
    return c if c in allowed else "correctness"


def _strip_line_numbers(text: str) -> str:
    lines: List[str] = []
    for ln in str(text or "").splitlines():
        if " | " in ln:
            left, right = ln.split(" | ", 1)
            if left.strip().isdigit():
                ln = right
        lines.append(ln)
    return "\n".join(lines)


@dataclass
class TeamHelperStats:
    running: bool = False
    host_label: str = ""
    workspace_alias: str = ""
    local_model: str = ""
    egress_policy: str = LLM_EGRESS_LOCAL_ONLY
    cycles_completed: int = 0
    revisions_reviewed: int = 0
    findings_submitted: int = 0
    suggestions_submitted: int = 0
    last_event_seq: int = 0
    last_heartbeat_utc: str = ""
    last_status: str = "Idle"
    last_error: str = ""
    revoked: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class TeamClientHelper:
    """
    Background collaborative AI worker connecting a paired team member's local LLM
    to a remote TeamHub Host over pinned TLS 1.3.
    """

    def __init__(
        self,
        *,
        host_info: PairedTeamHostInfo,
        local_api_base_url: str,
        local_model: str,
        local_api_key: str = "",
        workspace_alias: Optional[str] = None,
        credential_vault_path: Optional[str | Path] = None,
        poll_interval_s: float = 3.0,
        heartbeat_interval_s: float = 20.0,
        request_timeout_s: float = 20.0,
        llm_timeout_s: float = 120.0,
        max_files_per_cycle: int = 6,
        require_tls13: bool = True,
        on_log: Optional[Callable[[str, str], None]] = None,
        on_stats: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.host_info = host_info
        self.local_api_base_url = str(local_api_base_url or "").strip().rstrip("/")
        self.local_model = str(local_model or "").strip()
        self.local_api_key = str(local_api_key or "").strip()
        self.workspace_alias = str(workspace_alias or "").strip()
        self.credential_vault_path = (
            Path(credential_vault_path).expanduser().resolve()
            if credential_vault_path is not None
            else get_default_credential_vault_path()
        )
        self.poll_interval_s = max(0.5, float(poll_interval_s))
        self.heartbeat_interval_s = max(2.0, float(heartbeat_interval_s))
        self.request_timeout_s = max(2.0, float(request_timeout_s))
        self.llm_timeout_s = max(5.0, float(llm_timeout_s))
        self.max_files_per_cycle = max(1, min(int(max_files_per_cycle), 20))
        self.require_tls13 = bool(require_tls13)
        self._on_log = on_log
        self._on_stats = on_stats

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._reviewed_keys: set[str] = set()
        self._cursor_seq: int = 0
        self._last_heartbeat_mono: float = 0.0
        self._stats = TeamHelperStats(
            running=False,
            host_label=f"{host_info.host}:{host_info.port}",
            workspace_alias=self.workspace_alias,
            local_model=self.local_model,
            egress_policy=host_info.llm_egress_policy,
        )

    # ------------------------------------------------------------------
    # Validation & Transport Helpers
    # ------------------------------------------------------------------
    def validate_before_start(self) -> Tuple[str, str]:
        """Validate LLM egress policy, local model config, and stored Host Bearer token."""
        if not self.local_api_base_url:
            raise ValueError("Local AI API Base URL is required to assist a TeamHub Host.")
        if not self.local_model:
            raise ValueError("Select a local AI model first before starting TeamHub Assistant.")
        allowed, reason = validate_llm_egress_endpoint(
            self.local_api_base_url,
            self.host_info.llm_egress_policy,
        )
        if not allowed:
            raise PermissionError(
                f"Host LLM egress policy blocked your AI endpoint ({self.local_api_base_url}): {reason}"
            )
        vault = CredentialStore(self.credential_vault_path)
        token = vault.get_secret("mcp_tokens", self.host_info.vault_key_id)
        if not token:
            raise PermissionError(
                f"Paired device token '{self.host_info.vault_key_id}' is missing or revoked in your local Vault."
            )
        return token, reason

    def _emit_log(self, message: str, level: str = "info") -> None:
        cb = self._on_log
        if cb is not None:
            try:
                cb(message, level)
            except Exception:
                pass

    def _emit_stats(self) -> None:
        cb = self._on_stats
        if cb is not None:
            try:
                cb(self.get_stats())
            except Exception:
                pass

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return self._stats.to_dict()

    @property
    def is_running(self) -> bool:
        with self._lock:
            return bool(self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set())

    def _make_host_client(self) -> PinnedTlsHttpClient:
        return PinnedTlsHttpClient(
            self.host_info.host,
            self.host_info.port,
            self.host_info.cert_sha256,
            timeout_s=self.request_timeout_s,
            require_tls13=self.require_tls13,
        )

    def _make_local_provider(self) -> OpenAIObserverProvider:
        cfg = ObserverProviderConfig(
            provider_id=f"team_helper_{self.host_info.device_id}",
            provider_type="openai_compatible",
            model=self.local_model,
            credential_key_id="team_helper_local_llm",
            base_url=self.local_api_base_url,
            enabled=True,
            timeout_s=self.llm_timeout_s,
            max_retries=1,
            max_output_tokens=4096,
            use_proxy=False,
        )
        return OpenAIObserverProvider(cfg, credential_store=_InlineApiKeyStore(self.local_api_key))

    def _resolve_target_workspace(self, client: PinnedTlsHttpClient, token: str) -> str:
        if self.workspace_alias:
            return self.workspace_alias
        if self.host_info.allowed_workspaces:
            self.workspace_alias = self.host_info.allowed_workspaces[0]
            with self._lock:
                self._stats.workspace_alias = self.workspace_alias
            return self.workspace_alias
        st, resp, _ver = client.request_json("GET", "/api/v1/workspaces", bearer_token=token)
        if st == 200 and isinstance(resp, dict):
            default_ws = str(resp.get("default_workspace") or "").strip()
            ws_list = resp.get("workspaces") or []
            if default_ws and any(str(w.get("alias") or "") == default_ws for w in ws_list if isinstance(w, dict)):
                self.workspace_alias = default_ws
            elif ws_list and isinstance(ws_list[0], dict):
                self.workspace_alias = str(ws_list[0].get("alias") or "").strip()
        with self._lock:
            self._stats.workspace_alias = self.workspace_alias
        return self.workspace_alias

    def _send_heartbeat(
        self,
        client: PinnedTlsHttpClient,
        token: str,
        *,
        workspace: str,
        active_phase_id: Optional[int] = None,
        status_note: str = "",
        force: bool = False,
    ) -> bool:
        now_m = time.monotonic()
        if not force and (now_m - self._last_heartbeat_mono) < self.heartbeat_interval_s:
            return True
        st, resp, _ver = client.request_json(
            "POST",
            "/api/v1/team/heartbeat",
            bearer_token=token,
            body={
                "device_id": self.host_info.device_id,
                "workspace": workspace,
                **({"active_phase_id": int(active_phase_id)} if active_phase_id is not None else {}),
                "status_note": status_note or f"AI Helper: {self.local_model}",
            },
        )
        if st == 401 or (st == 403 and str(resp.get("status") or "") == "revoked"):
            with self._lock:
                self._stats.revoked = True
                self._stats.last_status = "Revoked by Host"
                self._stats.last_error = str(resp.get("error") or "Device token revoked or expired.")
            self._emit_log("[TEAM HELPER] Access revoked by TeamHub Host; stopping assistant.", "error")
            self._emit_stats()
            return False
        if st == 200 and resp.get("ok"):
            self._last_heartbeat_mono = now_m
            with self._lock:
                self._stats.last_heartbeat_utc = utc_now_iso()
        return True

    # ------------------------------------------------------------------
    # Single Review Cycle (`run_once`) & Background Loop (`start`/`stop`)
    # ------------------------------------------------------------------
    def _build_review_prompt(
        self,
        *,
        workspace: str,
        phase_info: Optional[Dict[str, Any]],
        evidence_items: List[Dict[str, Any]],
        existing_findings: List[Dict[str, Any]],
    ) -> str:
        pid = phase_info.get("id") if isinstance(phase_info, dict) else (
            evidence_items[0].get("phase_id") if evidence_items else None
        )
        payload: Dict[str, Any] = {
            "stage": "independent_review",
            "workspace": workspace,
            "observer_actor_id": self.host_info.actor_id,
            "phase": {
                "phase_id": pid,
                "name": phase_info.get("name") if isinstance(phase_info, dict) else "",
                "prompt": str((phase_info or {}).get("prompt") or "")[:3000],
            },
            "instruction": (
                "Review the committed Host workspace file revisions below as an independent remote team reviewer. "
                "Return ONLY one JSON object: {\"summary\": \"...\", \"findings\": [...]}. "
                "For any actionable defect the Host Executor should fix before locking the phase, include exact "
                "evidence (revision_id, file, content_hash, line_start, line_end), event_seq, recommended_change, "
                "concrete_failure_scenario, and set \"suggest_live_request\": true."
            ),
            "evidence": evidence_items,
            "existing_findings": existing_findings[:12],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    def _sanitize_finding(
        self,
        raw: Dict[str, Any],
        evidence_by_rev: Dict[str, Dict[str, Any]],
        default_ev: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        title = str(raw.get("title") or "").strip()[:180]
        desc = str(raw.get("description") or "").strip()[:1500]
        if not title or not desc:
            return None

        # Normalize & validate evidence references strictly against fetched Host metadata
        cleaned_ev: List[Dict[str, Any]] = []
        raw_ev_list = raw.get("evidence") if isinstance(raw.get("evidence"), list) else []
        for item in raw_ev_list[:5]:
            if not isinstance(item, dict):
                continue
            rid = str(item.get("revision_id") or item.get("file_revision_id") or "").strip()
            ref = evidence_by_rev.get(rid) or default_ev
            try:
                ls = max(1, int(item.get("line_start") or 1))
                le = max(ls, int(item.get("line_end") or ls))
            except (TypeError, ValueError):
                ls, le = 1, 1
            cleaned_ev.append(
                {
                    "revision_id": ref["revision_id"],
                    "file": ref["path"],
                    "content_hash": ref["content_hash"],
                    "line_start": ls,
                    "line_end": le,
                }
            )
        if not cleaned_ev:
            cleaned_ev.append(
                {
                    "revision_id": default_ev["revision_id"],
                    "file": default_ev["path"],
                    "content_hash": default_ev["content_hash"],
                    "line_start": 1,
                    "line_end": 1,
                }
            )

        primary_ref = evidence_by_rev.get(cleaned_ev[0]["revision_id"]) or default_ev
        try:
            event_seq = int(raw.get("event_seq") or primary_ref["event_seq"])
        except (TypeError, ValueError):
            event_seq = int(primary_ref["event_seq"])
        if event_seq <= 0:
            event_seq = int(primary_ref["event_seq"])

        try:
            confidence = max(0.0, min(1.0, float(raw.get("confidence") if raw.get("confidence") is not None else 0.85)))
        except (TypeError, ValueError):
            confidence = 0.85

        out: Dict[str, Any] = {
            "title": title,
            "description": desc,
            "event_seq": event_seq,
            "category": _normalize_category(raw.get("category")),
            "severity": _normalize_severity(raw.get("severity")),
            "confidence": confidence,
            "evidence": cleaned_ev,
            "suggest_live_request": bool(raw.get("suggest_live_request", True)),
        }
        # REVIEW_FINDING_JSON_SCHEMA has additionalProperties=False; keep only schema-permitted keys.
        for opt_key in ("expected_behavior", "recommended_change"):
            val = str(raw.get(opt_key) or "").strip()
            if val:
                out[opt_key] = val[:1500]
        return out

    def run_once(self) -> Dict[str, Any]:
        """Execute a single poll -> fetch -> local AI review -> submit findings/suggestions cycle."""
        token, _egress_note = self.validate_before_start()
        client = self._make_host_client()
        ws = self._resolve_target_workspace(client, token)
        if not ws:
            raise RuntimeError("No accessible workspace found on TeamHub Host for this paired identity.")

        if not self._send_heartbeat(client, token, workspace=ws, force=(self._last_heartbeat_mono == 0.0)):
            return {"ok": False, "status": "revoked"}

        qs = urlencode({"workspace": ws, "after_seq": self._cursor_seq, "limit": 100})
        st_act, act_resp, _ver = client.request_json("GET", f"/api/v1/review/activity?{qs}", bearer_token=token)
        if st_act == 401:
            with self._lock:
                self._stats.revoked = True
                self._stats.last_status = "Unauthorized / Revoked"
                self._stats.last_error = str(act_resp.get("error") or "HTTP 401")
            self._emit_stats()
            return {"ok": False, "status": "revoked", "error": act_resp.get("error")}
        if st_act != 200 or not act_resp.get("ok"):
            err_msg = str(act_resp.get("error") or f"Activity poll failed (HTTP {st_act})")
            with self._lock:
                self._stats.last_status = "Waiting for Host review room"
                self._stats.last_error = err_msg
            self._emit_stats()
            return {"ok": False, "status": str(act_resp.get("status") or "poll_error"), "error": err_msg}

        run_id = str(act_resp.get("run_id") or "")
        active_phase_id = act_resp.get("phase_id")
        events = list(act_resp.get("events") or [])
        next_cursor = int(act_resp.get("next_cursor") or self._cursor_seq)

        # Collect newest committed revision per file path that we haven't reviewed yet
        latest_revs: Dict[str, Tuple[str, int, Optional[int]]] = {}
        for evt in events:
            if not isinstance(evt, dict):
                continue
            et = str(evt.get("event_type") or "")
            if et not in ("file.write.committed", "file.patch.committed"):
                continue
            evt_seq = int(evt.get("event_seq") or 0)
            evt_phase = evt.get("phase_id")
            meta = evt.get("metadata") if isinstance(evt.get("metadata"), dict) else {}
            rel_path = str(meta.get("path") or "").strip()
            if rel_path and _is_transient_review_path(rel_path):
                continue
            for rid in evt.get("file_revision_ids") or []:
                clean_rid = str(rid or "").strip()
                if not clean_rid:
                    continue
                dedup_key = f"{run_id}:{evt_phase}:{clean_rid}"
                if dedup_key in self._reviewed_keys:
                    continue
                path_key = rel_path or clean_rid
                latest_revs[path_key] = (clean_rid, evt_seq, evt_phase)

        self._cursor_seq = max(self._cursor_seq, next_cursor)
        with self._lock:
            self._stats.last_event_seq = self._cursor_seq

        if not latest_revs:
            with self._lock:
                self._stats.last_status = f"Watching Host ({ws}, seq={self._cursor_seq})"
                self._stats.last_error = ""
            self._emit_stats()
            return {"ok": True, "status": "idle", "reviewed": 0, "findings_submitted": 0, "suggestions_submitted": 0}

        # Fetch committed file snapshots from Host (bounded & policy-filtered)
        evidence_items: List[Dict[str, Any]] = []
        evidence_by_rev: Dict[str, Dict[str, Any]] = {}
        for _pkey, (rid, evt_seq, evt_phase) in list(latest_revs.items())[: self.max_files_per_cycle]:
            rev_qs = urlencode({"workspace": ws, "revision_id": rid})
            st_r, rev_resp, _ = client.request_json("GET", f"/api/v1/review/file-revision?{rev_qs}", bearer_token=token)
            if st_r != 200 or not rev_resp.get("ok"):
                continue
            rev_meta = rev_resp.get("revision") if isinstance(rev_resp.get("revision"), dict) else {}
            rel_path = str(rev_meta.get("path") or "")
            content_hash = str(rev_meta.get("content_hash") or "")
            if not rel_path or not content_hash:
                continue
            ev_obj = {
                "revision_id": rid,
                "path": rel_path,
                "content_hash": content_hash,
                "event_seq": evt_seq,
                "phase_id": evt_phase,
                "content": str(rev_resp.get("content") or ""),
            }
            evidence_items.append(ev_obj)
            evidence_by_rev[rid] = ev_obj

        if not evidence_items:
            return {"ok": True, "status": "no_eligible_revisions", "reviewed": 0, "findings_submitted": 0, "suggestions_submitted": 0}

        # Fetch active phase prompt and current visible review board
        phase_info: Optional[Dict[str, Any]] = None
        plan_qs = urlencode({"workspace": ws})
        st_p, plan_resp, _ = client.request_json("GET", f"/api/v1/review/phase-plan?{plan_qs}", bearer_token=token)
        if st_p == 200 and isinstance(plan_resp, dict):
            phases = plan_resp.get("phases") or []
            target_pid = active_phase_id if active_phase_id is not None else plan_resp.get("active_phase_id")
            phase_info = next((p for p in phases if isinstance(p, dict) and p.get("id") == target_pid), None)

        existing_findings: List[Dict[str, Any]] = []
        st_b, board_resp, _ = client.request_json("GET", f"/api/v1/review/board?{plan_qs}", bearer_token=token)
        if st_b == 200 and isinstance(board_resp, dict):
            existing_findings = list(board_resp.get("findings") or [])

        file_list_str = ", ".join(ev["path"] for ev in evidence_items)
        self._emit_log(
            f"[TEAM HELPER] Reviewing {len(evidence_items)} revision(s) from Host '{ws}' ({file_list_str}) using local model '{self.local_model}'...",
            "info",
        )
        with self._lock:
            self._stats.last_status = f"Reviewing {len(evidence_items)} file(s) with {self.local_model}..."
        self._emit_stats()

        provider = self._make_local_provider()
        user_prompt = self._build_review_prompt(
            workspace=ws,
            phase_info=phase_info,
            evidence_items=evidence_items,
            existing_findings=existing_findings,
        )
        review_out = provider.complete_json(_SYSTEM_PROMPT, user_prompt)
        raw_findings = review_out.get("findings") if isinstance(review_out.get("findings"), list) else []
        summary_txt = str(review_out.get("summary") or "").strip()

        cycle_digest = hashlib.sha256(
            "|".join(sorted(f"{ev['revision_id']}:{ev['content_hash']}" for ev in evidence_items)).encode("utf-8")
        ).hexdigest()[:16]

        submitted_findings = 0
        submitted_suggestions = 0
        default_ev = evidence_items[0]

        valid_pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
        for raw_f in raw_findings:
            if not isinstance(raw_f, dict):
                continue
            sanitized = self._sanitize_finding(raw_f, evidence_by_rev, default_ev)
            if sanitized is not None:
                valid_pairs.append((raw_f, sanitized))

        if not valid_pairs:
            idem = f"th-clean-{self.host_info.device_id}-{cycle_digest}"
            st_sub, sub_resp, _ = client.request_json(
                "POST",
                f"/api/v1/review/findings?{plan_qs}",
                bearer_token=token,
                body={
                    "workspace": ws,
                    "no_findings": True,
                    "review_complete": True,
                    "idempotency_key": idem,
                },
            )
            if st_sub == 200 and sub_resp.get("ok"):
                self._emit_log(
                    f"[TEAM HELPER] Approved {len(evidence_items)} revision(s) on Host '{ws}' (0 findings). {summary_txt[:140]}",
                    "success",
                )
        else:
            for idx, (raw_f, clean_f) in enumerate(valid_pairs):
                is_last = idx == (len(valid_pairs) - 1)
                idem_f = f"th-find-{self.host_info.device_id}-{cycle_digest}-{idx}"
                st_sub, sub_resp, _ = client.request_json(
                    "POST",
                    f"/api/v1/review/findings?{plan_qs}",
                    bearer_token=token,
                    body={
                        "workspace": ws,
                        "finding": clean_f,
                        "no_findings": False,
                        "review_complete": is_last,
                        "idempotency_key": idem_f,
                    },
                )
                if st_sub == 200 and sub_resp.get("ok"):
                    submitted_findings += 1
                    finding_rec = (
                        sub_resp.get("record")
                        if isinstance(sub_resp.get("record"), dict)
                        else (sub_resp.get("finding") if isinstance(sub_resp.get("finding"), dict) else {})
                    )
                    fid = str(finding_rec.get("finding_id") or sub_resp.get("finding_id") or "").strip()
                    want_lr = bool(raw_f.get("suggest_live_request", True)) and clean_f["severity"] in ("critical", "high", "medium")
                    if fid and want_lr:
                        action_txt = (
                            str(clean_f.get("recommended_change") or "").strip()
                            or str(clean_f.get("description") or "").strip()
                        )
                        rationale_txt = (
                            str(raw_f.get("concrete_failure_scenario") or "").strip()
                            or str(clean_f.get("title") or "").strip()
                        )
                        idem_s = f"th-sug-{self.host_info.device_id}-{cycle_digest}-{idx}"
                        st_sug, sug_resp, _ = client.request_json(
                            "POST",
                            f"/api/v1/review/suggestions?{plan_qs}",
                            bearer_token=token,
                            body={
                                "workspace": ws,
                                "finding_id": fid,
                                "rationale": rationale_txt[:600],
                                "requested_action": action_txt[:1000],
                                "idempotency_key": idem_s,
                            },
                        )
                        if st_sug == 200 and sug_resp.get("ok"):
                            submitted_suggestions += 1
                            self._emit_log(
                                f"[TEAM HELPER] Submitted finding '{clean_f['title']}' + Live Request suggestion ({fid}) to Host '{ws}'.",
                                "warning",
                            )
                else:
                    self._emit_log(
                        f"[TEAM HELPER] Finding submission rejected by Host (HTTP {st_sub}): {sub_resp.get('error')}",
                        "warning",
                    )

        # Mark revisions as reviewed so we never loop over unchanged snapshots
        for ev in evidence_items:
            self._reviewed_keys.add(f"{run_id}:{ev.get('phase_id')}:{ev['revision_id']}")

        self._send_heartbeat(
            client,
            token,
            workspace=ws,
            active_phase_id=active_phase_id if isinstance(active_phase_id, int) else None,
            status_note=f"Reviewed {len(evidence_items)} rev(s), {submitted_findings} finding(s)",
            force=True,
        )

        with self._lock:
            self._stats.cycles_completed += 1
            self._stats.revisions_reviewed += len(evidence_items)
            self._stats.findings_submitted += submitted_findings
            self._stats.suggestions_submitted += submitted_suggestions
            self._stats.last_status = (
                f"Active ({ws}) | cycles={self._stats.cycles_completed}, "
                f"findings={self._stats.findings_submitted}, suggestions={self._stats.suggestions_submitted}"
            )
            self._stats.last_error = ""
        self._emit_stats()
        return {
            "ok": True,
            "status": "reviewed",
            "workspace": ws,
            "reviewed": len(evidence_items),
            "findings_submitted": submitted_findings,
            "suggestions_submitted": submitted_suggestions,
            "summary": summary_txt,
        }

    def start(self) -> None:
        """Validate config & egress policy, then start background collaborative review loop."""
        self.validate_before_start()
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._stats.running = True
            self._stats.revoked = False
            self._stats.last_error = ""
            self._stats.last_status = f"Connecting to {self.host_info.host}:{self.host_info.port}..."
            self._thread = threading.Thread(
                target=self._run_loop,
                name=f"LAPO-TeamHelper-{self.host_info.device_id}",
                daemon=True,
            )
            self._thread.start()
        self._emit_log(
            f"[TEAM HELPER] Started assisting Host {self.host_info.host}:{self.host_info.port} "
            f"as {self.host_info.actor_id} using local model '{self.local_model}' "
            f"(egress={self.host_info.llm_egress_policy}).",
            "success",
        )
        self._emit_stats()

    def stop(self, timeout_s: float = 5.0) -> None:
        self._stop_event.set()
        with self._lock:
            th = self._thread
            self._thread = None
            self._stats.running = False
            if not self._stats.revoked:
                self._stats.last_status = "Stopped"
        if th is not None and th.is_alive() and th is not threading.current_thread():
            th.join(timeout=max(0.5, float(timeout_s)))
        self._emit_stats()

    def _run_loop(self) -> None:
        try:
            while not self._stop_event.is_set():
                try:
                    res = self.run_once()
                    if res.get("status") == "revoked":
                        self._stop_event.set()
                        break
                except Exception as exc:
                    with self._lock:
                        self._stats.last_error = str(exc)[:300]
                        self._stats.last_status = "Error (retrying)"
                    self._emit_log(f"[TEAM HELPER] Cycle error: {exc}", "warning")
                    self._emit_stats()
                self._stop_event.wait(self.poll_interval_s)
        finally:
            with self._lock:
                self._stats.running = False
                if not self._stats.revoked and self._stats.last_status != "Stopped":
                    self._stats.last_status = "Stopped"
            self._emit_stats()
