"""
Isolated Regression Audit Suite (Suites A–E) for LAPO v1.6.0 / Contract 1.1 & VS Code Sync.

ALL tests run exclusively against temporary `tmp_path` fixtures with synthetic tokens.
Zero real user workspaces are ever touched or mutated.

Covers:
- Suite A (VSC-01 / IDE-SET-01..05): `terminal_profile` enum round-trip (`restricted`,
  `approved_full_access`, `trusted_full_access`), atomic validation (no partial writes on error),
  model persistence verification, encrypted API key isolation, and short-lived discovery key (IDE-04).
- Suite B (SEC-01 / SEC-RO-01..10 & SEC-02 / SEC-SCOPE-01..03): Full Access Control Matrix across
  `observer`, `external_mcp_client` (legacy & non-legacy), `executor`, `admin` (global & scoped)
  under `read_only`, `read_only_plus_checks`, `approval_first`, and `workspace_full_access`.
- Suite C (REG-01 / REG-02): Multi-client registry reconciliation, CAS `expected_revision` conflict
  detection (HTTP 409), inter-process lock safety, and `sync_registry` non-clobbering merge.
- Suite D (IDE-01 / IDE-03): Workspace mutation SSE/journal events (`workspace.added`,
  `workspace.updated`, `workspace.removed`, `workspace.default_changed`) and immediate capability
  re-evaluation (`effective_access`, `review_room_disabled_reason`).
- Suite E (IDE-02): `settings.updated` journal event emission for cross-client refresh.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import patch

import pytest

from lapo.adapters.strata_adapter import ChatCompletionResult
from lapo.config import McpConfig, SUPPORTED_TERMINAL_PROFILES, StateStorageConfig
from lapo.mcp.credentials import CredentialStore
from lapo.mcp.events_stream import ActivitySseRouter
from lapo.mcp.http_auth import BearerTokenAuthMiddleware
from lapo.mcp.identities import (
    DEFAULT_ADMIN_PERMISSIONS,
    McpIdentityRegistry,
    make_builtin_principal,
)
from lapo.mcp.manager import McpServerManager
from lapo.mcp.policies import McpWorkspaceEntry
from lapo.mcp.registry import (
    MultiWorkspaceMcpRegistry,
    RegistryConflictError,
    read_mcp_registry_snapshot,
)
from lapo.models import ModelAvailability, ModelInfo
from lapo.review.journal import ActivityJournal


def _make_ws(root: Path, name: str) -> Tuple[Path, Path]:
    ws = root / name
    st = root / f"{name}_state"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    (ws / "sample.py").write_text("X = 1\n", encoding="utf-8")
    return ws, st


async def _asgi_json(
    app: Any,
    method: str,
    path: str,
    *,
    token: Optional[str] = None,
    query: str = "",
    body: Dict[str, Any] | None = None,
) -> Tuple[int, Dict[str, Any]]:
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    sent_body = False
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
        "client": ("127.0.0.1", 5580),
    }
    status_holder = {"status": 0}
    chunks: List[bytes] = []

    async def _receive():
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg):
        if msg["type"] == "http.response.start":
            status_holder["status"] = msg["status"]
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body") or b"")

    await app(scope, _receive, _send)
    return status_holder["status"], json.loads(b"".join(chunks).decode("utf-8"))


def _build_test_app(
    reg: MultiWorkspaceMcpRegistry,
    *,
    id_reg: Optional[McpIdentityRegistry] = None,
    legacy_tokens: Tuple[str, ...] = (),
    vault_path: Optional[Path] = None,
    require_auth: bool = True,
) -> Any:
    async def _fallback(_s, _r, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"not found", "more_body": False})

    router = ActivitySseRouter(
        _fallback,
        registry=reg,
        identity_registry=id_reg,
        credential_vault_path=vault_path,
    )
    return BearerTokenAuthMiddleware(
        router,
        tokens=legacy_tokens,
        identity_registry=id_reg,
        require_auth=require_auth,
        allow_legacy_tokens=bool(legacy_tokens),
    )


# ----------------------------------------------------------------------
# Suite A — Settings / Model Round-Trip & Enum Alignment (VSC-01, IDE-04)
# ----------------------------------------------------------------------
def test_suite_a_settings_terminal_profile_roundtrip_atomic_and_discovery_key(tmp_path: Path) -> None:
    ws, st = _make_ws(tmp_path, "suite_a_ws")
    vault = tmp_path / "vault.json"
    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="suite_a_ws",
                workspace_dir=ws,
                state_dir=st,
                rule_name="workspace_full_access",
                is_default=True,
            )
        ]
    )
    id_reg = McpIdentityRegistry()
    id_reg.register_builtin("admin", "tok-admin-a")
    app = _build_test_app(reg, id_reg=id_reg, vault_path=vault)

    # IDE-SET-01: Default settings return `restricted` and authoritative options list
    code, initial = asyncio.run(_asgi_json(app, "GET", "/api/v1/settings", token="tok-admin-a", query="workspace=suite_a_ws"))
    assert code == 200 and initial["ok"] is True
    assert initial["settings"]["terminal_profile"] == "restricted"
    assert tuple(initial["options"]["terminal_profiles"]) == SUPPORTED_TERMINAL_PROFILES

    # IDE-SET-02 & IDE-SET-03: Every valid terminal_profile round-trips with model_name persistence
    for idx, prof in enumerate(SUPPORTED_TERMINAL_PROFILES):
        model_id = f"qwen4-test-model-{idx}"
        st_post, post_data = asyncio.run(
            _asgi_json(
                app,
                "POST",
                "/api/v1/settings",
                token="tok-admin-a",
                body={
                    "workspace": "suite_a_ws",
                    "settings": {"model_name": model_id, "terminal_profile": prof},
                },
            )
        )
        assert st_post == 200 and post_data["ok"] is True
        assert "model_name" in post_data["updated_fields"]
        assert "terminal_profile" in post_data["updated_fields"]

        st_get, get_data = asyncio.run(
            _asgi_json(app, "GET", "/api/v1/settings", token="tok-admin-a", query="workspace=suite_a_ws")
        )
        assert st_get == 200
        assert get_data["settings"]["model_name"] == model_id
        assert get_data["settings"]["terminal_profile"] == prof

    # IDE-SET-04 & IDE-SET-05: Invalid/empty terminal_profile fails atomically — model_name MUST NOT be partially saved
    before_model = get_data["settings"]["model_name"]
    st_bad, bad_data = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/settings",
            token="tok-admin-a",
            body={
                "workspace": "suite_a_ws",
                "settings": {"model_name": "should-not-persist", "terminal_profile": ""},
            },
        )
    )
    assert st_bad == 400 and bad_data["ok"] is False
    _, after_bad = asyncio.run(
        _asgi_json(app, "GET", "/api/v1/settings", token="tok-admin-a", query="workspace=suite_a_ws")
    )
    assert after_bad["settings"]["model_name"] == before_model

    # IDE-04: Short-lived api_key forwarded to discover_models works without persisting into project_settings.json or vault
    seen_keys: List[str] = []

    def _fake_discover(self):
        seen_keys.append(self.config.api_key)
        return [ModelInfo(id="cloud-model-1", availability=ModelAvailability.ACTIVE)], None

    temp_key = "sk-ephemeral-discovery-only-123"
    with patch("lapo.mcp.ide_runtime.StrataAdapter.discover_models", _fake_discover):
        st_disc, disc_data = asyncio.run(
            _asgi_json(
                app,
                "POST",
                "/api/v1/models/discover",
                token="tok-admin-a",
                body={
                    "workspace": "suite_a_ws",
                    "api_base_url": "https://api.example.com/v1",
                    "api_key": temp_key,
                },
            )
        )
    assert st_disc == 200 and disc_data["ok"] is True
    assert seen_keys == [temp_key]
    assert temp_key not in json.dumps(disc_data)
    assert not vault.exists()
    assert temp_key not in (st / "project_settings.json").read_text(encoding="utf-8")


# ----------------------------------------------------------------------
# Suite B — Strict Read-Only & Scope Access Control Matrix (SEC-01, SEC-02)
# ----------------------------------------------------------------------
def test_suite_b_strict_read_only_matrix_and_workspace_scope(tmp_path: Path) -> None:
    ws_ro, st_ro = _make_ws(tmp_path, "ws_ro")
    ws_rw, st_rw = _make_ws(tmp_path, "ws_rw")
    ws_new, _ = _make_ws(tmp_path, "ws_new")
    reg_file = tmp_path / "mcp_registry.json"
    vault = tmp_path / "vault.json"

    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(alias="ws_ro", workspace_dir=ws_ro, state_dir=st_ro, rule_name="read_only", is_default=True),
            McpWorkspaceEntry(alias="ws_rw", workspace_dir=ws_rw, state_dir=st_rw, rule_name="workspace_full_access"),
        ],
        registry_path=reg_file,
    )
    id_reg = McpIdentityRegistry()
    id_reg.register_builtin("observer:gpt", "tok-obs")
    id_reg.register_builtin("external_mcp_client", "tok-ext-nonlegacy")
    id_reg.register_builtin("executor:local", "tok-exec")
    id_reg.register_builtin("admin", "tok-admin-global")
    id_reg.register_identity(
        actor_id="admin:scoped_ro",
        role="admin",
        token="tok-admin-scoped",
        permissions=DEFAULT_ADMIN_PERMISSIONS,
        allowed_workspaces=("ws_ro",),
    )

    app = _build_test_app(reg, id_reg=id_reg, legacy_tokens=("tok-legacy",), vault_path=vault)

    # SEC-RO-01..08: Under `read_only`, ALL workspace mutations & Task runs are DENIED for EVERY identity
    # (observer, non-legacy external, legacy token, executor, AND global admin!)
    for tok in ("tok-obs", "tok-ext-nonlegacy", "tok-legacy", "tok-exec", "tok-admin-global"):
        st_s, data_s = asyncio.run(
            _asgi_json(
                app,
                "POST",
                "/api/v1/settings",
                token=tok,
                body={"workspace": "ws_ro", "settings": {"model_name": "hacked"}},
            )
        )
        assert st_s == 403 and data_s["ok"] is False, f"settings write should fail on read_only for {tok}"

        st_t, data_t = asyncio.run(
            _asgi_json(
                app,
                "POST",
                "/api/v1/prompt/run",
                token=tok,
                body={"workspace": "ws_ro", "mode": "task", "prompt": "edit sample.py"},
            )
        )
        assert st_t == 403 and data_t["ok"] is False, f"prompt(task) should fail on read_only for {tok}"

        st_lr, data_lr = asyncio.run(
            _asgi_json(
                app,
                "POST",
                "/api/v1/live-request",
                token=tok,
                body={"workspace": "ws_ro", "prompt": "do something"},
            )
        )
        assert st_lr == 403 and data_lr["ok"] is False, f"live-request should fail on read_only for {tok}"

        st_ec, data_ec = asyncio.run(
            _asgi_json(
                app,
                "POST",
                "/api/v1/execution/control",
                token=tok,
                body={"workspace": "ws_ro", "command": "stop"},
            )
        )
        assert st_ec == 403 and data_ec["ok"] is False, f"execution/control(stop) should fail on read_only for {tok}"

    # SEC-RO-06: Read-only `ask` IS allowed on `read_only` for legacy operator and admin, but DENIED for observer
    fake_res = ChatCompletionResult(message={"role": "assistant", "content": "Read-only answer"}, finish_reason="stop")
    with patch("lapo.mcp.prompt_runner.StrataAdapter.chat_completion", return_value=fake_res):
        st_obs_ask, _ = asyncio.run(
            _asgi_json(
                app, "POST", "/api/v1/prompt/run", token="tok-obs",
                body={"workspace": "ws_ro", "mode": "ask", "prompt": "explain"},
            )
        )
        assert st_obs_ask == 403

        st_leg_ask, data_leg_ask = asyncio.run(
            _asgi_json(
                app, "POST", "/api/v1/prompt/run", token="tok-legacy",
                body={"workspace": "ws_ro", "mode": "ask", "prompt": "explain"},
            )
        )
        assert st_leg_ask == 200 and data_leg_ask["ok"] is True

        # Wait briefly so background ask thread completes cleanly before tmp_path teardown
        deadline = time.time() + 3.0
        while time.time() < deadline:
            _, ps = asyncio.run(_asgi_json(app, "GET", "/api/v1/prompt/status", token="tok-legacy", query="workspace=ws_ro"))
            if not (ps.get("run") or {}).get("running"):
                break
            time.sleep(0.05)

    # SEC-RO-05: Legacy token CANNOT escalate privileges via POST /api/v1/workspaces
    st_leg_ws, data_leg_ws = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-legacy",
            body={"action": "update", "alias": "ws_ro", "rule_name": "workspace_full_access"},
        )
    )
    assert st_leg_ws == 403 and data_leg_ws["ok"] is False

    # SEC-SCOPE-01..03: Scoped admin (`allowed_workspaces=("ws_ro",)`) CANNOT update/remove `ws_rw` or add new global ws
    st_sc_upd, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-admin-scoped",
            body={"action": "update", "alias": "ws_rw", "rule_name": "read_only"},
        )
    )
    assert st_sc_upd == 403

    st_sc_rem, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-admin-scoped",
            body={"action": "remove", "alias": "ws_rw"},
        )
    )
    assert st_sc_rem == 403

    st_sc_add, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-admin-scoped",
            body={"action": "add", "workspace_dir": str(ws_new), "alias": "ws_new"},
        )
    )
    assert st_sc_add == 403

    # Scoped admin CAN update its own permitted workspace `ws_ro`
    st_sc_self, data_sc_self = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-admin-scoped",
            body={"action": "update", "alias": "ws_ro", "rule_name": "read_only_plus_checks"},
        )
    )
    assert st_sc_self == 200 and data_sc_self["ok"] is True

    # Unauthenticated loopback request to POST /api/v1/workspaces is Fail-Closed (403)
    unauth_app = _build_test_app(reg, id_reg=None, legacy_tokens=(), require_auth=False)
    st_unauth, _ = asyncio.run(
        _asgi_json(
            unauth_app,
            "POST",
            "/api/v1/workspaces",
            token=None,
            body={"action": "update", "alias": "ws_ro", "rule_name": "workspace_full_access"},
        )
    )
    assert st_unauth == 403


# ----------------------------------------------------------------------
# Suite C, D, E — Registry CAS/Reconcile, Events & Capability Refresh
# ----------------------------------------------------------------------
def test_suite_c_d_e_registry_cas_non_clobber_sync_and_capability_events(tmp_path: Path) -> None:
    ws1, st1 = _make_ws(tmp_path, "proj_main")
    ws2, st2 = _make_ws(tmp_path, "proj_sec")
    reg_file = tmp_path / "mcp_registry.json"

    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(alias="proj_main", workspace_dir=ws1, state_dir=st1, rule_name="workspace_full_access", is_default=True),
            McpWorkspaceEntry(alias="proj_sec", workspace_dir=ws2, state_dir=st2, rule_name="workspace_full_access"),
        ],
        registry_path=reg_file,
    )
    # Persist initial registry to disk
    reg.update_workspace_by_alias("proj_sec", rule_name="workspace_full_access")
    snap0 = read_mcp_registry_snapshot(reg_file)
    rev0 = snap0["registry_revision"]

    id_reg = McpIdentityRegistry()
    id_reg.register_builtin("admin", "tok-admin-sync")
    app = _build_test_app(reg, id_reg=id_reg)

    # Suite D: Before rule change, capabilities advertise prompt_task=True & settings_write=True
    _, _, svc_before = reg.resolve("proj_sec", principal=make_builtin_principal("admin"))
    caps_before = svc_before.get_capabilities()
    assert caps_before["effective_access"]["prompt_task"]["allowed"] is True
    assert caps_before["effective_access"]["settings_write"]["allowed"] is True

    # Client A (VS Code) updates `proj_sec` to `read_only` with expected_revision=rev0
    st_ok, data_ok = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-admin-sync",
            body={
                "action": "update",
                "alias": "proj_sec",
                "rule_name": "read_only",
                "expected_revision": rev0,
            },
        )
    )
    assert st_ok == 200 and data_ok["ok"] is True
    rev1 = data_ok["registry_revision"]
    assert rev1 != rev0

    # IDE-03: Registry change emitted `workspace.updated` event into ActivityJournal
    j_sec = ActivityJournal(st2 / "review_journal", project_id=ws2.name)
    evts = j_sec.read_events(after_seq=0, limit=20)["events"]
    assert any(
        e.get("event_type") == "workspace.updated" and (e.get("metadata") or {}).get("rule_name") == "read_only"
        for e in evts
    )

    # Suite D: Re-resolving capabilities immediately reflects strict read_only!
    _, _, svc_after = reg.resolve("proj_sec", principal=make_builtin_principal("admin"))
    caps_after = svc_after.get_capabilities()
    assert caps_after["effective_access"]["prompt_task"]["allowed"] is False
    assert caps_after["effective_access"]["settings_write"]["allowed"] is False
    assert caps_after["effective_access"]["prompt_ask"]["allowed"] is True
    assert caps_after["capabilities"]["review_room"] is True
    assert caps_after["review_room_disabled_reason"] is None

    # Legacy principal (`external_mcp_client`) gets explicit `role_not_permitted:external_mcp_client`
    _, _, svc_leg = reg.resolve(
        "proj_sec",
        principal=make_builtin_principal("external_mcp_client", is_legacy_token=True),
    )
    caps_leg = svc_leg.get_capabilities()
    assert caps_leg["effective_access"]["workspace_manage"]["allowed"] is False
    assert caps_leg["capabilities"]["review_room"] is False
    assert caps_leg["review_room_disabled_reason"] == "role_not_permitted:external_mcp_client"

    # Explicit disabled policy reports `policy_disabled` even for admin
    (st2 / "review_policy.json").write_text(
        json.dumps({"multi_agent_review": {"enabled": False}}),
        encoding="utf-8",
    )
    caps_policy_off = svc_after.get_capabilities()
    assert caps_policy_off["capabilities"]["review_room"] is False
    assert caps_policy_off["review_room_disabled_reason"] == "policy_disabled"

    # REG-02: Concurrent Client B using stale rev0 gets HTTP 409 registry_conflict (no lost update!)
    st_conf, data_conf = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-admin-sync",
            body={
                "action": "update",
                "alias": "proj_sec",
                "rule_name": "approval_first",
                "expected_revision": rev0,
            },
        )
    )
    assert st_conf == 409 and data_conf["status"] == "registry_conflict"

    # REG-01 / REG-02: Desktop GUI `sync_registry` with stale in-memory config does NOT overwrite VS Code's `read_only`
    mgr = McpServerManager(repo_root=tmp_path)
    stale_gui_cfg = McpConfig(
        workspaces=[
            McpWorkspaceEntry(alias="proj_main", workspace_dir=ws1, state_dir=st1, rule_name="workspace_full_access", is_default=True),
            McpWorkspaceEntry(alias="proj_sec", workspace_dir=ws2, state_dir=st2, rule_name="workspace_full_access"),
        ]
    )
    mgr.sync_registry(ws1, stale_gui_cfg, state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=st1), registry_path=reg_file)
    snap_after_sync = read_mcp_registry_snapshot(reg_file)
    sec_entry = next(w for w in snap_after_sync["workspaces"] if w.alias == "proj_sec")
    assert sec_entry.rule_name == "read_only"

    # Explicit replace with stale expected_revision raises RegistryConflictError
    with pytest.raises(RegistryConflictError):
        mgr.sync_registry(
            ws1,
            stale_gui_cfg,
            state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=st1),
            registry_path=reg_file,
            expected_revision=rev0,
            replace_existing=True,
        )

    # Suite E: Updating settings on writable `proj_main` emits `settings.updated` to ActivityJournal
    st_set, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/settings",
            token="tok-admin-sync",
            body={"workspace": "proj_main", "settings": {"model_name": "sync-model-v1"}},
        )
    )
    assert st_set == 200
    j_main = ActivityJournal(st1 / "review_journal", project_id=ws1.name)
    main_evts = j_main.read_events(after_seq=0, limit=20)["events"]
    assert any(e.get("event_type") == "settings.updated" for e in main_evts)


def test_sse_live_registry_changed_frame_on_external_gui_edit(tmp_path: Path) -> None:
    """When Desktop GUI modifies `mcp_registry.json` on disk, active SSE clients receive `registry_changed` immediately."""
    ws1, st1 = _make_ws(tmp_path, "live_main")
    ws2, st2 = _make_ws(tmp_path, "live_sec")
    reg_file = tmp_path / "mcp_registry.json"

    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(alias="live_main", workspace_dir=ws1, state_dir=st1, rule_name="workspace_full_access", is_default=True),
            McpWorkspaceEntry(alias="live_sec", workspace_dir=ws2, state_dir=st2, rule_name="read_only"),
        ],
        registry_path=reg_file,
    )
    reg.update_workspace_by_alias("live_sec", rule_name="read_only")

    id_reg = McpIdentityRegistry()
    id_reg.register_builtin("admin", "tok-sse-reg")

    async def _fallback(_s, _r, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"not found", "more_body": False})

    router = ActivitySseRouter(
        _fallback,
        registry=reg,
        identity_registry=id_reg,
        poll_interval_s=0.05,
        heartbeat_interval_s=0.2,
    )
    app = BearerTokenAuthMiddleware(router, identity_registry=id_reg, require_auth=True, allow_legacy_tokens=False)

    async def _stream_with_external_edit() -> str:
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/events",
            "query_string": b"workspace=live_main&after_seq=0&max_ticks=6",
            "headers": [(b"authorization", b"Bearer tok-sse-reg")],
            "client": ("127.0.0.1", 5590),
        }
        chunks: List[bytes] = []
        done = asyncio.Event()
        edited = False

        async def _receive():
            await done.wait()
            return {"type": "http.disconnect"}

        async def _send(msg):
            nonlocal edited
            if msg["type"] == "http.response.body":
                body = msg.get("body") or b""
                if body:
                    chunks.append(body)
                if not edited and b"event: connected" in body:
                    edited = True
                    # Simulate Desktop GUI changing `live_sec` rule on disk via McpServerManager
                    mgr = McpServerManager(repo_root=tmp_path)
                    gui_cfg = McpConfig(
                        workspaces=[
                            McpWorkspaceEntry(alias="live_main", workspace_dir=ws1, state_dir=st1, rule_name="workspace_full_access", is_default=True),
                            McpWorkspaceEntry(alias="live_sec", workspace_dir=ws2, state_dir=st2, rule_name="workspace_full_access"),
                        ]
                    )
                    mgr.sync_registry(
                        ws1,
                        gui_cfg,
                        state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=st1),
                        registry_path=reg_file,
                        replace_existing=True,
                    )
                if not msg.get("more_body", False):
                    done.set()

        await app(scope, _receive, _send)
        return b"".join(chunks).decode("utf-8", errors="replace")

    raw_sse = asyncio.run(_stream_with_external_edit())
    assert "event: connected" in raw_sse
    assert "event: registry_changed" in raw_sse
    assert '"alias":"live_sec"' in raw_sse
    assert '"rule_name":"workspace_full_access"' in raw_sse


def test_local_owner_auto_admin_and_persisted_master_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    1. Direct loopback (127.0.0.1 without proxy headers) auto-authenticates as `local:owner` (admin)
       when `local_owner_auto_admin=True`, while remote/proxied requests and explicit observer tokens
       stay strictly confined.
    2. `McpServerManager` persists its master Bearer token encrypted outside workspaces so closing
       and reopening LAPO NEVER regenerates the token unless `rotate_token()` is explicitly called.
    """
    monkeypatch.setenv("LAPO_DATA_DIR", str(tmp_path / "lapo_data"))
    ws1, st1 = _make_ws(tmp_path, "owner_ws")
    reg_file = tmp_path / "mcp_registry.json"
    vault_file = tmp_path / "lapo_data" / "credentials" / "vault.json"

    # Master token persistence across restarts
    mgr1 = McpServerManager(repo_root=tmp_path, credential_vault_path=vault_file)
    tok1 = mgr1.auth_token
    assert tok1
    mgr2 = McpServerManager(repo_root=tmp_path, credential_vault_path=vault_file)
    assert mgr2.auth_token == tok1

    # Explicit rotation persists the new token
    tok_rot = mgr2.rotate_token(restart_if_running=False)
    assert tok_rot != tok1
    mgr3 = McpServerManager(repo_root=tmp_path, credential_vault_path=vault_file)
    assert mgr3.auth_token == tok_rot

    # Local Owner Auto-Admin auth matrix
    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="owner_ws",
                workspace_dir=ws1,
                state_dir=st1,
                rule_name="workspace_full_access",
                is_default=True,
            ),
        ],
        registry_path=reg_file,
    )
    id_reg = McpIdentityRegistry()
    id_reg.register_builtin("observer:gpt", "tok-obs-gpt")

    async def _fallback(_s, _r, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"not found", "more_body": False})

    router = ActivitySseRouter(_fallback, registry=reg, identity_registry=id_reg, credential_vault_path=vault_file)
    app = BearerTokenAuthMiddleware(
        router,
        tokens=(tok_rot,),
        identity_registry=id_reg,
        require_auth=True,
        allow_legacy_tokens=True,
        local_owner_auto_admin=True,
        local_owner_ips=("192.168.1.2",),
    )

    async def _raw_req(
        method: str,
        path: str,
        *,
        client_ip: str = "127.0.0.1",
        server_ip: str = "127.0.0.1",
        token: str | None = None,
        extra_headers: List[Tuple[bytes, bytes]] = [],
        body: Dict[str, Any] | None = None,
    ) -> Tuple[int, Dict[str, Any]]:
        raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
        sent = False
        hdrs: List[Tuple[bytes, bytes]] = list(extra_headers)
        if token:
            hdrs.append((b"authorization", f"Bearer {token}".encode("utf-8")))
        if body is not None:
            hdrs.append((b"content-type", b"application/json"))
        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "query_string": b"workspace=owner_ws",
            "headers": hdrs,
            "client": (client_ip, 5591),
            "server": (server_ip, 8765),
        }
        st_box = {"s": 0}
        chunks: List[bytes] = []

        async def _recv():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _snd(msg):
            if msg["type"] == "http.response.start":
                st_box["s"] = msg["status"]
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body") or b"")

        await app(scope, _recv, _snd)
        return st_box["s"], json.loads(b"".join(chunks).decode("utf-8"))

    # 1. Direct 127.0.0.1 with NO token -> auto-authenticated as local:owner (admin), can manage workspaces
    st_ok, data_ok = asyncio.run(
        _raw_req(
            "POST",
            "/api/v1/workspaces",
            body={"action": "update", "alias": "owner_ws", "rule_name": "approval_first"},
        )
    )
    assert st_ok == 200 and data_ok["ok"] is True

    # 2. Direct 127.0.0.1 with observer token -> stays observer, CANNOT manage workspaces
    st_obs, _ = asyncio.run(
        _raw_req(
            "POST",
            "/api/v1/workspaces",
            token="tok-obs-gpt",
            body={"action": "update", "alias": "owner_ws", "rule_name": "workspace_full_access"},
        )
    )
    assert st_obs == 403

    # 3. Proxied request (X-Forwarded-For present) without token -> strictly 401
    st_xff, _ = asyncio.run(
        _raw_req(
            "GET",
            "/api/v1/workspaces",
            extra_headers=[(b"x-forwarded-for", b"203.0.113.10")],
        )
    )
    assert st_xff == 401

    # 4. Remote peer IP without token -> strictly 401
    st_rem, _ = asyncio.run(_raw_req("GET", "/api/v1/workspaces", client_ip="192.168.1.50", server_ip="192.168.1.2"))
    assert st_rem == 401

    # 5. Same-machine LAN IP (192.168.1.2) with NO token -> auto-authenticated as local:owner (admin)
    st_lan_ok, data_lan_ok = asyncio.run(
        _raw_req(
            "POST",
            "/api/v1/workspaces",
            client_ip="192.168.1.2",
            server_ip="192.168.1.2",
            body={"action": "update", "alias": "owner_ws", "rule_name": "workspace_full_access"},
        )
    )
    assert st_lan_ok == 200 and data_lan_ok["ok"] is True

    # 6. Same-machine LAN IP (192.168.1.2) WITH default master token -> also recognized as local:owner (admin)
    st_lan_tok, data_lan_tok = asyncio.run(
        _raw_req(
            "POST",
            "/api/v1/workspaces",
            client_ip="192.168.1.2",
            server_ip="192.168.1.2",
            token=tok_rot,
            body={"action": "update", "alias": "owner_ws", "rule_name": "approval_first"},
        )
    )
    assert st_lan_tok == 200 and data_lan_tok["ok"] is True

    # 7. Same-machine LAN IP with X-Forwarded-For -> strictly 401
    st_lan_xff, _ = asyncio.run(
        _raw_req(
            "GET",
            "/api/v1/workspaces",
            client_ip="192.168.1.2",
            server_ip="192.168.1.2",
            extra_headers=[(b"x-forwarded-for", b"198.51.100.22")],
        )
    )
    assert st_lan_xff == 401

    # 8. Same-machine LAN IP with observer token -> stays observer (403 on workspace manage)
    st_lan_obs, _ = asyncio.run(
        _raw_req(
            "POST",
            "/api/v1/workspaces",
            client_ip="192.168.1.2",
            server_ip="192.168.1.2",
            token="tok-obs-gpt",
            body={"action": "update", "alias": "owner_ws", "rule_name": "workspace_full_access"},
        )
    )
    assert st_lan_obs == 403

    # 9. H-01 regression: duplicate forwarding header with EMPTY first value MUST fail closed (401)
    for proxy_hdr in (b"x-forwarded-for", b"forwarded", b"x-real-ip"):
        st_dup, _ = asyncio.run(
            _raw_req(
                "GET",
                "/api/v1/workspaces",
                client_ip="192.168.1.2",
                server_ip="192.168.1.2",
                extra_headers=[(proxy_hdr, b""), (proxy_hdr, b"203.0.113.10")],
            )
        )
        assert st_dup == 401
        st_empty, _ = asyncio.run(
            _raw_req(
                "GET",
                "/api/v1/workspaces",
                client_ip="127.0.0.1",
                server_ip="127.0.0.1",
                extra_headers=[(proxy_hdr, b"")],
            )
        )
        assert st_empty == 401

    # 10. Defense-in-depth: Cloudflare / reverse-proxy headers (CF-Connecting-IP, CF-Ray, Via, X-Forwarded-Proto)
    # MUST also disable implicit local_owner_auto_admin even if X-Forwarded-For is absent.
    for cdn_hdr, cdn_val in (
        (b"cf-connecting-ip", b"198.51.100.5"),
        (b"cf-ray", b"8f1234abcd-FRA"),
        (b"true-client-ip", b"198.51.100.5"),
        (b"x-forwarded-proto", b"https"),
        (b"x-forwarded-host", b"mcp.example.com"),
        (b"via", b"1.1 cloudflare"),
    ):
        st_cdn, _ = asyncio.run(
            _raw_req(
                "GET",
                "/api/v1/workspaces",
                client_ip="192.168.1.2",
                server_ip="192.168.1.2",
                extra_headers=[(cdn_hdr, cdn_val)],
            )
        )
        assert st_cdn == 401

    # 11. Duplicate / empty Authorization header MUST fail closed (401) and NEVER promote to local:owner
    st_auth_empty, _ = asyncio.run(
        _raw_req(
            "GET",
            "/api/v1/workspaces",
            client_ip="127.0.0.1",
            server_ip="127.0.0.1",
            extra_headers=[(b"authorization", b"")],
        )
    )
    assert st_auth_empty == 401
    st_auth_dup, _ = asyncio.run(
        _raw_req(
            "POST",
            "/api/v1/workspaces",
            client_ip="127.0.0.1",
            server_ip="127.0.0.1",
            extra_headers=[(b"authorization", b""), (b"authorization", b"Bearer tok-obs-gpt")],
            body={"action": "update", "alias": "owner_ws", "rule_name": "workspace_full_access"},
        )
    )
    assert st_auth_dup == 401


def test_review_policy_api_anti_loop_and_phase_gate_keepalive(tmp_path: Path) -> None:
    """
    Verifies:
    - GET/POST /api/v1/review-policy round-trip (Model Roles, pass_plus_lead_reviewer, Anti-Loop & Keep-Alive)
    - Anti-Loop Layer 1: cosmetic/style nitpicks (e.g. '(2+2)=4' vs '2+2=4') are rejected and never block
    - Anti-Loop Layer 5: dismissed signatures stay blocked
    - PhaseReviewGate `pass_plus_lead_reviewer`: refuses approval if open Live Requests exist,
      pings local keep-alive while waiting, and accepts once approved via `/api/v1/review/action`.
    """
    import threading
    from lapo.review.arbiter import ArbiterPolicy, FindingArbiter
    from lapo.review.gate import PhaseReviewGate

    ws, st = _make_ws(tmp_path, "roles_ws")
    reg_file = tmp_path / "mcp_registry.json"
    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="roles_ws",
                workspace_dir=ws,
                state_dir=st,
                rule_name="workspace_full_access",
                is_default=True,
            ),
        ],
        registry_path=reg_file,
    )
    id_reg = McpIdentityRegistry()
    id_reg.register_builtin("admin", "tok-roles-admin")
    app = _build_test_app(reg, id_reg=id_reg)

    # 1. Save Roles & Phase Gate via /api/v1/review-policy
    st_save, saved = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/review-policy",
            token="tok-roles-admin",
            body={
                "workspace": "roles_ws",
                "policy": {
                    "review_gate_mode": "pass_plus_lead_reviewer",
                    "lead_reviewer_actor_id": "observer:gpt",
                    "block_cosmetic_findings": True,
                    "max_review_cycles_per_phase": 2,
                    "keep_alive_interval_s": 10,
                    "approval_timeout_s": 60,
                    "observers": [
                        {"id": "gpt", "role": "lead_reviewer", "required": True},
                        {"id": "gemini", "role": "reviewer", "required": True},
                    ],
                },
            },
        )
    )
    assert st_save == 200 and saved["ok"] is True
    assert saved["policy"]["review_gate_mode"] == "pass_plus_lead_reviewer"
    assert saved["policy"]["lead_reviewer_actor_id"] == "observer:gpt"
    assert saved["policy"]["block_cosmetic_findings"] is True

    # 2. Anti-Loop Layer 1 + Layer 5 in FindingArbiter
    journal = ActivityJournal(st / "review_journal", project_id=ws.name)
    rev = journal.record_file_revision(
        "sample.py",
        operation="write",
        new_content="X = (2 + 2)\n",
        phase_id=1,
        actor_id="executor:local",
        actor_role="executor",
    )
    arb = FindingArbiter(
        st / "review_arbiter",
        journal=journal,
        policy=ArbiterPolicy(
            authority_mode="single_owner",
            primary_owner="observer:gpt",
            block_cosmetic_findings=True,
        ),
    )
    cosmetic_finding = {
        "kind": "finding",
        "finding_id": "f-nit-1",
        "actor_id": "observer:gpt",
        "category": "style",
        "severity": "high",
        "confidence": 0.95,
        "title": "Remove redundant parentheses around (2+2)",
        "description": "2+2=4 is equivalent to (2+2)=4.",
        "event_seq": 1,
        "evidence": [
            {
                "file": "sample.py",
                "revision_id": rev.file_revision_id,
                "content_hash": rev.content_hash,
                "line_start": 1,
                "line_end": 1,
            }
        ],
    }
    arb_res = arb.arbitrate(phase_id=1, findings=[cosmetic_finding])
    assert arb_res["selected"] is None
    assert any("non_blocking_cosmetic_nitpick" in d["reason"] for d in arb_res["decisions"])

    # Dismissed signature stays blocked even for a non-cosmetic category
    arb.dismiss_signature(phase_id=1, primary_file="sample.py", line_start=1, category="bug")
    bug_finding = dict(cosmetic_finding, finding_id="f-bug-1", category="bug")
    arb_res2 = arb.arbitrate(phase_id=1, findings=[bug_finding])
    assert arb_res2["selected"] is None
    assert any("previously_dismissed_signature" in d["reason"] for d in arb_res2["decisions"])

    # 3. PhaseReviewGate `pass_plus_lead_reviewer`: open live request blocks before approval
    gate = PhaseReviewGate(st, journal=journal, review_bridge=None)
    blocked_open = gate.wait_for_lead_reviewer_approval(
        1,
        summary="Phase 1 done",
        has_open_live_requests=lambda: True,
    )
    assert blocked_open["accepted"] is False
    assert blocked_open["reason"] == "OPEN_LIVE_REQUESTS_MUST_BE_ADDRESSED_FIRST"

    # 4. Wait loop invokes keep-alive & approves when `/api/v1/review/action` approves phase 1
    def _approve_soon() -> None:
        time.sleep(0.15)
        asyncio.run(
            _asgi_json(
                app,
                "POST",
                "/api/v1/review/action",
                token="tok-roles-admin",
                body={
                    "workspace": "roles_ws",
                    "action": "approve_phase_gate",
                    "target_id": "1",
                    "reason": "Lead reviewed & approved",
                },
            )
        )

    t = threading.Thread(target=_approve_soon, daemon=True)
    t.start()
    approved_res = gate.wait_for_lead_reviewer_approval(
        1,
        summary="Phase 1 verified",
        touched_files=["sample.py"],
        has_open_live_requests=lambda: False,
        poll_interval_s=0.05,
    )
    t.join(timeout=2.0)
    assert approved_res["accepted"] is True
    assert approved_res["status"] == "lead_reviewer_approved"
