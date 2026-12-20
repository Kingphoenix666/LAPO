"""
Regression suite for Contract 1.1 IDE Runtime API & Live Multi-Workspace Management:
- Live add / update / remove workspaces with atomic `mcp_registry.json` persistence & hot-reload
- Workspace runtime settings read/update + encrypted API key storage in CredentialStore (never returned in plaintext)
- Observer hard-denial on `/api/v1/workspaces` (POST), `/api/v1/settings`, and `/api/v1/prompt/run`
- Headless Prompt Runner (`ask` mode end-to-end with mocked StrataAdapter) + status polling
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import patch

from lapo.config import RuntimeConfig, StateStorageConfig
from lapo.mcp.credentials import CredentialStore
from lapo.mcp.events_stream import ActivitySseRouter
from lapo.mcp.http_auth import BearerTokenAuthMiddleware
from lapo.mcp.identities import McpIdentityRegistry
from lapo.mcp.policies import McpWorkspaceEntry
from lapo.mcp.registry import MultiWorkspaceMcpRegistry
from lapo.adapters.strata_adapter import ChatCompletionResult


def _make_ws(root: Path, name: str) -> Tuple[Path, Path]:
    ws = root / name
    st = root / f"{name}_state"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    return ws, st


async def _asgi_json(
    app: Any,
    method: str,
    path: str,
    *,
    token: str,
    query: str = "",
    body: Dict[str, Any] | None = None,
) -> Tuple[int, Dict[str, Any]]:
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    sent_body = False
    headers = [(b"authorization", f"Bearer {token}".encode("utf-8"))]
    if body is not None:
        headers.append((b"content-type", b"application/json"))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query.encode("utf-8"),
        "headers": headers,
        "client": ("127.0.0.1", 5570),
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


def test_multi_workspace_live_add_update_remove_and_observer_denial(tmp_path: Path) -> None:
    ws1, st1 = _make_ws(tmp_path, "proj_one")
    ws2, _ = _make_ws(tmp_path, "proj_two")
    reg_file = tmp_path / "mcp_registry.json"
    vault_file = tmp_path / "vault.json"

    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="proj_one",
                workspace_dir=ws1,
                state_dir=st1,
                rule_name="workspace_full_access",
                is_default=True,
            )
        ],
        registry_path=reg_file,
    )
    id_reg = McpIdentityRegistry()
    id_reg.register_builtin("admin", "tok-admin-ide")
    id_reg.register_builtin("observer:gpt", "tok-obs-ide")

    async def _fallback(_s, _r, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"not found", "more_body": False})

    router = ActivitySseRouter(_fallback, registry=reg, identity_registry=id_reg, credential_vault_path=vault_file)
    app = BearerTokenAuthMiddleware(router, identity_registry=id_reg, require_auth=True, allow_legacy_tokens=False)

    # Observer is strictly denied workspace mutation
    st_obs, data_obs = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-obs-ide",
            body={"action": "add", "workspace_dir": str(ws2), "alias": "proj_two"},
        )
    )
    assert st_obs == 403
    assert data_obs["ok"] is False

    # Admin registers second workspace live -> persisted to mcp_registry.json
    st_add, data_add = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-admin-ide",
            body={"action": "add", "workspace_dir": str(ws2), "alias": "proj_two", "rule_name": "approval_first"},
        )
    )
    assert st_add == 200 and data_add["ok"] is True
    assert data_add["total_workspaces"] == 2
    assert reg_file.is_file()

    # Admin updates rule and sets proj_two as default
    st_upd, data_upd = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-admin-ide",
            body={"action": "update", "alias": "proj_two", "rule_name": "workspace_full_access", "set_default": True},
        )
    )
    assert st_upd == 200 and data_upd["ok"] is True
    assert data_upd["default_workspace"] == "proj_two"

    # Admin removes proj_two -> default falls back cleanly to proj_one
    st_rem, data_rem = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token="tok-admin-ide",
            body={"action": "remove", "alias": "proj_two"},
        )
    )
    assert st_rem == 200 and data_rem["ok"] is True
    assert data_rem["default_workspace"] == "proj_one"
    assert data_rem["total_workspaces"] == 1


def test_runtime_settings_encrypted_api_key_and_headless_ask_prompt(tmp_path: Path) -> None:
    ws1, st1 = _make_ws(tmp_path, "ide_proj")
    (ws1 / "hello.py").write_text("print('hello')\n", encoding="utf-8")
    vault_file = tmp_path / "vault.json"

    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="ide_proj",
                workspace_dir=ws1,
                state_dir=st1,
                rule_name="workspace_full_access",
                is_default=True,
            )
        ]
    )
    id_reg = McpIdentityRegistry()
    id_reg.register_builtin("admin", "tok-admin-run")
    id_reg.register_builtin("observer:gemini", "tok-obs-run")

    async def _fallback(_s, _r, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"not found", "more_body": False})

    router = ActivitySseRouter(_fallback, registry=reg, identity_registry=id_reg, credential_vault_path=vault_file)
    app = BearerTokenAuthMiddleware(router, identity_registry=id_reg, require_auth=True, allow_legacy_tokens=False)

    # Observer is denied reading/writing runtime settings and running prompts
    st_obs_s, _ = asyncio.run(_asgi_json(app, "GET", "/api/v1/settings", token="tok-obs-run", query="workspace=ide_proj"))
    assert st_obs_s == 403
    st_obs_p, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/prompt/run",
            token="tok-obs-run",
            body={"workspace": "ide_proj", "mode": "ask", "prompt": "hi"},
        )
    )
    assert st_obs_p == 403

    # Admin updates model, context, and encrypted API key (never returned in plaintext)
    secret_key = "sk-test-lapo-encrypted-key-9999"
    st_save, data_save = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/settings",
            token="tok-admin-run",
            body={
                "workspace": "ide_proj",
                "settings": {
                    "model_name": "qwen3-coder-30b",
                    "context_setting": "64k",
                    "reasoning_effort": "medium",
                    "api_key": secret_key,
                },
            },
        )
    )
    assert st_save == 200 and data_save["ok"] is True
    assert data_save["settings"]["model_name"] == "qwen3-coder-30b"
    assert data_save["settings"]["has_api_key"] is True
    assert secret_key not in json.dumps(data_save)

    # Verify API key is genuinely stored in CredentialStore (and NOT in project_settings.json)
    store = CredentialStore(vault_file, forbidden_workspace_dirs=[ws1])
    assert store.get_secret("provider_api_keys", "ws_executor_ide_proj") == secret_key
    proj_settings_text = (st1 / "project_settings.json").read_text(encoding="utf-8")
    assert secret_key not in proj_settings_text

    # Headless Ask prompt executes against StrataAdapter and returns answer via /api/v1/prompt/status
    fake_res = ChatCompletionResult(
        message={"role": "assistant", "content": "Workspace ide_proj contains hello.py."},
        finish_reason="stop",
    )
    with patch("lapo.mcp.prompt_runner.StrataAdapter.chat_completion", return_value=fake_res):
        st_run, data_run = asyncio.run(
            _asgi_json(
                app,
                "POST",
                "/api/v1/prompt/run",
                token="tok-admin-run",
                body={
                    "workspace": "ide_proj",
                    "mode": "ask",
                    "prompt": "What files are in this project?",
                    "idempotency_key": "ask-idem-1",
                },
            )
        )
        assert st_run == 200 and data_run["ok"] is True

        deadline = time.time() + 5.0
        final_status: Dict[str, Any] = {}
        while time.time() < deadline:
            _, st_data = asyncio.run(
                _asgi_json(app, "GET", "/api/v1/prompt/status", token="tok-admin-run", query="workspace=ide_proj")
            )
            final_status = st_data.get("run") or {}
            if not final_status.get("running"):
                break
            time.sleep(0.05)

        assert final_status.get("status") == "completed"
        assert "hello.py" in str(final_status.get("last_answer") or "")
