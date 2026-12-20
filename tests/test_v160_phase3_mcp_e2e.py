"""MCP v2 E2E coverage for the Phase 3 observer tools and legacy surface isolation."""
from __future__ import annotations

import asyncio
import threading
import time
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from lapo.mcp.identities import McpIdentityRegistry
from lapo.mcp.server import build_streamable_http_app
from tests.test_v160_mcp_http_e2e import (
    _HAS_MCP_SDK_V2,
    _extract_payload,
    _open_http_mcp_client,
    _pick_free_port,
)


@pytest.mark.skipif(not _HAS_MCP_SDK_V2, reason="Run this test in .venv_mcp with MCP SDK v2.")
def test_phase3_tools_are_registered_for_authenticated_observers_only() -> None:
    import uvicorn

    phase3_tools = {
        "lapo_get_activity",
        "lapo_get_file_revision",
        "lapo_get_file_diff",
        "lapo_submit_review_finding",
        "lapo_post_review_message",
        "lapo_get_review_board",
        "lapo_suggest_live_request",
    }

    with TemporaryDirectory() as td:
        workspace = Path(td)
        identities = McpIdentityRegistry()
        identities.register_builtin("observer:gpt", "tok-observer-gpt")
        identities.register_builtin("observer:gemini", "tok-observer-gemini")

        port = _pick_free_port()
        app, _ = build_streamable_http_app(
            workspace,
            host="127.0.0.1",
            streamable_http_path="/mcp",
            primary_rule="workspace_full_access",
            identity_registry=identities,
            allowed_client_ips=("127.0.0.1",),
            log_level="ERROR",
        )
        uv_server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
        )
        thread = threading.Thread(target=uv_server.run, daemon=True)
        thread.start()
        deadline = time.time() + 10.0
        while not uv_server.started and time.time() < deadline:
            time.sleep(0.05)
        assert uv_server.started, "Phase 3 MCP server failed to start."

        url = f"http://127.0.0.1:{port}/mcp"
        try:
            async def _scenario() -> None:
                async with _open_http_mcp_client(url, {"Authorization": "Bearer tok-observer-gpt"}) as gpt:
                    listing = await gpt.list_tools()
                    names = {tool.name for tool in listing.tools}
                    assert phase3_tools.issubset(names)

                    caps = _extract_payload(await gpt.call_tool("lapo_get_capabilities", {}))
                    assert caps["capabilities"]["review_room"] is True
                    assert caps["capabilities"]["observer_review_tools"] is True
                    assert caps["actor"]["actor_id"] == "observer:gpt"

                    denied = _extract_payload(
                        await gpt.call_tool(
                            "lapo_write_file",
                            {"path": "observer-must-not-write.txt", "content": "blocked", "approved": True},
                        )
                    )
                    assert denied["ok"] is False
                    assert denied["status"] == "denied"

                    complete_gpt = _extract_payload(
                        await gpt.call_tool(
                            "lapo_submit_review_finding",
                            {"idempotency_key": "gpt-independent-pass", "no_findings": True, "review_complete": True},
                        )
                    )
                    assert complete_gpt["ok"] is True

                async with _open_http_mcp_client(url, {"Authorization": "Bearer tok-observer-gemini"}) as gemini:
                    complete_gemini = _extract_payload(
                        await gemini.call_tool(
                            "lapo_submit_review_finding",
                            {"idempotency_key": "gemini-independent-pass", "no_findings": True, "review_complete": True},
                        )
                    )
                    assert complete_gemini["ok"] is True

                    board = _extract_payload(await gemini.call_tool("lapo_get_review_board", {}))
                    assert board["review_stage"] == "cross_review"

                    posted = _extract_payload(
                        await gemini.call_tool(
                            "lapo_post_review_message",
                            {
                                "message": "Independent review pass complete.",
                                "idempotency_key": "gemini-shared-message",
                                "scope": "shared",
                            },
                        )
                    )
                    assert posted["ok"] is True

                async with _open_http_mcp_client(url, {"Authorization": "Bearer tok-observer-gpt"}) as gpt:
                    board = _extract_payload(await gpt.call_tool("lapo_get_review_board", {}))
                    assert any(
                        message.get("actor_id") == "observer:gemini"
                        for message in board.get("messages", [])
                    )

            asyncio.run(_scenario())
        finally:
            uv_server.should_exit = True
            thread.join(timeout=5.0)


@pytest.mark.skipif(not _HAS_MCP_SDK_V2, reason="Run this test in .venv_mcp with MCP SDK v2.")
def test_phase3_tools_are_not_registered_for_executor_only_registry() -> None:
    import uvicorn

    phase3_tools = {
        "lapo_get_activity",
        "lapo_get_file_revision",
        "lapo_get_file_diff",
        "lapo_submit_review_finding",
        "lapo_post_review_message",
        "lapo_get_review_board",
        "lapo_suggest_live_request",
    }
    with TemporaryDirectory() as td:
        identities = McpIdentityRegistry()
        identities.register_builtin("executor:local", "tok-executor-only")
        port = _pick_free_port()
        app, _ = build_streamable_http_app(
            Path(td),
            host="127.0.0.1",
            streamable_http_path="/mcp",
            primary_rule="workspace_full_access",
            identity_registry=identities,
            allowed_client_ips=("127.0.0.1",),
            log_level="ERROR",
        )
        uv_server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
        )
        thread = threading.Thread(target=uv_server.run, daemon=True)
        thread.start()
        deadline = time.time() + 10.0
        while not uv_server.started and time.time() < deadline:
            time.sleep(0.05)
        assert uv_server.started, "Executor-only MCP server failed to start."
        try:
            async def _scenario() -> None:
                async with _open_http_mcp_client(
                    f"http://127.0.0.1:{port}/mcp",
                    {"Authorization": "Bearer tok-executor-only"},
                ) as client:
                    listing = await client.list_tools()
                    names = {tool.name for tool in listing.tools}
                    assert not (phase3_tools & names)
                    caps = _extract_payload(await client.call_tool("lapo_get_capabilities", {}))
                    assert caps["capabilities"]["review_room"] is False
                    assert caps["capabilities"]["observer_review_tools"] is False

            asyncio.run(_scenario())
        finally:
            uv_server.should_exit = True
            thread.join(timeout=5.0)


@pytest.mark.skipif(not _HAS_MCP_SDK_V2, reason="Run this test in .venv_mcp with MCP SDK v2.")
def test_streamable_http_loads_vault_identities_and_hot_revokes_without_restart() -> None:
    import httpx2
    import uvicorn
    from lapo.mcp.credentials import CredentialStore

    with TemporaryDirectory() as td:
        root = Path(td)
        workspace = root / "workspace"
        workspace.mkdir()
        vault_path = root / "credentials" / "vault.json"

        store = CredentialStore(vault_path, forbidden_workspace_dirs=[workspace])
        store.set_secret(
            "mcp_tokens",
            "observer:gpt",
            "tok-vault-gpt-initial",
            metadata={"actor_id": "observer:gpt", "role": "observer"},
        )
        store.set_secret(
            "mcp_tokens",
            "observer:gemini",
            "tok-vault-gemini-initial",
            metadata={"actor_id": "observer:gemini", "role": "observer"},
        )
        store.set_secret(
            "provider_api_keys",
            "openai",
            "sk-provider-secret-never-mcp",
            metadata={"provider": "openai"},
        )

        port = _pick_free_port()
        app, _ = build_streamable_http_app(
            workspace,
            host="127.0.0.1",
            streamable_http_path="/mcp",
            primary_rule="workspace_full_access",
            auth_tokens=("legacy-admin-fallback",),
            credential_vault_path=vault_path,
            allowed_client_ips=("127.0.0.1",),
            log_level="ERROR",
        )
        uv_server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
        )
        thread = threading.Thread(target=uv_server.run, daemon=True)
        thread.start()
        deadline = time.time() + 10.0
        while not uv_server.started and time.time() < deadline:
            time.sleep(0.05)
        assert uv_server.started, "Vault-backed MCP server failed to start."

        url = f"http://127.0.0.1:{port}/mcp"
        try:
            async def _scenario() -> None:
                # 1. Vault observer token activates Phase 3 tools and authenticates as observer:gpt
                async with _open_http_mcp_client(url, {"Authorization": "Bearer tok-vault-gpt-initial"}) as gpt:
                    names = {tool.name for tool in (await gpt.list_tools()).tools}
                    assert "lapo_get_review_board" in names
                    caps = _extract_payload(await gpt.call_tool("lapo_get_capabilities", {}))
                    assert caps["actor"]["actor_id"] == "observer:gpt"
                    assert caps["write_tools_enabled"] is False

                # 2. Legacy token still coexists as external_mcp_client
                async with _open_http_mcp_client(url, {"Authorization": "Bearer legacy-admin-fallback"}) as legacy:
                    caps = _extract_payload(await legacy.call_tool("lapo_get_capabilities", {}))
                    assert caps["actor"]["actor_id"] == "external_mcp_client"

                # 3. Provider API key is strictly rejected (401)
                async with httpx2.AsyncClient(timeout=5.0) as raw:
                    r_api = await raw.post(
                        url,
                        headers={"Authorization": "Bearer sk-provider-secret-never-mcp"},
                        json={},
                    )
                    assert r_api.status_code == 401

                # 4. Live token rotation in vault invalidates old token and activates new token
                rotated_tok, _ = store.rotate_secret("mcp_tokens", "observer:gpt")
                async with httpx2.AsyncClient(timeout=5.0) as raw:
                    r_old = await raw.post(
                        url,
                        headers={"Authorization": "Bearer tok-vault-gpt-initial"},
                        json={},
                    )
                    assert r_old.status_code == 401
                async with _open_http_mcp_client(url, {"Authorization": f"Bearer {rotated_tok}"}) as gpt_rot:
                    caps = _extract_payload(await gpt_rot.call_tool("lapo_get_capabilities", {}))
                    assert caps["actor"]["actor_id"] == "observer:gpt"

                # 5. Live revocation in vault immediately blocks observer:gemini
                assert store.revoke_secret("mcp_tokens", "observer:gemini", reason="hot_revoke_test")
                async with httpx2.AsyncClient(timeout=5.0) as raw:
                    r_rev = await raw.post(
                        url,
                        headers={"Authorization": "Bearer tok-vault-gemini-initial"},
                        json={},
                    )
                    assert r_rev.status_code == 401

            asyncio.run(_scenario())
        finally:
            uv_server.should_exit = True
            thread.join(timeout=5.0)
