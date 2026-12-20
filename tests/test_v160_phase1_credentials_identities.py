"""
Phase 1 tests for LAPO Multi-Agent Supervision Upgrade:
- Encrypted out-of-workspace CredentialStore (Windows DPAPI + POSIX 0600 fallback,
  category separation, rotation, revocation, secret-free audit log)
- Multi-Identity & Observer Session Registry (McpPrincipal, McpIdentityRegistry,
  contextvars isolation, expiration, revocation)
- Hard role-level observer guardrails (observer denied write/patch/delete/checks
  even on `workspace_full_access`) and per-principal workspace scoping
- Versioned MCP contract (`lapo_contract: "1.0"`) & `lapo_get_capabilities`
- Pure ASGI multi-identity Bearer auth middleware + optional Streamable HTTP E2E
  (runs in `.venv_mcp` when MCP SDK v2 is installed)
"""

from __future__ import annotations

import asyncio
import importlib.util
import inspect
import json
import socket
import threading
import time
import unittest
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from lapo.mcp.credentials import CredentialStore
from lapo.mcp.http_auth import BearerTokenAuthMiddleware
from lapo.mcp.identities import (
    MCP_ROLE_EXECUTOR,
    MCP_ROLE_OBSERVER,
    McpIdentityRegistry,
    McpPrincipal,
    bind_mcp_principal,
    get_current_mcp_principal,
    make_builtin_principal,
)
from lapo.mcp.policies import McpWorkspaceEntry, resolve_rule_profile
from lapo.mcp.registry import MultiWorkspaceMcpRegistry
from lapo.mcp.service import LAPO_MCP_CONTRACT_VERSION, LapoMcpService
from tests.test_v160_mcp_service import _seed_workspace

_LOOPBACK_HOST = "127.0.0.1"


def _has_mcp_sdk_v2() -> bool:
    if importlib.util.find_spec("mcp") is None:
        return False
    try:
        import httpx2  # noqa: F401
        import mcp
        import uvicorn  # noqa: F401
        from mcp.server import MCPServer  # noqa: F401

        return hasattr(mcp, "Client")
    except Exception:
        return False


_HAS_MCP_SDK_V2 = _has_mcp_sdk_v2()


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((_LOOPBACK_HOST, 0))
        return int(s.getsockname()[1])


def _extract_payload(result) -> dict:
    if getattr(result, "is_error", False) or getattr(result, "isError", False):
        raise AssertionError(f"MCP tool returned error: {result!r}")
    sc = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
    if isinstance(sc, dict):
        if set(sc.keys()) == {"result"} and isinstance(sc["result"], dict):
            return sc["result"]
        return sc
    for item in getattr(result, "content", None) or []:
        txt = getattr(item, "text", None)
        if isinstance(txt, str) and txt.strip():
            return json.loads(txt)
    raise AssertionError(f"Could not extract payload from: {result!r}")


@asynccontextmanager
async def _open_http_mcp_client(url: str, headers: dict[str, str]):
    import httpx2
    import mcp
    from mcp.client.streamable_http import StreamableHTTPTransport, streamable_http_client

    async with httpx2.AsyncClient(headers=headers, timeout=30.0) as http_client:
        sig = inspect.signature(StreamableHTTPTransport.__init__)
        kwargs = {}
        if "http_client" in sig.parameters:
            kwargs["http_client"] = http_client
        elif "client" in sig.parameters:
            kwargs["client"] = http_client
        transport = StreamableHTTPTransport(url, **kwargs)
        try:
            async with mcp.Client(transport) as client:
                yield client
                return
        except TypeError:
            pass
        async with streamable_http_client(url, http_client=http_client) as streams:
            read_stream, write_stream = streams[0], streams[1]
            from mcp.client.session import ClientSession

            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                yield session


class TestPhase1CredentialStore(unittest.TestCase):
    def test_refuses_vault_inside_project_workspace(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td) / "my_project"
            ws.mkdir()
            with self.assertRaises(ValueError):
                CredentialStore(ws / "vault.json", forbidden_workspace_dirs=[ws])

    def test_category_separation_encryption_rotation_revocation_and_audit(self) -> None:
        with TemporaryDirectory() as td:
            vault_path = Path(td) / "credentials" / "vault.json"
            store = CredentialStore(vault_path)

            mcp_secret = "lapo_mcp_obs_gpt_super_secret_token_001"
            api_secret = "sk-provider-openai-super-secret-key-002"

            rec_mcp = store.set_secret(
                "mcp_tokens",
                "observer:gpt",
                mcp_secret,
                metadata={"role": "observer", "api_key": "should_be_stripped"},
            )
            rec_api = store.set_secret(
                "provider_api_keys",
                "observer:gpt",
                api_secret,
                metadata={"provider": "openai"},
            )

            self.assertEqual(rec_mcp.category, "mcp_tokens")
            self.assertEqual(rec_api.category, "provider_api_keys")
            self.assertNotIn("api_key", rec_mcp.metadata)
            self.assertEqual(rec_mcp.metadata.get("role"), "observer")

            # Strict separation: same key_id in two categories holds distinct secrets
            self.assertEqual(store.get_secret("mcp_tokens", "observer:gpt"), mcp_secret)
            self.assertEqual(store.get_secret("provider_api_keys", "observer:gpt"), api_secret)
            self.assertTrue(store.verify_secret("mcp_tokens", "observer:gpt", mcp_secret))
            self.assertFalse(store.verify_secret("mcp_tokens", "observer:gpt", api_secret))

            # Plaintext secrets must never appear on disk in vault or audit log
            vault_disk = vault_path.read_text(encoding="utf-8")
            audit_disk = store.audit_log_path.read_text(encoding="utf-8")
            self.assertNotIn(mcp_secret, vault_disk)
            self.assertNotIn(api_secret, vault_disk)
            self.assertNotIn(mcp_secret, audit_disk)
            self.assertNotIn(api_secret, audit_disk)

            # Invalid category rejected
            with self.assertRaises(ValueError):
                store.set_secret("unknown_bucket", "k", "v")

            # Rotation invalidates old token and increments rotated_count
            new_tok, rot_rec = store.rotate_secret("mcp_tokens", "observer:gpt")
            self.assertNotEqual(new_tok, mcp_secret)
            self.assertEqual(rot_rec.rotated_count, 1)
            self.assertFalse(store.verify_secret("mcp_tokens", "observer:gpt", mcp_secret))
            self.assertTrue(store.verify_secret("mcp_tokens", "observer:gpt", new_tok))

            # Revocation scrubs ciphertext and blocks retrieval
            revoked = store.revoke_secret("mcp_tokens", "observer:gpt", reason="compromised")
            self.assertTrue(revoked)
            self.assertIsNone(store.get_secret("mcp_tokens", "observer:gpt"))
            self.assertFalse(store.verify_secret("mcp_tokens", "observer:gpt", new_tok))
            raw_after = json.loads(vault_path.read_text(encoding="utf-8"))
            self.assertEqual(raw_after["categories"]["mcp_tokens"]["observer:gpt"]["ciphertext"], "")
            self.assertTrue(raw_after["categories"]["mcp_tokens"]["observer:gpt"]["revoked"])

            # Safe listing never exposes secrets
            records = store.list_records()
            self.assertEqual(len(records), 2)
            self.assertNotIn("ciphertext", json.dumps(records))
            self.assertNotIn(api_secret, json.dumps(records))

            # Audit log tracks set, rotate, revoke with zero plaintext
            audit_entries = store.read_audit_log()
            actions = [e["action"] for e in audit_entries]
            self.assertEqual(actions, ["set", "set", "rotate", "revoke"])
            self.assertNotIn(new_tok, store.audit_log_path.read_text(encoding="utf-8"))

    def test_posix_backend_roundtrip(self) -> None:
        with TemporaryDirectory() as td:
            store = CredentialStore(Path(td) / "vault.json", force_backend="posix_mode_0600")
            store.set_secret("provider_api_keys", "gemini", "AIza-test-secret-value")
            self.assertEqual(store.get_secret("provider_api_keys", "gemini"), "AIza-test-secret-value")


class TestPhase1IdentitiesAndGuardrails(unittest.TestCase):
    def test_observer_principal_strips_mutating_permissions(self) -> None:
        obs = McpPrincipal(
            actor_id="observer:gpt",
            role=MCP_ROLE_OBSERVER,
            permissions=("observe_project", "write_workspace", "run_terminal", "change_phase"),
        )
        self.assertTrue(obs.is_observer())
        self.assertTrue(obs.has_permission("observe_project"))
        self.assertFalse(obs.has_permission("write_workspace"))
        self.assertFalse(obs.has_permission("run_terminal"))
        self.assertFalse(obs.has_permission("change_phase"))

    def test_identity_registry_auth_expiry_revocation_and_vault_loading(self) -> None:
        with TemporaryDirectory() as td:
            store = CredentialStore(Path(td) / "vault.json")
            store.set_secret("mcp_tokens", "obs_gpt", "tok-gpt-123")
            store.set_secret("mcp_tokens", "obs_gem", "tok-gem-456")
            store.revoke_secret("mcp_tokens", "obs_gem")

            reg = McpIdentityRegistry()
            loaded = reg.load_from_credential_store(
                store,
                [
                    {"key_id": "obs_gpt", "actor_id": "observer:gpt", "role": MCP_ROLE_OBSERVER},
                    {"key_id": "obs_gem", "actor_id": "observer:gemini", "role": MCP_ROLE_OBSERVER},
                ],
            )
            self.assertEqual(loaded, 1)
            p = reg.authenticate_token("tok-gpt-123")
            self.assertIsNotNone(p)
            self.assertEqual(p.actor_id, "observer:gpt")
            self.assertEqual(p.role, MCP_ROLE_OBSERVER)
            self.assertIsNone(reg.authenticate_token("tok-gem-456"))

            # Ack cursor tracking
            self.assertTrue(reg.update_ack_cursor("observer:gpt", 42))
            self.assertTrue(reg.update_ack_cursor("observer:gpt", 10))  # monotonic
            listed = reg.list_identities()
            self.assertEqual(listed[0]["last_ack_event_seq"], 42)
            self.assertEqual(listed[0]["auth_count"], 1)

            # Expired identity rejected
            past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
            reg.register_identity(
                actor_id="observer:expired",
                role=MCP_ROLE_OBSERVER,
                token="tok-expired",
                expires_utc=past,
            )
            self.assertIsNone(reg.authenticate_token("tok-expired"))

            # Revoke actor immediately blocks token
            self.assertEqual(reg.revoke_actor("observer:gpt"), 1)
            self.assertIsNone(reg.authenticate_token("tok-gpt-123"))

    def test_vault_auto_load_category_isolation_and_live_hot_reload(self) -> None:
        with TemporaryDirectory() as td:
            store = CredentialStore(Path(td) / "vault.json")
            store.set_secret(
                "mcp_tokens",
                "observer:gpt",
                "tok-vault-gpt-v1",
                metadata={
                    "actor_id": "observer:gpt",
                    "role": MCP_ROLE_OBSERVER,
                    "permissions": ["observe_project", "write_workspace"],
                },
            )
            store.set_secret(
                "mcp_tokens",
                "observer:gemini",
                "tok-vault-gem-v1",
                metadata={"actor_id": "observer:gemini", "role": MCP_ROLE_OBSERVER},
            )
            # Malformed role entry must fail closed without blocking valid entries
            store.set_secret(
                "mcp_tokens",
                "bad_entry",
                "tok-bad-role",
                metadata={"actor_id": "bad:actor", "role": "super_root"},
            )
            # Provider API keys must NEVER authenticate as MCP identities
            store.set_secret(
                "provider_api_keys",
                "openai",
                "sk-provider-must-not-auth",
                metadata={"provider": "openai"},
            )

            reg = McpIdentityRegistry()
            loaded = reg.attach_credential_store(store, reload_now=True)
            self.assertEqual(loaded, 2)

            p_gpt = reg.authenticate_token("tok-vault-gpt-v1")
            self.assertIsNotNone(p_gpt)
            self.assertEqual(p_gpt.actor_id, "observer:gpt")
            self.assertEqual(p_gpt.role, MCP_ROLE_OBSERVER)
            self.assertFalse(p_gpt.has_permission("write_workspace"))
            self.assertIsNone(reg.authenticate_token("tok-bad-role"))
            self.assertIsNone(reg.authenticate_token("sk-provider-must-not-auth"))

            # Live rotation takes effect on next auth without restarting registry
            new_gpt_tok, _ = store.rotate_secret("mcp_tokens", "observer:gpt")
            self.assertIsNone(reg.authenticate_token("tok-vault-gpt-v1"))
            p_gpt_new = reg.authenticate_token(new_gpt_tok)
            self.assertIsNotNone(p_gpt_new)
            self.assertEqual(p_gpt_new.actor_id, "observer:gpt")

            # Live revocation immediately invalidates observer:gemini
            self.assertTrue(store.revoke_secret("mcp_tokens", "observer:gemini", reason="test"))
            self.assertIsNone(reg.authenticate_token("tok-vault-gem-v1"))

    def test_observer_hard_denied_write_and_checks_even_on_workspace_full_access(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td)
            _seed_workspace(ws)
            full_rule = resolve_rule_profile("workspace_full_access")
            obs = make_builtin_principal("observer:gpt")

            svc = LapoMcpService(ws, rule_profile=full_rule, principal=obs, workspace_alias="proj_a")

            caps = svc.get_capabilities()
            self.assertTrue(caps["ok"])
            self.assertEqual(caps["lapo_contract"], LAPO_MCP_CONTRACT_VERSION)
            self.assertFalse(caps["write_tools_enabled"])
            self.assertFalse(caps["checks_enabled"])
            self.assertEqual(caps["actor"]["actor_id"], "observer:gpt")
            self.assertEqual(caps["actor"]["role"], MCP_ROLE_OBSERVER)
            self.assertNotIn("lapo_write_file", caps["effective_allowed_tools"])
            self.assertNotIn("lapo_run_checks", caps["effective_allowed_tools"])

            status = svc.get_status()
            self.assertEqual(status["lapo_contract"], LAPO_MCP_CONTRACT_VERSION)
            self.assertFalse(status["mcp_policy"]["write_tools_enabled"])
            self.assertFalse(status["mcp_policy"]["allow_checks"])
            self.assertEqual(status["mcp_policy"]["actor"]["actor_id"], "observer:gpt")

            # Read-only operations still work
            rd = svc.read_file("src/math_ops.py")
            self.assertTrue(rd["ok"])

            # Mutating and execution tools are strictly denied even with approved=True
            for res in (
                svc.write_file("new_file.py", "print(1)\n", approved=True),
                svc.patch_file("src/math_ops.py", "a + b", "a - b", approved=True),
                svc.delete_file("test_math_ops.py", approved=True),
                svc.run_checks(phase_id=1, approved=True),
            ):
                self.assertFalse(res["ok"])
                self.assertEqual(res["status"], "denied")
                self.assertEqual(res.get("role"), MCP_ROLE_OBSERVER)

            # Meanwhile an executor principal on the same workspace_full_access rule CAN write
            exec_p = make_builtin_principal("executor:local")
            exec_svc = LapoMcpService(ws, rule_profile=full_rule, principal=exec_p, workspace_alias="proj_a")
            wr = exec_svc.write_file("created_by_executor.txt", "hello\n", approved=True)
            self.assertTrue(wr["ok"])
            self.assertTrue((ws / "created_by_executor.txt").is_file())

    def test_sec01_non_observer_principal_permissions_enforced_under_full_access(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td)
            _seed_workspace(ws)
            full_rule = resolve_rule_profile("workspace_full_access")
            ro_rule = resolve_rule_profile("read_only")

            # 1) Non-observer identity with read-only permissions cannot escalate under workspace_full_access.
            ro_member = McpPrincipal(
                actor_id="member:alice",
                role="external_mcp_client",
                permissions=("observe_project", "read_source"),
                is_legacy_token=False,
            )
            svc_ro = LapoMcpService(ws, rule_profile=full_rule, principal=ro_member, workspace_alias="proj_a")
            caps_ro = svc_ro.get_capabilities()
            self.assertTrue(caps_ro["ok"])
            self.assertFalse(caps_ro["write_tools_enabled"])
            self.assertFalse(caps_ro["checks_enabled"])
            self.assertNotIn("lapo_write_file", caps_ro["effective_allowed_tools"])
            self.assertNotIn("lapo_patch_file", caps_ro["effective_allowed_tools"])
            self.assertNotIn("lapo_delete_file", caps_ro["effective_allowed_tools"])
            self.assertNotIn("lapo_run_checks", caps_ro["effective_allowed_tools"])
            self.assertTrue(svc_ro.read_file("src/math_ops.py")["ok"])
            for res in (
                svc_ro.write_file("escalated.py", "x=1\n", approved=True),
                svc_ro.patch_file("test_math_ops.py", "add(2, 3)", "add(2, 4)", approved=True),
                svc_ro.delete_file("test_math_ops.py", approved=True),
                svc_ro.run_checks(phase_id=1, approved=True),
            ):
                self.assertFalse(res["ok"])
                self.assertEqual(res["status"], "denied")

            # 2) Executor missing `run_checks` can write, but cannot invoke `lapo_run_checks`.
            write_only_exec = McpPrincipal(
                actor_id="executor:writer",
                role=MCP_ROLE_EXECUTOR,
                permissions=("observe_project", "read_source", "write_workspace"),
                is_legacy_token=False,
            )
            svc_wo = LapoMcpService(ws, rule_profile=full_rule, principal=write_only_exec, workspace_alias="proj_a")
            self.assertTrue(svc_wo.get_capabilities()["write_tools_enabled"])
            self.assertFalse(svc_wo.get_capabilities()["checks_enabled"])
            self.assertTrue(svc_wo.write_file("allowed.txt", "ok\n", approved=True)["ok"])
            chk_denied = svc_wo.run_checks(phase_id=1, approved=True)
            self.assertFalse(chk_denied["ok"])
            self.assertEqual(chk_denied["status"], "denied")

            # 3) Built-in executor (has write_workspace + run_checks) is still restricted by read_only workspace rule.
            builtin_exec = make_builtin_principal("executor:local")
            svc_ro_ws = LapoMcpService(ws, rule_profile=ro_rule, principal=builtin_exec, workspace_alias="proj_a")
            self.assertFalse(svc_ro_ws.get_capabilities()["write_tools_enabled"])
            self.assertFalse(svc_ro_ws.write_file("blocked_by_ws.txt", "no\n", approved=True)["ok"])

            # 4) Legacy single-token operator client stays governed by workspace rule for backward compatibility.
            legacy = make_builtin_principal("external_mcp_client", is_legacy_token=True)
            svc_legacy = LapoMcpService(ws, rule_profile=full_rule, principal=legacy, workspace_alias="proj_a")
            self.assertTrue(svc_legacy.get_capabilities()["write_tools_enabled"])
            self.assertTrue(svc_legacy.write_file("legacy_ok.txt", "ok\n", approved=True)["ok"])

            # 5) Explicit empty permissions=() and unknown-only permissions fail closed (never inherit defaults).
            empty_p = McpPrincipal(actor_id="member:empty", role=MCP_ROLE_EXECUTOR, permissions=())
            self.assertEqual(empty_p.permissions, ())
            svc_empty = LapoMcpService(ws, rule_profile=full_rule, principal=empty_p, workspace_alias="proj_a")
            self.assertFalse(svc_empty.get_capabilities()["write_tools_enabled"])
            self.assertFalse(svc_empty.read_file("src/math_ops.py")["ok"])
            self.assertEqual(svc_empty.write_file("nope.txt", "x\n", approved=True)["status"], "denied")

            unknown_p = McpPrincipal(actor_id="member:unk", role=MCP_ROLE_EXECUTOR, permissions=("nonexistent_perm",))
            svc_unk = LapoMcpService(ws, rule_profile=full_rule, principal=unknown_p, workspace_alias="proj_a")
            self.assertEqual(svc_unk.write_file("nope2.txt", "x\n", approved=True)["status"], "denied")
            self.assertEqual(svc_unk.run_checks(phase_id=1, approved=True)["status"], "denied")

            # 6) Identity with write_workspace is still blocked outside write_allow_globs.
            from lapo.mcp.policies import McpRuleProfile

            scoped_rule = McpRuleProfile(
                name="scoped_docs",
                allowed_tools=list(full_rule.allowed_tools),
                write_allow_globs=["docs/**"],
            )
            svc_scoped = LapoMcpService(ws, rule_profile=scoped_rule, principal=builtin_exec, workspace_alias="proj_a")
            denied_glob = svc_scoped.write_file("src/outside_scope.py", "x = 1\n", approved=True)
            self.assertFalse(denied_glob["ok"])
            self.assertEqual(denied_glob["status"], "denied")
            self.assertTrue(svc_scoped.write_file("docs/in_scope.md", "# ok\n", approved=True)["ok"])

            # 7) Revoked principal is immediately denied on all tools.
            revoked_p = McpPrincipal(
                actor_id="member:revoked",
                role=MCP_ROLE_EXECUTOR,
                permissions=("observe_project", "read_source", "write_workspace"),
                revoked=True,
            )
            svc_rev = LapoMcpService(ws, rule_profile=full_rule, principal=revoked_p, workspace_alias="proj_a")
            self.assertEqual(svc_rev.read_file("src/math_ops.py")["status"], "denied")
            self.assertEqual(svc_rev.write_file("revoked.txt", "x\n", approved=True)["status"], "denied")

    def test_sec_ident_02_middleware_blocks_legacy_token_when_disabled(self) -> None:
        observed: list[str] = []

        async def _inner_app(scope, receive, send):
            p = get_current_mcp_principal()
            observed.append(p.actor_id if p else "none")
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        id_reg = McpIdentityRegistry()
        id_reg.register_builtin("observer:gpt", "tok-explicit-gpt")
        mw = BearerTokenAuthMiddleware(
            _inner_app,
            tokens=("legacy-single-tok",),
            identity_registry=id_reg,
            require_auth=True,
            allow_legacy_tokens=False,
        )

        async def _call(auth_value: str) -> int:
            status_holder = {"status": 0}
            scope = {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": [(b"authorization", auth_value.encode("utf-8"))],
                "client": (_LOOPBACK_HOST, 1234),
            }

            async def _receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(msg):
                if msg["type"] == "http.response.start":
                    status_holder["status"] = msg["status"]

            await mw(scope, _receive, _send)
            return status_holder["status"]

        self.assertEqual(asyncio.run(_call("Bearer legacy-single-tok")), 401)
        self.assertEqual(asyncio.run(_call("Bearer tok-explicit-gpt")), 200)
        self.assertEqual(observed, ["observer:gpt"])

    def test_multi_workspace_scoping_per_principal(self) -> None:
        with TemporaryDirectory() as td:
            ws_a = Path(td) / "ws_a"
            ws_b = Path(td) / "ws_b"
            ws_a.mkdir()
            ws_b.mkdir()
            (ws_a / "a.txt").write_text("alpha\n", encoding="utf-8")
            (ws_b / "b.txt").write_text("beta\n", encoding="utf-8")

            reg = MultiWorkspaceMcpRegistry(
                workspaces=[
                    McpWorkspaceEntry(alias="proj_a", workspace_dir=ws_a, rule_name="workspace_full_access"),
                    McpWorkspaceEntry(alias="proj_b", workspace_dir=ws_b, rule_name="workspace_full_access"),
                ]
            )
            obs_gpt = make_builtin_principal("observer:gpt", allowed_workspaces=("proj_a",))
            obs_gem = make_builtin_principal("observer:gemini", allowed_workspaces=("proj_b",))

            with bind_mcp_principal(obs_gpt):
                listed = reg.list_workspaces()
                self.assertEqual([w["alias"] for w in listed["workspaces"]], ["proj_a"])
                self.assertFalse(listed["workspaces"][0]["write_tools_enabled"])
                _, _, svc_a = reg.resolve("proj_a")
                self.assertTrue(svc_a.read_file("a.txt")["ok"])
                with self.assertRaises(PermissionError):
                    reg.resolve("proj_b")

            with bind_mcp_principal(obs_gem):
                listed = reg.list_workspaces()
                self.assertEqual([w["alias"] for w in listed["workspaces"]], ["proj_b"])
                self.assertEqual(listed["default_workspace"], "proj_b")
                with self.assertRaises(PermissionError):
                    reg.resolve("proj_a")

            self.assertIsNone(get_current_mcp_principal())


class TestPhase1HttpAuthMiddleware(unittest.TestCase):
    def test_asgi_middleware_binds_distinct_principals_and_resets_context(self) -> None:
        observed: list[dict] = []

        async def _inner_app(scope, receive, send):
            p = get_current_mcp_principal()
            observed.append(
                {
                    "ctx_actor": p.actor_id if p else None,
                    "ctx_role": p.role if p else None,
                    "scope_actor": scope.get("lapo_mcp_principal").actor_id
                    if scope.get("lapo_mcp_principal")
                    else None,
                }
            )
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        id_reg = McpIdentityRegistry()
        id_reg.register_builtin("observer:gpt", "tok-gpt")
        id_reg.register_builtin("observer:gemini", "tok-gemini")
        mw = BearerTokenAuthMiddleware(
            _inner_app,
            tokens=("legacy-tok",),
            identity_registry=id_reg,
            require_auth=True,
        )

        async def _call(auth_value: str | None) -> int:
            headers = []
            if auth_value is not None:
                headers.append((b"authorization", auth_value.encode("utf-8")))
            scope = {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": headers,
                "client": (_LOOPBACK_HOST, 1234),
            }
            status_holder = {"status": 0}

            async def _receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(msg):
                if msg["type"] == "http.response.start":
                    status_holder["status"] = msg["status"]

            await mw(scope, _receive, _send)
            return status_holder["status"]

        async def _scenario() -> None:
            self.assertEqual(await _call(None), 401)
            self.assertEqual(await _call("Bearer wrong"), 401)
            self.assertEqual(await _call("Bearer tok-gpt"), 200)
            self.assertIsNone(get_current_mcp_principal())
            self.assertEqual(await _call("Bearer tok-gemini"), 200)
            self.assertEqual(await _call("Bearer legacy-tok"), 200)
            self.assertIsNone(get_current_mcp_principal())

        asyncio.run(_scenario())
        self.assertEqual(
            observed,
            [
                {"ctx_actor": "observer:gpt", "ctx_role": "observer", "scope_actor": "observer:gpt"},
                {"ctx_actor": "observer:gemini", "ctx_role": "observer", "scope_actor": "observer:gemini"},
                {
                    "ctx_actor": "external_mcp_client",
                    "ctx_role": "external_mcp_client",
                    "scope_actor": "external_mcp_client",
                },
            ],
        )

    def test_asgi_middleware_honors_explicit_legacy_token_principal(self) -> None:
        observed: list[tuple[str | None, str | None]] = []

        async def _inner_app(scope, receive, send):
            p = get_current_mcp_principal()
            observed.append((p.actor_id if p else None, p.role if p else None))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        mw = BearerTokenAuthMiddleware(
            _inner_app,
            tokens=("single-observer-tok",),
            legacy_token_principal=make_builtin_principal("observer:gpt"),
            require_auth=True,
        )

        async def _scenario() -> int:
            status_holder = {"status": 0}
            scope = {
                "type": "http",
                "method": "POST",
                "path": "/mcp",
                "headers": [(b"authorization", b"Bearer single-observer-tok")],
                "client": (_LOOPBACK_HOST, 1234),
            }

            async def _receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(msg):
                if msg["type"] == "http.response.start":
                    status_holder["status"] = msg["status"]

            await mw(scope, _receive, _send)
            return status_holder["status"]

        self.assertEqual(asyncio.run(_scenario()), 200)
        self.assertEqual(observed, [("observer:gpt", MCP_ROLE_OBSERVER)])


@unittest.skipUnless(_HAS_MCP_SDK_V2, "Optional MCP SDK v2 not installed in this Python environment (.venv_mcp required).")
class TestPhase1MultiIdentityStreamableHttpE2E(unittest.TestCase):
    def test_concurrent_observers_and_executor_over_streamable_http(self) -> None:
        import httpx2
        import uvicorn
        from lapo.mcp.server import build_streamable_http_app

        with TemporaryDirectory() as td:
            ws = Path(td)
            _seed_workspace(ws)

            id_reg = McpIdentityRegistry()
            id_reg.register_builtin("observer:gpt", "tok-observer-gpt")
            id_reg.register_builtin("observer:gemini", "tok-observer-gemini")
            id_reg.register_builtin("executor:local", "tok-executor-local")

            port = _pick_free_port()
            app, _ = build_streamable_http_app(
                ws,
                host=_LOOPBACK_HOST,
                streamable_http_path="/mcp",
                primary_rule="workspace_full_access",
                identity_registry=id_reg,
                allowed_client_ips=(_LOOPBACK_HOST,),
                log_level="ERROR",
            )
            cfg = uvicorn.Config(app, host=_LOOPBACK_HOST, port=port, log_level="error", access_log=False)
            uv_server = uvicorn.Server(cfg)
            thread = threading.Thread(target=uv_server.run, daemon=True)
            thread.start()
            deadline = time.time() + 10.0
            while not uv_server.started and time.time() < deadline:
                time.sleep(0.05)
            self.assertTrue(uv_server.started, "Uvicorn MCP server failed to start")

            mcp_url = f"http://{_LOOPBACK_HOST}:{port}/mcp"
            try:
                async def _scenario() -> None:
                    # 1. GPT Observer connects, discovers contract v1.0, blocked from write/checks
                    async with _open_http_mcp_client(
                        mcp_url, {"Authorization": "Bearer tok-observer-gpt"}
                    ) as gpt_client:
                        caps = _extract_payload(await gpt_client.call_tool("lapo_get_capabilities", {}))
                        self.assertTrue(caps["ok"])
                        self.assertEqual(caps["lapo_contract"], LAPO_MCP_CONTRACT_VERSION)
                        self.assertEqual(caps["actor"]["actor_id"], "observer:gpt")
                        self.assertEqual(caps["actor"]["role"], MCP_ROLE_OBSERVER)
                        self.assertFalse(caps["write_tools_enabled"])

                        denied_write = _extract_payload(
                            await gpt_client.call_tool(
                                "lapo_write_file",
                                {"path": "hack.py", "content": "x=1\n", "approved": True},
                            )
                        )
                        self.assertFalse(denied_write["ok"])
                        self.assertEqual(denied_write["status"], "denied")

                        denied_chk = _extract_payload(
                            await gpt_client.call_tool("lapo_run_checks", {"phase_id": 1, "approved": True})
                        )
                        self.assertFalse(denied_chk["ok"])
                        self.assertEqual(denied_chk["status"], "denied")

                    # 2. Gemini Observer connects with distinct identity, also blocked from delete
                    async with _open_http_mcp_client(
                        mcp_url, {"Authorization": "Bearer tok-observer-gemini"}
                    ) as gem_client:
                        caps = _extract_payload(await gem_client.call_tool("lapo_get_capabilities", {}))
                        self.assertEqual(caps["actor"]["actor_id"], "observer:gemini")
                        self.assertEqual(caps["actor"]["role"], MCP_ROLE_OBSERVER)

                        denied_del = _extract_payload(
                            await gem_client.call_tool(
                                "lapo_delete_file",
                                {"path": "test_math_ops.py", "approved": True},
                            )
                        )
                        self.assertFalse(denied_del["ok"])
                        self.assertEqual(denied_del["status"], "denied")

                    # 3. Local Executor connects and writes a file cleanly
                    async with _open_http_mcp_client(
                        mcp_url, {"Authorization": "Bearer tok-executor-local"}
                    ) as exec_client:
                        caps = _extract_payload(await exec_client.call_tool("lapo_get_capabilities", {}))
                        self.assertEqual(caps["actor"]["actor_id"], "executor:local")
                        self.assertEqual(caps["actor"]["role"], MCP_ROLE_EXECUTOR)
                        self.assertTrue(caps["write_tools_enabled"])

                        wr = _extract_payload(
                            await exec_client.call_tool(
                                "lapo_write_file",
                                {"path": "src/new_module.py", "content": "VALUE = 42\n", "approved": True},
                            )
                        )
                        self.assertTrue(wr["ok"])

                    # 4. Revoke observer:gpt -> immediate 401
                    id_reg.revoke_actor("observer:gpt")
                    async with httpx2.AsyncClient(timeout=5.0) as raw:
                        r = await raw.post(
                            mcp_url,
                            headers={"Authorization": "Bearer tok-observer-gpt"},
                            json={},
                        )
                        self.assertEqual(r.status_code, 401)

                asyncio.run(_scenario())
            finally:
                uv_server.should_exit = True
                thread.join(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
