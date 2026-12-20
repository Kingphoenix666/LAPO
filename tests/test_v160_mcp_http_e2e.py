"""
End-to-End tests for LAPO v1.6.0 Remote MCP Server over Streamable HTTP.
- Validates Bearer Token authentication (401 on missing/wrong token).
- Validates peer IP allowlist (403 on disallowed IP).
- Validates refusal of --allow-no-auth on non-loopback hosts.
- Validates reverse-proxy Host header handling (DDNS domain via allowed_hosts).
- Executes real MCP SDK v2 Streamable HTTP Client tool calls over HTTP.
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
from pathlib import Path
from tempfile import TemporaryDirectory

from lapo.mcp.service import MCP_V160_TOOL_NAMES
from tests.test_v160_mcp_service import _seed_workspace


def _has_mcp_sdk_v2() -> bool:
    if importlib.util.find_spec("mcp") is None:
        return False
    try:
        import mcp
        import uvicorn  # noqa: F401
        import httpx2  # noqa: F401
        from mcp.server import MCPServer  # noqa: F401
        return hasattr(mcp, "Client")
    except Exception:
        return False


_HAS_MCP_SDK_V2 = _has_mcp_sdk_v2()


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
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


@unittest.skipUnless(_HAS_MCP_SDK_V2, "Optional MCP SDK v2 not installed in this Python environment (.venv_mcp required).")
class TestV160McpStreamableHttpEndToEnd(unittest.TestCase):
    def test_refuses_insecure_no_auth_on_lan_host(self) -> None:
        from lapo.mcp.server import build_streamable_http_app
        with TemporaryDirectory() as td:
            ws = Path(td)
            with self.assertRaises(ValueError):
                build_streamable_http_app(ws, host="192.168.1.2", allow_no_auth=True)
            with self.assertRaises(ValueError):
                build_streamable_http_app(ws, host="0.0.0.0", allow_no_auth=True)
            with self.assertRaises(ValueError):
                build_streamable_http_app(ws, host="127.0.0.1", allow_no_auth=False)

    def test_streamable_http_auth_proxy_host_and_tools(self) -> None:
        import httpx2
        import uvicorn
        from lapo.mcp.server import build_streamable_http_app

        with TemporaryDirectory() as td:
            ws = Path(td)
            _seed_workspace(ws)
            token = "lapo-test-secret-token-v160"
            ddns_host = "lapo-test.ddns.example"
            port = _pick_free_port()
            app, _ = build_streamable_http_app(
                ws,
                host="127.0.0.1",
                streamable_http_path="/mcp",
                auth_tokens=(token,),
                allowed_hosts=(ddns_host,),
                allowed_client_ips=("127.0.0.1",),
                log_level="ERROR",
            )
            cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
            uv_server = uvicorn.Server(cfg)
            thread = threading.Thread(target=uv_server.run, daemon=True)
            thread.start()
            deadline = time.time() + 10.0
            while not uv_server.started and time.time() < deadline:
                time.sleep(0.05)
            self.assertTrue(uv_server.started, "Uvicorn MCP server failed to start")

            base_url = f'http://127.0.0.1:{port}'
            mcp_url = f'{base_url}/mcp'
            try:
                async def _scenario() -> None:
                    async with httpx2.AsyncClient(timeout=10.0) as raw_client:
                        # 1. Health check works without auth
                        r_health = await raw_client.get(f"{base_url}/healthz")
                        self.assertEqual(r_health.status_code, 200)
                        self.assertEqual(r_health.json()["status"], "ok")
                        self.assertTrue(r_health.json()["auth_required"])

                        # 2. Missing Bearer token -> 401
                        r_noauth = await raw_client.post(mcp_url, json={})
                        self.assertEqual(r_noauth.status_code, 401)

                        # 3. Wrong Bearer token -> 401
                        r_bad = await raw_client.post(
                            mcp_url,
                            headers={"Authorization": "Bearer wrong-token"},
                            json={},
                        )
                        self.assertEqual(r_bad.status_code, 401)

                    # 4. Real MCP Streamable HTTP client with valid Bearer + simulated DDNS Host header
                    headers = {
                        "Authorization": f"Bearer {token}",
                        "Host": ddns_host,
                    }
                    async with _open_http_mcp_client(mcp_url, headers) as client:
                        tools_res = await client.list_tools()
                        names = {t.name for t in tools_res.tools}
                        self.assertEqual(names, set(MCP_V160_TOOL_NAMES))

                        st = _extract_payload(await client.call_tool("lapo_get_status", {}))
                        self.assertEqual(st["lapo_version"], "1.6.0")
                        self.assertEqual(st["mcp_policy"]["transport"], "streamable-http")
                        self.assertTrue(st["mcp_policy"]["auth_enabled"])

                        files = _extract_payload(await client.call_tool("lapo_list_files", {"path": ".", "recursive": True}))
                        self.assertTrue(files["ok"])
                        self.assertIn("src/math_ops.py", files["entries"])

                        rd = _extract_payload(await client.call_tool("lapo_read_file", {"path": "src/math_ops.py"}))
                        self.assertTrue(rd["ok"])
                        self.assertIn("def add(a, b):", rd["content"])

                        blocked = _extract_payload(await client.call_tool("lapo_read_file", {"path": "../secret.txt"}))
                        self.assertFalse(blocked["ok"])

                        usg = _extract_payload(await client.call_tool("lapo_get_usage", {}))
                        self.assertTrue(usg["exists"])
                        self.assertEqual(usg["summary"]["reasoning_tokens"], 2100)

                asyncio.run(_scenario())
            finally:
                uv_server.should_exit = True
                thread.join(timeout=5.0)

    def test_peer_ip_allowlist_blocks_disallowed_ip(self) -> None:
        import httpx2
        import uvicorn
        from lapo.mcp.server import build_streamable_http_app

        with TemporaryDirectory() as td:
            ws = Path(td)
            port = _pick_free_port()
            app, _ = build_streamable_http_app(
                ws,
                host="127.0.0.1",
                auth_tokens=("tok",),
                allowed_client_ips=("192.168.1.99",),
                log_level="ERROR",
            )
            cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
            uv_server = uvicorn.Server(cfg)
            thread = threading.Thread(target=uv_server.run, daemon=True)
            thread.start()
            deadline = time.time() + 10.0
            while not uv_server.started and time.time() < deadline:
                time.sleep(0.05)
            self.assertTrue(uv_server.started)
            try:
                async def _check() -> None:
                    async with httpx2.AsyncClient(timeout=5.0) as c:
                        r = await c.get(f"http://127.0.0.1:{port}/healthz")
                        self.assertEqual(r.status_code, 403)
                asyncio.run(_check())
            finally:
                uv_server.should_exit = True
                thread.join(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
