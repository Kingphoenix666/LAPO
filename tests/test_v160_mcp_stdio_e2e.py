"""
End-to-End MCP Protocol test over real STDIO transport (Official Python SDK v2).
Automatically skips if `mcp` SDK is not installed (e.g., main Python 3.10 env);
executes in full inside `.venv_mcp` (Python 3.11+ with `mcp>=2.0.0`).
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from lapo.mcp.service import MCP_V160_TOOL_NAMES
from tests.test_v160_mcp_service import _seed_workspace

def _has_mcp_sdk_v2() -> bool:
    if importlib.util.find_spec("mcp") is None:
        return False
    try:
        import mcp
        from mcp.server import MCPServer  # noqa: F401
        return hasattr(mcp, "Client")
    except Exception:
        return False


_HAS_MCP_SDK = _has_mcp_sdk_v2()
_REPO_ROOT = Path(__file__).resolve().parents[1]


def _extract_tool_payload(result) -> dict:
    if getattr(result, "is_error", False) or getattr(result, "isError", False):
        raise AssertionError(f"MCP tool returned error result: {result!r}")
    sc = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
    if isinstance(sc, dict):
        if set(sc.keys()) == {"result"} and isinstance(sc["result"], dict):
            return sc["result"]
        return sc
    content = getattr(result, "content", None) or []
    for item in content:
        txt = getattr(item, "text", None)
        if isinstance(txt, str) and txt.strip():
            return json.loads(txt)
    raise AssertionError(f"Could not extract JSON payload from CallToolResult: {result!r}")


@unittest.skipUnless(_HAS_MCP_SDK, "Optional MCP SDK v2 not installed in this Python environment (.venv_mcp required).")
class TestV160McpStdioEndToEnd(unittest.TestCase):
    def test_stdio_client_lists_exact_12_tools_and_executes_all(self) -> None:
        import mcp
        from mcp.client.stdio import StdioServerParameters

        async def _scenario() -> None:
            with TemporaryDirectory() as td:
                ws = Path(td)
                _seed_workspace(ws)
                env = dict(os.environ)
                env["PYTHONPATH"] = str(_REPO_ROOT)
                env["PYTHONIOENCODING"] = "utf-8"
                params = StdioServerParameters(
                    command=sys.executable,
                    args=["-m", "lapo.mcp", "--workspace", str(ws)],
                    cwd=str(_REPO_ROOT),
                    env=env,
                )
                async with mcp.Client(params) as client:
                    tools_res = await client.list_tools()
                    tool_map = {t.name: t for t in tools_res.tools}
                    self.assertEqual(set(tool_map.keys()), set(MCP_V160_TOOL_NAMES))
                    for name in MCP_V160_TOOL_NAMES:
                        ann = tool_map[name].annotations
                        self.assertIsNotNone(ann, f'Missing ToolAnnotations on {name}')
                        if name == "lapo_run_checks":
                            self.assertFalse(ann.read_only_hint)
                            self.assertFalse(ann.destructive_hint)
                        elif name in ("lapo_write_file", "lapo_patch_file", "lapo_delete_file"):
                            self.assertFalse(ann.read_only_hint)
                            self.assertTrue(ann.destructive_hint)
                        else:
                            self.assertTrue(ann.read_only_hint)
                            self.assertFalse(ann.destructive_hint)

                    st = _extract_tool_payload(await client.call_tool("lapo_get_status", {}))
                    self.assertEqual(st["lapo_version"], "1.6.0")
                    self.assertEqual(st["session"]["active_phase_id"], 1)

                    plan = _extract_tool_payload(await client.call_tool("lapo_get_phase_plan", {"include_prompts": False}))
                    self.assertTrue(plan["exists"])
                    self.assertEqual(plan["total_phases"], 2)

                    locks = _extract_tool_payload(await client.call_tool("lapo_list_locks", {"verify_integrity": True}))
                    self.assertEqual(locks["locked_count"], 1)
                    self.assertTrue(locks["integrity_ok"])

                    files = _extract_tool_payload(await client.call_tool("lapo_list_files", {"path": ".", "recursive": True}))
                    self.assertTrue(files["ok"])
                    self.assertIn("src/math_ops.py", files["entries"])

                    rd = _extract_tool_payload(await client.call_tool("lapo_read_file", {"path": "src/math_ops.py"}))
                    self.assertTrue(rd["ok"])
                    self.assertIn("def add(a, b):", rd["content"])

                    blocked = _extract_tool_payload(await client.call_tool("lapo_read_file", {"path": "../secret.txt"}))
                    self.assertFalse(blocked["ok"])

                    rep = _extract_tool_payload(await client.call_tool("lapo_get_report", {"report_name": "final_report.json"}))
                    self.assertTrue(rep["exists"])
                    self.assertEqual(rep["content"]["status"], "completed")

                    usg = _extract_tool_payload(await client.call_tool("lapo_get_usage", {}))
                    self.assertTrue(usg["exists"])
                    self.assertEqual(usg["summary"]["reasoning_tokens"], 2100)

                    chk = _extract_tool_payload(await client.call_tool("lapo_run_checks", {"phase_id": 1}))
                    self.assertTrue(chk["ok"])
                    self.assertEqual(chk["suite"]["status"], "passed")

        asyncio.run(_scenario())


if __name__ == "__main__":
    unittest.main()
