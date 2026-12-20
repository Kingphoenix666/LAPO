"""Regression tests for LAPO 1.6.0 Workstream A (Gate A): compaction-safe tool-call lifecycle."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from lapo.config import RuntimeConfig
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.orchestrator_guards import (
    compact_assistant_tool_writes_in_place,
    sanitize_assistant_message_with_metrics,
)
from lapo.core.recovery_manager import RecoveryManager
from lapo.core.verification_manager import VerificationManager
from lapo.events import EventBus
from lapo.tools.tool_schemas import COMPACTION_STUB_RECEIPT_RE
from lapo.tools.workspace_tools import WorkspaceTools


class TestV160CompactionLifecycle(unittest.TestCase):
    def _make_tools(self, tmpdir: str) -> tuple[RuntimeConfig, WorkspaceTools]:
        cfg = RuntimeConfig(workspace_dir=Path(tmpdir))
        bus = EventBus()
        locks = FileLockManager(cfg, event_bus=bus)
        vm = VerificationManager(cfg, event_bus=bus)
        tools = WorkspaceTools(cfg, locks, vm, bus)
        return cfg, tools

    def test_pre_execution_preserves_full_payload_and_post_execution_stamps_success(self) -> None:
        html_body = "<!doctype html>\n<html><body>\n" + ("<div class='row'>item</div>\n" * 220) + "</body></html>\n"
        self.assertGreater(len(html_body), 4000)
        raw_msg = {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call_html_1",
                    "type": "function",
                    "function": {
                        "name": "write_file",
                        "arguments": json.dumps({"path": "index.html", "content": html_body}),
                    },
                }
            ],
        }
        pre_msg, pre_saved = sanitize_assistant_message_with_metrics(
            raw_msg,
            compact_file_writes=True,
            compact_native_tool_writes=False,
        )
        self.assertEqual(pre_saved, 0)
        pre_args = json.loads(pre_msg["tool_calls"][0]["function"]["arguments"])
        self.assertEqual(pre_args["content"], html_body)

        post_saved = compact_assistant_tool_writes_in_place(
            pre_msg,
            tool_write_outcomes={"call_html_1": "SUCCESS"},
            write_compaction_min_chars=4000,
        )
        self.assertGreater(post_saved, 0)
        compacted = json.loads(pre_msg["tool_calls"][0]["function"]["arguments"])["content"]
        self.assertIn("WRITE STATUS: SUCCESS", compacted)
        self.assertIn("NOT FILE CONTENT", compacted)
        self.assertIsNotNone(COMPACTION_STUB_RECEIPT_RE.search(compacted))

    def test_post_execution_stamps_blocked_and_failed_outcomes(self) -> None:
        css_body = "/* styles */\n" + (".card { padding: 12px; margin: 8px; }\n" * 160)
        raw_msg = {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call_css_blocked",
                    "type": "function",
                    "function": {
                        "name": "write_file",
                        "arguments": json.dumps({"path": "styles.css", "content": css_body}),
                    },
                }
            ],
        }
        pre_msg, _ = sanitize_assistant_message_with_metrics(
            raw_msg,
            compact_file_writes=True,
            compact_native_tool_writes=False,
        )
        saved = compact_assistant_tool_writes_in_place(
            pre_msg,
            tool_write_outcomes={"call_css_blocked": "BLOCKED"},
            write_compaction_min_chars=4000,
        )
        self.assertGreater(saved, 0)
        compacted = json.loads(pre_msg["tool_calls"][0]["function"]["arguments"])["content"]
        self.assertIn("WRITE STATUS: BLOCKED", compacted)
        self.assertNotIn("WRITE STATUS: SUCCESS", compacted)
        self.assertIsNotNone(COMPACTION_STUB_RECEIPT_RE.search(compacted))

    def test_compaction_stub_blocked_across_all_write_routes_without_disk_mutation(self) -> None:
        stub = (
            "[compacted from history: ORCHESTRATOR COMPACTED (NOT FILE CONTENT) — "
            "WRITE STATUS: SUCCESS | sha256=0123456789abcdef. "
            "NEVER copy, echo, or imitate this placeholder text in write_file/patch_file tool calls.]"
        )
        with tempfile.TemporaryDirectory() as tmp:
            _, tools = self._make_tools(tmp)
            ws = Path(tmp)
            existing = ws / "existing.css"
            original_text = "body { color: #111; }\n"
            existing.write_text(original_text, encoding="utf-8")

            # 1. write_file must reject and not create styles.css
            res_write = json.loads(tools.execute("write_file", {"path": "styles.css", "content": stub}))
            self.assertIn("COMPACTION_STUB_BLOCKED", res_write.get("error", ""))
            self.assertFalse((ws / "styles.css").exists())

            # 2. patch_file must reject and preserve existing.css
            tools.execute("read_file", {"path": "existing.css"})
            res_patch = json.loads(
                tools.execute(
                    "patch_file",
                    {
                        "path": "existing.css",
                        "target_snippet": "body { color: #111; }",
                        "replacement_snippet": stub,
                    },
                )
            )
            self.assertIn("COMPACTION_STUB_BLOCKED", res_patch.get("error", ""))
            self.assertEqual(existing.read_text(encoding="utf-8"), original_text)

            # 3. multi_patch_file must reject and preserve existing.css
            res_mp = json.loads(
                tools.execute(
                    "multi_patch_file",
                    {
                        "path": "existing.css",
                        "patches": [
                            {
                                "target_snippet": "body { color: #111; }",
                                "replacement_snippet": stub,
                            }
                        ],
                    },
                )
            )
            self.assertIn("COMPACTION_STUB_BLOCKED", res_mp.get("error", ""))
            self.assertEqual(existing.read_text(encoding="utf-8"), original_text)

            # 4. append_file must reject and preserve existing.css
            res_append = json.loads(tools.execute("append_file", {"path": "existing.css", "content": stub}))
            self.assertIn("COMPACTION_STUB_BLOCKED", res_append.get("error", ""))
            self.assertEqual(existing.read_text(encoding="utf-8"), original_text)

    def test_interrupted_pending_tool_call_reconciled_on_journal_load(self) -> None:
        large_css = "/* css */\n" + (".box { display: grid; gap: 8px; }\n" * 180)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = RuntimeConfig(workspace_dir=Path(tmp))
            rec = RecoveryManager(cfg)
            journal = [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "build app"},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_done_1",
                            "type": "function",
                            "function": {
                                "name": "write_file",
                                "arguments": json.dumps({"path": "index.html", "content": "<h1>ok</h1>"}),
                            },
                        },
                        {
                            "id": "call_pending_2",
                            "type": "function",
                            "function": {
                                "name": "write_file",
                                "arguments": json.dumps({"path": "styles.css", "content": large_css}),
                            },
                        },
                    ],
                },
                {
                    "role": "tool",
                    "tool_call_id": "call_done_1",
                    "name": "write_file",
                    "content": json.dumps({"status": "ok", "path": "index.html"}),
                },
            ]
            rec.save_journal(journal)
            loaded = rec.load_journal()
            self.assertIsNotNone(loaded)
            assert loaded is not None
            # The pending call's original uncompacted arguments remain intact in the assistant message
            pending_args = json.loads(loaded[2]["tool_calls"][1]["function"]["arguments"])
            self.assertEqual(pending_args["content"], large_css)
            # And an explicit non-completed tool result was synthesized for call_pending_2
            self.assertEqual(loaded[-1]["role"], "tool")
            self.assertEqual(loaded[-1]["tool_call_id"], "call_pending_2")
            payload = json.loads(loaded[-1]["content"])
            self.assertEqual(payload["status"], "interrupted_before_result")
            self.assertFalse(payload["completed"])

    def test_large_index_html_then_styles_css_sequence(self) -> None:
        html_body = "<!doctype html>\n<html><body>\n" + ("<section>content</section>\n" * 240) + "</body></html>\n"
        css_body = "/* theme */\n" + (".section-item { padding: 10px; border: 1px solid #333; }\n" * 160)
        with tempfile.TemporaryDirectory() as tmp:
            _, tools = self._make_tools(tmp)
            ws = Path(tmp)

            # Turn 1: write large index.html, compact after execution
            msg1 = {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "tc_1",
                        "type": "function",
                        "function": {
                            "name": "write_file",
                            "arguments": json.dumps({"path": "index.html", "content": html_body}),
                        },
                    }
                ],
            }
            hist1, _ = sanitize_assistant_message_with_metrics(
                msg1, compact_file_writes=True, compact_native_tool_writes=False
            )
            out1 = json.loads(tools.execute("write_file", json.loads(hist1["tool_calls"][0]["function"]["arguments"])))
            self.assertEqual(out1.get("status"), "ok")
            compact_assistant_tool_writes_in_place(hist1, tool_write_outcomes={"tc_1": "SUCCESS"})
            self.assertEqual((ws / "index.html").read_text(encoding="utf-8"), html_body)

            # Turn 2: write large styles.css intact
            msg2 = {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "tc_2",
                        "type": "function",
                        "function": {
                            "name": "write_file",
                            "arguments": json.dumps({"path": "styles.css", "content": css_body}),
                        },
                    }
                ],
            }
            hist2, _ = sanitize_assistant_message_with_metrics(
                msg2, compact_file_writes=True, compact_native_tool_writes=False
            )
            out2 = json.loads(tools.execute("write_file", json.loads(hist2["tool_calls"][0]["function"]["arguments"])))
            self.assertEqual(out2.get("status"), "ok")
            compact_assistant_tool_writes_in_place(hist2, tool_write_outcomes={"tc_2": "SUCCESS"})
            self.assertEqual((ws / "styles.css").read_text(encoding="utf-8"), css_body)


if __name__ == "__main__":
    unittest.main()
