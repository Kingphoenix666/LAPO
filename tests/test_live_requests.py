"""Unit tests for LiveRequestManager: atomic publish, one-time consumption, readed_ rename, routing."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from lapo.config import RuntimeConfig
from lapo.core.live_request_manager import LiveRequestManager, publish_live_request_file


class TestLiveRequests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name)
        self.cfg = RuntimeConfig(workspace_dir=self.ws, live_request_poll_s=0.2)
        self.cfg.ensure_orchestrator_dirs()
        self.mgr = LiveRequestManager(self.cfg)

    def tearDown(self) -> None:
        self.mgr.stop_watcher()
        self.tmp.cleanup()

    def test_publish_consume_rename_and_never_overwrite_unconsumed(self) -> None:
        req_dir = self.cfg.requests_audit_dir
        req = publish_live_request_file(self.ws, prompt="Add input validation", phase="1", request_id="req-001")
        self.assertTrue((req_dir / "user_request.json").is_file())
        self.assertFalse((self.ws / "user_request.json").exists())

        # Publishing again while unconsumed must raise FileExistsError
        with self.assertRaises(FileExistsError):
            publish_live_request_file(self.ws, prompt="Second request", phase="1", wait_if_busy_s=0.0)

        consumed = self.mgr.poll_once()
        assert consumed is not None
        self.assertEqual(consumed.request_id, req.request_id)
        self.assertFalse((req_dir / "user_request.json").exists())
        self.assertFalse((self.ws / "user_request.json").exists())

        # Verify archived file starts with `readed_user_request_` inside state requests dir and root stays clean
        self.assertEqual(len(list(self.ws.glob("readed_user_request_*.json"))), 0)
        readed_files = list(req_dir.glob("readed_user_request_*.json"))
        self.assertEqual(len(readed_files), 1)

        # Polling again must ignore `readed_` files completely
        self.assertIsNone(self.mgr.poll_once())

    def test_legacy_root_request_file_is_consumed_and_archived_to_orchestrator(self) -> None:
        req_dir = self.cfg.requests_audit_dir
        legacy_file = self.ws / "user_request.json"
        legacy_file.write_text(
            json.dumps({"request_id": "req-legacy", "phase": "active", "prompt": "Legacy root request"}),
            encoding="utf-8",
        )

        consumed = self.mgr.poll_once()
        assert consumed is not None
        self.assertEqual(consumed.request_id, "req-legacy")
        self.assertFalse(legacy_file.exists())
        self.assertEqual(len(list(self.ws.glob("readed_user_request_*.json"))), 0)
        self.assertEqual(len(list(req_dir.glob("readed_user_request_*.json"))), 1)

    def test_phase_routing_and_acknowledgment_gate(self) -> None:
        publish_live_request_file(self.ws, prompt="Fix phase 1", phase="1", request_id="req-p1")
        self.mgr.poll_once()

        publish_live_request_file(self.ws, prompt="Enhance phase 2", phase="2", request_id="req-p2")
        self.mgr.poll_once()

        # Phase 1 only sees req-p1; req-p2 remains queued for Phase 2
        p1_reqs = self.mgr.get_unresolved_for_phase(1)
        self.assertEqual([r.request_id for r in p1_reqs], ["req-p1"])

        # Acknowledging wrong ID keeps req-p1 unresolved
        accepted, remaining = self.mgr.acknowledge_requests(1, ["wrong-id"])
        self.assertEqual(accepted, [])
        self.assertEqual([r.request_id for r in remaining], ["req-p1"])

        # Acknowledging exact ID resolves Phase 1 request while Phase 2 remains intact
        accepted2, remaining2 = self.mgr.acknowledge_requests(1, ["req-p1"])
        self.assertEqual(accepted2, ["req-p1"])
        self.assertEqual(remaining2, [])
        self.assertEqual([r.request_id for r in self.mgr.get_unresolved_for_phase(2)], ["req-p2"])


if __name__ == "__main__":
    unittest.main()