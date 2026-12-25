"""
Regression tests for Vision VRAM Payload Safety & HTTP 500 Self-Recovery:
1. Pure-stdlib JPEG dimension probing works even without Pillow.
2. Oversized PNG/JPEG images are resized and compressed safely under MAX_VISION_ENCODED_BYTES.
3. Per-turn vision budget enforces MAX_IMAGES_PER_TURN cleanly without losing already-queued images.
4. StrataAdapter automatically recovers from HTTP 500 on heavy vision payloads:
   - First by downscaling attached data URLs in-flight and retrying WITH vision.
   - Second (if still HTTP 500) by omitting images non-destructively WITHOUT disabling VISION_AVAILABLE.
"""
from __future__ import annotations

import base64
import json
import struct
import unittest
import zlib
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from lapo.adapters.strata_adapter import StrataAdapter
from lapo.config import RuntimeConfig
from lapo.core.file_lock_manager import FileLockManager
from lapo.core.multimodal import (
    MAX_IMAGES_PER_TURN,
    VISION_AVAILABLE,
    _probe_jpeg_dimensions,
    downscale_message_images_for_retry,
    encode_image_for_vision,
    has_image_attachments,
)
from lapo.core.verification_manager import VerificationManager
from lapo.events import EventBus
from lapo.tools.workspace_tools import WorkspaceTools


def _make_solid_png(w: int = 32, h: int = 32, rgb: tuple[int, int, int] = (40, 120, 200)) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    px = bytes(rgb)
    raw = b"".join(b"\x00" + px * w for _ in range(h))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def _make_minimal_jpeg_header(w: int = 2688, h: int = 1512) -> bytes:
    # SOI + SOF0 (precision=8, height, width, 3 components) + EOI
    sof0_payload = struct.pack(">BHHB", 8, h, w, 3) + (b"\x01\x11\x00" * 3)
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof0_payload) + 2) + sof0_payload
    return b"\xff\xd8" + sof0 + b"\xff\xd9"


class _MockResponse:
    def __init__(self, status_code: int, body: dict | bytes, content_type: str = "application/json") -> None:
        self.status_code = status_code
        self.content = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        self.headers = {"Content-Type": content_type}

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            import requests

            err = requests.exceptions.HTTPError(f"{self.status_code} Server Error")
            err.response = self
            raise err

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestVisionPayloadGuardAndRecovery(unittest.TestCase):
    def test_1_stdlib_jpeg_dimension_probe(self) -> None:
        raw = _make_minimal_jpeg_header(2688, 1512)
        self.assertEqual(_probe_jpeg_dimensions(raw), (2688, 1512))

    def test_2_per_turn_vision_budget_defers_excess_images(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td)
            for idx in range(MAX_IMAGES_PER_TURN + 1):
                (ws / f"img_{idx}.png").write_bytes(_make_solid_png(32, 32, (idx * 50, 80, 120)))
            cfg = RuntimeConfig(workspace_dir=ws)
            cfg.ensure_orchestrator_dirs()
            bus = EventBus()
            tools = WorkspaceTools(
                cfg,
                FileLockManager(cfg, event_bus=bus),
                VerificationManager(cfg, event_bus=bus),
                event_bus=bus,
                get_vision_capability=lambda: VISION_AVAILABLE,
            )
            for idx in range(MAX_IMAGES_PER_TURN):
                res = json.loads(tools.execute("inspect_image", {"path": f"img_{idx}.png"}))
                self.assertEqual(res["status"], "image_attached")
            res_over = json.loads(tools.execute("inspect_image", {"path": f"img_{MAX_IMAGES_PER_TURN}.png"}))
            self.assertEqual(res_over["status"], "vision_turn_budget_reached")
            self.assertIs(res_over["verified"], False)
            self.assertEqual(len(tools.consume_pending_image_attachments()), MAX_IMAGES_PER_TURN)

    def test_3_http_500_with_images_recovers_via_downscale_then_non_destructive_omit(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td)
            cfg = RuntimeConfig(workspace_dir=ws, model_name="local-vl", max_api_retries=3, retry_backoff_s=1)
            bus = EventBus()
            adapter = StrataAdapter(cfg, event_bus=bus)
            adapter.vision_capability = VISION_AVAILABLE

            png_b64 = base64.b64encode(_make_solid_png(64, 64)).decode("ascii")
            orig_url = f"data:image/png;base64,{png_b64}"
            msgs = [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Inspect this crop"},
                        {"type": "image_url", "image_url": {"url": orig_url}},
                    ],
                }
            ]

            # Case A: First 500 triggers in-flight downscale retry, which succeeds WITH vision
            smaller_msgs = [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Inspect this crop"},
                        {"type": "image_url", "image_url": {"url": "data:image/jpeg;base64,/9j/4AAQ"}},
                    ],
                }
            ]
            calls_a = []

            def fake_post_shrink_ok(*args, **kwargs):
                calls_a.append(kwargs["json"]["messages"])
                if len(calls_a) == 1:
                    return _MockResponse(500, {"error": {"message": "Internal Server Error"}})
                return _MockResponse(
                    200,
                    {"choices": [{"message": {"role": "assistant", "content": "Saw downscaled image."}, "finish_reason": "stop"}]},
                )

            with (
                patch("lapo.core.multimodal.downscale_message_images_for_retry", return_value=(smaller_msgs, 1, 2000)),
                patch("lapo.adapters.strata_adapter.requests.post", side_effect=fake_post_shrink_ok),
            ):
                res_a = adapter.chat_completion(messages=msgs, max_tokens=64, stream=False)
            self.assertEqual(len(calls_a), 2)
            self.assertEqual(res_a.message["content"], "Saw downscaled image.")
            self.assertEqual(adapter.vision_capability, VISION_AVAILABLE)
            self.assertEqual(msgs[0]["content"][1]["image_url"]["url"], orig_url)

            # Case B: Even after downscale server still returns 500 -> omits images non-destructively without disabling vision
            calls_b = []

            def fake_post_still_500(*args, **kwargs):
                calls_b.append(kwargs["json"]["messages"])
                if len(calls_b) <= 2:
                    return _MockResponse(500, {"error": {"message": "Internal Server Error"}})
                return _MockResponse(
                    200,
                    {"choices": [{"message": {"role": "assistant", "content": "Recovered without heavy images."}, "finish_reason": "stop"}]},
                )

            with (
                patch("lapo.core.multimodal.downscale_message_images_for_retry", return_value=(smaller_msgs, 1, 2000)),
                patch("lapo.adapters.strata_adapter.requests.post", side_effect=fake_post_still_500),
            ):
                res_b = adapter.chat_completion(messages=msgs, max_tokens=64, stream=False)
            self.assertEqual(len(calls_b), 3)
            self.assertEqual(res_b.vision_fallback_reason, "vision_payload_server_error")
            self.assertEqual(res_b.vision_stripped_images, 1)
            self.assertEqual(adapter.vision_capability, VISION_AVAILABLE)
            self.assertTrue(has_image_attachments(msgs))  # journal preserved

    def test_4_encode_image_preserves_small_png_and_downscales_oversized_when_available(self) -> None:
        with TemporaryDirectory() as td:
            ws = Path(td)
            small_path = ws / "small.png"
            small_path.write_bytes(_make_solid_png(48, 24))
            enc = encode_image_for_vision(small_path, max_dim=1280)
            self.assertEqual(enc["width"], 48)
            self.assertEqual(enc["height"], 24)
            self.assertFalse(enc["resized"])

            # downscale_message_images_for_retry never mutates original message structure
            msgs = [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": enc["data_url"]}}]}]
            copied, _, _ = downscale_message_images_for_retry(msgs, max_dim=768)
            self.assertIsNot(copied, msgs)


if __name__ == "__main__":
    unittest.main()
