"""
Vision & image inspection tool handler for WorkspaceTools.
Handles `inspect_image`, decode validation, vision-unavailable graceful degradation,
SHA-256 evidence cache reuse, and pending turn attachment queueing.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Dict, List

from lapo.core.multimodal import (
    DEFAULT_VISION_JPEG_QUALITY,
    DEFAULT_VISION_MAX_DIM,
    MAX_IMAGES_PER_TURN,
    MAX_TOTAL_VISION_BYTES_PER_TURN,
    MAX_VISION_ALLOWED_DIM,
    MIN_VISION_ALLOWED_DIM,
    VISION_UNAVAILABLE,
    VISION_UNKNOWN,
    ImageDecodeError,
    encode_image_for_vision,
)
from lapo.events import EventType

if TYPE_CHECKING:
    from lapo.tools.workspace_tools import WorkspaceTools


class VisionTools:
    """Executes multimodal image inspection and manages pending image attachments."""

    def __init__(self, host: WorkspaceTools) -> None:
        self._host = host

    def consume_pending_image_attachments(self) -> List[Dict[str, Any]]:
        """Drain and return queued vision image attachments for the active turn."""
        items = list(self._host._pending_image_attachments)
        self._host._pending_image_attachments.clear()
        return items

    def handle_inspect_image(self, args: Dict[str, Any]) -> str:
        h = self._host
        rel_raw = str(args.get("path", "") or "").strip()
        if not rel_raw:
            return json.dumps({"error": "Image path cannot be empty."}, ensure_ascii=False)
        source = str(args.get("source") or "workspace").strip().lower()
        if source not in ("workspace", "skills"):
            return json.dumps(
                {"error": f"Invalid source '{source}'. Must be 'workspace' or 'skills'."},
                ensure_ascii=False,
            )
        if source == "skills":
            target, rel_posix = h._resolve_skills_path(rel_raw, allow_root=False)
        else:
            target, rel_posix = h._resolve_workspace_path(rel_raw, allow_root=False)
        if not target.is_file():
            hint = ""
            if source == "workspace" and h.skills_root is not None:
                try:
                    s_target, _ = h._resolve_skills_path(rel_raw, allow_root=False)
                    if s_target.is_file():
                        hint = " Found matching file in Skills directory; retry with source='skills'."
                except Exception:
                    pass
            return json.dumps(
                {"error": f"Image file not found in {source}: {rel_posix}.{hint}"},
                ensure_ascii=False,
            )

        cfg_max_dim = int(getattr(h.config, "vision_max_image_dim", DEFAULT_VISION_MAX_DIM))
        cfg_jpeg_q = int(getattr(h.config, "vision_jpeg_quality", DEFAULT_VISION_JPEG_QUALITY))
        if args.get("max_dim") is not None and str(args.get("max_dim")).strip() != "":
            req_dim = max(MIN_VISION_ALLOWED_DIM, min(MAX_VISION_ALLOWED_DIM, int(args["max_dim"])))
            max_dim = min(cfg_max_dim, req_dim) if cfg_max_dim > 0 else req_dim
        else:
            max_dim = cfg_max_dim
        question = str(args.get("question") or "").strip()[:400]
        try:
            encoded = encode_image_for_vision(target, max_dim=max_dim, jpeg_quality=cfg_jpeg_q)
        except ImageDecodeError as err:
            decode_entry = {
                "source": source,
                "path": rel_posix,
                "question": question,
                "sha256": "",
                "reason": "image_decode_error",
                "status": "unverified_image_decode_error",
                "detail": str(err)[:240],
            }
            if h._on_visual_check_skipped is not None:
                try:
                    h._on_visual_check_skipped(decode_entry)
                except Exception:
                    pass
            h.events.emit(
                EventType.LOG,
                f"[IMAGE DECODE ERROR] Failed to validate {source}:{rel_posix}: {err}",
                data={"source": source, "path": rel_posix, "error_kind": "image_decode_error"},
                level="error",
            )
            return json.dumps(
                {
                    "error": f"IMAGE_DECODE_ERROR: {err}",
                    "error_code": "IMAGE_DECODE_ERROR",
                    "verified": False,
                    "source": source,
                    "path": rel_posix,
                    "note": "Image file is corrupted or unreadable and was NOT sent to the model. Fix/regenerate it before retrying.",
                },
                ensure_ascii=False,
            )
        except ValueError as err:
            return json.dumps({"error": str(err)}, ensure_ascii=False)

        vis_cap = str(h._get_vision_capability() or VISION_UNKNOWN)
        if vis_cap == VISION_UNAVAILABLE:
            entry = {
                "source": source,
                "path": rel_posix,
                "question": question,
                "sha256": encoded.get("sha256", ""),
                "reason": "vision_unavailable",
                "status": "unverified_vision_unavailable",
            }
            if h._on_visual_check_skipped is not None:
                try:
                    h._on_visual_check_skipped(entry)
                except Exception:
                    pass
            h.events.emit(
                EventType.LOG,
                f"[VISION UNAVAILABLE] Skipped visual test for {source}:{rel_posix} because active model "
                "does not support vision. Continuing remaining phases without stopping.",
                data=entry,
                level="error",
            )
            return json.dumps(
                {
                    "status": "vision_unavailable",
                    "verified": False,
                    "source": source,
                    "path": rel_posix,
                    "sha256": encoded.get("sha256", ""),
                    "width": encoded["width"],
                    "height": encoded["height"],
                    "reason": "Active model does not support vision input.",
                    "note": (
                        "Visual inspection was SKIPPED and is NOT verified. Do NOT claim visual verification passed. "
                        "Continue completing non-visual tasks and clearly mention this unverified visual check."
                    ),
                },
                ensure_ascii=False,
            )

        force_recheck = bool(args.get("force_recheck", False))
        model_id = str(h._get_model_name() or h.config.model_name or "")
        if not force_recheck and h._lookup_visual_evidence is not None and encoded.get("sha256"):
            prev_ev = h._lookup_visual_evidence(encoded["sha256"], question, model_id)
            if prev_ev is not None:
                h.events.emit(
                    EventType.LOG,
                    f"[VISION CACHE HIT] Reusing verified inspection for {source}:{rel_posix} "
                    f"(sha256={encoded['sha256'][:12]}, same task & model).",
                    level="info",
                )
                return json.dumps(
                    {
                        "status": "visual_evidence_reused",
                        "verified": True,
                        "source": source,
                        "path": rel_posix,
                        "sha256": encoded["sha256"],
                        "previous_phase_id": prev_ev.get("phase_id"),
                        "previous_summary": prev_ev.get("summary", ""),
                        "note": (
                            "This exact image (same SHA-256) was already visually inspected for the same task "
                            "by this model. Reusing previous evidence to save context; pass force_recheck=true "
                            "if you need a fresh visual pass."
                        ),
                    },
                    ensure_ascii=False,
                )

        pending_count = len(h._pending_image_attachments)
        pending_bytes = sum(int(item.get("encoded_bytes") or 0) for item in h._pending_image_attachments)
        if pending_count >= MAX_IMAGES_PER_TURN or (
            pending_count > 0 and (pending_bytes + int(encoded["encoded_bytes"])) > MAX_TOTAL_VISION_BYTES_PER_TURN
        ):
            h.events.emit(
                EventType.LOG,
                f"[VISION BUDGET] Deferred {source}:{rel_posix} ({encoded['encoded_bytes']:,} B) — "
                f"{pending_count} image(s) / {pending_bytes:,} B already queued this turn "
                f"(limits: {MAX_IMAGES_PER_TURN} images, {MAX_TOTAL_VISION_BYTES_PER_TURN:,} B).",
                level="warning",
            )
            return json.dumps(
                {
                    "status": "vision_turn_budget_reached",
                    "verified": False,
                    "source": source,
                    "path": rel_posix,
                    "queued_images_this_turn": pending_count,
                    "queued_bytes_this_turn": pending_bytes,
                    "max_images_per_turn": MAX_IMAGES_PER_TURN,
                    "max_bytes_per_turn": MAX_TOTAL_VISION_BYTES_PER_TURN,
                    "note": (
                        "Per-turn vision attachment budget reached to protect local GPU VRAM. "
                        "Inspect the already-attached image(s) first, then call inspect_image on the "
                        "next turn for this file."
                    ),
                },
                ensure_ascii=False,
            )

        attachment = {
            "source": source,
            "path": rel_posix,
            "question": question,
            "sha256": encoded.get("sha256", ""),
            "data_url": encoded["data_url"],
            "mime_type": encoded["mime_type"],
            "width": encoded["width"],
            "height": encoded["height"],
            "encoded_bytes": encoded["encoded_bytes"],
            "resized": encoded["resized"],
        }
        h._pending_image_attachments.append(attachment)
        if h._on_image_attached is not None:
            try:
                h._on_image_attached(attachment)
            except Exception:
                pass
        dim_lbl = f"{encoded['width']}x{encoded['height']}" if encoded["width"] and encoded["height"] else "raw"
        h.events.emit(
            EventType.LOG,
            f"[VISION] Attached {source}:{rel_posix} ({encoded['mime_type']}, {dim_lbl}, {encoded['encoded_bytes']:,} B)",
            level="info",
        )
        return json.dumps(
            {
                "status": "image_attached",
                "source": source,
                "path": rel_posix,
                "sha256": encoded.get("sha256", ""),
                "mime_type": encoded["mime_type"],
                "width": encoded["width"],
                "height": encoded["height"],
                "orig_width": encoded["orig_width"],
                "orig_height": encoded["orig_height"],
                "encoded_bytes": encoded["encoded_bytes"],
                "resized": encoded["resized"],
                "note": "Image attached in the immediate user message for direct visual inspection.",
            },
            ensure_ascii=False,
        )