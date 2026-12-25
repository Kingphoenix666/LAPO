"""
Multimodal / Vision helpers for LAPO:
- Vision capability state constants (available / unavailable / unknown)
- Safe local image validation, downscaling & compression (Pillow + Windows GDI fallback + stdlib dimension probing)
- Non-destructive API payload sanitization & in-flight downscaling for HTTP 500/413 vision recovery
- Multimodal-safe text extraction, suffix appending, and automatic post-view base64 compaction
"""
from __future__ import annotations

import base64
import copy
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VISION_AVAILABLE = "available"
VISION_UNAVAILABLE = "unavailable"
VISION_UNKNOWN = "unknown"

SUPPORTED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}
MIME_BY_EXT: Dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
    ".gif": "image/gif",
}

MAX_IMAGE_FILE_BYTES = 12 * 1024 * 1024
MIN_VISION_ALLOWED_DIM = 256
DEFAULT_VISION_MAX_DIM = 1280
MAX_VISION_ALLOWED_DIM = 2048
MAX_VISION_ENCODED_BYTES = 1_500_000
MAX_PNG_UNCOMPRESSED_PASSTHROUGH_BYTES = 600_000
MIN_VISION_JPEG_QUALITY = 40
DEFAULT_VISION_JPEG_QUALITY = 85
MAX_VISION_JPEG_QUALITY = 95
MAX_IMAGES_PER_TURN = 3
MAX_TOTAL_VISION_BYTES_PER_TURN = 3_000_000


def normalize_vision_max_dim(raw: Any, default: int = DEFAULT_VISION_MAX_DIM) -> int:
    """Validate vision max image dimension: 0 = original (no dimension cap), or [256, 2048]."""
    if raw is None or str(raw).strip() == "":
        return int(default)
    if isinstance(raw, bool):
        raise ValueError("vision_max_image_dim must be 0 or an integer between 256 and 2048.")
    val = int(str(raw).strip())
    if val == 0:
        return 0
    if not (MIN_VISION_ALLOWED_DIM <= val <= MAX_VISION_ALLOWED_DIM):
        raise ValueError(
            f"vision_max_image_dim must be 0 (original) or between {MIN_VISION_ALLOWED_DIM} and {MAX_VISION_ALLOWED_DIM} px."
        )
    return val


def normalize_vision_jpeg_quality(raw: Any, default: int = DEFAULT_VISION_JPEG_QUALITY) -> int:
    """Validate vision JPEG compression quality in [40, 95]."""
    if raw is None or str(raw).strip() == "":
        return int(default)
    if isinstance(raw, bool):
        raise ValueError("vision_jpeg_quality must be an integer between 40 and 95.")
    val = int(str(raw).strip())
    if not (MIN_VISION_JPEG_QUALITY <= val <= MAX_VISION_JPEG_QUALITY):
        raise ValueError(
            f"vision_jpeg_quality must be between {MIN_VISION_JPEG_QUALITY} and {MAX_VISION_JPEG_QUALITY}."
        )
    return val

_DATA_URL_IMAGE_RE = re.compile(r"^data:(image/[a-zA-Z0-9.+-]+);base64,(.+)$", re.DOTALL)


class ImageDecodeError(ValueError):
    """Raised when an image file is corrupted, truncated, or fails pixel-stream decoding."""


def _probe_png_dimensions(raw: bytes) -> Tuple[Optional[int], Optional[int]]:
    if len(raw) >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR":
        w, h = struct.unpack(">II", raw[16:24])
        return int(w), int(h)
    return None, None


def _probe_jpeg_dimensions(raw: bytes) -> Tuple[Optional[int], Optional[int]]:
    """Pure-stdlib SOF marker parser so JPEG width/height are always known even without Pillow."""
    if len(raw) < 4 or raw[:2] != b"\xff\xd8":
        return None, None
    pos = 2
    n = len(raw)
    sof_markers = {
        0xC0, 0xC1, 0xC2, 0xC3,
        0xC5, 0xC6, 0xC7,
        0xC9, 0xCA, 0xCB,
        0xCD, 0xCE, 0xCF,
    }
    while pos + 4 <= n:
        if raw[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and raw[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = raw[pos]
        pos += 1
        if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        if pos + 2 > n:
            break
        seg_len = struct.unpack(">H", raw[pos:pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            break
        if marker in sof_markers and seg_len >= 7:
            h, w = struct.unpack(">HH", raw[pos + 3:pos + 7])
            if w > 0 and h > 0:
                return int(w), int(h)
            break
        pos += seg_len
    return None, None


def _probe_image_dimensions(raw: bytes, ext: str) -> Tuple[Optional[int], Optional[int]]:
    if ext == ".png":
        return _probe_png_dimensions(raw)
    if ext in (".jpg", ".jpeg"):
        return _probe_jpeg_dimensions(raw)
    return None, None


def _validate_png_chunks(raw: bytes, filename: str) -> None:
    if len(raw) < 33 or raw[:8] != b"\x89PNG\r\n\x1a\n" or raw[12:16] != b"IHDR":
        raise ImageDecodeError(f"Invalid PNG header in '{filename}'.")
    w, h = struct.unpack(">II", raw[16:24])
    if w <= 0 or h <= 0:
        raise ImageDecodeError(f"Invalid PNG dimensions ({w}x{h}) in '{filename}'.")
    pos = 8
    idat_parts: List[bytes] = []
    saw_iend = False
    n = len(raw)
    while pos + 12 <= n:
        length = struct.unpack(">I", raw[pos:pos + 4])[0]
        ctype = raw[pos + 4:pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if crc_end > n:
            raise ImageDecodeError(f"Truncated PNG chunk '{ctype!r}' in '{filename}'.")
        if ctype == b"IDAT":
            idat_parts.append(raw[data_start:data_end])
        elif ctype == b"IEND":
            saw_iend = True
            break
        pos = crc_end
    if not saw_iend:
        raise ImageDecodeError(f"Truncated PNG stream (missing IEND) in '{filename}'.")
    if not idat_parts:
        raise ImageDecodeError(f"PNG file '{filename}' contains no IDAT image data.")
    try:
        zlib.decompress(b"".join(idat_parts))
    except zlib.error as err:
        raise ImageDecodeError(f"Broken PNG data stream in '{filename}': {err}") from err


def validate_image_bytes(raw: bytes, ext: str, filename: str = "image") -> None:
    """Fast stdlib header/stream validation so broken images are caught even without Pillow installed."""
    if not raw:
        raise ImageDecodeError(f"Image file is empty: '{filename}'.")
    if ext == ".png":
        _validate_png_chunks(raw, filename)
    elif ext in (".jpg", ".jpeg"):
        if len(raw) < 4 or raw[:3] != b"\xff\xd8\xff":
            raise ImageDecodeError(f"Invalid JPEG header in '{filename}'.")
        if b"\xff\xd9" not in raw:
            raise ImageDecodeError(f"Truncated JPEG stream (missing EOI marker) in '{filename}'.")
    elif ext == ".gif":
        if len(raw) < 10 or raw[:6] not in (b"GIF87a", b"GIF89a"):
            raise ImageDecodeError(f"Invalid GIF header in '{filename}'.")
    elif ext == ".bmp":
        if len(raw) < 26 or raw[:2] != b"BM":
            raise ImageDecodeError(f"Invalid BMP header in '{filename}'.")
    elif ext == ".webp":
        if len(raw) < 12 or raw[:4] != b"RIFF" or raw[8:12] != b"WEBP":
            raise ImageDecodeError(f"Invalid WEBP header in '{filename}'.")


def _has_meaningful_alpha(img: Any) -> bool:
    """
    Return True only if the image actually contains non-opaque pixels (alpha < 255).
    Prevents opaque 32-bit RGBA screenshots/crops from staying as multi-MB PNGs.
    """
    if img.mode not in ("RGBA", "LA") and "transparency" not in (getattr(img, "info", None) or {}):
        return False
    try:
        rgba = img if img.mode == "RGBA" else img.convert("RGBA")
        alpha_band = rgba.getchannel("A")
        min_a, _ = alpha_band.getextrema()
        return int(min_a) < 255
    except Exception:
        return True


def _reencode_bytes_with_pillow(
    raw: bytes,
    *,
    source_ext: str,
    max_dim: int,
    max_bytes: int = MAX_VISION_ENCODED_BYTES,
    jpeg_quality: int = DEFAULT_VISION_JPEG_QUALITY,
    force_reencode: bool = False,
) -> Optional[Tuple[bytes, str, int, int, int, int, bool]]:
    """
    Decode, EXIF-transpose, downscale, and compress image bytes with Pillow.
    Returns `(out_bytes, mime, width, height, orig_w, orig_h, resized)` or `None` if Pillow is unavailable.
    Raises `ImageDecodeError` if Pillow cannot decode the stream.
    """
    try:
        from PIL import Image, ImageOps  # type: ignore
    except ImportError:
        return None

    try:
        with Image.open(io.BytesIO(raw)) as img:
            # Full pixel decode via load() catches broken/truncated streams that verify() misses
            img.load()
            img = ImageOps.exif_transpose(img)
            orig_w, orig_h = img.size
            width, height = orig_w, orig_h
            resized = False
            needs_resize = max_dim > 0 and max(width, height) > max_dim
            needs_convert = source_ext not in (".png", ".jpg", ".jpeg")
            oversized_png = source_ext == ".png" and len(raw) > MAX_PNG_UNCOMPRESSED_PASSTHROUGH_BYTES
            oversized_any = len(raw) > max_bytes

            if needs_resize:
                img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
                width, height = img.size
                resized = True

            if not (resized or needs_convert or oversized_png or oversized_any or force_reencode):
                mime = MIME_BY_EXT.get(source_ext, "image/png")
                return raw, mime, width, height, orig_w, orig_h, False

            has_alpha = _has_meaningful_alpha(img)

            def _encode_current(cur_img: Any, q: int, allow_png: bool) -> Tuple[bytes, str]:
                buf = io.BytesIO()
                if allow_png and has_alpha:
                    target_img = cur_img if cur_img.mode == "RGBA" else cur_img.convert("RGBA")
                    target_img.save(buf, format="PNG", optimize=True)
                    return buf.getvalue(), "image/png"
                rgb_img = cur_img if cur_img.mode == "RGB" else cur_img.convert("RGB")
                rgb_img.save(buf, format="JPEG", quality=q, optimize=True)
                return buf.getvalue(), "image/jpeg"

            work_img = img
            out_bytes, mime = _encode_current(work_img, jpeg_quality, allow_png=True)

            # Iteratively enforce max_bytes so local vision VRAM encoders never choke on huge images
            for q_step in (max(65, jpeg_quality - 10), 65):
                if len(out_bytes) <= max_bytes:
                    break
                out_bytes, mime = _encode_current(work_img, q_step, allow_png=False)

            shrink_dim = max(width, height)
            while len(out_bytes) > max_bytes and shrink_dim > 512:
                shrink_dim = max(512, int(shrink_dim * 0.75))
                work_img = work_img.copy()
                work_img.thumbnail((shrink_dim, shrink_dim), Image.Resampling.LANCZOS)
                width, height = work_img.size
                resized = True
                out_bytes, mime = _encode_current(work_img, 72, allow_png=False)

            return out_bytes, mime, width, height, orig_w, orig_h, resized
    except Exception as err:
        raise ImageDecodeError(f"Pillow decode failed: {err}") from err


def _downscale_via_windows_gdi(
    raw: bytes,
    *,
    source_ext: str,
    max_dim: int,
    jpeg_quality: int = DEFAULT_VISION_JPEG_QUALITY,
) -> Optional[Tuple[bytes, str, int, int]]:
    """
    Zero-dependency Windows fallback using .NET System.Drawing when Pillow is not installed
    and an image exceeds vision VRAM dimension or byte limits. Uses shell=False and env vars.
    """
    if os.name != "nt":
        return None
    ps_bin = shutil.which("pwsh") or shutil.which("powershell")
    if not ps_bin:
        return None
    tmp_dir = Path(tempfile.mkdtemp(prefix="lapo_vis_"))
    try:
        in_path = tmp_dir / f"in{source_ext or '.png'}"
        out_path = tmp_dir / "out.jpg"
        in_path.write_bytes(raw)
        ps_script = (
            "Add-Type -AssemblyName System.Drawing; "
            "$src = [System.Drawing.Image]::FromFile($env:LAPO_VIS_IN); "
            "$w = $src.Width; $h = $src.Height; $maxd = [int]$env:LAPO_VIS_MAXDIM; "
            "$scale = 1.0; if ($w -gt $maxd -or $h -gt $maxd) { "
            "$scale = [Math]::Min($maxd / [double]$w, $maxd / [double]$h) }; "
            "$nw = [Math]::Max(1, [int][Math]::Round($w * $scale)); "
            "$nh = [Math]::Max(1, [int][Math]::Round($h * $scale)); "
            "$bmp = New-Object System.Drawing.Bitmap($nw, $nh); "
            "$g = [System.Drawing.Graphics]::FromImage($bmp); "
            "$g.Clear([System.Drawing.Color]::White); "
            "$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic; "
            "$g.DrawImage($src, 0, 0, $nw, $nh); "
            "$g.Dispose(); $src.Dispose(); "
            "$codec = [System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | "
            "Where-Object { $_.MimeType -eq 'image/jpeg' } | Select-Object -First 1; "
            "$ep = New-Object System.Drawing.Imaging.EncoderParameters(1); "
            "$ep.Param[0] = New-Object System.Drawing.Imaging.EncoderParameter("
            "[System.Drawing.Imaging.Encoder]::Quality, [long][int]$env:LAPO_VIS_Q); "
            "$bmp.Save($env:LAPO_VIS_OUT, $codec, $ep); "
            "$bmp.Dispose(); "
            "Write-Output \"$nw $nh\""
        )
        env = {
            **os.environ,
            "LAPO_VIS_IN": str(in_path),
            "LAPO_VIS_OUT": str(out_path),
            "LAPO_VIS_MAXDIM": str(int(max_dim)),
            "LAPO_VIS_Q": str(int(jpeg_quality)),
        }
        proc = subprocess.run(
            [ps_bin, "-NoProfile", "-NonInteractive", "-Command", ps_script],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=12,
            env=env,
        )
        if proc.returncode != 0 or not out_path.is_file():
            return None
        out_bytes = out_path.read_bytes()
        if not out_bytes:
            return None
        nw, nh = _probe_jpeg_dimensions(out_bytes)
        if nw is None or nh is None:
            parts = (proc.stdout or "").strip().split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                nw, nh = int(parts[0]), int(parts[1])
        return out_bytes, "image/jpeg", int(nw or max_dim), int(nh or max_dim)
    except Exception:
        return None
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def encode_image_for_vision(
    target: Path,
    *,
    max_dim: int = DEFAULT_VISION_MAX_DIM,
    jpeg_quality: int = DEFAULT_VISION_JPEG_QUALITY,
) -> Dict[str, Any]:
    """Validate, decode-check, downscale/compress, and encode a local image into a vision data URL."""
    ext = target.suffix.lower()
    if ext not in SUPPORTED_IMAGE_EXTENSIONS:
        raise ValueError(
            f"Unsupported image format '{ext or '(none)'}'. "
            f"Supported formats: {', '.join(sorted(SUPPORTED_IMAGE_EXTENSIONS))}."
        )
    size_bytes = target.stat().st_size
    if size_bytes <= 0:
        raise ImageDecodeError(f"Image file is empty: {target.name}")
    if size_bytes > MAX_IMAGE_FILE_BYTES:
        raise ValueError(
            f"Image file too large ({size_bytes:,} bytes; limit is {MAX_IMAGE_FILE_BYTES:,} bytes)."
        )
    raw_dim_int = int(DEFAULT_VISION_MAX_DIM if max_dim is None else max_dim)
    clamped_dim = 0 if raw_dim_int == 0 else max(MIN_VISION_ALLOWED_DIM, min(MAX_VISION_ALLOWED_DIM, raw_dim_int))
    clamped_q = max(
        MIN_VISION_JPEG_QUALITY,
        min(MAX_VISION_JPEG_QUALITY, int(DEFAULT_VISION_JPEG_QUALITY if jpeg_quality is None else jpeg_quality)),
    )
    raw = target.read_bytes()
    file_sha256 = hashlib.sha256(raw).hexdigest()
    # Always run stdlib format/stream check first (works even without Pillow)
    validate_image_bytes(raw, ext, target.name)
    orig_w, orig_h = _probe_image_dimensions(raw, ext)
    width, height = orig_w, orig_h
    mime = MIME_BY_EXT[ext]
    out_bytes = raw
    resized = False
    decoded_with_pillow = False

    try:
        pil_res = _reencode_bytes_with_pillow(
            raw,
            source_ext=ext,
            max_dim=clamped_dim,
            max_bytes=MAX_VISION_ENCODED_BYTES,
            jpeg_quality=clamped_q,
        )
    except ImageDecodeError as err:
        raise ImageDecodeError(
            f"Corrupted or unreadable image '{target.name}' ({err})"
        ) from err

    if pil_res is not None:
        out_bytes, mime, width, height, orig_w, orig_h, resized = pil_res
        decoded_with_pillow = True
    else:
        needs_fallback_resize = (
            len(raw) > MAX_VISION_ENCODED_BYTES
            or (ext == ".png" and len(raw) > MAX_PNG_UNCOMPRESSED_PASSTHROUGH_BYTES)
            or (clamped_dim > 0 and orig_w is not None and orig_h is not None and max(orig_w, orig_h) > clamped_dim)
        )
        if needs_fallback_resize:
            gdi_dim = clamped_dim if clamped_dim > 0 else MAX_VISION_ALLOWED_DIM
            gdi_res = _downscale_via_windows_gdi(
                raw,
                source_ext=ext,
                max_dim=gdi_dim,
                jpeg_quality=clamped_q,
            )
            if gdi_res is not None:
                out_bytes, mime, width, height = gdi_res
                resized = True
                if len(out_bytes) > MAX_VISION_ENCODED_BYTES:
                    gdi_res2 = _downscale_via_windows_gdi(
                        raw,
                        source_ext=ext,
                        max_dim=min(960, gdi_dim),
                        jpeg_quality=min(72, clamped_q),
                    )
                    if gdi_res2 is not None and len(gdi_res2[0]) < len(out_bytes):
                        out_bytes, mime, width, height = gdi_res2
            elif len(raw) > MAX_VISION_ENCODED_BYTES * 2:
                raise ValueError(
                    f"Image '{target.name}' ({len(raw):,} bytes) exceeds safe vision payload limit "
                    f"and Pillow is not installed to downscale it. Install Pillow (`pip install Pillow`) "
                    "or provide a smaller image."
                )

    b64 = base64.b64encode(out_bytes).decode("ascii")
    return {
        "data_url": f"data:{mime};base64,{b64}",
        "mime_type": mime,
        "width": width,
        "height": height,
        "orig_width": orig_w,
        "orig_height": orig_h,
        "source_bytes": size_bytes,
        "encoded_bytes": len(out_bytes),
        "resized": resized,
        "sha256": file_sha256,
        "decoded_with_pillow": decoded_with_pillow,
    }


def downscale_message_images_for_retry(
    messages: List[Dict[str, Any]],
    *,
    max_dim: int = 768,
    jpeg_quality: int = 75,
) -> Tuple[List[Dict[str, Any]], int, int]:
    """
    Create a NON-DESTRUCTIVE copy of `messages` with any base64 `image_url` attachments
    downscaled & recompressed to a lighter footprint for automatic HTTP 500/413 vision recovery.
    Returns `(new_messages, shrunk_image_count, bytes_saved)`.
    """
    copied = copy.deepcopy(messages)
    shrunk_count = 0
    bytes_saved = 0
    ext_by_mime = {
        "image/png": ".png",
        "image/jpeg": ".jpg",
        "image/webp": ".webp",
        "image/bmp": ".bmp",
        "image/gif": ".gif",
    }
    for msg in copied:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if not isinstance(part, dict) or part.get("type") != "image_url":
                continue
            img_obj = part.get("image_url")
            if not isinstance(img_obj, dict):
                continue
            url = str(img_obj.get("url") or "")
            m = _DATA_URL_IMAGE_RE.match(url)
            if not m:
                continue
            mime_in, b64_in = m.group(1).lower(), m.group(2)
            try:
                raw = base64.b64decode(b64_in)
            except Exception:
                continue
            if not raw:
                continue
            src_ext = ext_by_mime.get(mime_in, ".png")
            new_bytes: Optional[bytes] = None
            new_mime = "image/jpeg"
            try:
                pil_res = _reencode_bytes_with_pillow(
                    raw,
                    source_ext=src_ext,
                    max_dim=max_dim,
                    max_bytes=450_000,
                    jpeg_quality=jpeg_quality,
                    force_reencode=True,
                )
            except Exception:
                pil_res = None
            if pil_res is not None:
                new_bytes, new_mime = pil_res[0], pil_res[1]
            else:
                gdi_res = _downscale_via_windows_gdi(
                    raw,
                    source_ext=src_ext,
                    max_dim=max_dim,
                    jpeg_quality=jpeg_quality,
                )
                if gdi_res is not None:
                    new_bytes, new_mime = gdi_res[0], gdi_res[1]
            if new_bytes and len(new_bytes) < len(raw):
                new_b64 = base64.b64encode(new_bytes).decode("ascii")
                img_obj["url"] = f"data:{new_mime};base64,{new_b64}"
                shrunk_count += 1
                bytes_saved += len(raw) - len(new_bytes)
    return copied, shrunk_count, bytes_saved


def content_to_plain_text(content: Any) -> str:
    """Safely convert either a string or OpenAI multimodal content list into plain text."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for item in content:
            if isinstance(item, dict):
                itype = item.get("type")
                if itype == "text":
                    txt = str(item.get("text") or "")
                    if txt:
                        parts.append(txt)
                elif itype == "image_url":
                    parts.append("[attached image]")
            elif isinstance(item, str) and item:
                parts.append(item)
        return "\n".join(parts)
    return str(content)


def append_text_to_message_content(
    msg: Dict[str, Any],
    suffix: str,
    *,
    rstrip_existing: bool = False,
    sep: str = "",
) -> None:
    """Append text safely to a message whose `content` may be a string or a multimodal list."""
    cur = msg.get("content")
    if isinstance(cur, list):
        for item in reversed(cur):
            if isinstance(item, dict) and item.get("type") == "text":
                base = str(item.get("text") or "")
                if rstrip_existing:
                    base = base.rstrip()
                item["text"] = f"{base}{sep}{suffix}"
                return
        cur.append({"type": "text", "text": suffix})
        return
    base = str(cur or "")
    if rstrip_existing:
        base = base.rstrip()
    msg["content"] = f"{base}{sep}{suffix}"


def _has_image_url_part(content: Any) -> bool:
    if not isinstance(content, list):
        return False
    return any(isinstance(p, dict) and p.get("type") == "image_url" for p in content)


def has_image_attachments(messages: List[Dict[str, Any]]) -> bool:
    """Return True if any message in the list contains an OpenAI `image_url` part."""
    return any(_has_image_url_part(m.get("content")) for m in messages if isinstance(m, dict))


def sanitize_messages_for_text_only(
    messages: List[Dict[str, Any]],
    *,
    reason: str = "Active model does not support vision input.",
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Create a NON-DESTRUCTIVE copy of `messages` for API submission with all `image_url`
    blocks replaced by an explicit text notice.
    Original `messages` (and journal.json) remain untouched so resuming later with a
    vision-capable model still retains the original images.
    """
    sanitized: List[Dict[str, Any]] = []
    stripped_images = 0
    for msg in messages:
        if not isinstance(msg, dict):
            sanitized.append(msg)
            continue
        content = msg.get("content")
        if not _has_image_url_part(content):
            sanitized.append(msg)
            continue
        msg_copy = copy.deepcopy(msg)
        text_parts: List[str] = []
        img_count = 0
        for part in msg_copy.get("content") or []:
            if not isinstance(part, dict):
                continue
            ptype = part.get("type")
            if ptype == "text":
                t = str(part.get("text") or "")
                if t:
                    text_parts.append(t)
            elif ptype == "image_url":
                img_count += 1
        stripped_images += img_count
        notice = (
            f"[VISION OMITTED FOR API REQUEST: {img_count} attached image(s) were NOT sent "
            f"({reason}). Visual verification for these image(s) was NOT performed — do NOT "
            "claim visual checks passed. Proceed with remaining non-visual tasks.]"
        )
        text_parts.append(notice)
        msg_copy["content"] = "\n\n".join(text_parts)
        sanitized.append(msg_copy)
    return sanitized, stripped_images


def compact_viewed_image_messages(messages: List[Dict[str, Any]]) -> Tuple[int, int]:
    """
    Collapse base64 `image_url` payloads in earlier multimodal messages once an assistant
    reply has already been recorded after them. Leaves unviewed images intact.
    Returns `(compacted_message_count, chars_saved)`.
    """
    last_assistant_idx = -1
    for i, m in enumerate(messages):
        if m.get("role") == "assistant":
            last_assistant_idx = i
    if last_assistant_idx <= 0:
        return 0, 0
    compacted = 0
    chars_saved = 0
    for i in range(last_assistant_idx):
        msg = messages[i]
        content = msg.get("content")
        if not _has_image_url_part(content):
            continue
        orig_chars = 0
        text_parts: List[str] = []
        img_count = 0
        for part in content:
            if not isinstance(part, dict):
                continue
            ptype = part.get("type")
            if ptype == "text":
                t = str(part.get("text") or "")
                orig_chars += len(t)
                if t:
                    text_parts.append(t)
            elif ptype == "image_url":
                img_count += 1
                url_val = str((part.get("image_url") or {}).get("url") or "")
                orig_chars += len(url_val)
        receipt = (
            f"[ORCHESTRATOR VISION COMPACTED: {img_count} attached image(s) from this turn were "
            "already viewed by the model; base64 data removed from history to save context/disk. "
            "Call inspect_image again only if you need to re-examine the image.]"
        )
        text_parts.append(receipt)
        collapsed = "\n\n".join(text_parts)
        msg["content"] = collapsed
        compacted += 1
        chars_saved += max(0, orig_chars - len(collapsed))
    return compacted, chars_saved
