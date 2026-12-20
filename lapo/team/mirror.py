"""
RemoteWorkspaceAdapter & Optional One-Way Read-Only Pull Mirror (Phase C2 — MIR-01..02).

Security invariants (ADR-001-TEAM-VSCODE §2.6 #15):
- `RemoteWorkspaceAdapter` confines every member's agent read/write/delete strictly to their
  isolated Session Workspace via `SessionManager` — never touches the Canonical folder directly.
- `PullMirrorService` (Host) & `PullMirrorClient` (Client) implement a strictly OPT-IN,
  ONE-WAY READ-ONLY convenience mirror (Host -> Client):
  - Enforces `read_allow_globs` and secret denylists server-side BEFORE reading/exporting any blob.
  - Rejects symlinks/junctions and detects Windows case-insensitive path collisions (`lower()`).
  - Enforces `max_files` and `max_total_bytes` caps.
  - Produces consistent snapshot manifests with explicit Tombstone deletes for removed files.
  - Client verifies EVERY blob's SHA-256 against the manifest BEFORE writing to disk (raises
    `MirrorIntegrityError` on any mismatch) and writes `.lapo_mirror_readonly.json` (`writable=False`).
  - Mirror directories are NEVER accepted as a write or promotion source.
"""

from __future__ import annotations

import base64
import hashlib
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from lapo.config import atomic_write_json, read_json_safe
from lapo.mcp.policies import match_glob_patterns
from lapo.team.models import utc_now_iso
from lapo.team.sessions import (
    SessionManager,
    _SKIP_DIR_NAMES,
    _canonical_manifest_bytes,
    _is_symlink_or_junction,
    _normalize_rel_posix,
    _sha256_bytes,
    _sha256_file,
)
from lapo.tools.tool_schemas import is_sensitive_file_name

MIRROR_READONLY_MARKER = ".lapo_mirror_readonly.json"


class MirrorIntegrityError(ValueError):
    """Raised when a mirrored blob fails SHA-256 verification or violates safety checks."""


class RemoteWorkspaceAdapter:
    """
    Confines a remote team member's local/cloud AI agent operations strictly to their
    assigned isolated Session Workspace on the Host.
    """

    def __init__(
        self,
        session_manager: SessionManager,
        *,
        session_id: str,
        actor_id: str,
    ) -> None:
        self.session_manager = session_manager
        self.session_id = str(session_id).strip()
        self.actor_id = str(actor_id).strip()

    def read_file(self, rel_path: str) -> Dict[str, Any]:
        return self.session_manager.read_session_file(self.session_id, rel_path)

    def write_file(self, rel_path: str, content: str) -> Dict[str, Any]:
        return self.session_manager.write_session_file(
            self.session_id,
            rel_path,
            content,
            actor_id=self.actor_id,
        )

    def delete_file(self, rel_path: str) -> Dict[str, Any]:
        return self.session_manager.delete_session_file(
            self.session_id,
            rel_path,
            actor_id=self.actor_id,
        )

    def changeset(self) -> Dict[str, Any]:
        return self.session_manager.compute_changeset(self.session_id)


@dataclass
class MirrorConfig:
    enabled: bool = False  # Strictly opt-in (ADR §2.6 #15)
    max_files: int = 2000
    max_total_bytes: int = 50 * 1024 * 1024  # 50 MB default cap
    max_single_file_bytes: int = 5 * 1024 * 1024  # 5 MB per-file cap


class PullMirrorService:
    """Host-side One-Way Read-Only Pull Mirror snapshot & blob provider."""

    def __init__(self, config: Optional[MirrorConfig] = None) -> None:
        self.config = config or MirrorConfig(enabled=False)

    def build_manifest(
        self,
        source_dir: str | Path,
        *,
        workspace_alias: str,
        read_allow_globs: Sequence[str] = (),
        previous_paths: Sequence[str] = (),
    ) -> Dict[str, Any]:
        if not self.config.enabled:
            return {
                "ok": False,
                "status": "mirror_disabled",
                "error": "One-Way Read-Only Pull Mirror is strictly opt-in and currently disabled.",
            }

        root = Path(source_dir).expanduser().resolve()
        if not root.is_dir():
            return {"ok": False, "status": "not_found", "error": f"Source directory not found: {root}"}

        files: Dict[str, Dict[str, Any]] = {}
        seen_lower: Dict[str, str] = {}
        total_bytes = 0
        skipped_secrets = 0
        skipped_symlinks = 0
        case_collisions: List[Tuple[str, str]] = []

        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            cur = Path(dirpath)
            kept_dirs: List[str] = []
            for d in sorted(dirnames):
                if d in _SKIP_DIR_NAMES:
                    continue
                cand = cur / d
                if _is_symlink_or_junction(cand):
                    skipped_symlinks += 1
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if fname == MIRROR_READONLY_MARKER or fname == "user_request.json" or fname.startswith("readed_user_request_"):
                    skipped_secrets += 1
                    continue
                if is_sensitive_file_name(fname):
                    skipped_secrets += 1
                    continue
                fpath = cur / fname
                if _is_symlink_or_junction(fpath):
                    skipped_symlinks += 1
                    continue
                try:
                    rel = fpath.relative_to(root).as_posix()
                except ValueError:
                    continue
                if read_allow_globs and not match_glob_patterns(rel, read_allow_globs):
                    continue

                # Windows case-collision guard (ADR §2.6 #15)
                low = rel.lower()
                if low in seen_lower and seen_lower[low] != rel:
                    case_collisions.append((seen_lower[low], rel))
                    continue
                seen_lower[low] = rel

                try:
                    size = fpath.stat().st_size
                except OSError:
                    continue
                if size > self.config.max_single_file_bytes:
                    return {
                        "ok": False,
                        "status": "mirror_file_too_large",
                        "error": f"File '{rel}' ({size} bytes) exceeds max_single_file_bytes ({self.config.max_single_file_bytes}).",
                    }
                if len(files) + 1 > self.config.max_files:
                    return {
                        "ok": False,
                        "status": "mirror_max_files_exceeded",
                        "error": f"Mirror snapshot exceeds max_files limit ({self.config.max_files}).",
                    }
                if total_bytes + size > self.config.max_total_bytes:
                    return {
                        "ok": False,
                        "status": "mirror_max_bytes_exceeded",
                        "error": f"Mirror snapshot exceeds max_total_bytes limit ({self.config.max_total_bytes}).",
                    }
                digest = _sha256_file(fpath)
                files[rel] = {"sha256": digest, "size": int(size)}
                total_bytes += int(size)

        if case_collisions:
            return {
                "ok": False,
                "status": "windows_case_collision",
                "error": f"Refusing mirror due to Windows case-insensitive path collision(s): {case_collisions[:5]}",
                "collisions": case_collisions,
            }

        prev_set = {_normalize_rel_posix(p) for p in (previous_paths or ()) if str(p or "").strip()}
        tombstones = sorted(p for p in prev_set if p not in files)
        manifest_sha256 = _sha256_bytes(_canonical_manifest_bytes({"files": files, "tombstones": tombstones}))

        return {
            "ok": True,
            "mode": "one_way_readonly_pull_mirror",
            "writable": False,
            "workspace_alias": workspace_alias,
            "generated_utc": utc_now_iso(),
            "manifest_sha256": manifest_sha256,
            "file_count": len(files),
            "total_bytes": total_bytes,
            "skipped_secrets": skipped_secrets,
            "skipped_symlinks": skipped_symlinks,
            "files": files,
            "tombstones": tombstones,
        }

    def read_blob(
        self,
        source_dir: str | Path,
        rel_path: str,
        *,
        read_allow_globs: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """Export a single verified file blob (base64 + SHA-256) strictly after scope & secret checks."""
        if not self.config.enabled:
            return {"ok": False, "status": "mirror_disabled", "error": "Pull Mirror is disabled."}
        norm = _normalize_rel_posix(rel_path)
        parts = norm.split("/")
        if parts[0] in _SKIP_DIR_NAMES or is_sensitive_file_name(parts[-1]):
            return {"ok": False, "status": "denied", "error": f"Path '{norm}' is excluded from mirror."}
        if read_allow_globs and not match_glob_patterns(norm, read_allow_globs):
            return {"ok": False, "status": "denied", "error": f"Path '{norm}' is outside read_allow_globs."}

        root = Path(source_dir).expanduser().resolve()
        cand = root / norm
        cur = root
        for part in parts:
            cur = cur / part
            if cur.exists() and _is_symlink_or_junction(cur):
                return {"ok": False, "status": "denied", "error": f"Symlink/junction blocked: '{norm}'."}
        resolved = cand.resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            return {"ok": False, "status": "denied", "error": "Path escapes workspace."}
        if not resolved.is_file():
            return {"ok": False, "status": "not_found", "error": f"File '{norm}' not found."}
        raw = resolved.read_bytes()
        if len(raw) > self.config.max_single_file_bytes:
            return {"ok": False, "status": "mirror_file_too_large", "error": "File exceeds size cap."}
        return {
            "ok": True,
            "path": norm,
            "sha256": _sha256_bytes(raw),
            "size": len(raw),
            "content_b64": base64.b64encode(raw).decode("ascii"),
        }


class PullMirrorClient:
    """
    Client-side One-Way Read-Only Pull Mirror materializer.
    Verifies EVERY blob SHA-256 against the Host manifest BEFORE writing to disk,
    applies Tombstone deletes safely inside the mirror folder, and writes a read-only marker.
    """

    def __init__(self, mirror_root: str | Path) -> None:
        self.mirror_root = Path(mirror_root).expanduser().resolve()
        self.mirror_root.mkdir(parents=True, exist_ok=True)
        self.marker_path = self.mirror_root / MIRROR_READONLY_MARKER

    def apply_snapshot(
        self,
        manifest: Dict[str, Any],
        blobs_by_path: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not manifest.get("ok"):
            raise MirrorIntegrityError(f"Cannot apply invalid mirror manifest: {manifest.get('error')}")

        files_meta = manifest.get("files") or {}
        tombstones = list(manifest.get("tombstones") or [])

        # Phase 1: Validate ALL paths, detect Windows case collisions, and verify EVERY blob SHA-256 BEFORE disk writes
        seen_lower: Dict[str, str] = {}
        staged_bytes: Dict[str, bytes] = {}
        for rel_raw, meta in sorted(files_meta.items()):
            norm = _normalize_rel_posix(rel_raw)
            low = norm.lower()
            if low in seen_lower and seen_lower[low] != norm:
                raise MirrorIntegrityError(f"Windows case collision in mirror manifest: '{seen_lower[low]}' vs '{norm}'.")
            seen_lower[low] = norm

            expected_sha = str(meta.get("sha256") or "").strip().lower()
            target = (self.mirror_root / norm).resolve()
            try:
                target.relative_to(self.mirror_root)
            except ValueError:
                raise MirrorIntegrityError(f"Path '{norm}' escapes mirror root.")

            # Reuse already-verified local file if identical
            if target.is_file() and not _is_symlink_or_junction(target) and _sha256_file(target) == expected_sha:
                continue

            blob = blobs_by_path.get(norm)
            if not isinstance(blob, dict) or not blob.get("content_b64"):
                raise MirrorIntegrityError(f"Missing blob payload for mirrored file '{norm}'.")
            raw_bytes = base64.b64decode(str(blob["content_b64"]).encode("ascii"))
            actual_sha = _sha256_bytes(raw_bytes)
            if actual_sha != expected_sha:
                raise MirrorIntegrityError(
                    f"Blob SHA-256 mismatch for '{norm}' (expected={expected_sha[:16]}..., actual={actual_sha[:16]}...)."
                )
            staged_bytes[norm] = raw_bytes

        # Phase 2: Commit verified blobs & apply Tombstone deletes
        written: List[str] = []
        deleted: List[str] = []
        for norm, raw_bytes in staged_bytes.items():
            dst = self.mirror_root / norm
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(raw_bytes)
            written.append(norm)

        for tomb in tombstones:
            norm_t = _normalize_rel_posix(tomb)
            dst_t = (self.mirror_root / norm_t).resolve()
            try:
                dst_t.relative_to(self.mirror_root)
            except ValueError:
                raise MirrorIntegrityError(f"Tombstone '{norm_t}' escapes mirror root.")
            if dst_t.is_file() and not _is_symlink_or_junction(dst_t):
                dst_t.unlink()
                deleted.append(norm_t)

        atomic_write_json(
            self.marker_path,
            {
                "mode": "one_way_readonly_pull_mirror",
                "writable": False,
                "promotion_allowed": False,
                "workspace_alias": str(manifest.get("workspace_alias") or ""),
                "manifest_sha256": str(manifest.get("manifest_sha256") or ""),
                "synced_utc": utc_now_iso(),
                "tracked_paths": sorted(files_meta.keys()),
            },
        )
        return {
            "ok": True,
            "status": "mirrored",
            "writable": False,
            "written_count": len(written),
            "deleted_count": len(deleted),
            "written": written,
            "deleted": deleted,
            "manifest_sha256": str(manifest.get("manifest_sha256") or ""),
        }

    @staticmethod
    def is_readonly_mirror_dir(path: str | Path) -> bool:
        return (Path(path).expanduser().resolve() / MIRROR_READONLY_MARKER).is_file()
