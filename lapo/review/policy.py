"""
Policy and authorization boundary for LAPO's isolated multi-agent Review Room.

This module is provider-neutral and has no dependency on the MCP SDK, Strata,
or LAPO's optional Laya supervision package.
"""
from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence, Tuple

from lapo.mcp.policies import match_glob_patterns
from lapo.tools.tool_schemas import is_ignored_dir_name, is_sensitive_file_name


DEFAULT_REQUIRED_INDEPENDENT_OBSERVERS: Tuple[str, ...] = (
    "observer:gpt",
    "observer:gemini",
)
DEFAULT_DENIED_PATHS: Tuple[str, ...] = (
    "**/.env",
    "**/.env.*",
    "**/*.key",
    "**/*.pem",
    "**/*.p12",
    "**/*.pfx",
    "**/*credentials*",
    "**/*secret*",
    "**/.ssh",
    "**/.ssh/**",
    "**/.aws",
    "**/.aws/**",
    "**/.azure",
    "**/.azure/**",
    "**/.gnupg",
    "**/.gnupg/**",
)
def _matches_review_glob(path: str, patterns: Sequence[str]) -> bool:
    """Match review allow/deny globs case-insensitively for Windows-safe policy behavior."""
    return match_glob_patterns(path.casefold(), (str(pattern).casefold() for pattern in patterns))


CAPABILITIES = {
    "activity": "observe_project",
    "source": "read_source",
    "finding": "submit_finding",
    "discussion": "discuss_findings",
    "board": "observe_project",
    "suggestion": "suggest_live_request",
}


def _as_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError("Policy boolean fields must be JSON booleans.")
    return value


def _as_patterns(value: Any, default: Sequence[str]) -> Tuple[str, ...]:
    if value is None:
        return tuple(default)
    if not isinstance(value, (list, tuple)) or any(not isinstance(item, str) for item in value):
        raise ValueError("Path and event filters must be arrays of strings.")
    return tuple(item.strip().replace("\\", "/") for item in value if item.strip())


@dataclass(frozen=True)
class ObserverPolicy:
    """Immutable, validated policy for one authenticated observer identity."""

    enabled: bool = True
    can_read_source: bool = True
    can_read_verification: bool = True
    can_read_terminal_summaries: bool = False
    can_submit_findings: bool = True
    can_discuss: bool = True
    can_suggest_live_requests: bool = True
    allowed_paths: Tuple[str, ...] = ("**", "*")
    denied_paths: Tuple[str, ...] = DEFAULT_DENIED_PATHS
    allowed_event_types: Tuple[str, ...] = ()
    max_findings_per_phase: int = 50
    max_messages_per_minute: int = 20
    max_messages_per_phase: int = 500
    max_message_chars: int = 4000
    max_finding_chars: int = 8000
    max_source_chars: int = 24000

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any], base: Optional["ObserverPolicy"] = None) -> "ObserverPolicy":
        src = dict(raw)
        b = base or cls()
        boolean_fields = (
            "enabled", "can_read_source", "can_read_verification",
            "can_read_terminal_summaries", "can_submit_findings",
            "can_discuss", "can_suggest_live_requests",
        )
        for field_name in boolean_fields:
            if field_name in src and not isinstance(src[field_name], bool):
                raise ValueError(f"Observer policy field {field_name!r} must be a JSON boolean.")
        for field_name in ("allowed_paths", "denied_paths", "allowed_event_types"):
            if field_name in src and (
                not isinstance(src[field_name], (list, tuple))
                or any(not isinstance(item, str) for item in src[field_name])
            ):
                raise ValueError(f"Observer policy field {field_name!r} must be an array of strings.")
        return cls(
            enabled=_as_bool(src.get("enabled"), b.enabled),
            can_read_source=_as_bool(src.get("can_read_source"), b.can_read_source),
            can_read_verification=_as_bool(src.get("can_read_verification"), b.can_read_verification),
            can_read_terminal_summaries=_as_bool(src.get("can_read_terminal_summaries"), b.can_read_terminal_summaries),
            can_submit_findings=_as_bool(src.get("can_submit_findings"), b.can_submit_findings),
            can_discuss=_as_bool(src.get("can_discuss"), b.can_discuss),
            can_suggest_live_requests=_as_bool(src.get("can_suggest_live_requests"), b.can_suggest_live_requests),
            allowed_paths=_as_patterns(src.get("allowed_paths"), b.allowed_paths),
            denied_paths=tuple(dict.fromkeys(
                DEFAULT_DENIED_PATHS + _as_patterns(src.get("denied_paths"), b.denied_paths)
            )),
            allowed_event_types=_as_patterns(src.get("allowed_event_types"), b.allowed_event_types),
            max_findings_per_phase=max(1, min(int(src.get("max_findings_per_phase", b.max_findings_per_phase)), 500)),
            max_messages_per_minute=max(1, min(int(src.get("max_messages_per_minute", b.max_messages_per_minute)), 120)),
            max_messages_per_phase=max(1, min(int(src.get("max_messages_per_phase", b.max_messages_per_phase)), 5000)),
            max_message_chars=max(128, min(int(src.get("max_message_chars", b.max_message_chars)), 16000)),
            max_finding_chars=max(512, min(int(src.get("max_finding_chars", b.max_finding_chars)), 32000)),
            max_source_chars=max(512, min(int(src.get("max_source_chars", b.max_source_chars)), 64000)),
        )


@dataclass(frozen=True)
class ReviewPolicy:
    """
    Fail-closed policy used by ReviewRoom and MCP service methods.

    A JSON file may be placed at <LAPO state>/review_policy.json. Missing files
    use conservative defaults; malformed files disable the review surface rather
    than silently widening access.
    """

    enabled: bool = True
    room_enabled: bool = True
    independent_first: bool = True
    allow_observer_discussion: bool = True
    workspace_isolation: bool = True
    required_independent_observers: Tuple[str, ...] = DEFAULT_REQUIRED_INDEPENDENT_OBSERVERS
    default_observer: ObserverPolicy = field(default_factory=ObserverPolicy)
    observer_overrides: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    policy_source: str = "built_in_defaults"

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any], *, policy_source: str = "workspace_config") -> "ReviewPolicy":
        cfg = raw.get("multi_agent_review", raw)
        if not isinstance(cfg, Mapping):
            raise ValueError("multi_agent_review policy must be a JSON object.")
        room = cfg.get("review_room", {})
        if not isinstance(room, Mapping):
            raise ValueError("review_room policy must be a JSON object.")
        observers = cfg.get("observers", {})
        if not isinstance(observers, Mapping):
            raise ValueError("observers policy must be a JSON object.")
        for field_name in ("enabled",):
            if field_name in cfg and not isinstance(cfg[field_name], bool):
                raise ValueError(f"Review policy boolean fields must be JSON booleans; {field_name!r} is invalid.")
        for field_name in ("enabled", "independent_first", "allow_observer_discussion", "workspace_isolation"):
            if field_name in room and not isinstance(room[field_name], bool):
                raise ValueError(f"Review room boolean fields must be JSON booleans; {field_name!r} is invalid.")
        defaults = ObserverPolicy()
        workspace_isolation = _as_bool(room.get("workspace_isolation"), True)
        if not workspace_isolation:
            raise ValueError("Review rooms must remain isolated by project and run.")
        required = cfg.get("required_independent_observers", DEFAULT_REQUIRED_INDEPENDENT_OBSERVERS)
        if not isinstance(required, (list, tuple)) or any(not isinstance(item, str) for item in required):
            raise ValueError("required_independent_observers must be a list of observer actor IDs.")
        normalized_required = tuple(dict.fromkeys(str(x).strip().lower() for x in required if str(x).strip()))
        if any(not item.startswith("observer:") or not item[9:] for item in normalized_required):
            raise ValueError("required_independent_observers entries must use observer:<id> actor IDs.")
        independent_first = _as_bool(room.get("independent_first"), True)
        if independent_first and not normalized_required:
            raise ValueError("independent_first requires at least one required independent observer.")
        overrides: Dict[str, Mapping[str, Any]] = {}
        for key, value in observers.items():
            if not isinstance(value, Mapping):
                raise ValueError(f"Observer policy for {key!r} must be a JSON object.")
            actor_id = str(key).strip().lower()
            if actor_id == "admin" or (actor_id.startswith("admin:") and bool(actor_id[6:])):
                pass
            else:
                if ":" not in actor_id:
                    actor_id = f"observer:{actor_id}"
                if not actor_id.startswith("observer:") or not actor_id[9:]:
                    raise ValueError(f"Observer policy key {key!r} must identify an observer:<id> or admin actor.")
            ObserverPolicy.from_dict(dict(value), defaults)
            overrides[actor_id] = dict(value)
        return cls(
            enabled=_as_bool(cfg.get("enabled"), True),
            room_enabled=_as_bool(room.get("enabled"), True),
            independent_first=independent_first,
            allow_observer_discussion=_as_bool(room.get("allow_observer_discussion"), True),
            workspace_isolation=_as_bool(room.get("workspace_isolation"), True),
            required_independent_observers=normalized_required,
            default_observer=defaults,
            observer_overrides=overrides,
            policy_source=policy_source,
        )

    @classmethod
    def load(cls, path: str | Path) -> "ReviewPolicy":
        policy_path = Path(path)
        if not policy_path.is_file():
            return cls()
        raw = json.loads(policy_path.read_text(encoding="utf-8"))
        if not isinstance(raw, Mapping):
            raise ValueError("Review policy root must be a JSON object.")
        return cls.from_dict(raw, policy_source="workspace_config")

    def observer_policy(self, actor_id: str) -> ObserverPolicy:
        norm = str(actor_id or "").strip().lower()
        override = self.observer_overrides.get(norm)
        if override is None and norm == "admin":
            override = self.observer_overrides.get("observer:admin", {})
        return ObserverPolicy.from_dict(override or {}, self.default_observer)

    def authorize(self, principal: Any, capability: str) -> ObserverPolicy:
        if not self.enabled or not self.room_enabled:
            raise PermissionError("Multi-agent review is disabled by LAPO policy.")
        if principal is None or not callable(getattr(principal, "is_active", None)) or not principal.is_active():
            raise PermissionError("An active, authenticated MCP identity is required.")
        if getattr(principal, "role", "") not in ("observer", "admin"):
            raise PermissionError("This MCP identity is not permitted to use the observer review surface.")
        permission = CAPABILITIES.get(capability)
        if permission is None:
            raise PermissionError(f"Unknown review capability: {capability}.")
        if not principal.has_permission(permission):
            raise PermissionError(f"Authenticated identity lacks the {permission!r} permission.")
        profile = self.observer_policy(principal.actor_id)
        if not profile.enabled:
            raise PermissionError("This observer is disabled by LAPO review policy.")
        checks = {
            "activity": True,
            "source": profile.can_read_source,
            "finding": profile.can_submit_findings,
            "discussion": self.allow_observer_discussion and profile.can_discuss,
            "board": True,
            "suggestion": profile.can_suggest_live_requests,
        }
        if not checks[capability]:
            raise PermissionError(f"LAPO review policy denies the {capability} capability.")
        return profile

    def is_path_allowed(self, actor_id: str, raw_path: str) -> bool:
        path = str(raw_path or "").strip().replace("\\", "/")
        if not path or "\x00" in path or path.startswith("/") or ":" in path:
            return False
        parts = PurePosixPath(path).parts
        if any(part in ("", ".", "..") for part in parts):
            return False
        if any(is_ignored_dir_name(part) or is_ignored_dir_name(part.lower()) for part in parts[:-1]):
            return False
        name = parts[-1] if parts else ""
        if is_sensitive_file_name(name):
            return False
        profile = self.observer_policy(actor_id)
        if _matches_review_glob(path, profile.denied_paths):
            return False
        if not _matches_review_glob(path, profile.allowed_paths):
            return False
        return True

    def is_directory_visible(self, actor_id: str, raw_path: str) -> bool:
        """Return whether a directory may be listed because it can contain allowed files."""
        raw = str(raw_path or "").strip().replace("\\", "/")
        if raw in ("", "."):
            return True
        if "\x00" in raw or raw.startswith("/") or ":" in raw:
            return False
        path = raw.strip("/")
        if path in ("", "."):
            return True
        parts = PurePosixPath(path).parts
        if any(part in ("", ".", "..") or is_ignored_dir_name(part) or is_ignored_dir_name(part.lower()) for part in parts):
            return False
        if _matches_review_glob(path, DEFAULT_DENIED_PATHS):
            return False
        profile = self.observer_policy(actor_id)
        if _matches_review_glob(path, profile.denied_paths):
            return False
        if _matches_review_glob(path, profile.allowed_paths):
            return True
        path_key = path.casefold()
        for pattern in profile.allowed_paths:
            candidate = pattern.strip().replace("\\", "/").casefold()
            if not candidate:
                continue
            if candidate in ("*", "**") or "/" not in candidate or candidate.startswith("**/"):
                return True
            static_prefix = candidate.split("*", 1)[0].split("?", 1)[0].split("[", 1)[0].rstrip("/")
            if static_prefix and (
                static_prefix == path_key
                or static_prefix.startswith(path_key + "/")
                or (
                    path_key.startswith(static_prefix + "/")
                    and any(mark in candidate[len(static_prefix):] for mark in ("*", "?", "["))
                )
            ):
                return True
        return False

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "room_enabled": self.room_enabled,
            "independent_first": self.independent_first,
            "allow_observer_discussion": self.allow_observer_discussion,
            "workspace_isolation": self.workspace_isolation,
            "required_independent_observers": list(self.required_independent_observers),
            "policy_source": self.policy_source,
        }
