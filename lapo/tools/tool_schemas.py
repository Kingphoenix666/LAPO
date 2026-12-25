"""
Shared tool JSON schemas and safety constants for `WorkspaceTools`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List


PROTECTED_ROOT_NAMES = {".orchestrator", ".git", "backup"}
IGNORED_DIR_NAMES = {
    "node_modules",
    ".git",
    ".orchestrator",
    "backup",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
}
IGNORED_DIR_PREFIXES = (".venv",)
IGNORED_DIR_SUFFIXES = (".egg-info",)

SAFE_ENV_TEMPLATE_NAMES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
}
SENSITIVE_FILENAMES = {
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "credentials.json",
    "secrets.json",
}
SENSITIVE_FILE_SUFFIXES = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
)


def is_ignored_dir_name(name: str) -> bool:
    """Return True for virtualenvs, build outputs, caches, and internal directories."""
    if name in IGNORED_DIR_NAMES:
        return True
    low = (name or "").strip().lower()
    return any(low.startswith(p) for p in IGNORED_DIR_PREFIXES) or any(
        low.endswith(s) for s in IGNORED_DIR_SUFFIXES
    )


def is_sensitive_file_name(name: str) -> bool:
    """Return True for credential, secret, or private-key filenames off-limits to tools."""
    low = (name or "").strip().lower()
    if not low or low in SAFE_ENV_TEMPLATE_NAMES:
        return False
    if low in SENSITIVE_FILENAMES or low.startswith(".env."):
        return True
    return any(low.endswith(suf) for suf in SENSITIVE_FILE_SUFFIXES)


MUTATING_TOOLS = {
    "write_file",
    "patch_file",
    "multi_patch_file",
    "append_file",
    "delete_file",
    "restore_backup",
    "run_checks",
    "run_terminal",
}

PLACEHOLDER_MAX_CHARS = 100
PLACEHOLDER_MARKERS = ("export {};", "TODO", "Pending phase implementation", "pass")
SHRINK_GUARD_MIN_EXISTING_BYTES = 4096
SHRINK_GUARD_MAX_DROP_RATIO = 0.45  # Block >45% size drop on files >=4KB unless allow_shrink=True

COMPACTION_STUB_PREFIX = "[compacted from history:"
COMPACTION_STUB_PREFIXES = (
    "[ORCHESTRATOR COMPACTED",
    "[compacted from history:",
)
COMPACTION_STUB_RECEIPT_RE = re.compile(
    r"\[(?:ORCHESTRATOR COMPACTED(?:\s*\(compacted from history\))?|compacted from history):.*?"
    r"(?:ALREADY\s+(?:sent\s*&\s*)?written(?:\s+intact)?\s+to\s+disk|NEVER\s+copy,\s*echo,\s*or\s+imitate)",
    re.IGNORECASE | re.DOTALL,
)
TERMINAL_LOG_NAME_RE = re.compile(r"^terminal_[A-Za-z0-9_.-]+\.log$")
LINE_NUMBER_PREFIX_RE = re.compile(r"^\s*\d+\s*\|\s*")
MULTI_PATCH_MAX_ITEMS = 50


TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_dir",
            "description": "List files and subdirectories inside a relative workspace directory.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string", "description": "Relative path, e.g. '.' or 'src'."}},
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": (
                "Read a workspace file with 1-based real line-number prefixes (`124 | code`) for accurate "
                "referencing (optionally bounded by start_line and end_line). The line-number prefix is "
                "display-only and NOT part of the file content — omit it in patch target_snippet."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer", "minimum": 1},
                    "end_line": {"type": "integer", "minimum": 1},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_text",
            "description": "Search workspace text files using plain-text or optional regex query.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "path": {"type": "string", "description": "Optional relative file or subfolder (default '.')."},
                    "is_regex": {"type": "boolean", "description": "Treat query as regular expression."},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": (
                "Create a new file or intentionally overwrite an unlocked file. "
                "For existing large files (>=15KB or >=300 lines), prefer patch_file, multi_patch_file, or "
                "append_file; full rewrites of existing large files are blocked by Large-File Rewrite Guard "
                "unless allow_full_rewrite=true is explicitly passed with a brief rewrite_reason. "
                "Shrink Guard also blocks >45% size drops on existing files (>=4KB) unless allow_shrink=true."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                    "allow_shrink": {
                        "type": "boolean",
                        "description": "Set true only when intentionally shrinking an existing file (>=4KB) by >45%.",
                    },
                    "allow_full_rewrite": {
                        "type": "boolean",
                        "description": "Set true only when an existing large file genuinely requires a full rewrite.",
                    },
                    "rewrite_reason": {
                        "type": "string",
                        "description": "Brief reason when allow_full_rewrite=true is used.",
                    },
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "patch_file",
            "description": (
                "Apply a single targeted snippet replacement inside an existing unlocked file. "
                "Use real file text in target_snippet (do NOT include read_file line-number prefixes)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "target_snippet": {"type": "string"},
                    "replacement_snippet": {"type": "string"},
                },
                "required": ["path", "target_snippet", "replacement_snippet"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "multi_patch_file",
            "description": (
                "Atomically apply multiple targeted, non-overlapping snippet replacements to a single "
                "existing unlocked file in one call. All targets are validated against the original file "
                "(each must match exactly once) before any write occurs. Omit read_file line-number prefixes."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "expected_sha256": {
                        "type": "string",
                        "description": "Optional SHA-256 hex digest of the expected current file content.",
                    },
                    "patches": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "properties": {
                                "target_snippet": {"type": "string"},
                                "replacement_snippet": {"type": "string"},
                            },
                            "required": ["target_snippet", "replacement_snippet"],
                        },
                    },
                },
                "required": ["path", "patches"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "append_file",
            "description": (
                "Safely append text to the end of an unlocked workspace file (creating it if it does not "
                "exist). Ideal for incremental reports, logs, and Markdown sections without full rewrites."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                    "ensure_newline": {
                        "type": "boolean",
                        "description": "Insert a separating newline if existing file does not end with one (default true).",
                    },
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "delete_file",
            "description": (
                "Safely delete an unlocked temporary or obsolete file inside the workspace. "
                "Automatically creates a backup before deletion. Locked files and directories are rejected."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative path of the unlocked file to delete."},
                    "reason": {"type": "string", "description": "Brief reason for deleting this file."},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_backups",
            "description": (
                "List automatic file backups created by LAPO before overwrites, patches, or deletions. "
                "Optionally filter by relative workspace file path."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Optional relative workspace path to filter backups for that file.",
                    }
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "restore_backup",
            "description": (
                "Safely restore an unlocked workspace file from a LAPO backup created earlier. "
                "Use backup_name returned by write_file/patch_file/delete_file or list_backups."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative workspace path of the file to restore."},
                    "backup_name": {"type": "string", "description": "Exact backup filename from LAPO backups."},
                },
                "required": ["path", "backup_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_skills",
            "description": "List reference skill/guideline files inside the read-only Skills directory.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Optional relative path inside Skills dir."}
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_skill",
            "description": (
                "Read a reference file from the read-only Skills directory "
                "(optionally bounded by 1-based start_line and end_line for large files)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer", "minimum": 1},
                    "end_line": {"type": "integer", "minimum": 1},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_image",
            "description": (
                "Visually inspect a local image file (PNG, JPG, JPEG, WEBP, BMP, GIF) using the model's "
                "vision capability. Supports reference photos, product part images, mockups, and browser "
                "test screenshots inside Workspace (source='workspace', default) or read-only Skills (source='skills'). "
                "LAPO automatically resizes and compresses images for vision VRAM safety; avoid upscaling images "
                "with scripts and limit attachments to at most 3 images per turn."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative path to the image file, e.g. 'assets/part1.jpg' or 'screenshots/page.png'.",
                    },
                    "source": {
                        "type": "string",
                        "enum": ["workspace", "skills"],
                        "description": "Root folder: 'workspace' (default) or 'skills'.",
                    },
                    "question": {
                        "type": "string",
                        "description": "Optional focus note describing what to inspect in the image.",
                    },
                    "max_dim": {
                        "type": "integer",
                        "minimum": 256,
                        "maximum": 2048,
                        "description": "Optional max width/height in pixels (256-2048; defaults to project Vision Max Image Dim setting).",
                    },
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "lock_file",
            "description": "Register a stable phase output file as a candidate for locking upon phase verification.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "request_locked_file_edit",
            "description": (
                "Submit a structured request to the human operator / MCP admin asking to unlock a "
                "finalized locked file from an earlier phase for controlled repair. Laya triages "
                "the request as actionable/blocking vs ignorable/cosmetic. Never try to bypass "
                "file locks via run_terminal; use this tool whenever a locked file genuinely needs a fix."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative workspace path of the locked file that needs repair.",
                    },
                    "reason": {
                        "type": "string",
                        "description": "Clear technical explanation of the bug or defect requiring this edit.",
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["blocking", "critical", "bug", "minor", "cosmetic"],
                        "description": "Impact severity of the issue (default 'bug').",
                    },
                    "proposed_change": {
                        "type": "string",
                        "description": "Concise summary or snippet of the targeted change you plan to apply once unlocked.",
                    },
                },
                "required": ["path", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_checks",
            "description": "Run the active phase's configured verification commands.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_terminal",
            "description": (
                "Run a terminal command in the workspace according to the active LAPO terminal profile "
                "(allowlisted shell=False commands in Restricted mode, user-approved shell commands in "
                "Approved Full Access, or direct shell commands in Trusted Full Access)."
            ),
            "parameters": {
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "complete_phase",
            "description": "Request phase completion and verification gate acceptance from the Orchestrator.",
            "parameters": {
                "type": "object",
                "properties": {
                    "summary": {"type": "string"},
                    "files_to_lock": {"type": "array", "items": {"type": "string"}},
                    "file_dependencies": {
                        "type": "object",
                        "additionalProperties": {"type": "array", "items": {"type": "string"}},
                    },
                    "resolved_request_ids": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["summary"],
            },
        },
    },
]