"""
Argument parser builder for the LAPO Terminal CLI (`lapo`).
"""

from __future__ import annotations

import argparse

from lapo import __version__
from lapo.cli_review import register_review_subparser
from lapo.config import (
    DEFAULT_API_BASE_URL,
    DEFAULT_API_KEY,
    LAPO_EXECUTION_PROFILES,
    STRATA_HOTROD_PROFILES,
    SUPPORTED_REASONING_EFFORTS,
    SUPPORTED_BACKUP_STORAGE_MODES,
    SUPPORTED_BACKUP_UNITS,
    SUPPORTED_LOCKED_FILE_POLICIES,
    SUPPORTED_TERMINAL_PROFILES,
    SUPPORTED_TERMINAL_SHELLS,
    SUPPORTED_LAYA_MODES,
    SUPPORTED_TOOL_PROTOCOLS,
)


def _add_exec_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", help="Path to project.json")
    p.add_argument("--workspace", help="Workspace directory path")
    p.add_argument("--skills", help="Optional read-only Skills directory path")
    p.add_argument("--url", help="API Base URL (e.g. http://127.0.0.1:47831/v1)")
    p.add_argument("--api-key", help="API Key")
    p.add_argument("--model", help="Target active model ID")
    p.add_argument("--context", help="Context ceiling: auto, 32K, 128K, 256K, 512K, 1M, or integer")
    p.add_argument("--compaction-pct", type=float, help="Compaction threshold ratio (e.g. 0.75)")
    p.add_argument("--max-gen-tokens", type=int, help="Max generation tokens per turn")
    p.add_argument("--max-turns", type=int, help="Maximum orchestrator turns budget")
    p.add_argument("--max-elapsed-seconds", type=float, help="Maximum wall-clock runtime budget in seconds")
    p.add_argument("--max-errors", type=int, help="Maximum error budget before stopping")
    p.add_argument(
        "--max-same-file-edits",
        type=int,
        help="Repeated edits on the same file before Anti-Thrashing Guard triggers (0 disables; default: 4)",
    )
    p.add_argument(
        "--max-read-probe-streak",
        type=int,
        help="Consecutive read/probe-only turns before soft stall nudge triggers (0 disables; default: 6)",
    )
    p.add_argument(
        "--no-auto-restore-locked-on-terminal",
        action="store_true",
        help="Warn only (do not auto-restore) if a run_terminal command modifies locked files",
    )
    p.add_argument(
        "--profile",
        choices=sorted(LAPO_EXECUTION_PROFILES.keys()),
        help=(
            "Apply a LAPO Execution Profile (sets LAPO-side context/output budgets & safeguards only; "
            "does not launch or configure Strata/HotRod)"
        ),
    )
    p.add_argument(
        "--seed",
        type=int,
        help="Optional deterministic sampling seed (omitted from API payload when unset; useful with low temperature for reproducible tool calls)",
    )
    p.add_argument(
        "--reasoning-effort",
        choices=("inherit",) + SUPPORTED_REASONING_EFFORTS,
        help="Optional model reasoning_effort request control (inherit = omit/use model default)",
    )
    p.add_argument(
        "--reasoning-budget-tokens",
        type=int,
        help="Optional model reasoning_budget_tokens request control (non-negative int; 0 is explicit)",
    )
    p.add_argument(
        "--temperature",
        type=float,
        help="Sampling temperature (default: 0.15; use 1.0 for Qwen4 Thinking-mode runs)",
    )
    p.add_argument(
        "--qwen4-sampling-profile",
        action="store_true",
        help="Opt-in Qwen4 Thinking-mode sampling keys (top_p/top_k/min_p/penalties) strictly for verified Strata Qwen4 runtimes",
    )
    p.add_argument(
        "--strata-qwen4-effort-opt-in",
        action="store_true",
        help="Explicit opt-in to send reasoning_effort on Strata Qwen4 when engine version cannot be verified",
    )
    p.add_argument(
        "--thought-watchdog-max-chars",
        type=int,
        help="Interrupt runaway reasoning after N chars if 0 output & 0 tool calls (default: 32000)",
    )
    p.add_argument("--no-thought-watchdog", action="store_true", help="Disable live thought watchdog")
    p.add_argument("--keep-history-reasoning", action="store_true", help="Keep reasoning_content in history")
    p.add_argument("--no-compact-writes", action="store_true", help="Keep full write_file/<file> bodies in history")
    p.add_argument("--max-compaction-summary-chars", type=int, help="Hard char cap for compaction summary JSON")
    p.add_argument("--no-ast-map", action="store_true", help="Disable Python AST symbol map injection")
    p.add_argument("--no-strata-telemetry", action="store_true", help="Disable Strata /metrics polling")
    p.add_argument("--tool-protocol", choices=SUPPORTED_TOOL_PROTOCOLS, help="Tool protocol mode")
    p.add_argument(
        "--manual-approval",
        action="store_true",
        help="Require manual approval between phases when no verification commands are configured",
    )
    p.add_argument("--primary-proxy", help="Primary HTTP/SOCKS proxy (e.g. 192.168.1.3:38861)")
    p.add_argument("--fallback-proxy", help="Fallback HTTP/SOCKS proxy (e.g. 192.168.1.6:33877)")
    p.add_argument(
        "--route-api-via-proxy",
        action="store_true",
        help="Route LLM API calls through the configured proxy (for remote/tunneled servers)",
    )
    p.add_argument(
        "--no-auto-install-deps",
        action="store_true",
        help="Skip automatic pre-flight npm install when node_modules is missing",
    )

    # Terminal & Security profile flags
    p.add_argument(
        "--terminal-profile",
        choices=SUPPORTED_TERMINAL_PROFILES,
        help="Terminal execution profile (default: restricted)",
    )
    p.add_argument(
        "--acknowledge-trusted-full-access",
        action="store_true",
        help="Explicitly confirm opt-in when using --terminal-profile trusted_full_access",
    )
    p.add_argument(
        "--terminal-shell",
        choices=SUPPORTED_TERMINAL_SHELLS,
        help="Preferred shell interpreter for terminal commands (default: auto)",
    )
    p.add_argument("--terminal-timeout", type=int, help="Per-command timeout in seconds (default: 300)")
    p.add_argument("--no-redact-secrets", action="store_true", help="Disable secret redaction in terminal logs")
    p.add_argument(
        "--locked-file-policy",
        choices=SUPPORTED_LOCKED_FILE_POLICIES,
        help="Policy if a terminal command alters locked phase files (default: auto_restore)",
    )

    # Backup & Rollback flags
    p.add_argument("--no-backup", action="store_true", help="Disable phase & periodic project backups")
    p.add_argument(
        "--no-phase-milestone-backup",
        action="store_true",
        help="Disable automatic milestone snapshot at end of each phase",
    )
    p.add_argument("--no-periodic-backup", action="store_true", help="Disable periodic timed snapshots")
    p.add_argument("--backup-interval", type=int, help="Periodic snapshot interval value (e.g. 30)")
    p.add_argument("--backup-unit", choices=SUPPORTED_BACKUP_UNITS, help="Periodic snapshot unit (minutes|hours)")
    p.add_argument(
        "--backup-storage",
        choices=SUPPORTED_BACKUP_STORAGE_MODES,
        help="Snapshot storage location: lapo_data (outside workspace), custom, or workspace",
    )
    p.add_argument("--backup-dir", help="Custom backup root directory (sets storage mode to custom)")
    p.add_argument("--backup-max-periodic", type=int, help="Max periodic backups kept per phase (0 = unlimited)")
    p.add_argument("--backup-disk-warning-mb", type=int, help="Warn when backup folder exceeds N MB")
    p.add_argument("--backup-max-total-mb", type=int, help="Optional hard cap on total backup size in MB")

    # Optional Laya Supervisor flags (v1.5.0 Experiment C)
    p.add_argument(
        "--laya-mode",
        choices=SUPPORTED_LAYA_MODES,
        help="Optional Laya Supervisor mode: disabled (default), shadow (observe only), or active",
    )
    p.add_argument("--laya-url", help="Localhost Laya sidecar URL (default: http://127.0.0.1:47910)")
    p.add_argument("--laya-timeout", type=float, help="Laya sidecar request timeout in seconds (default: 8.0)")
    p.add_argument("--laya-token", help="Optional X-Laya-Token for local Laya sidecar auth")
    p.add_argument("--laya-auto-start", action="store_true", help="Auto-start isolated Laya CPU sidecar subprocess")
    p.add_argument("--laya-sidecar-python", help="Path to isolated Laya venv python executable")
    p.add_argument("--laya-sidecar-script", help="Path to tools/laya_sidecar/server.py")
    p.add_argument("--laya-calibration", help="Path to saved VegaAgent calibration artifact")
    p.add_argument(
        "--laya-apply-reasoning",
        action="store_true",
        help="Opt-in (ACTIVE mode only): map reliable Laya complexity to Qwen4 reasoning_effort",
    )
    p.add_argument(
        "--laya-block-destructive",
        action="store_true",
        help="Opt-in (ACTIVE mode only): hard-block reliable Laya DESTRUCTIVE/PRIVILEGED BLOCK decisions",
    )
    p.add_argument(
        "--laya-allow-certain-review",
        action="store_true",
        help="Opt-in (ACTIVE mode only): apply Laya reasoning_effort on calibrated certain review predictions",
    )
    p.add_argument(
        "--laya-skip-clean-ps-post",
        action="store_true",
        help="Skip Laya post-execution call for clean exit_code=0 PowerShell outputs with empty stderr",
    )

    p.add_argument("--non-interactive", action="store_true", help="Disable interactive CLI prompts")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lapo",
        description="Local AI Project Orchestrator (LAPO) — Multi-phase supervisory engine for Local AI & OpenAI-compatible APIs.",
    )
    parser.add_argument("--version", action="version", version=f"lapo {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_models = sub.add_parser("models", help="List active API models (plus local Strata models when applicable).")
    p_models.add_argument("--url", default=DEFAULT_API_BASE_URL, help="API Base URL (e.g. http://127.0.0.1:5678/v1)")
    p_models.add_argument("--api-key", default=DEFAULT_API_KEY)
    p_scan = sub.add_parser(
        "scan-model",
        help="Read-only diagnostic: inspect local model files via `strata scan <path> --output json`.",
    )
    p_scan.add_argument("path", help="Local model file or folder path to inspect")
    p_scan.add_argument("--timeout", type=int, default=30, help="Scan timeout in seconds (default: 30)")
    p_scan.add_argument("--json", action="store_true", help="Output scan diagnostic as JSON")

    p_profiles = sub.add_parser("profiles", help="List LAPO Execution Profiles (LAPO-side presets; engine flags are reference only).")
    p_profiles.add_argument("--json", action="store_true", help="Output profiles as JSON")

    p_settings = sub.add_parser("settings", help="Inspect and validate shared user & project settings.")
    p_settings.add_argument("--workspace", help="Optional workspace path to inspect per-project settings")
    p_settings.add_argument("--json", action="store_true", help="Output settings as JSON")

    p_init = sub.add_parser("init-config", help="Generate a starter project.json template.")
    p_init.add_argument("--directory", required=True, help="Target directory for project.json")

    p_status = sub.add_parser("status", help="Inspect workspace orchestration state, locks, audit, and backups.")
    p_status.add_argument("--workspace", required=True)

    p_audit = sub.add_parser("audit", help="Inspect redacted terminal execution audit log (JSONL).")
    p_audit.add_argument("--workspace", required=True)
    p_audit.add_argument("--phase", type=int, help="Optional phase ID filter")
    p_audit.add_argument("--risk", choices=("LOW", "MEDIUM", "HIGH"), help="Optional risk level filter")
    p_audit.add_argument("--limit", type=int, default=50, help="Show last N entries (0 = all; default: 50)")
    p_audit.add_argument("--json", action="store_true", help="Output audit records as JSON")

    p_backups = sub.add_parser("backups", help="List Phase Milestone and Periodic Snapshots for a workspace.")
    p_backups.add_argument("--workspace", required=True)
    p_backups.add_argument("--phase", type=int, help="Optional phase ID filter")
    p_backups.add_argument("--json", action="store_true", help="Output snapshot list as JSON")

    p_restore = sub.add_parser("restore", help="Preview or execute a crash-recoverable Rollback or Roll-Forward.")
    p_restore.add_argument("--workspace", required=True)
    p_restore.add_argument("--snapshot", required=True, help="Snapshot ID (e.g. phase1/backup_20261130_123050)")
    p_restore.add_argument("--preview-only", action="store_true", help="Show exact diff without modifying files")
    p_restore.add_argument("--keep-new-files", action="store_true", help="Keep extra files not in target snapshot")
    p_restore.add_argument("--recover-incomplete", action="store_true", help="Allow recovery from a crashed restore")
    p_restore.add_argument("--yes", action="store_true", help="Skip interactive confirmation prompt")
    p_restore.add_argument("--json", action="store_true", help="Output preview/outcome as JSON")

    p_del_bkp = sub.add_parser(
        "delete-backup",
        help="Permanently delete one or more backups (leaves zero trace in selectable snapshots).",
    )
    p_del_bkp.add_argument("--workspace", required=True)
    p_del_bkp.add_argument(
        "--snapshot",
        required=True,
        nargs="+",
        help="One or more snapshot IDs to delete (e.g. phase1/backup_20261130_120000)",
    )
    p_del_bkp.add_argument("--yes", action="store_true", help="Skip interactive confirmation prompt")
    p_del_bkp.add_argument("--json", action="store_true", help="Output deletion result as JSON")

    p_req = sub.add_parser("request", help="Submit a live mid-flight instruction (user_request.json).")
    p_req.add_argument("--workspace", required=True)
    p_req.add_argument("--phase", default="active", help="Target phase ID (e.g. '2') or 'active'")
    p_req.add_argument("--prompt", required=True, help="Instruction text")

    p_unlock = sub.add_parser("unlock", help="Authorize controlled repair by unlocking a finalized file.")
    p_unlock.add_argument("--workspace", required=True)
    p_unlock.add_argument("--file", required=True, help="Relative path inside workspace")
    p_unlock.add_argument("--reason", default="User authorized repair via CLI")

    p_run = sub.add_parser("run", help="Start a new multi-phase orchestrated project run.")
    _add_exec_args(p_run)
    p_run.add_argument("--phases-file", help="Path to JSON file containing phases list")
    p_run.add_argument("--interactive-phases", action="store_true", help="Launch interactive phase builder")
    p_run.add_argument("--fresh", action="store_true", help="Archive any existing .orchestrator session")
    p_run.add_argument("--smoke-test", action="store_true", help="Run a real-server smoke test and exit")

    p_resume = sub.add_parser("resume", help="Resume an interrupted session cleanly.")
    _add_exec_args(p_resume)

    register_review_subparser(sub)

    return parser