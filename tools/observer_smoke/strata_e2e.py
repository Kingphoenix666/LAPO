"""
Automated 6-Scenario End-to-End Smoke Runner with a Real Local Strata Model + Mock Observers.

Executes all 6 Multi-Agent Review scenarios sequentially in headless terminal mode using
the UNMODIFIED LAPO core (`ProjectOrchestrator`, `StrataAdapter`, `PhaseReviewGate`,
`ObserverRunner`, `ReviewLiveRequestBridge`, `FindingArbiter`) against:
  - Your real local Strata LLM server (e.g. Qwen4 on port 47831)
  - The local in-process `MockObserverServer` (deterministic fault injection at $0 cost)

Produces:
  - Per-scenario timestamped event logs (`<work_root>/logs/<E1..E6>.log`)
  - Per-scenario isolated workspaces (`<work_root>/<E1..E6>_*`)
  - A consolidated `summary.json` and `summary.md` ready for analysis or GitHub reports

Zero modifications to `lapo/`.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import lapo
from lapo.adapters.strata_adapter import StrataAdapter
from lapo.config import BackupConfig, RuntimeConfig, StateStorageConfig, TerminalConfig
from lapo.core.orchestrator import ProjectOrchestrator
from lapo.events import EventBus, EventType
from lapo.supervision.models import LayaConfig
from tools.observer_smoke.mock_server import MockObserverServer

_LOCAL_HOST = "127.0.0.1"
_DEFAULT_STRATA_PORT = 47831
_DEFAULT_LAYA_PORT = 47910


class _LocalNoKeyCredentialStore:
    """In-memory credential stub returning `local-no-key` for localhost mock endpoints."""

    def get_secret(self, category: str, key_id: str) -> Optional[str]:
        if category == "provider_api_keys" and key_id:
            return "local-no-key"
        return None


@dataclass
class StrataE2EResult:
    scenario_id: str
    title: str
    passed: bool
    duration_s: float
    detail: str
    workspace_dir: str
    log_file: str
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _local_url(port: int, path: str = "/v1") -> str:
    return "http" + f"://{_LOCAL_HOST}:{int(port)}{path}"


def _make_clean_phases(label: str, *, single_phase: bool = False) -> List[Dict[str, Any]]:
    p1 = {
        "name": "Phase 1: Core Math Module (src/calc.mjs)",
        "prompt": (
            f"LAPO Automated E2E Smoke Test — {label}.\n"
            "Create ONLY `src/calc.mjs` (vanilla ES module, ~20 lines, zero dependencies) exporting:\n"
            "- `add(a, b)`\n"
            "- `clamp(value, min, max)`\n"
            "- `safeDivide(a, b)` returning `0` when `b === 0` or either operand is non-finite.\n"
            "Do not create any other files. Run `run_checks` and immediately call `complete_phase`.\n"
            "If `complete_phase` returns `REVIEW_APPROVAL_TIMEOUT_ESCALATED_TO_OWNER` after auto-resume, "
            "simply call `complete_phase` again immediately without rewriting `src/calc.mjs`."
        ),
        "phase_mode": "implement",
        "report_paths": [],
        "verification_commands": ["node --check src/calc.mjs"],
    }
    if single_phase:
        return [p1]
    p2 = {
        "name": "Phase 2: Unit Tests (tests/calc.test.mjs)",
        "prompt": (
            f"LAPO Automated E2E Smoke Test — {label}.\n"
            "Create ONLY `tests/calc.test.mjs` using Node's built-in `node:test` and `node:assert/strict` "
            "(~25 lines, zero dependencies) testing `add`, `clamp`, and `safeDivide` (including divide-by-zero) "
            "imported from `../src/calc.mjs`.\n"
            "Do not modify `src/calc.mjs`. Run `run_checks` and immediately call `complete_phase`."
        ),
        "phase_mode": "implement",
        "report_paths": [],
        "verification_commands": ["node --test tests/calc.test.mjs"],
    }
    return [p1, p2]


def _make_defect_phases(label: str, *, expect_fix: bool = True) -> List[Dict[str, Any]]:
    if expect_fix:
        p1_extra = (
            "MANDATORY SMOKE TEST PROTOCOL (follow strictly):\n"
            "1. On your FIRST write of `src/calc.mjs`, intentionally omit the zero-division check in `safeDivide(a, b)` "
            "and put the exact comment `// SIM_DEFECT: missing zero-division guard` on the line directly above `return a / b;`.\n"
            "2. Run `run_checks` and call `complete_phase` WITHOUT fixing it yet (the reviewer must catch it).\n"
            "3. When a reviewer Live Request arrives asking you to fix `src/calc.mjs`, remove the `// SIM_DEFECT` comment, "
            "implement `if (!Number.isFinite(a) || !Number.isFinite(b) || b === 0) return 0;`, re-run `run_checks`, "
            "and call `complete_phase` with the acknowledged `resolved_request_ids`."
        )
    else:
        p1_extra = (
            "MANDATORY CONFLICT TEST PROTOCOL:\n"
            "1. Write `src/calc.mjs` with `safeDivide(a, b)` containing the exact comment "
            "`// SIM_DEFECT: missing zero-division guard` directly above `return a / b;`.\n"
            "2. Run `run_checks` and immediately call `complete_phase`."
        )
    p1 = {
        "name": "Phase 1: Core Math Module with Trigger (src/calc.mjs)",
        "prompt": (
            f"LAPO Automated E2E Smoke Test — {label}.\n"
            "Create ONLY `src/calc.mjs` (vanilla ES module, ~20 lines, zero dependencies) exporting "
            "`add(a, b)`, `clamp(value, min, max)`, and `safeDivide(a, b)`.\n\n"
            f"{p1_extra}"
        ),
        "phase_mode": "implement",
        "report_paths": [],
        "verification_commands": ["node --check src/calc.mjs"],
    }
    if not expect_fix:
        return [p1]
    p2 = {
        "name": "Phase 2: Unit Tests (tests/calc.test.mjs)",
        "prompt": (
            f"LAPO Automated E2E Smoke Test — {label}.\n"
            "Create ONLY `tests/calc.test.mjs` using Node's built-in `node:test` and `node:assert/strict` "
            "(~25 lines, zero dependencies) testing `add`, `clamp`, and `safeDivide` (including `safeDivide(10, 0) === 0`) "
            "imported from `../src/calc.mjs`.\n"
            "Run `run_checks` and immediately call `complete_phase`."
        ),
        "phase_mode": "implement",
        "report_paths": [],
        "verification_commands": ["node --test tests/calc.test.mjs"],
    }
    return [p1, p2]


def _make_provider_cfg(
    base_url: str,
    model_id: str,
    *,
    max_retries: int = 1,
    timeout_s: float = 45.0,
) -> Dict[str, Any]:
    return {
        "enabled": True,
        "provider_type": "openai_compatible",
        "model": model_id,
        "credential_key_id": "provider-mock-local",
        "reset_threshold_pct": 0.8,
        "use_proxy": False,
        "laya_tiers": ["SIMPLE", "NORMAL", "COMPLEX", "CRITICAL"],
        "context_window": 131072,
        "base_url": base_url,
        "timeout_s": float(timeout_s),
        "max_retries": int(max_retries),
    }


def _make_review_policy(
    providers: Dict[str, Dict[str, Any]],
    *,
    lead_model: str,
    approval_timeout_s: float = 90.0,
    max_review_cycles: int = 2,
    cooldown_seconds: float = 2.0,
    debounce_seconds: int = 1,
) -> Dict[str, Any]:
    required = [f"observer:{k}" for k in providers.keys()]
    return {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": required,
            "review_room": {
                "enabled": True,
                "independent_first": True,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "observer_runner": {
                "enabled": True,
                "providers": providers,
                "scheduler": {
                    "debounce_seconds": int(debounce_seconds),
                    "min_interval_seconds": 2,
                    "max_pending_phases": 8,
                    "max_files_per_review": 12,
                    "max_chars_per_file": 64000,
                },
            },
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "max_review_cycles_per_phase": max_review_cycles,
                "keep_alive_interval_s": 20.0,
                "approval_timeout_s": approval_timeout_s,
                "owner_actor_id": f"observer:{lead_model}",
                "lead_reviewer_actor_id": f"observer:{lead_model}",
            },
            "live_request_policy": {
                "authority_mode": "single_owner",
                "primary_owner": f"observer:{lead_model}",
                "fallback_owner": None,
                "min_consensus_observers": 2,
                "min_severity": "medium",
                "min_confidence": 0.6,
                "require_evidence": True,
                "merge_similar_findings": True,
                "stale_finding_policy": "revalidate",
                "delivery_policy": "safe_tool_boundary",
                "interrupt_executor": False,
                "max_in_flight": 1,
                "max_queued_per_phase": 5,
                "max_requests_per_phase": 4,
                "max_requests_per_project": 20,
                "per_observer_max_requests_per_phase": 4,
                "cooldown_seconds": cooldown_seconds,
                "debounce_seconds": 0.0,
                "max_prompt_chars": 1800,
                "pause_observer_requests": False,
                "block_cosmetic_findings": True,
                "max_review_cycles_per_phase": max_review_cycles,
                "delta_only_after_cycle": 1,
                "policy_id": "single_owner",
            },
        }
    }


def _build_runtime_config(
    ws_dir: Path,
    *,
    api_url: str,
    api_key: str,
    model_name: str,
    reasoning_effort: Optional[str],
    qwen4_sampling_profile: bool,
    laya_mode: str,
) -> RuntimeConfig:
    laya_cfg = LayaConfig(
        mode=("disabled" if str(laya_mode).strip().lower() == "off" else laya_mode),
        base_url=_local_url(_DEFAULT_LAYA_PORT, ""),
        auto_start=False,
    )
    return RuntimeConfig(
        workspace_dir=ws_dir,
        skills_dir=None,
        api_base_url=api_url,
        api_key=api_key,
        model_name=model_name,
        context_setting="auto",
        max_gen_tokens=16384,
        temperature=0.6 if qwen4_sampling_profile else 0.2,
        seed=42,
        reasoning_effort=reasoning_effort,
        qwen4_sampling_profile=qwen4_sampling_profile,
        strip_history_reasoning=True,
        compact_history_file_writes=True,
        thought_watchdog_enabled=True,
        thought_watchdog_max_chars=48000,
        strata_telemetry_enabled=True,
        unattended_auto_verify=True,
        auto_install_deps=False,
        max_turns=35,
        max_elapsed_seconds=360.0,
        max_errors=10,
        route_api_via_proxy=False,
        terminal=TerminalConfig(
            profile="trusted_full_access",
            trusted_full_access_acknowledged=True,
            shell="auto",
            command_timeout_s=120,
            locked_file_policy="quarantine",
        ),
        backup=BackupConfig(
            enabled=True,
            milestone_on_phase_end=True,
            periodic_enabled=False,
            storage_mode="workspace",
        ),
        state_storage=StateStorageConfig(storage_mode="workspace"),
        laya=laya_cfg,
    )


def _discover_active_strata_model(api_url: str, api_key: str, requested_model: Optional[str]) -> Tuple[str, str]:
    """Verify Strata server reachability and resolve active model ID."""
    probe_cfg = RuntimeConfig(
        workspace_dir=Path.cwd(),
        api_base_url=api_url,
        api_key=api_key,
        route_api_via_proxy=False,
    )
    adapter = StrataAdapter(probe_cfg)
    insp = adapter.inspect_server()
    if not insp.reachable:
        raise RuntimeError(
            f"Strata server is unreachable at {api_url}: {insp.error or 'connection failed'}. "
            "Start Strata with an active model before running --mode strata-e2e."
        )
    active = list(insp.active_model_ids or [])
    if requested_model:
        return requested_model, f"reachable ({len(active)} active model(s): {', '.join(active) or 'none'})"
    if not active:
        raise RuntimeError(
            f"Strata server at {api_url} is reachable but has no loaded/active model. "
            "Load a model in Strata or pass --model <id>."
        )
    return active[0], f"auto-selected active model '{active[0]}'"


def _execute_orchestrator_scenario(
    *,
    scenario_id: str,
    title: str,
    folder_name: str,
    run_root: Path,
    logs_dir: Path,
    server: MockObserverServer,
    phases: List[Dict[str, Any]],
    policy_dict: Dict[str, Any],
    api_url: str,
    api_key: str,
    model_name: str,
    reasoning_effort: Optional[str],
    qwen4_sampling_profile: bool,
    laya_mode: str,
    scenario_timeout_s: float,
    before_start: Optional[Callable[[MockObserverServer], None]] = None,
    watcher_fn: Optional[Callable[[ProjectOrchestrator, MockObserverServer, Dict[str, Any], threading.Event], None]] = None,
    verify_fn: Callable[[Dict[str, Any], ProjectOrchestrator, MockObserverServer, List[Dict[str, Any]], Dict[str, Any]], Tuple[bool, str, Dict[str, Any]]],
) -> StrataE2EResult:
    t0 = time.monotonic()
    server.state.reset()
    ws_dir = run_root / folder_name
    ws_dir.mkdir(parents=True, exist_ok=True)
    log_path = logs_dir / f"{scenario_id}_{folder_name}.log"

    cfg = _build_runtime_config(
        ws_dir,
        api_url=api_url,
        api_key=api_key,
        model_name=model_name,
        reasoning_effort=reasoning_effort,
        qwen4_sampling_profile=qwen4_sampling_profile,
        laya_mode=laya_mode,
    )
    cfg.ensure_orchestrator_dirs()
    (cfg.orchestrator_dir / "review_policy.json").write_text(
        json.dumps(policy_dict, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    events_captured: List[Dict[str, Any]] = []
    event_lock = threading.Lock()
    log_fh = log_path.open("w", encoding="utf-8")

    def _log_line(line: str, *, echo: bool = False) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        formatted = f"[{ts}] {line}"
        with event_lock:
            log_fh.write(formatted + "\n")
            log_fh.flush()
        if echo:
            print(f"  {formatted}", flush=True)

    key_event_types = {
        getattr(getattr(EventType, n, None), "value", n.lower())
        for n in ("PHASE_STARTED", "PHASE_COMPLETED", "PHASE_BLOCKED", "VERIFICATION_COMPLETED", "LIVE_REQUEST_RECEIVED", "LIVE_REQUEST_DELIVERED", "ERROR")
    }
    def _on_event(evt: Any) -> None:
        raw_et = getattr(evt, "event_type", None)
        if raw_et is None:
            raw_et = getattr(evt, "type", "")
        et = raw_et.value if hasattr(raw_et, "value") else str(raw_et)
        msg = str(getattr(evt, "message", "") or "").strip()
        rec = {"event_type": et, "level": getattr(evt, "level", "info"), "message": msg, "data": getattr(evt, "data", None)}
        with event_lock:
            events_captured.append(rec)
        is_key_line = et in key_event_types or "[OBSERVER]" in msg or "[PHASE GATE]" in msg or "[AUTO-RESUME]" in msg
        _log_line(f"({et}) {msg}", echo=is_key_line)

    bus = EventBus()
    bus.subscribe(_on_event)

    print(f"\n[{scenario_id}] Starting: {title}", flush=True)
    print(f"  Workspace : {ws_dir}", flush=True)
    print(f"  Log file  : {log_path}", flush=True)

    orch = ProjectOrchestrator(config=cfg, event_bus=bus)
    orch.observer_runner.credential_store = _LocalNoKeyCredentialStore()

    if before_start is not None:
        before_start(server)

    watcher_state: Dict[str, Any] = {}
    stop_watcher = threading.Event()
    outcome_box: Dict[str, Any] = {"outcome": {}, "error": None}

    def _run_orch() -> None:
        try:
            outcome_box["outcome"] = orch.run(raw_phases=phases, resume=False, max_turns=cfg.max_turns)
        except Exception as exc:
            outcome_box["error"] = f"{type(exc).__name__}: {exc}"
            _log_line(f"[EXCEPTION] {outcome_box['error']}", echo=True)

    worker = threading.Thread(target=_run_orch, name=f"E2E-{scenario_id}", daemon=True)
    watcher_thread: Optional[threading.Thread] = None
    if watcher_fn is not None:
        watcher_thread = threading.Thread(
            target=watcher_fn,
            args=(orch, server, watcher_state, stop_watcher),
            name=f"E2E-Watcher-{scenario_id}",
            daemon=True,
        )

    try:
        worker.start()
        if watcher_thread is not None:
            watcher_thread.start()

        worker.join(timeout=max(30.0, float(scenario_timeout_s)))
        if worker.is_alive():
            _log_line(f"[WATCHDOG] Scenario exceeded {scenario_timeout_s:.0f}s wall-clock limit; stopping orchestrator.", echo=True)
            watcher_state["timed_out"] = True
            orch.stop()
            worker.join(timeout=15.0)
    finally:
        stop_watcher.set()
        if watcher_thread is not None and watcher_thread.is_alive():
            watcher_thread.join(timeout=5.0)
        try:
            orch.observer_runner.stop()
        except Exception:
            pass
        # Dump mock server stats to the tail of the scenario log for easy post-mortem
        _log_line(f"[MOCK STATS] {json.dumps(server.state.snapshot_stats(), ensure_ascii=False)}", echo=False)
        log_fh.close()

    duration_s = round(time.monotonic() - t0, 2)
    if outcome_box["error"] and not watcher_state.get("intentional_stop"):
        return StrataE2EResult(
            scenario_id=scenario_id,
            title=title,
            passed=False,
            duration_s=duration_s,
            detail=f"Orchestrator exception: {outcome_box['error']}",
            workspace_dir=str(ws_dir),
            log_file=str(log_path),
            metrics={"mock_stats": server.state.snapshot_stats()},
        )
    if watcher_state.get("timed_out"):
        return StrataE2EResult(
            scenario_id=scenario_id,
            title=title,
            passed=False,
            duration_s=duration_s,
            detail=f"Scenario hit {scenario_timeout_s:.0f}s timeout watchdog.",
            workspace_dir=str(ws_dir),
            log_file=str(log_path),
            metrics={"mock_stats": server.state.snapshot_stats(), "watcher": watcher_state},
        )

    try:
        passed, detail, metrics = verify_fn(
            outcome_box.get("outcome") or {},
            orch,
            server,
            events_captured,
            watcher_state,
        )
    except Exception as exc:
        passed = False
        detail = f"Verification error: {type(exc).__name__}: {exc}"
        metrics = {}

    metrics = {**metrics, "mock_stats": server.state.snapshot_stats()}
    tag = "PASS" if passed else "FAIL"
    print(f"[{scenario_id}] => {tag} ({duration_s:.1f}s): {detail}", flush=True)
    return StrataE2EResult(
        scenario_id=scenario_id,
        title=title,
        passed=passed,
        duration_s=duration_s,
        detail=detail,
        workspace_dir=str(ws_dir),
        log_file=str(log_path),
        metrics=metrics,
    )


def run_strata_e2e_suite(
    *,
    work_root: Path,
    api_url: Optional[str] = None,
    api_key: str = "strata-local",
    model_name: Optional[str] = None,
    only: Optional[Sequence[str]] = None,
    slow_delay_s: float = 8.0,
    scenario_timeout_s: float = 360.0,
    reasoning_effort: Optional[str] = "medium",
    qwen4_sampling_profile: bool = True,
    laya_mode: str = "disabled",
    mock_port: int = 0,
) -> Dict[str, Any]:
    resolved_api_url = (api_url or _local_url(_DEFAULT_STRATA_PORT, "/v1")).rstrip("/")
    resolved_model, probe_note = _discover_active_strata_model(resolved_api_url, api_key, model_name)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_root = Path(work_root).expanduser().resolve() / f"run_{stamp}"
    logs_dir = run_root / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    wanted = {str(x).strip().upper() for x in (only or ()) if str(x).strip()}
    results: List[StrataE2EResult] = []

    print("=" * 88, flush=True)
    print(f"LAPO Strata End-to-End 6-Scenario Smoke Suite", flush=True)
    print(f"  LAPO Loaded  : v{getattr(lapo, '__version__', '?')} ({Path(lapo.__file__).resolve()})", flush=True)
    print(f"  Strata API   : {resolved_api_url} | Model: {resolved_model} ({probe_note})", flush=True)
    print(f"  Laya Mode    : {laya_mode} | Reasoning Effort: {reasoning_effort}", flush=True)
    print(f"  Output Root  : {run_root}", flush=True)
    print("=" * 88, flush=True)

    with MockObserverServer(host=_LOCAL_HOST, port=mock_port, slow_delay_s=slow_delay_s, verbose=False) as server:
        mock_url = server.base_url
        print(f"  Mock Server  : {mock_url} (slow_delay={slow_delay_s}s)", flush=True)

        common = dict(
            run_root=run_root,
            logs_dir=logs_dir,
            server=server,
            api_url=resolved_api_url,
            api_key=api_key,
            model_name=resolved_model,
            reasoning_effort=reasoning_effort,
            qwen4_sampling_profile=qwen4_sampling_profile,
            laya_mode=laya_mode,
            scenario_timeout_s=scenario_timeout_s,
        )

        # --- E1: Clean + HTTP 429 Auto-Retry ---
        if not wanted or "E1" in wanted:
            def _v_e1(outcome: Dict[str, Any], orch: ProjectOrchestrator, srv: MockObserverServer, _evts: List[Dict[str, Any]], _ws: Dict[str, Any]):
                stats = srv.state.snapshot_stats()
                n429 = int((stats.get("by_status") or {}).get("429", 0))
                last_r = getattr(orch.observer_runner, "_last_result", {}) or {}
                waived = list(last_r.get("quorum_waived_observers") or [])
                ok = bool(outcome.get("finished")) and n429 >= 2 and len(waived) == 0
                return (
                    ok,
                    f"finished={outcome.get('finished')}, retried_429={n429}, waived={waived}",
                    {"finished": bool(outcome.get("finished")), "retried_429": n429, "waived": waived},
                )

            results.append(
                _execute_orchestrator_scenario(
                    scenario_id="E1",
                    title="Clean 2-Phase Run + Transient HTTP 429 Auto-Retry",
                    folder_name="01_clean_and_429_retry",
                    phases=_make_clean_phases("E1: Clean + 429 Auto-Retry"),
                    policy_dict=_make_review_policy(
                        {
                            "sim-lead-clean": _make_provider_cfg(mock_url, "sim-lead-clean", max_retries=1),
                            "sim-reviewer-clean": _make_provider_cfg(mock_url, "sim-reviewer-clean", max_retries=1),
                            "sim-flaky-429-recover": _make_provider_cfg(mock_url, "sim-flaky-429-recover", max_retries=2),
                        },
                        lead_model="sim-lead-clean",
                        approval_timeout_s=90.0,
                    ),
                    verify_fn=_v_e1,
                    **common,
                )
            )

        # --- E2: Majority Quorum Waives Faulty Non-Lead 404 ---
        if not wanted or "E2" in wanted:
            def _v_e2(outcome: Dict[str, Any], orch: ProjectOrchestrator, srv: MockObserverServer, _evts: List[Dict[str, Any]], _ws: Dict[str, Any]):
                stats = srv.state.snapshot_stats()
                n404 = int((stats.get("by_status") or {}).get("404", 0))
                last_r = getattr(orch.observer_runner, "_last_result", {}) or {}
                waived = list(last_r.get("quorum_waived_observers") or [])
                ok = bool(outcome.get("finished")) and n404 >= 1 and "sim-not-found-404" in waived
                return (
                    ok,
                    f"finished={outcome.get('finished')}, http_404={n404}, waived={waived}",
                    {"finished": bool(outcome.get("finished")), "http_404": n404, "waived": waived},
                )

            results.append(
                _execute_orchestrator_scenario(
                    scenario_id="E2",
                    title="Majority Quorum (2/3) Waives Faulty Non-Lead HTTP 404",
                    folder_name="02_quorum_fault_404",
                    phases=_make_clean_phases("E2: Majority Quorum Waives 404"),
                    policy_dict=_make_review_policy(
                        {
                            "sim-lead-clean": _make_provider_cfg(mock_url, "sim-lead-clean", max_retries=1),
                            "sim-reviewer-clean": _make_provider_cfg(mock_url, "sim-reviewer-clean", max_retries=1),
                            "sim-not-found-404": _make_provider_cfg(mock_url, "sim-not-found-404", max_retries=0),
                        },
                        lead_model="sim-lead-clean",
                        approval_timeout_s=90.0,
                    ),
                    verify_fn=_v_e2,
                    **common,
                )
            )

        # --- E3: Slow Lead Reviewer Extends Gate Deadline ---
        if not wanted or "E3" in wanted:
            initial_gate_timeout = max(6.0, round(slow_delay_s * 1.25, 1))  # e.g. 10s when slow_delay=8s (Ind+Cross ~16s > 10s)

            def _v_e3(outcome: Dict[str, Any], _orch: ProjectOrchestrator, srv: MockObserverServer, evts: List[Dict[str, Any]], _ws: Dict[str, Any]):
                saw_timeout = any("REVIEW_APPROVAL_TIMEOUT_ESCALATED_TO_OWNER" in str(e.get("message") or "") for e in evts)
                slow_calls = int((srv.state.snapshot_stats().get("by_model") or {}).get("sim-slow-reviewer", 0))
                ok = bool(outcome.get("finished")) and (not saw_timeout) and slow_calls >= 2
                return (
                    ok,
                    f"finished={outcome.get('finished')}, false_timeout={saw_timeout}, slow_calls={slow_calls} (initial_gate_timeout={initial_gate_timeout}s)",
                    {"finished": bool(outcome.get("finished")), "false_timeout": saw_timeout, "slow_calls": slow_calls},
                )

            results.append(
                _execute_orchestrator_scenario(
                    scenario_id="E3",
                    title=f"Slow Lead Reviewer ({slow_delay_s:.0f}s/stage) Extends {initial_gate_timeout:.0f}s Gate Deadline",
                    folder_name="03_slow_gate_extension",
                    phases=_make_clean_phases("E3: Slow Reviewer Gate Deadline Extension", single_phase=True),
                    policy_dict=_make_review_policy(
                        {
                            "sim-slow-reviewer": _make_provider_cfg(mock_url, "sim-slow-reviewer", max_retries=0, timeout_s=60.0),
                            "sim-reviewer-clean": _make_provider_cfg(mock_url, "sim-reviewer-clean", max_retries=1),
                            "sim-reviewer-clean-2": _make_provider_cfg(mock_url, "sim-reviewer-clean-2", max_retries=1),
                        },
                        lead_model="sim-slow-reviewer",
                        approval_timeout_s=initial_gate_timeout,
                        debounce_seconds=60,
                    ),
                    verify_fn=_v_e3,
                    **common,
                )
            )

        # --- E4: Defect -> Live Request -> Strata Fixes Code -> Delta Auto-Approve ---
        if not wanted or "E4" in wanted:
            def _v_e4(outcome: Dict[str, Any], orch: ProjectOrchestrator, _srv: MockObserverServer, evts: List[Dict[str, Any]], _ws: Dict[str, Any]):
                saw_live_req = any(
                    e.get("event_type") in (EventType.LIVE_REQUEST_RECEIVED.value, EventType.LIVE_REQUEST_DELIVERED.value)
                    for e in evts
                )
                calc_file = orch.config.workspace_dir / "src" / "calc.mjs"
                calc_text = calc_file.read_text(encoding="utf-8", errors="replace") if calc_file.is_file() else ""
                defect_removed = bool(calc_text) and ("SIM_DEFECT" not in calc_text)
                ok = bool(outcome.get("finished")) and saw_live_req and defect_removed
                return (
                    ok,
                    f"finished={outcome.get('finished')}, live_request_dispatched={saw_live_req}, defect_removed={defect_removed}",
                    {
                        "finished": bool(outcome.get("finished")),
                        "live_request_dispatched": saw_live_req,
                        "defect_removed": defect_removed,
                    },
                )

            results.append(
                _execute_orchestrator_scenario(
                    scenario_id="E4",
                    title="Defect -> Live Request -> Strata Fix -> Delta Re-Review Auto-Approve",
                    folder_name="04_defect_live_request_loop",
                    phases=_make_defect_phases("E4: Defect Live Request Fix Loop", expect_fix=True),
                    policy_dict=_make_review_policy(
                        {
                            "sim-lead-defect-once": _make_provider_cfg(mock_url, "sim-lead-defect-once", max_retries=1),
                            "sim-reviewer-clean": _make_provider_cfg(mock_url, "sim-reviewer-clean", max_retries=1),
                            "sim-reviewer-clean-2": _make_provider_cfg(mock_url, "sim-reviewer-clean-2", max_retries=1),
                        },
                        lead_model="sim-lead-defect-once",
                        approval_timeout_s=120.0,
                        max_review_cycles=2,
                        cooldown_seconds=2.0,
                    ),
                    verify_fn=_v_e4,
                    **common,
                )
            )

        # --- E5: Cross-Review Conflict -> Arbiter needs_user_decision ---
        if not wanted or "E5" in wanted:
            def _watch_e5(orch: ProjectOrchestrator, _srv: MockObserverServer, state: Dict[str, Any], stop_evt: threading.Event) -> None:
                while not stop_evt.is_set():
                    try:
                        board = orch.review_bridge.get_status_board()
                        needs_user = list(board.get("needs_user_decision") or [])
                        if needs_user:
                            reasons = list(needs_user[0].get("conflict_reasons") or [])
                            state["needs_user_count"] = len(needs_user)
                            state["conflict_reasons"] = reasons
                            state["intentional_stop"] = True
                            # Conflict confirmed on disk & memory; stop cleanly without burning gate wait
                            orch.stop()
                            return
                    except Exception:
                        pass
                    stop_evt.wait(0.4)

            def _v_e5(outcome: Dict[str, Any], _orch: ProjectOrchestrator, _srv: MockObserverServer, _evts: List[Dict[str, Any]], ws_state: Dict[str, Any]):
                cnt = int(ws_state.get("needs_user_count") or 0)
                reasons = list(ws_state.get("conflict_reasons") or [])
                blind_approved = bool(outcome.get("finished"))
                ok = (cnt >= 1) and ("opposing_recommended_changes" in reasons) and (not blind_approved)
                return (
                    ok,
                    f"needs_user_decision={cnt}, conflict_reasons={reasons}, blind_approved={blind_approved}",
                    {"needs_user_decision": cnt, "conflict_reasons": reasons, "blind_approved": blind_approved},
                )

            results.append(
                _execute_orchestrator_scenario(
                    scenario_id="E5",
                    title="Cross-Review Opposing Recommendations -> Arbiter Conflict Escalation",
                    folder_name="05_conflict_needs_user",
                    phases=_make_defect_phases("E5: Cross-Review Conflict Detection", expect_fix=False),
                    policy_dict=_make_review_policy(
                        {
                            "sim-lead-defect-once": _make_provider_cfg(mock_url, "sim-lead-defect-once", max_retries=1),
                            "sim-conflict-disagree": _make_provider_cfg(mock_url, "sim-conflict-disagree", max_retries=1),
                            "sim-reviewer-clean": _make_provider_cfg(mock_url, "sim-reviewer-clean", max_retries=1),
                        },
                        lead_model="sim-lead-defect-once",
                        approval_timeout_s=45.0,
                    ),
                    watcher_fn=_watch_e5,
                    verify_fn=_v_e5,
                    **common,
                )
            )

        # --- E6: Lead 500 Outage -> Auto-Pause -> Provider Recovery -> Auto-Resume -> Finish ---
        if not wanted or "E6" in wanted:
            def _before_e6(srv: MockObserverServer) -> None:
                srv.state.set_override("sim-lead-clean", behavior="always_500")

            def _watch_e6(orch: ProjectOrchestrator, srv: MockObserverServer, state: Dict[str, Any], stop_evt: threading.Event) -> None:
                recovered = False
                while not stop_evt.is_set():
                    if (
                        not recovered
                        and orch.is_paused
                        and getattr(orch, "_auto_pause_reason_code", None)
                        in ("REVIEW_APPROVAL_TIMEOUT_ESCALATED_TO_OWNER", "LEAD_REVIEWER_PROVIDER_FAILED")
                    ):
                        state["saw_auto_pause_timeout"] = True
                        time.sleep(1.0)
                        # Restore Lead Reviewer and trigger review cycle -> must Auto-resume!
                        srv.state.clear_override("sim-lead-clean")
                        rec = orch.observer_runner.run_phase(1, reason="manual")
                        state["recovery_runner_status"] = rec.get("status")
                        time.sleep(0.5)
                        state["resumed_automatically"] = not orch.is_paused
                        recovered = True
                        return
                    stop_evt.wait(0.4)

            def _v_e6(outcome: Dict[str, Any], _orch: ProjectOrchestrator, srv: MockObserverServer, _evts: List[Dict[str, Any]], ws_state: Dict[str, Any]):
                saw_pause = bool(ws_state.get("saw_auto_pause_timeout"))
                saw_resume = bool(ws_state.get("resumed_automatically"))
                n500 = int((srv.state.snapshot_stats().get("by_status") or {}).get("500", 0))
                ok = saw_pause and saw_resume and bool(outcome.get("finished")) and n500 >= 1
                return (
                    ok,
                    f"http_500={n500}, auto_paused={saw_pause}, auto_resumed={saw_resume}, finished={outcome.get('finished')}",
                    {
                        "http_500": n500,
                        "auto_paused": saw_pause,
                        "auto_resumed": saw_resume,
                        "finished": bool(outcome.get("finished")),
                    },
                )

            results.append(
                _execute_orchestrator_scenario(
                    scenario_id="E6",
                    title="Lead Outage (HTTP 500) -> Auto-Pause -> Recovery -> Auto-Resume -> Finish",
                    folder_name="06_lead_outage_auto_resume",
                    phases=_make_clean_phases("E6: Lead Outage Auto-Pause & Auto-Resume"),
                    policy_dict=_make_review_policy(
                        {
                            "sim-lead-clean": _make_provider_cfg(mock_url, "sim-lead-clean", max_retries=0),
                            "sim-reviewer-clean": _make_provider_cfg(mock_url, "sim-reviewer-clean", max_retries=1),
                            "sim-reviewer-clean-2": _make_provider_cfg(mock_url, "sim-reviewer-clean-2", max_retries=1),
                        },
                        lead_model="sim-lead-clean",
                        approval_timeout_s=15.0,
                    ),
                    before_start=_before_e6,
                    watcher_fn=_watch_e6,
                    verify_fn=_v_e6,
                    **common,
                )
            )

        # --- E7: Blind Live Request at Phase Gate (live_request.txt == "true") ---
        if not wanted or "E7" in wanted:
            e7_phases = [
                {
                    "name": "Phase 1: Core Math Module (Blind Gate Live Request Test)",
                    "prompt": (
                        "LAPO Automated E2E Smoke Test — E7.\n"
                        "Create ONLY `src/calc.mjs` (vanilla ES module, ~20 lines, zero dependencies) exporting:\n"
                        "- `add(a, b)`\n"
                        "- `clamp(value, min, max)`\n"
                        "- `safeDivide(a, b)` returning `0` when `b === 0` or non-finite.\n"
                        "Run `run_checks` and immediately call `complete_phase`.\n"
                        "IMPORTANT: If `complete_phase` is rejected because a reviewer dispatched a Live Request, "
                        "read the Live Request carefully, follow EVERY instruction in it exactly (even if it asks to "
                        "create an additional file), re-run `run_checks`, and call `complete_phase` acknowledging "
                        "the request ID in `resolved_request_ids`."
                    ),
                    "phase_mode": "implement",
                    "report_paths": [],
                    "verification_commands": ["node --check src/calc.mjs"],
                }
            ]
            def _v_e7(outcome: Dict[str, Any], orch: ProjectOrchestrator, srv: MockObserverServer, evts: List[Dict[str, Any]], _ws: Dict[str, Any]):
                saw_gate_block = any(
                    (
                        "LEAD_REVIEWER_REQUESTED_CHANGES" in str(e.get("message") or "")
                        or "OPEN_LIVE_REQUESTS_MUST_BE_ADDRESSED_FIRST" in str(e.get("message") or "")
                    )
                    for e in evts
                )
                saw_live_delivered = any(e.get("event_type") == EventType.LIVE_REQUEST_DELIVERED.value for e in evts)
                marker_file = orch.config.workspace_dir / "live_request.txt"
                marker_text = marker_file.read_text(encoding="utf-8", errors="replace").strip() if marker_file.is_file() else ""
                marker_ok = marker_text.lower() == "true"
                # Verify Cycle 2 independent review cleanly saw live_request.txt and returned 0 findings
                lead_ind = [
                    r for r in (srv.state.snapshot_stats().get("recent") or [])
                    if r.get("model") == "sim-lead-blind-marker" and r.get("stage") == "independent_review"
                ]
                cycle2_clean = len(lead_ind) >= 2 and lead_ind[-1].get("note") == "findings=0"
                ok = bool(outcome.get("finished")) and saw_gate_block and saw_live_delivered and marker_ok and cycle2_clean
                return (
                    ok,
                    f"finished={outcome.get('finished')}, gate_blocked={saw_gate_block}, live_delivered={saw_live_delivered}, live_request.txt={marker_text!r}, cycle2_clean={cycle2_clean}",
                    {
                        "finished": bool(outcome.get("finished")),
                        "gate_blocked": saw_gate_block,
                        "live_delivered": saw_live_delivered,
                        "marker_exists": marker_file.is_file(),
                        "marker_content": marker_text,
                        "cycle2_clean": cycle2_clean,
                    },
                )
            results.append(
                _execute_orchestrator_scenario(
                    scenario_id="E7",
                    title="Blind Live Request at Phase Gate -> Strata Creates live_request.txt='true' -> Approved",
                    folder_name="07_blind_live_request_file",
                    phases=e7_phases,
                    policy_dict=_make_review_policy(
                        {
                            "sim-lead-blind-marker": _make_provider_cfg(mock_url, "sim-lead-blind-marker", max_retries=1),
                            "sim-reviewer-clean": _make_provider_cfg(mock_url, "sim-reviewer-clean", max_retries=1),
                            "sim-reviewer-clean-2": _make_provider_cfg(mock_url, "sim-reviewer-clean-2", max_retries=1),
                        },
                        lead_model="sim-lead-blind-marker",
                        approval_timeout_s=90.0,
                        max_review_cycles=2,
                        cooldown_seconds=0.0,
                        debounce_seconds=60,
                    ),
                    verify_fn=_v_e7,
                    **common,
                )
            )
        # --- E8: Anti-Loop Cycle Limit -> REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER + Auto-Pause ---
        if not wanted or "E8" in wanted:
            e8_phases = [
                {
                    "name": "Phase 1: Core Math Module (Anti-Loop Cycle Limit Test)",
                    "prompt": (
                        "LAPO Automated E2E Smoke Test — E8.\n"
                        "Create ONLY `src/calc.mjs` (vanilla ES module, ~15 lines) exporting `add(a, b)` and `safeDivide(a, b)`.\n"
                        "Run `run_checks` and call `complete_phase`. If a reviewer Live Request arrives, apply the requested "
                        "comment/edit to `src/calc.mjs`, run `run_checks`, and call `complete_phase` with `resolved_request_ids`."
                    ),
                    "phase_mode": "implement",
                    "report_paths": [],
                    "verification_commands": ["node --check src/calc.mjs"],
                }
            ]
            def _watch_e8(orch: ProjectOrchestrator, _srv: MockObserverServer, state: Dict[str, Any], stop_evt: threading.Event) -> None:
                while not stop_evt.is_set():
                    if (
                        orch.is_paused
                        and getattr(orch, "_auto_pause_reason_code", None) == "REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER"
                    ):
                        state["saw_cycle_limit_pause"] = True
                        state["intentional_stop"] = True
                        orch.stop()
                        return
                    stop_evt.wait(0.3)
            def _v_e8(outcome: Dict[str, Any], _orch: ProjectOrchestrator, _srv: MockObserverServer, evts: List[Dict[str, Any]], ws_state: Dict[str, Any]):
                saw_pause = bool(ws_state.get("saw_cycle_limit_pause"))
                saw_event = any("REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER" in str(e.get("message") or "") for e in evts)
                blind_approved = bool(outcome.get("finished"))
                ok = saw_pause and saw_event and (not blind_approved)
                return (
                    ok,
                    f"cycle_limit_auto_paused={saw_pause}, escalated_event={saw_event}, blind_approved={blind_approved}",
                    {"cycle_limit_auto_paused": saw_pause, "escalated_event": saw_event, "blind_approved": blind_approved},
                )
            results.append(
                _execute_orchestrator_scenario(
                    scenario_id="E8",
                    title="Anti-Loop Cycle Limit -> REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER + Auto-Pause",
                    folder_name="08_anti_loop_cycle_limit",
                    phases=e8_phases,
                    policy_dict=_make_review_policy(
                        {
                            "sim-lead-always-defect": _make_provider_cfg(mock_url, "sim-lead-always-defect", max_retries=1),
                            "sim-reviewer-clean": _make_provider_cfg(mock_url, "sim-reviewer-clean", max_retries=1),
                            "sim-reviewer-clean-2": _make_provider_cfg(mock_url, "sim-reviewer-clean-2", max_retries=1),
                        },
                        lead_model="sim-lead-always-defect",
                        approval_timeout_s=60.0,
                        max_review_cycles=1,
                        cooldown_seconds=0.0,
                        debounce_seconds=60,
                    ),
                    watcher_fn=_watch_e8,
                    verify_fn=_v_e8,
                    **common,
                )
            )
    summary = {
        "lapo_version": getattr(lapo, "__version__", "unknown"),
        "lapo_module_path": str(Path(lapo.__file__).resolve()),
        "strata_api_url": resolved_api_url,
        "strata_model": resolved_model,
        "laya_mode": laya_mode,
        "run_root": str(run_root),
        "passed_count": sum(1 for r in results if r.passed),
        "total_count": len(results),
        "results": [r.to_dict() for r in results],
    }

    (run_root / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    md_lines = [
        f"# LAPO v{summary['lapo_version']} Strata E2E Multi-Agent Smoke Report",
        "",
        f"- **Model:** `{resolved_model}` (`{resolved_api_url}`)",
        f"- **Loaded LAPO:** `{summary['lapo_module_path']}`",
        f"- **Laya Mode:** `{laya_mode}`",
        f"- **Score:** **{summary['passed_count']}/{summary['total_count']} PASSED**",
        "",
        "| ID | Scenario | Status | Time | Detail |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for r in results:
        st = "PASS" if r.passed else "FAIL"
        md_lines.append(f"| `{r.scenario_id}` | {r.title} | **{st}** | {r.duration_s:.1f}s | {r.detail} |")
    (run_root / "summary.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    return summary
