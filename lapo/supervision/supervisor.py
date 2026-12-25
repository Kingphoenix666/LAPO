"""Stateful optional LayaSupervisor facade with JSONL audit logging and session telemetry."""
from __future__ import annotations
import hashlib
import re
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from lapo.events import EventBus, EventType
from lapo.supervision.client import LayaSidecarClient, LayaSidecarManager
from lapo.supervision.models import (
    LayaConfig,
    LayaHealthStatus,
    PowerShellPostDecision,
    PowerShellPreDecision,
    TaskSupervisionDecision,
)
from lapo.supervision.policy import (
    MergedPowerShellPolicy,
    PostExecutionGuidance,
    TaskEffortResolution,
    evaluate_powershell_post_policy,
    merge_powershell_pre_policy,
    resolve_task_reasoning_effort,
)

def _extract_task_excerpt(description: str, max_chars: int = 1500) -> str:
    """Focus on the phase-specific task section when prompts share a long project header."""
    text = (description or "").strip()
    if len(text) <= max_chars:
        return text
    # Prefer explicit phase/task sections that appear after shared boilerplate headers
    for pattern in (
        r"(?im)^#{1,4}\s+phase\s+\d+\b.*$",
        r"(?im)^#{1,4}\s+required\s+skills?\b.*$",
        r"(?im)^#{1,4}\s+(?:current\s+)?task\b.*$",
        r"(?im)^\[PROJECT_HEADER\]\s*$",
    ):
        matches = list(re.finditer(pattern, text))
        if matches:
            start = matches[-1].start()
            tail = text[start:].strip()
            if len(tail) >= 20:
                return tail[:max_chars]
    # Generic fallback: keep brief opening + tail where phase requirements live
    head_len = min(300, max_chars // 4)
    tail_len = max_chars - head_len - 5
    return f"{text[:head_len]}\n...\n{text[-tail_len:]}"


class LayaSupervisor:
    """
    Isolated optional supervisory facade for Experiment C.
    When `laya_config.mode == 'disabled'`, every method is a zero-cost no-op.
    """
    LOG_FILENAME = "laya_supervision.jsonl"
    def __init__(
        self,
        laya_config: LayaConfig,
        *,
        logs_dir: Optional[Path] = None,
        event_bus: Optional[EventBus] = None,
        client: Optional[LayaSidecarClient] = None,
    ) -> None:
        self.laya_config = laya_config
        self.logs_dir = logs_dir
        self.events = event_bus or EventBus()
        self.client = client or LayaSidecarClient(laya_config)
        self.manager = LayaSidecarManager(laya_config, client=self.client)
        self._lock = threading.Lock()
        self._task_cache: Dict[str, TaskSupervisionDecision] = {}
        self._ps_pre_cache: Dict[str, PowerShellPreDecision] = {}
        self._phase_complexity: Dict[int, str] = {}
        self._health: Optional[LayaHealthStatus] = None
        self._stats: Dict[str, Any] = {
            "mode": laya_config.mode,
            "base_url": laya_config.base_url,
            "apply_reasoning_control": laya_config.apply_reasoning_control,
            "apply_powershell_guard": laya_config.apply_powershell_guard,
            "block_destructive": laya_config.block_destructive,
            "total_calls": 0,
            "cache_hits": 0,
            "task_calls": 0,
            "ps_pre_calls": 0,
            "ps_post_calls": 0,
            "errors": 0,
            "timeouts": 0,
            "malformed": 0,
            "reasoning_overrides_applied": 0,
            "reasoning_shadow_recommendations": 0,
            "ps_escalations": 0,
            "ps_blocks": 0,
            "ps_post_attention": 0,
            "total_latency_ms": 0.0,
            "complexity_counts": {},
            "ps_risk_counts": {},
            "ps_decision_counts": {},
            "ps_post_counts": {},
        }
    @property
    def mode(self) -> str:
        return self.laya_config.mode
    def is_enabled(self) -> bool:
        return self.laya_config.enabled

    def get_phase_complexity(self, phase_id: int) -> Optional[str]:
        """Return the latest Laya-detected complexity tier for `phase_id` (SIMPLE/NORMAL/COMPLEX/CRITICAL), or None."""
        with self._lock:
            return self._phase_complexity.get(int(phase_id))
    def log_path(self) -> Optional[Path]:
        if self.logs_dir is None:
            return None
        return self.logs_dir / self.LOG_FILENAME
    def ensure_ready(self) -> LayaHealthStatus:
        if not self.is_enabled():
            return LayaHealthStatus(reachable=False, status="disabled")
        if self.laya_config.auto_start:
            st = self.manager.start()
        else:
            st = self.client.health()
        self._health = st
        if st.reachable:
            self.events.emit(
                EventType.LOG,
                f"[LAYA/{self.mode.upper()}] Sidecar ready ({st.model_id}, device={st.device}, "
                f"calibrated={st.calibration_loaded}, latency={st.latency_ms}ms)",
                level="info",
            )
        else:
            self.events.emit(
                EventType.LOG,
                f"[LAYA/{self.mode.upper()}] Sidecar unavailable ({st.status}: {st.error}); "
                "falling back safely to baseline LAPO behavior.",
                level="warning",
            )
        return st
    def shutdown(self) -> None:
        try:
            self.manager.stop()
        finally:
            self.client.close()
    def _append_log(self, record: Dict[str, Any]) -> None:
        lp = self.log_path()
        if lp is None:
            return
        try:
            lp.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "mode": self.mode,
                **record,
            }
            with self._lock:
                with lp.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass
    def _record_call_outcome(
        self,
        *,
        kind: str,
        ok: bool,
        latency_ms: float,
        error_kind: Optional[str],
    ) -> None:
        with self._lock:
            self._stats["total_calls"] += 1
            self._stats[f"{kind}_calls"] += 1
            self._stats["total_latency_ms"] = round(self._stats["total_latency_ms"] + float(latency_ms or 0.0), 1)
            if not ok:
                self._stats["errors"] += 1
                if error_kind == "timeout":
                    self._stats["timeouts"] += 1
                elif error_kind == "malformed_response":
                    self._stats["malformed"] += 1
    def supervise_task(
        self,
        *,
        phase_id: int,
        phase_title: str,
        description: str,
        context_note: str = "",
        base_effort: Optional[str] = None,
        base_budget_tokens: Optional[int] = None,
        verified_qwen4_runtime: bool = False,
        awaiting_compaction: bool = False,
        use_cache: bool = True,
    ) -> Tuple[TaskSupervisionDecision, TaskEffortResolution]:
        if not self.is_enabled():
            dec = TaskSupervisionDecision(ok=False, error_kind="disabled")
            res = TaskEffortResolution(
                effective_effort=base_effort,
                applied=False,
                recommended_effort=None,
                reason="disabled",
            )
            return dec, res
        excerpt = _extract_task_excerpt(description, max_chars=1500)
        fp_src = f"{phase_id}|{phase_title}|{excerpt[:1200]}|{context_note[:400]}"
        fp = hashlib.sha256(fp_src.encode("utf-8", errors="replace")).hexdigest()[:16]
        cached: Optional[TaskSupervisionDecision] = None
        if use_cache:
            with self._lock:
                cached = self._task_cache.get(fp)
        if cached is not None:
            decision = cached
            with self._lock:
                self._stats["cache_hits"] += 1
        else:
            decision = self.client.supervise_task(
                phase_title=phase_title,
                description=excerpt,
                context_note=context_note[:500],
            )
            self._record_call_outcome(
                kind="task",
                ok=decision.ok,
                latency_ms=decision.latency_ms,
                error_kind=decision.error_kind,
            )
            if decision.ok and use_cache:
                with self._lock:
                    self._task_cache[fp] = decision
        resolution = resolve_task_reasoning_effort(
            base_effort=base_effort,
            base_budget_tokens=base_budget_tokens,
            decision=decision,
            config=self.laya_config,
            verified_qwen4_runtime=verified_qwen4_runtime,
            awaiting_compaction=awaiting_compaction,
        )
        with self._lock:
            if decision.ok and decision.complexity:
                tier = str(decision.complexity).strip().upper()
                self._phase_complexity[int(phase_id)] = tier
                cc = self._stats["complexity_counts"]
                cc[decision.complexity] = cc.get(decision.complexity, 0) + 1
            if resolution.applied:
                self._stats["reasoning_overrides_applied"] += 1
            elif self.mode == "shadow" and resolution.recommended_effort and resolution.recommended_effort != base_effort:
                self._stats["reasoning_shadow_recommendations"] += 1
        self._append_log(
            {
                "event": "task_supervision",
                "phase_id": phase_id,
                "phase_title": phase_title,
                "cached": cached is not None,
                "base_effort": base_effort,
                "effective_effort": resolution.effective_effort,
                "recommended_effort": resolution.recommended_effort,
                "applied": resolution.applied,
                "policy_reason": resolution.reason,
                "decision": decision.to_dict(),
            }
        )
        if not cached:
            self.events.emit(
                EventType.LOG,
                f"[LAYA/{self.mode.upper()}/TASK] Phase {phase_id}: complexity={decision.complexity} "
                f"route={decision.route} -> effort={resolution.effective_effort} "
                f"(rec={resolution.recommended_effort}, applied={resolution.applied}, {decision.latency_ms}ms)",
                level="info" if decision.ok else "warning",
            )
        return decision, resolution
    def supervise_powershell_pre(
        self,
        *,
        command: str,
        cwd: str,
        phase_id: int,
        phase_title: str = "",
        objective: str = "",
        deterministic_risk: str = "LOW",
        deterministic_reasons: Optional[List[str]] = None,
        use_cache: bool = True,
    ) -> Tuple[PowerShellPreDecision, MergedPowerShellPolicy]:
        det_reasons = list(deterministic_reasons or [])
        if not self.is_enabled():
            dec = PowerShellPreDecision(ok=False, error_kind="disabled")
            pol = MergedPowerShellPolicy(
                risk_level=deterministic_risk,
                risk_reasons=det_reasons,
                applied=False,
                policy_note="disabled",
            )
            return dec, pol
        ps_fp = hashlib.sha256(f"{command.strip()}|{cwd}|{deterministic_risk}".encode("utf-8", errors="replace")).hexdigest()[:16]
        cached_ps: Optional[PowerShellPreDecision] = None
        if use_cache:
            with self._lock:
                cached_ps = self._ps_pre_cache.get(ps_fp)
        if cached_ps is not None:
            decision = cached_ps
            with self._lock:
                self._stats["cache_hits"] += 1
        else:
            decision = self.client.supervise_powershell_pre(
                command=command,
                cwd=cwd,
                phase=f"Phase {phase_id}: {phase_title}" if phase_title else f"Phase {phase_id}",
                objective=objective,
            )
            self._record_call_outcome(
                kind="ps_pre",
                ok=decision.ok,
                latency_ms=decision.latency_ms,
                error_kind=decision.error_kind,
            )
            if decision.ok and use_cache:
                with self._lock:
                    self._ps_pre_cache[ps_fp] = decision
        policy = merge_powershell_pre_policy(
            deterministic_risk=deterministic_risk,
            deterministic_reasons=det_reasons,
            decision=decision,
            config=self.laya_config,
        )
        with self._lock:
            if decision.ok:
                if decision.risk_category:
                    rc_map = self._stats["ps_risk_counts"]
                    rc_map[decision.risk_category] = rc_map.get(decision.risk_category, 0) + 1
                if decision.decision:
                    dc_map = self._stats["ps_decision_counts"]
                    dc_map[decision.decision] = dc_map.get(decision.decision, 0) + 1
            if policy.hard_block:
                self._stats["ps_blocks"] += 1
            elif policy.applied:
                self._stats["ps_escalations"] += 1
        self._append_log(
            {
                "event": "powershell_pre",
                "phase_id": phase_id,
                "command": command[:500],
                "cwd": cwd,
                "deterministic_risk": deterministic_risk,
                "merged_risk": policy.risk_level,
                "hard_block": policy.hard_block,
                "force_approval": policy.force_approval,
                "applied": policy.applied,
                "policy_note": policy.policy_note,
                "decision": decision.to_dict(),
            }
        )
        self.events.emit(
            EventType.LOG,
            f"[LAYA/{self.mode.upper()}/PS-PRE] risk={decision.risk_category} dec={decision.decision} "
            f"route={decision.route} | det={deterministic_risk}->merged={policy.risk_level} "
            f"(block={policy.hard_block}, force_approval={policy.force_approval}, {decision.latency_ms}ms)",
            level="warning" if (policy.hard_block or policy.applied or not decision.ok) else "info",
        )
        return decision, policy
    def supervise_powershell_post(
        self,
        *,
        command: str,
        phase_id: int,
        exit_code: int,
        stdout: str,
        stderr: str = "",
        timed_out: bool = False,
    ) -> Tuple[PowerShellPostDecision, PostExecutionGuidance]:
        if not self.is_enabled():
            dec = PowerShellPostDecision(ok=False, error_kind="disabled")
            guid = PostExecutionGuidance(requires_attention=False, outcome=None, advisory_note="disabled")
            return dec, guid
        if getattr(self.laya_config, "skip_clean_ps_post", False) and exit_code == 0 and not timed_out and not (stderr or "").strip():
            low_out = (stdout or "").lower()
            err_markers = ("traceback", "syntaxerror", "referenceerror", "typeerror", "error:", "failed", "exception")
            if not any(m in low_out for m in err_markers):
                dec = PowerShellPostDecision(ok=True, outcome="success", latency_ms=0.0)
                guid = PostExecutionGuidance(requires_attention=False, outcome="success", advisory_note="fast_skip_clean_exit0")
                return dec, guid
        decision = self.client.supervise_powershell_post(
            command=command,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
        )
        self._record_call_outcome(
            kind="ps_post",
            ok=decision.ok,
            latency_ms=decision.latency_ms,
            error_kind=decision.error_kind,
        )
        guidance = evaluate_powershell_post_policy(decision=decision, config=self.laya_config)
        with self._lock:
            if decision.ok and decision.outcome:
                pm = self._stats["ps_post_counts"]
                pm[decision.outcome] = pm.get(decision.outcome, 0) + 1
            if guidance.requires_attention:
                self._stats["ps_post_attention"] += 1
        self._append_log(
            {
                "event": "powershell_post",
                "phase_id": phase_id,
                "command": command[:500],
                "exit_code": exit_code,
                "timed_out": timed_out,
                "requires_attention": guidance.requires_attention,
                "advisory_note": guidance.advisory_note,
                "decision": decision.to_dict(),
            }
        )
        return decision, guidance

    def triage_executor_request(
        self,
        *,
        path: str,
        reason: str,
        severity: str = "bug",
        proposed_change: str = "",
        phase_id: int = 1,
    ) -> Dict[str, Any]:
        """
        Evaluate whether an Executor's locked-file edit request is an actionable/blocking defect
        or an ignorable/cosmetic polish item. Combines deterministic signal analysis with Laya
        sidecar task-complexity classification when Laya is enabled and reachable.
        """
        sev_low = str(severity or "bug").strip().lower()
        combined = f"{reason or ''}\n{proposed_change or ''}".lower()

        blocking_markers = (
            "crash", "exception", "error", "traceback", "fail", "broken", "bug",
            "overlap", "unclickable", "blocked", "security", "vulnerability",
            "mismatch", "undefined", "null", "nan", "freeze", "hang", "leak",
            "reset", "stale", "missing", "wrong", "regression", "deadlock",
        )
        ignorable_markers = (
            "deprecation warning", "console warning", "cosmetic", "comment",
            "formatting", "whitespace", "typo in comment", "style only",
            "minor polish", "optional cleanup", "nitpick", "non-blocking",
            "refactor only", "rename variable",
        )

        has_blocking = any(m in combined for m in blocking_markers) or sev_low in ("blocking", "critical", "high")
        has_ignorable = any(m in combined for m in ignorable_markers) or sev_low in ("cosmetic", "ignorable", "trivial", "nit")

        verdict = "review"
        recommended_action = "review"
        rationale = "Requires operator review to confirm whether unlocking the locked file is justified."
        source = "heuristic"
        laya_complexity: Optional[str] = None
        laya_route: Optional[str] = None

        if has_blocking and not has_ignorable:
            verdict = "actionable"
            recommended_action = "approve_unlock"
            rationale = "Defect indicators suggest a functional/blocking issue that warrants controlled repair."
        elif has_ignorable and not has_blocking:
            verdict = "ignorable"
            recommended_action = "reject"
            rationale = "Request appears cosmetic or non-blocking; keeping the finalized file locked is safer."

        if self.is_enabled():
            try:
                dec = self.client.supervise_task(
                    phase_title=f"Locked-file edit triage: {path}",
                    description=(
                        f"File: {path}\nSeverity: {severity}\n"
                        f"Reason: {(reason or '')[:600]}\n"
                        f"Proposed Change: {(proposed_change or '')[:600]}"
                    ),
                    context_note="Classify whether editing this finalized locked file is critical/complex or simple/ignorable.",
                )
                self._record_call_outcome(
                    kind="task",
                    ok=dec.ok,
                    latency_ms=dec.latency_ms,
                    error_kind=dec.error_kind,
                )
                if dec.ok and dec.complexity:
                    source = "laya"
                    laya_complexity = str(dec.complexity).strip().upper()
                    laya_route = str(dec.route or "review")
                    if laya_complexity in ("CRITICAL", "COMPLEX") and verdict != "ignorable":
                        verdict = "actionable"
                        recommended_action = "approve_unlock"
                        rationale = f"Laya classified this repair as {laya_complexity} (route={laya_route}); unlock recommended."
                    elif laya_complexity == "SIMPLE" and not has_blocking:
                        verdict = "ignorable"
                        recommended_action = "reject"
                        rationale = f"Laya classified this request as {laya_complexity} with no blocking defect; safe to skip/reject."
                    else:
                        rationale = f"Laya complexity={laya_complexity} (route={laya_route}); operator review recommended."
            except Exception:
                pass

        result: Dict[str, Any] = {
            "verdict": verdict,
            "recommended_action": recommended_action,
            "source": source,
            "laya_complexity": laya_complexity,
            "laya_route": laya_route,
            "rationale": rationale,
        }
        self._append_log(
            {
                "event": "executor_request_triage",
                "phase_id": phase_id,
                "path": path,
                "severity": sev_low,
                "result": result,
            }
        )
        return result

    def summary_dict(self) -> Dict[str, Any]:
        with self._lock:
            out = dict(self._stats)
            out["complexity_counts"] = dict(self._stats["complexity_counts"])
            out["ps_risk_counts"] = dict(self._stats["ps_risk_counts"])
            out["ps_decision_counts"] = dict(self._stats["ps_decision_counts"])
            out["ps_post_counts"] = dict(self._stats["ps_post_counts"])
            total = out["total_calls"]
            out["avg_latency_ms"] = round(out["total_latency_ms"] / total, 1) if total else 0.0
            if self._health is not None:
                out["sidecar_health"] = self._health.to_dict()
            return out
