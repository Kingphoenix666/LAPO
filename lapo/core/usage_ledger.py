"""
Lifetime session telemetry, non-double-counted token accounting (Read / Write / Think),
and final JSON + Markdown report generation.
"""

from __future__ import annotations

import math
import logging
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lapo.adapters.provider_compat import classify_provider_category, sanitize_url
from lapo.adapters.strata_capabilities import normalize_strata_metrics
from lapo.config import RuntimeConfig, format_token_count
from lapo.events import EventBus, EventType

_LOGGER = logging.getLogger(__name__)
from lapo.models import (
    PhasePlan,
    atomic_write_json,
    atomic_write_text,
    read_json_safe,
    utc_now_iso,
)


class UsageLedger:
    """
    Tracks wall-clock execution duration, request/tool/compaction/retry counters,
    and separates prompt (read), completion (write), and reasoning (think) tokens
    without double-counting reasoning when already included in completion_tokens.
    """

    def __init__(self, config: RuntimeConfig, event_bus: Optional[EventBus] = None) -> None:
        self.config = config
        self.events = event_bus
        self.save_warning_count: int = 0
        self.last_save_error: Optional[str] = None
        self._open_phase_telemetry: Optional[Dict[str, Any]] = None
        self.data: Dict[str, Any] = {
            "started_at": None,
            "ended_at": None,
            "start_epoch": None,
            "elapsed_seconds": 0.0,
            "active_model": config.model_name,
            "api_base_url": sanitize_url(config.api_base_url),
            "sanitized_endpoint": sanitize_url(config.api_base_url),
            "provider_category": classify_provider_category(config.api_base_url, None),
            "telemetry_status": "unknown",
            "provider_error_counts": {},
            "context_setting": config.context_setting,
            "detected_context_capacity": None,
            "engine_version": None,
            "component_versions": {},
            "prompt_tokens": 0,
            "prompt_tokens_read": 0,
            "prompt_tokens_reused": 0,
            "completion_tokens": 0,
            "reasoning_tokens": 0,
            "reasoning_tokens_estimated": False,
            "reasoning_included_in_completion": True,
            "total_tokens": 0,
            "request_count": 0,
            "tool_call_count": 0,
            "inline_files_written": 0,
            "compaction_count": 0,
            "retry_count": 0,
            "error_count": 0,
            "thought_watchdog_triggers": 0,
            "history_chars_compacted": 0,
            "drafts_offered": 0,
            "drafts_accepted": 0,
            "strata_metrics_start": None,
            "strata_metrics_fetch": None,
            "strata_metrics_end": None,
            "strata_telemetry_delta": None,
            "strata_expert_tier": None,
            "strata_conversation_cache": None,
            "system_hardware_snapshot": None,
            "runtime_capabilities": None,
            "normalized_metrics_end": None,
            "phase_engine_telemetry": [],
            "known_blockers": [],
            "unverified_items": [],
        }
        self.load()

    def load(self) -> None:
        saved = read_json_safe(self.config.usage_file)
        if isinstance(saved, dict):
            self.data.update(saved)

    def save(self) -> bool:
        try:
            atomic_write_json(self.config.usage_file, self.data)
            return True
        except OSError as err:
            self.save_warning_count += 1
            self.last_save_error = str(err)
            msg = f"[USAGE LEDGER WARNING] Non-fatal failure writing '{self.config.usage_file.name}': {err}"
            _LOGGER.warning(msg)
            if self.events is not None:
                self.events.emit(EventType.LOG, msg, level="warning")
            return False

    @staticmethod
    def _sanitize_metrics_fetch_diagnostic(raw: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(raw, dict):
            return None
        allowed = ("status", "reason", "content_type", "http_status", "endpoint", "checked_at")
        cleaned: Dict[str, Any] = {}
        for k in allowed:
            if k not in raw:
                continue
            v = raw.get(k)
            if k == "http_status":
                cleaned[k] = int(v) if isinstance(v, int) and not isinstance(v, bool) else None
            elif v is None:
                cleaned[k] = None
            else:
                s = str(v).strip()
                if k == "endpoint":
                    s = s.split("?", 1)[0]
                cleaned[k] = s[:128] if s else None
        return cleaned or None
    def mark_started(
        self,
        detected_ctx: Optional[int] = None,
        engine_version: Optional[str] = None,
        strata_metrics_snapshot: Optional[Dict[str, Any]] = None,
        component_versions: Optional[Dict[str, Optional[str]]] = None,
        runtime_capabilities: Optional[Dict[str, Any]] = None,
        metrics_fetch_diagnostic: Optional[Dict[str, Any]] = None,
        provider_category: Optional[str] = None,
    ) -> None:
        if not self.data.get("started_at"):
            self.data["started_at"] = utc_now_iso()
            self.data["start_epoch"] = time.time()
        safe_ep = sanitize_url(self.config.api_base_url)
        self.data["active_model"] = self.config.model_name
        self.data["api_base_url"] = safe_ep
        self.data["sanitized_endpoint"] = safe_ep
        detected_prov = (
            runtime_capabilities.get("provider")
            if isinstance(runtime_capabilities, dict)
            else None
        )
        self.data["provider_category"] = (
            provider_category
            or classify_provider_category(self.config.api_base_url, detected_prov)
        )
        self.data["context_setting"] = self.config.context_setting
        if detected_ctx:
            self.data["detected_context_capacity"] = detected_ctx
        if engine_version:
            self.data["engine_version"] = engine_version
        if isinstance(component_versions, dict) and component_versions:
            self.data["component_versions"] = dict(component_versions)
        if isinstance(runtime_capabilities, dict) and runtime_capabilities:
            self.data["runtime_capabilities"] = dict(runtime_capabilities)
        clean_diag = self._sanitize_metrics_fetch_diagnostic(metrics_fetch_diagnostic)
        if clean_diag is not None:
            self.data["strata_metrics_fetch"] = clean_diag
            self.data["telemetry_status"] = self._derive_telemetry_status(clean_diag, strata_metrics_snapshot)
        elif isinstance(strata_metrics_snapshot, dict):
            self.data["telemetry_status"] = "available"
        if isinstance(strata_metrics_snapshot, dict) and self.data.get("strata_metrics_start") is None:
            norm_start = normalize_strata_metrics(strata_metrics_snapshot)
            totals = norm_start.get("totals") if isinstance(norm_start, dict) else None
            if isinstance(totals, dict) and totals:
                self.data["strata_metrics_start"] = dict(totals)
        self.save()

    def mark_finished(self) -> None:
        self.data["ended_at"] = utc_now_iso()
        if self.data.get("start_epoch"):
            self.data["elapsed_seconds"] = round(time.time() - float(self.data["start_epoch"]), 2)
        self.save()

    def record_turn(
        self,
        usage: Dict[str, Any],
        timings: Dict[str, Any],
        reasoning_text: str,
        content_text: str,
        retries_used: int = 0,
    ) -> None:
        """
        Accumulate per-turn token counts accurately without double-counting reasoning tokens.
        """
        self.data["request_count"] += 1
        self.data["retry_count"] += max(0, int(retries_used))

        # 1. Prompt tokens (Read vs Reused)
        prompt_tok = int(usage.get("prompt_tokens") or 0)
        reused_tok = 0
        read_tok = 0
        prompt_details = usage.get("prompt_tokens_details") or {}
        if isinstance(prompt_details, dict) and prompt_details.get("cached_tokens") is not None:
            reused_tok = max(0, int(prompt_details.get("cached_tokens") or 0))
            read_tok = max(0, prompt_tok - reused_tok)
        elif isinstance(timings, dict) and ("prompt_n" in timings or "cache_n" in timings):
            reused_tok = max(0, int(timings.get("cache_n") or 0))
            read_tok = max(0, int(timings.get("prompt_n") or 0))
            if prompt_tok == 0:
                prompt_tok = read_tok + reused_tok
        else:
            read_tok = prompt_tok

        # 2. Completion tokens (Write + possibly Think)
        comp_tok = int(usage.get("completion_tokens") or 0)
        if comp_tok == 0 and isinstance(timings, dict):
            comp_tok = int(timings.get("predicted_n") or 0)
        if comp_tok == 0 and (reasoning_text or content_text):
            comp_tok = max(1, int((len(reasoning_text) + len(content_text)) / 3.5))

        # 3. Reasoning tokens (Think) — detect if reported inside completion_tokens_details or top-level
        comp_details = usage.get("completion_tokens_details") or {}
        if isinstance(comp_details, dict) and comp_details.get("reasoning_tokens") is not None:
            r_tok = int(comp_details["reasoning_tokens"])
            included_in_comp = True
        elif usage.get("reasoning_tokens") is not None:
            r_tok = int(usage["reasoning_tokens"])
            # Check total_tokens to determine whether backend already included reasoning in completion_tokens
            reported_total = int(usage.get("total_tokens") or 0)
            if reported_total >= prompt_tok + comp_tok + r_tok and r_tok > 0:
                included_in_comp = False
            else:
                included_in_comp = True
        elif reasoning_text:
            r_tok = max(1, int(len(reasoning_text) / 3.5))
            # Cap estimate so it cannot exceed comp_tok when included
            r_tok = min(r_tok, comp_tok) if comp_tok > 0 else r_tok
            included_in_comp = True
            self.data["reasoning_tokens_estimated"] = True
        else:
            r_tok = 0
            included_in_comp = True

        self.data["prompt_tokens"] += prompt_tok
        self.data["prompt_tokens_read"] = int(self.data.get("prompt_tokens_read") or 0) + read_tok
        self.data["prompt_tokens_reused"] = int(self.data.get("prompt_tokens_reused") or 0) + reused_tok
        self.data["completion_tokens"] += comp_tok
        self.data["reasoning_tokens"] += r_tok
        self.data["reasoning_included_in_completion"] = included_in_comp

        if included_in_comp:
            self.data["total_tokens"] += prompt_tok + comp_tok
        else:
            self.data["total_tokens"] += prompt_tok + comp_tok + r_tok

        if self.data.get("start_epoch"):
            self.data["elapsed_seconds"] = round(time.time() - float(self.data["start_epoch"]), 2)
        self.save()

    @staticmethod
    def _derive_telemetry_status(
        diag: Optional[Dict[str, Any]],
        metrics_snapshot: Optional[Dict[str, Any]] = None,
    ) -> str:
        if isinstance(metrics_snapshot, dict) and metrics_snapshot:
            return "available"
        if not isinstance(diag, dict):
            return "unknown"
        st = str(diag.get("status") or "").strip().lower()
        reason = str(diag.get("reason") or "").strip().lower()
        if st == "available":
            return "available"
        if st == "not_applicable":
            return "not_applicable"
        if reason in ("http_404_unsupported", "http_405_unsupported", "http_501_unsupported"):
            return "unsupported"
        if st == "unavailable":
            return "unavailable"
        return "unknown"
    def record_provider_error(self, category: str) -> None:
        cat = str(category or "unknown_error").strip().lower()[:64] or "unknown_error"
        counts = self.data.get("provider_error_counts")
        if not isinstance(counts, dict):
            counts = {}
            self.data["provider_error_counts"] = counts
        counts[cat] = int(counts.get(cat) or 0) + 1
        self.save()
    def record_tool_calls(self, count: int = 1) -> None:
        self.data["tool_call_count"] += max(0, count)
        self.save()

    def record_inline_files(self, count: int = 1) -> None:
        self.data["inline_files_written"] += max(0, count)
        self.save()

    def record_compaction(self) -> None:
        self.data["compaction_count"] += 1
        self.save()

    def record_watchdog_trigger(self) -> None:
        self.data["thought_watchdog_triggers"] = int(self.data.get("thought_watchdog_triggers") or 0) + 1
        self.save()

    def record_history_compaction_savings(self, chars_saved: int) -> None:
        if chars_saved > 0:
            self.data["history_chars_compacted"] = int(self.data.get("history_chars_compacted") or 0) + int(chars_saved)
            self.save()

    @staticmethod
    def _counter_delta_opt(
        end_d: Dict[str, Any],
        base_d: Dict[str, Any],
        key: str,
        as_float: bool = False,
    ) -> Optional[Any]:
        """
        Return a counter delta only when both baseline and end values exist
        and are valid. Missing baselines must never be treated as zero.
        Counter regressions are invalid and must not be clamped to zero.
        """
        if key not in end_d or key not in base_d:
            return None
        end_raw = end_d.get(key)
        base_raw = base_d.get(key)
        if (
            end_raw is None
            or base_raw is None
            or isinstance(end_raw, bool)
            or isinstance(base_raw, bool)
        ):
            return None
        try:
            if as_float:
                end_val = float(end_raw)
                base_val = float(base_raw)
                if not math.isfinite(end_val) or not math.isfinite(base_val):
                    return None
                diff = end_val - base_val
                if diff < 0.0:
                    return None
                return round(diff, 3)
            else:
                if isinstance(end_raw, float) and not end_raw.is_integer():
                    return None
                if isinstance(base_raw, float) and not base_raw.is_integer():
                    return None
                end_val = int(end_raw)
                base_val = int(base_raw)
                diff = end_val - base_val
                if diff < 0:
                    return None
                return int(diff)
        except (TypeError, ValueError):
            return None
    @staticmethod
    def _gauge_opt(src: Dict[str, Any], key: str) -> Optional[float]:
        if key not in src or src.get(key) is None:
            return None
        try:
            return round(float(src[key]), 4)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _opt_num(d: Dict[str, Any], *keys: str) -> Optional[float]:
        for k in keys:
            val = d.get(k)
            if val is not None and not isinstance(val, bool):
                try:
                    return float(val)
                except (TypeError, ValueError):
                    pass
        return None
    @staticmethod
    def _opt_int(d: Dict[str, Any], *keys: str) -> Optional[int]:
        for k in keys:
            val = d.get(k)
            if val is not None and not isinstance(val, bool):
                try:
                    return int(val)
                except (TypeError, ValueError):
                    pass
        return None
    @property
    def open_phase_telemetry_id(self) -> Optional[int]:
        if isinstance(self._open_phase_telemetry, dict):
            return self._open_phase_telemetry.get("phase_id")
        return None
    def begin_phase_telemetry(
        self,
        phase_id: int,
        phase_name: str,
        strata_metrics_snapshot: Optional[Dict[str, Any]],
        *,
        capabilities: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Capture baseline normalized metrics snapshot at phase start (HR-02, low overhead)."""
        norm = normalize_strata_metrics(strata_metrics_snapshot) if isinstance(strata_metrics_snapshot, dict) else None
        caps = capabilities if isinstance(capabilities, dict) else (self.data.get("runtime_capabilities") or {})
        self._open_phase_telemetry = {
            "phase_id": int(phase_id),
            "phase_name": str(phase_name),
            "started_at": utc_now_iso(),
            "start_norm": norm,
            "engine_family": (
                (norm.get("engine") or {}).get("engine_family")
                if isinstance(norm, dict)
                else None
            ) or caps.get("engine_family") or "unknown",
            "engine_version": (
                (norm.get("engine") or {}).get("engine_version")
                if isinstance(norm, dict)
                else None
            ) or self.data.get("engine_version"),
            "model_id": caps.get("model_id") or self.data.get("active_model") or self.config.model_name,
        }
    def end_phase_telemetry(
        self,
        phase_id: int,
        phase_name: str,
        status: str,
        strata_metrics_snapshot: Optional[Dict[str, Any]],
        *,
        capabilities: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Finalize per-phase telemetry with counter epoch-reset checks and distinct gauge sampling (HR-02)."""
        open_rec = self._open_phase_telemetry
        if isinstance(open_rec, dict) and open_rec.get("phase_id") == int(phase_id):
            start_norm = open_rec.get("start_norm")
            started_at = open_rec.get("started_at")
            eng_family = open_rec.get("engine_family") or "unknown"
            eng_version = open_rec.get("engine_version")
            model_id = open_rec.get("model_id") or self.data.get("active_model") or self.config.model_name
            self._open_phase_telemetry = None
        else:
            start_norm = None
            started_at = None
            caps = capabilities if isinstance(capabilities, dict) else (self.data.get("runtime_capabilities") or {})
            eng_family = caps.get("engine_family") or "unknown"
            eng_version = self.data.get("engine_version")
            model_id = caps.get("model_id") or self.data.get("active_model") or self.config.model_name
        end_norm = normalize_strata_metrics(strata_metrics_snapshot) if isinstance(strata_metrics_snapshot, dict) else None
        if isinstance(end_norm, dict):
            eng_dict = end_norm.get("engine") or {}
            if eng_dict.get("engine_family") and eng_family == "unknown":
                eng_family = str(eng_dict["engine_family"])
            if eng_dict.get("engine_version") and not eng_version:
                eng_version = str(eng_dict["engine_version"])
        start_t = (start_norm.get("totals") or {}) if isinstance(start_norm, dict) else {}
        end_t = (end_norm.get("totals") or {}) if isinstance(end_norm, dict) else {}
        end_hw = (end_norm.get("hardware") or {}) if isinstance(end_norm, dict) else {}
        end_live = (end_norm.get("live") or {}) if isinstance(end_norm, dict) else {}
        end_req = (end_norm.get("request_summary") or {}) if isinstance(end_norm, dict) else {}
        end_res = (end_norm.get("residency_summary") or {}) if isinstance(end_norm, dict) else {}
        epoch_status, can_delta = self._evaluate_counter_epoch(start_t, end_t)
        epoch_reset = epoch_status == "reset"
        def _delta_int(key: str) -> Optional[int]:
            if not can_delta:
                return None
            sv = start_t.get(key)
            ev = end_t.get(key)
            if sv is None or ev is None or isinstance(sv, bool) or isinstance(ev, bool):
                return None
            return int(ev) - int(sv)
        def _delta_float(key: str) -> Optional[float]:
            if not can_delta:
                return None
            sv = start_t.get(key)
            ev = end_t.get(key)
            if sv is None or ev is None or isinstance(sv, bool) or isinstance(ev, bool):
                return None
            return round(float(ev) - float(sv), 3)
        d_prompt = _delta_int("prompt_tokens")
        d_reused = _delta_int("prompt_tokens_reused")
        d_out = _delta_int("output_tokens")
        d_dec_ms = _delta_float("decode_ms")
        d_off = _delta_int("drafts_offered")
        d_acc = _delta_int("drafts_accepted")
        d_file_mb = _delta_float("file_read_mb")
        weighted_tok_s = (
            round(d_out / (d_dec_ms / 1000.0), 2)
            if (d_out is not None and d_dec_ms is not None and d_dec_ms > 0)
            else None
        )
        draft_accept_pct = (
            round((d_acc / float(d_off)) * 100.0, 2)
            if (d_acc is not None and d_off is not None and d_off > 0)
            else None
        )
        # Gauges: always use latest sample, never subtract as monotonic counters
        latest_hit_rate = self._opt_num(end_req, "latest_hit_rate", "hit_rate")
        if latest_hit_rate is None:
            latest_hit_rate = self._opt_num(end_live, "hit_rate")
        if latest_hit_rate is None:
            latest_hit_rate = self._opt_num(end_res, "hit_rate")
        if latest_hit_rate is None:
            latest_hit_rate = self._opt_num(end_t, "hit_rate")
        pcie_share = self._opt_num(end_live, "pcie_share")
        if pcie_share is None:
            pcie_share = self._opt_num(end_res, "pcie_share")
        if pcie_share is None:
            pcie_share = self._opt_num(end_hw, "pcie_share")
        if pcie_share is None:
            pcie_share = self._opt_num(end_t, "pcie_share")
        gpu_mem_sample = self._opt_int(end_hw, "gpu_mem_used_bytes")
        gpu_util_sample = self._opt_num(end_hw, "gpu_util_pct")
        ram_sample = self._opt_int(end_hw, "ram_used_bytes")
        if start_norm is None and end_norm is None:
            tel_status = "unavailable"
        elif (not epoch_reset) and d_prompt is not None and d_out is not None and gpu_mem_sample is not None:
            tel_status = "complete"
        else:
            tel_status = "partial"
        entry: Dict[str, Any] = {
            "phase_id": int(phase_id),
            "phase_name": str(phase_name),
            "phase_status": str(status),
            "started_at": started_at,
            "ended_at": utc_now_iso(),
            "engine_family": eng_family,
            "engine_version": eng_version,
            "model_id": model_id,
            "prompt_tokens_delta": d_prompt,
            "prompt_tokens_reused_delta": d_reused,
            "output_tokens_delta": d_out,
            "weighted_decode_tok_s": weighted_tok_s,
            "draft_accept_pct": draft_accept_pct,
            "latest_hit_rate": round(latest_hit_rate, 4) if latest_hit_rate is not None else None,
            "pcie_share": round(pcie_share, 4) if pcie_share is not None else None,
            "gpu_mem_sample_bytes": gpu_mem_sample,
            "gpu_util_sample_pct": round(gpu_util_sample, 2) if gpu_util_sample is not None else None,
            "ram_sample_bytes": ram_sample,
            "file_read_mb_delta": d_file_mb,
            "epoch_status": epoch_status,
            "epoch_reset": epoch_reset,
            "telemetry_status": tel_status,
        }
        entries = self.data.setdefault("phase_engine_telemetry", [])
        if isinstance(entries, list):
            entries.append(entry)
        self.save()
        return entry

    @staticmethod
    def _evaluate_counter_epoch(
        start_t: Dict[str, Any],
        end_t: Dict[str, Any],
    ) -> Tuple[str, bool]:
        """Canonical epoch/delta policy shared identically by phase and session telemetry."""
        if not start_t or not end_t:
            return "unknown", False
        s_since = start_t.get("since")
        e_since = end_t.get("since")
        if s_since is None or e_since is None:
            return "unknown", False
        if s_since != e_since:
            return "reset", False
        for ck in (
            "requests",
            "prompt_tokens",
            "prompt_tokens_reused",
            "output_tokens",
            "prompt_ms",
            "decode_ms",
            "drafts_offered",
            "drafts_accepted",
            "file_read_mb",
            "ram_blobs",
            "file_blobs",
        ):
            sv = start_t.get(ck)
            ev = end_t.get(ck)
            if (
                sv is not None
                and ev is not None
                and not isinstance(sv, bool)
                and not isinstance(ev, bool)
            ):
                try:
                    s_num = float(sv)
                    e_num = float(ev)
                    if math.isfinite(s_num) and math.isfinite(e_num) and e_num < s_num:
                        return "reset", False
                except (TypeError, ValueError):
                    pass
        return "matched", True

    def record_strata_metrics_end(
        self,
        strata_metrics_snapshot: Optional[Dict[str, Any]],
        metrics_fetch_diagnostic: Optional[Dict[str, Any]] = None,
    ) -> None:
        clean_diag = self._sanitize_metrics_fetch_diagnostic(metrics_fetch_diagnostic)
        if clean_diag is not None:
            self.data["strata_metrics_fetch"] = clean_diag
        if not isinstance(strata_metrics_snapshot, dict):
            if clean_diag is not None:
                self.save()
            return
        norm_end = normalize_strata_metrics(strata_metrics_snapshot)
        if norm_end is not None:
            self.data["normalized_metrics_end"] = norm_end
        end_t = (norm_end.get("totals") or {}) if isinstance(norm_end, dict) else {}
        if isinstance(end_t, dict) and end_t:
            self.data["strata_metrics_end"] = dict(end_t)
            raw_start_t = self.data.get("strata_metrics_start")
            if isinstance(raw_start_t, dict) and raw_start_t:
                norm_start = normalize_strata_metrics({"totals": raw_start_t})
                start_t = (norm_start.get("totals") or {}) if isinstance(norm_start, dict) else {}
            else:
                start_t = {}
            epoch_status, can_delta = self._evaluate_counter_epoch(start_t, end_t)
            epoch_reset = epoch_status == "reset"
            if can_delta:
                d_prompt = self._counter_delta_opt(end_t, start_t, "prompt_tokens")
                d_reused = self._counter_delta_opt(end_t, start_t, "prompt_tokens_reused")
                d_read = (
                    max(0, d_prompt - d_reused)
                    if (d_prompt is not None and d_reused is not None)
                    else None
                )
                d_out = self._counter_delta_opt(end_t, start_t, "output_tokens")
                d_dec_ms = self._counter_delta_opt(end_t, start_t, "decode_ms", as_float=True)
                d_off = self._counter_delta_opt(end_t, start_t, "drafts_offered")
                d_acc = self._counter_delta_opt(end_t, start_t, "drafts_accepted")
                ram_blobs_delta = self._counter_delta_opt(end_t, start_t, "ram_blobs")
                file_blobs_delta = self._counter_delta_opt(end_t, start_t, "file_blobs")
                file_mb_delta = self._counter_delta_opt(end_t, start_t, "file_read_mb", as_float=True)
            else:
                d_prompt = None
                d_reused = None
                d_read = None
                d_out = None
                d_dec_ms = None
                d_off = None
                d_acc = None
                ram_blobs_delta = None
                file_blobs_delta = None
                file_mb_delta = None
            if d_off is not None:
                self.data["drafts_offered"] = d_off
            if d_acc is not None:
                self.data["drafts_accepted"] = d_acc
            self.data["strata_telemetry_delta"] = {
                "epoch_status": epoch_status,
                "epoch_reset": epoch_reset,
                "prompt_tokens": d_prompt,
                "prompt_tokens_read": d_read,
                "prompt_tokens_reused": d_reused,
                "prompt_reuse_pct": (
                    round((d_reused / float(d_prompt)) * 100.0, 2)
                    if (d_prompt is not None and d_reused is not None and d_prompt > 0)
                    else None
                ),
                "output_tokens": d_out,
                "weighted_decode_tok_s": (
                    round(d_out / (d_dec_ms / 1000.0), 2)
                    if (d_out is not None and d_dec_ms is not None and d_dec_ms > 0.0)
                    else None
                ),
                "drafts_offered": d_off,
                "drafts_accepted": d_acc,
                "draft_accept_pct": (
                    round((d_acc / float(d_off)) * 100.0, 2)
                    if (d_off is not None and d_acc is not None and d_off > 0)
                    else None
                ),
            }
            eng = (norm_end.get("engine") or {}) if isinstance(norm_end, dict) else {}
            norm_res = (norm_end.get("residency_summary") or {}) if isinstance(norm_end, dict) else {}
            norm_req = (norm_end.get("request_summary") or {}) if isinstance(norm_end, dict) else {}
            hit_rate = self._gauge_opt(end_t, "hit_rate")
            if hit_rate is None:
                hit_rate = self._opt_num(norm_req, "latest_hit_rate", "hit_rate")
            if hit_rate is None:
                hit_rate = self._opt_num(norm_res, "hit_rate")
            pcie_share = self._gauge_opt(end_t, "pcie_share")
            if pcie_share is None:
                pcie_share = self._opt_num(norm_res, "pcie_share")
            self.data["strata_expert_tier"] = {
                "expert_slots": eng.get("expert_slots"),
                "experts_total": eng.get("experts_total"),
                "expert_cache_mib": eng.get("expert_cache_mib"),
                "drafting": eng.get("drafting"),
                "kv_quant": eng.get("kv_type"),
                "ram_blobs_delta": ram_blobs_delta,
                "file_blobs_delta": file_blobs_delta,
                "file_mb_delta": file_mb_delta,
                "hit_rate": round(hit_rate, 4) if hit_rate is not None else None,
                "pcie_share": round(pcie_share, 4) if pcie_share is not None else None,
            }
            if d_prompt is not None and d_prompt > 0 and d_read is not None and d_reused is not None:
                self.data["prompt_tokens_read"] = d_read
                self.data["prompt_tokens_reused"] = d_reused
        cc = strata_metrics_snapshot.get("conversation_cache")
        if isinstance(cc, dict):
            self.data["strata_conversation_cache"] = {
                "enabled": cc.get("enabled"),
                "budget_mib": cc.get("budget_mib") if "budget_mib" in cc else cc.get("budget"),
                "slots": cc.get("slots"),
                "parks": cc.get("parks"),
                "restores": cc.get("restores"),
                "evictions": cc.get("evictions"),
                "reused_tokens": cc.get("reused_tokens"),
            }
        norm_hw = (norm_end.get("hardware") or {}) if isinstance(norm_end, dict) else {}
        if norm_hw:
            self.data["system_hardware_snapshot"] = {
                "source": "strata_metrics_hardware",
                "gpus": list(norm_hw.get("gpus") or []) if isinstance(norm_hw.get("gpus"), list) else [],
                "gpu_name": norm_hw.get("gpu_name"),
                "cpu_name": norm_hw.get("cpu_name"),
                "cpu_pct": self._opt_num(norm_hw, "cpu_pct"),
                "gpu_mem_used_bytes": self._opt_int(norm_hw, "gpu_mem_used_bytes"),
                "gpu_mem_total_bytes": self._opt_int(norm_hw, "gpu_mem_total_bytes"),
                "gpu_util_pct": self._opt_num(norm_hw, "gpu_util_pct"),
                "gpu_temp_c": self._opt_num(norm_hw, "gpu_temp_c"),
                "gpu_power_w": self._opt_num(norm_hw, "gpu_power_w"),
                "gpu_pcie_gen": self._opt_int(norm_hw, "gpu_pcie_gen"),
                "gpu_pcie_gen_max": self._opt_int(norm_hw, "gpu_pcie_gen_max"),
                "ram_used_bytes": self._opt_int(norm_hw, "ram_used_bytes"),
                "ram_total_bytes": self._opt_int(norm_hw, "ram_total_bytes"),
                "disk_read_mb": self._opt_num(norm_hw, "disk_read_mb", "file_read_mb"),
                "disk_write_mb": self._opt_num(norm_hw, "disk_write_mb"),
            }
        self.save()
    def build_inference_engine_summary(self) -> Dict[str, Any]:
        """Compact resource, runtime observation, and bottleneck summary (HR-03 & HR-04)."""
        caps = self.data.get("runtime_capabilities") if isinstance(self.data.get("runtime_capabilities"), dict) else {}
        norm = self.data.get("normalized_metrics_end") if isinstance(self.data.get("normalized_metrics_end"), dict) else {}
        delta = self.data.get("strata_telemetry_delta") if isinstance(self.data.get("strata_telemetry_delta"), dict) else None
        expert = self.data.get("strata_expert_tier") if isinstance(self.data.get("strata_expert_tier"), dict) else None
        cc = self.data.get("strata_conversation_cache") if isinstance(self.data.get("strata_conversation_cache"), dict) else None
        hw = self.data.get("system_hardware_snapshot") if isinstance(self.data.get("system_hardware_snapshot"), dict) else None
        phase_tels = self.data.get("phase_engine_telemetry") if isinstance(self.data.get("phase_engine_telemetry"), list) else []
        unavail_phases = sum(
            1 for item in phase_tels if isinstance(item, dict) and item.get("telemetry_status") == "unavailable"
        )
        eng_norm = norm.get("engine") if isinstance(norm.get("engine"), dict) else {}
        live_norm = norm.get("live") if isinstance(norm.get("live"), dict) else {}
        res_norm = norm.get("residency_summary") if isinstance(norm.get("residency_summary"), dict) else {}
        tl_norm = norm.get("timeline_summary") if isinstance(norm.get("timeline_summary"), dict) else {}
        raw_prom = norm.get("prometheus_metrics") if isinstance(norm.get("prometheus_metrics"), dict) else {}
        prom_preview = {
            str(key): value
            for key, value in list(raw_prom.items())[:24]
            if isinstance(key, str)
        }
        epoch_status = delta.get("epoch_status") if isinstance(delta, dict) else None
        has_core_deltas = bool(
            isinstance(delta, dict)
            and (epoch_status in ("matched", None))
            and not delta.get("epoch_reset")
            and delta.get("prompt_tokens") is not None
            and delta.get("output_tokens") is not None
        )
        has_hw = bool(
            isinstance(hw, dict)
            and any(
                hw.get(k) is not None
                for k in (
                    "gpu_mem_used_bytes",
                    "gpu_util_pct",
                    "gpu_power_w",
                    "cpu_pct",
                    "ram_used_bytes",
                    "gpu_name",
                    "cpu_name",
                )
            )
        )
        has_any = bool(delta or expert or cc or hw or norm)
        if not has_any:
            availability = "unavailable"
        elif has_core_deltas and has_hw:
            availability = "complete"
        else:
            availability = "partial"
        metrics_fetch = self._sanitize_metrics_fetch_diagnostic(self.data.get("strata_metrics_fetch"))
        observations: List[str] = []
        if not has_any:
            if isinstance(metrics_fetch, dict) and metrics_fetch.get("reason"):
                reason = metrics_fetch.get("reason")
                ct = metrics_fetch.get("content_type")
                st = metrics_fetch.get("http_status")
                extra = []
                if ct:
                    extra.append(f"content_type={ct}")
                if st is not None:
                    extra.append(f"http_status={st}")
                detail = f" ({', '.join(extra)})" if extra else ""
                observations.append(
                    f"Engine `/metrics` telemetry was unavailable during this session (reason: {reason}{detail}; missing does not imply zero usage)."
                )
            else:
                observations.append("Engine `/metrics` telemetry was unavailable during this session (not zero usage).")
        else:
            if not has_hw:
                observations.append("Hardware telemetry was unavailable from `/metrics` (missing does not imply zero usage).")
            if norm.get("metrics_format") == "prometheus" and delta and epoch_status == "unknown":
                observations.append(
                    "Prometheus metrics were mapped into canonical LAPO fields, but a stable engine epoch identifier was unavailable; session-wide counter deltas remain withheld."
                )
            elif delta and (epoch_status == "reset" or delta.get("epoch_reset")):
                observations.append(
                    "Observed an engine metrics epoch reset (`since` changed or counters regressed); session counter deltas were marked unavailable."
                )
            elif delta and epoch_status == "unknown":
                observations.append(
                    "Engine metrics epoch (`since`) was missing in the start or end snapshot (epoch_status=unknown); session counter deltas could not be reliably computed."
                )
            if delta and delta.get("prompt_reuse_pct") is not None and float(delta["prompt_reuse_pct"]) >= 40.0:
                observations.append(
                    f"Observed {delta['prompt_reuse_pct']}% prompt reuse, which correlates with effective prefix/conversation cache reuse."
                )
            file_mb = expert.get("file_mb_delta") if isinstance(expert, dict) else None
            dec_tok_s = delta.get("weighted_decode_tok_s") if isinstance(delta, dict) else None
            if file_mb is not None and float(file_mb) >= 512.0 and dec_tok_s is not None and float(dec_tok_s) <= 10.0:
                observations.append(
                    f"High storage read activity ({file_mb} MB) alongside {dec_tok_s} tok/s decode may indicate possible storage/PCIe pressure."
                )
        observed_runtime = {
            "drafting": eng_norm.get("drafting") if "drafting" in eng_norm else (expert.get("drafting") if isinstance(expert, dict) else None),
            "loop": eng_norm.get("loop") if "loop" in eng_norm else eng_norm.get("loop_enabled"),
            "loop_passes": eng_norm.get("loop_passes"),
            "batch_slots_count": live_norm.get("slots_count"),
            "live_state": live_norm.get("state"),
        }
        return {
            "telemetry_source": "strata_metrics" if has_any else "unavailable",
            "availability": availability,
            "metrics_fetch": metrics_fetch,
            "epoch_status": epoch_status,
            "engine_family": eng_norm.get("engine_family") or caps.get("engine_family") or "unknown",
            "engine_version": self.data.get("engine_version") or eng_norm.get("engine_version"),
            "model_id": caps.get("model_id") or self.data.get("active_model"),
            "observed_runtime": observed_runtime,
            "measured_totals": {
                "prompt_tokens": delta.get("prompt_tokens") if delta else None,
                "prompt_tokens_reused": delta.get("prompt_tokens_reused") if delta else None,
                "prompt_reuse_pct": delta.get("prompt_reuse_pct") if delta else None,
                "output_tokens": delta.get("output_tokens") if delta else None,
                "weighted_decode_tok_s": delta.get("weighted_decode_tok_s") if delta else None,
                "draft_accept_pct": delta.get("draft_accept_pct") if delta else None,
            },
            "expert_cache": {
                "experts_total": expert.get("experts_total") if expert else None,
                "hit_rate": expert.get("hit_rate") if expert else None,
                "pcie_share": expert.get("pcie_share") if expert else None,
                "file_read_mb_delta": expert.get("file_mb_delta") if expert else None,
            },
            "hardware_sample": {
                "cpu_pct": hw.get("cpu_pct") if hw else None,
                "gpu_mem_used_bytes": hw.get("gpu_mem_used_bytes") if hw else None,
                "gpu_mem_total_bytes": hw.get("gpu_mem_total_bytes") if hw else None,
                "gpu_util_pct": hw.get("gpu_util_pct") if hw else None,
                "gpu_temp_c": hw.get("gpu_temp_c") if hw else None,
                "gpu_power_w": hw.get("gpu_power_w") if hw else None,
                "gpus": hw.get("gpus") if hw else None,
                "ram_used_bytes": hw.get("ram_used_bytes") if hw else None,
                "ram_total_bytes": hw.get("ram_total_bytes") if hw else None,
            } if hw else None,
            "prometheus_metrics": {
                "sample_count": len(raw_prom),
                "preview": prom_preview,
            } if norm.get("metrics_format") == "prometheus" else None,
            "conversation_cache": cc,
            "residency_summary": res_norm or None,
            "timeline_summary": tl_norm or None,
            "phases_tracked": len(phase_tels),
            "phases_with_unavailable_telemetry": unavail_phases,
            "observations": observations,
        }
    def record_error(self, message: str) -> None:
        self.data["error_count"] += 1
        blockers = self.data.setdefault("known_blockers", [])
        if message and message not in blockers:
            blockers.append(message[:300])
        self.save()

    def record_unverified_item(self, item: str) -> None:
        items = self.data.setdefault("unverified_items", [])
        if item and item not in items:
            items.append(item)
        self.save()

    # ------------------------------------------------------------------
    # Final JSON & Markdown Report Generation
    # ------------------------------------------------------------------
    def generate_final_reports(
        self,
        plan: PhasePlan,
        locked_files: List[Dict[str, Any]],
        live_requests: List[Dict[str, Any]],
    ) -> Tuple[Path, Path, Dict[str, Any], str]:
        self.mark_finished()

        duration_s = float(self.data.get("elapsed_seconds") or 0.0)
        duration_min = round(duration_s / 60.0, 2)

        prompt_tok = int(self.data["prompt_tokens"])
        comp_tok = int(self.data["completion_tokens"])
        reason_tok = int(self.data["reasoning_tokens"])
        included = bool(self.data.get("reasoning_included_in_completion", True))
        output_non_reasoning = max(0, comp_tok - reason_tok) if included else comp_tok
        total_tok = int(self.data["total_tokens"])

        all_modified: List[str] = []
        phase_reports: List[Dict[str, Any]] = []
        for p in plan.phases:
            for f in p.created_or_modified_files:
                if f not in all_modified:
                    all_modified.append(f)
            phase_reports.append(
                {
                    "id": p.id,
                    "name": p.name,
                    "status": p.status,
                    "summary": p.summary,
                    "completed_at": p.completed_at,
                    "created_or_modified_files": list(p.created_or_modified_files),
                    "locked_outputs": list(p.locked_outputs),
                    "verification_history": list(p.verification_history),
                }
            )

        report_obj: Dict[str, Any] = {
            "project_workspace": str(self.config.workspace_dir),
            "plan_id": plan.plan_id,
            "started_at": self.data["started_at"],
            "ended_at": self.data["ended_at"],
            "duration_seconds": duration_s,
            "duration_minutes": duration_min,
            "active_model": self.data["active_model"],
            "engine_version": self.data.get("engine_version"),
            "component_versions": self.data.get("component_versions") or {},
            "api_base_url": self.data["api_base_url"],
            "context_setting": self.data["context_setting"],
            "detected_context_capacity": self.data["detected_context_capacity"],
            "tokens": {
                "input_read_tokens": prompt_tok,
                "prompt_tokens_read": int(self.data.get("prompt_tokens_read") or 0),
                "prompt_tokens_reused": int(self.data.get("prompt_tokens_reused") or 0),
                "completion_total_tokens": comp_tok,
                "reasoning_think_tokens": reason_tok,
                "output_write_tokens_excluding_reasoning": output_non_reasoning,
                "reasoning_included_in_completion": included,
                "reasoning_tokens_estimated": bool(self.data.get("reasoning_tokens_estimated", False)),
                "total_processed_tokens": total_tok,
            },
            "counters": {
                "request_count": self.data["request_count"],
                "tool_call_count": self.data["tool_call_count"],
                "inline_files_written": self.data["inline_files_written"],
                "compaction_count": self.data["compaction_count"],
                "retry_count": self.data["retry_count"],
                "error_count": self.data["error_count"],
                "thought_watchdog_triggers": int(self.data.get("thought_watchdog_triggers") or 0),
                "history_chars_compacted": int(self.data.get("history_chars_compacted") or 0),
            },
            "strata_telemetry": self.data.get("strata_telemetry_delta"),
            "expert_tier_activity": self.data.get("strata_expert_tier"),
            "conversation_cache": self.data.get("strata_conversation_cache"),
            "system_resource_usage": self.data.get("system_hardware_snapshot"),
            "runtime_capabilities": self.data.get("runtime_capabilities") or {},
            "phase_engine_telemetry": list(self.data.get("phase_engine_telemetry") or []),
            "inference_engine_summary": self.build_inference_engine_summary(),
            "phases": phase_reports,
            "files_created_or_modified": sorted(all_modified),
            "locked_files": locked_files,
            "live_requests": live_requests,
            "known_blockers": list(self.data.get("known_blockers", [])),
            "unverified_items": list(self.data.get("unverified_items", [])),
        }

        reason_label = " (estimated)" if report_obj["tokens"]["reasoning_tokens_estimated"] else ""
        md_lines = [
            "# LAPO Final Execution Report",
            "",
            "## Summary",
            f"- **Workspace:** `{report_obj['project_workspace']}`",
            f"- **Model:** `{report_obj['active_model']}`",
            f"- **Started:** `{report_obj['started_at']}`",
            f"- **Ended:** `{report_obj['ended_at']}`",
            f"- **Duration:** {duration_min} min ({duration_s} s)",
            f"- **Context Config:** `{report_obj['context_setting']}` (Detected: `{report_obj['detected_context_capacity']}`)",
            "",
            "## Token Consumption (No Double-Counting)",
            f"- **Read (Input/Prompt Total):** {prompt_tok:,} ({format_token_count(prompt_tok)}) — "
            f"Newly Read: {int(self.data.get('prompt_tokens_read') or 0):,} | "
            f"Cache Reused: {int(self.data.get('prompt_tokens_reused') or 0):,}",
            f"- **Think (Reasoning{reason_label}):** {reason_tok:,} ({format_token_count(reason_tok)})",
            f"- **Write (Output excl. Reasoning):** {output_non_reasoning:,} ({format_token_count(output_non_reasoning)})",
            f"- **Completion Total:** {comp_tok:,} ({format_token_count(comp_tok)})",
            f"- **Grand Total Processed:** {total_tok:,} ({format_token_count(total_tok)})",
            "",
            "## Execution Counters",
            f"- **Model Requests:** {self.data['request_count']}",
            f"- **Tool Calls:** {self.data['tool_call_count']}",
            f"- **Inline `<file>` Writes:** {self.data['inline_files_written']}",
            f"- **Context Compactions:** {self.data['compaction_count']}",
            f"- **Retries / Errors:** {self.data['retry_count']} / {self.data['error_count']}",
            f"- **Thought Watchdog Triggers:** {int(self.data.get('thought_watchdog_triggers') or 0)}",
            f"- **History Chars Compacted (Append-Only Hygiene):** {int(self.data.get('history_chars_compacted') or 0):,}",
            "",
            "## Inference Engine & Resource Summary",
            f"- **Telemetry Availability:** `{report_obj['inference_engine_summary']['availability']}` (source: `{report_obj['inference_engine_summary']['telemetry_source']}`)",
            f"- **Engine Family / Version:** `{report_obj['inference_engine_summary']['engine_family']}` / `{report_obj['inference_engine_summary']['engine_version'] or 'unknown'}`",
            f"- **Measured Weighted Decode:** `{report_obj['inference_engine_summary']['measured_totals']['weighted_decode_tok_s'] if report_obj['inference_engine_summary']['measured_totals']['weighted_decode_tok_s'] is not None else 'unavailable'}` tok/s | "
            f"**Prompt Reuse:** `{report_obj['inference_engine_summary']['measured_totals']['prompt_reuse_pct'] if report_obj['inference_engine_summary']['measured_totals']['prompt_reuse_pct'] is not None else 'unavailable'}`% | "
            f"**Draft Accept:** `{report_obj['inference_engine_summary']['measured_totals']['draft_accept_pct'] if report_obj['inference_engine_summary']['measured_totals']['draft_accept_pct'] is not None else 'unavailable'}`%",
            f"- **Expert Cache Hit Rate / PCIe Share:** `{report_obj['inference_engine_summary']['expert_cache']['hit_rate'] if report_obj['inference_engine_summary']['expert_cache']['hit_rate'] is not None else 'unavailable'}` / `{report_obj['inference_engine_summary']['expert_cache']['pcie_share'] if report_obj['inference_engine_summary']['expert_cache']['pcie_share'] is not None else 'unavailable'}`",
            f"- **Phases with Unavailable Telemetry:** {report_obj['inference_engine_summary']['phases_with_unavailable_telemetry']}/{report_obj['inference_engine_summary']['phases_tracked']}",
            *([f"- **Observation:** {obs}" for obs in report_obj['inference_engine_summary']['observations']]),
            *([
                f"- **Prometheus metric:** {name} = {value}"
                for name, value in list(
                    (report_obj["inference_engine_summary"].get("prometheus_metrics") or {}).get("preview", {}).items()
                )[:12]
            ]),
            "",
            "## Phase-by-Phase Results",
        ]

        for pr in phase_reports:
            md_lines.append(f"### Phase {pr['id']}: {pr['name']} — `{pr['status']}`")
            if pr["summary"]:
                md_lines.append(f"- **Summary:** {pr['summary']}")
            md_lines.append(f"- **Files Modified:** {', '.join(pr['created_or_modified_files']) or 'None'}")
            md_lines.append(f"- **Locked Outputs:** {', '.join(pr['locked_outputs']) or 'None'}")
            md_lines.append("")

        md_lines.extend(
            [
                "## Locked Files",
                *([f"- `{lf['path']}` (Phase {lf['owner_phase_id']}, sha256:`{lf['sha256'][:12]}`)" for lf in locked_files] or ["- None"]),
                "",
                "## Known Blockers",
                *([f"- {b}" for b in report_obj["known_blockers"]] or ["- None"]),
                "",
                "## Unverified Items",
                *([f"- {u}" for u in report_obj["unverified_items"]] or ["- None"]),
            ]
        )
        md_text = "\n".join(md_lines) + "\n"

        self.config.reports_dir.mkdir(parents=True, exist_ok=True)
        json_path = self.config.reports_dir / "final_report.json"
        md_path = self.config.reports_dir / "final_report.md"
        atomic_write_json(json_path, report_obj)
        atomic_write_text(md_path, md_text)
        return json_path, md_path, report_obj, md_text