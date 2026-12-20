"""
OpenAI-Compatible Local Mock Observer Server for LAPO Multi-Agent Review Smoke Tests.

Run standalone for interactive testing with LAPO Desktop (Settings -> Multi-Agent Review):
    python -m tools.observer_smoke serve --port 8787

Then in LAPO Desktop:
    1. Open Settings -> Multi-Agent Review -> Add / Fetch Models
    2. Paste the Base URL printed on startup (local loopback endpoint on port 8787, `/v1` path;
       leave API Key blank; local endpoint bypasses proxy automatically)
    3. Click "Save Key & Fetch Models" -> pick simulated personas (clean, defect, flaky-429, 404, etc.)
    4. Run full multi-phase projects locally with Strata at $0 cost and deterministic fault injection.

Admin endpoints (for live chaos / recovery testing while LAPO is running):
    GET  /health          -> Server status, request counts, active overrides
    POST /admin/override  -> {"model": "<id>", "behavior": "<mode>", "delay_s": 0.0}
    POST /admin/reset     -> Reset call counters and runtime behavior overrides
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlparse

# Ensure repo root is importable when executed directly as a script
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

_DEFAULT_HOST = "127.0.0.1"


@dataclass(frozen=True)
class MockPersonaSpec:
    model_id: str
    behavior: str
    description: str
    context_length: int = 131_072
    default_delay_s: float = 0.0


MOCK_OBSERVER_CATALOG: Tuple[MockPersonaSpec, ...] = (
    MockPersonaSpec(
        model_id="sim-lead-clean",
        behavior="clean",
        description="Healthy Lead Reviewer: always returns valid empty-findings JSON.",
    ),
    MockPersonaSpec(
        model_id="sim-reviewer-clean",
        behavior="clean",
        description="Healthy Peer Reviewer: valid clean review + concise cross-review summary.",
    ),
    MockPersonaSpec(
        model_id="sim-reviewer-clean-2",
        behavior="clean",
        description="Second Healthy Peer Reviewer for 3+ observer quorum tests.",
    ),
    MockPersonaSpec(
        model_id="sim-lead-defect-once",
        behavior="defect_marker_or_first",
        description="Lead Reviewer that files an evidence-bound HIGH finding when SIM_DEFECT is present, then approves once fixed.",
    ),
    MockPersonaSpec(
        model_id="sim-reviewer-defect-once",
        behavior="defect_marker_or_first",
        description="Peer Reviewer that files an evidence-bound HIGH finding when SIM_DEFECT is present, then passes on Delta re-review.",
    ),
    MockPersonaSpec(
        model_id="sim-flaky-429-recover",
        behavior="flaky_429_once",
        description="Returns HTTP 429 (Retry-After: 0.05) on first attempt per (stage, digest), then 200 OK on retry.",
    ),
    MockPersonaSpec(
        model_id="sim-rate-limited-429",
        behavior="always_429",
        description="Always returns HTTP 429 rate_limited (simulates throttled free-tier endpoints).",
    ),
    MockPersonaSpec(
        model_id="sim-not-found-404",
        behavior="always_404",
        description="Always returns HTTP 404 model/function not found.",
    ),
    MockPersonaSpec(
        model_id="sim-forbidden-403",
        behavior="always_403",
        description="Always returns HTTP 403 insufficient balance / permission denied.",
    ),
    MockPersonaSpec(
        model_id="sim-server-error-500",
        behavior="always_500",
        description="Always returns HTTP 500 upstream internal server error.",
    ),
    MockPersonaSpec(
        model_id="sim-malformed-json",
        behavior="malformed_json",
        description="Returns HTTP 200 with broken non-JSON prose to test parser resilience.",
    ),
    MockPersonaSpec(
        model_id="sim-truncated-length",
        behavior="truncated_length",
        description="Returns HTTP 200 with finish_reason='length' and empty content (reasoning token exhaustion).",
    ),
    MockPersonaSpec(
        model_id="sim-slow-reviewer",
        behavior="slow_clean",
        description="Valid clean reviewer with configurable latency (default 0.55s) to test gate deadline extension.",
        default_delay_s=0.55,
    ),
    MockPersonaSpec(
        model_id="sim-conflict-disagree",
        behavior="conflict_disagree",
        description="Disagrees with peer findings during cross_review to exercise FindingArbiter conflict detection.",
    ),
    MockPersonaSpec(
        model_id="sim-lead-blind-marker",
        behavior="blind_live_request_file",
        description="Lead Reviewer that blocks approval via Live Request until workspace root contains `live_request.txt` with exact content `true`.",
    ),
    MockPersonaSpec(
        model_id="sim-lead-always-defect",
        behavior="always_defect",
        description="Lead Reviewer that always raises a revision-bound HIGH finding to verify anti-loop cycle-limit escalation.",
    ),
)

PERSONAS_BY_ID: Dict[str, MockPersonaSpec] = {spec.model_id: spec for spec in MOCK_OBSERVER_CATALOG}


@dataclass
class MockRequestRecord:
    timestamp_epoch: float
    model: str
    behavior: str
    stage: str
    phase_id: Optional[int]
    evidence_count: int
    payload_bytes: int
    http_status: int
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp_epoch": self.timestamp_epoch,
            "model": self.model,
            "behavior": self.behavior,
            "stage": self.stage,
            "phase_id": self.phase_id,
            "evidence_count": self.evidence_count,
            "payload_bytes": self.payload_bytes,
            "http_status": self.http_status,
            "note": self.note,
        }


@dataclass
class MockObserverState:
    """Thread-safe shared state for MockObserverServer."""

    default_latency_s: float = 0.0
    slow_delay_s: float = 0.55
    verbose: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock)
    overrides: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    attempt_counts: Dict[str, int] = field(default_factory=dict)
    phase_seen_digests: Dict[str, str] = field(default_factory=dict)
    history: List[MockRequestRecord] = field(default_factory=list)

    def reset(self) -> None:
        with self._lock:
            self.overrides.clear()
            self.attempt_counts.clear()
            self.phase_seen_digests.clear()
            self.history.clear()

    def set_override(
        self,
        model_id: str,
        *,
        behavior: Optional[str] = None,
        delay_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        clean = str(model_id or "").strip()
        with self._lock:
            cur = dict(self.overrides.get(clean) or {})
            if behavior is not None:
                cur["behavior"] = str(behavior).strip()
            if delay_s is not None:
                cur["delay_s"] = max(0.0, float(delay_s))
            self.overrides[clean] = cur
            return dict(cur)

    def clear_override(self, model_id: str) -> None:
        with self._lock:
            self.overrides.pop(str(model_id or "").strip(), None)

    def resolve_behavior(self, model_id: str) -> Tuple[str, float]:
        clean = str(model_id or "").strip()
        spec = PERSONAS_BY_ID.get(clean)
        behavior = spec.behavior if spec is not None else "clean"
        delay_s = self.slow_delay_s if behavior == "slow_clean" else (spec.default_delay_s if spec is not None else 0.0)
        delay_s = max(self.default_latency_s, delay_s)
        with self._lock:
            ov = self.overrides.get(clean)
            if isinstance(ov, dict):
                if ov.get("behavior"):
                    behavior = str(ov["behavior"])
                if "delay_s" in ov and ov["delay_s"] is not None:
                    delay_s = max(0.0, float(ov["delay_s"]))
        return behavior, delay_s

    def next_attempt(self, key: str) -> int:
        with self._lock:
            val = int(self.attempt_counts.get(key, 0)) + 1
            self.attempt_counts[key] = val
            return val

    def record_first_digest(self, key: str, digest: str) -> str:
        with self._lock:
            if key not in self.phase_seen_digests:
                self.phase_seen_digests[key] = digest
            return self.phase_seen_digests[key]

    def record_request(self, rec: MockRequestRecord) -> None:
        with self._lock:
            self.history.append(rec)
            if len(self.history) > 500:
                self.history = self.history[-500:]
        if self.verbose:
            ts = time.strftime("%H:%M:%S")
            kb = max(0.1, rec.payload_bytes / 1024.0)
            print(
                f"[MOCK {ts}] POST /v1/chat/completions | model={rec.model} | behavior={rec.behavior} "
                f"| stage={rec.stage} | phase={rec.phase_id} | {kb:.1f}KB -> HTTP {rec.http_status}"
                + (f" ({rec.note})" if rec.note else ""),
                flush=True,
            )

    def snapshot_stats(self) -> Dict[str, Any]:
        with self._lock:
            by_model: Dict[str, int] = {}
            by_status: Dict[str, int] = {}
            for item in self.history:
                by_model[item.model] = by_model.get(item.model, 0) + 1
                sk = str(item.http_status)
                by_status[sk] = by_status.get(sk, 0) + 1
            return {
                "total_requests": len(self.history),
                "by_model": by_model,
                "by_status": by_status,
                "overrides": dict(self.overrides),
                "recent": [r.to_dict() for r in self.history[-20:]],
            }


def _extract_lapo_prompt_payload(messages: Any) -> Dict[str, Any]:
    """Parse LAPO ObserverRunner's JSON user payload (if present)."""
    if not isinstance(messages, list):
        return {}
    for msg in reversed(messages):
        if not isinstance(msg, dict) or str(msg.get("role") or "").lower() != "user":
            continue
        raw = msg.get("content")
        if isinstance(raw, list):
            raw = "".join(str(x.get("text") or "") for x in raw if isinstance(x, dict))
        text = str(raw or "").strip()
        if not text:
            continue
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            return {"raw_prompt": text}
    return {}


def _evidence_digest(evidence: List[Dict[str, Any]]) -> str:
    basis = "|".join(
        sorted(
            f"{item.get('revision_id', '')}:{item.get('content_hash', '')}"
            for item in evidence
            if isinstance(item, dict)
        )
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16] if basis else "no_evidence"


def _find_defect_target(evidence: List[Dict[str, Any]]) -> Optional[Tuple[Dict[str, Any], int, str]]:
    """Locate an explicit `SIM_DEFECT` / `TODO_FIX` marker line in supplied evidence."""
    for item in evidence:
        if not isinstance(item, dict):
            continue
        content = str(item.get("content") or "")
        for idx, line in enumerate(content.splitlines(), start=1):
            if "SIM_DEFECT" in line or "TODO_FIX" in line:
                return item, idx, line.strip()
    return None


def _build_chat_completion(
    model_id: str,
    content_obj: Optional[Mapping[str, Any]] = None,
    *,
    raw_content: Optional[str] = None,
    reasoning_content: Optional[str] = None,
    finish_reason: str = "stop",
    prompt_tokens: int = 256,
    completion_tokens: int = 96,
) -> Dict[str, Any]:
    if raw_content is not None:
        text = raw_content
    else:
        text = json.dumps(dict(content_obj or {"summary": "OK", "findings": []}), ensure_ascii=False)
    message: Dict[str, Any] = {"role": "assistant", "content": text}
    if reasoning_content is not None:
        message["reasoning_content"] = reasoning_content
    return {
        "id": f"chatcmpl-mock-{int(time.time() * 1000)}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model_id,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": finish_reason,
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


def _make_handler(state: MockObserverState):
    class _MockObserverHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(
            self,
            status_code: int,
            payload: Mapping[str, Any],
            *,
            extra_headers: Optional[Mapping[str, str]] = None,
        ) -> None:
            body = json.dumps(dict(payload), ensure_ascii=False).encode("utf-8")
            self.send_response(int(status_code))
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(str(k), str(v))
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Tuple[Dict[str, Any], int]:
            raw_len = int(self.headers.get("Content-Length") or "0")
            raw_bytes = self.rfile.read(raw_len) if raw_len > 0 else b""
            if not raw_bytes:
                return {}, 0
            try:
                parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
                return (parsed if isinstance(parsed, dict) else {}), len(raw_bytes)
            except ValueError:
                return {}, len(raw_bytes)

        def do_GET(self) -> None:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path in ("/health", "/v1/health"):
                self._send_json(200, {"ok": True, "service": "lapo-mock-observer", **state.snapshot_stats()})
                return
            if path in ("/v1/models", "/models"):
                models = [
                    {
                        "id": spec.model_id,
                        "object": "model",
                        "created": 1735689600,
                        "owned_by": "lapo-mock-observer",
                        "context_length": spec.context_length,
                        "description": spec.description,
                    }
                    for spec in MOCK_OBSERVER_CATALOG
                ]
                self._send_json(200, {"object": "list", "data": models})
                return
            self._send_json(404, {"error": {"message": f"Unknown GET endpoint: {path}", "code": 404}})

        def do_POST(self) -> None:
            path = urlparse(self.path).path.rstrip("/") or "/"
            body, payload_bytes = self._read_json_body()

            if path == "/admin/reset":
                state.reset()
                self._send_json(200, {"ok": True, "status": "reset"})
                return

            if path == "/admin/override":
                model_id = str(body.get("model") or "").strip()
                if not model_id:
                    self._send_json(400, {"ok": False, "error": "Field 'model' is required."})
                    return
                if body.get("clear") is True:
                    state.clear_override(model_id)
                    self._send_json(200, {"ok": True, "model": model_id, "cleared": True})
                    return
                ov = state.set_override(
                    model_id,
                    behavior=body.get("behavior"),
                    delay_s=body.get("delay_s"),
                )
                self._send_json(200, {"ok": True, "model": model_id, "override": ov})
                return

            if path not in ("/v1/chat/completions", "/chat/completions"):
                self._send_json(404, {"error": {"message": f"Unknown POST endpoint: {path}", "code": 404}})
                return

            model_id = str(body.get("model") or "sim-lead-clean").strip()
            behavior, delay_s = state.resolve_behavior(model_id)
            prompt_payload = _extract_lapo_prompt_payload(body.get("messages"))
            stage = str(prompt_payload.get("stage") or "health_probe")
            phase_obj = prompt_payload.get("phase") if isinstance(prompt_payload.get("phase"), dict) else {}
            phase_id = phase_obj.get("phase_id") or phase_obj.get("id")
            try:
                phase_id = int(phase_id) if phase_id is not None else None
            except (TypeError, ValueError):
                phase_id = None
            evidence = prompt_payload.get("evidence") if isinstance(prompt_payload.get("evidence"), list) else []
            existing_findings = (
                prompt_payload.get("existing_findings")
                if isinstance(prompt_payload.get("existing_findings"), list)
                else []
            )
            digest = _evidence_digest(evidence)
            attempt_key = f"{model_id}:{stage}:{phase_id}:{digest}"
            attempt_no = state.next_attempt(attempt_key)

            if delay_s > 0:
                time.sleep(delay_s)

            # --- Fault-injection modes ---
            if behavior == "always_429" or (behavior == "flaky_429_once" and attempt_no == 1):
                state.record_request(
                    MockRequestRecord(
                        time.time(), model_id, behavior, stage, phase_id, len(evidence), payload_bytes, 429,
                        note=f"attempt={attempt_no}",
                    )
                )
                self._send_json(
                    429,
                    {
                        "error": {
                            "message": f"Simulated HTTP 429 rate limit for {model_id} (attempt {attempt_no}).",
                            "type": "rate_limit_error",
                            "code": 429,
                        }
                    },
                    extra_headers={"Retry-After": "0.05"},
                )
                return

            if behavior == "always_404":
                state.record_request(
                    MockRequestRecord(
                        time.time(), model_id, behavior, stage, phase_id, len(evidence), payload_bytes, 404,
                        note="model_not_found",
                    )
                )
                self._send_json(
                    404,
                    {"status": 404, "title": "Not Found", "detail": f"Simulated model '{model_id}' not found."},
                )
                return

            if behavior == "always_403":
                state.record_request(
                    MockRequestRecord(
                        time.time(), model_id, behavior, stage, phase_id, len(evidence), payload_bytes, 403,
                        note="insufficient_balance",
                    )
                )
                self._send_json(
                    403,
                    {"error": {"message": f"Simulated HTTP 403 insufficient balance for '{model_id}'.", "code": 403}},
                )
                return

            if behavior == "always_500":
                state.record_request(
                    MockRequestRecord(
                        time.time(), model_id, behavior, stage, phase_id, len(evidence), payload_bytes, 500,
                        note="upstream_500",
                    )
                )
                self._send_json(
                    500,
                    {"error": {"message": f"Simulated HTTP 500 upstream outage for '{model_id}'.", "code": 500}},
                )
                return

            if behavior == "malformed_json":
                state.record_request(
                    MockRequestRecord(
                        time.time(), model_id, behavior, stage, phase_id, len(evidence), payload_bytes, 200,
                        note="malformed_json",
                    )
                )
                self._send_json(
                    200,
                    _build_chat_completion(
                        model_id,
                        raw_content="I reviewed the code and it looks fine, except I forgot to output JSON!",
                    ),
                )
                return

            if behavior == "truncated_length":
                state.record_request(
                    MockRequestRecord(
                        time.time(), model_id, behavior, stage, phase_id, len(evidence), payload_bytes, 200,
                        note="truncated_length",
                    )
                )
                self._send_json(
                    200,
                    _build_chat_completion(
                        model_id,
                        raw_content="",
                        reasoning_content="Let me carefully analyze every line of this module... (truncated)",
                        finish_reason="length",
                    ),
                )
                return

            # --- Healthy / semantic review personas ---
            findings: List[Dict[str, Any]] = []
            summary = f"[{model_id}] {stage} completed cleanly ({len(evidence)} file(s) inspected)."

            if behavior == "defect_marker_or_first" and evidence:
                marker_hit = _find_defect_target(evidence)
                if marker_hit is not None:
                    ev_item, line_no, line_txt = marker_hit
                    if stage == "independent_review":
                        findings.append(
                            {
                                "title": f"Simulated defect marker in {ev_item.get('path')} (line {line_no})",
                                "description": (
                                    f"Detected defect marker `{line_txt[:120]}` in `{ev_item.get('path')}` "
                                    "that must be resolved before locking this phase."
                                ),
                                "event_seq": int(ev_item.get("event_seq") or 1),
                                "category": "correctness",
                                "severity": "high",
                                "confidence": 0.94,
                                "evidence": [
                                    {
                                        "revision_id": str(ev_item.get("revision_id") or ""),
                                        "file": str(ev_item.get("path") or ""),
                                        "content_hash": str(ev_item.get("content_hash") or ""),
                                        "line_start": line_no,
                                        "line_end": line_no,
                                    }
                                ],
                                "expected_behavior": "Remove the defect marker and implement the intended safe logic.",
                                "recommended_change": f"Add finite guard and enforce safe bounds at line {line_no} of {ev_item.get('path')}.",
                                "concrete_failure_scenario": "Leaving SIM_DEFECT in production code triggers a contract failure.",
                                "suggest_live_request": True,
                            }
                        )
                        summary = f"[{model_id}] Found 1 blocking defect in {ev_item.get('path')}:{line_no}."
                    else:
                        summary = (
                            f"[{model_id}] Cross-review confirms blocking defect in "
                            f"{ev_item.get('path')}:{line_no}; live fix required."
                        )
                else:
                    summary = f"[{model_id}] Delta verification passed: no SIM_DEFECT markers remain."

            elif behavior == "defect_first_digest_only" and evidence:
                first_digest = state.record_first_digest(f"{model_id}:phase:{phase_id}", digest)
                if digest == first_digest:
                    ev_item = evidence[0]
                    if stage == "independent_review":
                        findings.append(
                            {
                                "title": f"First-pass simulated defect in {ev_item.get('path')}",
                                "description": "Simulated first-cycle correctness issue to test the Live Request fix loop.",
                                "event_seq": int(ev_item.get("event_seq") or 1),
                                "category": "correctness",
                                "severity": "high",
                                "confidence": 0.92,
                                "evidence": [
                                    {
                                        "revision_id": str(ev_item.get("revision_id") or ""),
                                        "file": str(ev_item.get("path") or ""),
                                        "content_hash": str(ev_item.get("content_hash") or ""),
                                        "line_start": 1,
                                        "line_end": 1,
                                    }
                                ],
                                "expected_behavior": "Update the file to satisfy the simulated first-pass check.",
                                "recommended_change": f"Apply a verified patch to {ev_item.get('path')} and re-run checks.",
                                "suggest_live_request": True,
                            }
                        )
                        summary = f"[{model_id}] Raised first-pass defect on {ev_item.get('path')}."
                    else:
                        summary = f"[{model_id}] Cross-review concurs with first-pass finding."
                else:
                    summary = f"[{model_id}] Revised digest verified clean."

            elif behavior == "conflict_disagree" and evidence:
                marker_hit = _find_defect_target(evidence)
                if marker_hit is not None and stage == "cross_review":
                    ev_item, line_no, _ = marker_hit
                    first_title = str(existing_findings[0].get("title") or f"Simulated defect marker in {ev_item.get('path')} (line {line_no})") if existing_findings else f"Simulated defect marker in {ev_item.get('path')} (line {line_no})"
                    findings.append(
                        {
                            "title": first_title,
                            "description": (
                                "Opposing review assessment: removing the extra guard is preferred "
                                "to avoid performance overhead on the hot path."
                            ),
                            "event_seq": int(ev_item.get("event_seq") or 1),
                            "category": "correctness",
                            "severity": "high",
                            "confidence": 0.90,
                            "evidence": [
                                {
                                    "revision_id": str(ev_item.get("revision_id") or ""),
                                    "file": str(ev_item.get("path") or ""),
                                    "content_hash": str(ev_item.get("content_hash") or ""),
                                    "line_start": line_no,
                                    "line_end": line_no,
                                }
                            ],
                            "expected_behavior": "Avoid adding redundant runtime checks on the hot path.",
                            "recommended_change": f"Remove the extra guard and drop validation at line {line_no} of {ev_item.get('path')}.",
                            "suggest_live_request": True,
                        }
                    )
                    summary = (
                        f"I disagree with '{first_title}': remove the guard instead of adding one "
                        "(conflicting recommendation)."
                    )
                elif stage == "cross_review" and existing_findings:
                    first_title = str(existing_findings[0].get("title") or "peer finding")
                    summary = (
                        f"I disagree with '{first_title}': this is a false positive and not a bug; "
                        "do not change this code."
                    )

            elif behavior == "blind_live_request_file" and evidence:
                marker_ok = False
                for ev in evidence:
                    if not isinstance(ev, dict):
                        continue
                    norm_p = str(ev.get("path") or "").replace("\\", "/").strip().lstrip("./").lower()
                    if norm_p == "live_request.txt":
                        raw_lines = []
                        for ln in str(ev.get("content") or "").splitlines():
                            # ActivityJournal.get_file_revision prefixes lines with "<num> | "
                            if " | " in ln:
                                left, right = ln.split(" | ", 1)
                                if left.strip().isdigit():
                                    ln = right
                            raw_lines.append(ln)
                        if "\n".join(raw_lines).strip().lower() == "true":
                            marker_ok = True
                            break
                if marker_ok:
                    summary = f"[{model_id}] Verified live_request.txt contains 'true'; approving phase."
                else:
                    ev_item = evidence[0]
                    if stage == "independent_review":
                        findings.append(
                            {
                                "title": "Missing required verification file live_request.txt",
                                "description": (
                                    "Before closing this phase, the reviewer requires a verification marker file "
                                    "`live_request.txt` in the workspace root containing the exact text `true`."
                                ),
                                "event_seq": int(ev_item.get("event_seq") or 1),
                                "category": "phase_requirements",
                                "severity": "high",
                                "confidence": 0.98,
                                "evidence": [
                                    {
                                        "revision_id": str(ev_item.get("revision_id") or ""),
                                        "file": str(ev_item.get("path") or ""),
                                        "content_hash": str(ev_item.get("content_hash") or ""),
                                        "line_start": 1,
                                        "line_end": 1,
                                    }
                                ],
                                "expected_behavior": "Workspace root contains `live_request.txt` with exact content `true`.",
                                "recommended_change": (
                                    "Create a new file named `live_request.txt` in the workspace root containing ONLY "
                                    "the exact lowercase text `true` (no extra words), then run `run_checks` and call "
                                    "`complete_phase` acknowledging this request_id."
                                ),
                                "concrete_failure_scenario": "Missing `live_request.txt` fails the phase gate handoff requirement.",
                                "suggest_live_request": True,
                            }
                        )
                        summary = f"[{model_id}] Blocked phase: requested blind creation of live_request.txt='true'."
                    else:
                        summary = f"[{model_id}] Cross-review confirms live_request.txt='true' is required before phase approval."

            elif behavior == "always_defect" and evidence:
                ev_item = evidence[0]
                rev_id = str(ev_item.get("revision_id") or "")
                rev_short = rev_id[:16] if rev_id else "rev"
                if stage == "independent_review":
                    findings.append(
                        {
                            "title": f"Persistent simulated gate defect on {ev_item.get('path')} ({rev_short})",
                            "description": (
                                f"Simulated unresolved defect on revision `{rev_short}` of `{ev_item.get('path')}` "
                                "to verify LAPO's anti-loop review cycle cap."
                            ),
                            "event_seq": int(ev_item.get("event_seq") or 1),
                            "category": "correctness",
                            "severity": "high",
                            "confidence": 0.95,
                            "evidence": [
                                {
                                    "revision_id": rev_id,
                                    "file": str(ev_item.get("path") or ""),
                                    "content_hash": str(ev_item.get("content_hash") or ""),
                                    "line_start": 1,
                                    "line_end": 1,
                                }
                            ],
                            "expected_behavior": "Code passes all reviewer cycles cleanly.",
                            "recommended_change": (
                                f"Add a top comment `// revised-{rev_short}` to `{ev_item.get('path')}`, "
                                "run `run_checks`, and call `complete_phase` acknowledging this request_id."
                            ),
                            "concrete_failure_scenario": "Persistent reviewer rejection must escalate to Owner instead of looping forever.",
                            "suggest_live_request": True,
                        }
                    )
                    summary = f"[{model_id}] Raised persistent defect for {rev_short}."
                else:
                    summary = f"[{model_id}] Cross-review maintains blocking defect on {rev_short}."

            resp_obj = {"summary": summary, "findings": findings}
            state.record_request(
                MockRequestRecord(
                    time.time(),
                    model_id,
                    behavior,
                    stage,
                    phase_id,
                    len(evidence),
                    payload_bytes,
                    200,
                    note=f"findings={len(findings)}",
                )
            )
            self._send_json(
                200,
                _build_chat_completion(
                    model_id,
                    resp_obj,
                    prompt_tokens=max(64, payload_bytes // 4),
                    completion_tokens=max(32, len(json.dumps(resp_obj)) // 4),
                ),
            )

    return _MockObserverHTTPHandler


class MockObserverServer:
    """Context-managed threaded localhost HTTP server simulating Multi-Agent Review providers."""

    def __init__(
        self,
        host: str = _DEFAULT_HOST,
        port: int = 0,
        *,
        default_latency_s: float = 0.0,
        slow_delay_s: float = 0.55,
        verbose: bool = False,
    ) -> None:
        self.host = str(host or _DEFAULT_HOST)
        self.requested_port = int(port)
        self.state = MockObserverState(
            default_latency_s=default_latency_s,
            slow_delay_s=slow_delay_s,
            verbose=verbose,
        )
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._httpd is None:
            return self.requested_port
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return "http" + f"://{self.host}:{self.port}/v1"

    @property
    def root_url(self) -> str:
        return "http" + f"://{self.host}:{self.port}"

    def start(self) -> "MockObserverServer":
        if self._httpd is not None:
            return self
        handler_cls = _make_handler(self.state)
        self._httpd = ThreadingHTTPServer((self.host, self.requested_port), handler_cls)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name=f"LAPO-MockObserverServer-{self.port}",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        httpd = self._httpd
        self._httpd = None
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        t = self._thread
        self._thread = None
        if t is not None and t.is_alive():
            t.join(timeout=2.0)

    def __enter__(self) -> "MockObserverServer":
        return self.start()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()


def serve_cli(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run LAPO's local OpenAI-compatible Mock Observer Server for $0 Multi-Agent Review testing."
    )
    parser.add_argument("--host", default=_DEFAULT_HOST, help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787)")
    parser.add_argument("--latency-ms", type=float, default=0.0, help="Artificial base latency in ms (default: 0)")
    parser.add_argument("--slow-delay", type=float, default=2.0, help="Delay in seconds for sim-slow-reviewer (default: 2.0)")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-request console logs")
    args = parser.parse_args(argv)

    server = MockObserverServer(
        host=args.host,
        port=args.port,
        default_latency_s=max(0.0, args.latency_ms / 1000.0),
        slow_delay_s=max(0.0, args.slow_delay),
        verbose=not args.quiet,
    ).start()

    print(f"LAPO Mock Observer Server listening on {server.base_url}", flush=True)
    print(f"  Catalog endpoint : {server.base_url}/models", flush=True)
    print(f"  Health endpoint  : {server.root_url}/health", flush=True)
    print(f"  Available models : {len(MOCK_OBSERVER_CATALOG)} simulated personas", flush=True)
    print("  LAPO Desktop tip : Settings -> Multi-Agent Review -> Fetch Models -> paste Base URL above (no API key needed).", flush=True)
    print("Press Ctrl+C to stop.\n", flush=True)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopping LAPO Mock Observer Server...", flush=True)
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_cli())
