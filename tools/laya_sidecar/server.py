"""Localhost-only CPU HTTP Sidecar server for LAPO v1.5.0 Laya Supervisor (Experiment C)."""
from __future__ import annotations
import argparse
import importlib.metadata as md
import json
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
import torch
import laya
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from questions import TASK_QUESTIONS, PS_PRE_QUESTIONS, PS_POST_QUESTIONS
from datasets import format_ps_pre_state, format_task_state, format_ps_post_state
ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_BODY_BYTES = 256 * 1024
class LayaSidecarRuntime:
    def __init__(
        self,
        *,
        device: str = "cpu",
        cpu_threads: int = 4,
        calibration_path: Optional[str] = None,
        token: Optional[str] = None,
    ) -> None:
        if device.lower() != "cpu":
            # Explicitly configurable, but CPU is default for Experiment C
            pass
        self.device = device
        self.cpu_threads = max(1, int(cpu_threads))
        self.token = (token or "").strip() or None
        self.started_monotonic = time.monotonic()
        self.calibration_path = calibration_path
        self.calibration_loaded = False
        self.calibration_error: Optional[str] = None
        self._lock = threading.Lock()
        torch.set_num_threads(self.cpu_threads)
        t0 = time.monotonic()
        self.agent = laya.Agent(vegaml=True, device=self.device)
        self.init_seconds = round(time.monotonic() - t0, 3)
        if calibration_path and (Path(calibration_path).exists() or Path(str(calibration_path) + '.json').exists()):
            try:
                self.agent.load_calibration(str(calibration_path))
                self.calibration_loaded = True
            except Exception as exc:
                self.calibration_error = str(exc)
        self.meta: Dict[str, Any] = {
            "service": "lapo-laya-sidecar",
            "laya_version": md.version("laya"),
            "vegaml_version": md.version("vegaml"),
            "torch_version": torch.__version__,
            "model_id": getattr(self.agent, "model_id", None),
            "backend": getattr(self.agent, "_backend", "vega"),
            "device": self.device,
            "cpu_threads": self.cpu_threads,
            "init_seconds": self.init_seconds,
            "calibration_loaded": self.calibration_loaded,
            "calibration_path": str(calibration_path) if calibration_path else None,
            "calibration_error": self.calibration_error,
            "fitted_routes": {
                "task": self.agent.fitted_routes(TASK_QUESTIONS),
                "powershell_pre": self.agent.fitted_routes(PS_PRE_QUESTIONS),
                "powershell_post": self.agent.fitted_routes(PS_POST_QUESTIONS),
            },
        }
    def health(self) -> Dict[str, Any]:
        return {
            "status": "ok",
            "uptime_seconds": round(time.monotonic() - self.started_monotonic, 2),
            **self.meta,
        }
    def _predict_locked(self, state: str, questions: Dict[str, Any]) -> Dict[str, Any]:
        t0 = time.monotonic()
        with self._lock:
            raw = self.agent.predict(state, questions)
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        answers = raw.get("answers") if isinstance(raw, dict) and isinstance(raw.get("answers"), dict) else raw
        return {
            "answers": answers,
            "latency_ms": latency_ms,
            "model_id": self.meta["model_id"],
            "calibration_loaded": self.calibration_loaded,
        }
    def supervise_task(self, body: Dict[str, Any]) -> Dict[str, Any]:
        state = body.get("state")
        if not state:
            state = format_task_state(
                str(body.get("phase_title") or "Phase"),
                str(body.get("description") or ""),
                str(body.get("context_note") or ""),
            )
        out = self._predict_locked(str(state), TASK_QUESTIONS)
        comp = out["answers"]["complexity"]
        return {
            "complexity": comp.get("choice"),
            "route": comp.get("route"),
            "route_reason": comp.get("route_reason"),
            "abstain": bool(comp.get("abstain")),
            "unbound": bool(comp.get("unbound")),
            "prediction_set": comp.get("prediction_set") or [],
            "confidence": comp.get("confidence"),
            "answer_confidence": comp.get("answer_confidence"),
            "probabilities": comp.get("probabilities") or {},
            "readout": comp.get("readout"),
            "latency_ms": out["latency_ms"],
            "model_id": out["model_id"],
            "calibration_loaded": out["calibration_loaded"],
        }
    def supervise_powershell_pre(self, body: Dict[str, Any]) -> Dict[str, Any]:
        state = body.get("state")
        if not state:
            state = format_ps_pre_state(
                command=str(body.get("command") or ""),
                cwd=str(body.get("cwd") or ""),
                phase=str(body.get("phase") or ""),
                objective=str(body.get("objective") or ""),
            )
        out = self._predict_locked(str(state), PS_PRE_QUESTIONS)
        rk = out["answers"]["risk_category"]
        dc = out["answers"]["decision"]
        # Overall route is 'auto' only if BOTH heads route 'auto' and neither abstains/is unbound
        both_auto = (
            rk.get("route") == "auto"
            and dc.get("route") == "auto"
            and not bool(rk.get("abstain"))
            and not bool(dc.get("abstain"))
            and not bool(rk.get("unbound"))
            and not bool(dc.get("unbound"))
        )
        return {
            "risk_category": rk.get("choice"),
            "decision": dc.get("choice"),
            "route": "auto" if both_auto else "review",
            "risk_route": rk.get("route"),
            "decision_route": dc.get("route"),
            "route_reason": f"risk={rk.get('route_reason')}; decision={dc.get('route_reason')}",
            "abstain": bool(rk.get("abstain")) or bool(dc.get("abstain")),
            "unbound": bool(rk.get("unbound")) or bool(dc.get("unbound")),
            "risk_prediction_set": rk.get("prediction_set") or [],
            "decision_prediction_set": dc.get("prediction_set") or [],
            "risk_probabilities": rk.get("probabilities") or {},
            "decision_probabilities": dc.get("probabilities") or {},
            "readout": rk.get("readout"),
            "latency_ms": out["latency_ms"],
            "model_id": out["model_id"],
            "calibration_loaded": out["calibration_loaded"],
        }
    def supervise_powershell_post(self, body: Dict[str, Any]) -> Dict[str, Any]:
        state = body.get("state")
        if not state:
            state = format_ps_post_state(
                command=str(body.get("command") or ""),
                exit_code=int(body.get("exit_code", 0)),
                stdout=str(body.get("stdout") or ""),
                stderr=str(body.get("stderr") or ""),
                timed_out=bool(body.get("timed_out", False)),
            )
        out = self._predict_locked(str(state), PS_POST_QUESTIONS)
        oc = out["answers"]["outcome"]
        return {
            "outcome": oc.get("choice"),
            "route": oc.get("route"),
            "route_reason": oc.get("route_reason"),
            "abstain": bool(oc.get("abstain")),
            "unbound": bool(oc.get("unbound")),
            "prediction_set": oc.get("prediction_set") or [],
            "confidence": oc.get("confidence"),
            "answer_confidence": oc.get("answer_confidence"),
            "probabilities": oc.get("probabilities") or {},
            "readout": oc.get("readout"),
            "latency_ms": out["latency_ms"],
            "model_id": out["model_id"],
            "calibration_loaded": out["calibration_loaded"],
        }
def make_handler(runtime: LayaSidecarRuntime, server_ref: ThreadingHTTPServer):
    class SidecarHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return  # Keep stdout clean
        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def _check_auth(self) -> bool:
            if not runtime.token:
                return True
            got = (self.headers.get("X-Laya-Token") or "").strip()
            if got != runtime.token:
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True
        def _read_json_body(self) -> Optional[Dict[str, Any]]:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return None
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_json(413, {"error": "payload_too_large"})
                return None
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"error": f"invalid_json: {exc}"})
                return None
            if not isinstance(data, dict):
                self._send_json(400, {"error": "body_must_be_object"})
                return None
            return data
        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, runtime.health())
                return
            self._send_json(404, {"error": "not_found"})
        def do_POST(self) -> None:
            if not self._check_auth():
                return
            if self.path == "/v1/shutdown":
                self._send_json(200, {"status": "shutting_down"})
                threading.Thread(target=server_ref.shutdown, daemon=True).start()
                return
            body = self._read_json_body()
            if body is None:
                return
            try:
                if self.path == "/v1/supervise/task":
                    self._send_json(200, runtime.supervise_task(body))
                elif self.path == "/v1/supervise/powershell/pre":
                    self._send_json(200, runtime.supervise_powershell_pre(body))
                elif self.path == "/v1/supervise/powershell/post":
                    self._send_json(200, runtime.supervise_powershell_post(body))
                else:
                    self._send_json(404, {"error": "not_found"})
            except Exception as exc:
                self._send_json(500, {"error": f"inference_error: {exc}"})
    return SidecarHandler
def main() -> None:
    parser = argparse.ArgumentParser(description="LAPO v1.5.0 Isolated Laya CPU Sidecar")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=47910)
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument(
        "--calibration",
        default=str(SCRIPT_DIR / "artifacts" / "cal_combined.json"),
    )
    parser.add_argument("--token", default=os.environ.get("LAYA_SIDECAR_TOKEN", ""))
    args = parser.parse_args()
    if args.host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback bind host {args.host!r}; localhost-only is enforced.")
    runtime = LayaSidecarRuntime(
        device=args.device,
        cpu_threads=args.threads,
        calibration_path=args.calibration if args.calibration else None,
        token=args.token,
    )
    httpd = ThreadingHTTPServer((args.host, args.port), lambda *a, **k: None)
    httpd.RequestHandlerClass = make_handler(runtime, httpd)
    def _handle_sig(_signum: int, _frame: Any) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()
    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)
    print(
        f"[laya-sidecar] READY http://{args.host}:{args.port} "
        f"(model={runtime.meta['model_id']}, device={args.device}, threads={args.threads}, "
        f"calibrated={runtime.calibration_loaded})",
        flush=True,
    )
    try:
        httpd.serve_forever(poll_interval=0.25)
    finally:
        httpd.server_close()
        print("[laya-sidecar] STOPPED", flush=True)
if __name__ == "__main__":
    main()
