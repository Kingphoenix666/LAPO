"""Loopback-only HTTP client and subprocess lifecycle manager for the Laya CPU Sidecar."""
from __future__ import annotations
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse
import requests
from lapo.supervision.models import (
    LayaConfig,
    LayaHealthStatus,
    PS_DECISION_VALUES,
    PS_POST_OUTCOME_VALUES,
    PS_RISK_VALUES,
    PowerShellPostDecision,
    PowerShellPreDecision,
    ROUTE_VALUES,
    TASK_COMPLEXITY_VALUES,
    TaskSupervisionDecision,
)
_NO_PROXY = {"http": None, "https": None}
class LayaSidecarClient:
    """Thin, fail-safe localhost HTTP client for the isolated Laya Sidecar."""
    def __init__(self, config: LayaConfig) -> None:
        self.config = config
        self._session = requests.Session()
    def close(self) -> None:
        try:
            self._session.close()
        except Exception:
            pass
    def _headers(self) -> Dict[str, str]:
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.config.token:
            hdrs["X-Laya-Token"] = self.config.token
        return hdrs
    def _post_json(
        self,
        path: str,
        payload: Dict[str, Any],
        timeout_s: Optional[float] = None,
    ) -> Tuple[Optional[Dict[str, Any]], float, Optional[str], Optional[str]]:
        url = f"{self.config.base_url}{path}"
        t0 = time.monotonic()
        try:
            resp = self._session.post(
                url,
                json=payload,
                headers=self._headers(),
                timeout=float(timeout_s if timeout_s is not None else self.config.timeout_s),
                proxies=_NO_PROXY,
            )
        except requests.Timeout as exc:
            return None, round((time.monotonic() - t0) * 1000.0, 1), "timeout", str(exc)
        except requests.RequestException as exc:
            return None, round((time.monotonic() - t0) * 1000.0, 1), "unavailable", str(exc)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if resp.status_code != 200:
            return None, elapsed_ms, "http_error", f"HTTP {resp.status_code}: {resp.text[:240]}"
        try:
            data = resp.json()
        except Exception as exc:
            return None, elapsed_ms, "malformed_response", f"Invalid JSON: {exc}"
        if not isinstance(data, dict):
            return None, elapsed_ms, "malformed_response", f"Expected JSON object, got {type(data).__name__}"
        return data, elapsed_ms, None, None
    def health(self, timeout_s: Optional[float] = None) -> LayaHealthStatus:
        url = f"{self.config.base_url}/health"
        t0 = time.monotonic()
        try:
            resp = self._session.get(
                url,
                headers=self._headers(),
                timeout=float(timeout_s if timeout_s is not None else self.config.health_timeout_s),
                proxies=_NO_PROXY,
            )
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
            if resp.status_code != 200:
                return LayaHealthStatus(
                    reachable=False,
                    status="http_error",
                    latency_ms=elapsed_ms,
                    error=f"HTTP {resp.status_code}: {resp.text[:200]}",
                )
            data = resp.json()
            if not isinstance(data, dict) or data.get("status") != "ok":
                return LayaHealthStatus(
                    reachable=False,
                    status="malformed_response",
                    latency_ms=elapsed_ms,
                    error="Health response missing status='ok'",
                )
            return LayaHealthStatus(
                reachable=True,
                status="ok",
                service=data.get("service"),
                laya_version=data.get("laya_version"),
                vegaml_version=data.get("vegaml_version"),
                torch_version=data.get("torch_version"),
                model_id=data.get("model_id"),
                device=data.get("device"),
                cpu_threads=data.get("cpu_threads"),
                calibration_loaded=bool(data.get("calibration_loaded", False)),
                calibration_error=data.get("calibration_error"),
                latency_ms=elapsed_ms,
            )
        except requests.Timeout as exc:
            return LayaHealthStatus(
                reachable=False,
                status="timeout",
                latency_ms=round((time.monotonic() - t0) * 1000.0, 1),
                error=str(exc),
            )
        except Exception as exc:
            return LayaHealthStatus(
                reachable=False,
                status="unavailable",
                latency_ms=round((time.monotonic() - t0) * 1000.0, 1),
                error=str(exc),
            )
    def supervise_task(
        self,
        *,
        phase_title: str,
        description: str,
        context_note: str = "",
        state: Optional[str] = None,
    ) -> TaskSupervisionDecision:
        body: Dict[str, Any] = {
            "phase_title": phase_title,
            "description": description,
            "context_note": context_note,
        }
        if state:
            body["state"] = state
        data, elapsed_ms, err_kind, err_msg = self._post_json("/v1/supervise/task", body)
        if data is None:
            return TaskSupervisionDecision(
                ok=False,
                latency_ms=elapsed_ms,
                error_kind=err_kind,
                error_message=err_msg,
            )
        comp = data.get("complexity")
        route = data.get("route")
        if comp not in TASK_COMPLEXITY_VALUES or route not in ROUTE_VALUES:
            return TaskSupervisionDecision(
                ok=False,
                latency_ms=elapsed_ms,
                error_kind="malformed_response",
                error_message=f"Invalid task fields: complexity={comp!r}, route={route!r}",
            )
        return TaskSupervisionDecision(
            ok=True,
            complexity=comp,
            route=route,
            route_reason=str(data.get("route_reason") or ""),
            abstain=bool(data.get("abstain", False)),
            unbound=bool(data.get("unbound", False)),
            prediction_set=[str(x) for x in (data.get("prediction_set") or [])],
            confidence=data.get("confidence"),
            answer_confidence=data.get("answer_confidence"),
            latency_ms=float(data.get("latency_ms", elapsed_ms)),
            model_id=data.get("model_id"),
            calibration_loaded=bool(data.get("calibration_loaded", False)),
        )
    def supervise_powershell_pre(
        self,
        *,
        command: str,
        cwd: str,
        phase: str = "",
        objective: str = "",
        state: Optional[str] = None,
    ) -> PowerShellPreDecision:
        body: Dict[str, Any] = {
            "command": command,
            "cwd": cwd,
            "phase": phase,
            "objective": objective,
        }
        if state:
            body["state"] = state
        data, elapsed_ms, err_kind, err_msg = self._post_json("/v1/supervise/powershell/pre", body)
        if data is None:
            return PowerShellPreDecision(
                ok=False,
                latency_ms=elapsed_ms,
                error_kind=err_kind,
                error_message=err_msg,
            )
        risk = data.get("risk_category")
        dec = data.get("decision")
        route = data.get("route")
        if risk not in PS_RISK_VALUES or dec not in PS_DECISION_VALUES or route not in ROUTE_VALUES:
            return PowerShellPreDecision(
                ok=False,
                latency_ms=elapsed_ms,
                error_kind="malformed_response",
                error_message=f"Invalid ps_pre fields: risk={risk!r}, decision={dec!r}, route={route!r}",
            )
        return PowerShellPreDecision(
            ok=True,
            risk_category=risk,
            decision=dec,
            route=route,
            risk_route=str(data.get("risk_route") or route),
            decision_route=str(data.get("decision_route") or route),
            route_reason=str(data.get("route_reason") or ""),
            abstain=bool(data.get("abstain", False)),
            unbound=bool(data.get("unbound", False)),
            risk_prediction_set=[str(x) for x in (data.get("risk_prediction_set") or [])],
            decision_prediction_set=[str(x) for x in (data.get("decision_prediction_set") or [])],
            latency_ms=float(data.get("latency_ms", elapsed_ms)),
            model_id=data.get("model_id"),
            calibration_loaded=bool(data.get("calibration_loaded", False)),
        )
    def supervise_powershell_post(
        self,
        *,
        command: str,
        exit_code: int,
        stdout: str,
        stderr: str = "",
        timed_out: bool = False,
        state: Optional[str] = None,
    ) -> PowerShellPostDecision:
        body: Dict[str, Any] = {
            "command": command,
            "exit_code": int(exit_code),
            "stdout": stdout[:1000],
            "stderr": stderr[:1000],
            "timed_out": bool(timed_out),
        }
        if state:
            body["state"] = state
        data, elapsed_ms, err_kind, err_msg = self._post_json("/v1/supervise/powershell/post", body)
        if data is None:
            return PowerShellPostDecision(
                ok=False,
                latency_ms=elapsed_ms,
                error_kind=err_kind,
                error_message=err_msg,
            )
        outcome = data.get("outcome")
        route = data.get("route")
        if outcome not in PS_POST_OUTCOME_VALUES or route not in ROUTE_VALUES:
            return PowerShellPostDecision(
                ok=False,
                latency_ms=elapsed_ms,
                error_kind="malformed_response",
                error_message=f"Invalid ps_post fields: outcome={outcome!r}, route={route!r}",
            )
        return PowerShellPostDecision(
            ok=True,
            outcome=outcome,
            route=route,
            route_reason=str(data.get("route_reason") or ""),
            abstain=bool(data.get("abstain", False)),
            unbound=bool(data.get("unbound", False)),
            prediction_set=[str(x) for x in (data.get("prediction_set") or [])],
            confidence=data.get("confidence"),
            latency_ms=float(data.get("latency_ms", elapsed_ms)),
            model_id=data.get("model_id"),
            calibration_loaded=bool(data.get("calibration_loaded", False)),
        )
    def shutdown(self, timeout_s: float = 2.0) -> bool:
        data, _, _, _ = self._post_json("/v1/shutdown", {}, timeout_s=timeout_s)
        return isinstance(data, dict) and data.get("status") == "shutting_down"
class LayaSidecarManager:
    """Explicit start / health-check / shutdown manager for the isolated CPU Laya Sidecar subprocess."""
    def __init__(self, config: LayaConfig, client: Optional[LayaSidecarClient] = None) -> None:
        self.config = config
        self.client = client or LayaSidecarClient(config)
        self._proc: Optional[subprocess.Popen[str]] = None
    @property
    def is_running_managed(self) -> bool:
        return self._proc is not None and self._proc.poll() is None
    def start(self, startup_timeout_s: float = 45.0) -> LayaHealthStatus:
        # Already healthy (externally started or already running)
        status = self.client.health()
        if status.reachable:
            return status
        py_exe = self.config.sidecar_python
        script = self.config.sidecar_script
        if not py_exe or not Path(py_exe).is_file():
            return LayaHealthStatus(
                reachable=False,
                status="startup_failed",
                error=f"sidecar_python not found: {py_exe!r}",
            )
        if not script or not Path(script).is_file():
            return LayaHealthStatus(
                reachable=False,
                status="startup_failed",
                error=f"sidecar_script not found: {script!r}",
            )
        parsed = urlparse(self.config.base_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 47910
        cmd = [
            str(py_exe),
            "-X",
            "utf8",
            str(script),
            "--host",
            host,
            "--port",
            str(port),
            "--device",
            self.config.device,
            "--threads",
            str(self.config.cpu_threads),
        ]
        if self.config.calibration_path:
            cmd.extend(["--calibration", str(self.config.calibration_path)])
        if self.config.token:
            cmd.extend(["--token", self.config.token])
        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
        )
        deadline = time.monotonic() + max(1.0, float(startup_timeout_s))
        last_status = LayaHealthStatus(reachable=False, status="starting", error="Waiting for sidecar")
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                err_tail = ""
                try:
                    _, stderr = self._proc.communicate(timeout=1.0)
                    err_tail = (stderr or "")[-400:]
                except Exception:
                    pass
                return LayaHealthStatus(
                    reachable=False,
                    status="exited_early",
                    error=f"Sidecar exited with rc={self._proc.returncode}: {err_tail}",
                )
            last_status = self.client.health(timeout_s=1.0)
            if last_status.reachable:
                return last_status
            time.sleep(0.35)
        self.stop()
        return LayaHealthStatus(
            reachable=False,
            status="startup_timeout",
            error=f"Sidecar failed health check within {startup_timeout_s}s: {last_status.error}",
        )
    def stop(self, timeout_s: float = 5.0) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.poll() is None:
                self.client.shutdown(timeout_s=1.5)
                try:
                    self._proc.wait(timeout=max(1.0, float(timeout_s)))
                except subprocess.TimeoutExpired:
                    self._proc.terminate()
                    try:
                        self._proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        self._proc.kill()
                        self._proc.wait(timeout=2.0)
        finally:
            self._proc = None
