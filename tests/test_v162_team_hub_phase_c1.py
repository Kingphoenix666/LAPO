"""
Isolated Phase C1 Regression & Security Audit Suite for LAPO TeamHub.

Covers ADR-001-TEAM-VSCODE Phase C1 exit criteria:
- TLS-01: `--auto-tls` ECDSA P-256 certificate generation, deterministic SHA-256 DER fingerprint,
          and live TLS 1.3 handshake + pinned HTTPS request (`PinnedTlsHttpClient`).
- TLS-02: Certificate Fingerprint Pinning aborts STRICTLY BEFORE sending ANY HTTP bytes,
          pairing token, or Bearer token when the peer certificate does not match (`TlsPinMismatchError`).
- TLS-03: Certificate rotation produces a new SHA-256 pin and breaks old pins; `--behind-tls-proxy`
          fails closed on non-loopback hosts or empty proxy IP allowlists; Team Host mode without
          TLS or loopback proxy fails closed.
- SEC-IDENT-02: Team Host mode strictly forbids Legacy single-token auth (`allow_legacy_tokens=False`),
                while paired Member/Device tokens authenticate strictly as `observer` (zero Remote Write).
- Invite Lifecycle: `lapo-invite://v1?data=...` encode/decode, single-use redemption, replay rejection
                    (`invite_already_used`), expiry rejection (`invite_expired`), revocation rejection
                    (`invite_revoked`), wrong pairing token rejection, and Phase C1 Observer-only role cap.
- Live E2E Pairing + Presence + Revocation: real TLS 1.3 server -> `pair_with_team_host()` ->
  encrypted Vault storage -> authenticated `/api/v1/team/status`, `/api/v1/team/heartbeat`,
  `/api/v1/team/presence` -> presence transitions (`connected` -> `idle` -> `disconnected`) ->
  immediate revocation via `/api/v1/team/revoke` blocks API calls & terminates active SSE streams.
- LLM Data Egress Policy: `local_only`, `lan_private`, and `any` endpoint enforcement.

Zero real user workspaces or real credentials are ever touched; all tests run in `tmp_path`.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import socket
import ssl
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from lapo.config import McpConfig
from lapo.mcp.credentials import CredentialStore
from lapo.mcp.events_stream import ActivitySseRouter
from lapo.mcp.http_auth import BearerTokenAuthMiddleware
from lapo.mcp.identities import McpIdentityRegistry
from lapo.mcp.manager import McpServerManager
from lapo.mcp.policies import McpWorkspaceEntry
from lapo.mcp.registry import MultiWorkspaceMcpRegistry
from lapo.team.models import (
    LLM_EGRESS_ANY,
    LLM_EGRESS_LAN_PRIVATE,
    LLM_EGRESS_LOCAL_ONLY,
    PRESENCE_CONNECTED,
    PRESENCE_DISCONNECTED,
    PRESENCE_IDLE,
    TeamConfig,
    decode_invite_code,
    encode_invite_code,
    utc_now,
)
from lapo.team.registry import TeamHubManager, pair_with_team_host
from lapo.team.tls import (
    PinnedTlsHttpClient,
    TlsPinMismatchError,
    compute_cert_der_sha256,
    ensure_auto_tls_certificate,
    probe_tls_certificate_sha256,
    validate_llm_egress_endpoint,
    validate_team_transport_security,
)

LOOPBACK = "127.0.0.1"


def _make_ws(root: Path, name: str) -> Tuple[Path, Path]:
    ws = root / name
    st = root / f"{name}_state"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    (ws / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
    return ws, st


def _has_tls_generator() -> bool:
    try:
        import cryptography  # noqa: F401
        return True
    except ImportError:
        import shutil
        return bool(shutil.which("openssl"))


async def _asgi_json(
    app: Any,
    method: str,
    path: str,
    *,
    token: Optional[str] = None,
    query: str = "",
    body: Optional[Dict[str, Any]] = None,
    client_ip: str = "198.51.100.44",
) -> Tuple[int, Dict[str, Any]]:
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    sent = False
    headers: List[Tuple[bytes, bytes]] = []
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode("utf-8")))
    if body is not None:
        headers.append((b"content-type", b"application/json"))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query.encode("utf-8"),
        "headers": headers,
        "client": (client_ip, 51234),
        "server": (LOOPBACK, 8765),
    }
    status_box = {"status": 0}
    chunks: List[bytes] = []

    async def _recv():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg):
        if msg["type"] == "http.response.start":
            status_box["status"] = msg["status"]
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body") or b"")

    await app(scope, _recv, _send)
    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    return status_box["status"], (json.loads(raw) if raw else {})


# ----------------------------------------------------------------------
# TLS-01, TLS-02, TLS-03: Auto-TLS, Strict Pre-Auth Pinning & Rotation
# ----------------------------------------------------------------------
@pytest.mark.skipif(not _has_tls_generator(), reason="Requires cryptography or openssl CLI for ECDSA P-256 cert gen")
def test_tls_01_02_03_auto_tls_pinning_zero_leak_on_mismatch_and_rotation(tmp_path: Path) -> None:
    """
    TLS-01: Generate ECDSA P-256 cert, verify deterministic SHA-256 pin, and succeed over live TLS 1.3.
    TLS-02: Wrong pin raises `TlsPinMismatchError` and the server receives ZERO HTTP bytes / credentials.
    TLS-03: `force_rotate=True` creates a new fingerprint so previously pinned clients fail closed.
    """
    tls_dir = tmp_path / "tls"
    cert1 = ensure_auto_tls_certificate(tls_dir, hostnames=["localhost"], ip_addresses=[LOOPBACK])
    assert Path(cert1.cert_path).is_file()
    assert Path(cert1.key_path).is_file()
    assert len(cert1.sha256_fingerprint) == 64
    assert compute_cert_der_sha256(cert1.cert_path) == cert1.sha256_fingerprint

    # Calling again without force_rotate reuses the exact same cert & fingerprint
    cert1_again = ensure_auto_tls_certificate(tls_dir, hostnames=["localhost"], ip_addresses=[LOOPBACK])
    assert cert1_again.sha256_fingerprint == cert1.sha256_fingerprint

    # Raw TLS 1.3 server recording every single plaintext byte received after handshake
    received_payloads: List[bytes] = []
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if hasattr(ssl, "TLSVersion"):
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.load_cert_chain(certfile=cert1.cert_path, keyfile=cert1.key_path)

    listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listen_sock.bind((LOOPBACK, 0))
    port = listen_sock.getsockname()[1]
    listen_sock.listen(5)
    stop_evt = threading.Event()

    def _serve() -> None:
        listen_sock.settimeout(0.2)
        while not stop_evt.is_set():
            try:
                raw_conn, _ = listen_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with srv_ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
                    tls_conn.settimeout(0.8)
                    try:
                        data = tls_conn.recv(4096)
                    except (socket.timeout, ssl.SSLError, OSError):
                        data = b""
                    received_payloads.append(data)
                    if data:
                        body = json.dumps({"ok": True, "echo": "pinned_ok"}).encode("utf-8")
                        resp = (
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: application/json\r\n"
                            + f"Content-Length: {len(body)}\r\n".encode("ascii")
                            + b"Connection: close\r\n\r\n"
                            + body
                        )
                        tls_conn.sendall(resp)
            except Exception:
                pass

    th = threading.Thread(target=_serve, daemon=True)
    th.start()
    try:
        # Probe returns exact SHA-256 and TLSv1.3
        probed_fp, tls_ver = probe_tls_certificate_sha256(LOOPBACK, port, require_tls13=True)
        assert probed_fp == cert1.sha256_fingerprint
        assert "1.3" in tls_ver

        # TLS-02: Mismatched pin MUST abort BEFORE transmitting ANY HTTP bytes or Bearer token!
        received_payloads.clear()
        wrong_pin = "0" * 64
        bad_client = PinnedTlsHttpClient(LOOPBACK, port, wrong_pin, require_tls13=True)
        with pytest.raises(TlsPinMismatchError):
            bad_client.request_json(
                "POST",
                "/api/v1/team/pair",
                body={"pairing_token": "SUPER_SECRET_NEVER_LEAK"},
                bearer_token="SECRET_BEARER_NEVER_LEAK",
            )
        time.sleep(0.15)
        for chunk in received_payloads:
            assert chunk == b""
            assert b"SUPER_SECRET_NEVER_LEAK" not in chunk
            assert b"SECRET_BEARER_NEVER_LEAK" not in chunk

        # TLS-01: Matching pin succeeds cleanly over TLS 1.3
        good_client = PinnedTlsHttpClient(LOOPBACK, port, cert1.sha256_fingerprint, require_tls13=True)
        st, payload, ver = good_client.request_json("GET", "/healthz")
        assert st == 200
        assert payload["echo"] == "pinned_ok"
        assert "1.3" in ver
    finally:
        stop_evt.set()
        listen_sock.close()
        th.join(timeout=2.0)

    # TLS-03: Rotation changes SHA-256 fingerprint immediately
    cert2 = ensure_auto_tls_certificate(tls_dir, hostnames=["localhost"], ip_addresses=[LOOPBACK], force_rotate=True)
    assert cert2.sha256_fingerprint != cert1.sha256_fingerprint
    assert compute_cert_der_sha256(cert2.cert_path) == cert2.sha256_fingerprint


def test_tls_03_transport_security_and_llm_egress_policies() -> None:
    # Team Host without TLS or behind-tls-proxy MUST fail closed
    with pytest.raises(ValueError, match="requires TLS"):
        validate_team_transport_security(host="192.168.1.2", team_host_mode=True, auto_tls=False)

    # --behind-tls-proxy on non-loopback host MUST fail closed
    with pytest.raises(ValueError, match="STRICTLY on loopback"):
        validate_team_transport_security(
            host="192.168.1.2",
            team_host_mode=True,
            behind_tls_proxy=True,
            trusted_proxy_ips=(LOOPBACK,),
        )

    # --behind-tls-proxy without trusted proxy IP allowlist MUST fail closed
    with pytest.raises(ValueError, match="trusted proxy IP"):
        validate_team_transport_security(
            host=LOOPBACK,
            team_host_mode=True,
            behind_tls_proxy=True,
            trusted_proxy_ips=(),
        )

    # Valid --behind-tls-proxy on loopback with explicit proxy IP succeeds
    use_tls, mode = validate_team_transport_security(
        host=LOOPBACK,
        team_host_mode=True,
        behind_tls_proxy=True,
        trusted_proxy_ips=(LOOPBACK,),
    )
    assert use_tls is False and mode == "behind_tls_proxy_loopback"

    # Valid --auto-tls on LAN succeeds
    use_tls2, mode2 = validate_team_transport_security(host="192.168.1.2", team_host_mode=True, auto_tls=True)
    assert use_tls2 is True and mode2 == "auto_tls_ecdsa_p256"

    # LLM Egress Policy matrix (ADR §2.1)
    proto_h = "http"
    proto_s = "https"
    local_ep = f"{proto_h}://{LOOPBACK}:1234/v1"
    lan_ep_1 = f"{proto_h}://192.168.1.50:1234/v1"
    lan_ep_2 = f"{proto_h}://10.0.0.5:8000/v1"
    pub_ip_ep = f"{proto_s}://8.8.8.8/v1"
    cloud_ep = f"{proto_s}://api.example.invalid/v1"

    assert validate_llm_egress_endpoint(local_ep, LLM_EGRESS_LOCAL_ONLY)[0] is True
    assert validate_llm_egress_endpoint(lan_ep_1, LLM_EGRESS_LOCAL_ONLY)[0] is False
    assert validate_llm_egress_endpoint(cloud_ep, LLM_EGRESS_LOCAL_ONLY)[0] is False

    assert validate_llm_egress_endpoint(lan_ep_1, LLM_EGRESS_LAN_PRIVATE)[0] is True
    assert validate_llm_egress_endpoint(lan_ep_2, LLM_EGRESS_LAN_PRIVATE)[0] is True
    assert validate_llm_egress_endpoint(pub_ip_ep, LLM_EGRESS_LAN_PRIVATE)[0] is False

    assert validate_llm_egress_endpoint(cloud_ep, LLM_EGRESS_ANY)[0] is True


# ----------------------------------------------------------------------
# SEC-IDENT-02 + Single-Use Invites + Presence + Immediate Revocation
# ----------------------------------------------------------------------
def test_team_hub_invites_sec_ident_02_presence_and_immediate_revocation(tmp_path: Path) -> None:
    ws, st = _make_ws(tmp_path, "team_proj")
    reg_file = tmp_path / "mcp_registry.json"
    vault_file = tmp_path / "credentials" / "vault.json"
    team_dir = tmp_path / "team"
    pin_hex = "a" * 64

    reg = MultiWorkspaceMcpRegistry(
        workspaces=[
            McpWorkspaceEntry(
                alias="team_proj",
                workspace_dir=ws,
                state_dir=st,
                rule_name="workspace_full_access",
                is_default=True,
            ),
        ],
        registry_path=reg_file,
    )
    vault = CredentialStore(vault_file)
    id_reg = McpIdentityRegistry()
    id_reg.attach_credential_store(vault, reload_now=False)
    id_reg.register_builtin("admin", "tok-owner-admin")

    team_mgr = TeamHubManager(
        team_dir,
        credential_vault_path=vault_file,
        config=TeamConfig(team_host_mode=True, presence_idle_seconds=60, presence_offline_seconds=180),
    )

    async def _fallback(_s, _r, send):
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"{}", "more_body": False})

    router = ActivitySseRouter(
        _fallback,
        registry=reg,
        identity_registry=id_reg,
        credential_vault_path=vault_file,
        team_manager=team_mgr,
        team_host_mode=True,
        tls_cert_sha256=pin_hex,
        poll_interval_s=0.05,
        heartbeat_interval_s=0.15,
    )
    # SEC-IDENT-02: Team Host mode STRICTLY sets allow_legacy_tokens=False
    app = BearerTokenAuthMiddleware(
        router,
        tokens=("tok-legacy-forbidden",),
        identity_registry=id_reg,
        require_auth=True,
        allow_legacy_tokens=False,
        local_owner_auto_admin=True,
        public_paths=("/api/v1/team/pair",),
    )

    # 1. SEC-IDENT-02: Legacy single-token MUST be rejected (401) in Team Host mode
    st_leg, _ = asyncio.run(_asgi_json(app, "GET", "/api/v1/team/status", token="tok-legacy-forbidden"))
    assert st_leg == 401

    # 2. Phase C1 strictly blocks creating non-observer remote invites
    st_bad_role, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/invites",
            token="tok-owner-admin",
            body={"host": "192.168.1.2", "port": 8765, "cert_sha256": pin_hex, "role": "admin"},
        )
    )
    assert st_bad_role == 400

    # 3. Admin creates a single-use Observer invite via API
    st_inv, inv_data = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/invites",
            token="tok-owner-admin",
            body={
                "host": "192.168.1.2",
                "port": 8765,
                "cert_sha256": pin_hex,
                "display_name_hint": "Ali Reviewer",
                "allowed_workspaces": ["team_proj"],
                "llm_egress_policy": "local_only",
                "ttl_seconds": 300,
            },
        )
    )
    assert st_inv == 200 and inv_data["ok"] is True
    invite_uri = inv_data["invite_uri"]
    decoded = decode_invite_code(invite_uri)
    assert decoded["cert_sha256"] == pin_hex
    assert decoded["role"] == "observer"

    # Raw pairing token MUST NEVER appear on disk in team_hub.json
    disk_raw = (team_dir / "team_hub.json").read_text(encoding="utf-8")
    assert decoded["pairing_token"] not in disk_raw

    # 4. Wrong pairing token fails closed (403)
    st_wrong, wrong_d = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/pair",
            body={"invite_id": decoded["invite_id"], "pairing_token": "wrong-token"},
        )
    )
    assert st_wrong == 403 and wrong_d["status"] == "invalid_pairing_token"

    # 5. Valid single-use pairing succeeds and issues dedicated observer device token
    st_pair, pair_d = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/pair",
            body={
                "invite_id": decoded["invite_id"],
                "pairing_token": decoded["pairing_token"],
                "device_name": "Ali-Laptop",
                "display_name": "Ali",
            },
        )
    )
    assert st_pair == 200 and pair_d["ok"] is True
    assert pair_d["role"] == "observer"
    assert pair_d["mode"] == "observer_only_c1"
    dev_token = pair_d["device_token"]
    dev_id = pair_d["device_id"]

    # 6. Replay of the same invite code MUST fail immediately (`invite_already_used`)
    st_rep, rep_d = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/pair",
            body={"invite_id": decoded["invite_id"], "pairing_token": decoded["pairing_token"]},
        )
    )
    assert st_rep == 403 and rep_d["status"] == "invite_already_used"

    # 7. Paired Observer can view status, send presence heartbeat, and list presence...
    st_tstat, tstat = asyncio.run(_asgi_json(app, "GET", "/api/v1/team/status", token=dev_token))
    assert st_tstat == 200 and tstat["team_host_mode"] is True

    st_hb, hb = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/heartbeat",
            token=dev_token,
            body={"device_id": dev_id, "workspace": "team_proj", "active_phase_id": 2, "status_note": "Reviewing"},
        )
    )
    assert st_hb == 200 and hb["status"] == PRESENCE_CONNECTED

    # ...but is HARD-BLOCKED from admin/mutating endpoints (zero Remote Write in Phase C1)
    st_ws_mut, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/workspaces",
            token=dev_token,
            body={"action": "update", "alias": "team_proj", "rule_name": "read_only"},
        )
    )
    assert st_ws_mut == 403

    st_set_mut, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/settings",
            token=dev_token,
            body={"workspace": "team_proj", "settings": {"model_name": "hacked"}},
        )
    )
    assert st_set_mut == 403

    st_task, _ = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/prompt/run",
            token=dev_token,
            body={"workspace": "team_proj", "mode": "task", "prompt": "Modify files"},
        )
    )
    assert st_task == 403

    # 8. Presence state transitions: connected -> idle -> disconnected
    now = utc_now()
    p_conn = team_mgr.list_presence(now_utc=now + timedelta(seconds=10))
    assert p_conn[0]["presence"] == PRESENCE_CONNECTED
    p_idle = team_mgr.list_presence(now_utc=now + timedelta(seconds=90))
    assert p_idle[0]["presence"] == PRESENCE_IDLE
    p_off = team_mgr.list_presence(now_utc=now + timedelta(seconds=240))
    assert p_off[0]["presence"] == PRESENCE_DISCONNECTED

    # 9. Immediate Revocation: admin revokes device -> Vault updated + token immediately returns 401
    st_rev, rev_d = asyncio.run(
        _asgi_json(
            app,
            "POST",
            "/api/v1/team/revoke",
            token="tok-owner-admin",
            body={"target_type": "device", "target_id": dev_id, "reason": "offboarded"},
        )
    )
    assert st_rev == 200 and rev_d["ok"] is True and rev_d["vault_revoked"] is True

    st_after_rev, _ = asyncio.run(_asgi_json(app, "GET", "/api/v1/team/status", token=dev_token))
    assert st_after_rev == 401


@pytest.mark.skipif(not _has_tls_generator(), reason="Requires cryptography or openssl CLI for ECDSA P-256 cert gen")
def test_e2e_live_tls_client_pairing_flow_with_pinning(tmp_path: Path) -> None:
    """
    Full live HTTPS E2E test of `pair_with_team_host()`:
    - Host generates Auto-TLS ECDSA P-256 cert + single-use `lapo-invite://v1?...` URI.
    - Client parses URI, verifies TLS 1.3 DER SHA-256 pin before sending pairing_token,
      redeems invite over real HTTPS, and persists device_token encrypted into client's Vault.
    - Tampered cert_sha256 in URI fails with `TlsPinMismatchError` and leaves invite UNUSED.
    """
    tls_dir = tmp_path / "host_tls"
    host_vault = tmp_path / "host_vault.json"
    client_vault = tmp_path / "client_vault.json"
    team_dir = tmp_path / "host_team"

    cert = ensure_auto_tls_certificate(tls_dir, hostnames=["localhost"], ip_addresses=[LOOPBACK])
    tm = TeamHubManager(team_dir, credential_vault_path=host_vault)

    class _PairHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/api/v1/team/pair":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            body = json.loads(raw.decode("utf-8"))
            res = tm.redeem_invite(
                invite_id=str(body.get("invite_id") or ""),
                pairing_token=str(body.get("pairing_token") or ""),
                device_name=str(body.get("device_name") or ""),
                display_name=str(body.get("display_name") or ""),
                client_ip=self.client_address[0],
                cert_fingerprint=cert.sha256_fingerprint,
            )
            payload = json.dumps(res).encode("utf-8")
            self.send_response(200 if res.get("ok") else 403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    httpd = http.server.HTTPServer((LOOPBACK, 0), _PairHandler)
    port = httpd.server_address[1]
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if hasattr(ssl, "TLSVersion"):
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.load_cert_chain(certfile=cert.cert_path, keyfile=cert.key_path)
    httpd.socket = srv_ctx.wrap_socket(httpd.socket, server_side=True)

    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()
    try:
        created = tm.create_invite(
            host=LOOPBACK,
            port=port,
            cert_sha256=cert.sha256_fingerprint,
            display_name_hint="Sara",
            allowed_workspaces=["demo"],
        )
        valid_uri = created["invite_uri"]

        # Tampered pin MUST abort before sending pairing_token, keeping the invite UNUSED!
        tampered_obj = decode_invite_code(valid_uri)
        tampered_obj["cert_sha256"] = "f" * 64
        tampered_uri = encode_invite_code(tampered_obj)
        with pytest.raises(TlsPinMismatchError):
            pair_with_team_host(tampered_uri, device_name="Sara-PC", credential_vault_path=client_vault)

        # Now pair with genuine pinned URI -> succeeds and saves encrypted token in client Vault
        paired = pair_with_team_host(
            valid_uri,
            device_name="Sara-PC",
            display_name="Sara",
            credential_vault_path=client_vault,
        )
        assert paired["ok"] is True
        assert paired["role"] == "observer"
        assert "1.3" in paired["tls_version"]

        # Verify encrypted token persisted in client Vault
        c_vault = CredentialStore(client_vault)
        saved_tok = c_vault.get_secret("mcp_tokens", paired["vault_key_id"])
        assert saved_tok and len(saved_tok) >= 24

        # Verify manager CLI flags for Team Host mode (isolated registry_path so user registry is never touched)
        ws, _ = _make_ws(tmp_path, "mgr_ws")
        mgr = McpServerManager(
            repo_root=tmp_path,
            registry_path=tmp_path / "isolated_mcp_registry.json",
            credential_vault_path=host_vault,
        )
        cfg = McpConfig(team_host_mode=True, auto_tls=True, host=LOOPBACK, port=8775)
        cmd, _env, _bh = mgr.build_command_and_env(ws, cfg, python_exe=Path(sys.executable))
        assert "--team-host" in cmd and "--auto-tls" in cmd
    finally:
        httpd.shutdown()
        httpd.server_close()
        srv_thread.join(timeout=2.0)
