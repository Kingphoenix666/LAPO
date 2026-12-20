"""
LAPO TeamHub Local TLS 1.3, Auth, Invite, RBAC, Phase C2 & Live Host Smoke Suite.

Exercises the UNMODIFIED LAPO TeamHub & MCP security stack (`ensure_auto_tls_certificate`,
`PinnedTlsHttpClient`, `pair_with_team_host`, `TeamHubManager`, `BearerTokenAuthMiddleware`,
`ActivitySseRouter`, `McpIdentityRegistry`, `MultiWorkspaceMcpRegistry`, `SessionManager`,
`CollaborationLeaseManager`, `PromotionService`, `PullMirrorService`, `PullMirrorClient`)
without touching any file in `lapo/` or any real user workspace/credential vault.

Modes:
    1. `--mode sim` (default): Runs 10 deterministic TLS 1.3 & security scenarios (`T1`–`T10`)
       over real localhost TCP sockets using Python stdlib + unmodified LAPO ASGI middleware.
    2. `--mode host-subprocess`: Launches the REAL `lapo.mcp --team-host --auto-tls` server
       subprocess (via `.venv_mcp` + uvicorn) inside a completely isolated temp `LAPO_DATA_DIR`
       and runs live TLS 1.3, wrong-token, invite, replay, RBAC, mirror, and revocation checks.
    3. `--mode live`: Probes an already-running LAPO TeamHub Host (`--host`, `--port`, optional
       `--invite`) to verify TLS 1.3, pin enforcement, wrong-token `401`, proxy-spoof `401`,
       and optional end-to-end client pairing against your live Host.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

# Ensure repo root is importable when executed directly
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import lapo
from lapo.config import RuntimeConfig, StateStorageConfig
from lapo.core.live_request_manager import LiveRequestManager
from lapo.core.phase_manager import PhaseManager
from lapo.mcp.credentials import CredentialStore
from lapo.mcp.events_stream import ActivitySseRouter
from lapo.mcp.http_auth import BearerTokenAuthMiddleware
from lapo.mcp.identities import (
    DEFAULT_EXECUTOR_PERMISSIONS,
    MCP_ROLE_EXECUTOR,
    McpIdentityRegistry,
)
from lapo.mcp.manager import find_mcp_python
from lapo.mcp.policies import McpWorkspaceEntry
from lapo.mcp.registry import MultiWorkspaceMcpRegistry
from lapo.review.journal import ActivityJournal
from lapo.team.client_helper import TeamClientHelper, list_paired_team_hosts
from lapo.team.mirror import (
    MIRROR_READONLY_MARKER,
    MirrorIntegrityError,
    PullMirrorClient,
)
from lapo.team.models import (
    LLM_EGRESS_ANY,
    LLM_EGRESS_LAN_PRIVATE,
    LLM_EGRESS_LOCAL_ONLY,
    PRESENCE_CONNECTED,
    TeamConfig,
    decode_invite_code,
    encode_invite_code,
    utc_now,
)
from lapo.team.promotion import PROMO_APPROVED, PROMO_AWAITING_APPROVAL, PROMO_COMMITTED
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
from tools.team_smoke.tls_asgi_bridge import LocalTlsTeamHubServer, _fallback_inner_app

_LOOPBACK = "127.0.0.1"
_OWNER_TOKEN = "tok-smoke-owner-admin"
_EXEC_TOKEN = "tok-smoke-executor-dev1"
_LEGACY_TOKEN = "tok-smoke-legacy-forbidden"


@dataclass
class TeamSmokeResult:
    scenario_id: str
    title: str
    passed: bool
    duration_s: float
    detail: str
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _has_tls_generator() -> bool:
    try:
        import cryptography  # noqa: F401
        return True
    except ImportError:
        return bool(shutil.which("openssl"))


def _pick_free_port(host: str = _LOOPBACK) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _seed_sample_workspace(root: Path, name: str = "team_proj") -> Tuple[Path, Path]:
    ws = root / name
    st = root / f"{name}_state"
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "docs").mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    (ws / "src" / "app.py").write_text("APP_VERSION = '1.0.0'\n", encoding="utf-8")
    (ws / "src" / "legacy.py").write_text("LEGACY = True\n", encoding="utf-8")
    (ws / "docs" / "readme.md").write_text("# TeamHub Smoke Workspace\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET_KEY=top_secret_never_export\n", encoding="utf-8")
    return ws, st


def _build_live_team_stack(
    tmp_dir: Path,
    *,
    allowed_client_ips: Sequence[str] = (),
    mirror_enabled: bool = False,
    local_owner_auto_admin: bool = True,
    with_second_workspace: bool = False,
    with_executor_identity: bool = False,
) -> Dict[str, Any]:
    ws_main, st_main = _seed_sample_workspace(tmp_dir, "team_proj")
    ws_entries = [
        McpWorkspaceEntry(
            alias="team_proj",
            workspace_dir=ws_main,
            state_dir=st_main,
            rule_name="workspace_full_access",
            is_default=True,
        )
    ]
    ws_private: Optional[Path] = None
    if with_second_workspace:
        ws_private, st_priv = _seed_sample_workspace(tmp_dir, "private_proj")
        ws_entries.append(
            McpWorkspaceEntry(
                alias="private_proj",
                workspace_dir=ws_private,
                state_dir=st_priv,
                rule_name="workspace_full_access",
                is_default=False,
            )
        )

    reg_file = tmp_dir / "mcp_registry.json"
    vault_file = tmp_dir / "credentials" / "vault.json"
    team_dir = tmp_dir / "team"
    tls_dir = tmp_dir / "tls"

    cert = ensure_auto_tls_certificate(tls_dir, hostnames=["localhost"], ip_addresses=[_LOOPBACK])
    reg = MultiWorkspaceMcpRegistry(workspaces=ws_entries, registry_path=reg_file)
    vault = CredentialStore(vault_file)
    id_reg = McpIdentityRegistry()
    id_reg.attach_credential_store(vault, reload_now=False)
    id_reg.register_builtin("admin", _OWNER_TOKEN)
    if with_executor_identity:
        vault.set_secret(
            "mcp_tokens",
            "team_exec_dev1",
            _EXEC_TOKEN,
            metadata={
                "actor_id": "executor:dev1",
                "role": MCP_ROLE_EXECUTOR,
                "display_name": "Dev1 Executor",
                "allowed_workspaces": ["team_proj"],
                "permissions": list(DEFAULT_EXECUTOR_PERMISSIONS),
                "enabled": True,
            },
            actor="smoke_setup",
        )
        id_reg.reload_from_credential_store(force=True)

    team_mgr = TeamHubManager(
        team_dir,
        credential_vault_path=vault_file,
        config=TeamConfig(team_host_mode=True, presence_idle_seconds=60, presence_offline_seconds=180),
    )
    router = ActivitySseRouter(
        _fallback_inner_app,
        registry=reg,
        identity_registry=id_reg,
        credential_vault_path=vault_file,
        team_manager=team_mgr,
        team_host_mode=True,
        tls_cert_sha256=cert.sha256_fingerprint,
        mirror_enabled=mirror_enabled,
        poll_interval_s=0.05,
        heartbeat_interval_s=0.15,
    )
    app = BearerTokenAuthMiddleware(
        router,
        tokens=(_LEGACY_TOKEN,),
        identity_registry=id_reg,
        require_auth=True,
        allow_legacy_tokens=False,
        local_owner_auto_admin=local_owner_auto_admin,
        allowed_client_ips=tuple(allowed_client_ips),
        public_paths=("/api/v1/team/pair",),
        health_path="/healthz",
        version=lapo.__version__,
    )
    server = LocalTlsTeamHubServer(
        app,
        cert_path=cert.cert_path,
        key_path=cert.key_path,
        host=_LOOPBACK,
        port=0,
        require_tls13=True,
    )
    return {
        "ws_main": ws_main,
        "ws_private": ws_private,
        "vault_file": vault_file,
        "team_dir": team_dir,
        "tls_dir": tls_dir,
        "cert": cert,
        "registry": reg,
        "id_reg": id_reg,
        "team_mgr": team_mgr,
        "router": router,
        "app": app,
        "server": server,
    }


def _create_and_pair_observer(
    *,
    port: int,
    pin: str,
    client_vault: Path,
    display_name: str = "Ali",
    device_name: str = "Ali-PC",
    allowed_workspaces: Sequence[str] = ("team_proj",),
    ttl_seconds: int = 300,
) -> Tuple[str, str, Dict[str, Any]]:
    admin_client = PinnedTlsHttpClient(_LOOPBACK, port, pin, require_tls13=True)
    st, inv_resp, _ver = admin_client.request_json(
        "POST",
        "/api/v1/team/invites",
        bearer_token=_OWNER_TOKEN,
        body={
            "host": _LOOPBACK,
            "port": port,
            "cert_sha256": pin,
            "display_name_hint": display_name,
            "allowed_workspaces": list(allowed_workspaces),
            "llm_egress_policy": LLM_EGRESS_LOCAL_ONLY,
            "ttl_seconds": ttl_seconds,
        },
    )
    assert st == 200 and inv_resp.get("ok") is True, f"Invite creation failed: HTTP {st} {inv_resp}"
    paired = pair_with_team_host(
        inv_resp["invite_uri"],
        device_name=device_name,
        display_name=display_name,
        credential_vault_path=client_vault,
        require_tls13=True,
    )
    assert paired.get("ok") is True, f"Client pairing failed: {paired}"
    saved_tok = CredentialStore(client_vault).get_secret("mcp_tokens", paired["vault_key_id"])
    assert saved_tok, "Paired device token missing from client Vault"
    return saved_tok, inv_resp["invite_uri"], paired


# ----------------------------------------------------------------------
# Deterministic Live TLS 1.3 Scenarios (`T1`–`T10`)
# ----------------------------------------------------------------------
def scenario_t1_auto_tls_pinning_zero_leak_and_rotation(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _build_live_team_stack(tmp)
    cert1 = stack["cert"]
    tls_dir = stack["tls_dir"]
    assert compute_cert_der_sha256(cert1.cert_path) == cert1.sha256_fingerprint
    cert1_reused = ensure_auto_tls_certificate(tls_dir, hostnames=["localhost"], ip_addresses=[_LOOPBACK])
    assert cert1_reused.sha256_fingerprint == cert1.sha256_fingerprint

    # Raw TLS 1.3 socket check confirming ZERO HTTP/credential bytes transmitted on pin mismatch
    received_bytes: List[bytes] = []
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if hasattr(ssl, "TLSVersion"):
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.load_cert_chain(certfile=cert1.cert_path, keyfile=cert1.key_path)
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind((_LOOPBACK, 0))
    raw_port = int(lsock.getsockname()[1])
    lsock.listen(2)
    stop_evt = threading.Event()

    def _raw_serve() -> None:
        lsock.settimeout(0.15)
        while not stop_evt.is_set():
            try:
                conn, _ = lsock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with srv_ctx.wrap_socket(conn, server_side=True) as tls_c:
                    tls_c.settimeout(0.4)
                    try:
                        received_bytes.append(tls_c.recv(4096))
                    except (socket.timeout, ssl.SSLError, OSError):
                        received_bytes.append(b"")
            except Exception:
                pass

    th = threading.Thread(target=_raw_serve, daemon=True)
    th.start()
    try:
        bad_raw = PinnedTlsHttpClient(_LOOPBACK, raw_port, "0" * 64, require_tls13=True)
        pin_failed = False
        try:
            bad_raw.request_json(
                "POST",
                "/api/v1/team/pair",
                body={"pairing_token": "MUST_NOT_LEAK_PAIRING"},
                bearer_token="MUST_NOT_LEAK_BEARER",
            )
        except TlsPinMismatchError:
            pin_failed = True
        assert pin_failed, "Expected TlsPinMismatchError on wrong SHA-256 pin"
        time.sleep(0.1)
        for chunk in received_bytes:
            assert chunk == b"" and b"MUST_NOT_LEAK" not in chunk
    finally:
        stop_evt.set()
        lsock.close()
        th.join(timeout=2.0)

    # Live TeamHub TLS 1.3 server probe + healthz + rotation invalidation
    with stack["server"] as srv:
        probed_fp, tls_ver = probe_tls_certificate_sha256(_LOOPBACK, srv.port, require_tls13=True)
        assert probed_fp == cert1.sha256_fingerprint and "1.3" in tls_ver
        ok_client = PinnedTlsHttpClient(_LOOPBACK, srv.port, cert1.sha256_fingerprint, require_tls13=True)
        st, body, ver = ok_client.request_json("GET", "/healthz")
        assert st == 200 and body.get("status") == "ok" and "1.3" in ver

    cert2 = ensure_auto_tls_certificate(tls_dir, hostnames=["localhost"], ip_addresses=[_LOOPBACK], force_rotate=True)
    assert cert2.sha256_fingerprint != cert1.sha256_fingerprint
    srv2 = LocalTlsTeamHubServer(
        stack["app"],
        cert_path=cert2.cert_path,
        key_path=cert2.key_path,
        host=_LOOPBACK,
        port=0,
        require_tls13=True,
    )
    with srv2:
        stale_client = PinnedTlsHttpClient(_LOOPBACK, srv2.port, cert1.sha256_fingerprint, require_tls13=True)
        rot_rejected = False
        try:
            stale_client.request_json("GET", "/healthz")
        except TlsPinMismatchError:
            rot_rejected = True
        assert rot_rejected, "Old pin must fail closed after certificate rotation"

    return (
        f"Auto-TLS ECDSA P-256 ({cert1.backend}) verified over {tls_ver}; wrong pin aborted with 0 leaked bytes; rotation broke old pin.",
        {"tls_version": tls_ver, "backend": cert1.backend, "pin_prefix": cert1.sha256_fingerprint[:16]},
    )


def scenario_t2_wrong_tokens_legacy_block_and_proxy_spoof(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _build_live_team_stack(tmp, local_owner_auto_admin=True)
    pin = stack["cert"].sha256_fingerprint
    with stack["server"] as srv:
        client = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)

        # 1. Wrong Bearer token -> 401 (never falls back to local:owner)
        st_wrong, _, _ = client.request_json("GET", "/api/v1/team/status", bearer_token="wrong-invalid-token-xyz")
        assert st_wrong == 401, f"Wrong token expected 401, got {st_wrong}"

        # 2. Malformed non-Bearer Authorization header -> 401
        st_basic, _, _ = client.request_json(
            "GET", "/api/v1/team/status", extra_headers={"Authorization": "Basic dXNlcjpwYXNz"}
        )
        assert st_basic == 401, f"Non-Bearer auth expected 401, got {st_basic}"

        # 3. SEC-IDENT-02: Legacy single token is strictly rejected in TeamHost mode -> 401
        st_legacy, _, _ = client.request_json("GET", "/api/v1/team/status", bearer_token=_LEGACY_TOKEN)
        assert st_legacy == 401, f"Legacy token in TeamHost expected 401, got {st_legacy}"

        # 4. Spoofed proxy forwarding headers (X-Forwarded-For / X-Real-IP / Forwarded) without token -> 401
        for hdr_name, hdr_val in (
            ("X-Forwarded-For", "198.51.100.9"),
            ("X-Real-IP", "198.51.100.9"),
            ("Forwarded", "for=198.51.100.9"),
        ):
            st_spoof, _, _ = client.request_json("GET", "/api/v1/team/members", extra_headers={hdr_name: hdr_val})
            assert st_spoof == 401, f"Spoofed {hdr_name} expected 401, got {st_spoof}"

        # 5. Genuine direct same-machine Owner request (no proxy headers, no auth header) -> 200 admin
        st_owner, owner_body, _ = client.request_json("GET", "/api/v1/team/members")
        assert st_owner == 200 and owner_body.get("ok") is True and owner_body.get("team_host_mode") is True

    return (
        "Wrong Bearer (401), Basic auth (401), Legacy token (401), and X-Forwarded-For/X-Real-IP/Forwarded spoofing (401) all failed closed; direct Local Owner succeeded (200).",
        {"wrong_token_status": st_wrong, "legacy_status": st_legacy, "owner_status": st_owner},
    )


def scenario_t3_invite_lifecycle_pairing_replay_expiry_and_revoke(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _build_live_team_stack(tmp)
    pin = stack["cert"].sha256_fingerprint
    client_vault = tmp / "client_vault.json"

    with stack["server"] as srv:
        client = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)

        # 1. Phase C1 strictly blocks creating admin/executor remote invites (400)
        st_bad_role, _, _ = client.request_json(
            "POST",
            "/api/v1/team/invites",
            bearer_token=_OWNER_TOKEN,
            body={"host": _LOOPBACK, "port": srv.port, "cert_sha256": pin, "role": "admin"},
        )
        assert st_bad_role == 400, f"Expected 400 for non-observer invite, got {st_bad_role}"

        # 2. Create valid single-use observer invite
        st_inv, inv_d, _ = client.request_json(
            "POST",
            "/api/v1/team/invites",
            bearer_token=_OWNER_TOKEN,
            body={
                "host": _LOOPBACK,
                "port": srv.port,
                "cert_sha256": pin,
                "display_name_hint": "Sara",
                "allowed_workspaces": ["team_proj"],
                "ttl_seconds": 300,
            },
        )
        assert st_inv == 200 and inv_d.get("ok") is True
        uri = inv_d["invite_uri"]
        decoded = decode_invite_code(uri)

        # Raw pairing token MUST NEVER be stored plaintext on disk
        disk_raw = (stack["team_dir"] / "team_hub.json").read_text(encoding="utf-8")
        assert decoded["pairing_token"] not in disk_raw, "Raw pairing_token leaked onto disk!"

        # 3. Wrong pairing token -> 403 invalid_pairing_token
        st_bad_tok, bad_tok_d, _ = client.request_json(
            "POST",
            "/api/v1/team/pair",
            body={"invite_id": decoded["invite_id"], "pairing_token": "wrong-pairing-token"},
        )
        assert st_bad_tok == 403 and bad_tok_d.get("status") == "invalid_pairing_token"

        # 4. Tampered cert pin in URI -> TlsPinMismatchError before sending token (invite stays unused)
        tampered = dict(decoded, cert_sha256="f" * 64)
        pin_err = False
        try:
            pair_with_team_host(
                encode_invite_code(tampered),
                device_name="Sara-PC",
                credential_vault_path=client_vault,
                require_tls13=True,
            )
        except TlsPinMismatchError:
            pin_err = True
        assert pin_err, "Tampered invite cert_sha256 must raise TlsPinMismatchError"

        # 5. Valid live TLS 1.3 pairing succeeds & encrypts token into client vault
        paired = pair_with_team_host(
            uri,
            device_name="Sara-PC",
            display_name="Sara",
            credential_vault_path=client_vault,
            require_tls13=True,
        )
        assert paired.get("ok") is True and paired.get("role") == "observer" and "1.3" in paired.get("tls_version", "")

        # 6. Replay of same invite -> 403 invite_already_used
        st_rep, rep_d, _ = client.request_json(
            "POST",
            "/api/v1/team/pair",
            body={"invite_id": decoded["invite_id"], "pairing_token": decoded["pairing_token"]},
        )
        assert st_rep == 403 and rep_d.get("status") == "invite_already_used"

        # 7. Revoked invite -> 403 invite_revoked
        st_i2, inv2, _ = client.request_json(
            "POST",
            "/api/v1/team/invites",
            bearer_token=_OWNER_TOKEN,
            body={"host": _LOOPBACK, "port": srv.port, "cert_sha256": pin, "display_name_hint": "RevTest"},
        )
        dec2 = decode_invite_code(inv2["invite_uri"])
        st_rv, rv_d, _ = client.request_json(
            "POST",
            "/api/v1/team/invites",
            bearer_token=_OWNER_TOKEN,
            body={"action": "revoke", "invite_id": dec2["invite_id"], "reason": "cancelled"},
        )
        assert st_i2 == 200 and st_rv == 200 and rv_d.get("ok") is True
        st_rv_pair, rv_pair_d, _ = client.request_json(
            "POST",
            "/api/v1/team/pair",
            body={"invite_id": dec2["invite_id"], "pairing_token": dec2["pairing_token"]},
        )
        assert st_rv_pair == 403 and rv_pair_d.get("status") == "invite_revoked"

        # 8. Expired invite -> 403 invite_expired
        st_i3, inv3, _ = client.request_json(
            "POST",
            "/api/v1/team/invites",
            bearer_token=_OWNER_TOKEN,
            body={"host": _LOOPBACK, "port": srv.port, "cert_sha256": pin, "display_name_hint": "ExpTest"},
        )
        assert st_i3 == 200
        dec3 = decode_invite_code(inv3["invite_uri"])
        hub_path = stack["team_dir"] / "team_hub.json"
        hub_data = json.loads(hub_path.read_text(encoding="utf-8"))
        hub_data["invites"][dec3["invite_id"]]["expires_utc"] = (utc_now() - timedelta(seconds=10)).isoformat()
        hub_path.write_text(json.dumps(hub_data, indent=2), encoding="utf-8")
        st_exp, exp_d, _ = client.request_json(
            "POST",
            "/api/v1/team/pair",
            body={"invite_id": dec3["invite_id"], "pairing_token": dec3["pairing_token"]},
        )
        assert st_exp == 403 and exp_d.get("status") == "invite_expired"

    return (
        "Single-use lapo-invite://v1 verified over TLS 1.3: zero plaintext token on disk, wrong/tampered/replay/revoked/expired all blocked.",
        {"device_id": paired["device_id"], "tls_version": paired["tls_version"]},
    )


def scenario_t4_immediate_revocation_http_and_sse(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _build_live_team_stack(tmp)
    pin = stack["cert"].sha256_fingerprint
    client_vault = tmp / "client_vault.json"

    with stack["server"] as srv:
        dev_tok, _uri, paired = _create_and_pair_observer(
            port=srv.port,
            pin=pin,
            client_vault=client_vault,
            display_name="Reza",
            device_name="Reza-Laptop",
        )
        client = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)

        # Confirm healthy authenticated API + heartbeat before revocation
        st_ok, status_d, _ = client.request_json("GET", "/api/v1/team/status", bearer_token=dev_tok)
        assert st_ok == 200 and status_d.get("ok") is True
        st_hb, hb_d, _ = client.request_json(
            "POST",
            "/api/v1/team/heartbeat",
            bearer_token=dev_tok,
            body={"device_id": paired["device_id"], "workspace": "team_proj", "status_note": "Live"},
        )
        assert st_hb == 200 and hb_d.get("status") == PRESENCE_CONNECTED

        # Open an active SSE `/events` ASGI stream for this paired observer, then revoke mid-stream!
        sse_frames: List[str] = []

        async def _run_sse_and_revoke() -> None:
            connected = asyncio.Event()

            async def _recv() -> Dict[str, Any]:
                await asyncio.sleep(5.0)
                return {"type": "http.disconnect"}

            async def _send(msg: Dict[str, Any]) -> None:
                if msg.get("type") == "http.response.start":
                    assert int(msg.get("status") or 0) == 200
                    connected.set()
                elif msg.get("type") == "http.response.body":
                    chunk = (msg.get("body") or b"").decode("utf-8", errors="replace")
                    if chunk:
                        sse_frames.append(chunk)

            scope = {
                "type": "http",
                "method": "GET",
                "path": "/events",
                "query_string": b"workspace=team_proj&after_seq=0",
                "headers": [(b"authorization", f"Bearer {dev_tok}".encode("utf-8"))],
                "client": ("198.51.100.70", 51000),
                "server": (_LOOPBACK, srv.port),
            }
            sse_task = asyncio.create_task(stack["app"](scope, _recv, _send))
            await asyncio.wait_for(connected.wait(), timeout=2.0)

            # Trigger real HTTPS revocation from Host Admin in worker thread
            def _do_revoke() -> Tuple[int, Dict[str, Any], str]:
                return client.request_json(
                    "POST",
                    "/api/v1/team/revoke",
                    bearer_token=_OWNER_TOKEN,
                    body={"target_type": "device", "target_id": paired["device_id"], "reason": "offboarded"},
                )

            st_rev, rev_d, _ = await asyncio.to_thread(_do_revoke)
            assert st_rev == 200 and rev_d.get("ok") is True and rev_d.get("vault_revoked") is True
            await asyncio.wait_for(sse_task, timeout=2.5)

        asyncio.run(_run_sse_and_revoke())
        joined_sse = "".join(sse_frames)
        assert "event: revoked" in joined_sse, f"Expected 'event: revoked' frame on SSE stream, got: {joined_sse!r}"

        # Next HTTP call with revoked device token immediately returns 401
        st_after, _, _ = client.request_json("GET", "/api/v1/team/status", bearer_token=dev_tok)
        assert st_after == 401, f"Revoked token expected 401, got {st_after}"

    return (
        "Host revoked paired device over TLS 1.3 -> Vault scrubbed, active SSE stream emitted `event: revoked` and closed, next HTTP call returned 401.",
        {"device_id": paired["device_id"], "post_revoke_status": st_after},
    )


def scenario_t5_ip_allowlist_and_transport_guards(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    # 1. Live IP allowlist enforcement: only 198.51.100.50 permitted -> loopback 127.0.0.1 blocked with 403!
    stack = _build_live_team_stack(tmp, allowed_client_ips=("198.51.100.50",))
    pin = stack["cert"].sha256_fingerprint
    with stack["server"] as srv:
        client = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)
        st_health, body_h, _ = client.request_json("GET", "/healthz")
        st_api, _, _ = client.request_json("GET", "/api/v1/team/status", bearer_token=_OWNER_TOKEN)
        assert st_health == 403 and body_h.get("error") == "forbidden", f"Expected 403 on disallowed IP, got {st_health}"
        assert st_api == 403, f"Expected 403 on disallowed IP API, got {st_api}"

    # 2. Transport security policy matrix (ADR §2.5)
    for label, kwargs in (
        ("lan_no_tls", {"host": "192.168.1.2", "team_host_mode": True, "auto_tls": False}),
        ("proxy_on_lan", {"host": "192.168.1.2", "team_host_mode": True, "behind_tls_proxy": True, "trusted_proxy_ips": (_LOOPBACK,)}),
        ("proxy_empty_allowlist", {"host": _LOOPBACK, "team_host_mode": True, "behind_tls_proxy": True, "trusted_proxy_ips": ()}),
    ):
        failed_closed = False
        try:
            validate_team_transport_security(**kwargs)
        except ValueError:
            failed_closed = True
        assert failed_closed, f"Insecure transport config '{label}' was not rejected!"

    use_tls_p, mode_p = validate_team_transport_security(
        host=_LOOPBACK, team_host_mode=True, behind_tls_proxy=True, trusted_proxy_ips=(_LOOPBACK,)
    )
    assert use_tls_p is False and mode_p == "behind_tls_proxy_loopback"

    use_tls_l, mode_l = validate_team_transport_security(host="192.168.1.2", team_host_mode=True, auto_tls=True)
    assert use_tls_l is True and mode_l == "auto_tls_ecdsa_p256"

    return (
        "Disallowed client IP blocked with 403 over TLS 1.3; plaintext LAN & misconfigured --behind-tls-proxy failed closed.",
        {"blocked_ip_status": st_api, "valid_modes": [mode_p, mode_l]},
    )


def scenario_t6_rbac_and_workspace_isolation(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _build_live_team_stack(tmp, with_second_workspace=True)
    pin = stack["cert"].sha256_fingerprint
    client_vault = tmp / "client_vault.json"

    with stack["server"] as srv:
        dev_tok, _uri, _paired = _create_and_pair_observer(
            port=srv.port,
            pin=pin,
            client_vault=client_vault,
            display_name="ScopedObserver",
            allowed_workspaces=("team_proj",),
        )
        client = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)

        # Observer sees ONLY `team_proj`, never `private_proj`
        st_ws, ws_d, _ = client.request_json("GET", "/api/v1/workspaces", bearer_token=dev_tok)
        assert st_ws == 200
        aliases = [w.get("alias") for w in (ws_d.get("workspaces") or [])]
        assert aliases == ["team_proj"], f"Workspace isolation breach: observer saw {aliases}"

        # Every admin / write / mutation endpoint MUST return 403 for paired Observer
        blocked_checks: List[Tuple[str, str, Optional[Dict[str, Any]]]] = [
            ("GET", "/api/v1/team/members", None),
            ("POST", "/api/v1/team/invites", {"host": _LOOPBACK, "port": srv.port, "cert_sha256": pin}),
            ("POST", "/api/v1/team/revoke", {"target_type": "device", "target_id": "dev_fake"}),
            ("POST", "/api/v1/workspaces", {"action": "update", "alias": "team_proj", "rule_name": "read_only"}),
            ("POST", "/api/v1/settings", {"workspace": "team_proj", "settings": {"model_name": "hijacked"}}),
            ("POST", "/api/v1/prompt/run", {"workspace": "team_proj", "mode": "task", "prompt": "hack"}),
            ("POST", "/api/v1/team/sessions", {"workspace": "team_proj"}),
        ]
        for method, path, body in blocked_checks:
            st, _, _ = client.request_json(method, path, bearer_token=dev_tok, body=body)
            assert st == 403, f"Observer was NOT blocked on {method} {path}: HTTP {st}"

    return (
        f"Paired Observer confined strictly to ['team_proj'] (hidden 'private_proj') and blocked (403) across all {len(blocked_checks)} admin/write routes.",
        {"visible_workspaces": aliases, "blocked_routes_verified": len(blocked_checks)},
    )


def scenario_t7_llm_egress_policy_matrix(_tmp: Path) -> Tuple[str, Dict[str, Any]]:
    h_scheme = "http"
    s_scheme = "https"
    cases = [
        (f"{h_scheme}://{_LOOPBACK}:47831/v1", LLM_EGRESS_LOCAL_ONLY, True),
        (f"{h_scheme}://192.168.1.50:47831/v1", LLM_EGRESS_LOCAL_ONLY, False),
        (f"{s_scheme}://api.openai.com/v1", LLM_EGRESS_LOCAL_ONLY, False),
        (f"{h_scheme}://192.168.1.50:47831/v1", LLM_EGRESS_LAN_PRIVATE, True),
        (f"{h_scheme}://10.0.0.15:8000/v1", LLM_EGRESS_LAN_PRIVATE, True),
        (f"{s_scheme}://8.8.8.8/v1", LLM_EGRESS_LAN_PRIVATE, False),
        (f"{s_scheme}://api.example.invalid/v1", LLM_EGRESS_ANY, True),
    ]
    for url, policy, expected in cases:
        allowed, reason = validate_llm_egress_endpoint(url, policy)
        assert allowed is expected, f"Egress check mismatch for ({url}, {policy}): got {allowed} ({reason})"
    return (
        f"Verified all {len(cases)} LLM egress policy rules across local_only, lan_private, and any.",
        {"cases_verified": len(cases)},
    )


def scenario_t8_phase_c2_session_lease_and_promotion_over_tls(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _build_live_team_stack(tmp, with_executor_identity=True)
    pin = stack["cert"].sha256_fingerprint
    ws_main = stack["ws_main"]

    with stack["server"] as srv:
        client = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)

        # 1. Executor creates isolated session over TLS 1.3
        st_cr, cr_d, _ = client.request_json(
            "POST", "/api/v1/team/sessions", bearer_token=_EXEC_TOKEN, body={"workspace": "team_proj"}
        )
        assert st_cr == 200 and cr_d.get("ok") is True, f"Session create failed: {st_cr} {cr_d}"
        sid = cr_d["session"]["session_id"]

        # 2. Reading `.env` or traversing `../` inside session MUST be blocked (403)
        st_env, _, _ = client.request_json(
            "GET", f"/api/v1/team/sessions/file?session_id={sid}&path=.env", bearer_token=_EXEC_TOKEN
        )
        st_trav, _, _ = client.request_json(
            "GET", f"/api/v1/team/sessions/file?session_id={sid}&path=../mcp_registry.json", bearer_token=_EXEC_TOKEN
        )
        assert st_env == 403 and st_trav == 403, f"Expected 403 on .env/traversal, got {st_env}/{st_trav}"

        # 3. Write edit inside isolated session -> Canonical file MUST remain untouched!
        st_wr, wr_d, _ = client.request_json(
            "POST",
            "/api/v1/team/sessions/file",
            bearer_token=_EXEC_TOKEN,
            body={"session_id": sid, "path": "src/app.py", "content": "APP_VERSION = '2.0.0'\n"},
        )
        assert st_wr == 200 and wr_d.get("ok") is True
        assert (ws_main / "src" / "app.py").read_text(encoding="utf-8") == "APP_VERSION = '1.0.0'\n"

        # 4. Submit promotion -> returns deterministic change_set_sha256 + fencing_token
        st_sub, sub_d, _ = client.request_json(
            "POST",
            "/api/v1/team/promotions",
            bearer_token=_EXEC_TOKEN,
            body={"action": "submit", "session_id": sid, "require_independent_approval": True},
        )
        assert st_sub == 200 and sub_d.get("status") == PROMO_AWAITING_APPROVAL
        pid = sub_d["promotion_id"]
        cs_sha = sub_d["change_set_sha256"]
        fence = int(sub_d["fencing_token"])

        # 5. Executor cannot self-approve (403); Owner wrong hash fails (409)
        st_self, _, _ = client.request_json(
            "POST",
            "/api/v1/team/promotions",
            bearer_token=_EXEC_TOKEN,
            body={"action": "approve", "promotion_id": pid, "expected_change_set_sha256": cs_sha},
        )
        assert st_self == 403
        st_bad_sha, bad_sha_d, _ = client.request_json(
            "POST",
            "/api/v1/team/promotions",
            bearer_token=_OWNER_TOKEN,
            body={"action": "approve", "promotion_id": pid, "expected_change_set_sha256": "0" * 64},
        )
        assert st_bad_sha == 409 and bad_sha_d.get("status") == "changeset_hash_mismatch"

        # 6. Owner approves exact hash, stale fencing token fails (409), valid token commits to Canonical
        st_app, app_d, _ = client.request_json(
            "POST",
            "/api/v1/team/promotions",
            bearer_token=_OWNER_TOKEN,
            body={"action": "approve", "promotion_id": pid, "expected_change_set_sha256": cs_sha},
        )
        assert st_app == 200 and app_d.get("status") == PROMO_APPROVED

        st_stale, stale_d, _ = client.request_json(
            "POST",
            "/api/v1/team/promotions",
            bearer_token=_OWNER_TOKEN,
            body={"action": "execute", "promotion_id": pid, "fencing_token": fence - 1, "idempotency_key": "smk_stale"},
        )
        assert st_stale == 409 and stale_d.get("status") == "stale_fencing_token"

        st_ex, ex_d, _ = client.request_json(
            "POST",
            "/api/v1/team/promotions",
            bearer_token=_OWNER_TOKEN,
            body={"action": "execute", "promotion_id": pid, "fencing_token": fence, "idempotency_key": "smk_commit_1"},
        )
        assert st_ex == 200 and ex_d.get("status") == PROMO_COMMITTED
        assert (ws_main / "src" / "app.py").read_text(encoding="utf-8") == "APP_VERSION = '2.0.0'\n"

    return (
        f"Phase C2 over TLS 1.3 verified: isolated session blocked .env/traversal, Canonical stayed clean until hash-bound Owner approval & fencing_token={fence} commit.",
        {"session_id": sid, "promotion_id": pid, "fencing_token": fence},
    )


def scenario_t9_pull_mirror_opt_in_and_sha_integrity(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    # Part A: Mirror disabled by default -> 403 mirror_disabled
    stack_off = _build_live_team_stack(tmp / "off", mirror_enabled=False)
    with stack_off["server"] as srv_off:
        c_off = PinnedTlsHttpClient(_LOOPBACK, srv_off.port, stack_off["cert"].sha256_fingerprint, require_tls13=True)
        st_dis, dis_d, _ = c_off.request_json(
            "GET", "/api/v1/team/mirror/manifest?workspace=team_proj", bearer_token=_OWNER_TOKEN
        )
        assert st_dis == 403 and dis_d.get("status") == "mirror_disabled"

    # Part B: Opt-in mirror enabled -> paired Observer pulls verified read-only snapshot over TLS 1.3
    stack_on = _build_live_team_stack(tmp / "on", mirror_enabled=True)
    pin_on = stack_on["cert"].sha256_fingerprint
    client_vault = tmp / "mirror_client_vault.json"
    with stack_on["server"] as srv_on:
        dev_tok, _uri, _paired = _create_and_pair_observer(
            port=srv_on.port, pin=pin_on, client_vault=client_vault, display_name="MirrorUser"
        )
        c_on = PinnedTlsHttpClient(_LOOPBACK, srv_on.port, pin_on, require_tls13=True)
        st_m, manifest, _ = c_on.request_json(
            "GET", "/api/v1/team/mirror/manifest?workspace=team_proj", bearer_token=dev_tok
        )
        assert st_m == 200 and manifest.get("ok") is True and manifest.get("writable") is False
        assert ".env" not in (manifest.get("files") or {}), ".env leaked into Pull Mirror manifest!"

        # Direct .env blob request MUST be denied (403)
        st_env_b, _, _ = c_on.request_json(
            "GET", "/api/v1/team/mirror/blob?workspace=team_proj&path=.env", bearer_token=dev_tok
        )
        assert st_env_b == 403

        blobs: Dict[str, Dict[str, Any]] = {}
        for rel_p in (manifest.get("files") or {}).keys():
            st_b, blob, _ = c_on.request_json(
                "GET", f"/api/v1/team/mirror/blob?workspace=team_proj&path={rel_p}", bearer_token=dev_tok
            )
            assert st_b == 200 and blob.get("ok") is True
            blobs[rel_p] = blob

        mirror_dir = tmp / "client_mirror"
        m_client = PullMirrorClient(mirror_dir)

        # Tampered blob MUST raise MirrorIntegrityError before writing any file
        bad_blobs = dict(blobs)
        bad_blobs["src/app.py"] = dict(blobs["src/app.py"], content_b64="dGFtcGVyZWQ=")
        integrity_raised = False
        try:
            m_client.apply_snapshot(manifest, bad_blobs)
        except MirrorIntegrityError:
            integrity_raised = True
        assert integrity_raised and not (mirror_dir / "src" / "app.py").exists()

        # Genuine snapshot materializes with read-only marker
        applied = m_client.apply_snapshot(manifest, blobs)
        assert applied.get("ok") is True and applied.get("writable") is False
        assert (mirror_dir / "src" / "app.py").is_file()
        assert (mirror_dir / MIRROR_READONLY_MARKER).is_file()
        assert PullMirrorClient.is_readonly_mirror_dir(mirror_dir) is True

    return (
        f"Pull Mirror disabled by default (403); opt-in TLS sync filtered .env, blocked tampered blob (MirrorIntegrityError), and wrote {applied['written_count']} verified read-only file(s).",
        {"mirrored_files": applied["written_count"]},
    )


def scenario_t10_concurrent_multi_client_and_attackers(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    stack = _build_live_team_stack(tmp)
    pin = stack["cert"].sha256_fingerprint

    with stack["server"] as srv:
        observers: List[Tuple[str, str]] = []
        for idx in range(3):
            tok, _uri, paired = _create_and_pair_observer(
                port=srv.port,
                pin=pin,
                client_vault=tmp / f"client_{idx}_vault.json",
                display_name=f"Member{idx + 1}",
                device_name=f"PC-{idx + 1}",
            )
            observers.append((tok, paired["device_id"]))

        def _worker_valid(tok: str, dev_id: str) -> str:
            c = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)
            st1, d1, _ = c.request_json("GET", "/api/v1/team/status", bearer_token=tok)
            assert st1 == 200 and d1.get("ok") is True
            st2, d2, _ = c.request_json(
                "POST",
                "/api/v1/team/heartbeat",
                bearer_token=tok,
                body={"device_id": dev_id, "workspace": "team_proj", "status_note": "Concurrent OK"},
            )
            assert st2 == 200 and d2.get("status") == PRESENCE_CONNECTED
            return "valid_ok"

        def _worker_owner() -> str:
            c = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)
            st, d, _ = c.request_json("GET", "/api/v1/team/members", bearer_token=_OWNER_TOKEN)
            assert st == 200 and d.get("ok") is True
            return "owner_ok"

        def _worker_bad_token(n: int) -> str:
            c = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)
            st, _, _ = c.request_json("GET", "/api/v1/team/status", bearer_token=f"attacker-bad-token-{n}")
            assert st == 401
            return "bad_token_401"

        def _worker_bad_pin() -> str:
            c = PinnedTlsHttpClient(_LOOPBACK, srv.port, "e" * 64, require_tls13=True)
            try:
                c.request_json("GET", "/api/v1/team/status", bearer_token=_OWNER_TOKEN)
            except TlsPinMismatchError:
                return "bad_pin_blocked"
            raise AssertionError("Bad pin was not blocked!")

        outcomes: List[str] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            futs = []
            for tok, dev_id in observers:
                futs.append(pool.submit(_worker_valid, tok, dev_id))
                futs.append(pool.submit(_worker_valid, tok, dev_id))
            futs.append(pool.submit(_worker_owner))
            futs.append(pool.submit(_worker_owner))
            for i in range(3):
                futs.append(pool.submit(_worker_bad_token, i))
            futs.append(pool.submit(_worker_bad_pin))
            for fut in concurrent.futures.as_completed(futs):
                outcomes.append(fut.result())

        # Confirm all 3 paired devices are visible as `connected` in live presence
        owner_c = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)
        st_p, pres_d, _ = owner_c.request_json("GET", "/api/v1/team/presence", bearer_token=_OWNER_TOKEN)
        assert st_p == 200
        connected_devs = [d for d in (pres_d.get("devices") or []) if d.get("presence") == PRESENCE_CONNECTED]
        assert len(connected_devs) == 3, f"Expected 3 connected devices, got {len(connected_devs)}"

    return (
        f"12 concurrent TLS 1.3 workers (Owner + 3 paired observers + 3 bad-token + 1 bad-pin attackers) passed with 0 errors and 3/3 connected presence.",
        {"concurrent_tasks": len(outcomes), "connected_devices": len(connected_devs)},
    )


def _seed_host_review_session(
    ws_dir: Path,
    state_dir: Path,
    *,
    required_observers: Sequence[str],
    authority_mode: str,
    primary_owner: Optional[str] = None,
    min_consensus_observers: int = 2,
) -> Tuple[RuntimeConfig, str]:
    """Initialize a Host Phase 1 session + committed buggy file revision for remote AI helpers."""
    cfg = RuntimeConfig(
        workspace_dir=ws_dir,
        state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=str(state_dir)),
    )
    cfg.ensure_orchestrator_dirs()
    pm = PhaseManager(cfg)
    pm.create_plan(
        [
            {
                "name": "Phase 1: Core Calculator",
                "prompt": "Implement safeDivide(a, b) with zero-division guard.",
                "verification_commands": [],
            }
        ]
    )
    buggy_code = (
        "def safe_divide(a, b):\n"
        "    # SIM_DEFECT: missing zero-division guard\n"
        "    return a / b\n"
    )
    calc_path = ws_dir / "src" / "calc.py"
    calc_path.parent.mkdir(parents=True, exist_ok=True)
    calc_path.write_text(buggy_code, encoding="utf-8")

    journal = ActivityJournal(cfg.orchestrator_dir / "review_journal", project_id=ws_dir.name)
    rev = journal.record_file_revision(
        "src/calc.py",
        operation="write",
        new_content=buggy_code,
        phase_id=1,
        actor_id="executor:local",
        actor_role="executor",
        source="write_file",
    )

    policy_doc: Dict[str, Any] = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": list(required_observers),
            "review_room": {
                "enabled": True,
                "independent_first": True,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "live_request_policy": {
                "authority_mode": authority_mode,
                "primary_owner": primary_owner,
                "min_consensus_observers": int(min_consensus_observers),
                "min_severity": "medium",
                "min_confidence": 0.6,
                "require_evidence": True,
                "merge_similar_findings": True,
                "delivery_policy": "safe_tool_boundary",
                "cooldown_seconds": 0.0,
                "debounce_seconds": 0.0,
                "block_cosmetic_findings": True,
            },
        }
    }
    (cfg.orchestrator_dir / "review_policy.json").write_text(
        json.dumps(policy_doc, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return cfg, rev.file_revision_id


def scenario_t11_remote_ai_helper_assists_host_and_enforces_egress(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    from tools.observer_smoke.mock_server import MockObserverServer

    stack = _build_live_team_stack(tmp)
    pin = stack["cert"].sha256_fingerprint
    ws_main = stack["ws_main"]
    st_main = tmp / "team_proj_state"
    client_vault = tmp / "helper1_vault.json"

    with stack["server"] as srv, MockObserverServer(host=_LOOPBACK, port=0, verbose=False) as local_ai:
        _tok, _uri, paired = _create_and_pair_observer(
            port=srv.port,
            pin=pin,
            client_vault=client_vault,
            display_name="HelperOne",
            device_name="HelperOne-PC",
            allowed_workspaces=("team_proj",),
        )
        actor_id = str(paired["actor_id"])
        cfg, rev_id = _seed_host_review_session(
            ws_main,
            st_main,
            required_observers=[actor_id],
            authority_mode="single_owner",
            primary_owner=actor_id,
        )

        paired_hosts = list_paired_team_hosts(client_vault)
        assert len(paired_hosts) == 1
        host_info = paired_hosts[0]

        # 1. Host's `local_only` LLM egress policy MUST block a non-local AI endpoint!
        bad_helper = TeamClientHelper(
            host_info=host_info,
            local_api_base_url="https://api.example.invalid/v1",
            local_model="sim-lead-defect-once",
            workspace_alias="team_proj",
            credential_vault_path=client_vault,
        )
        egress_blocked = False
        try:
            bad_helper.validate_before_start()
        except PermissionError:
            egress_blocked = True
        assert egress_blocked, "Expected PermissionError when remote helper uses cloud URL under local_only egress policy!"

        # 2. Local AI endpoint passes egress check, fetches Host revision over TLS 1.3,
        #    discovers SIM_DEFECT, submits Finding + Live Request suggestion -> Host queues Live Request!
        helper = TeamClientHelper(
            host_info=host_info,
            local_api_base_url=local_ai.base_url,
            local_model="sim-lead-defect-once",
            workspace_alias="team_proj",
            credential_vault_path=client_vault,
        )
        res1 = helper.run_once()
        assert res1.get("ok") is True and res1.get("status") == "reviewed", f"Helper run_once failed: {res1}"
        assert res1.get("findings_submitted") == 1 and res1.get("suggestions_submitted") == 1, f"Unexpected counts: {res1}"

        # 3. Verify Host LiveRequestManager now holds the queued Live Request for Phase 1!
        lrm = LiveRequestManager(cfg)
        unresolved = lrm.get_unresolved_for_phase(1)
        assert len(unresolved) >= 1, "Host LiveRequestManager did not receive Live Request from remote AI helper!"

        # 4. Second run_once on unchanged Host worktree is a clean no-op (zero duplicate loops)
        res2 = helper.run_once()
        assert res2.get("ok") is True and res2.get("status") == "idle" and res2.get("reviewed") == 0

    return (
        f"Remote AI helper ({actor_id}) blocked cloud egress, reviewed Host rev {rev_id} over TLS 1.3, and delivered {len(unresolved)} Live Request(s) to Host Executor.",
        {"actor_id": actor_id, "queued_live_requests": len(unresolved), "egress_blocked": egress_blocked},
    )


def scenario_t12_multi_member_ai_helpers_consensus_on_host(tmp: Path) -> Tuple[str, Dict[str, Any]]:
    from tools.observer_smoke.mock_server import MockObserverServer

    stack = _build_live_team_stack(tmp)
    pin = stack["cert"].sha256_fingerprint
    ws_main = stack["ws_main"]
    st_main = tmp / "team_proj_state"
    vault_a = tmp / "helper_a_vault.json"
    vault_b = tmp / "helper_b_vault.json"

    with stack["server"] as srv, MockObserverServer(host=_LOOPBACK, port=0, verbose=False) as ai_a, MockObserverServer(
        host=_LOOPBACK, port=0, verbose=False
    ) as ai_b:
        _tok_a, _u_a, paired_a = _create_and_pair_observer(
            port=srv.port, pin=pin, client_vault=vault_a, display_name="Alice", device_name="Alice-GPU"
        )
        _tok_b, _u_b, paired_b = _create_and_pair_observer(
            port=srv.port, pin=pin, client_vault=vault_b, display_name="Bob", device_name="Bob-GPU"
        )
        actor_a = str(paired_a["actor_id"])
        actor_b = str(paired_b["actor_id"])

        cfg, rev_id = _seed_host_review_session(
            ws_main,
            st_main,
            required_observers=[actor_a, actor_b],
            authority_mode="consensus",
            min_consensus_observers=2,
        )

        helper_a = TeamClientHelper(
            host_info=list_paired_team_hosts(vault_a)[0],
            local_api_base_url=ai_a.base_url,
            local_model="sim-lead-defect-once",
            workspace_alias="team_proj",
            credential_vault_path=vault_a,
        )
        helper_b = TeamClientHelper(
            host_info=list_paired_team_hosts(vault_b)[0],
            local_api_base_url=ai_b.base_url,
            local_model="sim-lead-defect-once",
            workspace_alias="team_proj",
            credential_vault_path=vault_b,
        )

        # Member A reviews first -> 1 finding submitted, but 2-observer consensus NOT yet met!
        res_a = helper_a.run_once()
        assert res_a.get("ok") is True and res_a.get("findings_submitted") == 1
        lrm = LiveRequestManager(cfg)
        before_consensus = lrm.get_unresolved_for_phase(1)
        assert len(before_consensus) == 0, f"Expected 0 live requests before 2-member consensus, got {len(before_consensus)}"

        # Member B reviews with their own local AI -> 2-member consensus reached -> Host queues Live Request!
        res_b = helper_b.run_once()
        assert res_b.get("ok") is True and res_b.get("findings_submitted") == 1
        after_consensus = lrm.get_unresolved_for_phase(1)
        assert len(after_consensus) >= 1, "Host did not enqueue consensus Live Request after both remote AI helpers agreed!"

        # Both remote devices appear connected on Host presence
        owner_c = PinnedTlsHttpClient(_LOOPBACK, srv.port, pin, require_tls13=True)
        st_p, pres_d, _ = owner_c.request_json("GET", "/api/v1/team/presence", bearer_token=_OWNER_TOKEN)
        assert st_p == 200
        connected = [d for d in (pres_d.get("devices") or []) if d.get("presence") == PRESENCE_CONNECTED]
        assert len(connected) == 2

    return (
        f"Two independent remote AI helpers ({actor_a}, {actor_b}) reviewed Host rev {rev_id} over TLS 1.3: held at 1/2, enqueued {len(after_consensus)} consensus Live Request(s) at 2/2.",
        {
            "helpers": [actor_a, actor_b],
            "before_consensus": len(before_consensus),
            "after_consensus": len(after_consensus),
            "connected_devices": len(connected),
        },
    )


ALL_TEAM_SCENARIOS: Tuple[Tuple[str, str, Callable[[Path], Tuple[str, Dict[str, Any]]]], ...] = (
    ("T1", "Auto-TLS 1.3 + Pinning + Zero-Leak Mismatch + Cert Rotation", scenario_t1_auto_tls_pinning_zero_leak_and_rotation),
    ("T2", "Wrong / Malformed / Legacy Tokens + Proxy-Header Spoof (401)", scenario_t2_wrong_tokens_legacy_block_and_proxy_spoof),
    ("T3", "Single-Use Invite Lifecycle (Pair, Replay, Revoked, Expired)", scenario_t3_invite_lifecycle_pairing_replay_expiry_and_revoke),
    ("T4", "Immediate Device Revocation (HTTP 401 + Active SSE Termination)", scenario_t4_immediate_revocation_http_and_sse),
    ("T5", "Client IP Allowlist (403) + LAN/Proxy Transport Security Guards", scenario_t5_ip_allowlist_and_transport_guards),
    ("T6", "RBAC & Workspace Isolation (Owner Admin vs Scoped Observer)", scenario_t6_rbac_and_workspace_isolation),
    ("T7", "LLM Data Egress Policy Matrix (local_only / lan_private / any)", scenario_t7_llm_egress_policy_matrix),
    ("T8", "Phase C2 Over TLS 1.3 (Isolated Session, Fencing Lease, 11-Step Promotion)", scenario_t8_phase_c2_session_lease_and_promotion_over_tls),
    ("T9", "Opt-In One-Way Read-Only Pull Mirror + SHA-256 Integrity Guard", scenario_t9_pull_mirror_opt_in_and_sha_integrity),
    ("T10", "Concurrent Multi-Client Load (Owner + 3 Observers + Attackers)", scenario_t10_concurrent_multi_client_and_attackers),
    ("T11", "Remote AI Helper Assists Host Over TLS 1.3 + LLM Egress Block -> Live Request", scenario_t11_remote_ai_helper_assists_host_and_enforces_egress),
    ("T12", "Two Independent Remote AI Helpers Reach 2/2 Consensus -> Host Live Request", scenario_t12_multi_member_ai_helpers_consensus_on_host),
)


def _run_one_scenario(sid: str, title: str, fn: Callable[[Path], Tuple[str, Dict[str, Any]]]) -> TeamSmokeResult:
    t0 = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix=f"lapo_team_smoke_{sid}_") as td:
            detail, metrics = fn(Path(td))
        return TeamSmokeResult(
            scenario_id=sid,
            title=title,
            passed=True,
            duration_s=round(time.monotonic() - t0, 3),
            detail=detail,
            metrics=metrics,
        )
    except Exception as exc:
        return TeamSmokeResult(
            scenario_id=sid,
            title=title,
            passed=False,
            duration_s=round(time.monotonic() - t0, 3),
            detail=f"{type(exc).__name__}: {exc}",
            metrics={},
        )


def run_all_team_smoke_scenarios(*, only: Optional[Sequence[str]] = None) -> List[TeamSmokeResult]:
    if not _has_tls_generator():
        raise RuntimeError(
            "Neither Python 'cryptography' nor 'openssl' CLI is available to generate ECDSA P-256 TLS certificates."
        )
    wanted = {str(x).strip().upper() for x in (only or ()) if str(x).strip()}
    results: List[TeamSmokeResult] = []
    for sid, title, fn in ALL_TEAM_SCENARIOS:
        if wanted and sid.upper() not in wanted:
            continue
        results.append(_run_one_scenario(sid, title, fn))
    return results


# ----------------------------------------------------------------------
# Real Subprocess Host Smoke (`--mode host-subprocess`)
# Launches the ACTUAL `lapo.mcp --team-host --auto-tls` via `.venv_mcp`
# inside a completely isolated temp LAPO_DATA_DIR.
# ----------------------------------------------------------------------
def run_host_subprocess_smoke(
    *,
    mcp_python: Optional[str] = None,
    startup_timeout_s: float = 15.0,
) -> List[TeamSmokeResult]:
    py_path = Path(mcp_python).expanduser().resolve() if mcp_python else find_mcp_python(_REPO_ROOT)
    if py_path is None or not py_path.is_file():
        raise FileNotFoundError(
            "Could not locate `.venv_mcp` Python interpreter. Pass --mcp-python <path> or create `.venv_mcp`."
        )

    results: List[TeamSmokeResult] = []
    with tempfile.TemporaryDirectory(prefix="lapo_team_host_subproc_") as td:
        root = Path(td)
        ws, st_dir = _seed_sample_workspace(root, "subproc_proj")
        data_dir = root / "isolated_lapo_data"
        team_dir = data_dir / "team"
        vault_path = data_dir / "credentials" / "vault.json"
        reg_path = data_dir / "mcp_registry.json"
        client_vault = root / "client_vault.json"
        port = _pick_free_port(_LOOPBACK)

        cmd = [
            str(py_path),
            "-m",
            "lapo.mcp",
            "--workspace",
            str(ws),
            "--state-dir",
            str(st_dir),
            "--registry",
            str(reg_path),
            "--credential-vault",
            str(vault_path),
            "--team-dir",
            str(team_dir),
            "--transport",
            "streamable-http",
            "--host",
            _LOOPBACK,
            "--port",
            str(port),
            "--team-host",
            "--auto-tls",
            "--local-owner-auto-admin",
            "--enable-pull-mirror",
            "--log-level",
            "INFO",
        ]
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["LAPO_DATA_DIR"] = str(data_dir)
        env["LAPO_MCP_AUTH_TOKEN"] = _LEGACY_TOKEN  # Must be ignored in --team-host mode!

        proc = subprocess.Popen(
            cmd,
            cwd=str(_REPO_ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        stderr_lines: List[str] = []

        def _drain() -> None:
            if proc.stderr is None:
                return
            for ln in proc.stderr:
                stderr_lines.append(ln.rstrip())

        drainer = threading.Thread(target=_drain, daemon=True)
        drainer.start()

        try:
            # Wait for Auto-TLS cert + port readiness
            deadline = time.monotonic() + max(5.0, float(startup_timeout_s))
            cert_path = data_dir / "tls" / "server.crt"
            pin = ""
            tls_ver = ""
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    tail = "\n".join(stderr_lines[-15:])
                    raise RuntimeError(f"lapo.mcp subprocess exited early (code={proc.returncode}):\n{tail}")
                if cert_path.is_file():
                    try:
                        pin, tls_ver = probe_tls_certificate_sha256(_LOOPBACK, port, timeout_s=1.5, require_tls13=True)
                        break
                    except Exception:
                        pass
                time.sleep(0.2)

            if not pin:
                tail = "\n".join(stderr_lines[-15:])
                raise TimeoutError(f"Real lapo.mcp TeamHost did not become TLS-ready in {startup_timeout_s}s:\n{tail}")

            expected_pin = compute_cert_der_sha256(cert_path)
            assert pin == expected_pin

            def _step(sid: str, title: str, fn: Callable[[], Tuple[str, Dict[str, Any]]]) -> None:
                t0 = time.monotonic()
                try:
                    detail, metrics = fn()
                    results.append(TeamSmokeResult(sid, title, True, round(time.monotonic() - t0, 3), detail, metrics))
                except Exception as exc:
                    results.append(
                        TeamSmokeResult(sid, title, False, round(time.monotonic() - t0, 3), f"{type(exc).__name__}: {exc}", {})
                    )

            client = PinnedTlsHttpClient(_LOOPBACK, port, pin, require_tls13=True)
            shared: Dict[str, Any] = {}

            def _h1() -> Tuple[str, Dict[str, Any]]:
                st_h, body_h, ver = client.request_json("GET", "/healthz")
                assert st_h == 200 and body_h.get("status") == "ok" and "1.3" in ver
                bad_c = PinnedTlsHttpClient(_LOOPBACK, port, "0" * 64, require_tls13=True)
                rejected = False
                try:
                    bad_c.request_json("GET", "/healthz")
                except TlsPinMismatchError:
                    rejected = True
                assert rejected
                return (
                    f"Real uvicorn lapo.mcp --team-host --auto-tls listening on {_LOOPBACK}:{port} ({ver}); pin mismatch aborted.",
                    {"port": port, "tls_version": ver, "pin_prefix": pin[:16]},
                )

            def _h2() -> Tuple[str, Dict[str, Any]]:
                st_wrong, _, _ = client.request_json("GET", "/api/v1/team/status", bearer_token="wrong-token-abc")
                st_leg, _, _ = client.request_json("GET", "/api/v1/team/status", bearer_token=_LEGACY_TOKEN)
                st_spoof, _, _ = client.request_json(
                    "GET", "/api/v1/team/members", extra_headers={"X-Forwarded-For": "203.0.113.10"}
                )
                st_owner, own_d, _ = client.request_json("GET", "/api/v1/team/members")
                assert st_wrong == 401 and st_leg == 401 and st_spoof == 401
                assert st_owner == 200 and own_d.get("team_host_mode") is True
                return (
                    "Wrong Bearer (401), Legacy LAPO_MCP_AUTH_TOKEN (401), and X-Forwarded-For spoof (401) rejected; direct Local Owner accepted (200).",
                    {"owner_status": st_owner},
                )

            def _h3() -> Tuple[str, Dict[str, Any]]:
                st_inv, inv_d, _ = client.request_json(
                    "POST",
                    "/api/v1/team/invites",
                    body={
                        "host": _LOOPBACK,
                        "port": port,
                        "cert_sha256": pin,
                        "display_name_hint": "SubprocTester",
                        "allowed_workspaces": ["subproc_proj"],
                    },
                )
                assert st_inv == 200 and inv_d.get("ok") is True
                paired = pair_with_team_host(
                    inv_d["invite_uri"],
                    device_name="Subproc-Client",
                    display_name="SubprocTester",
                    credential_vault_path=client_vault,
                    require_tls13=True,
                )
                assert paired.get("ok") is True and paired.get("role") == "observer"
                dec = decode_invite_code(inv_d["invite_uri"])
                st_rep, rep_d, _ = client.request_json(
                    "POST",
                    "/api/v1/team/pair",
                    body={"invite_id": dec["invite_id"], "pairing_token": dec["pairing_token"]},
                )
                assert st_rep == 403 and rep_d.get("status") == "invite_already_used"
                dev_tok = CredentialStore(client_vault).get_secret("mcp_tokens", paired["vault_key_id"])
                assert dev_tok
                shared["dev_tok"] = dev_tok
                shared["device_id"] = paired["device_id"]
                return (
                    f"End-to-end pinned pairing succeeded over real uvicorn TLS 1.3 (device={paired['device_id']}); invite replay blocked (403).",
                    {"device_id": paired["device_id"]},
                )

            def _h4() -> Tuple[str, Dict[str, Any]]:
                dev_tok = shared["dev_tok"]
                st_s, _, _ = client.request_json("GET", "/api/v1/team/status", bearer_token=dev_tok)
                st_m, man_d, _ = client.request_json(
                    "GET", "/api/v1/team/mirror/manifest?workspace=subproc_proj", bearer_token=dev_tok
                )
                st_w, _, _ = client.request_json(
                    "POST", "/api/v1/workspaces", bearer_token=dev_tok, body={"action": "update", "alias": "subproc_proj"}
                )
                st_sess, _, _ = client.request_json(
                    "POST", "/api/v1/team/sessions", bearer_token=dev_tok, body={"workspace": "subproc_proj"}
                )
                assert st_s == 200 and st_m == 200 and ".env" not in (man_d.get("files") or {})
                assert st_w == 403 and st_sess == 403
                return (
                    "Paired Observer allowed read-only status & .env-filtered Pull Mirror (200), hard-blocked on workspace/session writes (403).",
                    {"mirror_files": man_d.get("file_count")},
                )

            def _h5() -> Tuple[str, Dict[str, Any]]:
                st_r, rev_d, _ = client.request_json(
                    "POST",
                    "/api/v1/team/revoke",
                    body={"target_type": "device", "target_id": shared["device_id"], "reason": "smoke_done"},
                )
                assert st_r == 200 and rev_d.get("ok") is True and rev_d.get("vault_revoked") is True
                st_after, _, _ = client.request_json("GET", "/api/v1/team/status", bearer_token=shared["dev_tok"])
                assert st_after == 401
                return (
                    f"Local Owner revoked device '{shared['device_id']}'; subsequent Observer request immediately failed with HTTP 401.",
                    {"post_revoke_status": st_after},
                )

            _step("H1", "Real lapo.mcp Subprocess: Auto-TLS 1.3 + Pinning Check", _h1)
            _step("H2", "Real lapo.mcp Subprocess: Wrong/Legacy Token & Proxy-Spoof Fail-Closed", _h2)
            _step("H3", "Real lapo.mcp Subprocess: Pinned Client Pairing + Replay Block", _h3)
            _step("H4", "Real lapo.mcp Subprocess: Observer RBAC + Pull Mirror (.env Filtered)", _h4)
            _step("H5", "Real lapo.mcp Subprocess: Immediate Revocation -> HTTP 401", _h5)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3.0)
            drainer.join(timeout=2.0)

    return results


# ----------------------------------------------------------------------
# Live Running Host Probe (`--mode live`)
# Tests your ALREADY-RUNNING LAPO Desktop TeamHub Host!
# ----------------------------------------------------------------------
def probe_live_team_host(
    *,
    host: str = _LOOPBACK,
    port: int = 8765,
    expected_pin: Optional[str] = None,
    invite_uri: Optional[str] = None,
    timeout_s: float = 10.0,
) -> List[TeamSmokeResult]:
    results: List[TeamSmokeResult] = []
    target_host = str(host or _LOOPBACK).strip()
    target_port = int(port)

    if invite_uri:
        dec = decode_invite_code(invite_uri)
        target_host = str(dec["host"])
        target_port = int(dec["port"])
        expected_pin = str(dec["cert_sha256"])

    # L1: TLS 1.3 Handshake & Pin Verification
    t0 = time.monotonic()
    observed_pin = ""
    tls_ver = ""
    try:
        observed_pin, tls_ver = probe_tls_certificate_sha256(
            target_host, target_port, timeout_s=timeout_s, require_tls13=True
        )
        if expected_pin:
            clean_exp = expected_pin.strip().lower().replace(":", "")
            assert observed_pin == clean_exp, f"Pin mismatch: expected={clean_exp[:16]}..., observed={observed_pin[:16]}..."
        results.append(
            TeamSmokeResult(
                "L1",
                f"Live Host TLS 1.3 Handshake ({target_host}:{target_port})",
                True,
                round(time.monotonic() - t0, 3),
                f"Connected via {tls_ver}; cert SHA-256={observed_pin[:16]}...",
                {"tls_version": tls_ver, "cert_sha256": observed_pin},
            )
        )
    except Exception as exc:
        results.append(
            TeamSmokeResult(
                "L1",
                f"Live Host TLS 1.3 Handshake ({target_host}:{target_port})",
                False,
                round(time.monotonic() - t0, 3),
                f"TLS handshake failed ({type(exc).__name__}: {exc}). Ensure TeamHub Host mode + Auto-TLS is enabled on LAPO.",
                {},
            )
        )
        return results

    client = PinnedTlsHttpClient(target_host, target_port, observed_pin, timeout_s=timeout_s, require_tls13=True)

    # L2: Wrong Pin Must Abort Locally Before Sending Credentials
    t0 = time.monotonic()
    try:
        wrong_pin = ("0" if observed_pin[0] != "0" else "f") * 64
        bad_c = PinnedTlsHttpClient(target_host, target_port, wrong_pin, timeout_s=timeout_s, require_tls13=True)
        aborted = False
        try:
            bad_c.request_json("GET", "/healthz")
        except TlsPinMismatchError:
            aborted = True
        assert aborted
        results.append(
            TeamSmokeResult(
                "L2",
                "Live Host Wrong Certificate Pin Rejected",
                True,
                round(time.monotonic() - t0, 3),
                "Client aborted with TlsPinMismatchError before sending any HTTP/token bytes.",
            )
        )
    except Exception as exc:
        results.append(TeamSmokeResult("L2", "Live Host Wrong Certificate Pin Rejected", False, round(time.monotonic() - t0, 3), str(exc)))

    # L3: /healthz Liveness & Wrong Bearer Token -> 401 & Proxy-Spoof -> 401
    t0 = time.monotonic()
    try:
        st_h, body_h, _ = client.request_json("GET", "/healthz")
        assert st_h == 200 and body_h.get("status") == "ok", f"/healthz returned HTTP {st_h}: {body_h}"
        st_wrong, _, _ = client.request_json("GET", "/api/v1/team/status", bearer_token="invalid-smoke-bearer-token")
        assert st_wrong == 401, f"Wrong Bearer token expected 401, got {st_wrong}"
        st_spoof, _, _ = client.request_json(
            "GET", "/api/v1/team/members", extra_headers={"X-Forwarded-For": "198.51.100.77"}
        )
        assert st_spoof == 401, f"Spoofed X-Forwarded-For expected 401, got {st_spoof}"
        results.append(
            TeamSmokeResult(
                "L3",
                "Live Host Auth Gate (/healthz=200, Wrong Token=401, Proxy-Spoof=401)",
                True,
                round(time.monotonic() - t0, 3),
                f"Host v{body_h.get('version', '?')} healthy; wrong Bearer (401) and X-Forwarded-For spoof (401) both blocked.",
                {"version": body_h.get("version")},
            )
        )
    except Exception as exc:
        results.append(TeamSmokeResult("L3", "Live Host Auth Gate", False, round(time.monotonic() - t0, 3), str(exc)))

    # L4 (Optional): Live Invite Pairing Test into a temporary throwaway Vault
    if invite_uri:
        t0 = time.monotonic()
        try:
            with tempfile.TemporaryDirectory(prefix="lapo_live_pair_") as td:
                tmp_vault = Path(td) / "throwaway_client_vault.json"
                paired = pair_with_team_host(
                    invite_uri,
                    device_name="TeamSmoke-Probe",
                    display_name="SmokeProbe",
                    credential_vault_path=tmp_vault,
                    timeout_s=timeout_s,
                    require_tls13=True,
                )
                assert paired.get("ok") is True and paired.get("role") == "observer", f"Pairing failed: {paired}"
                dev_tok = CredentialStore(tmp_vault).get_secret("mcp_tokens", paired["vault_key_id"])
                assert dev_tok
                st_s, _, _ = client.request_json("GET", "/api/v1/team/status", bearer_token=dev_tok)
                st_w, _, _ = client.request_json(
                    "POST", "/api/v1/team/sessions", bearer_token=dev_tok, body={"workspace": "default"}
                )
                assert st_s == 200 and st_w == 403
            results.append(
                TeamSmokeResult(
                    "L4",
                    "Live Host Pinned Invite Pairing + Observer Write-Block",
                    True,
                    round(time.monotonic() - t0, 3),
                    f"Paired as {paired['actor_id']} (device={paired['device_id']}); status=200 and remote write blocked (403). Revoke this test device from TeamHub UI when done.",
                    {"device_id": paired["device_id"], "actor_id": paired["actor_id"]},
                )
            )
        except Exception as exc:
            results.append(
                TeamSmokeResult("L4", "Live Host Pinned Invite Pairing", False, round(time.monotonic() - t0, 3), str(exc))
            )

    return results


def _format_results(results: Sequence[TeamSmokeResult], *, header: str, markdown: bool = False) -> str:
    passed = sum(1 for r in results if r.passed)
    total = len(results)
    lines: List[str] = []
    if markdown:
        lines.append(f"### {header}")
        lines.append("")
        lines.append("| ID | Scenario | Status | Time | Detail |")
        lines.append("| --- | --- | --- | ---: | --- |")
        for r in results:
            st = "PASS" if r.passed else "FAIL"
            lines.append(f"| `{r.scenario_id}` | {r.title} | **{st}** | {r.duration_s:.2f}s | {r.detail} |")
        lines.append("")
        lines.append(f"**Summary:** {passed}/{total} scenarios passed.")
    else:
        lines.append("=" * 88)
        lines.append(f"{header} ({passed}/{total} PASSED)")
        lines.append("=" * 88)
        for r in results:
            tag = "[PASS]" if r.passed else "[FAIL]"
            lines.append(f"{tag} {r.scenario_id} ({r.duration_s:.2f}s) - {r.title}")
            lines.append(f"       {r.detail}")
        lines.append("=" * 88)
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tools.team_smoke",
        description="LAPO TeamHub Local TLS 1.3, Auth, Invite, RBAC & Live Host Smoke Test Suite.",
    )
    parser.add_argument(
        "--mode",
        choices=("sim", "host-subprocess", "live"),
        default="sim",
        help=(
            "sim = 10 deterministic TLS 1.3 & security scenarios (default); "
            "host-subprocess = spawn real lapo.mcp --team-host --auto-tls in isolated temp dir; "
            "live = probe your already-running LAPO TeamHub Host"
        ),
    )
    parser.add_argument("--only", nargs="*", help="Filter scenario IDs in sim mode (e.g. --only T1 T2 T3)")
    parser.add_argument("--mcp-python", help="Path to `.venv_mcp` python executable for host-subprocess mode")
    parser.add_argument("--host", default=_LOOPBACK, help="Live TeamHub Host IP/hostname (live mode)")
    parser.add_argument("--port", type=int, default=8765, help="Live TeamHub Host TCP port (default: 8765)")
    parser.add_argument("--pin", help="Expected 64-hex SHA-256 cert fingerprint (live mode)")
    parser.add_argument("--invite", help="Optional lapo-invite://v1?... URI to test live pairing (live mode)")
    parser.add_argument("--timeout", type=float, default=12.0, help="Network timeout in seconds")
    parser.add_argument("--markdown", action="store_true", help="Output GitHub-flavored Markdown table")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = parser.parse_args(argv)

    if args.mode == "sim":
        results = run_all_team_smoke_scenarios(only=args.only)
        header = "LAPO TeamHub Local TLS 1.3 & Security Smoke Suite"
    elif args.mode == "host-subprocess":
        results = run_host_subprocess_smoke(mcp_python=args.mcp_python, startup_timeout_s=max(8.0, args.timeout))
        header = "LAPO TeamHub Real Subprocess (`lapo.mcp --team-host --auto-tls`) Smoke Suite"
    else:
        results = probe_live_team_host(
            host=args.host,
            port=args.port,
            expected_pin=args.pin,
            invite_uri=args.invite,
            timeout_s=args.timeout,
        )
        header = f"LAPO TeamHub Live Host Probe ({args.host}:{args.port})"

    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False))
    else:
        print(_format_results(results, header=header, markdown=args.markdown))
    return 0 if (results and all(r.passed for r in results)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
