"""
Zero-Certificate-Setup TLS 1.3 (`--auto-tls` ECDSA P-256), Certificate Fingerprint Pinning,
Transport Security Validation, and LLM Data Egress Policy enforcement for LAPO TeamHub (Phase C1).

Security invariants (ADR-001-TEAM-VSCODE §2.1 & §2.5):
- Generates ECDSA P-256 cert + private key under `<LAPO_DATA_DIR>/tls/` with restricted user-only
  file permissions (`0o700` dir, `0o600` key on POSIX) and atomic file replacement.
- `PinnedTlsHttpClient` verifies peer DER certificate SHA-256 via `hmac.compare_digest`
  STRICTLY BEFORE transmitting ANY HTTP bytes, pairing tokens, or Bearer tokens.
- Certificate rotation produces a new fingerprint and immediately breaks old pins (never silently
  trusts an unknown certificate).
- `--behind-tls-proxy` permits plaintext HTTP binding STRICTLY on loopback (`127.0.0.1`/`::1`)
  with a non-empty trusted proxy IP allowlist; never exposes plaintext HTTP on LAN/public hosts.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from lapo.mcp.credentials import _resolve_lapo_data_dir
from lapo.mcp.http_auth import is_loopback_host
from lapo.team.models import (
    LLM_EGRESS_ANY,
    LLM_EGRESS_LAN_PRIVATE,
    LLM_EGRESS_LOCAL_ONLY,
    TlsCertificateInfo,
    utc_now_iso,
    validate_llm_egress_policy,
)


class TlsPinMismatchError(PermissionError):
    """Raised immediately before sending any HTTP data when peer cert SHA-256 does not match pin."""

    def __init__(self, expected_sha256: str, observed_sha256: str) -> None:
        self.expected_sha256 = expected_sha256
        self.observed_sha256 = observed_sha256
        super().__init__(
            "TLS certificate fingerprint pin mismatch! Aborted connection before sending any credentials "
            f"(expected={expected_sha256[:16]}..., observed={observed_sha256[:16]}...)."
        )


def get_default_tls_dir() -> Path:
    """Canonical out-of-workspace TLS directory under `<LAPO_DATA_DIR>/tls/`."""
    return (_resolve_lapo_data_dir() / "tls").resolve()


def _apply_strict_perms(path: Path, *, is_dir: bool = False) -> None:
    if sys.platform == "win32":
        return
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        pass


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _apply_strict_perms(path.parent, is_dir=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".lapo_tls_", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        _apply_strict_perms(tmp_path, is_dir=False)
        os.replace(tmp_path, path)
        _apply_strict_perms(path, is_dir=False)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def compute_der_sha256(der_bytes: bytes) -> str:
    """Compute canonical lowercase hex SHA-256 digest of a DER-encoded X.509 certificate."""
    if not der_bytes:
        raise ValueError("Empty DER certificate payload.")
    return hashlib.sha256(der_bytes).hexdigest().lower()


def compute_cert_der_sha256(cert_pem_path: str | Path) -> str:
    """Read a PEM certificate file and return its canonical lowercase hex SHA-256 DER fingerprint."""
    pem_text = Path(cert_pem_path).read_text(encoding="ascii")
    der_bytes = ssl.PEM_cert_to_DER_cert(pem_text)
    return compute_der_sha256(der_bytes)


def _normalize_san_inputs(
    hostnames: Iterable[str] = (),
    ip_addresses: Iterable[str] = (),
) -> Tuple[List[str], List[str]]:
    dns_list: List[str] = ["localhost"]
    ip_list: List[str] = ["127.0.0.1", "::1"]
    for raw in hostnames or ():
        h = str(raw or "").strip().lower().strip("[]")
        if not h or h in ("0.0.0.0", "::", "*"):
            continue
        try:
            ip_obj = ipaddress.ip_address(h)
            ip_s = str(ip_obj)
            if ip_s not in ip_list:
                ip_list.append(ip_s)
        except ValueError:
            if h not in dns_list:
                dns_list.append(h)
    for raw_ip in ip_addresses or ():
        h = str(raw_ip or "").strip().lower().strip("[]")
        if not h or h in ("0.0.0.0", "::", "*"):
            continue
        try:
            ip_s = str(ipaddress.ip_address(h))
            if ip_s not in ip_list:
                ip_list.append(ip_s)
        except ValueError:
            continue
    return dns_list, ip_list


def _generate_ecdsa_p256_via_cryptography(
    dns_names: Sequence[str],
    ip_addrs: Sequence[str],
    *,
    validity_days: int = 365,
) -> Tuple[bytes, bytes]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    private_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "LAPO Local TeamHub"),
            x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0] if dns_names else "localhost"),
        ]
    )
    san_entries: List[x509.GeneralName] = [x509.DNSName(h) for h in dns_names]
    for ip_s in ip_addrs:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_s)))

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=max(1, int(validity_days))))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def _find_openssl_binary() -> Optional[str]:
    found = shutil.which("openssl")
    if found:
        return found
    if sys.platform == "win32":
        candidates = (
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "usr" / "bin" / "openssl.exe",
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "mingw64" / "bin" / "openssl.exe",
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Git" / "usr" / "bin" / "openssl.exe",
        )
        for cand in candidates:
            if cand.is_file():
                return str(cand)
    return None


def _generate_ecdsa_p256_via_mcp_venv(
    dns_names: Sequence[str],
    ip_addrs: Sequence[str],
    *,
    validity_days: int = 365,
) -> Tuple[bytes, bytes]:
    """Delegate ECDSA P-256 generation to `.venv_mcp` if GUI `.venv` lacks `cryptography`."""
    from lapo.mcp.manager import find_mcp_python

    mcp_py = find_mcp_python()
    if mcp_py is None or not mcp_py.is_file():
        raise FileNotFoundError(".venv_mcp Python interpreter not found.")
    try:
        if mcp_py.resolve() == Path(sys.executable).resolve():
            raise RuntimeError("Current interpreter is already .venv_mcp.")
    except OSError:
        pass
    repo_root = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix="lapo_tls_mcp_") as tmpdir:
        tmp = Path(tmpdir)
        script = (
            "import json, sys; from pathlib import Path; "
            "from lapo.team.tls import _generate_ecdsa_p256_via_cryptography; "
            "cfg = json.loads(sys.argv[1]); "
            "c, k = _generate_ecdsa_p256_via_cryptography(cfg['dns'], cfg['ips'], validity_days=cfg['days']); "
            "Path(cfg['cert']).write_bytes(c); Path(cfg['key']).write_bytes(k)"
        )
        cert_out = tmp / "server.crt"
        key_out = tmp / "server.key"
        arg_payload = json.dumps(
            {
                "dns": list(dns_names),
                "ips": list(ip_addrs),
                "days": max(1, int(validity_days)),
                "cert": str(cert_out),
                "key": str(key_out),
            }
        )
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "").strip()
        env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{existing_pp}" if existing_pp else str(repo_root)
        proc = subprocess.run(
            [str(mcp_py), "-c", script, arg_payload],
            capture_output=True,
            text=True,
            timeout=30,
            shell=False,
            env=env,
        )
        if proc.returncode != 0 or not cert_out.is_file() or not key_out.is_file():
            raise RuntimeError(f".venv_mcp cert generation failed: {(proc.stderr or proc.stdout).strip()}")
        return cert_out.read_bytes(), key_out.read_bytes()


def _generate_ecdsa_p256_via_openssl(
    dns_names: Sequence[str],
    ip_addrs: Sequence[str],
    *,
    validity_days: int = 365,
) -> Tuple[bytes, bytes]:
    openssl_bin = _find_openssl_binary()
    if not openssl_bin:
        raise FileNotFoundError("openssl binary not found on PATH.")
    san_items = [f"DNS:{h}" for h in dns_names] + [f"IP:{ip}" for ip in ip_addrs]
    san_line = ",".join(san_items)
    cn = dns_names[0] if dns_names else "localhost"
    with tempfile.TemporaryDirectory(prefix="lapo_tls_gen_") as tmpdir:
        tmp = Path(tmpdir)
        cfg_path = tmp / "openssl.cnf"
        cert_out = tmp / "server.crt"
        key_out = tmp / "server.key"
        cfg_path.write_text(
            "[req]\n"
            "distinguished_name = req_distinguished_name\n"
            "x509_extensions = v3_req\n"
            "prompt = no\n"
            "[req_distinguished_name]\n"
            "O = LAPO Local TeamHub\n"
            f"CN = {cn}\n"
            "[v3_req]\n"
            "basicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = serverAuth\n"
            f"subjectAltName = {san_line}\n",
            encoding="utf-8",
        )
        cmd = [
            openssl_bin,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-sha256",
            "-days",
            str(max(1, int(validity_days))),
            "-keyout",
            str(key_out),
            "-out",
            str(cert_out),
            "-config",
            str(cfg_path),
            "-extensions",
            "v3_req",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, shell=False)
        if proc.returncode != 0 or not cert_out.is_file() or not key_out.is_file():
            raise RuntimeError(f"openssl ECDSA P-256 cert generation failed: {(proc.stderr or proc.stdout).strip()}")
        return cert_out.read_bytes(), key_out.read_bytes()


def ensure_auto_tls_certificate(
    tls_dir: Optional[str | Path] = None,
    *,
    hostnames: Iterable[str] = (),
    ip_addresses: Iterable[str] = (),
    validity_days: int = 365,
    force_rotate: bool = False,
) -> TlsCertificateInfo:
    """
    Load an existing ECDSA P-256 TeamHub certificate or generate a new one atomically under `tls_dir`.

    When `force_rotate=True`, generates a fresh keypair & certificate (producing a brand-new SHA-256
    fingerprint so previously pinned clients must explicitly re-pin / re-pair).
    """
    target_dir = Path(tls_dir).expanduser().resolve() if tls_dir is not None else get_default_tls_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    _apply_strict_perms(target_dir, is_dir=True)

    cert_path = target_dir / "server.crt"
    key_path = target_dir / "server.key"
    meta_path = target_dir / "cert_meta.json"

    if not force_rotate and cert_path.is_file() and key_path.is_file():
        fp = compute_cert_der_sha256(cert_path)
        meta: Dict[str, Any] = {}
        if meta_path.is_file():
            try:
                loaded = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    meta = loaded
            except Exception:
                meta = {}
        return TlsCertificateInfo(
            cert_path=str(cert_path),
            key_path=str(key_path),
            sha256_fingerprint=fp,
            backend=str(meta.get("backend") or "existing"),
            hostnames=tuple(meta.get("hostnames") or ()),
            ip_addresses=tuple(meta.get("ip_addresses") or ()),
            created_utc=str(meta.get("created_utc") or ""),
        )

    dns_list, ip_list = _normalize_san_inputs(hostnames, ip_addresses)
    backend = ""
    cert_pem: bytes
    key_pem: bytes
    try:
        cert_pem, key_pem = _generate_ecdsa_p256_via_cryptography(dns_list, ip_list, validity_days=validity_days)
        backend = "cryptography_ecdsa_p256"
    except ImportError:
        try:
            cert_pem, key_pem = _generate_ecdsa_p256_via_mcp_venv(dns_list, ip_list, validity_days=validity_days)
            backend = "mcp_venv_cryptography_ecdsa_p256"
        except Exception as mcp_err:
            try:
                cert_pem, key_pem = _generate_ecdsa_p256_via_openssl(dns_list, ip_list, validity_days=validity_days)
                backend = "openssl_ecdsa_p256"
            except Exception as err:
                raise RuntimeError(
                    "Unable to generate ECDSA P-256 TLS certificate for --auto-tls: neither Python 'cryptography', "
                    f".venv_mcp ({mcp_err}), nor 'openssl' CLI ({err}) is available. "
                    "Install 'cryptography' (`pip install cryptography`) or supply --tls-cert/--tls-key."
                ) from err

    _atomic_write_bytes(key_path, key_pem)
    _atomic_write_bytes(cert_path, cert_pem)
    fp = compute_cert_der_sha256(cert_path)
    created_utc = utc_now_iso()
    meta_payload = {
        "schema_version": 1,
        "sha256_fingerprint": fp,
        "backend": backend,
        "hostnames": dns_list,
        "ip_addresses": ip_list,
        "created_utc": created_utc,
    }
    _atomic_write_bytes(meta_path, json.dumps(meta_payload, indent=2).encode("utf-8"))
    return TlsCertificateInfo(
        cert_path=str(cert_path),
        key_path=str(key_path),
        sha256_fingerprint=fp,
        backend=backend,
        hostnames=tuple(dns_list),
        ip_addresses=tuple(ip_list),
        created_utc=created_utc,
    )


def validate_team_transport_security(
    *,
    host: str,
    team_host_mode: bool,
    auto_tls: bool = False,
    tls_cert: Optional[str] = None,
    tls_key: Optional[str] = None,
    behind_tls_proxy: bool = False,
    trusted_proxy_ips: Sequence[str] = (),
) -> Tuple[bool, str]:
    """
    Enforce ADR §2.5 transport security policy for Team Host mode.

    Returns `(use_tls, effective_mode_label)` or raises `ValueError` on insecure configuration.
    """
    has_manual_tls = bool(tls_cert and tls_key)
    if bool(tls_cert) != bool(tls_key):
        raise ValueError("Both --tls-cert and --tls-key must be provided together.")
    if auto_tls and has_manual_tls:
        raise ValueError("Specify either --auto-tls OR --tls-cert/--tls-key, not both.")
    if behind_tls_proxy and (auto_tls or has_manual_tls):
        raise ValueError("--behind-tls-proxy cannot be combined with direct TLS termination flags.")

    if behind_tls_proxy:
        if not is_loopback_host(host):
            raise ValueError(
                f"--behind-tls-proxy permits HTTP binding STRICTLY on loopback (127.0.0.1 / ::1), "
                f"never on LAN/public host '{host}'."
            )
        cleaned_proxies = [str(ip).strip() for ip in (trusted_proxy_ips or ()) if str(ip).strip()]
        if not cleaned_proxies:
            raise ValueError(
                "--behind-tls-proxy requires at least one explicit trusted proxy IP (--allow-client-ip / trusted_proxy_ips)."
            )
        return False, "behind_tls_proxy_loopback"

    if auto_tls:
        return True, "auto_tls_ecdsa_p256"
    if has_manual_tls:
        if not Path(str(tls_cert)).is_file() or not Path(str(tls_key)).is_file():
            raise ValueError("Configured --tls-cert or --tls-key file does not exist.")
        return True, "manual_tls"

    if team_host_mode:
        raise ValueError(
            "Team Host mode requires TLS (--auto-tls or --tls-cert/--tls-key), "
            "or --behind-tls-proxy bound strictly to loopback with trusted proxy IPs. "
            "Plaintext HTTP on LAN/public interfaces is forbidden."
        )
    return False, "legacy_local_http"


def validate_llm_egress_endpoint(api_base_url: str, policy: str) -> Tuple[bool, str]:
    """
    Validate an inference endpoint URL against `llm_egress_policy` (ADR §2.1):
    - `local_only`: loopback only (`localhost`, `127.0.0.1`, `::1`).
    - `lan_private`: loopback + private RFC1918 / IPv6 ULA / link-local endpoints.
    - `any`: any valid http/https endpoint (requires explicit Owner opt-in).
    """
    pol = validate_llm_egress_policy(policy)
    raw = str(api_base_url or "").strip()
    if not raw:
        return False, "API base URL must not be empty."
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Unsupported endpoint scheme '{parsed.scheme}'."
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False, "API base URL is missing a hostname."

    if pol == LLM_EGRESS_ANY:
        return True, "Allowed by 'any' LLM egress policy (Owner opt-in)."

    if is_loopback_host(hostname):
        return True, "Allowed loopback inference endpoint."

    if pol == LLM_EGRESS_LOCAL_ONLY:
        return (
            False,
            f"Blocked by llm_egress_policy='local_only': host '{hostname}' is not loopback (127.0.0.1/localhost/::1).",
        )

    # lan_private: verify IP literal or resolved addresses are strictly private/loopback
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if ip_obj.is_private or ip_obj.is_loopback:
            return True, f"Allowed private LAN/VPN endpoint ({ip_obj})."
        return False, f"Blocked by llm_egress_policy='lan_private': IP '{ip_obj}' is public."
    except ValueError:
        # Hostname ending in .local / .lan / .internal can be checked via DNS if resolvable, else fail closed
        try:
            infos = socket.getaddrinfo(hostname, None)
            addrs = [ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos if info[4] and info[4][0]]
            if addrs and all(a.is_private or a.is_loopback for a in addrs):
                return True, f"Allowed private hostname '{hostname}'."
        except OSError:
            pass
        return (
            False,
            f"Blocked by llm_egress_policy='lan_private': host '{hostname}' is not a verified private LAN/VPN IP.",
        )


def probe_tls_certificate_sha256(
    host: str,
    port: int,
    *,
    timeout_s: float = 8.0,
    require_tls13: bool = True,
) -> Tuple[str, str]:
    """
    Perform a TLS handshake ONLY (sending zero HTTP bytes) and return `(der_sha256_hex, tls_version)`.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if require_tls13 and hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    elif hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    with socket.create_connection((host, int(port)), timeout=timeout_s) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
            if not der:
                raise ssl.SSLError("Remote peer did not present a TLS certificate.")
            return compute_der_sha256(der), str(tls_sock.version() or "")


class PinnedTlsHttpClient:
    """
    Strict Certificate-Pinned TLS 1.3 HTTP/1.1 client (Python stdlib only).

    Verifies `SHA-256(peer_cert_der) == expected_cert_sha256` using constant-time
    `hmac.compare_digest` IMMEDIATELY after TLS handshake and STRICTLY BEFORE sending
    any HTTP method, path, pairing token, or Bearer Authorization header.
    """

    def __init__(
        self,
        host: str,
        port: int,
        expected_cert_sha256: str,
        *,
        timeout_s: float = 12.0,
        require_tls13: bool = True,
    ) -> None:
        clean_pin = str(expected_cert_sha256 or "").strip().lower().replace(":", "")
        if len(clean_pin) != 64 or any(c not in "0123456789abcdef" for c in clean_pin):
            raise ValueError("expected_cert_sha256 must be a valid 64-character lowercase hex SHA-256 digest.")
        self.host = str(host).strip()
        self.port = int(port)
        self.expected_cert_sha256 = clean_pin
        self.timeout_s = max(1.0, float(timeout_s))
        self.require_tls13 = bool(require_tls13)

    def _open_pinned_connection(self) -> Tuple[http.client.HTTPSConnection, str, str]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if self.require_tls13 and hasattr(ssl, "TLSVersion"):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        elif hasattr(ssl, "TLSVersion"):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout_s, context=ctx)
        conn.connect()
        try:
            sock = conn.sock
            if sock is None or not hasattr(sock, "getpeercert"):
                raise ssl.SSLError("Failed to establish TLS socket.")
            der = sock.getpeercert(binary_form=True)
            if not der:
                raise ssl.SSLError("Server presented no certificate during TLS handshake.")
            observed = compute_der_sha256(der)
            if not hmac.compare_digest(observed, self.expected_cert_sha256):
                raise TlsPinMismatchError(self.expected_cert_sha256, observed)
            tls_ver = str(sock.version() or "")
            return conn, observed, tls_ver
        except Exception:
            conn.close()
            raise

    def request_json(
        self,
        method: str,
        path: str,
        *,
        body: Optional[Dict[str, Any]] = None,
        bearer_token: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, Any], str]:
        """
        Execute a JSON HTTP request ONLY after peer cert pin verification succeeds.
        Returns `(status_code, parsed_json_dict, tls_version)`.
        """
        conn, _observed_pin, tls_ver = self._open_pinned_connection()
        try:
            headers: Dict[str, str] = {"Accept": "application/json"}
            if extra_headers:
                headers.update(extra_headers)
            if bearer_token and str(bearer_token).strip():
                headers["Authorization"] = f"Bearer {str(bearer_token).strip()}"
            payload_bytes: Optional[bytes] = None
            if body is not None:
                payload_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
                headers["Content-Type"] = "application/json"
                headers["Content-Length"] = str(len(payload_bytes))
            conn.request(str(method).upper(), path, body=payload_bytes, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace").strip()
            try:
                parsed = json.loads(raw) if raw else {}
                if not isinstance(parsed, dict):
                    parsed = {"raw": parsed}
            except ValueError:
                parsed = {"ok": False, "error": raw or f"HTTP {resp.status}"}
            return int(resp.status), parsed, tls_ver
        finally:
            conn.close()
