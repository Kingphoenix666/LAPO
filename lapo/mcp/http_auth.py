"""
Pure ASGI authentication and IP-allowlist middleware for LAPO Remote MCP (Streamable HTTP).

Security design:
- Zero third-party dependencies (importable in main Python >= 3.10 environment).
- Constant-time Bearer token verification (hmac.compare_digest) with room to plug OAuth/JWT later.
- Optional client-IP allowlist (e.g., restrict Windows port 8765 strictly to the WSL Nginx IP).
- Minimal /healthz liveness probe without exposing workspace paths or secrets.
"""

from __future__ import annotations

import hmac
import json
import logging
import secrets
import socket
from typing import Any, Awaitable, Callable, Iterable, List, Optional, Sequence, Set

from lapo.mcp.identities import (
    DEFAULT_ADMIN_PERMISSIONS,
    McpIdentityRegistry,
    McpPrincipal,
    make_builtin_principal,
    reset_current_mcp_principal,
    set_current_mcp_principal,
)

logger = logging.getLogger('lapo.mcp.http')

_LOOPBACK_IPS = frozenset({'127.0.0.1', '::1'})
_WILDCARD_IPS = frozenset({'', '0.0.0.0', '::', '*'})
# Any occurrence of these reverse-proxy / CDN headers (even empty or duplicated)
# MUST disable implicit Local Owner auto-admin (fail-closed).
_PROXY_FORWARDING_HEADERS = frozenset({
    b"x-forwarded-for",
    b"forwarded",
    b"x-real-ip",
    b"cf-connecting-ip",
    b"cf-ray",
    b"true-client-ip",
    b"x-forwarded-host",
    b"x-forwarded-proto",
    b"via",
})


def _normalize_ip(raw: str) -> str:
    """Normalize IPv4/IPv6 strings (strip brackets, zone IDs, and ::ffff: prefix)."""
    ip = str(raw or "").strip().lower().strip("[]")
    if "%" in ip:
        ip = ip.split("%", 1)[0]
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    return ip


def _detect_local_machine_ips() -> frozenset[str]:
    """Return loopback + all IPv4/IPv6 addresses assigned to this host's own network interfaces."""
    found: Set[str] = set(_LOOPBACK_IPS)
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            sockaddr = info[4]
            if sockaddr and sockaddr[0]:
                norm = _normalize_ip(str(sockaddr[0]))
                if norm and norm not in _WILDCARD_IPS:
                    found.add(norm)
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            lan_ip = _normalize_ip(s.getsockname()[0])
            if lan_ip and lan_ip not in _WILDCARD_IPS:
                found.add(lan_ip)
    except OSError:
        pass
    return frozenset(found)


def _make_local_owner_principal() -> McpPrincipal:
    """Authoritative admin identity for direct same-machine requests from the machine owner."""
    return McpPrincipal(
        actor_id="local:owner",
        role="admin",
        display_name="Local Owner (Admin)",
        provider_hint="local",
        permissions=DEFAULT_ADMIN_PERMISSIONS,
        session_id="local-owner-loopback",
        is_legacy_token=False,
    )


def _has_any_header(scope: dict[str, Any], target_names: frozenset[bytes]) -> bool:
    """Return True if ANY occurrence of any header in `target_names` exists (even if empty)."""
    for raw_k, _ in scope.get("headers") or ():
        if raw_k.lower() in target_names:
            return True
    return False


def _extract_all_headers(scope: dict[str, Any], target_name: bytes) -> List[str]:
    """Return all decoded values for `target_name` across the entire ASGI headers list."""
    values: List[str] = []
    for raw_k, raw_v in scope.get("headers") or ():
        if raw_k.lower() == target_name:
            values.append(raw_v.decode("latin-1", errors="ignore").strip())
    return values


def _is_direct_local_owner_request(
    scope: dict[str, Any],
    client_ip: str,
    local_machine_ips: frozenset[str],
) -> bool:
    """
    Return True only when the TCP peer is this exact machine (loopback OR one of this host's
    own local interface IPs, e.g., 192.168.1.2) AND zero reverse-proxy/CDN forwarding headers
    are present anywhere in the ASGI headers list (fail-closed even on empty or duplicate fields).
    """
    if _has_any_header(scope, _PROXY_FORWARDING_HEADERS):
        return False
    norm_client = _normalize_ip(client_ip)
    if not norm_client or norm_client in _WILDCARD_IPS:
        return False
    if norm_client in local_machine_ips:
        return True
    server = scope.get("server")
    if isinstance(server, (tuple, list)) and server and server[0]:
        norm_server = _normalize_ip(str(server[0]))
        if norm_server and norm_server not in _WILDCARD_IPS and norm_client == norm_server:
            return True
    return False

ASGIApp = Callable[[dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]], Awaitable[None]]


def generate_bearer_token() -> str:
    """Generate a high-entropy URL-safe Bearer token (256 bits)."""
    return secrets.token_urlsafe(32)


def is_loopback_host(host: str) -> bool:
    h = str(host or '').strip().lower().strip('[]')
    return h in ('127.0.0.1', 'localhost', '::1')


async def _send_json(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status: int,
    payload: dict[str, Any],
    *,
    extra_headers: Optional[Sequence[tuple[bytes, bytes]]] = None,
    head_only: bool = False,
) -> None:
    body = b"" if head_only else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers: List[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({
        "type": "http.response.start",
        "status": int(status),
        "headers": headers,
    })
    await send({
        "type": "http.response.body",
        "body": body,
        "more_body": False,
    })


def _extract_header(scope: dict[str, Any], target_name: bytes) -> str:
    for raw_k, raw_v in scope.get("headers") or ():
        if raw_k.lower() == target_name:
            return raw_v.decode("latin-1", errors="ignore").strip()
    return ""


class BearerTokenAuthMiddleware:
    """Pure ASGI middleware enforcing client IP allowlist and multi-identity Bearer token auth."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        tokens: Iterable[str] = (),
        identity_registry: Optional[McpIdentityRegistry] = None,
        default_unauth_principal: Optional[McpPrincipal] = None,
        legacy_token_principal: Optional[McpPrincipal] = None,
        require_auth: bool = True,
        allow_legacy_tokens: bool = True,
        local_owner_auto_admin: bool = False,
        local_owner_ips: Iterable[str] = (),
        allowed_client_ips: Iterable[str] = (),
        public_paths: Iterable[str] = (),
        health_path: str = '/healthz',
        version: str = '',
    ) -> None:
        self.app = app
        self.tokens: tuple[str, ...] = tuple(str(t).strip() for t in tokens if str(t).strip())
        self.identity_registry: Optional[McpIdentityRegistry] = identity_registry
        self.default_unauth_principal: Optional[McpPrincipal] = default_unauth_principal
        self._legacy_principal: McpPrincipal = (
            legacy_token_principal
            if legacy_token_principal is not None
            else make_builtin_principal(
                "external_mcp_client",
                session_id="legacy-http-client",
                is_legacy_token=True,
            )
        )
        self.require_auth: bool = bool(require_auth)
        self.allow_legacy_tokens: bool = bool(allow_legacy_tokens)
        self.local_owner_auto_admin: bool = bool(local_owner_auto_admin)
        self._local_owner_principal: McpPrincipal = _make_local_owner_principal()
        extra_local = frozenset(_normalize_ip(ip) for ip in (local_owner_ips or ()) if _normalize_ip(ip))
        self._local_owner_ips: frozenset[str] = _detect_local_machine_ips() | extra_local
        self.allowed_client_ips: frozenset[str] = frozenset(
            str(ip).strip() for ip in allowed_client_ips if str(ip).strip()
        )
        self.public_paths: frozenset[str] = frozenset(
            "/" + str(p).strip().lstrip("/") for p in (public_paths or ()) if str(p).strip()
        )
        self.health_path: str = health_path
        self.version: str = str(version)

    def _authenticate_bearer(self, auth_header: str, *, is_direct_loopback: bool = False) -> Optional[McpPrincipal]:
        if not auth_header:
            return None
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        provided = parts[1].strip()
        if not provided:
            return None
        # Explicit multi-identity Vault tokens (e.g. observer:gpt, scoped admin) ALWAYS keep their
        # exact restricted identity — even on 127.0.0.1.
        if self.identity_registry is not None:
            matched = self.identity_registry.authenticate_token(provided)
            if matched is not None:
                return matched
        if self.allow_legacy_tokens and self.tokens and any(
            hmac.compare_digest(provided, expected) for expected in self.tokens
        ):
            if self.local_owner_auto_admin and is_direct_loopback:
                return self._local_owner_principal
            return self._legacy_principal if self._legacy_principal.is_active() else None
        return None

    def _is_valid_bearer(self, auth_header: str) -> bool:
        return self._authenticate_bearer(auth_header) is not None

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "")
        method = str(scope.get("method") or "GET").upper()
        client = scope.get("client")
        client_ip = str(client[0]) if isinstance(client, (tuple, list)) and client else ""
        xff_values = [v for v in _extract_all_headers(scope, b"x-forwarded-for") if v]
        xff = ", ".join(xff_values)

        if self.allowed_client_ips and client_ip not in self.allowed_client_ips:
            logger.warning("Blocked HTTP MCP request from disallowed IP=%s path=%s", client_ip, path)
            await _send_json(
                send,
                403,
                {"error": "forbidden", "detail": "Client IP is not permitted by LAPO MCP policy."},
                head_only=(method == "HEAD"),
            )
            return

        if path == self.health_path and method in ("GET", "HEAD"):
            await _send_json(
                send,
                200,
                {
                    "status": "ok",
                    "service": "lapo-mcp-server",
                    "version": self.version,
                    "auth_required": self.require_auth,
                },
                head_only=(method == "HEAD"),
            )
            return

        if path in self.public_paths and method == "POST":
            scope["lapo_mcp_principal"] = None
            ctx_token = set_current_mcp_principal(None)
            try:
                await self.app(scope, receive, send)
            finally:
                reset_current_mcp_principal(ctx_token)
            return

        auth_headers = _extract_all_headers(scope, b"authorization")
        direct_local_owner = _is_direct_local_owner_request(scope, client_ip, self._local_owner_ips)
        principal: Optional[McpPrincipal] = None
        if self.require_auth:
            if len(auth_headers) == 1 and auth_headers[0]:
                principal = self._authenticate_bearer(auth_headers[0], is_direct_loopback=direct_local_owner)
            elif len(auth_headers) == 0 and self.local_owner_auto_admin and direct_local_owner:
                # Machine owner connecting directly from this PC (127.0.0.1 / ::1 / own LAN IP)
                # with zero proxy/forwarding headers and zero Authorization headers.
                principal = self._local_owner_principal
            # Empty or duplicate Authorization headers fail closed (401) and never fall back to local:owner.
            if principal is None:
                logger.warning("Unauthorized MCP HTTP request from IP=%s xff=%s path=%s", client_ip, xff or "-", path)
                await _send_json(
                    send,
                    401,
                    {"error": "unauthorized", "detail": "Valid Authorization: Bearer <token> header required."},
                    extra_headers=[(b"www-authenticate", b'Bearer realm="lapo-mcp"')],
                    head_only=(method == "HEAD"),
                )
                return
        else:
            if len(auth_headers) == 1 and auth_headers[0]:
                principal = (
                    self._authenticate_bearer(auth_headers[0], is_direct_loopback=direct_local_owner)
                    or self.default_unauth_principal
                )
            elif len(auth_headers) == 0:
                principal = (
                    (self._local_owner_principal if (self.local_owner_auto_admin and direct_local_owner) else None)
                    or self.default_unauth_principal
                )
            else:
                principal = self.default_unauth_principal

        actor_label = principal.actor_id if principal is not None else "anonymous"
        role_label = principal.role if principal is not None else "none"
        logger.info(
            "MCP HTTP %s %s actor=%s role=%s client=%s xff=%s",
            method,
            path,
            actor_label,
            role_label,
            client_ip or "-",
            xff or "-",
        )
        scope["lapo_mcp_principal"] = principal
        ctx_token = set_current_mcp_principal(principal)
        try:
            await self.app(scope, receive, send)
        finally:
            reset_current_mcp_principal(ctx_token)
