"""
Stdlib-only Live TLS 1.3 HTTPS-to-ASGI Bridge for LAPO TeamHub Smoke Tests.

Wraps LAPO's UNMODIFIED ASGI middleware stack (`BearerTokenAuthMiddleware` ->
`ActivitySseRouter` -> fallback inner app) inside a real multi-threaded Python
`ThreadingHTTPServer` socket protected by ECDSA P-256 TLS 1.3 (`ssl.TLSVersion.TLSv1_3`).

Zero third-party dependencies (`uvicorn` or `mcp` SDK are NOT required for `--mode sim`),
while exercising real OS TCP sockets, real TLS 1.3 handshakes, real DER SHA-256 pinning,
and real HTTP/1.1 requests & responses.
"""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit


async def _fallback_inner_app(scope: Dict[str, Any], _receive: Any, send: Any) -> None:
    """Minimal ASGI fallback representing a healthy `/mcp` endpoint behind TeamHub auth."""
    principal = scope.get("lapo_mcp_principal")
    body = json.dumps(
        {
            "ok": True,
            "path": scope.get("path"),
            "actor_id": getattr(principal, "actor_id", None),
            "role": getattr(principal, "role", None),
        },
        ensure_ascii=False,
    ).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


class _TlsThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: Any,
        *,
        ssl_context: ssl.SSLContext,
    ) -> None:
        super().__init__(server_address, handler_cls)
        self._ssl_context = ssl_context

    def get_request(self) -> Tuple[Any, Any]:
        newsock, fromaddr = self.socket.accept()
        try:
            tls_sock = self._ssl_context.wrap_socket(newsock, server_side=True)
            return tls_sock, fromaddr
        except Exception:
            try:
                newsock.close()
            except Exception:
                pass
            raise


def _make_asgi_bridge_handler(asgi_app: Any, bind_host: str, bind_port: int):
    class _AsgiHttpsHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def _dispatch(self, method: str) -> None:
            raw_len = int(self.headers.get("Content-Length") or "0")
            req_body = self.rfile.read(raw_len) if raw_len > 0 else b""
            parts = urlsplit(self.path)
            raw_headers: List[Tuple[bytes, bytes]] = []
            for k, v in self.headers.items():
                raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

            scope: Dict[str, Any] = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": method.upper(),
                "scheme": "https",
                "path": parts.path or "/",
                "query_string": (parts.query or "").encode("latin-1"),
                "headers": raw_headers,
                "client": (self.client_address[0], int(self.client_address[1])),
                "server": (bind_host, bind_port),
            }

            sent_req = False
            resp_status = 500
            resp_headers: List[Tuple[bytes, bytes]] = []
            resp_chunks: List[bytes] = []

            async def _receive() -> Dict[str, Any]:
                nonlocal sent_req
                if not sent_req:
                    sent_req = True
                    return {"type": "http.request", "body": req_body, "more_body": False}
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(msg: Dict[str, Any]) -> None:
                nonlocal resp_status, resp_headers
                mtype = msg.get("type")
                if mtype == "http.response.start":
                    resp_status = int(msg.get("status") or 200)
                    resp_headers = list(msg.get("headers") or [])
                elif mtype == "http.response.body":
                    chunk = msg.get("body") or b""
                    if chunk:
                        resp_chunks.append(chunk)

            try:
                asyncio.run(asgi_app(scope, _receive, _send))
            except Exception as exc:
                err_body = json.dumps({"ok": False, "error": f"ASGI bridge error: {exc}"}).encode("utf-8")
                self.send_response(500)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(err_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(err_body)
                return

            full_body = b"".join(resp_chunks)
            self.send_response(resp_status)
            has_cl = False
            for hk, hv in resp_headers:
                k_str = hk.decode("latin-1", errors="ignore")
                v_str = hv.decode("latin-1", errors="ignore")
                if k_str.lower() == "content-length":
                    has_cl = True
                if k_str.lower() == "connection":
                    continue
                self.send_header(k_str, v_str)
            if not has_cl:
                self.send_header("Content-Length", str(len(full_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if method.upper() != "HEAD" and full_body:
                self.wfile.write(full_body)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_HEAD(self) -> None:  # noqa: N802
            self._dispatch("HEAD")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch("DELETE")

    return _AsgiHttpsHandler


class LocalTlsTeamHubServer:
    """Context-managed live TLS 1.3 server hosting an unmodified LAPO TeamHub ASGI stack."""

    def __init__(
        self,
        asgi_app: Any,
        *,
        cert_path: str,
        key_path: str,
        host: str = "127.0.0.1",
        port: int = 0,
        require_tls13: bool = True,
    ) -> None:
        self.asgi_app = asgi_app
        self.cert_path = str(cert_path)
        self.key_path = str(key_path)
        self.host = str(host or "127.0.0.1")
        self.requested_port = int(port)
        self.require_tls13 = bool(require_tls13)
        self._httpd: Optional[_TlsThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._httpd is None:
            return self.requested_port
        return int(self._httpd.server_address[1])

    def start(self) -> "LocalTlsTeamHubServer":
        if self._httpd is not None:
            return self
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if self.require_tls13 and hasattr(ssl, "TLSVersion"):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        elif hasattr(ssl, "TLSVersion"):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=self.cert_path, keyfile=self.key_path)

        # Bind with temporary placeholder handler, then bind port into handler closure
        tmp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            tmp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tmp_sock.bind((self.host, self.requested_port))
            chosen_port = int(tmp_sock.getsockname()[1])
        finally:
            tmp_sock.close()

        handler_cls = _make_asgi_bridge_handler(self.asgi_app, self.host, chosen_port)
        self._httpd = _TlsThreadingHTTPServer((self.host, chosen_port), handler_cls, ssl_context=ctx)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.08},
            name=f"LAPO-TeamSmoke-TLS-{chosen_port}",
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

    def __enter__(self) -> "LocalTlsTeamHubServer":
        return self.start()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()
