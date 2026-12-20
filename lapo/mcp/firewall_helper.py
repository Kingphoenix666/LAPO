"""
Cross-platform TCP port availability checker, one-shot firewall rule helper
(Windows netsh via UAC / Linux ufw & firewall-cmd via pkexec), and Nginx
reverse-proxy snippet generator for LAPO v1.6.0 MCP Server.

Security design:
- Zero third-party dependencies (runs in LAPO's main Python >= 3.10 environment).
- LAPO itself NEVER runs elevated; elevation is requested strictly one-shot when
  the user explicitly confirms adding/removing a firewall rule.
- Port is strictly validated as an integer in [1024, 65535] to eliminate any
  command-injection surface.
- Windows rules are scoped to `profile=private` (never opened on Public networks).
"""

from __future__ import annotations

import ctypes
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass
from typing import Callable, Optional, Tuple


RULE_NAME_PREFIX = "LAPO-MCP-TCP-"


def validate_tcp_port(port: int) -> int:
    """Validate and return an unprivileged TCP port in [1024, 65535]."""
    if isinstance(port, bool):
        raise ValueError("TCP port must be an integer between 1024 and 65535.")
    try:
        p = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid TCP port '{port}'. Must be an integer between 1024 and 65535.") from exc
    if not (1024 <= p <= 65535):
        raise ValueError(f"TCP port {p} out of allowed range (1024..65535).")
    return p


def firewall_rule_name(port: int) -> str:
    """Canonical deterministic firewall rule name for a given MCP TCP port."""
    return f"{RULE_NAME_PREFIX}{validate_tcp_port(port)}"


def check_port_available(host: str, port: int) -> Tuple[bool, str]:
    """
    Probe whether `(host, port)` can be bound for TCP listening right now.
    Returns `(True, "available")` or `(False, "<diagnostic message>")`.
    """
    p = validate_tcp_port(port)
    bind_host = (host or "127.0.0.1").strip() or "127.0.0.1"
    family = socket.AF_INET6 if ":" in bind_host and bind_host != "0.0.0.0" else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if sys.platform != "win32":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        else:
            # On Windows, SO_EXCLUSIVEADDRUSE ensures we accurately detect an already-bound port.
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((bind_host, p))
        return True, "available"
    except OSError as err:
        return False, f"Port {p} on '{bind_host}' is unavailable: {err}"
    finally:
        try:
            sock.close()
        except Exception:
            pass


def detect_local_lan_ip() -> str:
    """Best-effort detection of the host's primary private LAN IPv4 address (no packets sent)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "127.0.0.1"


@dataclass(frozen=True)
class FirewallPlan:
    platform: str
    tool: str
    rule_name: str
    port: int
    action: str  # "allow" | "remove"
    supported: bool
    requires_elevation: bool
    manual_command: str
    argv: Tuple[str, ...] = ()
    note: str = ""


@dataclass(frozen=True)
class FirewallResult:
    ok: bool
    plan: FirewallPlan
    message: str
    dry_run: bool = False


def plan_firewall_rule(
    port: int,
    *,
    action: str = "allow",
    platform_name: Optional[str] = None,
    which_fn: Optional[Callable[[str], Optional[str]]] = None,
) -> FirewallPlan:
    """
    Build a deterministic, injection-safe OS firewall plan for opening or removing
    an inbound TCP rule for the LAPO MCP Server port.
    """
    p = validate_tcp_port(port)
    act = str(action or "allow").strip().lower()
    if act not in ("allow", "remove"):
        raise ValueError(f"Invalid firewall action '{action}'. Must be 'allow' or 'remove'.")

    plat = (platform_name or sys.platform).lower()
    which = which_fn or shutil.which
    rule = firewall_rule_name(p)

    if plat.startswith("win"):
        if act == "allow":
            args = (
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule}",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                f"localport={p}",
                "profile=private",
            )
            manual = (
                f'netsh advfirewall firewall add rule name="{rule}" '
                f"dir=in action=allow protocol=TCP localport={p} profile=private"
            )
        else:
            args = (
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={rule}",
                "protocol=TCP",
                f"localport={p}",
            )
            manual = f'netsh advfirewall firewall delete rule name="{rule}" protocol=TCP localport={p}'
        return FirewallPlan(
            platform="win32",
            tool="netsh",
            rule_name=rule,
            port=p,
            action=act,
            supported=True,
            requires_elevation=True,
            manual_command=manual,
            argv=("netsh",) + args,
            note="Scoped to Windows Private network profile only via one-shot UAC elevation.",
        )

    if plat.startswith("linux"):
        ufw_bin = which("ufw")
        if ufw_bin:
            if act == "allow":
                argv = (ufw_bin, "allow", f"{p}/tcp", "comment", rule)
                manual = f'sudo ufw allow {p}/tcp comment "{rule}"'
            else:
                argv = (ufw_bin, "delete", "allow", f"{p}/tcp")
                manual = f"sudo ufw delete allow {p}/tcp"
            return FirewallPlan(
                platform="linux",
                tool="ufw",
                rule_name=rule,
                port=p,
                action=act,
                supported=True,
                requires_elevation=True,
                manual_command=manual,
                argv=argv,
                note="Uses UFW via PolicyKit (pkexec) when available, or run manual command with sudo.",
            )

        fwcmd_bin = which("firewall-cmd")
        if fwcmd_bin:
            flag = "--add-port" if act == "allow" else "--remove-port"
            argv = (fwcmd_bin, "--permanent", f"{flag}={p}/tcp")
            manual = f"sudo firewall-cmd --permanent {flag}={p}/tcp && sudo firewall-cmd --reload"
            return FirewallPlan(
                platform="linux",
                tool="firewall-cmd",
                rule_name=rule,
                port=p,
                action=act,
                supported=True,
                requires_elevation=True,
                manual_command=manual,
                argv=argv,
                note="Uses firewalld via PolicyKit (pkexec) when available, followed by reload.",
            )

        return FirewallPlan(
            platform="linux",
            tool="none",
            rule_name=rule,
            port=p,
            action=act,
            supported=False,
            requires_elevation=True,
            manual_command=f"sudo ufw allow {p}/tcp  # or configure nftables/iptables manually",
            argv=(),
            note="Neither ufw nor firewall-cmd was detected in PATH.",
        )

    return FirewallPlan(
        platform=plat,
        tool="manual",
        rule_name=rule,
        port=p,
        action=act,
        supported=False,
        requires_elevation=True,
        manual_command=f"# Allow inbound TCP port {p} in your OS firewall settings.",
        argv=(),
        note="Automatic firewall rule management is currently implemented for Windows and Linux.",
    )


def apply_firewall_rule(
    port: int,
    *,
    action: str = "allow",
    dry_run: bool = False,
) -> FirewallResult:
    """
    Execute a one-shot OS firewall rule change without elevating the main LAPO process.
    Set `dry_run=True` to preview the exact plan without invoking any OS command.
    """
    plan = plan_firewall_rule(port, action=action)
    if dry_run:
        return FirewallResult(
            ok=plan.supported,
            plan=plan,
            message=f"[DRY-RUN] Planned {plan.action} rule '{plan.rule_name}' via {plan.tool}.",
            dry_run=True,
        )

    if not plan.supported:
        return FirewallResult(
            ok=False,
            plan=plan,
            message=f"Automatic firewall configuration unavailable ({plan.note}). Run manually:\n{plan.manual_command}",
        )

    if plan.platform == "win32":
        netsh_params = " ".join(plan.argv[1:])
        try:
            rc = int(
                ctypes.windll.shell32.ShellExecuteW(  # type: ignore[attr-defined]
                    None,
                    "runas",
                    "netsh.exe",
                    netsh_params,
                    None,
                    0,  # SW_HIDE
                )
            )
            if rc > 32:
                return FirewallResult(
                    ok=True,
                    plan=plan,
                    message=f"UAC accepted: Windows Firewall rule '{plan.rule_name}' ({plan.action}) submitted.",
                )
            return FirewallResult(
                ok=False,
                plan=plan,
                message=(
                    f"Windows UAC elevation was canceled or failed (code={rc}). "
                    f"You can run manually in an Admin terminal:\n{plan.manual_command}"
                ),
            )
        except Exception as err:
            return FirewallResult(
                ok=False,
                plan=plan,
                message=f"Failed to invoke Windows UAC elevation: {err}\nManual command:\n{plan.manual_command}",
            )

    if plan.platform == "linux":
        pkexec_bin = shutil.which("pkexec")
        if not pkexec_bin:
            return FirewallResult(
                ok=False,
                plan=plan,
                message=f"'pkexec' not found for GUI elevation. Run manually:\n{plan.manual_command}",
            )
        try:
            proc = subprocess.run(
                [pkexec_bin, *plan.argv],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if proc.returncode != 0:
                err_txt = (proc.stderr or proc.stdout or "").strip()
                return FirewallResult(
                    ok=False,
                    plan=plan,
                    message=f"Firewall command failed (exit={proc.returncode}): {err_txt}",
                )
            if plan.tool == "firewall-cmd":
                subprocess.run(
                    [pkexec_bin, plan.argv[0], "--reload"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            return FirewallResult(
                ok=True,
                plan=plan,
                message=f"Linux firewall rule '{plan.rule_name}' ({plan.action}) applied via {plan.tool}.",
            )
        except Exception as err:
            return FirewallResult(
                ok=False,
                plan=plan,
                message=f"Failed to execute pkexec firewall command: {err}",
            )

    return FirewallResult(
        ok=False,
        plan=plan,
        message=f"Unsupported platform '{plan.platform}'. Manual command:\n{plan.manual_command}",
    )


def generate_nginx_snippet(
    *,
    upstream_host: str,
    port: int,
    path: str = "/mcp",
    server_name: str = "mcp.example.com",
) -> str:
    """Generate a ready-to-paste Nginx reverse-proxy location block for Streamable HTTP MCP."""
    p = validate_tcp_port(port)
    norm_path = str(path or "/mcp").strip()
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    host = (upstream_host or "127.0.0.1").strip()
    if host in ("0.0.0.0", "::"):
        host = detect_local_lan_ip()
    return (
        f"# LAPO v1.6.0 MCP Streamable HTTP Reverse Proxy ({server_name})\n"
        f"location {norm_path} {{\n"
        f"    proxy_pass http://{host}:{p}{norm_path};\n"
        f"    proxy_http_version 1.1;\n"
        f"    proxy_buffering off;\n"
        f"    proxy_cache off;\n"
        f"    proxy_read_timeout 3600s;\n"
        f"    proxy_send_timeout 3600s;\n"
        f"    proxy_set_header Host $host;\n"
        f"    proxy_set_header X-Real-IP $remote_addr;\n"
        f"    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        f"    proxy_set_header X-Forwarded-Proto $scheme;\n"
        f"}}\n"
    )