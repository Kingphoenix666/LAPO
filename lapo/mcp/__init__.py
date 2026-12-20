"""LAPO v1.6.0 MCP Server package (thin standard gateway over LAPO Core)."""

from __future__ import annotations

from typing import Any

__all__ = [
    "LAPO_MCP_CONTRACT_VERSION",
    "MCP_V160_TOOL_NAMES",
    "LapoMcpService",
    "McpRuleProfile",
    "McpWorkspaceEntry",
    "MultiWorkspaceMcpRegistry",
    "CredentialRecord",
    "CredentialStore",
    "McpPrincipal",
    "McpIdentityRegistry",
    "ObserverSessionRegistry",
]


def __getattr__(name: str) -> Any:
    """Lazy-export package symbols to avoid circular imports when `lapo.config` imports `lapo.mcp.policies`."""
    if name in ("LAPO_MCP_CONTRACT_VERSION", "MCP_V160_TOOL_NAMES", "LapoMcpService"):
        from lapo.mcp import service

        return getattr(service, name)
    if name in ("McpRuleProfile", "McpWorkspaceEntry"):
        from lapo.mcp import policies

        return getattr(policies, name)
    if name == "MultiWorkspaceMcpRegistry":
        from lapo.mcp import registry

        return getattr(registry, name)
    if name in ("CredentialRecord", "CredentialStore"):
        from lapo.mcp import credentials

        return getattr(credentials, name)
    if name in ("McpPrincipal", "McpIdentityRegistry", "ObserverSessionRegistry"):
        from lapo.mcp import identities

        return getattr(identities, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")