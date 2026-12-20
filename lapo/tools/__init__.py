"""Workspace file tools and inline file-block extraction.

Heavy workspace execution classes are imported lazily so importing lightweight
helpers (for example tool schemas from the review journal) does not initialize
the full core/workspace dependency graph and create circular imports.
"""

from lapo.tools.inline_file_writer import (
    ExtractedFileBlock,
    ExtractedToolCall,
    extract_inline_file_blocks,
    extract_text_tool_calls,
)

__all__ = [
    "ExtractedFileBlock",
    "ExtractedToolCall",
    "extract_inline_file_blocks",
    "extract_text_tool_calls",
    "TOOLS_SCHEMA",
    "WorkspaceTools",
]


def __getattr__(name: str):
    if name in {"TOOLS_SCHEMA", "WorkspaceTools"}:
        from lapo.tools.workspace_tools import TOOLS_SCHEMA, WorkspaceTools

        globals()["TOOLS_SCHEMA"] = TOOLS_SCHEMA
        globals()["WorkspaceTools"] = WorkspaceTools
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")