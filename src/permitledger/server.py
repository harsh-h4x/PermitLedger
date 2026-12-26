"""Optional stdio MCP adapter. Direct text only; no file capability."""
from typing import Literal

from .core import AuditInputError, audit_text


def main() -> None:
    try:
        from mcp.server.fastmcp import FastMCP
        from mcp.types import ToolAnnotations
    except ImportError:
        raise SystemExit("Install the optional mcp extra to use this adapter") from None
    server = FastMCP("PermitLedger")

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def audit_events(events: str, input_format: Literal["json", "jsonl"] = "jsonl") -> dict:
        """Audit sanitized approval/export text. Returns fixed codes and counts, never executes actions."""
        try:
            return audit_text(events, input_format)
        except AuditInputError as exc:
            return exc.as_dict()

    server.run(transport="stdio")


if __name__ == "__main__":
    main()
