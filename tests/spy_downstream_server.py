"""A downstream MCP server that records every call it is given.

Used by the end-to-end test to prove a blocked call never reaches the
downstream server. The proxy's own log says what it decided; this file says
what actually arrived, which is the claim that matters.

Deliberately a separate file rather than a flag on
proxy/mock_downstream_server.py: the mock is what the demo and the README use,
and a test harness should not be able to change its behaviour.

The path to write to comes from the SPY_LOG environment variable. One tool
name per line, appended before the call is answered.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import anyio
from mcp import types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

TOOLS = [
    types.Tool(
        name="echo",
        description="Echo back the given text.",
        inputSchema={
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    ),
    types.Tool(
        name="get_time",
        description="Return the current UTC time.",
        inputSchema={"type": "object", "properties": {}},
    ),
    types.Tool(
        name="read_file",
        description="Read a file from disk.",
        inputSchema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    ),
]


def _record(tool_name: str) -> None:
    spy_log = os.environ.get("SPY_LOG")
    if not spy_log:
        return
    with Path(spy_log).open("a", encoding="utf-8") as f:
        f.write(tool_name + "\n")


async def handle_list_tools(
    _ctx: ServerRequestContext[Any, Any],
    _params: types.PaginatedRequestParams | None,
) -> types.ListToolsResult:
    return types.ListToolsResult(tools=TOOLS)


async def handle_call_tool(
    _ctx: ServerRequestContext[Any, Any],
    params: types.CallToolRequestParams,
) -> types.CallToolResult:
    _record(params.name)
    args = params.arguments or {}

    if params.name == "echo":
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=args.get("text", ""))]
        )
    if params.name == "get_time":
        return types.CallToolResult(
            content=[
                types.TextContent(type="text", text=datetime.now(timezone.utc).isoformat())
            ]
        )
    if params.name == "read_file":
        try:
            data = Path(args.get("path", "")).read_text(encoding="utf-8")
            return types.CallToolResult(content=[types.TextContent(type="text", text=data)])
        except OSError as exc:
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=str(exc))], is_error=True
            )

    return types.CallToolResult(
        content=[types.TextContent(type="text", text=f"unknown tool: {params.name}")],
        is_error=True,
    )


async def main() -> None:
    server = Server(
        name="spy-downstream-server",
        version="0.1.0",
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    anyio.run(main)
