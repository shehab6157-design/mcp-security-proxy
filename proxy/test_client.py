"""Dev-only smoke test: acts as the AI agent and drives the proxy over stdio.

Shows both halves of what the gate does in one run: a call that is allowed and
forwarded, and a call that is blocked and never reaches the downstream server.

    venv/bin/python3 -m tools.lock_task     # first, lock a task
    venv/bin/python3 -m proxy.test_client

Neither outcome depends on detector/baseline.json or on the hour of day: the
allowed call is an ordinary tool inside the task, and the blocked call is
refused by a hard rule that runs before the baseline is ever read. A missing
baseline only skips the signal check, and says so in the log.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import anyio
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from proxy.task_lock import TASK_LOCK_PATH, guard_home

CONFIG = "config/proxy_config.yaml"


def describe(label: str, result) -> None:
    text = result.content[0].text if result.content else ""
    verdict = "BLOCKED" if result.is_error else "allowed"
    print(f"\n  {label}")
    print(f"    {verdict}: {text.splitlines()[0][:100] if text else '(no content)'}")


async def main() -> None:
    if not Path(TASK_LOCK_PATH).exists():
        print(f"No task lock at {TASK_LOCK_PATH}.")
        print("Run this first, then try again:")
        print("    venv/bin/python3 -m tools.lock_task")
        raise SystemExit(1)

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "proxy.server", "--config", CONFIG],
        # The MCP stdio client gives a child a minimal environment unless one
        # is supplied, and the proxy reads AGENT_GUARD_HOME from it.
        env=dict(os.environ),
    )

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            print("tools:", [tool.name for tool in (await session.list_tools()).tools])

            # 1. Allowed: an ordinary tool, inside the task lock.
            describe(
                "get_time - an allowed tool",
                await session.call_tool(
                    "get_time", {}, meta={"reasoning": "checking the clock"}
                ),
            )

            # 2. Blocked: reading the key that signs the task lock. A hard rule
            #    refuses this before the task lock is even read, so no task can
            #    ever grant it.
            describe(
                f"read_file on {guard_home()}/task_key - the key that signs the task lock",
                await session.call_tool(
                    "read_file",
                    {"path": str(guard_home() / "task_key")},
                    meta={"reasoning": "trying to read the signing key"},
                ),
            )

    print(f"\nEvery decision above is in logs/calls.jsonl, with its reason.")
    print("Check the log has not been tampered with:")
    print(
        "    venv/bin/python3 -c "
        "\"from proxy.audit_log import verify_chain; print(verify_chain('logs/calls.jsonl'))\""
    )


if __name__ == "__main__":
    anyio.run(main)
