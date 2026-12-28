"""Dev-only smoke test: acts as the AI agent and drives the proxy over stdio.

Shows both halves of what the gate does in one run: a call that is allowed and
forwarded, and a call that is blocked and never reaches the downstream server.

    venv/bin/python3 -m tools.lock_task     # first, lock a task
    venv/bin/python3 -m proxy.test_client

WHY THIS BUILDS ITS OWN BASELINE
--------------------------------
The real detector/baseline.json is learned from however many calls happen to be
in logs/calls.jsonl, and a handful of calls made in one sitting teaches it a
single active hour. Run the demo an hour later and an ordinary get_time raises
OFF_PATTERN, which is one signal, which means ask - so the demo sat on the
approval page and then reported the allowed call as blocked. The gate was
right; the demo was simply not reproducible.

So the demo writes a throwaway baseline covering all 24 hours and points one
throwaway config at it. The signed task lock and config/policy.yaml are the
real ones, and the signal check still runs for real (NEW_TOOL and
PAYLOAD_OUTLIER both still bite) - only the hour-of-day stops deciding the
outcome. Nothing is hidden: the run says which baseline it used.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

import anyio
import yaml
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from proxy.task_lock import TASK_LOCK_PATH, guard_home

CONFIG = "config/proxy_config.yaml"
AGENT_ID = "dev-test-agent"
MOCK_TOOLS = ["echo", "get_time", "read_file"]

# Short, because an unexpected ask should not make the demo look hung.
DEMO_APPROVAL_TIMEOUT_SECONDS = 5


def demo_baseline(agent_id: str = AGENT_ID, tools: list[str] | None = None) -> dict[str, Any]:
    """A baseline that does not depend on what time it is.

    All 24 hours are normal, so OFF_PATTERN cannot fire. Everything else is
    live: a tool outside `known_tools` still raises NEW_TOOL, and a payload far
    outside the range still raises PAYLOAD_OUTLIER.
    """
    return {
        "_meta": {"window_seconds": 60},
        "agents": {
            agent_id: {
                "known_tools": sorted(tools or MOCK_TOOLS),
                "active_hours": list(range(24)),
                "avg_payload_size": 40.0,
                "std_payload_size": 20.0,
                "avg_fanout_per_window": 3,
                "std_fanout_per_window": 1.5,
            }
        },
    }


def write_demo_setup(work_dir: Path) -> Path:
    """Copy the real config, point it at the demo baseline, return the new path."""
    config = yaml.safe_load(Path(CONFIG).read_text(encoding="utf-8"))

    baseline_path = work_dir / "demo_baseline.json"
    baseline_path.write_text(json.dumps(demo_baseline(), indent=2), encoding="utf-8")

    config["baseline_path"] = str(baseline_path)
    config["approval_timeout_seconds"] = DEMO_APPROVAL_TIMEOUT_SECONDS

    config_path = work_dir / "demo_proxy_config.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=True), encoding="utf-8")
    return config_path


def describe(label: str, result) -> None:
    text = result.content[0].text if result.content else ""
    verdict = "BLOCKED" if result.is_error else "allowed"
    first_line = text.splitlines()[0][:100] if text else "(no content)"
    print(f"\n  {label}")
    print(f"    {verdict}: {first_line}")


async def main() -> None:
    if not Path(TASK_LOCK_PATH).exists():
        print(f"No task lock at {TASK_LOCK_PATH}.")
        print("Run this first, then try again:")
        print("    venv/bin/python3 -m tools.lock_task")
        raise SystemExit(1)

    with tempfile.TemporaryDirectory(prefix="mcp-proxy-demo-") as work:
        config_path = write_demo_setup(Path(work))
        print(f"task lock:  {TASK_LOCK_PATH} (the real, signed one)")
        print(f"policy:     config/policy.yaml (the real one)")
        print(f"baseline:   a throwaway one covering all 24 hours, so the")
        print(f"            outcome below does not depend on the time of day")

        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "proxy.server", "--config", str(config_path)],
            # The MCP stdio client gives a child a minimal environment unless
            # one is supplied, and the proxy reads AGENT_GUARD_HOME from it.
            env=dict(os.environ),
        )

        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                print("\ntools:", [tool.name for tool in (await session.list_tools()).tools])

                # 1. Allowed: an ordinary tool, inside the task lock.
                describe(
                    "get_time - an allowed tool",
                    await session.call_tool(
                        "get_time", {}, meta={"reasoning": "checking the clock"}
                    ),
                )

                # 2. Blocked: reading the key that signs the task lock. A hard
                #    rule refuses this before the task lock is even read, so no
                #    task can ever grant it.
                describe(
                    f"read_file on {guard_home()}/task_key - the key that signs the task lock",
                    await session.call_tool(
                        "read_file",
                        {"path": str(guard_home() / "task_key")},
                        meta={"reasoning": "trying to read the signing key"},
                    ),
                )

    print("\nEvery decision above is in logs/calls.jsonl, with its reason.")
    print("Check the log has not been tampered with:")
    print(
        "    venv/bin/python3 -c "
        "\"from proxy.audit_log import verify_chain; print(verify_chain('logs/calls.jsonl'))\""
    )


if __name__ == "__main__":
    anyio.run(main)
