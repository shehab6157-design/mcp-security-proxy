"""Tests for the door wiring in proxy/server.py.

Grouped so each group says what it is defending:

  a broken door   no tools, no downstream server, every call blocked, and a
                  reason that does not name a path on this machine
  the address     the browser's address goes into the arguments, in place of
                  the text {browser}
  breaking late   a door can break while a person is deciding, and an approved
                  call must not be forwarded to a browser that is gone

The first one is the important half. A browser tool handed no browser address
starts its own browser, outside the door, so a proxy that cannot open its door
must not start the tool at all - not even to answer "blocked" more politely.
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

import anyio
import httpx2 as httpx
import pytest
import yaml

from proxy.audit_log import verify_chain
from proxy.task_lock import ensure_approval_token
from proxy.test_client import demo_baseline
from tests.door_support import Counter, counting_server, kill_tree, our_chrome_pids
from tests.test_gate import _free_port, _proxy_config, _proxy_env

REPO = Path(__file__).resolve().parent.parent
CLI = REPO / "node_modules" / "@playwright" / "mcp" / "cli.js"


def _with_door(config_path, lab, **browser):
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    config["door"] = True
    config["door_log_path"] = str(lab.root / "door.jsonl")
    config["browser"] = {"allow_no_sandbox": True, **browser}
    config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return config_path


def test_a_broken_door_lists_no_tools_and_blocks_every_call(lab):
    spy_log = lab.root / "spy.txt"
    calls_log = lab.root / "calls.jsonl"
    # A Chrome that is not there is the cheapest broken door there is, and it
    # breaks the same way on any machine.
    env = _proxy_env(lab, SPY_LOG=str(spy_log), CHROME=str(lab.root / "no-such-chrome"))
    config_path = _with_door(
        _proxy_config(
            lab,
            downstream_module="tests.spy_downstream_server",
            log_path=calls_log,
            approval_port=_free_port(),
            downstream_env=env,
        ),
        lab,
    )
    results: dict[str, object] = {}

    async def scenario():
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client

        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "proxy.server", "--config", str(config_path)],
            env=env,
        )
        with anyio.fail_after(120):
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    results["tools"] = [tool.name for tool in listed.tools]
                    # get_time is an allowed tool for this agent, so only the
                    # door can be what stops it.
                    answer = await session.call_tool("get_time", {})
                    results["error"] = answer.is_error
                    results["text"] = answer.content[0].text if answer.content else ""

    anyio.run(scenario)

    assert results["tools"] == [], results
    assert results["error"] is True
    # Two fixed sentences, and nothing about this machine. The detail behind
    # them is a FileNotFoundError naming the path, which belongs in the proxy
    # log and not in the agent's context.
    assert results["text"] == "blocked by gate: door: the door could not open", results["text"]
    assert "No such file" not in results["text"]
    assert str(lab.root) not in results["text"]

    # The claim that matters: the downstream server was never started at all.
    assert not spy_log.exists(), "the downstream server ran without a door"

    logged = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
    assert [(row["tool_name"], row["decision"], row["decided_by"]) for row in logged] == [
        ("get_time", "block", "door")
    ]
    assert verify_chain(calls_log)[0] is True


# ---------------------------------------------------------------------------
# the address
# ---------------------------------------------------------------------------

# A downstream server that writes down the address it was given and then
# behaves like the spy. The Playwright tool takes the same address through
# --cdp-endpoint; this one only has to prove the substitution happened.
RECORDER = (
    "import os,sys,runpy;"
    "open(os.environ['ARGV_LOG'],'w').write(sys.argv[1]);"
    "sys.argv=[sys.argv[0]];"
    "runpy.run_module('tests.spy_downstream_server', run_name='__main__')"
)


def test_the_browsers_address_replaces_the_text_browser(lab):
    spy_log = lab.root / "spy.txt"
    argv_log = lab.root / "argv.txt"
    calls_log = lab.root / "calls.jsonl"
    env = _proxy_env(lab, SPY_LOG=str(spy_log), ARGV_LOG=str(argv_log))
    lab.write_live_task()  # this proxy really forwards a call

    config_path = _with_door(
        _proxy_config(
            lab,
            downstream_module="tests.spy_downstream_server",
            log_path=calls_log,
            approval_port=_free_port(),
            downstream_env=env,
        ),
        lab,
    )
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    config["downstream"]["args"] = ["-c", RECORDER, "{browser}"]
    config_path.write_text(yaml.safe_dump(config), encoding="utf-8")

    results: dict[str, object] = {}

    async def scenario():
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client

        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "proxy.server", "--config", str(config_path)],
            env=env,
        )
        with anyio.fail_after(180):
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    answer = await session.call_tool("get_time", {})
                    results["error"] = answer.is_error

    anyio.run(scenario)

    assert results["error"] is False, results
    address = argv_log.read_text(encoding="utf-8")
    assert address.startswith("http://127.0.0.1:"), address
    assert "{browser}" not in address
    assert spy_log.read_text(encoding="utf-8").split() == ["get_time"]


def test_a_door_that_breaks_while_a_person_decides_blocks_the_call(lab, tmp_path):
    """Approve is not the last word about the door either.

    A call can wait a minute on the approval page, and the door can break
    inside that minute. Chrome is killed here while the click waits, which is
    what a dropped CDP connection looks like from the proxy's side.
    """
    if not CLI.exists():
        pytest.skip("the Playwright MCP tool is not installed")

    counter = Counter()
    page = b"<!doctype html><title>t</title><body><button>Press me</button></body>"
    server, site = counting_server(counter, "good", pages={"/": page})
    lab.write_live_task(sites=[site])
    approval_port = _free_port()
    calls_log = tmp_path / "calls.jsonl"

    baseline = tmp_path / "browser_baseline.json"
    baseline.write_text(
        json.dumps(
            demo_baseline(
                agent_id="browser-agent",
                tools=["browser_navigate", "browser_snapshot", "browser_click"],
            )
        ),
        encoding="utf-8",
    )
    config_path = tmp_path / "proxy.yaml"
    config_path.write_text(
        yaml.safe_dump(
            {
                "agent_id": "browser-agent",
                "door": True,
                "browser": {"allow_no_sandbox": True},
                "downstream": {
                    "command": "node",
                    "args": [str(CLI), "--cdp-endpoint", "{browser}"],
                    "env": _proxy_env(lab),
                },
                "log_path": str(calls_log),
                "door_log_path": str(tmp_path / "door.jsonl"),
                "task_path": str(lab.task_path),
                "policy_path": str(lab.policy_path),
                "baseline_path": str(baseline),
                "known_jobs_path": str(lab.known_jobs_path),
                "approval_port": approval_port,
                "approval_timeout_seconds": 40,
            }
        ),
        encoding="utf-8",
    )
    approval_address = f"http://127.0.0.1:{approval_port}/{ensure_approval_token()}"
    results: dict[str, object] = {}

    def break_the_door_then_approve(deadline: float) -> str:
        """Kill Chrome while the click waits, then press Approve."""
        with httpx.Client(timeout=10) as client:
            while time.monotonic() < deadline:
                page_text = client.get(approval_address).text
                request_id = re.search(r"name='request_id' value='([^']+)'", page_text)
                code = re.search(r"name='code' value='([^']+)'", page_text)
                if not (request_id and code):
                    time.sleep(0.2)
                    continue
                # The call is waiting for a person. Break the door first, by
                # killing its Chrome: that drops lock one's CDP connection,
                # which is what breaking looks like from the proxy's side.
                # By process id, and only inside this test's own process tree.
                chrome = our_chrome_pids()
                for pid in chrome:
                    kill_tree(pid)
                time.sleep(1.0)
                client.post(
                    approval_address + "/decide",
                    data={
                        "request_id": request_id.group(1),
                        "code": code.group(1),
                        "answer": "approve",
                    },
                )
                return f"approved after killing {len(chrome)} chrome process(es)"
        return "nothing was waiting"

    async def scenario():
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client

        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "proxy.server", "--config", str(config_path)],
            env=_proxy_env(lab),
        )
        with anyio.fail_after(240):
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    await session.call_tool("browser_navigate", {"url": site + "/"})
                    snapshot = "\n".join(
                        part.text
                        for part in (await session.call_tool("browser_snapshot", {})).content
                        if getattr(part, "text", None)
                    )
                    found = re.search(r'button "Press me"[^\n]*\[ref=(\w+)\]', snapshot)
                    assert found, snapshot[:400]

                    async with anyio.create_task_group() as waiting:

                        async def interfere():
                            results["approved"] = await anyio.to_thread.run_sync(
                                break_the_door_then_approve, time.monotonic() + 40
                            )

                        waiting.start_soon(interfere)
                        clicked = await session.call_tool(
                            "browser_click", {"element": "Press me", "target": found.group(1)}
                        )
                    results["error"] = clicked.is_error
                    results["text"] = "\n".join(
                        part.text for part in clicked.content if getattr(part, "text", None)
                    )

    try:
        anyio.run(scenario)
    finally:
        server.shutdown()

    assert "approved" in str(results["approved"]), results
    assert results["error"] is True, results
    assert results["text"] == "blocked by gate: door: the door broke", results["text"]

    logged = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
    click = [row for row in logged if row["tool_name"] == "browser_click"]
    assert click and click[0]["decision"] == "block", click
    assert click[0]["decided_by"] == "door", click
    assert click[0]["reason"] == "door: the door broke"
