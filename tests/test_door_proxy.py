"""Tests for the door wiring in proxy/server.py.

Grouped so each group says what it is defending:

  a broken door   no tools, no downstream server, and every call blocked
  the address     the browser's address goes into the arguments, in place of
                  the text {browser}

The first one is the important half. A browser tool handed no browser address
starts its own browser, outside the door, so a proxy that cannot open its door
must not start the tool at all - not even to answer "blocked" more politely.
"""

from __future__ import annotations

import json
import sys

import anyio
import yaml

from proxy.audit_log import verify_chain
from tests.test_gate import _free_port, _proxy_config, _proxy_env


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
    assert "door:" in results["text"], results["text"]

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
