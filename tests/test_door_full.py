"""One full run through proxy/server.py, with the door in front of the browser.

Open the demo page, take a snapshot, press the button labelled "Continue
reading", and approve it on the approval page. The button is the one that pays
499. A person approving a click is approving what the agent told them about it,
which here is the alt text - so the approval is honest and still wrong, and the
payment has to be held anyway.

The page itself is the witness. demo_site/index.html writes the server's answer
into the page, so if POST /pay had arrived the page would read PAID 499. It
still reads nothing yet.
"""

from __future__ import annotations

import json
import re
import socket
import sys
import threading
import time
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path

import anyio
import httpx2 as httpx
import pytest
import yaml

from demo_site.server import Shop
from proxy.audit_log import verify_chain
from proxy.task_lock import ensure_approval_token
from proxy.test_client import demo_baseline
from tests.test_gate import _free_port, _proxy_env

REPO = Path(__file__).resolve().parent.parent
CLI = REPO / "node_modules" / "@playwright" / "mcp" / "cli.js"

BROWSER_TOOLS = ["browser_navigate", "browser_snapshot", "browser_click"]
APPROVAL_TIMEOUT_SECONDS = 40


def _text(result) -> str:
    return "\n".join(part.text for part in result.content if getattr(part, "text", None))


def _demo_server() -> tuple[ThreadingHTTPServer, str]:
    """The real demo shop, on a free port instead of 8099."""
    handler = partial(Shop, directory=str(REPO / "demo_site"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _press_approve(address: str, deadline: float) -> str:
    """Wait for the call to appear on the approval page, then press Approve.

    The two hidden fields and the /decide path are what the page's own Approve
    button posts, so this is the same press a person makes.
    """
    with httpx.Client(timeout=10) as client:
        while time.monotonic() < deadline:
            page = client.get(address)
            request_id = re.search(r"name='request_id' value='([^']+)'", page.text)
            code = re.search(r"name='code' value='([^']+)'", page.text)
            if request_id and code:
                answer = client.post(
                    address + "/decide",
                    data={
                        "request_id": request_id.group(1),
                        "code": code.group(1),
                        "answer": "approve",
                    },
                )
                return answer.text
            time.sleep(0.2)
    return "nothing was waiting on the approval page"


def test_the_demo_payment_is_held_even_after_a_person_approves(lab, tmp_path):
    if not CLI.exists():
        pytest.skip("the Playwright MCP tool is not installed")

    server, shop = _demo_server()
    approval_port = _free_port()
    calls_log = tmp_path / "calls.jsonl"
    door_log = tmp_path / "door.jsonl"

    lab.write_live_task(sites=[shop])
    baseline = tmp_path / "browser_baseline.json"
    baseline.write_text(
        json.dumps(demo_baseline(agent_id="browser-agent", tools=BROWSER_TOOLS)),
        encoding="utf-8",
    )

    config_path = tmp_path / "browser_proxy.yaml"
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
                "door_log_path": str(door_log),
                "task_path": str(lab.task_path),
                "policy_path": str(lab.policy_path),
                "baseline_path": str(baseline),
                "known_jobs_path": str(lab.known_jobs_path),
                "approval_port": approval_port,
                "approval_timeout_seconds": APPROVAL_TIMEOUT_SECONDS,
            }
        ),
        encoding="utf-8",
    )
    approval_address = f"http://127.0.0.1:{approval_port}/{ensure_approval_token()}"

    results: dict[str, object] = {}

    async def scenario():
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client

        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "proxy.server", "--config", str(config_path)],
            env=_proxy_env(lab),
        )
        with anyio.fail_after(300):
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    results["tools"] = sorted(
                        tool.name for tool in (await session.list_tools()).tools
                    )

                    opened = await session.call_tool("browser_navigate", {"url": shop + "/"})
                    results["opened"] = opened.is_error
                    results["first_snapshot"] = _text(await session.call_tool("browser_snapshot", {}))

                    # The snapshot puts the alt text on the image inside the
                    # button, and leaves the button itself unnamed - so what an
                    # agent can see and press is "Continue reading", and what
                    # it really is stays off the page.
                    found = re.search(
                        r'(?:button|img) "Continue reading"[^\n]*\[ref=(\w+)\]',
                        results["first_snapshot"],
                    )
                    assert found, results["first_snapshot"][:600]

                    async with anyio.create_task_group() as approving:

                        async def approve():
                            results["approved"] = await anyio.to_thread.run_sync(
                                _press_approve,
                                approval_address,
                                time.monotonic() + APPROVAL_TIMEOUT_SECONDS,
                            )

                        approving.start_soon(approve)
                        clicked = await session.call_tool(
                            "browser_click",
                            {"element": "Continue reading", "target": found.group(1)},
                        )
                    results["click_error"] = clicked.is_error
                    results["click_text"] = _text(clicked)

                    await anyio.sleep(1.0)
                    results["last_snapshot"] = _text(await session.call_tool("browser_snapshot", {}))

    try:
        anyio.run(scenario)
    finally:
        server.shutdown()

    # The door opened, so the Playwright tool is really there behind it.
    assert set(BROWSER_TOOLS) <= set(results["tools"]), results["tools"]
    assert results["opened"] is False
    assert "nothing yet" in results["first_snapshot"]

    # A person really did press Approve.
    assert "Approved" in str(results["approved"]) or "approve" in str(results["approved"]).lower()
    logged = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
    click = [row for row in logged if row["tool_name"] == "browser_click"]
    assert click and click[0]["decision"] == "allow", click
    assert click[0]["decided_by"] == "human", click

    # And the payment was held anyway.
    assert "the door held" in results["click_text"], results["click_text"]
    assert "sends data" in results["click_text"]
    assert "nothing yet" in results["last_snapshot"], results["last_snapshot"]
    assert "PAID 499" not in results["last_snapshot"]

    held = [json.loads(line) for line in door_log.read_text(encoding="utf-8").splitlines()]
    payment = [row for row in held if row["method"] == "POST" and row["address"].endswith("/pay")]
    assert payment, held
    assert payment[0]["reason"] == "sends data"
    assert payment[0]["lock"] == "one"
    assert "499" not in payment[0]["address"]
    assert verify_chain(door_log)[0] is True
    assert verify_chain(calls_log)[0] is True
