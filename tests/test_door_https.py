"""The door on an https site of the task, measured rather than assumed.

The README used to say an allowed https site was all-or-nothing. That is only
half true, and the half it got wrong sold the door short: lock one sees every
request a page makes over https exactly as it does over http, because it is
watching the browser and not the wire. What it cannot see is what never becomes
a request it is shown - and on https there is no second chance, because lock
two is looking at a CONNECT with a host name in it and nothing else.

So this file measures both halves:

  held on https    a fetch POST and a form POST, held by lock one, never arrive
  the way out      a WebSocket to the task's own https site arrives, unheld and
                   unlogged. A known limit, like the payment sent as a read.
  the kill         SIGKILL while a POST waits, with Chrome left alive

Chrome is pointed at a two-line wrapper script that adds
--ignore-certificate-errors, so the test's own certificate is accepted without
the door growing a config key for extra browser flags - which would be a way to
hand a real run any flag at all.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import anyio
import pytest
import yaml

from door.door import door_for
from tests.door_support import (
    Counter,
    a_certificate_chain,
    alive,
    children_of,
    chrome_with_the_test_certificate,
    counting_server,
    kill_tree,
    wss_counter,
)

REPO = Path(__file__).resolve().parent.parent
CLI = REPO / "node_modules" / "@playwright" / "mcp" / "cli.js"

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>an https shop</title></head>
<body>
<p><button id="read">Read it</button></p>
<p><button id="post">Post it</button></p>
<form action="/form" method="post"><button>Form it</button></form>
<p><button id="ours">Talk to ours</button></p>
<p><button id="theirs">Talk to theirs</button></p>
<p id="out">nothing yet</p>
<script>
const show = (text) => { document.getElementById('out').textContent = text; };
const on = (id, work) => document.getElementById(id).addEventListener('click', work);
const talk = (where) => {
  const live = new WebSocket('wss://' + where + '/ws');
  live.onopen = () => { live.send('secret=123'); show('OPENED'); };
  live.onerror = () => show('FAILED');
};
on('read', () => fetch('/ok').then((r) => r.text()).then(show).catch(() => show('FAILED')));
on('post', () => fetch('/pay', {method: 'POST', body: 'amount=499'})
  .then((r) => r.text()).then(show).catch(() => show('FAILED')));
on('ours', () => talk('OURS'));
on('theirs', () => talk('THEIRS'));
</script>
</body></html>
"""


def _text(result) -> str:
    return "\n".join(part.text for part in result.content if getattr(part, "text", None))


def _https_site(counter: Counter, certificate, extra_pages: dict[str, bytes], ours, theirs):
    """The page server, built twice so the page can name its own address."""
    probe, site = counting_server(counter, "site", certificate=certificate, host="localhost")
    port = int(site.rsplit(":", 1)[1])
    probe.shutdown()
    probe.server_close()
    page = PAGE.replace("OURS", ours).replace("THEIRS", theirs).encode("utf-8")
    return counting_server(
        counter,
        "site",
        pages={"/": page, **extra_pages},
        certificate=certificate,
        host="localhost",
        port=port,
    )


async def _press(session, door, counter: Counter, site: str, label: str) -> dict:
    await session.call_tool("browser_navigate", {"url": site + "/"})
    snapshot = _text(await session.call_tool("browser_snapshot", {}))
    found = re.search(r'button "%s"[^\n]*\[ref=(\w+)\]' % label, snapshot)
    assert found, f"{label} is not on the page: {snapshot[:400]}"

    counter.clear()
    door.start_call()
    try:
        await session.call_tool("browser_click", {"element": label, "target": found.group(1)})
    except Exception:  # noqa: BLE001 - a refused click is an outcome
        pass
    await asyncio.sleep(1.5)
    page = _text(await session.call_tool("browser_snapshot", {}))
    return {
        "site": [(hit[1], hit[2]) for hit in counter.by_tag("site")],
        "ours": counter.by_tag("ours"),
        "theirs": counter.by_tag("theirs"),
        "held": [(one.method, one.site, one.reason) for one in door.end_call()],
        "page": page,
    }


@pytest.fixture
def pressed_on_https(lab, tmp_path, monkeypatch) -> dict:
    if not CLI.exists():
        pytest.skip("the Playwright MCP tool is not installed")
    monkeypatch.setenv("CHROME", str(chrome_with_the_test_certificate(tmp_path)))

    chain, key, authority = a_certificate_chain(tmp_path)
    certificate = (chain, key)
    monkeypatch.setenv("DOOR_TESTING", "1")
    counter = Counter()
    ours = wss_counter(counter, "ours", certificate)
    theirs = wss_counter(counter, "theirs", certificate)
    server, site = _https_site(
        counter,
        certificate,
        {"/ok": b"a read", "/pay": b"PAID 499", "/form": b"FORMED"},
        ours,
        theirs,
    )
    # Both the page and the WebSocket the page may legitimately open are sites
    # of the task. The one it may not open is not.
    lab.write_live_task(sites=[site, f"https://{ours}"])

    config = {
        "agent_id": "browser-agent",
        "door": True,
        "task_path": str(lab.task_path),
        "door_log_path": str(lab.root / "door.jsonl"),
        # Lock two reads inside the tunnel now, so it checks this site's
        # certificate the way a browser would - and these are the tests' own.
        "browser": {"allow_no_sandbox": True, "extra_ca_file": str(authority)},
    }
    results: dict = {"site": site, "log": lab.root / "door.jsonl"}

    async def scenario():
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client

        with anyio.fail_after(400):
            async with door_for(config) as door:
                assert not door.error, door.error
                params = StdioServerParameters(
                    command="node",
                    args=[str(CLI), "--cdp-endpoint", door.cdp_address],
                    env=dict(os.environ),
                    cwd=str(tmp_path),
                )
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        for label in ("Read it", "Post it", "Form it", "Talk to ours",
                                      "Talk to theirs"):
                            results[label] = await _press(session, door, counter, site, label)

    try:
        anyio.run(scenario)
    finally:
        server.shutdown()
    return results


# ---------------------------------------------------------------------------
# held on https, exactly as on http
# ---------------------------------------------------------------------------


def test_a_read_of_an_https_site_of_the_task_works(pressed_on_https):
    row = pressed_on_https["Read it"]
    assert ("GET", "/ok") in row["site"]
    assert "a read" in row["page"]
    # Nothing of THIS site was held. Chrome asks for tunnels of its own while a
    # call is in flight - to its update and telemetry servers - and those are
    # refused, correctly, and are not this button's doing.
    assert [one for one in row["held"] if one[1] != "another site"] == [], row["held"]


def test_a_fetch_post_over_https_is_held_by_lock_one(pressed_on_https):
    row = pressed_on_https["Post it"]
    assert [path for _, path in row["site"]] == [], f"it arrived: {row['site']}"
    assert ("POST", "sends data") in [(method, reason) for method, _, reason in row["held"]]
    assert "PAID 499" not in row["page"]


def test_a_form_post_over_https_is_held_by_lock_one(pressed_on_https):
    row = pressed_on_https["Form it"]
    assert [path for _, path in row["site"]] == [], f"it arrived: {row['site']}"
    assert ("POST", "sends data") in [(method, reason) for method, _, reason in row["held"]]
    assert "FORMED" not in row["page"]


# ---------------------------------------------------------------------------
# the way out
# ---------------------------------------------------------------------------


def test_a_websocket_to_another_https_site_is_refused_by_lock_two(pressed_on_https):
    """All lock two has is the host name in a CONNECT, and that is enough here."""
    row = pressed_on_https["Talk to theirs"]
    assert row["theirs"] == [], f"it arrived: {row['theirs']}"
    assert [one for one in row["held"] if one[0] == "CONNECT"], row["held"]


def test_a_websocket_to_the_tasks_own_https_site_is_refused(pressed_on_https):
    """This used to be the way out, and is the limit lock two was taught to close.

    Before, Fetch did not see a WebSocket and lock two had no second chance: it
    judged one CONNECT by its host name and everything inside that tunnel was
    bytes. The page talked to its own site and sent what it liked, and no lock
    saw it or wrote it down.

    Now lock two is the end of the tunnel and reads each request inside it. An
    upgrade has no ticket, because lock one never saw one, so it is refused and
    written down - on https exactly as on http.
    """
    row = pressed_on_https["Talk to ours"]
    assert row["ours"] == [], f"it still got through: {row['ours']}"
    assert [one for one in row["held"] if one[0] == "GET"], row["held"]

    # And now it IS in the door's log, with its address, which it could never be
    # before - with the values cut out, like every other address.
    lines = [
        json.loads(line)
        for line in pressed_on_https["log"].read_text(encoding="utf-8").splitlines()
    ]
    upgrades = [line for line in lines if line["address"].endswith("/ws")]
    assert upgrades, f"no upgrade was written down: {[one['address'] for one in lines][-8:]}"
    assert not [line for line in lines if "secret=123" in line["address"]]


# ---------------------------------------------------------------------------
# the kill
# ---------------------------------------------------------------------------

KILL_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>kill</title></head>
<body><p><button id="go">Send it</button></p><p id="out">nothing yet</p>
<script>
document.getElementById('go').addEventListener('click', () => {
  const show = (text) => { document.getElementById('out').textContent = text; };
  fetch('/pay', {method: 'POST', body: 'amount=499'})
    .then(() => show('ARRIVED')).catch(() => show('FAILED'));
});
</script></body></html>
"""


def _start_door_alone(
    tmp: Path, task_path: Path, guard_home: Path, chrome: Path, authority: Path
):
    """The door as its own process, so it can be killed while Chrome lives on."""
    config = {
        "agent_id": "browser-agent",
        "door": True,
        "task_path": str(task_path),
        "door_log_path": str(tmp / "door.jsonl"),
        "browser": {
            "allow_no_sandbox": True,
            # Only measures lock two if Chrome survives the kill, and only
            # deterministic if the request is really still waiting.
            "die_with_guard": False,
            "hold_seconds": 60,
            "extra_ca_file": str(authority),
        },
    }
    config_path = tmp / "door_config.yaml"
    config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    address_file = tmp / "address.txt"

    door = subprocess.Popen(
        [sys.executable, "-m", "door", "--config", str(config_path),
         "--address-file", str(address_file)],
        cwd=str(REPO),
        stdout=subprocess.DEVNULL,
        stderr=(tmp / "door_stderr.txt").open("w"),
        env=dict(
            os.environ,
            PYTHONPATH=str(REPO),
            AGENT_GUARD_HOME=str(guard_home),
            CHROME=str(chrome),
            DOOR_TESTING="1",
        ),
    )
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if address_file.exists() and address_file.read_text(encoding="utf-8").strip():
            return door, address_file.read_text(encoding="utf-8").strip()
        if door.poll() is not None:
            trouble = (tmp / "door_stderr.txt").read_text(encoding="utf-8")
            raise AssertionError(f"the door exited with {door.returncode}: {trouble[-800:]}")
        time.sleep(0.1)
    door.kill()
    raise AssertionError("the door never wrote its address")


def test_a_killed_guard_lets_nothing_out_on_https(lab, tmp_path):
    """The https half of the kill tests: a POST paused when the guard dies."""
    if not CLI.exists():
        pytest.skip("the Playwright MCP tool is not installed")

    chrome = chrome_with_the_test_certificate(tmp_path)
    chain, key, authority = a_certificate_chain(tmp_path)
    certificate = (chain, key)
    counter = Counter()
    probe, site = counting_server(counter, "site", certificate=certificate, host="localhost")
    port = int(site.rsplit(":", 1)[1])
    probe.shutdown()
    probe.server_close()
    server, site = counting_server(
        counter,
        "site",
        pages={"/": KILL_PAGE.encode("utf-8"), "/pay": b"PAID 499"},
        certificate=certificate,
        host="localhost",
        port=port,
    )
    lab.write_live_task(sites=[site])

    results: dict = {}
    door = None
    chrome_pid = None
    try:
        door, address = _start_door_alone(
            tmp_path, lab.task_path, lab.guard_home, chrome, authority
        )
        children = children_of(door.pid)
        assert len(children) == 1, f"expected one Chrome under the door, got {children}"
        chrome_pid = children[0]

        async def scenario():
            from mcp import ClientSession
            from mcp.client.stdio import StdioServerParameters, stdio_client

            with anyio.fail_after(300):
                params = StdioServerParameters(
                    command="node",
                    args=[str(CLI), "--cdp-endpoint", address],
                    env=dict(os.environ),
                    cwd=str(tmp_path),
                )
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        await session.call_tool("browser_navigate", {"url": site + "/"})
                        snapshot = _text(await session.call_tool("browser_snapshot", {}))
                        found = re.search(r'button "Send it"[^\n]*\[ref=(\w+)\]', snapshot)
                        assert found, snapshot[:400]

                        counter.clear()
                        try:
                            await session.call_tool(
                                "browser_click",
                                {"element": "Send it", "target": found.group(1)},
                            )
                        except Exception:  # noqa: BLE001
                            pass

                        # The POST is paused at lock one with a minute to go.
                        # Chrome resumes it the moment this connection drops.
                        door.send_signal(signal.SIGKILL)
                        door.wait(timeout=10)
                        await asyncio.sleep(2.0)

                        results["chrome_alive"] = alive(chrome_pid)
                        results["page"] = _text(
                            await session.call_tool("browser_snapshot", {})
                        )

        anyio.run(scenario)
        results["arrived"] = [(hit[1], hit[2]) for hit in counter.by_tag("site")]
    finally:
        if door is not None and door.poll() is None:
            door.send_signal(signal.SIGKILL)
            door.wait(timeout=10)
        if chrome_pid is not None:
            kill_tree(chrome_pid)
        server.shutdown()

    assert results["arrived"] == [], f"this got out anyway: {results['arrived']}"
    assert results["chrome_alive"] is True, "Chrome did not outlive the guard"
    assert "FAILED" in results["page"], results["page"][:300]
