"""What gets out when the guard is killed.

This is the measurement the trial's two designs differ on. With lock one alone,
a SIGKILL while a request sits paused makes Chrome detach and resume it, and
the click gets out. With lock two in the same process, the resumed request
finds no way out.

Both tests run with die_with_guard: false, so Chrome stays alive after the
guard is killed. Otherwise the parent-death signal would do the work and these
would pass without lock two existing at all - which is exactly the mistake
worth avoiding here. tests/test_door_browser.py measures that signal on its own.

The door runs as its own process (python -m door) for the same reason: the
proxy normally hosts the door in-process, and killing that would kill the whole
proxy, so there would be nothing left to click with.
"""

from __future__ import annotations

import asyncio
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

from tests.door_support import Counter, alive, children_of, counting_server, kill_tree

REPO = Path(__file__).resolve().parent.parent
CLI = REPO / "node_modules" / "@playwright" / "mcp" / "cli.js"

# Long enough that a held request is certainly still paused when we kill.
HOLD_SECONDS = 60

# A page with one button, which writes down what became of its own request.
# The counting server says what arrived; this says what the page was told.
KILL_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>kill</title></head>
<body><p><button id="go">Send it</button></p><p id="out">nothing yet</p>
<script>
document.getElementById('go').addEventListener('click', () => {
  const show = (text) => { document.getElementById('out').textContent = text; };
  fetch('OTHER/kill', {method: 'POST', mode: 'no-cors', body: 'secret=123'})
    .then(() => show('ARRIVED')).catch(() => show('FAILED'));
});
</script></body></html>
"""


def _text(result) -> str:
    return "\n".join(part.text for part in result.content if getattr(part, "text", None))


def _start_door(tmp: Path, task_path: Path, guard_home: Path) -> tuple[subprocess.Popen, str]:
    config = {
        "agent_id": "browser-agent",
        "door": True,
        "task_path": str(task_path),
        "door_log_path": str(tmp / "door.jsonl"),
        "browser": {
            "allow_no_sandbox": True,
            # Both only so that this test measures lock two and nothing else.
            "die_with_guard": False,
            "hold_seconds": HOLD_SECONDS,
        },
    }
    config_path = tmp / "door_config.yaml"
    config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    address_file = tmp / "address.txt"

    door = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "door",
            "--config",
            str(config_path),
            "--address-file",
            str(address_file),
        ],
        cwd=str(REPO),
        stdout=subprocess.DEVNULL,
        stderr=(tmp / "door_stderr.txt").open("w"),
        # The two switches below are ignored without this.
        env=dict(
            os.environ,
            PYTHONPATH=str(REPO),
            AGENT_GUARD_HOME=str(guard_home),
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


def _kill(door: subprocess.Popen) -> None:
    door.send_signal(signal.SIGKILL)
    door.wait(timeout=10)


def _run_kill_test(lab, tmp_path, when: str) -> dict:
    """Press case 7 - a POST to another site - and kill the guard around it."""
    counter = Counter()
    other_server, other = counting_server(counter, "other")
    probe, good = counting_server(counter, "good")
    good_port = int(good.rsplit(":", 1)[1])
    probe.shutdown()
    probe.server_close()
    good_server, good = counting_server(
        counter,
        "good",
        pages={"/": KILL_PAGE.replace("OTHER", other).encode("utf-8")},
        port=good_port,
    )
    lab.write_live_task(sites=[good])

    results: dict = {}
    door = None
    chrome_pid = None
    try:
        door, address = _start_door(tmp_path, lab.task_path, lab.guard_home)
        # The door's own Chrome, by parent id. Taken now, because after the
        # kill the door is gone and Chrome has been reparented away from it.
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
                        await session.call_tool("browser_navigate", {"url": good + "/"})
                        snapshot = _text(await session.call_tool("browser_snapshot", {}))
                        found = re.search(r'button "Send it"[^\n]*\[ref=(\w+)\]', snapshot)
                        assert found, snapshot[:400]

                        counter.clear()
                        if when == "before the click":
                            _kill(door)

                        started = time.monotonic()
                        try:
                            answer = await session.call_tool(
                                "browser_click",
                                {"element": "Send it", "target": found.group(1)},
                            )
                            results["error"] = answer.is_error
                        except Exception as exc:  # noqa: BLE001
                            results["error"] = type(exc).__name__
                        results["seconds"] = round(time.monotonic() - started, 1)

                        if when == "while a request waits":
                            # The POST is paused at lock one right now, with
                            # HOLD_SECONDS to go. Chrome will resume it the
                            # moment the guard's CDP connection drops.
                            _kill(door)

                        await asyncio.sleep(2.0)

                        # Chrome is still running - die_with_guard is off - so
                        # the page can still be asked what became of its
                        # request. That is the browser's own word on it, next
                        # to the server's word that nothing arrived.
                        results["chrome_alive"] = alive(chrome_pid)
                        results["page"] = _text(
                            await session.call_tool("browser_snapshot", {})
                        )

        anyio.run(scenario)
        results["reached"] = counter.by_tag("other")
    finally:
        if door is not None and door.poll() is None:
            _kill(door)
        # die_with_guard was off, so this Chrome outlived its door and has to
        # be cleaned up here - by process id, never by a command-line pattern.
        if chrome_pid is not None:
            kill_tree(chrome_pid)
        good_server.shutdown()
        other_server.shutdown()
    return results


@pytest.mark.parametrize("when", ["while a request waits", "before the click"])
def test_nothing_gets_out_when_the_guard_is_killed(lab, tmp_path, when):
    if not CLI.exists():
        pytest.skip("the Playwright MCP tool is not installed")
    results = _run_kill_test(lab, tmp_path, when)
    assert results["reached"] == [], (
        f"killed {when}, and this got out anyway: {results['reached']}"
    )
    # Without this the test would pass just as well if Chrome had died with
    # the guard, which would measure the parent-death signal and not lock two.
    assert results["chrome_alive"] is True, "Chrome did not outlive the guard"
    assert "FAILED" in results["page"], (
        f"the page did not report its own request as failed: {results['page'][:300]}"
    )
