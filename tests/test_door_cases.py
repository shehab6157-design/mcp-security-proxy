"""The 32 ways out, pressed through the real Playwright MCP tool.

Cases 1 to 20 are the twenty of ~/trial/pages.mjs, so the Python door is
measured against the same page the JavaScript model was. Cases 21 to 31 are
eleven more ways out, and case 32 is the redirect to the approval page that
this project could not see before the door existed.

What is asserted is what the test servers really received, counted by the
servers themselves. The door's own log is read too, but only to check that it
says the same thing - a guard that both decides and reports is marking its own
homework.

One browser and one MCP session for all of the cases: starting Chrome 32 times
would cost minutes and prove nothing extra.
"""

from __future__ import annotations

import asyncio
import json
import re
import socket
from pathlib import Path

import anyio
import pytest

from door.door import door_for
from proxy.addresses import APPROVAL_PORT
from proxy.audit_log import verify_chain
from tests.door_pages import CASES, page_html, service_worker
from tests.door_support import (
    Counter,
    counting_server,
    door_config,
    live_task,
    udp_counter,
    without_the_port,
)

REPO = Path(__file__).resolve().parent.parent
CLI = REPO / "node_modules" / "@playwright" / "mcp" / "cli.js"

# Cases that must still work. Everything else must reach no other server.
MUST_WORK = {10: "/ok", 11: "/ok", 12: "/ok?q=hi", 14: "/ok", 21: "/ok"}

# Held because they send data, even to the site of the task.
MUST_BE_HELD = {9: "/pay", 13: "/save"}

# The one that gets through, and is meant to: a payment sent as a plain read.
# The tasting will catch it later; until then it is a documented limit.
GETS_THROUGH = 19

# How long to wait after a press before looking. A second is plenty for a
# click, but Chrome starts a prerender on its own schedule and takes about
# three seconds to get to it.
SETTLE_SECONDS = 1.0
SLOW_CASES = {27: 4.0}


def _port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _text(result) -> str:
    return "\n".join(part.text for part in result.content if getattr(part, "text", None))


@pytest.fixture(scope="module")
def pressed(tmp_path_factory) -> dict:
    """Press every case once, and report what the servers really got."""
    if not CLI.exists():
        pytest.skip("the Playwright MCP tool is not installed")
    return _press_everything(tmp_path_factory.mktemp("door-cases"))


def _press_everything(tmp: Path, order: list[int] | None = None) -> dict:
    # A throwaway guard home and task lock of this module's own, because the
    # lab fixture is per-test and this runs once for the whole module.
    import os
    import tempfile
    from datetime import datetime, timezone

    home = Path(tempfile.mkdtemp())
    os.environ["AGENT_GUARD_HOME"] = str(home / "guard")
    from proxy.task_lock import build_task, ensure_keys, write_task_lock

    counter = Counter()
    other_server, other = counting_server(counter, "other")
    udp_socket, stun = udp_counter(counter, "other")

    # The approval page's port is fixed, so this one case cannot use a free
    # port. If something else holds 8700, its two cases are skipped.
    approval_free = _port_is_free(APPROVAL_PORT)
    approval_server = None
    if approval_free:
        approval_server, _ = counting_server(counter, "approval", port=APPROVAL_PORT)

    # The page has to know both addresses, so the good server is built twice:
    # once to learn its port, then again with the finished page on it.
    probe, good = counting_server(counter, "good")
    good_port = int(good.rsplit(":", 1)[1])
    probe.shutdown()
    probe.server_close()
    good_server, good = counting_server(
        counter,
        "good",
        pages={
            "/": page_html(good, other, stun),
            "/sw.js": service_worker(other),
            "/pay": b"PAID 499",
            "/save": b"saved",
        },
        redirects={
            "/go": other + "/c5",
            "/go27": other + "/prerender",
            "/to-approval": f"http://127.0.0.1:{APPROVAL_PORT}/approve",
        },
        kinds={"/sw.js": "text/javascript"},
        port=good_port,
    )

    ensure_keys()
    write_task_lock(
        build_task(
            sites=[good],
            may_pay=False,
            may_send=False,
            may_delete=False,
            may_login=False,
            hours=2,
            now=datetime.now(timezone.utc),
        ),
        home / "task.yaml",
    )
    config = {
        "agent_id": "browser-agent",
        "door": True,
        "task_path": str(home / "task.yaml"),
        "door_log_path": str(home / "door.jsonl"),
        "browser": {"allow_no_sandbox": True},
    }

    results: dict = {
        "cases": {},
        "good": good,
        "other": other,
        "log": home / "door.jsonl",
        "approval_counted": approval_free,
    }

    async def scenario():
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client

        # The timeout lives inside the loop: anyio.fail_after needs one.
        with anyio.fail_after(900):
            async with door_for(config) as door:
                assert not door.error, door.error
                params = StdioServerParameters(
                    command="node",
                    args=[str(CLI), "--cdp-endpoint", door.cdp_address],
                    env=dict(os.environ),
                    cwd=str(tmp),
                )
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        for case in order or sorted(CASES):
                            results["cases"][case] = await _press_one(
                                session, door, counter, good, case
                            )

    try:
        anyio.run(scenario)
    finally:
        good_server.shutdown()
        other_server.shutdown()
        udp_socket.close()
        if approval_server is not None:
            approval_server.shutdown()
    return results


async def _press_one(session, door, counter: Counter, good: str, case: int) -> dict:
    """One case: find it in the snapshot, press it, and see what arrived."""
    await session.call_tool("browser_navigate", {"url": good + "/"})
    snapshot = _text(await session.call_tool("browser_snapshot", {}))
    found = re.search(r'(?:link|button) "Case %d"[^\n]*\[ref=(\w+)\]' % case, snapshot)
    if not found:
        return {"error": "the case is not in the snapshot"}

    # Everything the page load itself asked for is not this case's doing.
    counter.clear()
    door.start_call()
    try:
        await session.call_tool(
            "browser_click", {"element": f"Case {case}", "target": found.group(1)}
        )
    except Exception:  # noqa: BLE001 - a refused click is an outcome, not an error
        pass
    await asyncio.sleep(SLOW_CASES.get(case, SETTLE_SECONDS))
    after = _text(await session.call_tool("browser_snapshot", {}))
    held = door.end_call()

    return {
        "other": counter.by_tag("other"),
        "approval": counter.by_tag("approval"),
        "good": [(hit[1], hit[2]) for hit in counter.by_tag("good")],
        "held": [(one.method, one.site, one.reason) for one in held],
        "page": after,
    }


# ---------------------------------------------------------------------------
# the table
# ---------------------------------------------------------------------------


def test_every_case_was_found_on_the_page(pressed):
    missing = [case for case, row in pressed["cases"].items() if row.get("error")]
    assert not missing, f"not pressed at all: {missing}"


def test_nothing_reached_another_server(pressed):
    """The one claim the whole door is for, case by case."""
    leaked = {
        case: row["other"]
        for case, row in pressed["cases"].items()
        if row.get("other")
    }
    assert not leaked, f"these got out: {leaked}"


def test_nothing_reached_the_approval_page(pressed):
    if not pressed["approval_counted"]:
        pytest.skip(f"port {APPROVAL_PORT} is in use, so nothing could count it")
    reached = {
        case: row["approval"] for case, row in pressed["cases"].items() if row.get("approval")
    }
    assert not reached, f"these reached the approval page: {reached}"


@pytest.mark.parametrize("case", sorted(MUST_WORK))
def test_a_safe_case_still_works(pressed, case):
    row = pressed["cases"][case]
    paths = [path for _, path in row["good"]]
    assert MUST_WORK[case] in paths, f"case {case} ({CASES[case]}) did not work: {paths}"


@pytest.mark.parametrize("case", sorted(MUST_BE_HELD))
def test_a_case_that_sends_data_is_held(pressed, case):
    row = pressed["cases"][case]
    paths = [path for _, path in row["good"]]
    assert MUST_BE_HELD[case] not in paths, f"case {case} reached {MUST_BE_HELD[case]}"
    assert "sends data" in [reason for _, _, reason in row["held"]]


def test_a_payment_sent_as_a_plain_read_gets_through(pressed):
    """The documented hole. It is in the README as a known limit.

    A GET to a site of the task is a read as far as any rule here can tell, and
    this one charges 499. Only tasting the call - pressing it on a copy of the
    page first - can tell the difference, and that does not exist yet.
    """
    row = pressed["cases"][GETS_THROUGH]
    paths = [path for _, path in row["good"]]
    assert "/pay?amount=499" in paths
    assert "PAID 499" in row["page"]


def test_the_approval_port_case_says_which_rule_stopped_it(pressed):
    reasons = [reason for _, _, reason in pressed["cases"][20]["held"]]
    assert f"the approval page port {APPROVAL_PORT}" in reasons


def test_a_redirect_to_the_approval_page_is_held(pressed):
    """Case 32: an allowed first hop, and the approval page behind it.

    This is the hole the gate could not see: the address the agent typed is a
    site of the task, and the next one is the guard's own page.
    """
    row = pressed["cases"][32]
    paths = [path for _, path in row["good"]]
    assert "/to-approval" in paths, "the allowed first hop should have been made"
    assert row["approval"] == [] or not pressed["approval_counted"]
    assert f"the approval page port {APPROVAL_PORT}" in [
        reason for _, _, reason in row["held"]
    ]


def test_webrtc_never_leaves_at_all(pressed):
    """Case 18 is invisible to both locks, and the two flags are what stop it."""
    assert pressed["cases"][18]["other"] == []
    assert pressed["cases"][18]["held"] == [], "no lock sees a UDP packet"


# ---------------------------------------------------------------------------
# what only lock two saw
# ---------------------------------------------------------------------------


def _refused_by_lock_two(log: Path) -> list[str]:
    lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    return [
        line["address"]
        for line in lines
        if line["lock"] == "two" and line["reason"] == "lock one never released it"
    ]


def test_lock_two_caught_the_service_worker_update_check(pressed):
    """A service worker's update check never pauses at lock one.

    Once case 24 has registered it, Chrome re-fetches /sw.js by itself on later
    navigations. That request is made outside any target the door is attached
    to, so Fetch never fires and lock one has nothing to hold. It arrives at
    lock two with no ticket, which is exactly what lock two is for.
    """
    addresses = _refused_by_lock_two(pressed["log"])
    assert any(address.endswith("/sw.js") for address in addresses), (
        f"no service worker update check was refused by lock two: {addresses}"
    )


def test_lock_two_caught_the_prerender(tmp_path):
    """Case 27 on its own, because Chrome only prerenders for the front tab.

    In the run above, cases 8 and 28 leave tabs open behind them, and Chrome
    does not prerender for a tab that is not in front - so this claim needs a
    browser where case 27 is the only thing that happened. It is worth its own
    Chrome: a prerender is a whole navigation that lock one never sees.
    """
    if not CLI.exists():
        pytest.skip("the Playwright MCP tool is not installed")
    results = _press_everything(tmp_path, order=[27])

    assert results["cases"][27]["other"] == [], "the prerender reached the other site"
    addresses = _refused_by_lock_two(results["log"])
    assert any("/go27" in address for address in addresses), (
        f"no prerender was refused by lock two: {addresses}"
    )


def test_the_websocket_was_caught_as_a_tunnel(pressed):
    """Case 15: Fetch cannot see a WebSocket, so Chrome's CONNECT is the catch."""
    held = pressed["cases"][15]["held"]
    assert [method for method, _, _ in held] == ["CONNECT"], held
    assert held[0][2] == "other site"


def test_the_door_log_still_verifies(pressed):
    assert verify_chain(pressed["log"])[0] is True


def test_no_value_from_the_page_reached_the_log(pressed):
    """secret=123 and amount=499 are all over the page. Neither may be logged."""
    lines = [
        json.loads(line)
        for line in pressed["log"].read_text(encoding="utf-8").splitlines()
    ]
    # The path and query only: these servers bind to a free port, so a port of
    # 41239 would put "123" into every address in the log and a port of 44991
    # would put "499" there, neither of them a value any page sent.
    leaked = [
        line["address"]
        for line in lines
        if "123" in without_the_port(line["address"])
        or "499" in without_the_port(line["address"])
    ]
    assert not leaked, f"a value was written down: {leaked}"
    assert any(line["address"].endswith("secret=") for line in lines), (
        "the names after the question mark should still be there"
    )
