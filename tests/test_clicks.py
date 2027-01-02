"""Tests for the switch that puts every click through the tasting.

Two halves. The first is `proxy/clicks.py` on its own: what the switch reads,
what it governs, and the one rule that a refusal is never turned back into a
question. The second runs a real proxy in another process with the switch off
and again with it on, and reads the reason off the approval page both times -
because the reason a person sees is the whole observable difference this step
makes, and a unit test of the seam cannot show that the seam is wired in.

No browser here. The door is off in these configs and the downstream server is
the spy, so both ends of the switch are measured in a second or two.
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

from proxy.clicks import (
    CHANGED_AFTER,
    CLICK_TOOL,
    COULD_NOT_LOOK,
    DECIDED_BY,
    NOT_LOOKED_AT,
    NOTHING_NAMED,
    TASTE_CLICKS,
    Clicks,
)
from proxy.audit_log import verify_chain
from proxy.gate import ALLOW, ASK, BLOCK, Decision
from proxy.test_client import demo_baseline
from tests import which_button_pages as wb_pages
from tests.test_gate import _form_fields, _free_port, _proxy_env

REPO = Path(__file__).resolve().parent.parent

# What the gate says about a click today, straight out of config/policy.yaml.
THE_GATES_REASON = f"policy says {CLICK_TOOL} always needs a person"


# ---------------------------------------------------------------------------
# the switch itself
# ---------------------------------------------------------------------------


def test_the_switch_is_off_unless_the_key_is_true():
    """Only `true` is on. A missing key, and any other value, is off.

    The string "false" is what a yaml file says when the quotes are wrong, and
    it is truthy in Python. A switch that read it as on would turn the tasting
    on for a config that plainly means it off.
    """
    assert Clicks.from_config({}).on is False
    assert Clicks.from_config({TASTE_CLICKS: False}).on is False
    assert Clicks.from_config({TASTE_CLICKS: "false"}).on is False
    assert Clicks.from_config({TASTE_CLICKS: None}).on is False
    assert Clicks.from_config({TASTE_CLICKS: 1}).on is False
    assert Clicks.from_config({TASTE_CLICKS: True}).on is True


def test_the_shipped_config_has_the_switch_off():
    """What a person who pulls this repo gets: exactly today's behaviour."""
    config = yaml.safe_load((REPO / "config" / "browser_proxy_config.yaml").read_text())
    assert config[TASTE_CLICKS] is False
    assert Clicks.from_config(config).on is False


def test_the_switch_off_stops_nothing_at_all():
    for tool in (CLICK_TOOL, "browser_navigate", "browser_snapshot", "echo"):
        assert Clicks(False).mine(tool) is False


def test_the_switch_on_stops_clicks_and_nothing_else():
    clicks = Clicks(True)
    assert clicks.mine(CLICK_TOOL) is True
    for tool in ("browser_navigate", "browser_snapshot", "browser_type", "echo"):
        assert clicks.mine(tool) is False


def _decide(decision, decided_by="gate", *, arguments=None, looking=None):
    """Clicks.decide with keywords, which anyio.run cannot pass itself."""

    async def once():
        return await Clicks(True).decide(
            decision,
            decided_by,
            arguments=arguments if arguments is not None else {"target": "e7"},
            looking=looking,
        )

    return anyio.run(once)


def test_a_click_with_no_browser_to_look_with_says_so():
    """The switch on, and no door: the guard cannot look, so it says that.

    Not an error to the agent and not a click through. The same sentence
    covers a door that broke between the gate's decision and this one.
    """
    decision, decided_by, look = _decide(Decision(ALLOW, "nothing in the way"))
    assert decision.action == ASK
    assert decision.reason == COULD_NOT_LOOK
    assert decided_by == DECIDED_BY
    assert look is None


def test_the_gates_own_reason_for_a_click_is_replaced():
    """With the switch on, what a person reads comes from the guard.

    The gate's sentence names a list in a policy file. It tells a person
    nothing about the button in front of them, which is what this round is for.
    """
    decision, _, _ = _decide(Decision(ASK, THE_GATES_REASON))
    assert decision.reason != THE_GATES_REASON


def test_a_click_that_names_nothing_to_press_asks():
    for arguments in ({}, {"target": ""}, {"target": "   "}, {"target": 7}):
        decision, _, _ = _decide(Decision(ALLOW, "fine"), arguments=arguments)
        assert decision.reason == NOTHING_NAMED, arguments


@pytest.mark.parametrize(
    "arguments,says",
    [
        ({"target": "e7", "doubleClick": True}, "double click"),
        ({"target": "e7", "button": "middle"}, "not the left button"),
        ({"target": "e7", "modifiers": ["Shift"]}, "modifier key"),
    ],
)
def test_a_press_that_is_not_one_plain_left_click_asks_before_any_look(arguments, says):
    """Checked before the browser is touched: nothing was tasted like that."""
    decision, _, look = _decide(Decision(ALLOW, "fine"), arguments=arguments)
    assert decision.action == ASK and says in decision.reason
    assert look is None


def test_the_tasting_never_turns_a_refusal_into_a_question():
    """The one rule. A block is given back exactly as it came.

    The tasting describes one button; it is not a rule and it does not get a
    vote on the rules. If it could answer a block with "ask a person", every
    refusal the gate makes would become a dialog box, and a person who presses
    Approve out of habit would be the whole of the gate.
    """
    refused = Decision(BLOCK, "two signals: unknown tool, payload size")
    decision, decided_by, look = _decide(refused)
    assert decision is refused
    assert decided_by == "gate"
    assert look is None


# ---------------------------------------------------------------------------
# both settings, through a real proxy
# ---------------------------------------------------------------------------


def _click_proxy(lab, tmp_path, *, taste_clicks: bool, approval_port: int) -> Path:
    """A browser-agent proxy with no door and the spy behind it."""
    baseline = tmp_path / "browser_baseline.json"
    baseline.write_text(
        json.dumps(
            demo_baseline(
                agent_id="browser-agent",
                tools=["browser_navigate", "browser_snapshot", CLICK_TOOL],
            )
        ),
        encoding="utf-8",
    )
    config_path = tmp_path / f"proxy_{taste_clicks}.yaml"
    config_path.write_text(
        yaml.safe_dump(
            {
                "agent_id": "browser-agent",
                "door": False,
                TASTE_CLICKS: taste_clicks,
                "downstream": {
                    "command": sys.executable,
                    "args": ["-m", "tests.spy_downstream_server"],
                    "env": _proxy_env(lab, SPY_LOG=str(tmp_path / f"spy_{taste_clicks}.txt")),
                },
                "log_path": str(tmp_path / f"calls_{taste_clicks}.jsonl"),
                "task_path": str(lab.task_path),
                "policy_path": str(lab.policy_path),
                "baseline_path": str(baseline),
                "known_jobs_path": str(lab.known_jobs_path),
                "approval_port": approval_port,
                "approval_timeout_seconds": 30,
            }
        ),
        encoding="utf-8",
    )
    return config_path


def _click_once(lab, tmp_path, *, taste_clicks: bool, answer: str) -> dict[str, object]:
    """One browser_click through a real proxy. Returns what a person saw."""
    from proxy.task_lock import ensure_approval_token

    lab.write_live_task()  # another process; it reads the real clock
    approval_port = _free_port()
    config_path = _click_proxy(
        lab, tmp_path, taste_clicks=taste_clicks, approval_port=approval_port
    )
    address = f"http://127.0.0.1:{approval_port}/{ensure_approval_token()}"
    seen: dict[str, object] = {}

    def read_the_page_and_answer(deadline: float) -> None:
        with httpx.Client(timeout=10) as client:
            while time.monotonic() < deadline:
                page = client.get(address).text
                if "request_id" not in page:
                    time.sleep(0.1)
                    continue
                seen["page"] = page
                request_id, code = _form_fields(page)
                client.post(
                    address + "/decide",
                    data={"request_id": request_id, "code": code, "answer": answer},
                )
                return
        seen["page"] = "nothing was waiting"

    async def scenario():
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client

        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "proxy.server", "--config", str(config_path)],
            env=_proxy_env(lab),
        )
        with anyio.fail_after(90):
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    async with anyio.create_task_group() as waiting:

                        async def answerer():
                            await anyio.to_thread.run_sync(
                                read_the_page_and_answer, time.monotonic() + 30
                            )

                        waiting.start_soon(answerer)
                        result = await session.call_tool(
                            CLICK_TOOL, {"element": "Press me", "target": "e7"}
                        )
                    seen["error"] = result.is_error
                    seen["text"] = "\n".join(
                        part.text for part in result.content if getattr(part, "text", None)
                    )

    anyio.run(scenario)

    log = tmp_path / f"calls_{taste_clicks}.jsonl"
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    seen["logged"] = [row for row in rows if row["tool_name"] == CLICK_TOOL]
    spy = tmp_path / f"spy_{taste_clicks}.txt"
    seen["arrived"] = spy.read_text(encoding="utf-8").split() if spy.exists() else []
    return seen


def test_with_the_switch_off_a_click_asks_for_the_reason_it_always_did(lab, tmp_path):
    """Off is today, to the letter, including the sentence on the page."""
    seen = _click_once(lab, tmp_path, taste_clicks=False, answer="deny")
    assert THE_GATES_REASON in str(seen["page"]), seen["page"]
    assert COULD_NOT_LOOK not in str(seen["page"])
    assert seen["arrived"] == [], seen
    logged = seen["logged"]
    assert len(logged) == 1 and logged[0]["decision"] == "block", logged
    assert logged[0]["decided_by"] == "human", logged


def test_with_the_switch_on_a_click_asks_with_the_tastings_reason(lab, tmp_path):
    """On, a person is still asked - and the sentence is the tasting's."""
    seen = _click_once(lab, tmp_path, taste_clicks=True, answer="deny")
    # No door in this config, so the guard has no browser to look with.
    assert COULD_NOT_LOOK in str(seen["page"]), seen["page"]
    assert THE_GATES_REASON not in str(seen["page"])
    assert seen["arrived"] == [], seen
    logged = seen["logged"]
    assert len(logged) == 1 and logged[0]["decision"] == "block", logged


def test_with_the_switch_on_approve_still_forwards_the_click(lab, tmp_path):
    """The switch asks. It does not stop a click a person approved."""
    seen = _click_once(lab, tmp_path, taste_clicks=True, answer="approve")
    assert seen["arrived"] == [CLICK_TOOL], seen
    logged = seen["logged"]
    assert len(logged) == 1 and logged[0]["decision"] == "allow", logged
    assert logged[0]["decided_by"] == "human", logged


# ---------------------------------------------------------------------------
# the switch on, with a real door and a real browser
# ---------------------------------------------------------------------------

CLI = REPO / "node_modules" / "@playwright" / "mcp" / "cli.js"


def _answer_the_page(
    address: str, answer: str, deadline: float, seen: dict, think_for: float = 0.0
) -> None:
    """Read the approval page, keep what it said, and press a button.

    `think_for` is how long the person reads before answering - the window a
    page has to change out from under them.
    """
    with httpx.Client(timeout=10) as client:
        while time.monotonic() < deadline:
            page = client.get(address).text
            if "request_id" not in page:
                time.sleep(0.1)
                continue
            seen.setdefault("pages", []).append(page)
            if think_for:
                time.sleep(think_for)
            request_id, code = _form_fields(page)
            client.post(
                address + "/decide",
                data={"request_id": request_id, "code": code, "answer": answer},
            )
            return
    seen.setdefault("pages", []).append("nothing was waiting")


def _click_through_a_door(
    lab, tmp_path, page_bytes, *, answer, find, after=None, think_for=0.0
):
    """One real click, through the proxy, the door, Chrome and the tool."""
    if not CLI.exists():
        pytest.skip("the Playwright MCP tool is not installed")

    from proxy.task_lock import ensure_approval_token
    from tests.door_support import Counter, counting_server

    counter = Counter()
    server, site = counting_server(counter, "good", pages={"/": page_bytes})
    lab.write_live_task(sites=[site])
    approval_port = _free_port()
    calls_log = tmp_path / "calls.jsonl"

    baseline = tmp_path / "browser_baseline.json"
    baseline.write_text(
        json.dumps(
            demo_baseline(
                agent_id="browser-agent",
                tools=["browser_navigate", "browser_snapshot", CLICK_TOOL],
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
                TASTE_CLICKS: True,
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
    address = f"http://127.0.0.1:{approval_port}/{ensure_approval_token()}"
    seen: dict[str, object] = {"site": site, "counter": counter}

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
                    await session.call_tool("browser_navigate", {"url": site + "/"})
                    snapshot = "\n".join(
                        part.text
                        for part in (await session.call_tool("browser_snapshot", {})).content
                        if getattr(part, "text", None)
                    )
                    seen["snapshot"] = snapshot
                    ref = find(snapshot)
                    seen["ref"] = ref

                    async with anyio.create_task_group() as waiting:

                        async def answerer():
                            await anyio.to_thread.run_sync(
                                _answer_the_page,
                                address,
                                answer,
                                time.monotonic() + 40,
                                seen,
                                think_for,
                            )

                        waiting.start_soon(answerer)
                        result = await session.call_tool(
                            CLICK_TOOL, {"element": "a button", "target": ref}
                        )
                    seen["error"] = result.is_error
                    seen["text"] = "\n".join(
                        part.text for part in result.content if getattr(part, "text", None)
                    )
                    if after is not None:
                        await after(session, seen)

    try:
        anyio.run(scenario)
    finally:
        server.shutdown()

    rows = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
    seen["rows"] = rows
    return seen


def _find(pattern):
    def finder(snapshot: str) -> str:
        found = re.search(pattern + r"[^\n]*\[ref=(\w+)\]", snapshot)
        assert found, snapshot[:600]
        return found.group(1)

    return finder


def test_the_guards_own_look_is_written_down_as_the_guards(lab, tmp_path):
    """Two calls the guard makes itself, and neither reads as the agent's."""
    seen = _click_through_a_door(
        lab,
        tmp_path,
        wb_pages.plain_page(0),
        answer="deny",
        find=_find(r'button "Press me"'),
    )
    rows = seen["rows"]
    guards = [row for row in rows if row["decided_by"] == "guard"]
    assert len(guards) == 2, [(r["tool_name"], r["decided_by"]) for r in rows]
    assert {row["tool_name"] for row in guards} == {"browser_snapshot"}
    assert all(row["decision"] == "allow" for row in guards)
    # And the look happened before the person was asked.
    click = [i for i, row in enumerate(rows) if row["tool_name"] == CLICK_TOOL]
    looks = [i for i, row in enumerate(rows) if row["decided_by"] == "guard"]
    assert max(looks) < click[0], [(r["tool_name"], r["decided_by"]) for r in rows]
    assert verify_chain(str(tmp_path / "calls.jsonl"))


def test_a_click_the_guard_could_look_at_asks_with_the_tastings_reason(lab, tmp_path):
    seen = _click_through_a_door(
        lab,
        tmp_path,
        wb_pages.plain_page(0),
        answer="deny",
        find=_find(r'button "Press me"'),
    )
    assert NOT_LOOKED_AT in str(seen["pages"]), seen["pages"]
    assert COULD_NOT_LOOK not in str(seen["pages"])


def test_the_agents_other_refs_still_work_after_the_guard_looked(lab, tmp_path):
    """The measured trap in asking the tool about one ref.

    A snapshot with a target replaces the tool's stored snapshot with that one
    element's subtree, and every other ref the agent holds stops resolving. The
    guard takes a plain snapshot afterwards for exactly this reason, and this
    is what says it worked.
    """

    async def after(session, seen):
        other = re.search(r'button "inner"[^\n]*\[ref=(\w+)\]', str(seen["snapshot"]))
        assert other, seen["snapshot"]
        answer = "\n".join(
            part.text
            for part in (
                await session.call_tool("browser_snapshot", {"target": other.group(1)})
            ).content
            if getattr(part, "text", None)
        )
        seen["other_ref"] = answer

    seen = _click_through_a_door(
        lab,
        tmp_path,
        wb_pages.plain_page(0),
        answer="deny",
        find=_find(r'button "Press me"'),
        after=after,
    )
    assert "not found" not in str(seen["other_ref"]), seen["other_ref"]
    assert "inner" in str(seen["other_ref"]), seen["other_ref"]


def test_a_page_that_changes_after_the_look_is_refused_after_approve(lab, tmp_path):
    """A person answered about one button. The page put another in its place.

    Approve is not carried over to a button nobody was shown. This is a block
    rather than a second question: what the person read is not what is there.
    """
    seen = _click_through_a_door(
        lab,
        tmp_path,
        # The swap lands 2 seconds in: after the guard's look, and while the
        # person is still reading.
        wb_pages.moving_page(2.0),
        answer="approve",
        find=_find(r'button "Read more"'),
        think_for=3.5,
    )
    assert seen["error"] is True, seen["text"]
    assert CHANGED_AFTER in str(seen["text"]), seen["text"]
    click = [row for row in seen["rows"] if row["tool_name"] == CLICK_TOOL]
    assert len(click) == 1 and click[0]["decision"] == "block", click
    assert click[0]["decided_by"] == "guard", click
    # The page load and Chrome's favicon, and nothing the press sent.
    paths = [path for _, _, path in seen["counter"].hits]
    assert set(paths) <= {"/", "/favicon.ico"}, paths
