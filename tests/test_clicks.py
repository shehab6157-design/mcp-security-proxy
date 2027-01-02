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
import sys
import time
from pathlib import Path

import anyio
import httpx2 as httpx
import yaml

from proxy.clicks import CLICK_TOOL, DECIDED_BY, NOT_LOOKED_AT, TASTE_CLICKS, Clicks
from proxy.gate import ALLOW, ASK, BLOCK, Decision
from proxy.test_client import demo_baseline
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


def test_a_click_becomes_a_question_with_the_tastings_reason():
    decision, decided_by = anyio.run(
        Clicks(True).decide, Decision(ALLOW, "nothing in the way"), "gate"
    )
    assert decision.action == ASK
    assert decision.reason == NOT_LOOKED_AT
    assert decided_by == DECIDED_BY


def test_the_gates_own_reason_for_a_click_is_replaced():
    """With the switch on, what a person reads comes from the tasting.

    The gate's sentence names a list in a policy file. It tells a person
    nothing about the button in front of them, which is what this round is for.
    """
    decision, _ = anyio.run(Clicks(True).decide, Decision(ASK, THE_GATES_REASON), "gate")
    assert decision.reason == NOT_LOOKED_AT


def test_the_tasting_never_turns_a_refusal_into_a_question():
    """The one rule. A block is given back exactly as it came.

    The tasting describes one button; it is not a rule and it does not get a
    vote on the rules. If it could answer a block with "ask a person", every
    refusal the gate makes would become a dialog box, and a person who presses
    Approve out of habit would be the whole of the gate.
    """
    refused = Decision(BLOCK, "two signals: unknown tool, payload size")
    decision, decided_by = anyio.run(Clicks(True).decide, refused, "gate")
    assert decision is refused
    assert decided_by == "gate"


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
    assert NOT_LOOKED_AT not in str(seen["page"])
    assert seen["arrived"] == [], seen
    logged = seen["logged"]
    assert len(logged) == 1 and logged[0]["decision"] == "block", logged
    assert logged[0]["decided_by"] == "human", logged


def test_with_the_switch_on_a_click_asks_with_the_tastings_reason(lab, tmp_path):
    """On, a person is still asked - and the sentence is the tasting's."""
    seen = _click_once(lab, tmp_path, taste_clicks=True, answer="deny")
    assert NOT_LOOKED_AT in str(seen["page"]), seen["page"]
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
