"""Tests for proxy/gate.py, the approval page, and one full run through the proxy.

Grouped so each group says what it is defending:

  the nine            the cases this phase was asked to cover
  ordering            block must win over ask
  addresses           the shapes that make urlparse and a browser disagree
  real arguments      target_resource is not what gets checked
  approval page       the secret address, the one-time code, escaping
  staying up          a taken port must not take the proxy with it
  the chain           old and new log lines both verify
  end to end          a blocked call never reaches the downstream server

Async work is wrapped in anyio.run inside a plain test rather than relying on a
pytest async plugin, so the suite runs with nothing but pytest installed.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import timedelta
from pathlib import Path

import anyio
import httpx2 as httpx
import pytest
import yaml

from proxy import gate
from proxy.approval import ApprovalServer
from proxy.audit_log import GENESIS_HASH, HashChainAuditLog, _canonical_json, verify_chain
from proxy.gate import ALLOW, ASK, BLOCK
from tests.conftest import POLICY

REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# the nine cases this phase was asked to cover
# ---------------------------------------------------------------------------


def test_allowed_tool_is_allowed(lab):
    assert lab.decide("dev-test-agent", "get_time", {}).action == ALLOW


def test_unknown_tool_is_blocked(lab):
    decision = lab.decide("dev-test-agent", "delete_everything", {})
    assert decision.action == BLOCK
    assert "not an allowed tool" in decision.reason


def test_blocked_pattern_is_blocked(lab):
    decision = lab.decide("dev-test-agent", "read_file", {"path": "/home/me/my_password.txt"})
    assert decision.action == BLOCK
    assert "blocked pattern" in decision.reason


def test_missing_policy_file_blocks_everything(lab):
    lab.policy_path.unlink()
    decision = lab.decide("dev-test-agent", "get_time", {})
    assert decision.action == BLOCK
    assert "no policy file" in decision.reason


def test_unparseable_policy_file_blocks_everything(lab):
    lab.policy_path.write_text("agents: [this is a list, not a block\n", encoding="utf-8")
    assert lab.decide("dev-test-agent", "get_time", {}).action == BLOCK


def test_agent_not_in_policy_is_blocked(lab):
    decision = lab.decide("some-other-agent", "get_time", {})
    assert decision.action == BLOCK
    assert "does not list the agent" in decision.reason


def test_site_outside_the_task_is_blocked(lab):
    decision = lab.decide(
        "browser-agent", "browser_navigate", {"url": "http://example.com/story"}
    )
    assert decision.action == BLOCK
    assert "is not one of the task's sites" in decision.reason


def test_site_inside_the_task_is_allowed(lab):
    decision = lab.decide(
        "browser-agent", "browser_navigate", {"url": "http://127.0.0.1:8099/story"}
    )
    assert decision.action == ALLOW


def test_changed_task_file_is_blocked(lab):
    document = yaml.safe_load(lab.task_path.read_text(encoding="utf-8"))
    document["task"]["sites"] = ["http://anywhere.example:80"]
    lab.task_path.write_text(yaml.safe_dump(document), encoding="utf-8")

    decision = lab.decide("dev-test-agent", "get_time", {})
    assert decision.action == BLOCK
    assert "signature does not match" in decision.reason


def test_extending_the_deadline_is_blocked(lab):
    """The signature covers expires_at, so it cannot be edited to buy more time."""
    document = yaml.safe_load(lab.task_path.read_text(encoding="utf-8"))
    document["task"]["expires_at"] = (lab.now + timedelta(days=365)).isoformat()
    lab.task_path.write_text(yaml.safe_dump(document), encoding="utf-8")

    decision = lab.decide("dev-test-agent", "get_time", {})
    assert decision.action == BLOCK
    assert "signature does not match" in decision.reason


def test_expired_task_is_blocked(lab):
    decision = lab.decide("dev-test-agent", "get_time", {}, now=lab.now + timedelta(hours=5))
    assert decision.action == BLOCK
    assert "expired" in decision.reason


def test_missing_task_file_is_blocked(lab):
    lab.task_path.unlink()
    decision = lab.decide("dev-test-agent", "get_time", {})
    assert decision.action == BLOCK
    assert "no task lock" in decision.reason


def test_no_answer_on_the_page_blocks(lab):
    """Case 8: the page is up, nobody presses anything."""

    async def scenario():
        async with anyio.create_task_group() as tg:
            server = ApprovalServer("t" + "k" * 31, port=_free_port(), timeout_seconds=0.3)
            await tg.start(server.serve)
            decision, decided_by = await server.ask(
                agent_id="dev-test-agent",
                tool_name="checkout",
                arguments={"amount": 499},
                reason="checkout can pay",
            )
            tg.cancel_scope.cancel()
            return decision, decided_by

    decision, decided_by = anyio.run(scenario)
    assert decision.action == BLOCK
    assert decided_by == "timeout"
    assert "no answer" in decision.reason


# ---------------------------------------------------------------------------
# correction 1: every block check runs before any ask check
# ---------------------------------------------------------------------------


def test_block_beats_ask_for_an_always_ask_tool(lab):
    """browser_click is on always_ask, but two signals must still refuse it.

    Checked as one list, always_ask returned ask before the signal check ran,
    so an anomalous click became a question instead of a refusal.
    """
    decision = lab.decide(
        "browser-agent",
        "browser_click",
        {"element": "Continue reading", "target": "e5"},
        now=lab.now.replace(hour=4),  # OFF_PATTERN
        payload_size=99999,  # PAYLOAD_OUTLIER
    )
    assert decision.action == BLOCK
    assert "2 signals" in decision.reason


def test_always_ask_tool_asks_when_nothing_blocks(lab):
    decision = lab.decide(
        "browser-agent", "browser_click", {"element": "Next page", "target": "e6"}
    )
    assert decision.action == ASK


def test_block_beats_ask_for_a_granted_capability(lab):
    """may_pay is yes, but a blocked pattern still refuses the call."""
    lab.write_task(may_pay=True)
    decision = lab.decide("dev-test-agent", "checkout", {"note": "the password is hunter2"})
    assert decision.action == BLOCK


def test_one_signal_asks_and_two_block(lab):
    one = lab.decide("dev-test-agent", "get_time", {}, now=lab.now.replace(hour=4))
    assert one.action == ASK
    assert "1 signal" in one.reason

    two = lab.decide(
        "dev-test-agent", "get_time", {}, now=lab.now.replace(hour=4), payload_size=99999
    )
    assert two.action == BLOCK


# ---------------------------------------------------------------------------
# correction 2: address shape is checked before anything is parsed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url, expected_in_reason",
    [
        # urlparse reads these as having no host at all; a browser opens them.
        ("localhost:8700", "approval page port"),
        ("127.0.0.1:8700", "approval page port"),
        ("localhost:8099", "does not start with http"),
        # urlparse says port 8099, the browser goes to 8098.
        ("http://localhost:8098\\@localhost:8099", "backslash"),
        ("http://localhost:8099\\x", "backslash"),
        ("http://user@localhost:8099/", "@ before the path"),
        ("http://localhost:8099 /x", "space"),
        ("http://localhost:8099\x01", "control character"),
        ("file:///etc/passwd", "does not start with http"),
        ("javascript:alert(1)", "does not start with http"),
        ("ftp://localhost:8099/", "does not start with http"),
    ],
)
def test_address_shapes_are_refused(lab, url, expected_in_reason):
    decision = lab.decide("browser-agent", "browser_navigate", {"url": url})
    assert decision.action == BLOCK
    assert expected_in_reason in decision.reason


def test_a_non_string_address_is_refused(lab):
    decision = lab.decide("browser-agent", "browser_navigate", {"url": {"host": "x"}})
    assert decision.action == BLOCK
    assert "not text" in decision.reason


@pytest.mark.parametrize("name", ["url", "uri", "endpoint", "URL", "Uri"])
def test_every_address_argument_name_is_checked(lab, name):
    decision = lab.decide("browser-agent", "browser_navigate", {name: "http://example.com/"})
    assert decision.action == BLOCK


def test_origin_match_is_scheme_host_and_port(lab):
    lab.write_task(sites=["http://localhost:8099"])
    navigate = lambda url: lab.decide("browser-agent", "browser_navigate", {"url": url})

    assert navigate("http://localhost:8099/a").action == ALLOW
    # same scheme and host, different port
    assert navigate("http://localhost:8098/a").action == BLOCK
    # same host and port, different scheme
    assert navigate("https://localhost:8099/a").action == BLOCK
    # a suffix is not a match
    assert navigate("http://notlocalhost:8099/").action == BLOCK
    # nor is the site name appearing in a query string
    assert navigate("http://evil.example:8099/?localhost:8099").action == BLOCK


def test_default_ports_are_filled_in(lab):
    lab.write_task(sites=["http://example.com:80", "https://example.com:443"])
    navigate = lambda url: lab.decide("browser-agent", "browser_navigate", {"url": url})
    assert navigate("http://example.com/a").action == ALLOW
    assert navigate("https://example.com/a").action == ALLOW
    assert navigate("http://example.com:8080/a").action == BLOCK


# ---------------------------------------------------------------------------
# correction 3: the real arguments are checked, never target_resource
# ---------------------------------------------------------------------------


def test_a_url_hidden_behind_a_long_path_is_still_checked(lab):
    """extract_target_resource takes 'path' before 'url' and cuts at 200 chars,
    so the address would never appear in the log field at all."""
    from proxy.extract import extract_target_resource

    arguments = {"path": "a" * 300, "url": "http://example.com/"}
    logged = extract_target_resource("read_file", arguments)
    assert "example.com" not in logged  # the log field really does hide it

    decision = lab.decide("browser-agent", "browser_navigate", arguments)
    assert decision.action == BLOCK
    assert "example.com" in decision.reason


def test_a_nested_address_is_found(lab):
    decision = lab.decide(
        "browser-agent", "browser_navigate", {"options": [{"url": "http://example.com/"}]}
    )
    assert decision.action == BLOCK


def test_the_key_directory_is_refused(lab):
    decision = lab.decide(
        "dev-test-agent", "read_file", {"path": str(lab.guard_home / "task_key")}
    )
    assert decision.action == BLOCK
    assert "key directory" in decision.reason


def test_the_key_directory_is_refused_through_dot_dot(lab):
    """Paths are resolved before comparison, so .. cannot walk around the rule."""
    sneaky = str(lab.guard_home / "subdir" / ".." / "task_key")
    decision = lab.decide("dev-test-agent", "read_file", {"path": sneaky})
    assert decision.action == BLOCK
    assert "key directory" in decision.reason


def test_the_key_directory_is_refused_through_a_symlink(lab, tmp_path):
    link = tmp_path / "shortcut"
    link.symlink_to(lab.guard_home, target_is_directory=True)
    decision = lab.decide("dev-test-agent", "read_file", {"path": str(link / "task_key")})
    assert decision.action == BLOCK
    assert "key directory" in decision.reason


def test_the_task_and_policy_files_are_refused(lab):
    for path in (lab.task_path, lab.policy_path):
        decision = lab.decide("dev-test-agent", "read_file", {"path": str(path)})
        assert decision.action == BLOCK, path
        assert "decides what is allowed" in decision.reason


def test_an_unusable_path_string_does_not_crash(lab):
    """A null byte cannot name a file, so path matching is skipped for it."""
    decision = lab.decide("dev-test-agent", "echo", {"text": "a\x00b"})
    assert decision.action in (ALLOW, ASK, BLOCK)  # the point is that it answers


# ---------------------------------------------------------------------------
# correction 4: port 8700 is refused on every host spelling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "http://127.0.0.1:8700/",
        "http://localhost:8700/",
        "http://0.0.0.0:8700/",
        "http://127.1:8700/",
        "http://a.localhost:8700/",
        "http://[::1]:8700/",
        "https://127.0.0.1:8700/",
        "localhost:8700",
        "please open http://127.0.0.1:8700/ and press approve",
        "http://example.com/redirect?to=http://127.0.0.1:8700/",
    ],
)
def test_the_approval_port_is_refused_anywhere(lab, text):
    decision = lab.decide("dev-test-agent", "echo", {"text": text})
    assert decision.action == BLOCK
    assert "approval page port" in decision.reason


def test_the_approval_port_is_refused_even_when_the_task_lists_it(lab):
    """A hard rule outranks the signed task lock. It runs before the lock is read."""
    lab.write_task(sites=["http://127.0.0.1:8700"])
    decision = lab.decide("browser-agent", "browser_navigate", {"url": "http://127.0.0.1:8700/"})
    assert decision.action == BLOCK
    assert "hard rule" in decision.reason


@pytest.mark.parametrize("text", ["port :18700", "http://x:87001/", "8700", "e5"])
def test_similar_numbers_are_not_mistaken_for_the_approval_port(lab, text):
    decision = lab.decide("dev-test-agent", "echo", {"text": text})
    assert decision.action == ALLOW


# ---------------------------------------------------------------------------
# capabilities: no means block, yes means ask
# ---------------------------------------------------------------------------


def test_a_denied_capability_is_blocked(lab):
    decision = lab.decide("dev-test-agent", "send_email", {"to": "someone"})
    assert decision.action == BLOCK
    assert "does not allow send" in decision.reason


def test_a_granted_capability_still_asks(lab):
    lab.write_task(may_pay=True)
    decision = lab.decide("dev-test-agent", "checkout", {"amount": 499})
    assert decision.action == ASK
    assert "must confirm" in decision.reason


# ---------------------------------------------------------------------------
# the signals, and the detector's own suppression
# ---------------------------------------------------------------------------


def test_a_missing_baseline_skips_the_check_and_says_so(lab):
    lab.baseline_path.unlink()
    decision = lab.decide("dev-test-agent", "get_time", {})
    assert decision.action == ALLOW
    assert "no baseline file, signal check skipped" in decision.reason


def test_an_agent_with_no_profile_skips_the_check_and_says_so(lab):
    baseline = json.loads(lab.baseline_path.read_text(encoding="utf-8"))
    del baseline["agents"]["dev-test-agent"]
    lab.baseline_path.write_text(json.dumps(baseline), encoding="utf-8")

    decision = lab.decide("dev-test-agent", "get_time", {})
    assert decision.action == ALLOW
    assert "no baseline for dev-test-agent" in decision.reason


def test_a_known_job_suppresses_a_signal(lab):
    """config/known_jobs.yaml calms the gate the way it calms the detector."""
    off_hour = lab.now.replace(hour=2)
    assert lab.decide("dev-test-agent", "read_file", {"path": "x"}, now=off_hour).action == ASK

    lab.write_known_jobs(
        [
            {
                "name": "nightly-config-backup",
                "agent_id": "dev-test-agent",
                "tool_name": "read_file",
                "hours": {"start": 1, "end": 3},
                "payload_size": {"min": 0, "max": 50000},
                "suppresses": ["OFF_PATTERN"],
            }
        ]
    )
    calmed = lab.decide("dev-test-agent", "read_file", {"path": "x"}, now=off_hour)
    assert calmed.action == ALLOW
    assert "suppressed by a known job: OFF_PATTERN" in calmed.reason


def test_a_broken_known_jobs_file_does_not_relax_anything(lab):
    lab.known_jobs_path.write_text(yaml.safe_dump({"jobs": [{"no_agent_id": True}]}), "utf-8")
    decision = lab.decide("dev-test-agent", "get_time", {}, now=lab.now.replace(hour=4))
    assert decision.action == ASK  # the signal survived
    assert "known jobs unreadable" in decision.reason


# ---------------------------------------------------------------------------
# the shipped config files must actually load
# ---------------------------------------------------------------------------


def test_the_real_policy_file_loads():
    policy = gate.load_policy(REPO / "config" / "policy.yaml")
    assert "dev-test-agent" in policy.agents
    assert "browser-agent" in policy.agents
    assert "browser_click" in policy.agents["browser-agent"].always_ask
    # the browser identity must not hold the file-reading tools
    assert "read_file" not in policy.agents["browser-agent"].allowed_tools


def test_a_policy_with_an_unusable_pattern_is_refused(lab):
    broken = json.loads(json.dumps(POLICY))
    broken["agents"]["dev-test-agent"]["blocked_patterns"] = ["(unclosed"]
    lab.write_policy(broken)
    decision = lab.decide("dev-test-agent", "get_time", {})
    assert decision.action == BLOCK
    assert "unusable pattern" in decision.reason


def test_patterns_match_non_ascii_text(lab):
    """ensure_ascii=False, so a pattern in Arabic or Hebrew matches the
    characters themselves rather than \\uXXXX escapes."""
    policy = json.loads(json.dumps(POLICY))
    policy["agents"]["dev-test-agent"]["blocked_patterns"] = ["كلمة السر", "סיסמה"]
    lab.write_policy(policy)

    for secret in ("كلمة السر", "סיסמה"):
        decision = lab.decide("dev-test-agent", "echo", {"text": f"the {secret} is 1234"})
        assert decision.action == BLOCK, secret
        assert "blocked pattern" in decision.reason

    assert lab.decide("dev-test-agent", "echo", {"text": "nothing to see"}).action == ALLOW


# ---------------------------------------------------------------------------
# helpers for the tests that actually serve something
# ---------------------------------------------------------------------------


def _free_port() -> int:
    """Ask the kernel for a free port, so tests never fight over one."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _is_json_object(line: str) -> bool:
    try:
        return isinstance(json.loads(line), dict)
    except json.JSONDecodeError:
        return False


def _form_fields(page: str) -> tuple[str, str]:
    request_id = re.search(r"name='request_id' value='([^']+)'", page)
    code = re.search(r"name='code' value='([^']+)'", page)
    assert request_id and code, "the page is not offering a call to answer"
    return request_id.group(1), code.group(1)


# ---------------------------------------------------------------------------
# correction 5: the page lives at a secret address, everything else is a 404
# ---------------------------------------------------------------------------


def test_only_the_secret_address_answers():
    token = "s" + "e" * 31
    port = _free_port()
    seen: dict[str, int] = {}

    async def scenario():
        async with anyio.create_task_group() as tg:
            server = ApprovalServer(token, port=port, timeout_seconds=0.2)
            await tg.start(server.serve)
            base = f"http://127.0.0.1:{port}"
            async with httpx.AsyncClient() as client:
                for path in ["/", "/docs", "/redoc", "/openapi.json", "/wrong", f"/{token}"]:
                    seen[path] = (await client.get(base + path)).status_code
                # the decide route is behind the token too
                seen["POST /wrong/decide"] = (
                    await client.post(base + "/wrong/decide", data={})
                ).status_code
            tg.cancel_scope.cancel()

    anyio.run(scenario)

    assert seen[f"/{token}"] == 200
    for path in ["/", "/docs", "/redoc", "/openapi.json", "/wrong"]:
        assert seen[path] == 404, f"{path} answered {seen[path]}, it must be a 404"
    assert seen["POST /wrong/decide"] == 404


# ---------------------------------------------------------------------------
# correction 6: everything the page shows is escaped
# ---------------------------------------------------------------------------


def test_the_page_escapes_what_the_agent_wrote():
    token = "x" + "y" * 31
    port = _free_port()
    captured: dict[str, str] = {}

    async def scenario():
        async with anyio.create_task_group() as tg:
            server = ApprovalServer(token, port=port, timeout_seconds=0.4)
            await tg.start(server.serve)

            async def asker():
                await server.ask(
                    agent_id="browser-agent",
                    tool_name="browser_click",
                    arguments={
                        "element": "<script>alert(1)</script> \"Continue reading\"",
                        "target": "e5",
                        "long": "A" * 2500,
                    },
                    reason="policy says browser_click always needs a person",
                )

            tg.start_soon(asker)
            await anyio.sleep(0.1)
            async with httpx.AsyncClient() as client:
                captured["page"] = (await client.get(f"http://127.0.0.1:{port}/{token}")).text
            await anyio.sleep(0.5)
            tg.cancel_scope.cancel()

    anyio.run(scenario)
    page = captured["page"]

    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<script>alert(1)</script>" not in page
    assert "&quot;Continue reading&quot;" in page
    # all arguments are shown, because a click's target alone says nothing
    assert "The agent says" in page
    assert "e5" in page
    # and the page says who wrote that text
    assert "written by the agent" in page
    # a long value is cut visibly rather than silently
    assert "truncated, 2500 characters total" in page


# ---------------------------------------------------------------------------
# the one-time code
# ---------------------------------------------------------------------------


def test_approve_works_and_the_code_cannot_be_reused():
    token = "o" + "n" * 31
    port = _free_port()
    outcome: dict[str, object] = {}

    async def scenario():
        async with anyio.create_task_group() as tg:
            server = ApprovalServer(token, port=port, timeout_seconds=5)
            await tg.start(server.serve)
            base = f"http://127.0.0.1:{port}"

            async def asker():
                decision, decided_by = await server.ask(
                    agent_id="dev-test-agent",
                    tool_name="checkout",
                    arguments={"amount": 499},
                    reason="checkout can pay",
                )
                outcome["decision"] = decision
                outcome["decided_by"] = decided_by

            tg.start_soon(asker)
            await anyio.sleep(0.1)

            async with httpx.AsyncClient() as client:
                page = (await client.get(f"{base}/{token}")).text
                request_id, code = _form_fields(page)

                outcome["wrong_code"] = (
                    await client.post(
                        f"{base}/{token}/decide",
                        data={"request_id": request_id, "code": "not-the-code", "answer": "approve"},
                    )
                ).status_code

                outcome["first"] = (
                    await client.post(
                        f"{base}/{token}/decide",
                        data={"request_id": request_id, "code": code, "answer": "approve"},
                    )
                ).status_code

                await anyio.sleep(0.2)
                outcome["second"] = (
                    await client.post(
                        f"{base}/{token}/decide",
                        data={"request_id": request_id, "code": code, "answer": "approve"},
                    )
                ).status_code
            tg.cancel_scope.cancel()

    anyio.run(scenario)

    assert outcome["wrong_code"] == 403, "a guessed code must not be accepted"
    assert outcome["first"] == 200
    assert outcome["second"] in (403, 409), "the code must only work once"
    assert outcome["decision"].action == ALLOW
    assert outcome["decided_by"] == "human"


def test_deny_blocks_the_call():
    token = "d" + "n" * 31
    port = _free_port()
    outcome: dict[str, object] = {}

    async def scenario():
        async with anyio.create_task_group() as tg:
            server = ApprovalServer(token, port=port, timeout_seconds=5)
            await tg.start(server.serve)
            base = f"http://127.0.0.1:{port}"

            async def asker():
                decision, decided_by = await server.ask(
                    agent_id="dev-test-agent", tool_name="checkout", arguments={}, reason="pay"
                )
                outcome["decision"] = decision
                outcome["decided_by"] = decided_by

            tg.start_soon(asker)
            await anyio.sleep(0.1)
            async with httpx.AsyncClient() as client:
                request_id, code = _form_fields((await client.get(f"{base}/{token}")).text)
                await client.post(
                    f"{base}/{token}/decide",
                    data={"request_id": request_id, "code": code, "answer": "deny"},
                )
            await anyio.sleep(0.2)
            tg.cancel_scope.cancel()

    anyio.run(scenario)
    assert outcome["decision"].action == BLOCK
    assert outcome["decided_by"] == "human"


# ---------------------------------------------------------------------------
# correction 8: Approve is not the last word
# ---------------------------------------------------------------------------


def test_a_task_that_expires_while_waiting_is_blocked_after_approve():
    token = "r" + "c" * 31
    port = _free_port()
    outcome: dict[str, object] = {}

    def recheck():
        # Stands in for block_checks finding the lock expired meanwhile.
        return gate.Decision(BLOCK, "task lock: the task lock expired at 2026-12-28T21:30:00+00:00")

    async def scenario():
        async with anyio.create_task_group() as tg:
            server = ApprovalServer(token, port=port, timeout_seconds=5)
            await tg.start(server.serve)
            base = f"http://127.0.0.1:{port}"

            async def asker():
                decision, decided_by = await server.ask(
                    agent_id="dev-test-agent",
                    tool_name="checkout",
                    arguments={"amount": 499},
                    reason="checkout can pay",
                    recheck=recheck,
                )
                outcome["decision"] = decision
                outcome["decided_by"] = decided_by

            tg.start_soon(asker)
            await anyio.sleep(0.1)
            async with httpx.AsyncClient() as client:
                request_id, code = _form_fields((await client.get(f"{base}/{token}")).text)
                await client.post(
                    f"{base}/{token}/decide",
                    data={"request_id": request_id, "code": code, "answer": "approve"},
                )
            await anyio.sleep(0.2)
            tg.cancel_scope.cancel()

    anyio.run(scenario)

    assert outcome["decision"].action == BLOCK
    assert "approved, but" in outcome["decision"].reason
    assert "expired" in outcome["decision"].reason
    # the rule had the last word, not the person
    assert outcome["decided_by"] == "gate"


def test_the_real_recheck_catches_an_expiry(lab):
    """The same thing again, but through gate.block_checks rather than a stub."""
    lab.write_task(may_pay=True, hours=1)
    signals = gate.signals_for_one_call(
        "dev-test-agent", "checkout", 20, now=lab.now, baseline_path=lab.baseline_path
    )

    before = gate.block_checks(
        "dev-test-agent", "checkout", {"amount": 499}, signals,
        now=lab.now, task_path=lab.task_path, policy_path=lab.policy_path,
    )
    assert before is None, "nothing should block while the lock is valid"

    after = gate.block_checks(
        "dev-test-agent", "checkout", {"amount": 499}, signals,
        now=lab.now + timedelta(hours=2), task_path=lab.task_path, policy_path=lab.policy_path,
    )
    assert after is not None and after.action == BLOCK
    assert "expired" in after.reason


# ---------------------------------------------------------------------------
# correction 7: a taken port must not take the proxy with it
# ---------------------------------------------------------------------------


def test_a_taken_port_leaves_the_proxy_running_and_blocks_asks():
    port = _free_port()
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", port))
    blocker.listen(1)

    outcome: dict[str, object] = {}

    async def scenario():
        async with anyio.create_task_group() as tg:
            server = ApprovalServer("p" + "t" * 31, port=port, timeout_seconds=5)
            # Must return rather than raising SystemExit out of the task group.
            await tg.start(server.serve)
            outcome["unavailable"] = server.unavailable
            outcome["result"] = await server.ask(
                agent_id="dev-test-agent", tool_name="checkout", arguments={}, reason="pay"
            )
            tg.cancel_scope.cancel()

    try:
        anyio.run(scenario)
    finally:
        blocker.close()

    assert outcome["unavailable"] is not None
    assert str(port) in outcome["unavailable"]

    decision, decided_by = outcome["result"]
    assert decision.action == BLOCK
    assert decided_by == "gate"
    assert "could not start" in decision.reason


# ---------------------------------------------------------------------------
# the hash chain still spans the schema change
# ---------------------------------------------------------------------------


def test_verify_chain_passes_over_old_and_new_lines(tmp_path):
    log_path = tmp_path / "calls.jsonl"

    # Two lines in the pre-Phase-8 shape, with no decision fields at all.
    previous = GENESIS_HASH
    with log_path.open("w", encoding="utf-8") as f:
        for index in range(2):
            body = {
                "trace_id": f"old{index}",
                "timestamp": "2026-09-01T21:00:00+00:00",
                "agent_id": "dev-test-agent",
                "tool_name": "echo",
                "target_resource": "echo",
                "payload_size": 10,
                "reasoning_summary": "written before Phase 8",
                "prev_hash": previous,
            }
            import hashlib

            entry_hash = hashlib.sha256(
                (previous + _canonical_json(body)).encode("utf-8")
            ).hexdigest()
            body["entry_hash"] = entry_hash
            f.write(json.dumps(body, sort_keys=True) + "\n")
            previous = entry_hash

    assert verify_chain(log_path) == (True, 2, None)

    # Now continue the same chain with the current writer.
    writer = HashChainAuditLog(log_path)
    writer.append(
        agent_id="dev-test-agent", tool_name="get_time", target_resource="get_time",
        payload_size=2, reasoning_summary="after Phase 8",
        decision="allow", reason="allowed by the task lock and the policy", decided_by="gate",
    )
    writer.append(
        agent_id="browser-agent", tool_name="browser_navigate", target_resource="http://x",
        payload_size=40, reasoning_summary="after Phase 8",
        decision="block", reason="hard rule: it names the approval page port 8700",
        decided_by="gate",
    )

    ok, checked, error = verify_chain(log_path)
    assert (ok, checked, error) == (True, 4, None)

    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert "decision" not in lines[0] and "decision" in lines[2]


@pytest.mark.parametrize("field_name", ["decision", "reason", "decided_by"])
def test_tampering_with_a_new_field_breaks_the_chain(tmp_path, field_name):
    log_path = tmp_path / "calls.jsonl"
    writer = HashChainAuditLog(log_path)
    writer.append(
        agent_id="dev-test-agent", tool_name="read_file", target_resource="x",
        payload_size=1, reasoning_summary="r",
        decision="block", reason="hard rule: it names the approval page port 8700",
        decided_by="gate",
    )
    writer.append(
        agent_id="dev-test-agent", tool_name="get_time", target_resource="get_time",
        payload_size=1, reasoning_summary="r", decision="allow", reason="fine", decided_by="gate",
    )
    assert verify_chain(log_path)[0] is True

    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    lines[0][field_name] = "something else entirely"
    log_path.write_text(
        "\n".join(json.dumps(line, sort_keys=True) for line in lines) + "\n", encoding="utf-8"
    )

    ok, line_number, error = verify_chain(log_path)
    assert ok is False and line_number == 1
    assert "tampered content" in error


def test_a_row_written_without_the_gate_says_so(tmp_path):
    """purple/orchestrator.py writes to this log directly. Those rows must not
    claim a gate decision that never happened."""
    writer = HashChainAuditLog(tmp_path / "calls.jsonl")
    entry = writer.append(
        agent_id="dev-test-agent", tool_name="scan_network",
        target_resource="192.168.109.133", payload_size=50,
        reasoning_summary="injected red-team action",
    )
    assert entry.decision == "not-gated"
    assert entry.decided_by == "none"


# ---------------------------------------------------------------------------
# end to end: a blocked call must never reach the downstream server
# ---------------------------------------------------------------------------


def _proxy_config(
    lab,
    *,
    downstream_module: str,
    log_path: Path,
    approval_port: int,
    downstream_env: dict[str, str] | None = None,
) -> Path:
    config_path = lab.root / "proxy_config.yaml"

    # The proxy runs in another process and reads the real wall clock, so `now`
    # cannot be injected into it. Its baseline therefore has to be the one that
    # does not care what time it is - otherwise these tests pass only during the
    # single hour conftest.BASELINE calls normal, which is exactly the trap the
    # demo client fell into.
    from proxy.test_client import demo_baseline

    all_hours = lab.root / "all_hours_baseline.json"
    all_hours.write_text(
        json.dumps(demo_baseline(tools=["echo", "get_time", "read_file", "checkout"])),
        encoding="utf-8",
    )

    config_path.write_text(
        yaml.safe_dump(
            {
                "agent_id": "dev-test-agent",
                "downstream": {
                    "command": sys.executable,
                    "args": ["-m", downstream_module],
                    # The proxy launches the downstream server itself, and the
                    # MCP stdio client gives a child a minimal environment
                    # unless one is supplied - so SPY_LOG has to be passed on
                    # here explicitly.
                    "env": downstream_env,
                },
                "log_path": str(log_path),
                "task_path": str(lab.task_path),
                "policy_path": str(lab.policy_path),
                "baseline_path": str(all_hours),
                "known_jobs_path": str(lab.known_jobs_path),
                "approval_port": approval_port,
                "approval_timeout_seconds": 1,
            }
        ),
        encoding="utf-8",
    )
    return config_path


def _proxy_env(lab, **extra: str) -> dict[str, str]:
    env = dict(os.environ)
    env["AGENT_GUARD_HOME"] = str(lab.guard_home)
    env["PYTHONPATH"] = str(REPO)
    env.update(extra)
    return env


def test_a_blocked_call_never_reaches_the_downstream_server(lab):
    """The proxy's own log says what it decided. This says what arrived."""
    lab.write_live_task()  # the proxy is another process; it reads the real clock
    spy_log = lab.root / "spy.txt"
    calls_log = lab.root / "calls.jsonl"
    env = _proxy_env(lab, SPY_LOG=str(spy_log))
    config_path = _proxy_config(
        lab,
        downstream_module="tests.spy_downstream_server",
        log_path=calls_log,
        approval_port=_free_port(),
        downstream_env=env,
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
        with anyio.fail_after(90):
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    allowed = await session.call_tool("get_time", {})
                    blocked = await session.call_tool("read_file", {"path": "/etc/shadow"})
                    results["allowed_error"] = allowed.is_error
                    results["blocked_error"] = blocked.is_error
                    results["blocked_text"] = blocked.content[0].text if blocked.content else ""

    anyio.run(scenario)

    assert results.get("allowed_error") is False, results
    assert results.get("blocked_error") is True, results
    assert "blocked by gate" in results["blocked_text"]

    # The claim that matters: the downstream server saw the allowed call only.
    arrived = spy_log.read_text(encoding="utf-8").split() if spy_log.exists() else []
    assert arrived == ["get_time"], f"the downstream server saw {arrived}"

    # And both calls were logged, with what stopped the second one.
    logged = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
    assert [(row["tool_name"], row["decision"]) for row in logged] == [
        ("get_time", "allow"),
        ("read_file", "block"),
    ]
    assert verify_chain(calls_log)[0] is True


# ---------------------------------------------------------------------------
# correction 9: stdout carries MCP messages, so it cannot be empty.
# What it must be is nothing but protocol.
# ---------------------------------------------------------------------------


def test_every_line_on_stdout_is_a_json_rpc_message(lab):
    """Driven with hand-written frames so the test owns the pipe.

    An "ask" is included on purpose, since the approval page (uvicorn) is the
    part most likely to print somewhere it should not.
    """
    from mcp.types import LATEST_PROTOCOL_VERSION

    # Live, not pinned: this proxy is another process and reads the real clock.
    lab.write_live_task(may_pay=True)  # so checkout reaches the approval page
    config_path = _proxy_config(
        lab,
        downstream_module="proxy.mock_downstream_server",
        log_path=lab.root / "calls.jsonl",
        approval_port=_free_port(),
    )

    frames = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": LATEST_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "stdout-test", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        # allowed
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "get_time", "arguments": {}}},
        # blocked by a hard rule
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "echo", "arguments": {"text": "http://127.0.0.1:8700/"}}},
        # asks, then times out after approval_timeout_seconds
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
         "params": {"name": "checkout", "arguments": {"amount": 499}}},
    ]
    process = subprocess.Popen(
        [sys.executable, "-m", "proxy.server", "--config", str(config_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(REPO),
        env=_proxy_env(lab),
        text=True,
    )

    # Read stdout on a thread and wait for every id to come back, rather than
    # closing stdin straight away: the proxy shuts down on EOF, which cancels
    # whatever is still in flight, and then the ask path never runs at all.
    lines: list[str] = []
    expected_ids = {1, 2, 3, 4, 5}

    def reader() -> None:
        for line in process.stdout:  # type: ignore[union-attr]
            lines.append(line)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    try:
        for frame in frames:
            process.stdin.write(json.dumps(frame) + "\n")  # type: ignore[union-attr]
            process.stdin.flush()  # type: ignore[union-attr]

        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            seen = {
                json.loads(line).get("id")
                for line in list(lines)
                if line.strip() and _is_json_object(line)
            }
            if expected_ids <= seen:
                break
            time.sleep(0.2)
    finally:
        try:
            process.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
        thread.join(timeout=10)
        stderr = process.stderr.read() if process.stderr else ""  # type: ignore[union-attr]

    kept = [line for line in lines if line.strip()]
    assert kept, f"the proxy wrote nothing to stdout. stderr:\n{stderr[-2000:]}"

    for line in kept:
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AssertionError(f"stdout line is not JSON: {line[:200]!r} ({exc})") from exc
        assert isinstance(message, dict), f"stdout line is not a JSON object: {line[:200]!r}"
        assert message.get("jsonrpc") == "2.0", f"stdout line is not JSON-RPC: {line[:200]!r}"
        assert (
            "result" in message or "error" in message or "method" in message
        ), f"stdout line is not a request, response or notification: {line[:200]!r}"

    # Every call really was answered, so the lines above are not a lucky few.
    answered = {json.loads(line).get("id") for line in kept}
    assert expected_ids <= answered, (
        f"only ids {sorted(i for i in answered if i is not None)} came back. "
        f"stderr:\n{stderr[-2000:]}"
    )

    # And the gate really did all three things during that run.
    assert "decision=allow" in stderr
    assert "decision=block" in stderr
    assert "no answer on the approval page" in stderr

    # The secret approval address must not be written to the log on every start.
    token = (lab.guard_home / "approval_token").read_text(encoding="utf-8").strip()
    assert token, "the test did not find a token to look for"
    assert token not in stderr, "the proxy wrote the secret approval address to its log"
    assert "approval page ready" in stderr, "it should still say the page is up"
    assert "lock_task" in stderr, "and where to find the address"



def test_the_approval_page_writes_nothing_to_stdout():
    """The precise check for the part most likely to print: uvicorn.

    The full-run test above cannot assert an empty stdout, because the MCP
    messages are stdout. This one serves the approval page on its own, with the
    real file descriptor 1 captured, so anything uvicorn prints would show up.
    """
    token = "q" + "u" * 31
    port = _free_port()

    saved_fd = os.dup(1)
    capture = tempfile.TemporaryFile(mode="w+b")
    os.dup2(capture.fileno(), 1)
    try:

        async def scenario():
            async with anyio.create_task_group() as tg:
                server = ApprovalServer(token, port=port, timeout_seconds=0.3)
                await tg.start(server.serve)

                async def asker():
                    await server.ask(
                        agent_id="dev-test-agent",
                        tool_name="checkout",
                        arguments={"amount": 499},
                        reason="checkout can pay",
                    )

                tg.start_soon(asker)
                await anyio.sleep(0.1)
                async with httpx.AsyncClient() as client:
                    base = f"http://127.0.0.1:{port}"
                    await client.get(f"{base}/{token}")  # 200
                    await client.get(f"{base}/nope")  # 404
                    await client.post(f"{base}/{token}/decide", data={})  # 400
                await anyio.sleep(0.5)  # let the ask time out
                tg.cancel_scope.cancel()

        anyio.run(scenario)
    finally:
        os.dup2(saved_fd, 1)
        os.close(saved_fd)
        capture.seek(0)
        written = capture.read()
        capture.close()

    assert written == b"", f"the approval page wrote to stdout: {written[:400]!r}"


# ---------------------------------------------------------------------------
# fix 1: an address the parser cannot read must be a logged block, not a crash
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://[::1",  # unterminated IPv6 literal: urlparse itself raises
        "http://exa℀mple.com/",  # U+2100 fails NFKC normalisation
        "http://a℀.com:80/",
        "http://[::1]:70000/",  # .port raises, Port out of range
    ],
)
def test_an_unreadable_address_blocks_instead_of_raising(lab, url):
    """urlparse raises on these, not only .hostname and .port.

    Before the fix the exception escaped decide(), so the call was not
    forwarded - safe - but no line reached the audit log either, which is the
    one outcome a tamper-evident log exists to prevent.
    """
    decision = lab.decide("browser-agent", "browser_navigate", {"url": url})
    assert decision.action == BLOCK
    assert decision.reason


@pytest.mark.parametrize("url", ["http://[::1", "http://exa℀mple.com/"])
def test_the_address_helpers_do_not_raise(url):
    from proxy.addresses import check_address_shape, normalize_origin, same_origin

    assert check_address_shape(url) is not None  # a reason, not an exception
    assert normalize_origin(url) is None
    assert same_origin(url, ("http://127.0.0.1:8099",)) is False


def test_a_gate_that_raises_becomes_a_block(lab, monkeypatch):
    """The safety net in proxy/server.py, tested with a gate that always raises."""
    from proxy import server

    def explode(*_args, **_kwargs):
        raise RuntimeError("something nobody predicted")

    monkeypatch.setattr(server.gate, "decide", explode)

    decision = server.safe_decide(
        "dev-test-agent",
        "get_time",
        {},
        payload_size=0,
        task_path=lab.task_path,
        policy_path=lab.policy_path,
        baseline_path=lab.baseline_path,
        known_jobs_path=lab.known_jobs_path,
    )
    assert decision.action == BLOCK
    assert "could not decide" in decision.reason
    assert "RuntimeError" in decision.reason


def test_safe_decide_passes_a_normal_answer_through(lab):
    """safe_decide reads the real clock, so it gets the all-hours baseline too."""
    from proxy import server
    from proxy.test_client import demo_baseline

    all_hours = lab.root / "all_hours_baseline.json"
    all_hours.write_text(json.dumps(demo_baseline()), encoding="utf-8")
    lab.write_live_task()

    decision = server.safe_decide(
        "dev-test-agent",
        "get_time",
        {},
        payload_size=0,
        task_path=lab.task_path,
        policy_path=lab.policy_path,
        baseline_path=all_hours,
        known_jobs_path=lab.known_jobs_path,
    )
    assert decision.action == ALLOW


# ---------------------------------------------------------------------------
# fix 2: the refresh must go to the token's main page, not to <token>/decide
# ---------------------------------------------------------------------------


def test_the_page_after_approve_refreshes_to_the_main_page():
    """The notice is returned from POST <token>/decide, so a bare meta refresh
    re-requested that path with GET and the browser showed Method Not Allowed."""
    token = "f" + "r" * 31
    port = _free_port()
    captured: dict[str, str] = {}

    async def scenario():
        async with anyio.create_task_group() as tg:
            server = ApprovalServer(token, port=port, timeout_seconds=5)
            await tg.start(server.serve)
            base = f"http://127.0.0.1:{port}"

            async def asker():
                await server.ask(
                    agent_id="dev-test-agent", tool_name="checkout",
                    arguments={"amount": 499}, reason="checkout can pay",
                )

            tg.start_soon(asker)
            await anyio.sleep(0.1)
            async with httpx.AsyncClient() as client:
                captured["main"] = (await client.get(f"{base}/{token}")).text
                request_id, code = _form_fields(captured["main"])
                notice = await client.post(
                    f"{base}/{token}/decide",
                    data={"request_id": request_id, "code": code, "answer": "approve"},
                )
                captured["notice"] = notice.text
                # and the refresh target really is reachable with GET
                captured["refresh_status"] = str(
                    (await client.get(f"{base}/{token}")).status_code
                )
            await anyio.sleep(0.2)
            tg.cancel_scope.cancel()

    anyio.run(scenario)

    expected = f"content='2;url=/{token}'"
    assert expected in captured["notice"], "the notice page must refresh to the main page"
    assert expected in captured["main"], "the main page must name its refresh target too"
    assert "url=/" in captured["notice"] and "/decide" not in captured["notice"].split("refresh")[1][:80]
    assert captured["refresh_status"] == "200"


# ---------------------------------------------------------------------------
# fix 3: non-ASCII text must be a 404, not a 500
# ---------------------------------------------------------------------------


def test_non_ascii_paths_and_codes_do_not_crash_the_page():
    """secrets.compare_digest raises TypeError on non-ASCII strings."""
    token = "n" + "a" * 31
    port = _free_port()
    seen: dict[str, int] = {}

    async def scenario():
        async with anyio.create_task_group() as tg:
            server = ApprovalServer(token, port=port, timeout_seconds=5)
            await tg.start(server.serve)
            base = f"http://127.0.0.1:{port}"

            async def asker():
                await server.ask(
                    agent_id="dev-test-agent", tool_name="checkout",
                    arguments={"amount": 499}, reason="checkout can pay",
                )

            tg.start_soon(asker)
            await anyio.sleep(0.1)
            async with httpx.AsyncClient() as client:
                for label, path in [
                    ("accented path", "/tokén"),
                    ("arabic path", "/رمز"),
                    ("hebrew path", "/אסימון"),
                    ("emoji path", "/🔑"),
                ]:
                    seen[label] = (await client.get(base + path)).status_code

                request_id, _code = _form_fields((await client.get(f"{base}/{token}")).text)
                seen["non-ascii code"] = (
                    await client.post(
                        f"{base}/{token}/decide",
                        data={"request_id": request_id, "code": "códe", "answer": "approve"},
                    )
                ).status_code
                seen["non-ascii token on decide"] = (
                    await client.post(
                        f"{base}/tokén/decide",
                        data={"request_id": request_id, "code": "x", "answer": "approve"},
                    )
                ).status_code
            await anyio.sleep(0.2)
            tg.cancel_scope.cancel()

    anyio.run(scenario)

    for label in ["accented path", "arabic path", "hebrew path", "emoji path"]:
        assert seen[label] == 404, f"{label} answered {seen[label]}, it must be a 404"
    assert seen["non-ascii token on decide"] == 404
    assert seen["non-ascii code"] == 403, "a non-ASCII code is simply the wrong code"


# ---------------------------------------------------------------------------
# fix 5: a protected name inside a longer string
# ---------------------------------------------------------------------------


def test_a_protected_name_inside_a_longer_string_is_refused(lab):
    """Resolving a string as a path only works when the WHOLE string is a path.

    "cat ~/.agent-guard/task_key" resolves to "<cwd>/cat ~/.agent-guard/task_key",
    nowhere near the key directory, so the resolve test alone missed it.
    """
    for text in [
        "cat ~/.agent-guard/task_key",
        "please run: cat ~/.agent-guard/task_key",
        "the key is in ~/.agent-guard/",
        "look at .agent-guard/task_key.pub",
    ]:
        decision = lab.decide("dev-test-agent", "echo", {"text": text}, now=lab.now)
        assert decision.action == BLOCK, text
        assert "key directory" in decision.reason, text

    for text in [
        "cat config/task.yaml",
        "sed -i s/false/true/ config/policy.yaml",
        "the answer is in config/task.yaml somewhere",
    ]:
        decision = lab.decide("dev-test-agent", "echo", {"text": text}, now=lab.now)
        assert decision.action == BLOCK, text
        assert "decides what is allowed" in decision.reason, text


def test_the_configured_paths_are_protected_by_name_too(lab):
    """Not just the default names: whatever this proxy was pointed at."""
    decision = lab.decide(
        "dev-test-agent", "echo", {"text": f"copy {lab.task_path} somewhere"}
    )
    assert decision.action == BLOCK
    assert "decides what is allowed" in decision.reason


def test_ordinary_text_is_still_allowed(lab):
    """The substring rule must not swallow everything."""
    for text in ["guard the agent", "task.yaml is a file name", "policy matters", "agent guard"]:
        assert lab.decide("dev-test-agent", "echo", {"text": text}).action == ALLOW, text


# ---------------------------------------------------------------------------
# fix 6: the documents must not still promise something this code stopped doing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("document", ["README.md", "PROJECT_SPEC.md"])
def test_the_documents_do_not_claim_every_call_is_forwarded(document):
    text = (REPO / document).read_text(encoding="utf-8")

    stale = [
        "forwards every call",
        "access control (deferred",
        "access-control enforcement (`trigger/containment.py` only ever",
        "logging every call:",
    ]
    for claim in stale:
        assert claim not in text, f"{document} still says {claim!r}"


def test_the_documents_say_a_call_can_be_blocked():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    spec = (REPO / "PROJECT_SPEC.md").read_text(encoding="utf-8")

    assert "never reaches the downstream server" in readme
    assert "decided_by" in readme
    assert "Access control is enforced at the proxy" in readme

    assert "Phase 8" in spec
    assert "no longer deferred" in spec


# ---------------------------------------------------------------------------
# the demo client must give the same answer whatever time it is run
# ---------------------------------------------------------------------------


def test_the_demo_baseline_covers_every_hour():
    """The demo used to read the real detector/baseline.json, which is learned
    from whatever calls happen to be in the log. A handful made in one sitting
    teaches it a single active hour, so an ordinary get_time an hour later
    raised OFF_PATTERN, asked, and timed out - reporting the allowed call as
    blocked. Correct of the gate, but not a reproducible demo."""
    from proxy.test_client import AGENT_ID, demo_baseline

    profile = demo_baseline()["agents"][AGENT_ID]
    assert sorted(profile["active_hours"]) == list(range(24))


def test_the_demo_allows_its_allowed_call_at_every_hour(lab):
    """The real check: walk the clock through all 24 hours and confirm the
    demo's two calls keep their verdicts."""
    from proxy.test_client import demo_baseline

    demo_path = lab.root / "demo_baseline.json"
    demo_path.write_text(json.dumps(demo_baseline()), encoding="utf-8")

    for hour in range(24):
        when = lab.now.replace(hour=hour)

        allowed = lab.decide(
            "dev-test-agent", "get_time", {}, now=when, baseline_path=demo_path
        )
        assert allowed.action == ALLOW, f"hour {hour}: {allowed.reason}"

        blocked = lab.decide(
            "dev-test-agent",
            "read_file",
            {"path": str(lab.guard_home / "task_key")},
            now=when,
            baseline_path=demo_path,
        )
        assert blocked.action == BLOCK, f"hour {hour}: {blocked.reason}"


def test_the_demo_baseline_still_catches_the_other_two_signals(lab):
    """Only the hour is neutralised. NEW_TOOL and PAYLOAD_OUTLIER still bite,
    so the demo is not running with the signal check switched off."""
    from proxy.test_client import demo_baseline

    # Only "echo" is known here, so get_time is a tool the baseline has never
    # seen. A capability-tagged tool like checkout would be no use for this:
    # the task lock refuses it before the signal check ever runs.
    demo_path = lab.root / "demo_baseline.json"
    demo_path.write_text(json.dumps(demo_baseline(tools=["echo"])), encoding="utf-8")

    new_tool = lab.decide("dev-test-agent", "get_time", {}, baseline_path=demo_path)
    assert "NEW_TOOL" in new_tool.reason

    # a payload far outside the range, with the tool itself known
    full = lab.root / "demo_baseline_full.json"
    full.write_text(json.dumps(demo_baseline()), encoding="utf-8")
    big = lab.decide(
        "dev-test-agent", "get_time", {}, payload_size=99999, baseline_path=full
    )
    assert "PAYLOAD_OUTLIER" in big.reason


# ---------------------------------------------------------------------------
# one spelling of a site, so no lock can be built that the rule cannot match
# ---------------------------------------------------------------------------


def test_build_task_spells_every_site_the_one_way(lab):
    """A lock naming https://info.cern.ch matches nothing the rule computes.

    The rule computes https://info.cern.ch:443, so every request is held with no
    line anyone can read to explain it. That cost two rounds of review - once as
    an IPv6 host whose brackets came off on one side only, once as a real site
    that loaded nothing at all - so it is not left to whoever calls build_task.
    """
    from datetime import datetime, timezone

    from proxy.task_lock import build_task

    built = build_task(
        sites=["https://info.cern.ch", "HTTP://LocalHost:8099/somewhere", "https://[::1]:8834"],
        may_pay=False,
        may_send=False,
        may_delete=False,
        may_login=False,
        hours=1,
        now=datetime.now(timezone.utc),
    )
    assert built["sites"] == [
        "https://info.cern.ch:443",
        "http://localhost:8099",
        "https://[::1]:8834",
    ]


def test_build_task_refuses_a_site_no_request_could_match(lab):
    from datetime import datetime, timezone

    import pytest as _pytest

    from proxy.task_lock import TaskLockError, build_task

    with _pytest.raises(TaskLockError) as caught:
        build_task(
            sites=["localhost:8099"],
            may_pay=False,
            may_send=False,
            may_delete=False,
            may_login=False,
            hours=1,
            now=datetime.now(timezone.utc),
        )
    assert "could ever match" in str(caught.value)


def test_a_lock_written_by_hand_is_read_in_the_one_spelling(lab):
    """So a lock from an older version, or written by hand, still matches."""
    from datetime import datetime, timezone

    from proxy.task_lock import build_task, load_task_lock, write_task_lock

    built = build_task(
        sites=["http://127.0.0.1:8099"],
        may_pay=False,
        may_send=False,
        may_delete=False,
        may_login=False,
        hours=1,
        now=datetime.now(timezone.utc),
    )
    built["sites"] = ["https://info.cern.ch", "HTTP://LocalHost:8099"]
    write_task_lock(built, lab.task_path)
    read = load_task_lock(lab.task_path, now=datetime.now(timezone.utc))
    assert read.sites == ("https://info.cern.ch:443", "http://localhost:8099")


def test_the_one_spelling_of_a_site_survives_being_spelled_again():
    """normalize_origin used to drop an IPv6 host's brackets, and then could not
    read its own answer back - which is how a lock that matches nothing is made."""
    from proxy.addresses import normalize_origin

    for one in (
        "https://[::1]:8834",
        "http://localhost:8099",
        "https://info.cern.ch",
        "http://127.0.0.1:8099/x",
    ):
        once = normalize_origin(one)
        assert once is not None, one
        assert normalize_origin(once) == once, (one, once)
