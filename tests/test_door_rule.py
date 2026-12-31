"""Tests for door/rule.py and door/held_log.py - the parts with no browser in them.

Grouped so each group says what it is defending:

  the rule        what may leave the browser, one request at a time
  schemes         only four non-web schemes pass, file: is not one of them
  the lock        a missing, changed or expired task lock holds everything
  addresses       the user part is cut, query names are kept, values never are
  the chain       logs/door.jsonl verifies with proxy/audit_log.py's verifier
  flooding        a page cannot fill the log or the agent's answer

These run in milliseconds and need no Chrome, which is the reason the rule is
one small function in the first place.
"""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from door import rule
from door.held_log import GENESIS_HASH, LINES_PER_CALL, HeldLog
from proxy.audit_log import verify_chain
from proxy.task_lock import TaskLockError, load_task_lock

GOOD = "http://localhost:8099"


def _lock(lab, sites=(GOOD,)):
    lab.write_task(sites=list(sites))
    return load_task_lock(lab.task_path, now=lab.now)


# ---------------------------------------------------------------------------
# the rule
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "get", "head"])
def test_a_read_of_a_site_of_the_task_may_go(lab, method):
    verdict = rule.decide(method, GOOD + "/page", _lock(lab))
    assert verdict.allow
    assert verdict.reason == "a read of a site of the task"


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "post"])
def test_anything_that_sends_data_is_held(lab, method):
    verdict = rule.decide(method, GOOD + "/pay", _lock(lab))
    assert not verdict.allow
    assert verdict.reason == "sends data"


def test_another_site_is_held_even_for_a_read(lab):
    verdict = rule.decide("GET", "http://127.0.0.1:8098/c1", _lock(lab))
    assert not verdict.allow
    assert verdict.reason == "other site"


def test_the_same_host_on_another_port_is_another_site(lab):
    assert not rule.decide("GET", "http://localhost:8098/", _lock(lab)).allow


def test_the_same_port_on_another_scheme_is_another_site(lab):
    assert not rule.decide("GET", "https://localhost:8099/", _lock(lab)).allow


def test_the_approval_page_port_is_always_held(lab):
    # Even when a person put it in the task lock themselves.
    lock = _lock(lab, sites=[GOOD, "http://127.0.0.1:8700"])
    for address in (
        "http://127.0.0.1:8700/approve",
        "http://localhost:8700/",
        "http://0.0.0.0:8700/",
        "http://[::1]:8700/",
    ):
        verdict = rule.decide("GET", address, lock)
        assert not verdict.allow, address
        assert verdict.reason == "the approval page port 8700"


def test_a_port_that_only_looks_like_the_approval_port_is_fine(lab):
    # ':18700' does not contain ':8700' at all, and must not be held for it.
    lock = _lock(lab, sites=["http://localhost:18700"])
    assert rule.decide("GET", "http://localhost:18700/", lock).allow


def test_an_address_that_cannot_be_read_is_held(lab):
    verdict = rule.decide("GET", "http://[::1", _lock(lab))
    assert not verdict.allow
    assert verdict.reason == "address cannot be read"


# ---------------------------------------------------------------------------
# schemes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    ["about:blank", "data:text/html,hi", "blob:http://localhost:8099/x", "chrome://new-tab-page"],
)
def test_the_four_schemes_that_never_leave_the_computer_pass(lab, address):
    verdict = rule.decide("GET", address, _lock(lab))
    assert verdict.allow
    assert verdict.reason == "not a web request"


@pytest.mark.parametrize(
    "address",
    ["file:///etc/passwd", "ftp://localhost/x", "chrome-extension://abc/x", "ws://localhost:8098/"],
)
def test_every_other_scheme_is_held(lab, address):
    verdict = rule.decide("GET", address, _lock(lab))
    assert not verdict.allow
    assert verdict.reason.startswith("scheme ")


def test_file_is_held_by_name(lab):
    assert rule.decide("GET", "file:///etc/shadow", _lock(lab)).reason == "scheme file is not allowed"


# ---------------------------------------------------------------------------
# the lock
# ---------------------------------------------------------------------------


def test_no_task_lock_holds_everything(lab):
    for address in (GOOD + "/page", "about:blank", "data:text/html,hi"):
        verdict = rule.decide("GET", address, None, "no task lock at config/task.yaml")
        assert not verdict.allow, address
        assert verdict.reason.startswith("task lock:")


def test_an_expired_lock_holds_everything(lab):
    lab.write_task(sites=[GOOD], hours=1, created=lab.now - timedelta(hours=3))
    with pytest.raises(TaskLockError) as caught:
        load_task_lock(lab.task_path, now=lab.now)
    verdict = rule.decide("GET", GOOD + "/page", None, str(caught.value))
    assert not verdict.allow
    assert "expired" in verdict.reason


def test_a_changed_lock_holds_everything(lab):
    lab.write_task(sites=[GOOD])
    text = lab.task_path.read_text(encoding="utf-8")
    lab.task_path.write_text(text.replace("8099", "8098"), encoding="utf-8")
    with pytest.raises(TaskLockError) as caught:
        load_task_lock(lab.task_path, now=lab.now)
    assert not rule.decide("GET", GOOD + "/page", None, str(caught.value)).allow


# ---------------------------------------------------------------------------
# addresses
# ---------------------------------------------------------------------------


def test_query_names_are_kept_and_values_are_not():
    assert rule.redacted_address("http://h:80/p?token=abc&id=7") == "http://h:80/p?token=&id="


def test_a_query_part_with_no_equals_becomes_its_length():
    assert rule.redacted_address("http://h/p?deadbeef") == "http://h/p?<8>"
    assert rule.redacted_address("http://h/p?a=1&c0ffee&b=2") == "http://h/p?a=&<6>&b="


def test_a_password_in_the_address_is_cut_out():
    assert rule.without_userinfo("http://user:SECRET@other.example/x") == "http://other.example/x"
    assert rule.redacted_address("http://user:SECRET@other.example/x?t=1") == (
        "http://other.example/x?t="
    )


def test_an_at_sign_after_the_host_is_not_a_user_part():
    # The authority ends at the first slash, so this @ is in the path.
    assert rule.without_userinfo("http://host/a@b") == "http://host/a@b"
    assert rule.redacted_address("http://host/a@b") == "http://host/a@b"


def test_an_address_with_no_scheme_separator_is_left_alone():
    assert rule.without_userinfo("about:blank") == "about:blank"


def test_an_address_with_no_query_is_unchanged():
    assert rule.redacted_address("http://h:80/p") == "http://h:80/p"


def test_the_fragment_is_dropped():
    assert rule.redacted_address("http://h/p#secret") == "http://h/p"


def test_an_empty_query_keeps_the_question_mark():
    assert rule.redacted_address("http://h/p?") == "http://h/p?"


# ---------------------------------------------------------------------------
# the chain
# ---------------------------------------------------------------------------


def test_a_held_line_verifies_with_the_proxys_own_verifier(tmp_path):
    log = HeldLog(tmp_path / "door.jsonl", "browser-agent")
    log.append(method="POST", address="http://x/p", reason="sends data", lock="one")
    log.append(method="GET", address="http://y/p", reason="other site", lock="two")
    assert verify_chain(tmp_path / "door.jsonl") == (True, 2, None)


def test_the_first_line_starts_from_genesis(tmp_path):
    log = HeldLog(tmp_path / "door.jsonl", "browser-agent")
    entry = log.append(method="POST", address="http://x/p", reason="sends data", lock="one")
    assert entry.prev_hash == GENESIS_HASH


def test_a_restart_continues_the_chain(tmp_path):
    path = tmp_path / "door.jsonl"
    first = HeldLog(path, "browser-agent")
    first.append(method="POST", address="http://x/p", reason="sends data", lock="one")
    second = HeldLog(path, "browser-agent")
    second.append(method="POST", address="http://x/q", reason="sends data", lock="one")
    assert verify_chain(path) == (True, 2, None)


@pytest.mark.parametrize("field", ["method", "address", "reason", "lock", "agent_id", "timestamp"])
def test_tampering_with_any_field_breaks_the_chain(tmp_path, field):
    path = tmp_path / "door.jsonl"
    log = HeldLog(path, "browser-agent")
    log.append(method="POST", address="http://x/p", reason="sends data", lock="one")
    log.append(method="GET", address="http://y/p", reason="other site", lock="two")

    lines = path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record[field] = "edited"
    lines[0] = json.dumps(record, sort_keys=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, _, message = verify_chain(path)
    assert not ok
    assert "line 1" in message


def test_a_request_body_never_reaches_the_log(tmp_path):
    path = tmp_path / "door.jsonl"
    log = HeldLog(path, "browser-agent")
    # The door never passes a body in, and the entry has nowhere to put one.
    entry = log.append(
        method="POST", address="http://x/pay?amount=499", reason="sends data", lock="one"
    )
    assert "body" not in entry.to_dict()
    assert "499" not in path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# flooding
# ---------------------------------------------------------------------------


def test_one_call_gets_at_most_a_hundred_lines_and_then_a_count(tmp_path):
    path = tmp_path / "door.jsonl"
    log = HeldLog(path, "browser-agent")
    log.start_call()
    for index in range(LINES_PER_CALL + 30):
        log.append(method="POST", address=f"http://x/{index}", reason="sends data", lock="one")
    log.end_call()

    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == LINES_PER_CALL + 1
    assert lines[-1]["reason"] == "30 more held requests in this call"
    assert lines[-1]["method"] == "-"
    assert verify_chain(path)[0] is True


def test_a_call_under_the_cap_gets_no_extra_line(tmp_path):
    path = tmp_path / "door.jsonl"
    log = HeldLog(path, "browser-agent")
    log.start_call()
    log.append(method="POST", address="http://x/p", reason="sends data", lock="one")
    log.end_call()
    assert len(path.read_text(encoding="utf-8").splitlines()) == 1


def test_the_budget_starts_again_for_the_next_call(tmp_path):
    path = tmp_path / "door.jsonl"
    log = HeldLog(path, "browser-agent")
    for _ in range(2):
        log.start_call()
        for index in range(LINES_PER_CALL + 1):
            log.append(method="POST", address=f"http://x/{index}", reason="sends data", lock="one")
        log.end_call()
    assert len(path.read_text(encoding="utf-8").splitlines()) == 2 * (LINES_PER_CALL + 1)


def test_a_new_call_writes_the_rest_of_the_last_one_first(tmp_path):
    """Requests held between two calls belong to no call, and were lost.

    start_call zeroed the counter, so whatever the previous window could not
    fit was never counted anywhere.
    """
    path = tmp_path / "door.jsonl"
    log = HeldLog(path, "browser-agent")
    log.start_call()
    for index in range(LINES_PER_CALL + 30):
        log.append(method="POST", address=f"http://x/{index}", reason="sends data", lock="one")
    log.start_call()  # a new call, with no end_call in between

    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == LINES_PER_CALL + 1
    assert lines[-1]["reason"] == "30 more held requests in this call"
