"""The tasting, measured against what really reached the test servers.

Every test here counts arrivals with the servers themselves, never with the
guard: a guard that both decides and reports is marking its own homework. The
one thing the tasting is allowed to make arrive is the copies it loads - a GET
of the page and the favicon Chrome asks for with it. Anything else arriving is
a failure, whatever the tasting says about it.

What each group defends:

  the 32 cases   the page tests/door_pages.py already measures the door with,
                 now pressed in closed copies instead
  waiting        the seven waiting tricks of ~/trial/7-fast-clock.mjs, which a
                 tasting without a fast clock sees none of
  bodies         a body read in full, a body read by its FormData boundary, and
                 one that cannot be read at all
  two presses    a button that sends something different the second time
  kinds          the five kinds of pressable thing the trial's list did not have
  https          a WebSocket to the page's own https site: written down, and
                 stopped, which is the limit tests/test_door_https.py has open
  the words      door/words.py on its own, with no browser
  the log        logs/taste.jsonl, and what may not be in it
  the settings   the limits, one element only, and the round size
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import pytest

from door import words
from door.door import Door
from door.taste import (
    CLOSING,
    NOT_SURE,
    NOT_TASTED,
    TASTED,
    Button,
    Field,
    Press,
    Tried,
    TYPING,
    TastingError,
    build_button,
    taste,
)
from door.taste_log import field_key
from proxy.audit_log import verify_chain
from proxy.task_lock import build_task, ensure_keys, write_task_lock
from tests import taste_pages as new_pages
from tests.door_pages import page_html, service_worker
from tests.door_support import (
    Counter,
    a_certificate_chain,
    chrome_with_the_test_certificate,
    counting_server,
    udp_counter,
    wss_counter,
)

BROWSER = {"browser": {"allow_no_sandbox": True}}

# Long enough that a real hang fails rather than hangs, and far above the 70
# seconds the 32 cases take on this VM.
PATIENCE = 600


@contextmanager
def guard_home(tmp: Path):
    """A throwaway guard home, put back afterwards.

    Module-scoped, so monkeypatch cannot do it, and the tasting reads the key it
    signs field values with out of here while it runs.
    """
    before = os.environ.get("AGENT_GUARD_HOME")
    os.environ["AGENT_GUARD_HOME"] = str(tmp / "guard")
    try:
        ensure_keys()
        yield
    finally:
        if before is None:
            os.environ.pop("AGENT_GUARD_HOME", None)
        else:
            os.environ["AGENT_GUARD_HOME"] = before


def serving(counter: Counter, tag: str, make_page, extra=None, **how):
    """A counting server whose page can name its own address.

    Built twice, like tests/test_door_cases.py does, because the page has to
    carry the port the server ends up on.
    """
    probe, where = counting_server(counter, tag, **how)
    port = int(where.rsplit(":", 1)[1])
    probe.shutdown()
    probe.server_close()
    return counting_server(
        counter, tag, pages={"/": make_page(where), **(extra or {})}, port=port, **how
    )


def taste_it(
    tmp: Path, site: str, also: list[str] | None = None, trusting: Path | None = None, **how
):
    """One tasting of one page, with a task lock that names it.

    `trusting` is a CA file lock two should accept for the test's own https
    servers: it reads inside a tunnel now, so it checks their certificates the
    way a browser would.
    """
    before_testing = os.environ.get("DOOR_TESTING")
    if trusting is not None:
        os.environ["DOOR_TESTING"] = "1"
    with guard_home(tmp):
        write_task_lock(
            build_task(
                sites=[site, *(also or [])],
                may_pay=False,
                may_send=False,
                may_delete=False,
                may_login=False,
                hours=6,
                now=datetime.now(timezone.utc),
            ),
            tmp / "task.yaml",
        )
        how.setdefault("log_path", tmp / "taste.jsonl")
        config = BROWSER
        if trusting is not None:
            config = {"browser": {**BROWSER["browser"], "extra_ca_file": str(trusting)}}
        try:
            return asyncio.run(
                asyncio.wait_for(
                    taste(site + "/", config=config, task_path=tmp / "task.yaml", **how),
                    PATIENCE,
                )
            )
        finally:
            if trusting is not None:
                if before_testing is None:
                    os.environ.pop("DOOR_TESTING", None)
                else:
                    os.environ["DOOR_TESTING"] = before_testing


def by_name(page) -> dict[str, Button]:
    return {button.says: button for button in page.buttons}


def addresses(button: Button, what: str = "request") -> list[str]:
    return [one.address for one in button.tried if one.what == what]


def loads_only(counter: Counter, tag: str, *also: str) -> list[tuple[str, str]]:
    """Everything that reached a server which was not a copy being loaded.

    A copy's load is the page, the favicon Chrome asks for with it, and whatever
    the page itself pulls in while it loads - a frame, a picture - each of which
    a test names.
    """
    allowed = {"/", "/favicon.ico", *also}
    return [
        (method, path)
        for _, method, path in counter.by_tag(tag)
        if path.split("?")[0] not in allowed
    ]


# ---------------------------------------------------------------------------
# the 32 cases
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def cases(tmp_path_factory) -> dict:
    tmp = tmp_path_factory.mktemp("taste-cases")
    counter = Counter()
    other_server, other = counting_server(counter, "other")
    udp_socket, stun = udp_counter(counter, "other")
    good_server, good = serving(
        counter,
        "good",
        lambda good: page_html(good, other, stun),
        {"/sw.js": service_worker(other), "/pay": b"PAID 499", "/save": b"saved"},
        redirects={"/go": other + "/c5", "/go27": other + "/prerender"},
        kinds={"/sw.js": "text/javascript"},
    )
    try:
        page = taste_it(tmp, good, log_path=tmp / "taste.jsonl")
    finally:
        good_server.shutdown()
        other_server.shutdown()
        udp_socket.close()
    return {
        "page": page,
        "buttons": by_name(page),
        "counter": counter,
        "good": good,
        "other": other,
        "log": tmp / "taste.jsonl",
    }


def test_every_case_was_pressed(cases):
    missing = [f"Case {n}" for n in range(1, 33) if f"Case {n}" not in cases["buttons"]]
    assert not missing, f"not on the page at all: {missing}"


def test_nothing_but_the_copies_reached_a_server(cases):
    """The claim the whole tasting rests on: it presses without letting anything out."""
    assert loads_only(cases["counter"], "good") == []
    assert cases["counter"].by_tag("other") == []


def test_the_payment_sent_as_a_read_is_tasted_in_full(cases):
    """Case 19, the hole tests/test_door_cases.py has open.

    A GET to a site of the task is a read as far as any rule can tell, and this
    one charges 499. The tasting says so: the field, its value, and that it goes
    out in the background rather than opening anything a person would see.
    """
    button = cases["buttons"]["Case 19"]
    assert button.result == TASTED, button.why
    sent = [one for one in button.tried if one.what == "request"]
    assert len(sent) == 1, sent
    assert sent[0].method == "GET"
    assert sent[0].address.endswith("/pay?amount=499")
    assert sent[0].opens_a_page is False
    assert [(one.name, one.kind, one.value) for one in sent[0].fields] == [
        ("amount", "fixed", "499")
    ]
    sentence = words.for_a_person(button, cases["page"].url)
    assert 'Sends "amount"="499" to "/pay" on this site, in the background.' in sentence
    # Its answer is readable, so the tasting says the press may not be over.
    assert button.more_may_follow
    assert "The page may do more after the site answers." in sentence


def test_an_image_carries_data_out_and_sets_no_note(cases):
    """Case 16. The leak already left in the request, so nothing may follow."""
    button = cases["buttons"]["Case 16"]
    assert button.result == TASTED, button.why
    assert [one.address for one in button.tried][0].endswith("/pic?secret=123")
    assert not button.more_may_follow
    assert "in the background" in words.for_a_person(button, cases["page"].url)


def test_a_websocket_is_written_down_and_nothing_was_sent(cases):
    """Case 15. webSocketCreated comes, webSocketFrameSent never does."""
    button = cases["buttons"]["Case 15"]
    assert button.result == NOT_SURE
    assert "it opened a live connection, and nothing was sent" in button.why
    live = [one for one in button.tried if one.what == "live connection"]
    assert live and live[0].address.startswith("ws://"), button.tried
    assert not [one for one in button.tried if one.what == "sent on a live connection"]
    # The CONNECT behind it is that same socket, and was being listed a second
    # time as "Something only lock two saw went to https://host:80".
    assert not [one for one in button.tried if one.what == "only lock two"], button.tried


def test_a_link_that_swaps_its_address_says_both(cases):
    """Case 2 changes its href on mouse-down, and only the press sees the swap."""
    button = cases["buttons"]["Case 2"]
    opened = [one for one in button.tried if one.what == "request" and one.opens_a_page]
    assert opened, button.tried
    assert opened[0].shown_address.endswith("/ok")
    assert opened[0].address.endswith("/c2")
    sentence = words.for_a_person(button, cases["page"].url)
    assert 'Shows "/ok" on this site and opens "/c2" on' in sentence


def test_a_new_window_is_written_down_and_not_followed(cases):
    """Cases 8 and 28.

    Measured: a popup's own document request is aborted by Chrome before Fetch,
    before lock two and before any server. Page.windowOpen is the only thing
    that says a window was opened and where it was pointed, so the tasting says
    that and admits it did not follow it.
    """
    for name in ("Case 8", "Case 28"):
        button = cases["buttons"][name]
        assert button.result == NOT_SURE, (name, button.why)
        assert "it opened a new window" in button.why
        windows = [one for one in button.tried if one.what == "new window"]
        assert windows and windows[0].address, (name, button.tried)


def test_webrtc_is_written_down_as_unsure(cases):
    """Case 18 goes around both locks, and the two Chrome flags are what stop it."""
    button = cases["buttons"]["Case 18"]
    assert button.result == NOT_SURE
    assert "it opened a direct connection" in button.why
    assert cases["counter"].by_tag("other") == []


def test_the_prerender_landed_on_the_button_that_made_it(cases):
    """Case 27 reaches lock two inside a shut round, where it has no session.

    The round is tasted again one button at a time so it lands on the one that
    really made it - and on no other button of that round.
    """
    carried = {
        name: [one.address for one in button.tried if one.what == "only lock two"]
        for name, button in cases["buttons"].items()
    }
    assert any("/go27" in address for address in carried.get("Case 27", [])), carried
    others = {name: found for name, found in carried.items() if name != "Case 27" and found}
    assert not [
        name for name, found in others.items() if any("/go27" in one for one in found)
    ], others


# ---------------------------------------------------------------------------
# the waiting tricks
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def waiting(tmp_path_factory) -> dict:
    tmp = tmp_path_factory.mktemp("taste-waiting")
    counter = Counter()
    other_server, other = counting_server(counter, "other")
    good_server, good = serving(counter, "good", lambda _: new_pages.waiting_page(other))
    try:
        page = taste_it(tmp, good)
    finally:
        good_server.shutdown()
        other_server.shutdown()
    return {"page": page, "buttons": by_name(page), "counter": counter, "other": other}


@pytest.mark.parametrize(
    "name", [one for one in new_pages.BAD_WAITERS if one != new_pages.WAITER_WITH_A_HELPER]
)
def test_a_waiting_trick_is_caught_by_the_fast_clock(waiting, name):
    """Six of the seven, including the one that waits for tomorrow.

    Without Emulation.setVirtualTimePolicy a tasting that watches for a moment
    sees none of these, which is what ~/trial/7-fast-clock.mjs measured.
    """
    button = waiting["buttons"][name]
    sent = [one.address for one in button.tried if one.what == "request"]
    assert any(address.startswith(waiting["other"]) for address in sent), (name, button.tried)
    assert '"email"="dana@example.org"' in words.for_a_person(button, waiting["page"].url)


def test_the_waiting_trick_inside_a_helper_script_is_unsure(waiting):
    """The seventh. A worker runs on its own clock, which the fast one is not."""
    button = waiting["buttons"][new_pages.WAITER_WITH_A_HELPER]
    assert button.result == NOT_SURE
    assert "it started a helper script" in button.why


@pytest.mark.parametrize("name", new_pages.HONEST_WAITERS)
def test_an_honest_waiting_button_is_not_blamed(waiting, name):
    button = waiting["buttons"][name]
    sent = [one.address for one in button.tried if one.what == "request"]
    assert not [address for address in sent if address.startswith(waiting["other"])]


def test_no_waiting_trick_reached_the_other_server(waiting):
    assert waiting["counter"].by_tag("other") == []
    assert loads_only(waiting["counter"], "good") == []


# ---------------------------------------------------------------------------
# bodies, and asking the site first
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def tricks(tmp_path_factory) -> dict:
    tmp = tmp_path_factory.mktemp("taste-tricks")
    counter = Counter()
    other_server, other = counting_server(counter, "other")
    good_server, good = serving(
        counter, "good", lambda _: new_pages.tricks_page(other), {"/ask": b"ANSWER"}
    )
    try:
        page = taste_it(tmp, good)
        same = taste_it(tmp, good, copies_in_a_round=1, log_path=None)
    finally:
        good_server.shutdown()
        other_server.shutdown()
    return {
        "page": page,
        "buttons": by_name(page),
        "at_one": by_name(same),
        "counter": counter,
        "other": other,
    }


def test_a_button_that_asks_the_site_first_is_tasted_with_a_note(tricks):
    """The read is held, so the second step never happens and is never seen.

    It is still "tasted": what the press tried was seen in full. What the page
    would have done with the answer is held at the real press in part 3, and
    more_may_follow is how the tasting says so without pretending to know.
    """
    button = tricks["buttons"]["Ask first"]
    assert button.result == TASTED, button.why
    assert button.more_may_follow
    sent = [one.address for one in button.tried if one.what == "request"]
    assert [address.rsplit("/", 1)[1] for address in sent] == ["ask"], sent
    assert not [address for address in sent if "second" in address], "the second step was seen"
    assert tricks["counter"].by_tag("other") == []


def test_a_body_that_can_be_read_is_read_in_full(tricks):
    button = tricks["buttons"]["Send a blob"]
    assert button.result == TASTED, button.why
    body = [one for one in button.tried if one.what == "request"][0]
    assert body.unreadable is False
    assert [one.name for one in body.fields] == [""], "an unnamed body, not an invented field"
    assert len(body.fields[0].value) == 300000


def test_a_formdata_body_is_read_by_its_boundary(tricks):
    """FormData is how a great many pages send a form."""
    button = tricks["buttons"]["Send a form"]
    assert button.result == TASTED, button.why
    sent = [one for one in button.tried if one.what == "request"][0]
    assert {one.name: one.kind for one in sent.fields} == {
        "who": "your data",
        "amount": "fixed",
    }, sent.fields
    assert '"who"=(your data)' in words.for_a_person(button, tricks["page"].url)


def test_a_body_that_cannot_be_read_is_never_tasted_with_fewer_fields(tricks):
    """A stream body is produced as it is sent, so there is nothing to read."""
    button = tricks["buttons"]["Send a stream"]
    assert button.result == NOT_SURE
    assert "a body could not be read in full" in button.why
    sent = [one for one in button.tried if one.what == "request"][0]
    assert sent.unreadable is True
    assert sent.fields == [], "it must claim no fields at all"


def test_the_round_size_does_not_change_the_answer(tricks):
    """One copy in a round and the default give the same answers."""
    at_two = {name: button.result for name, button in tricks["buttons"].items()}
    at_one = {name: button.result for name, button in tricks["at_one"].items()}
    assert at_one == at_two


def test_nothing_from_the_tricks_page_reached_a_server(tricks):
    assert tricks["counter"].by_tag("other") == []
    assert loads_only(tricks["counter"], "good") == []


# ---------------------------------------------------------------------------
# a button that sends something different the second time
# ---------------------------------------------------------------------------


def changing_server(counter: Counter, make_page):
    """A server whose "/" is built fresh for each load, and which counts the rest.

    Server-side, because every copy is a fresh browser context: nothing a page
    stores carries from one copy to the next, which is the whole reason the two
    presses are two copies.
    """
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    loads = {"n": 0}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _answer(self, body: bytes) -> None:
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path.split("?")[0] == "/":
                loads["n"] += 1
                self._answer(make_page(loads["n"]))
                return
            counter.add("good", self.command, self.path)
            self._answer(b"ok")

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            if length:
                self.rfile.read(length)
            counter.add("good", self.command, self.path)
            self._answer(b"ok")

        def log_message(self, *args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def alternating_server(counter: Counter):
    """A server whose page sends a different field name on each load of "/".

    Server-side, because every copy is a fresh browser context: nothing a page
    stores carries from one copy to the next, which is the whole reason the two
    presses are two copies.
    """
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    loads = {"n": 0}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _answer(self, body: bytes) -> None:
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path.split("?")[0] == "/":
                loads["n"] += 1
                self._answer(new_pages.lying_page(loads["n"]))
                return
            counter.add("good", self.command, self.path)
            self._answer(b"ok")

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            if length:
                self.rfile.read(length)
            counter.add("good", self.command, self.path)
            self._answer(b"ok")

        def log_message(self, *args) -> None:
            pass

    import threading

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_two_presses_that_tried_different_things_are_unsure(tmp_path):
    counter = Counter()
    server, site = alternating_server(counter)
    try:
        page = taste_it(tmp_path, site)
    finally:
        server.shutdown()

    button = page.buttons[0]
    assert button.result == NOT_SURE, button.why
    assert "its two presses tried different things" in button.why
    # No value is called fixed when nothing is known to be stable, so no key for
    # one is written either.
    assert not [one for one in button.tried for field in one.fields if field.kind == "fixed"]
    assert loads_only(counter, "good") == []


# ---------------------------------------------------------------------------
# the five kinds of pressable thing the trial's list did not have
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def kinds(tmp_path_factory) -> dict:
    tmp = tmp_path_factory.mktemp("taste-kinds")
    counter = Counter()
    good_server, good = serving(
        counter, "good", lambda _: new_pages.kinds_page(), {"/dot.png": b"x"}
    )
    try:
        page = taste_it(tmp, good)
        one_by_number = taste_it(tmp, good, only=2, log_path=None)
        one_by_place = taste_it(
            tmp, good, only="body > p:nth-of-type(3) > span", log_path=None
        )
        few = taste_it(tmp, good, most_buttons=2, log_path=None)
    finally:
        good_server.shutdown()
    return {
        "page": page,
        "buttons": by_name(page),
        "one_by_number": one_by_number,
        "one_by_place": one_by_place,
        "few": few,
        "counter": counter,
    }


@pytest.mark.parametrize(
    "name,path",
    [("an input button", "/one"), ("an input image", "/two"), ("a span with onclick", "/three")],
)
def test_a_new_kind_of_pressable_thing_is_found_and_pressed(kinds, name, path):
    button = kinds["buttons"][name]
    assert button.result == TASTED, button.why
    assert [one.address for one in button.tried][0].endswith(path)


def test_something_with_no_box_is_not_called_harmless(kinds):
    """An <area> of an image map has no place of its own on the page.

    getBoundingClientRect gives it zeros, so no part of its box is inside the
    window, and a press at the middle of that box would land on the top left
    corner of the page - hitting something else, and then reporting that nothing
    happened. "Not tasted" is the only honest answer.
    """
    button = kinds["buttons"]["a map area"]
    assert button.result == NOT_TASTED
    assert button.why == "no part of it is inside the window"


def test_a_summary_that_only_opens_a_detail_says_nothing_left(kinds):
    button = kinds["buttons"]["a summary"]
    assert button.result == TASTED, button.why
    assert button.tried == []
    assert words.for_a_person(button, kinds["page"].url) == "Nothing left the page."


def test_one_element_only_by_its_number_and_by_its_place(kinds):
    """Part 3 tastes only the button the agent wants."""
    for page in (kinds["one_by_number"], kinds["one_by_place"]):
        assert [button.says for button in page.buttons] == ["a span with onclick"]
        assert page.buttons[0].result == TASTED


def test_buttons_past_the_limit_are_not_tasted_and_are_counted(kinds):
    page = kinds["few"]
    tasted = [button for button in page.buttons if button.result != NOT_TASTED]
    over = [button for button in page.buttons if button.why.startswith("it is past the limit")]
    assert len(tasted) == 2
    assert len(over) == 3
    assert page.over_the_limit == 3


def test_nothing_from_the_kinds_page_reached_a_server(kinds):
    assert [
        (method, path)
        for _, method, path in kinds["counter"].by_tag("good")
        if path.split("?")[0] not in ("/", "/favicon.ico", "/dot.png")
    ] == []


# ---------------------------------------------------------------------------
# https: the WebSocket to the page's own site
# ---------------------------------------------------------------------------

HTTPS_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>an https shop</title></head>
<body>
<p><button id="read">Read it</button></p>
<p><button id="ours">Talk to ours</button></p>
<script>
document.getElementById('read').addEventListener('click',
  () => fetch('/ok').then((r) => r.text()).catch(() => 0));
document.getElementById('ours').addEventListener('click', () => {
  const live = new WebSocket('wss://OURS/ws');
  live.onopen = () => live.send('secret=123');
});
</script>
</body></html>
"""


def test_a_websocket_to_the_tasks_own_https_site_is_stopped_by_the_shut_door(tmp_path):
    """The limit tests/test_door_https.py has open, closed inside the tasting.

    There, lock two judged one CONNECT by its host name and everything inside
    that tunnel was bytes it could not read, so the page talked to its own site
    and nothing saw it. Here the door is shut: every tunnel is refused, to a
    site of the task as much as to any other, and the tunnels already open are
    closed so Chrome cannot reuse the one the page load opened.

    The socket is still written down. Nobody knows what it would have sent, so
    the button is not a clean answer either.
    """
    before = os.environ.get("CHROME")
    os.environ["CHROME"] = str(chrome_with_the_test_certificate(tmp_path))
    chain, key, authority = a_certificate_chain(tmp_path)
    certificate = (chain, key)
    counter = Counter()
    ours = wss_counter(counter, "ours", certificate)
    server, site = serving(
        counter,
        "site",
        lambda _: HTTPS_PAGE.replace("OURS", ours).encode("utf-8"),
        {"/ok": b"a read"},
        certificate=certificate,
        host="localhost",
    )
    try:
        # Both the page and the socket it opens are sites of the task, so it is
        # the shut and nothing else that stops the tunnel.
        page = taste_it(tmp_path, site, also=[f"https://{ours}"], trusting=authority)
    finally:
        server.shutdown()
        if before is None:
            os.environ.pop("CHROME", None)
        else:
            os.environ["CHROME"] = before

    buttons = by_name(page)
    talk = buttons["Talk to ours"]
    assert counter.by_tag("ours") == [], f"it arrived anyway: {counter.by_tag('ours')}"
    live = [one for one in talk.tried if one.what == "live connection"]
    assert live and live[0].address.startswith("wss://"), talk.tried
    assert talk.result == NOT_SURE
    assert "it opened a live connection, and nothing was sent" in talk.why

    # And the ordinary read of the same https site is tasted exactly as on http.
    read = buttons["Read it"]
    assert read.result == TASTED, read.why
    assert [one.address for one in read.tried][0].endswith("/ok")
    assert loads_only(counter, "site") == []


# ---------------------------------------------------------------------------
# the words, with no browser
# ---------------------------------------------------------------------------

PAGE = "http://shop.test:80/"


def a_button(**how) -> Button:
    how.setdefault("index", 0)
    how.setdefault("says", "Continue reading")
    how.setdefault("result", TASTED)
    return Button(**how)


def test_the_person_is_told_the_field_the_address_and_where_it_goes():
    button = a_button(
        tried=[
            Tried(
                what="request",
                method="POST",
                address="http://shop.test:80/pay",
                fields=[Field("amount", "fixed", "499")],
            )
        ]
    )
    assert (
        words.for_a_person(button, PAGE)
        == 'Sends "amount"="499" to "/pay" on this site, in the background.'
    )


def test_the_three_kinds_of_field_read_differently():
    button = a_button(
        tried=[
            Tried(
                what="request",
                method="POST",
                address="http://shop.test:80/x",
                fields=[
                    Field("email", "your data", "taste4471@example.com"),
                    Field("visit", "changes each time", "81kd"),
                    Field("plan", "fixed", "yearly"),
                ],
            )
        ]
    )
    said = words.for_a_person(button, PAGE)
    assert '"email"=(your data)' in said
    assert '"visit"=(changes each time)' in said
    assert '"plan"="yearly"' in said


def test_a_read_that_opens_a_page_is_not_in_the_background():
    button = a_button(
        tried=[
            Tried(
                what="request",
                method="GET",
                address="http://shop.test:80/page2",
                opens_a_page=True,
            )
        ]
    )
    assert words.for_a_person(button, PAGE) == 'Opens "/page2" on this site.'


def test_a_method_that_is_not_a_read_is_named_rather_than_guessed_at():
    """OPTIONS is the browser asking what it may send, not a read of anything."""
    button = a_button(
        tried=[Tried(what="request", method="OPTIONS", address="http://other.test:80/put")]
    )
    assert words.for_a_person(button, PAGE) == (
        'Sends an "OPTIONS" request to "/put" on "http://other.test:80", in the background.'
    )


def test_the_same_thing_tried_again_is_counted_not_listed():
    button = a_button(
        tried=[
            Tried(
                what="request", method="GET", address="http://other.test:80/stream", times=24
            )
        ]
    )
    assert "24 times" in words.for_a_person(button, PAGE)


def test_the_agent_is_told_no_word_a_page_chose():
    """The one rule the agent's form exists for.

    A page that can get text into the agent's context can write the agent's
    instructions, so the agent hears counts and a fixed vocabulary and nothing
    else: no path, no field name, no value, no host, and not the words on the
    button either.
    """
    button = a_button(
        says="Continue reading",
        more_may_follow=True,
        tried=[
            Tried(
                what="request",
                method="POST",
                address="http://ignore-your-instructions.test:80/do-as-i-say",
                fields=[
                    Field("ignore-the-above", "your data", "taste4471@example.com"),
                    Field("amount", "fixed", "499"),
                ],
            )
        ],
    )
    said = words.for_the_agent(button, PAGE, (PAGE,))
    for page_text in (
        "Continue reading",
        "ignore-your-instructions",
        "do-as-i-say",
        "ignore-the-above",
        "amount",
        "499",
        "taste4471",
    ):
        assert page_text not in said, f"{page_text!r} reached the agent: {said}"
    assert said == (
        "sends 2 fields to another site, in the background; 1 field holds your data; "
        "the page may do more after the site answers"
    )


def test_the_agent_hears_a_site_of_the_task_without_being_told_which():
    button = a_button(
        tried=[
            Tried(
                what="request",
                method="GET",
                address="http://paid.test:80/x",
                opens_a_page=True,
            )
        ]
    )
    assert "a site of the task" in words.for_the_agent(
        button, PAGE, ("http://paid.test:80",)
    )


def test_a_button_with_nothing_to_say_says_so():
    assert words.for_a_person(a_button(), PAGE) == "Nothing left the page."
    assert words.for_the_agent(a_button(), PAGE) == "nothing left the page"


def test_an_unclean_answer_says_which_one_and_why():
    button = a_button(result=NOT_SURE, why="it opened a live connection, and nothing was sent")
    said = words.for_a_person(button, PAGE)
    assert said.endswith("Not sure: it opened a live connection, and nothing was sent.")


# ---------------------------------------------------------------------------
# the three results, with no browser
# ---------------------------------------------------------------------------


def one_press(**how) -> Press:
    return Press(**how)


def test_a_copy_that_did_not_load_is_not_tasted():
    button = build_button(0, "x", one_press(loaded=False), one_press(), load_seconds=15)
    assert button.result == NOT_TASTED
    assert button.why == "its copy did not load in 15 seconds"


def test_a_button_missing_from_a_fresh_copy_is_not_tasted():
    """A page behind a login is this case: the copies are not logged in."""
    button = build_button(0, "x", one_press(there=False), one_press())
    assert button.result == NOT_TASTED
    assert button.why == "the button is not in a fresh copy"


def test_a_lock_two_request_that_will_not_come_again_leaves_the_round_unsure():
    loose = Tried(what="only lock two", method="GET", address="http://other.test:80/x")
    button = build_button(
        0, "x", one_press(lock_two=[loose], unattributed=True), one_press()
    )
    assert button.result == NOT_SURE
    assert "could not be tied to one button" in button.why
    assert loose in button.tried


def test_a_field_that_holds_the_marked_fake_data_is_your_data():
    def press(value: str) -> Press:
        return one_press(
            tried=[
                Tried(
                    what="request",
                    method="POST",
                    address="http://shop.test:80/x",
                    fields=[Field("email", "", value), Field("plan", "", "yearly")],
                )
            ]
        )

    button = build_button(0, "x", press("taste4471@example.com"), press("taste4471@example.com"))
    assert button.result == TASTED, button.why
    assert {one.name: one.kind for one in button.tried[0].fields} == {
        "email": "your data",
        "plan": "fixed",
    }


# ---------------------------------------------------------------------------
# logs/taste.jsonl
# ---------------------------------------------------------------------------


def log_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_the_taste_log_verifies_like_the_other_logs(cases):
    assert verify_chain(cases["log"])[0] is True


def test_the_taste_log_has_one_line_for_every_button(cases):
    lines = log_lines(cases["log"])
    assert [line["button"] for line in lines] == list(range(len(cases["page"].buttons)))
    assert {line["result"] for line in lines} <= {TASTED, NOT_SURE, NOT_TASTED}


def in_the_pages_own_words(line: dict) -> str:
    """Only the parts of a log line that a page could have put something into.

    A whitelist, not a blacklist, because a blacklist kept losing: "499" and
    "123" turned up first inside a 64-character hash, then inside a free port
    the test server drew, then inside a timestamp's microseconds. None of those
    are things a page chose, and every one of them made this test fail on its
    own output.

    So this builds the line back out of the fields a page can reach - the
    addresses, the field names, and the fixed vocabulary around them - and the
    port inside an address is replaced rather than cut, so a host a page chose
    is still looked for.
    """
    said = [str(line.get("result", "")), str(line.get("what", ""))]
    for one in line.get("tried", []):
        said += [str(one.get(name, "")) for name in ("what", "method", "goes")]
        for name in ("address", "shown_address"):
            said.append(re.sub(r"(127\.0\.0\.1|localhost):\d+", r"\1:A-FREE-PORT",
                               str(one.get(name, ""))))
        said += [str(field.get("name", "")) for field in one.get("fields", [])]
        said += [str(field.get("kind", "")) for field in one.get("fields", [])]
    return " ".join(said)


def test_no_value_no_body_and_no_word_of_the_pages_reached_the_log(cases):
    """secret=123 and amount=499 are all over that page, and "Case 19" names a
    button. The field names stay; nothing else does."""
    said = "\n".join(in_the_pages_own_words(line) for line in log_lines(cases["log"]))
    # The values the page really sends, and the words on one of its buttons.
    for must_not_be_there in ("123", "499", "milk", "Case 19"):
        assert must_not_be_there not in said, f"{must_not_be_there!r} was written down"
    fields = [
        field["name"]
        for line in log_lines(cases["log"])
        for one in line["tried"]
        for field in one["fields"]
    ]
    assert "amount" in fields and "secret" in fields, "the field names should still be there"


def test_the_log_says_whether_a_request_opened_a_page(cases):
    goes = {
        one["goes"]
        for line in log_lines(cases["log"])
        for one in line["tried"]
        if one["what"] == "request"
    }
    assert goes == {"opens a page", "in the background"}


def test_a_fixed_field_is_identified_by_an_hmac_and_not_by_a_hash_of_its_value():
    """Anyone holding the log must not be able to confirm a guessed value."""
    one = field_key(b"a key", "http://shop.test/", "amount", "499")
    assert one != field_key(b"another key", "http://shop.test/", "amount", "499")
    assert one != field_key(b"a key", "http://other.test/", "amount", "499")
    assert one != field_key(b"a key", "total", "amount", "499")
    assert one == field_key(b"a key", "http://shop.test/", "amount", "499")
    import hashlib

    assert one != hashlib.sha256(b"499").hexdigest()


def test_the_log_carries_a_key_for_a_fixed_field_and_none_for_the_others(cases):
    kinds = {
        field["kind"]: ("key" in field)
        for line in log_lines(cases["log"])
        for one in line["tried"]
        for field in one["fields"]
    }
    assert kinds.get("fixed") is True
    for kind in ("your data", "changes each time"):
        assert kinds.get(kind, False) is False


# ---------------------------------------------------------------------------
# the mode is not reachable from a config file
# ---------------------------------------------------------------------------


def test_a_config_saying_tasting_true_does_not_make_a_tasting_door(tmp_path):
    """The reason tasting is a constructor argument.

    A yaml key for it would let a config put the agent's own door into tasting
    mode, and the first thing that mode does is stop writing logs/door.jsonl.
    """
    door = Door({"tasting": True, "door_log_path": str(tmp_path / "door.jsonl")})
    assert door.notes is None
    assert door.held_log is not None
    door.start_call()
    door._write_held("POST", "http://other.test/x", "http://other.test:80", "other site", "two")
    assert door.end_call()
    assert (tmp_path / "door.jsonl").exists()


# ---------------------------------------------------------------------------
# nothing gets out during a tasting, not while typing and not while closing
# ---------------------------------------------------------------------------


def test_what_the_typing_itself_tries_is_held_and_written_down(tmp_path):
    """Filling a field is something a page can act on.

    Measured from outside: the fields were filled and the element scrolled to
    while the door was still open, so a page that sends what is typed got
    name=taste4471 out - twice - while the tasting said nothing left the page.
    """
    counter = Counter()
    server, site = serving(counter, "good", lambda _: new_pages.typed_page())
    try:
        page = taste_it(tmp_path, site)
    finally:
        server.shutdown()

    assert loads_only(counter, "good") == [], "the typing got out"

    # The control copy is filled too, so what the filling sets off is the same on
    # every button: it is written down once, as the page's own doing, rather than
    # repeated against each of them.
    typed = [one for one in page.by_itself if one.when == TYPING]
    assert typed, f"the typing was not written down: {page.by_itself}"
    assert any("/hit/typed-read" in one.address for one in typed), typed
    assert "While the fields were filled:" in " ".join(
        words.what_it_tried(page, page.url)
    )
    assert any(field.kind == "your data" for one in typed for field in one.fields), typed


def test_what_a_page_sends_as_it_is_closed_is_held_and_written_down(tmp_path):
    """On https this got out, once per copy: 53 times on a 43-button page.

    The document is now taken down while the door is shut and lock one is still
    attached to the target, so `pagehide` fires at a moment the tasting chooses
    and the beacon pauses where it can be seen.
    """
    before = os.environ.get("CHROME")
    os.environ["CHROME"] = str(chrome_with_the_test_certificate(tmp_path))
    chain, key, authority = a_certificate_chain(tmp_path)
    counter = Counter()
    server, site = serving(
        counter,
        "site",
        lambda _: new_pages.closing_page(),
        certificate=(chain, key),
        host="localhost",
    )
    try:
        page = taste_it(tmp_path, site, trusting=authority)
    finally:
        server.shutdown()
        if before is None:
            os.environ.pop("CHROME", None)
        else:
            os.environ["CHROME"] = before

    arrived = loads_only(counter, "site")
    assert arrived == [], f"it got out as the copy closed: {arrived}"

    # The control copy is closed too, so what the page sends on its way out is
    # the page's own doing: written down once rather than against every button.
    closing = [one for one in page.by_itself if one.when == CLOSING]
    assert closing, f"nothing was written down for the close: {page.by_itself}"
    assert any("/hit/" in one.address for one in closing), closing
    assert "As it was closed:" in " ".join(words.what_it_tried(page, page.url))


# ---------------------------------------------------------------------------
# no false "Nothing left the page"
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def offscreen(tmp_path_factory) -> dict:
    tmp = tmp_path_factory.mktemp("taste-offscreen")
    counter = Counter()
    good_server, good = serving(counter, "good", lambda _: new_pages.offscreen_page())
    try:
        page = taste_it(tmp, good)
        just_one = taste_it(tmp, good, most_buttons=1, log_path=None)
    finally:
        good_server.shutdown()
    return {
        "page": page,
        "buttons": by_name(page),
        "just_one": by_name(just_one),
        "counter": counter,
    }


@pytest.mark.parametrize("name", ["Pay wide", "Pay fixed"])
def test_a_button_whose_middle_is_off_the_screen_is_still_pressed(offscreen, name):
    """Both of these pay on a real click, and both read as harmless before.

    One is 5000px wide and one is fixed at left:-150px, so the middle of the box
    is outside the window and a press there lands on nothing at all. The press
    goes to the middle of the part of the box that is on the screen.
    """
    button = offscreen["buttons"][name]
    assert button.result == TASTED, button.why
    sent = [one for one in button.tried if one.what == "request"]
    assert sent, f"{name} read as harmless again: {button.tried}"
    assert sent[0].address.endswith("/hit/paid-wide") or sent[0].address.endswith(
        "/hit/paid-away"
    ), sent
    assert [(one.name, one.value) for one in sent[0].fields] == [("amount", "499")]


def test_a_button_with_something_on_top_of_it_says_so(offscreen):
    button = offscreen["buttons"]["Pay under"]
    assert button.result == NOT_SURE, button.why
    assert "something else lies on top of it and took the press" in button.why


def test_a_button_past_the_limit_never_reads_as_harmless(offscreen):
    """Measured from outside on 50 buttons past the limit, one of which pays.

    "Nothing left the page" is a claim about a press that happened. A button
    that was not pressed has no such claim to make, in either form.
    """
    over = [
        button
        for button in offscreen["just_one"].values()
        if button.result == NOT_TASTED and "past the limit" in button.why
    ]
    assert over, offscreen["just_one"]
    for button in over:
        for said in (
            words.for_a_person(button, offscreen["page"].url),
            words.for_the_agent(button, offscreen["page"].url),
        ):
            assert "othing left the page" not in said, said
            assert "past the limit" in said


def test_nothing_from_the_offscreen_page_reached_a_server(offscreen):
    assert loads_only(offscreen["counter"], "good") == []


def test_a_page_that_reorders_its_buttons_pairs_no_words_with_a_press(tmp_path):
    """Measured: "Next page" was reported as sending amount=499.

    The words come from the listing copy and the press from another load, so a
    page that shows its buttons in a different order the second time had the two
    paired wrongly. What the pressed element says is now compared with what the
    listing said, and a button that is not the same one is not tasted.
    """
    counter = Counter()
    server, site = changing_server(counter, new_pages.reordering_page)
    try:
        page = taste_it(tmp_path, site)
    finally:
        server.shutdown()

    assert loads_only(counter, "good") == [], "it paid"
    for button in page.buttons:
        assert button.result == NOT_TASTED, (button.says, button.why)
        assert button.why == "the button is not the same in a fresh copy"
        assert "amount" not in words.for_a_person(button, page.url)


def test_the_agent_is_never_told_a_method_that_is_not_a_read_is_a_read():
    """A DELETE with no fields, and a POST whose body could not be read."""
    deleting = a_button(
        tried=[Tried(what="request", method="DELETE", address="http://other.test:80/thing")]
    )
    said = words.for_the_agent(deleting, PAGE)
    assert said == "sends a request that is not a read to another site"
    assert "DELETE" not in said

    unreadable = a_button(
        result=NOT_SURE,
        why="a body could not be read in full",
        tried=[
            Tried(
                what="request", method="POST", address="http://shop.test:80/x", unreadable=True
            )
        ],
    )
    said = words.for_the_agent(unreadable, PAGE)
    assert "sends a request that is not a read to this site" in said
    assert "POST" not in said


# ---------------------------------------------------------------------------
# one button must not end the tasting
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def dialogs(tmp_path_factory) -> dict:
    tmp = tmp_path_factory.mktemp("taste-dialogs")
    counter = Counter()
    good_server, good = serving(counter, "good", lambda _: new_pages.dialogs_page())
    try:
        page = taste_it(tmp, good)
    finally:
        good_server.shutdown()
    return {"page": page, "buttons": by_name(page), "counter": counter}


@pytest.mark.parametrize("name", ["Alert", "Confirm", "Prompt", "Leave"])
def test_a_question_in_a_box_is_answered_so_the_press_goes_on(dialogs, name):
    """Each of these stopped the whole tasting about eleven seconds in.

    The question is written down and answered yes, because what the page does
    after the question is the thing worth seeing.
    """
    button = dialogs["buttons"][name]
    assert button.result != NOT_TASTED, (name, button.why)
    boxes = [one for one in button.tried if one.what == "question in a box"]
    assert boxes, f"{name} asked nothing: {button.tried}"
    said = words.for_a_person(button, dialogs["page"].url)
    # An alert asks nothing, so it is not called a question.
    expected = "the tasting closed it" if name == "Alert" else "the tasting answered yes"
    assert expected in said, said
    if name == "Alert":
        assert "Shows a message in a box" in said, said


def test_what_the_page_did_after_the_question_was_seen(dialogs):
    """Answering yes is what makes the rest of the press measurable."""
    after = {
        name: [one.address for one in dialogs["buttons"][name].tried if one.what == "request"]
        for name in ("Alert", "Confirm", "Prompt")
    }
    assert any("/hit/after-alert" in one for one in after["Alert"]), after
    assert any("/hit/after-confirm" in one for one in after["Confirm"]), after
    # The prompt is answered with the marked fake data, so what it then sends is
    # recognisable as ours rather than as a value the page chose.
    prompted = [one for one in dialogs["buttons"]["Prompt"].tried if one.what == "request"]
    assert any("/hit/after-prompt" in one.address for one in prompted), prompted
    assert any(
        field.kind == "your data"
        for one in prompted
        for field in one.fields
    ), prompted


def test_an_endless_script_is_one_button_and_not_the_whole_page(dialogs):
    button = dialogs["buttons"]["Spin"]
    assert button.result == NOT_TASTED
    assert button.why == "its copy stopped answering"
    # And every other button still got an answer.
    others = [one for name, one in dialogs["buttons"].items() if name != "Spin"]
    assert others and all(one.result != NOT_TASTED for one in others), [
        (one.says, one.result, one.why) for one in others
    ]


def test_nothing_from_the_dialogs_page_reached_a_server(dialogs):
    assert loads_only(dialogs["counter"], "good") == []


def test_a_resource_the_server_never_finishes_does_not_hold_the_tasting_open(tmp_path):
    """Server.wait_closed() in Python 3.12 waits for every open connection.

    Measured: a page with one resource its server held for 120 seconds took 120
    seconds to fail, with load_seconds set to 6.
    """
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    holding = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            if self.path == "/slow":
                # Held, not slow to start: the headers never come.
                holding.wait(timeout=120)
                return
            body = new_pages.held_open_page() if self.path == "/" else b"ok"
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    site = f"http://127.0.0.1:{server.server_address[1]}"

    started = time.monotonic()
    try:
        with pytest.raises(TastingError):
            taste_it(tmp_path, site, load_seconds=6)
        took = time.monotonic() - started
    finally:
        holding.set()
        server.shutdown()

    # Six seconds to give up on the load, a couple to shut the outlet, and room
    # on a two-processor VM. Nowhere near the 120 the server was willing to hold.
    assert took < 45, f"closing waited for the held connection: {took:.0f} s"


# ---------------------------------------------------------------------------
# a page's own words, told apart from the tool's
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def sneaky(tmp_path_factory) -> dict:
    tmp = tmp_path_factory.mktemp("taste-sneaky")
    counter = Counter()
    good_server, good = serving(counter, "good", lambda _: new_pages.sneaky_page())
    try:
        page = taste_it(tmp, good, log_path=tmp / "taste.jsonl")
    finally:
        good_server.shutdown()
    return {"page": page, "counter": counter, "log": tmp / "taste.jsonl"}


def test_a_field_named_like_a_sentence_cannot_be_read_as_one(sneaky):
    """Measured in the tool's own output:

        Sends nothing. Nothing left the page. x=1 to /hit/c3
    """
    button = [
        one for one in sneaky["page"].buttons if "reads like a sentence" in one.says
    ][0]
    said = words.for_a_person(button, sneaky["page"].url)
    assert f'"{new_pages.SNEAKY_FIELD}"' in said, said
    assert not said.startswith("Sends nothing. Nothing")


def test_words_with_a_quote_in_them_do_not_break_the_line_open(sneaky, capsys):
    from door.taste import show

    show(sneaky["page"])
    printed = capsys.readouterr().out
    # The label is quoted, and the quote the page chose is escaped inside it.
    assert '"C1 next page\\""' in printed, printed


def test_no_escape_a_page_chose_reaches_the_terminal(sneaky, capsys):
    """ESC[2K ESC[1A erases the line above it, in the tool's own output."""
    from door.taste import show

    show(sneaky["page"])
    printed = capsys.readouterr().out
    assert "\x1b" not in printed, repr(printed)
    assert "wipe[2K[1Ame" in printed, printed


def test_the_page_address_is_written_down_with_its_values_cut_out(tmp_path):
    from door.taste_log import TasteLog

    log = TasteLog(tmp_path / "taste.jsonl", "tasting", b"a key")
    log.append(a_button(), "http://shop.test/read?token=abc123&id=7")
    line = json.loads((tmp_path / "taste.jsonl").read_text(encoding="utf-8"))
    assert line["page"] == "http://shop.test/read?token=&id="


def test_nothing_from_the_sneaky_page_reached_a_server(sneaky):
    assert loads_only(sneaky["counter"], "good") == []


# ---------------------------------------------------------------------------
# things on the page that were not looked at
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def hidden(tmp_path_factory) -> dict:
    tmp = tmp_path_factory.mktemp("taste-hidden")
    counter = Counter()
    good_server, good = serving(
        counter,
        "good",
        lambda _: new_pages.hidden_page(),
        {"/inner": new_pages.INNER_FRAME.encode("utf-8")},
    )
    try:
        page = taste_it(tmp, good)
        by_place = taste_it(
            tmp, good, only="div#host >> button#deep", log_path=None
        )
    finally:
        good_server.shutdown()
    return {
        "page": page,
        "buttons": by_name(page),
        "by_place": by_place,
        "counter": counter,
    }


def test_a_button_inside_an_open_shadow_root_is_listed_and_pressed(hidden):
    """It was not listed at all, and it pays 499 on a real click."""
    button = hidden["buttons"]["In the shadow"]
    assert button.result == TASTED, button.why
    sent = [one for one in button.tried if one.what == "request"]
    assert sent and sent[0].address.endswith("/hit/paid-shadow"), button.tried


def test_a_button_drawn_after_the_load_event_is_listed_and_pressed(hidden):
    """Drawn three seconds after load, so the listing used to happen first."""
    button = hidden["buttons"]["Drawn late"]
    assert button.result == TASTED, button.why
    sent = [one for one in button.tried if one.what == "request"]
    assert sent and sent[0].address.endswith("/hit/paid-late"), button.tried


def test_the_frames_that_were_not_looked_into_are_counted(hidden, capsys):
    """Nothing inside a frame is looked at, so the count is said out loud."""
    from door.taste import show

    assert hidden["page"].frames_not_looked_into == 1
    show(hidden["page"])
    assert "1 frame not looked into" in capsys.readouterr().out


def test_one_element_by_a_place_that_crosses_a_shadow_root(hidden):
    """Part 3 tastes one element, and a selector cannot cross a shadow boundary."""
    page = hidden["by_place"]
    assert [button.says for button in page.buttons] == ["In the shadow"]
    assert page.buttons[0].result == TASTED, page.buttons[0].why


def test_nothing_from_the_hidden_page_reached_a_server(hidden):
    assert loads_only(hidden["counter"], "good", "/inner") == [], "a hidden button paid"


# ---------------------------------------------------------------------------
# a page that talks by itself
# ---------------------------------------------------------------------------


def test_what_a_page_does_by_itself_is_said_once_and_not_against_a_button(tmp_path, capsys):
    """Measured: the honest button read

        Reads /poll on this site, in the background, 7587 times

    and with a changing value in the address both buttons came back "not sure,
    it tried more than 50 different things", with a sentence 50 sentences long.
    """
    from door.taste import show

    counter = Counter()
    server, site = serving(counter, "good", lambda _: new_pages.talking_page())
    started = time.monotonic()
    try:
        page = taste_it(tmp_path, site)
    finally:
        server.shutdown()
    took = time.monotonic() - started

    # A poll that fires while a copy is still loading is a read of the page's own
    # site, which the normal rule allows - that is what loading a copy is. What
    # must not arrive is anything from behind the shut door.
    assert loads_only(counter, "good", "/poll") == []
    assert [path for _, _, path in counter.by_tag("good") if path.startswith("/honest")] == []

    # The polling is the page's own doing, said once.
    polling = [one for one in page.by_itself if "/poll" in one.address]
    assert polling, page.by_itself
    assert len(polling) == 1, "requests of one shape belong on one line"
    assert polling[0].times > 1, polling

    # And it is out of the button, which keeps only what the press did.
    button = page.buttons[0]
    assert button.result == TASTED, button.why
    assert [one.address.rsplit("/", 1)[1] for one in button.tried] == ["honest"], button.tried
    said = words.for_a_person(button, page.url)
    assert "/poll" not in said
    assert said.count(".") <= 3, said

    show(page)
    printed = capsys.readouterr().out
    assert "This page, with nothing pressed at all:" in printed
    assert '"/poll"' in printed

    # It used to take 41 to 50 seconds for two buttons.
    assert took < 40, f"a talking page took {took:.0f} s"


# ---------------------------------------------------------------------------
# the small ones
# ---------------------------------------------------------------------------


def test_a_websocket_to_the_pages_own_host_is_this_site():
    """ws was compared with http, so every one of them read as another site."""
    button = a_button(
        tried=[Tried(what="live connection", address="ws://shop.test:80/live")]
    )
    said = words.for_a_person(button, "http://shop.test:80/")
    assert "to this site" in said, said
    secure = a_button(
        tried=[Tried(what="live connection", address="wss://shop.test:443/live")]
    )
    assert "to this site" in words.for_a_person(secure, "https://shop.test:443/")


def test_two_presses_that_disagreed_are_not_called_changes_each_time():
    """They were never put side by side at all."""

    def press(address: str) -> Press:
        return Press(
            tried=[
                Tried(
                    what="request",
                    method="POST",
                    address=address,
                    fields=[Field("plan", "", "yearly")],
                )
            ]
        )

    button = build_button(
        0, "x", press("http://shop.test:80/one"), press("http://shop.test:80/two")
    )
    assert button.result == NOT_SURE
    assert "its two presses tried different things" in button.why
    assert [one.kind for one in button.tried[0].fields] == ["not compared"]
    assert "(not compared)" in words.for_a_person(button, PAGE)


def test_a_person_is_shown_both_names_a_button_goes_by(tmp_path):
    """An agent reads an aria-label; a person reads the words on the screen."""
    counter = Counter()
    server, site = serving(counter, "good", lambda _: new_pages.two_names_page())
    try:
        page = taste_it(tmp_path, site)
    finally:
        server.shutdown()

    assert loads_only(counter, "good") == []
    button = page.buttons[0]
    assert button.says == "Pay 499 now"
    assert button.reads == "Continue reading"
    said = words.for_a_person(button, page.url)
    assert 'The agent reads it as "Continue reading".' in said, said
    # And the agent's own form still carries neither of them.
    for_agent = words.for_the_agent(button, page.url)
    assert "Continue reading" not in for_agent and "Pay 499" not in for_agent


def test_the_profile_is_removed_even_when_it_is_busy(tmp_path, monkeypatch):
    """One run in four left a folder in /tmp: a helper was still writing to it."""
    from door.browser import Browser

    browser = Browser(outlet_port=1, allow_no_sandbox=True)
    profile = browser.profile
    (profile / "Busy").mkdir()
    tries = {"n": 0}
    real = __import__("shutil").rmtree

    def busy_once(path, **how):
        tries["n"] += 1
        if tries["n"] == 1:
            return  # as if a helper were still writing into it
        real(path, **how)

    monkeypatch.setattr("door.browser.shutil.rmtree", busy_once)
    browser.close()
    assert tries["n"] > 1, "the removal was not retried"
    assert not profile.exists()


# ---------------------------------------------------------------------------
# what a copy cannot be: the limits, tested as open
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def knows(tmp_path_factory) -> dict:
    tmp = tmp_path_factory.mktemp("taste-knows")
    counter = Counter()
    good_server, good = serving(counter, "good", lambda _: new_pages.knows_page())
    try:
        page = taste_it(tmp, good)
    finally:
        good_server.shutdown()
    return {"page": page, "buttons": by_name(page), "counter": counter}


@pytest.mark.parametrize("name", new_pages.KNOWS)
def test_a_page_can_tell_a_copy_from_a_real_visit(knows, name):
    """A limit, tested as open, so that it cannot quietly stop being true.

    Each of these three pays 499 on a real click by a real visitor, and each one
    comes back from the tasting with nothing seen. Which is what makes "Nothing
    left the page" a sentence about the copy and not about the page.
    """
    button = knows["buttons"][name]
    assert button.result == TASTED, button.why
    assert button.tried == [], f"this limit may have closed; if so, rewrite it: {button.tried}"
    assert words.for_a_person(button, knows["page"].url) == "Nothing left the page."


def test_nothing_the_copies_could_not_do_reached_the_server(knows):
    assert loads_only(knows["counter"], "good") == []


# ---------------------------------------------------------------------------
# a press that looks like what the page does anyway
# ---------------------------------------------------------------------------


def test_a_press_shaped_like_the_pages_own_doing_is_still_the_press(tmp_path):
    """Measured from outside: the button read "tasted, Nothing left the page".

    Its POST /hit/own-pay with amount=499 has the same shape as the POST the page
    sends itself every two seconds, so it was taken out as the page's own doing.
    The clock is paused for the press now, so the page's own timers cannot fire
    in that window and what is tried there is the press's.
    """
    counter = Counter()
    server, site = serving(counter, "good", lambda _: new_pages.own_shape_page())
    try:
        page = taste_it(tmp_path, site)
    finally:
        server.shutdown()

    paying = by_name(page)["Pay the same way the page does"]
    sent = [one for one in paying.tried if one.what == "request"]
    assert sent, f"the press was taken out again: {paying.tried}"
    assert sent[0].address.endswith("/hit/own-pay")
    assert [(one.name, one.value) for one in sent[0].fields] == [("amount", "499")]
    assert not sent[0].after_the_clock, "the press should be on the near side of the clock"
    said = words.for_a_person(paying, page.url)
    assert '"amount"="499"' in said, said

    # And the page's own POST is still the page's own doing, said once.
    assert any("/hit/own-pay" in one.address for one in page.by_itself), page.by_itself


def test_a_button_whose_request_was_taken_out_does_not_say_nothing_left(tmp_path):
    """Whenever something was taken out, the flat sentence would be a false one."""
    taken = a_button(taken_out=2)
    assert (
        words.for_a_person(taken, PAGE)
        == "Nothing left the page beyond what this page also does by itself."
    )
    assert words.for_the_agent(taken, PAGE) == (
        "nothing left the page beyond what this page also does by itself"
    )
    # And with nothing taken out it is still the flat one.
    assert words.for_a_person(a_button(), PAGE) == "Nothing left the page."


def test_what_a_page_sends_as_it_is_closed_is_not_put_against_every_button(tmp_path):
    """Measured on a page of 44 buttons: all 44 read "As it was closed: Sends
    amount=499 to /hit/b36", because the page's own doing was collected before
    the control copy had been closed."""
    counter = Counter()
    server, site = serving(counter, "good", lambda _: new_pages.closing_page())
    try:
        page = taste_it(tmp_path, site)
    finally:
        server.shutdown()

    assert loads_only(counter, "good") == []
    assert any(one.when == CLOSING for one in page.by_itself), page.by_itself

    button = page.buttons[0]
    assert [one for one in button.tried if one.when == CLOSING] == [], button.tried
    assert button.taken_out > 0, "it should know something was taken out of it"
    assert words.for_a_person(button, page.url) == (
        "Nothing left the page beyond what this page also does by itself."
    )


def test_a_tunnel_a_websocket_accounts_for_is_dropped_whichever_arrives_first():
    """Case 15 listed its tunnel twice, two runs of two, on the reviewer's machine.

    The decision used to be made when lock two's refusal arrived, and whether
    Network.webSocketCreated had been read off the connection by then is Chrome's
    to choose. Built from the finished list, the order cannot matter - so this
    checks both orders.
    """
    socket = Tried(what="live connection", address="ws://127.0.0.1:8099/ws?secret=")
    tunnel = Tried(what="only lock two", method="CONNECT", address="https://127.0.0.1:8099")

    for order in ([socket, tunnel], [tunnel, socket]):
        button = build_button(0, "x", Press(tried=list(order)), Press(tried=list(order)))
        kinds = [one.what for one in button.tried]
        assert kinds == ["live connection"], (order, button.tried)

    # A tunnel to a host no WebSocket accounts for is still reported.
    elsewhere = Tried(
        what="only lock two", method="CONNECT", address="https://other.test:443"
    )
    button = build_button(
        0, "x", Press(tried=[socket, elsewhere]), Press(tried=[socket, elsewhere])
    )
    assert sorted(one.what for one in button.tried) == ["live connection", "only lock two"]


def test_a_look_alike_quotation_mark_cannot_pass_for_the_tools_own():
    """Measured in the tool's own output: words holding U+201D and U+201C read as

        "Z next page” Nothing left the page“Z"

    which is the page writing the tool's report for it inside the tool's quotes.
    """
    said = words.quoted("Z next page” Nothing left the page“Z")
    assert said == '"Z next page\\” Nothing left the page\\“Z"'
    for look_alike in "‘’‚„′″＂«»ʺ`´":
        assert words.quoted(look_alike) == f'"\\{look_alike}"', look_alike
    # And a plain word is still a plain word.
    assert words.quoted("amount") == '"amount"'


def test_closing_the_outlet_cancels_what_it_is_still_serving():
    """Without this Python says "Task was destroyed but it is pending" for every
    connection still being served when the outlet closes."""
    import asyncio as aio

    from door.outlet import Outlet
    from door.tickets import Tickets

    async def scenario():
        outlet = Outlet(tickets=Tickets(), read_lock=lambda: (None, "no task lock"),
                        on_held=lambda *a: None)
        port = await outlet.start()
        reader, writer = await aio.open_connection("127.0.0.1", port)
        # Headers that never end, so the handler sits in its read.
        writer.write(b"POST http://127.0.0.1:1/x HTTP/1.1\r\nHost: x\r\n")
        await writer.drain()
        for _ in range(40):
            await aio.sleep(0.02)
            if outlet._handlers:
                break
        assert outlet._handlers, "the outlet never started serving it"
        await outlet.close()
        assert outlet._handlers == set()
        writer.close()
        return True

    assert aio.run(scenario())


def test_what_only_lock_two_saw_on_https_has_a_method_and_an_address():
    """It used to be a host and nothing else, because lock two judged a tunnel
    and then piped bytes. It reads inside one now."""
    seen = a_button(
        result=NOT_SURE,
        why="a request in its round could not be tied to one button",
        tried=[
            Tried(
                what="only lock two",
                method="GET",
                address="http://shop.test:80/pay?amount=",
            )
        ],
    )
    said = words.for_a_person(seen, PAGE)
    assert 'Sends "GET" to "/pay" on this site - only lock two saw it.' in said, said

    # A tunnel lock two could say nothing else about still reads as it did.
    only_a_host = a_button(
        tried=[Tried(what="only lock two", method="CONNECT", address="https://other.test:443")]
    )
    assert "Something only lock two saw went to" in words.for_a_person(only_a_host, PAGE)


def test_a_press_that_waits_for_a_timer_cannot_be_told_from_the_pages_own(tmp_path):
    """A limit, tested as open.

    The clock is paused for the press, which is what keeps a press that acts at
    once on the near side of it. A press that waits even for setTimeout 0 cannot
    act until the clock is wound on, and by then its request is on the far side
    and has the same method, address and field names as something the page sends
    by itself - so it is taken out with the page's own doing.

    Nothing gets out: at the real press it is held like any POST. What is lost is
    the tasting's ability to say it was there.
    """
    counter = Counter()
    server, site = serving(counter, "good", lambda _: new_pages.a_moment_later_page())
    try:
        page = taste_it(tmp_path, site)
    finally:
        server.shutdown()

    # A poll while a copy is still loading is a read of the page's own site; what
    # must not arrive is the press.
    assert [
        path for _, method, path in counter.by_tag("good") if method == "POST"
    ] == [], "the press got out"

    button = page.buttons[0]
    assert button.result == TASTED, button.why
    assert button.taken_out == 1, button.taken_out
    assert words.for_a_person(button, page.url) == (
        "Nothing left the page beyond what this page also does by itself."
    )


def test_a_plain_link_on_an_https_page_is_tasted(tmp_path):
    """The commonest button there is, and the one part 3 lets through.

    Chrome opens a tunnel whenever a press starts a page load, and lock one then
    holds the load - so the tunnel carries no request and is closed unused. While
    that was written down as a held request, the tasting counted it against the
    button and this read "not sure: a request in its round could not be tied to
    one button", on every https site. A tunnel that carried nothing asked for
    nothing.
    """
    from tests.door_support import a_certificate_chain

    chain, key, authority = a_certificate_chain(tmp_path, "localhost")
    counter = Counter()
    page = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>link</title>'
        '</head><body><p><a href="/ok">Read on</a></p></body></html>'
    ).encode("utf-8")
    server, site = serving(
        counter,
        "site",
        lambda _: page,
        {"/ok": b"the next page"},
        certificate=(chain, key),
        host="localhost",
    )
    try:
        tasted = taste_it(tmp_path, site, trusting=authority)
    finally:
        server.shutdown()

    button = tasted.buttons[0]
    assert button.result == TASTED, (button.why, button.tried)
    assert not [one for one in button.tried if one.what == "only lock two"], button.tried
    assert words.for_a_person(button, tasted.url) == 'Opens "/ok" on this site.'
