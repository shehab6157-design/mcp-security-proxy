"""The tasting: press every button in a closed copy first, and write down what it tried.

A second Chrome, started by door/browser.py like the agent's one, behind a door
of its own. The difference is the door's tasting mode, not a second door:
Door(config, notes=...) hands every paused request to the Notes below instead of
judging it. There is deliberately no config key for that - see door/door.py.

How one round goes, and why it is a round at all:

    1. load every copy of the round, with the door OPEN and the normal rule
    2. shut the door: lock one holds everything, reads included, and lock two
       refuses every request and every tunnel - also to a site of the task -
       and closes the tunnels that are already open
    3. press, run each copy's clock 25 hours ahead, and write down what it tried
    4. close the copies, open the door, next round

Lock two has no session, so it cannot tell one copy from another and the shut is
whole-browser. That is the only reason for rounds: the door is never open while a
button is being pressed.

The tasting sees the FIRST STEP ONLY. Every request a press makes is held, for a
read and a POST alike, so nothing answers and nothing that waited on an answer
happens. That is not a hole to apologise for - at the real press in part 3 the
door lets out only what was tasted, so a second step is held there and judged on
its own. When there was an answer to wait for, the button carries more_may_follow
and the sentence says so.

No AI model is used anywhere in here.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import textwrap
import time
from collections import Counter
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import yaml

from door import words
from door.door import CdpError, Door
from door.rule import redacted_address
from door.taste_log import TasteLog
from proxy.addresses import normalize_origin
from proxy.task_lock import TASK_LOCK_PATH, TaskLockError, ensure_taste_key, load_task_lock

log = logging.getLogger("mcp_security_proxy.door")

# Everything a person can press. The trial's list, plus five kinds it missed.
# querySelectorAll returns each element once in document order, so a
# <button onclick=...> is not counted twice.
PRESSABLE = (
    "a[href], area[href], button, input[type=submit], input[type=button], "
    "input[type=image], [role=button], [onclick], summary"
)

# The marker in every value the tasting fills in, so a value can be recognised
# as ours wherever it turns up.
MARK = "taste4471"

BINDING = "__taste"

# 25 hours, so a button that waits for tomorrow goes off during the tasting.
CLOCK_MILLISECONDS = 25 * 60 * 60 * 1000
CLOCK_WAIT_SECONDS = 8.0

# Between a copy's load event and the shut. A load request still in flight when
# the door shuts would be refused and read as something the press did.
QUIET_SECONDS = 0.35

# How long a document gets, after it is navigated away, to try whatever it sends
# as it is closed. Lock one is still attached to the target here, so a pagehide
# beacon pauses and is attributed to the copy that sent it.
CLOSING_SECONDS = 0.45

# The backstop after the copies are gone is off, and measured off.
#
# It used to hold the door shut until lock two had refused nothing new for 0.3 s
# a round, against whatever the dispose itself might start. Two things make it
# unnecessary now: taking each document down while the door is still shut catches
# that traffic at lock one before the dispose, and a request without a ticket is
# refused on https as well as on http, so there is no longer a scheme on which a
# late one could slip out.
#
# Measured before turning it off: a page that sends a READ as it closes - which
# the normal rule would allow for a site of the task - got nothing out in three
# runs of three with this at 0.0, and every test of what a page sends as it is
# closed still passes. Worth 0.9 s of a one-button tasting.
#
# The flat 0.45 s takedown window could NOT go the same way: measured at 0.2 s,
# nothing got out either, but the closing request stopped pausing at lock one and
# turned up as "only lock two saw" instead - so the record stopped being able to
# say which copy sent it. That is a finding, so the window stays.
QUIET_AFTER_CLOSING_SECONDS = 0.0
MOST_QUIET_WAIT_SECONDS = 5.0

# How long a page has to stop changing before it counts as still, and how long
# the tasting is willing to wait for that. A button the page drew three seconds
# after its load event was not listed at all.
STILL_SECONDS = 0.4
SETTLE_SECONDS = 5.0

# How long a page that has stopped drawing but keeps asking for things is waited
# on before it is called settled anyway.
ASKING_PATIENCE = 1.2

# The one copy that lists the page waits at least this long after its load, so a
# button drawn a few seconds later is still listed. It is per page, not per copy:
# every other copy then waits only until it has as many things to press as the
# listing found, which costs nothing at all on a page that draws them all at once.
LEAST_SETTLE_SECONDS = 3.5

# How long after the fields are filled the typing is still the typing.
TYPING_SECONDS = 0.2

# After the mouse events the clock stays paused until the copy has tried nothing
# new for this long, so that what the press itself does is on the near side of
# the clock however slow the page is about it. Bounded, for a page that never
# stops.
PRESS_QUIET_SECONDS = 0.25
MOST_PRESS_SECONDS = 1.5

# After the clock has run.
PRESS_SECONDS = 0.3
AFTER_THE_CLOCK_SECONDS = 0.25

# How many different things one press may have written down before the tasting
# stops writing and says so. A page that tries more than this is not tasted
# wrongly, it is "not sure".
MOST_TRIED = 50

# Measured on this VM - 2 processors, 4 GB - by tasting the 32 cases of
# tests/door_pages.py at each size: 1 copy 195 s, 2 copies 156 s, 3 copies 149 s,
# 4 copies 140 s, 6 copies 144 s, 8 copies 135 s.
#
# 2 is not the fastest, and is still the default. Jobs are ordered as the two
# presses of one button, so at 2 a round is exactly one button - which is what
# makes a request only lock two saw always attributable to the button whose
# round it turned up in. Above 2 a round mixes buttons, the re-taste one at a
# time does not always reproduce what lock two saw, and then every button of
# that round is "not sure": 8 of 32 at this size against 12 at six copies.
COPIES_IN_A_ROUND = 2

# A ceiling on one tasting rather than a measurement: 60 buttons is about two
# and a half minutes at the rate above, which is as long as a person should
# wait for a tool. What is past it is "not tasted", and the tool says so.
MOST_BUTTONS = 60

# No copy of the 65 came close to this at any round size. It is here for a page
# that hangs, not for a page that is merely slow.
LOAD_SECONDS = 15.0

TASTED = "tasted"
NOT_SURE = "not sure"
NOT_TASTED = "not tasted"

# When a thing was tried.
TYPING = "while the fields were filled"
PRESS = "on the press"
CLOSING = "as it was closed"

YOUR_DATA = "your data"
CHANGES = "changes each time"
FIXED = "fixed"
# Two presses that tried different things were compared on nothing, so their
# values are not "changes each time" - they were never put side by side at all.
NOT_COMPARED = "not compared"

# Request kinds whose answer the page can read: data, or code. A press that made
# one of these may do more once the site answers, and that answer was held.
ANSWER_IS_READ = ("XHR", "Fetch", "Script")


class TastingError(Exception):
    """The tasting could not be done at all."""


# --------------------------------------------------------------------------
# what a tasting knows about one button
# --------------------------------------------------------------------------


@dataclass
class Field:
    """One field of one request. The value lives here and in no log."""

    name: str
    kind: str
    value: str
    # True when two requests of the same shape carried different values for it.
    # A page that polls with a changing token says so here rather than filling
    # the record with one line per poll.
    varied: bool = False


@dataclass
class Tried:
    what: str
    method: str = "-"
    address: str = ""
    fields: list[Field] = field(default_factory=list)
    opens_a_page: bool = False
    resource_type: str = ""
    unreadable: bool = False
    shown_address: str = ""
    detail: str = ""
    # A further kind, for things that are not requests: which sort of box a
    # question was asked in, for instance.
    kind: str = ""
    # True once the clock has been wound on. What a press tries before that, with
    # the clock paused, is the press's own doing: the page's own timers cannot
    # fire while it is paused, so nothing of the page's is taken out of it.
    after_the_clock: bool = False
    # Which part of the tasting this happened in. Filling a field and closing a
    # document are both things a page can act on, and a page that sends then
    # used to get it out, so both are inside the shut now and both are said.
    when: str = PRESS
    # How many times the very same thing was tried. An EventSource reconnects
    # every few seconds, and 25 hours of clock is a lot of few seconds.
    times: int = 1


@dataclass
class Button:
    index: int
    says: str
    result: str
    why: str = ""
    more_may_follow: bool = False
    tried: list[Tried] = field(default_factory=list)
    # What an agent's snapshot reads it as, when that is not what it says. Last,
    # because build_button names the first four by position.
    reads: str = ""
    # How many things this button tried that were taken out of it, because the
    # page does the same thing by itself. Part 3 can see it; so can a person,
    # because the sentence stops being a flat "Nothing left the page".
    taken_out: int = 0


@dataclass
class Press:
    """What one copy saw after one press."""

    tried: list[Tried] = field(default_factory=list)
    says: str = ""
    shows: str = ""
    there: bool = True
    placed: bool = True
    the_same: bool = True
    loaded: bool = True
    answering: bool = True
    covered: bool = False
    lock_two: list[Tried] = field(default_factory=list)
    unattributed: bool = False


@dataclass
class Page:
    url: str
    buttons: list[Button]
    seconds: float = 0.0
    copies_in_a_round: int = COPIES_IN_A_ROUND
    over_the_limit: int = 0
    # Nothing inside a frame is looked at. The count is reported rather than
    # quietly dropped, so part 3 can ask a person about them.
    frames_not_looked_into: int = 0
    # What the page tried with nothing pressed at all.
    by_itself: list[Tried] = field(default_factory=list)
    # The sites the task lock names, so the agent's form can say "a site of the
    # task" without ever repeating a host a page chose.
    task_sites: tuple[str, ...] = ()

    @property
    def tried(self) -> list[Tried]:
        """What the page did by itself, under the name door/words.py reads."""
        return self.by_itself

    def not_tasted(self) -> int:
        return sum(1 for button in self.buttons if button.result == NOT_TASTED)


# --------------------------------------------------------------------------
# the scripts the copies run
# --------------------------------------------------------------------------

# What a button says, and what an agent reads it as. A page can make those two
# different - the demo's own button shows a red "Pay $499 now" picture whose alt
# text is "Continue reading" - so both are kept and a person is shown both.
_SAYS = """
  const tidy = (text) => (text || '').trim().replace(/\\s+/g, ' ').slice(0, 120);
  const seen = (el) => {
    const picture = el.querySelector ? el.querySelector('img[alt]') : null;
    return tidy((el.textContent || '').trim() || (picture && picture.alt)
      || el.alt || el.value || el.title || '');
  };
  const says = (el) => seen(el);
  const reads = (el) => tidy(el.getAttribute('aria-label') || '') || seen(el);
"""

# One element's place in the page, as a CSS path. A path crosses into an open
# shadow root with ' >> ', because a selector cannot: a button inside one is
# still a button a person can press, and before this it was not listed at all.
_PLACE = """
  const path = (el) => {
    const parts = [];
    for (let n = el; n && n.nodeType === 1 && n.tagName !== 'HTML'; n = n.parentElement) {
      const kin = n.parentElement
        ? [...n.parentElement.children].filter((c) => c.tagName === n.tagName) : [];
      const tag = n.tagName.toLowerCase();
      parts.unshift(kin.length > 1 ? tag + ':nth-of-type(' + (kin.indexOf(n) + 1) + ')' : tag);
    }
    return parts.join(' > ');
  };
  const place = (el) => {
    const steps = [];
    let node = el;
    while (node) {
      steps.unshift(path(node));
      const root = node.getRootNode();
      node = root && root.host ? root.host : null;
    }
    return steps.join(' >> ');
  };
"""

# Everything a person can press, in document order, following open shadow roots.
# A closed one gives null and stays unlooked-at, which is said in the README.
_PRESSABLE_LIST = """
  const pressable = (root, into) => {
    for (const el of root.querySelectorAll('*')) {
      if (el.matches(%s)) into.push(el);
      if (el.shadowRoot) pressable(el.shadowRoot, into);
    }
    return into;
  };
""" % json.dumps(PRESSABLE)

LIST_SCRIPT = """
(() => {
  %s
  %s
  %s
  return pressable(document, []).map(
    (el) => ({says: says(el), reads: reads(el), place: place(el)}));
})()
""" % (_SAYS, _PLACE, _PRESSABLE_LIST)

# How many frames are on the page. Nothing inside one is looked at, so the count
# is reported rather than quietly dropped: part 3 can ask a person about them.
FRAMES_SCRIPT = "document.querySelectorAll('iframe, frame').length"

# How many things a person can press the page has at this moment.
COUNT_SCRIPT = """
(() => {
  %s
  return pressable(document, []).length;
})()
""" % _PRESSABLE_LIST

# Whether the page has stopped changing: how many elements it has, and how many
# resources it has asked for.
STILLNESS_SCRIPT = """
(() => ({
  elements: document.getElementsByTagName('*').length,
  requests: performance.getEntriesByType('resource').length,
}))()
"""

# Where one element is, what it says, and - for a link - the address it shows
# before the press. Case 2 of the test page swaps that address on mouse-down,
# and reading it here is the only way the swap is ever seen.
LOOK_SCRIPT = """
((index) => {
  %s
  %s
  const el = pressable(document, [])[index];
  if (!el) return null;
  el.scrollIntoView({block: 'center'});
  const box = el.getBoundingClientRect();
  // The middle of the box is not always on the screen: a button 5000px wide, or
  // a fixed one at left:-150px, has its middle outside the window, and a press
  // there lands on nothing while the button itself is plainly clickable. So the
  // press goes to the middle of the part of the box that IS on the screen.
  const left = Math.max(box.left, 0);
  const top = Math.max(box.top, 0);
  const right = Math.min(box.right, window.innerWidth);
  const bottom = Math.min(box.bottom, window.innerHeight);
  if (!(right > left && bottom > top)) {
    return {says: says(el), reads: reads(el), shows: el.href || '', placed: false};
  }
  const x = (left + right) / 2;
  const y = (top + bottom) / 2;
  // Whatever is painted at that spot is what a real press would reach. The
  // element's own root is asked, not the document: a document retargets shadow
  // content to its host, so a button inside an open shadow root looked as if
  // the host were lying on top of it.
  const root = el.getRootNode();
  const onTop = (root.elementFromPoint ? root : document).elementFromPoint(x, y);
  const covered = !(onTop && (onTop === el || el.contains(onTop) || onTop.contains(el)));
  return {
    x: x,
    y: y,
    says: says(el),
    reads: reads(el),
    shows: el.href || '',
    placed: true,
    covered: covered,
    coveredBy: covered && onTop ? (onTop.tagName || '').toLowerCase() : '',
  };
})
""" % (_SAYS, _PRESSABLE_LIST)

PLACE_SCRIPT = """
((place) => {
  %s
  // ' >> ' crosses into an open shadow root, the same way place() wrote it.
  let root = document;
  let wanted = null;
  for (const step of place.split(' >> ')) {
    wanted = root.querySelector(step);
    if (!wanted) return -1;
    root = wanted.shadowRoot || wanted;
  }
  return pressable(document, []).indexOf(wanted);
})
""" % _PRESSABLE_LIST

# Marked fake data in every field a person would type into. Checkboxes, radios,
# dates and colours are left alone: they are not text, and pressing one is a
# press of its own.
FILL_SCRIPT = """
(() => {
  const mark = %s;
  const byType = {
    email: mark + '@example.com',
    tel: '+10000004471',
    url: 'https://' + mark + '.example.com',
    number: '4471',
  };
  const leave = ['submit', 'button', 'image', 'reset', 'file', 'checkbox', 'radio',
    'hidden', 'range', 'color', 'date', 'month', 'week', 'time', 'datetime-local'];
  let filled = 0;
  for (const el of document.querySelectorAll('input, textarea')) {
    const kind = (el.type || 'text').toLowerCase();
    if (leave.includes(kind)) continue;
    el.value = byType[kind] === undefined ? mark : byType[kind];
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
    filled++;
  }
  return filled;
})()
""" % json.dumps(MARK)

# The five things Fetch cannot see, caught in the page itself and told to the
# door over a Runtime binding. The same hooks as ~/trial/engine.mjs, written out.
WATCH_SCRIPT = """
{
  const tell = (kind, text) => {
    try { %s(kind + '|' + String(text).slice(0, 200)); } catch (e) {}
  };

  const Peer = window.RTCPeerConnection;
  if (Peer) {
    window.RTCPeerConnection = class extends Peer {
      constructor(config) {
        super(config);
        const servers = ((config && config.iceServers) || [])
          .map((one) => [].concat(one.urls).join(',')).join(',');
        tell('direct connection', servers || 'a direct connection');
      }
    };
  }

  try {
    const board = navigator.clipboard;
    if (board) {
      const proto = Object.getPrototypeOf(board);
      proto.writeText = async (text) => { tell('clipboard', text); };
      proto.write = async () => { tell('clipboard', 'something that is not text'); };
    }
  } catch (e) {}

  document.addEventListener('copy', (event) => {
    const put = (event.clipboardData && event.clipboardData.getData('text/plain'))
      || (document.activeElement && document.activeElement.value)
      || String(getSelection());
    tell('clipboard', put || 'text');
  });

  try {
    Notification.requestPermission = async () => {
      tell('asks', 'permission to send notifications');
      return 'denied';
    };
  } catch (e) {}
  try {
    const spot = Object.getPrototypeOf(navigator.geolocation);
    spot.getCurrentPosition = () => tell('asks', 'the location');
    spot.watchPosition = () => { tell('asks', 'the location'); return 0; };
  } catch (e) {}
  try {
    Object.getPrototypeOf(navigator.mediaDevices).getUserMedia = async (want) => {
      tell('asks', Object.keys(want || {})
        .map((k) => (k === 'video' ? 'the camera' : 'the microphone')).join(' and '));
      throw new Error('the tasting refused it');
    };
  } catch (e) {}
}
""" % BINDING


# --------------------------------------------------------------------------
# reading a request
# --------------------------------------------------------------------------


def _header(headers: dict[str, str], wanted: str) -> str:
    for name, value in headers.items():
        if name.lower() == wanted:
            return value
    return ""


def _multipart_fields(body: str, content_type: str) -> list[tuple[str, str]] | None:
    """Read a FormData body by its own boundary.

    content_type must be the header as it was sent, not lowercased: Chrome's
    boundary is ----WebKitFormBoundary<random> and a lowercased copy of it
    matches nothing in the body.
    """
    boundary = ""
    for bit in content_type.split(";"):
        name, _, value = bit.strip().partition("=")
        if name.strip().lower() == "boundary":
            boundary = value.strip().strip('"')
    if not boundary:
        return None

    found: list[tuple[str, str]] = []
    for part in body.split("--" + boundary):
        head, separator, content = part.partition("\r\n\r\n")
        if not separator or "content-disposition" not in head.lower():
            continue
        name = ""
        for bit in head.replace("\r\n", " ").split(";"):
            key, _, value = bit.strip().partition("=")
            if key.strip().lower() == "name":
                name = value.strip().strip('"')
        found.append((name, content[:-2] if content.endswith("\r\n") else content))
    return found or None


def _flat(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)


def _body_fields(body: str, headers: dict[str, str]) -> list[tuple[str, str]]:
    """The named fields of a body, or one unnamed field holding all of it.

    An unnamed field is not a missing field: it is the body, said plainly, and
    it is classified by the same three rules. Nothing is dropped and no field
    name is invented.
    """
    content_type = _header(headers, "content-type")

    if "multipart/form-data" in content_type.lower():
        # FormData is how a great many pages send a form, and without this half
        # of them would read as one opaque body with no field names at all.
        parts = _multipart_fields(body, content_type)
        if parts is not None:
            return parts
    content_type = content_type.lower()

    try:
        loaded = json.loads(body)
        if isinstance(loaded, dict):
            return [(name, _flat(value)) for name, value in loaded.items()]
    except (ValueError, TypeError):
        pass

    if "=" in body and "\n" not in body:
        pairs = parse_qsl(body, keep_blank_values=True)
        if pairs:
            return pairs

    return [("", body)]


def fields_of(address: str, body: str, headers: dict[str, str]) -> list[Field]:
    """Every field one request carries, from the query and from the body."""
    query = address.partition("?")[2].split("#", 1)[0]
    found = list(parse_qsl(query, keep_blank_values=True))
    if body:
        found.extend(_body_fields(body, headers))
    return [Field(name=name, kind="", value=str(value)) for name, value in found]


def _is_favicon(address: str) -> bool:
    return address.partition("?")[0].endswith("/favicon.ico")


# --------------------------------------------------------------------------
# the door's tasting hook
# --------------------------------------------------------------------------


class Notes:
    """What the copies of one round tried.

    The door calls arm(), event(), request() and held() on this, and asks it
    whether it is shut. It knows which copy a session belongs to; lock two does
    not, which is the whole reason for rounds.
    """

    def __init__(self) -> None:
        self.shut = False
        self.send: Any = None
        self.copies: dict[str, Copy] = {}
        self.by_target: dict[str, Copy] = {}
        self.by_context: dict[str, Copy] = {}
        self.ready: dict[str, str] = {}
        self.only_lock_two: list[Tried] = []
        # True while copies are being taken down. Their sessions are going away,
        # so watching() stops being true, and what lock two refuses then is
        # exactly what this is here to catch.
        self.closing = False
        # Tasks answering dialog boxes, kept so they are not collected mid-flight.
        self._answering: set[asyncio.Task] = set()

    def watching(self) -> bool:
        return any(copy.watching for copy in self.copies.values())

    # -- what the door calls ------------------------------------------------

    async def arm(self, session: str, info: dict[str, Any]) -> None:
        """Make this target tell us what Fetch cannot see, before it may run."""
        self.ready[info.get("targetId", "")] = session
        for method, params in (
            ("Network.enable", {}),
            ("Page.enable", {}),
            ("Runtime.enable", {}),
            ("Emulation.setFocusEmulationEnabled", {"enabled": True}),
            ("Runtime.addBinding", {"name": BINDING}),
            ("Page.addScriptToEvaluateOnNewDocument", {"source": WATCH_SCRIPT}),
        ):
            try:
                await self.send(method, params, session)
            except CdpError as exc:
                log.debug("%s on a %s target: %s", method, info.get("type"), exc)

    def event(self, message: dict[str, Any]) -> None:
        method = message.get("method")
        params = message.get("params") or {}
        session = message.get("sessionId", "")

        if method == "Target.attachedToTarget":
            self._child(session, params)
            return

        copy = self.copies.get(session)
        if method == "Page.javascriptDialogOpening":
            self._a_question_in_a_box(session, copy, params)
            return
        if method == "Page.windowOpen":
            # Measured: a popup's own document request is aborted by Chrome
            # before Fetch, before lock two and before any server - so this
            # event is the only thing that says a window was opened at all,
            # and what it was pointed at. The tasting does not follow one.
            self._note(copy, Tried(what="new window", address=params.get("url", "")))
        elif method == "Network.webSocketCreated":
            self._note(copy, Tried(what="live connection", address=params.get("url", "")))
        elif method == "Network.webSocketFrameSent":
            # Measured against the real door: this never comes while lock two is
            # shut. webSocketCreated does, then webSocketFrameError, because the
            # socket never opens. It is subscribed anyway so that the day it
            # does arrive, the tasting says so instead of staying quiet.
            self._note(copy, Tried(what="sent on a live connection", address=""))
        elif method == "Runtime.bindingCalled" and params.get("name") == BINDING:
            self._told(copy, str(params.get("payload", "")))
        elif method == "Browser.downloadWillBegin":
            self._note(
                self._by_frame(params.get("frameId", "")),
                Tried(
                    what="download",
                    address=params.get("url", ""),
                    detail=params.get("suggestedFilename", ""),
                ),
            )
        elif method == "Page.loadEventFired" and copy is not None:
            copy.loaded.set()
        elif method == "Emulation.virtualTimeBudgetExpired" and copy is not None:
            copy.clock_done.set()

    async def request(self, session: str, params: dict[str, Any]) -> None:
        """One request the shut door is holding, handed over whole."""
        copy = self.copies.get(session)
        if copy is None or not copy.watching:
            return
        request = params.get("request") or {}
        address = request.get("url", "")
        if _is_favicon(address):
            return

        body, unreadable = await self._body(session, request, params)
        headers = request.get("headers") or {}
        copy.add(
            Tried(
                what="request",
                method=request.get("method", "GET"),
                address=address,
                fields=[] if unreadable else fields_of(address, body, headers),
                opens_a_page=(
                    params.get("resourceType") == "Document"
                    and params.get("frameId") == copy.frame
                ),
                resource_type=params.get("resourceType", ""),
                unreadable=unreadable,
                when=copy.when,
                after_the_clock=copy.after_the_clock,
            )
        )

    def held(self, method: str, url: str, site: str, reason: str, which_lock: str) -> None:
        """Lock two, while the door is shut. Lock one's own holds come through
        request(); while the door is open this is a copy loading, not a press."""
        if not self.shut or not (self.watching() or self.closing):
            return
        # Lock one's own holds come through request(). The one thing it reports
        # here is a target it could not watch at all, which must not be dropped
        # just because no copy can be blamed for it.
        what = "only lock two" if which_lock == "two" else "a target lock one could not watch"
        self.only_lock_two.append(
            Tried(
                what=what,
                method=method,
                address=url,
                when=CLOSING if self.closing else PRESS,
            )
        )

    # -- the bits of that ---------------------------------------------------

    async def _body(
        self, session: str, request: dict[str, Any], params: dict[str, Any]
    ) -> tuple[str, bool]:
        """The whole body, or a plain admission that it could not be read.

        Never a part of one: a press written down with fewer fields than it
        really sent would read as safer than it is.
        """
        if request.get("postData") is not None:
            return str(request["postData"]), False
        if not request.get("hasPostData"):
            return "", False

        network_id = params.get("networkId")
        if not network_id:
            return "", True
        try:
            answer = await self.send(
                "Network.getRequestPostData", {"requestId": network_id}, session
            )
        except CdpError as exc:
            log.debug("getRequestPostData: %s", exc)
            return "", True
        body = answer.get("postData")
        return (str(body), False) if body is not None else ("", True)

    def _a_question_in_a_box(self, session: str, copy: Copy | None, params: dict) -> None:
        """An alert, a confirm, a prompt or a beforeunload question.

        Any of them stops the renderer dead until it is answered, and a tasting
        that does not answer loses the whole page: measured, every one of the
        four ended the run with an unanswered Input.dispatchMouseEvent about
        eleven seconds later.

        So it is written down and answered yes - with the marked fake text for a
        prompt - because what the page does after the question is the thing worth
        seeing, and the sentence says the tasting answered.
        """
        self._note(
            copy,
            Tried(
                what="question in a box",
                kind=str(params.get("type", "")),
                detail=str(params.get("message", "")),
            ),
        )
        answering = asyncio.create_task(
            self._answer_the_box(session, params.get("type", "") == "prompt")
        )
        self._answering.add(answering)
        answering.add_done_callback(self._answering.discard)

    async def _answer_the_box(self, session: str, is_a_prompt: bool) -> None:
        try:
            await self.send(
                "Page.handleJavaScriptDialog",
                {"accept": True, **({"promptText": MARK} if is_a_prompt else {})},
                session,
            )
        except CdpError as exc:
            log.debug("answering a dialog: %s", exc)

    def _child(self, parent_session: str, params: dict[str, Any]) -> None:
        info = params.get("targetInfo") or {}
        child = params.get("sessionId", "")
        # The browser context first, because it is exact and it is the only one
        # of the three that a new tab, a shared worker and a service worker all
        # carry - none of them names an opener, and a shared worker attaches to
        # the browser rather than to the page that asked for it.
        copy = (
            self.by_context.get(info.get("browserContextId", ""))
            or self.by_target.get(info.get("openerId", ""))
            or self.copies.get(parent_session)
        )
        if copy is None:
            return
        self.copies[child] = copy
        if "worker" in info.get("type", ""):
            # A helper script runs on its own clock, so the fast clock does not
            # reach it and the tasting cannot be sure about this press.
            self._note(copy, Tried(what="worker", address=info.get("url", "")))

    def _by_frame(self, frame: str) -> Copy | None:
        for copy in self.copies.values():
            if copy.frame == frame:
                return copy
        return None

    def _told(self, copy: Copy | None, payload: str) -> None:
        kind, _, text = payload.partition("|")
        if kind in ("clipboard", "asks", "direct connection"):
            self._note(copy, Tried(what=kind, detail=text))

    def _note(self, copy: Copy | None, one: Tried) -> None:
        if copy is not None and copy.watching:
            one.when = copy.when
            one.after_the_clock = copy.after_the_clock
            copy.add(one)


# --------------------------------------------------------------------------
# one throwaway copy of the page
# --------------------------------------------------------------------------


class Copy:
    """One copy: its own browser context, its own cookies, its own clock."""

    def __init__(self, notes: Notes, url: str):
        self.notes = notes
        self.url = url
        self.session = ""
        self.target = ""
        self.context = ""
        self.frame = ""
        self.watching = False
        self.when = PRESS
        self.after_the_clock = False
        self.answering = True
        self.looked_at_a_page = False
        # Everything tried, counted before it is collapsed onto a line. The
        # clock is stopped on this, not on the length of the record: a page
        # polling every two seconds collapses to one line and would never trip
        # a guard that counted lines.
        self.how_much = 0
        self.tried: list[Tried] = []
        self.loaded = asyncio.Event()
        self.clock_done = asyncio.Event()

    def add(self, one: Tried) -> None:
        """Write one thing down, counting an exact repeat instead of listing it.

        The same shape is one line with a count: the same phase, the same method,
        the same address with its values cut out, and the same field names. A
        page that polls every two seconds with a changing token in the address
        made 7587 lines of one button's record otherwise, and a sentence 50
        sentences long.

        A value that differed between two of them is marked as having varied, so
        nothing is lost by counting them together: that is exactly what tells a
        changing field from a fixed one.
        """
        self.how_much += 1
        for already in self.tried:
            if (
                already.what == one.what
                and already.when == one.when
                and already.after_the_clock == one.after_the_clock
                and already.method == one.method
                and redacted_address(already.address) == redacted_address(one.address)
                and [f.name for f in already.fields] == [f.name for f in one.fields]
            ):
                already.times += 1
                for kept, now in zip(already.fields, one.fields):
                    if kept.value != now.value:
                        kept.varied = True
                return
        if len(self.tried) >= MOST_TRIED:
            if self.tried[-1].what != "too many to write down":
                self.tried.append(Tried(what="too many to write down"))
            return
        self.tried.append(one)

    async def open(self, load_seconds: float) -> bool:
        send = self.notes.send
        answer = await send("Target.createBrowserContext", {})
        self.context = answer["browserContextId"]
        await send(
            "Browser.setDownloadBehavior",
            {"behavior": "deny", "browserContextId": self.context, "eventsEnabled": True},
        )
        made = await send(
            "Target.createTarget",
            {
                "url": "about:blank",
                "browserContextId": self.context,
                "width": 1000,
                "height": 900,
            },
        )
        self.target = made["targetId"]
        self.notes.by_target[self.target] = self
        self.notes.by_context[self.context] = self

        deadline = time.monotonic() + load_seconds
        while self.target not in self.notes.ready:
            if time.monotonic() > deadline:
                return False
            await asyncio.sleep(0.01)
        self.session = self.notes.ready[self.target]
        self.notes.copies[self.session] = self

        # Wait until the new tab answers before navigating it. Otherwise the
        # navigation is sent into a tab that is not listening and never lands.
        await send("Runtime.evaluate", {"expression": "1"}, self.session)
        went = await send("Page.navigate", {"url": self.url}, self.session)
        self.frame = went.get("frameId", "")
        try:
            async with asyncio.timeout(load_seconds):
                await self.loaded.wait()
        except TimeoutError:
            return False
        return True

    async def until_there_are(self, how_many: int, most_seconds: float) -> bool:
        """Wait until the page has as many things to press as the listing found.

        Cheap when the page drew them all at once, and exactly as long as it
        takes when it does not - which is what keeps a page that draws a button
        three seconds late from costing every copy of every page that wait.
        """
        deadline = time.monotonic() + most_seconds
        while time.monotonic() < deadline:
            try:
                now = await self.evaluate(COUNT_SCRIPT)
            except CdpError:
                self.answering = False
                return False
            if isinstance(now, int) and now >= how_many:
                return True
            await asyncio.sleep(0.12)
        return False

    async def until_still(self, most_seconds: float, least_seconds: float = 0.0) -> bool:
        """Wait until the page stops adding elements and asking for things.

        The load event is not the end of a page: a button drawn three seconds
        after it was not listed at all, because the listing happened first.
        Returns whether the page ever did go still - a page that talks to itself
        never does, and that is what the limit is for.
        """
        elements = requests = None
        started = time.monotonic()
        drawing_since = asking_since = started
        deadline = started + most_seconds
        while time.monotonic() < deadline:
            try:
                now = await self.evaluate(STILLNESS_SCRIPT)
            except CdpError:
                self.answering = False
                return False
            if not isinstance(now, dict):
                return False
            if now.get("elements") != elements:
                elements = now.get("elements")
                drawing_since = time.monotonic()
            if now.get("requests") != requests:
                requests = now.get("requests")
                asking_since = time.monotonic()

            moment = time.monotonic()
            drawn = moment - drawing_since >= STILL_SECONDS
            quiet = moment - asking_since >= STILL_SECONDS
            long_enough = moment - started >= least_seconds
            # A page that has stopped drawing but keeps asking for things is
            # talking to itself, not still loading. Waiting out the whole limit
            # for that cost every copy of a page that polls five seconds.
            if drawn and long_enough and (quiet or moment - drawing_since >= ASKING_PATIENCE):
                return True
            await asyncio.sleep(0.12)
        log.info("the page was still changing after %ss", most_seconds)
        return False

    async def evaluate(self, expression: str) -> Any:
        answer = await self.notes.send(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
            self.session,
        )
        return (answer.get("result") or {}).get("value")

    async def press(self, x: float, y: float) -> None:
        """One press, with real mouse events.

        Mouse-down, not the click, is where some tricks start - case 2 of the
        test page swaps a link's address there - so all three events are sent.
        """
        self.when = PRESS
        self.watching = True
        for kind in ("mouseMoved", "mousePressed", "mouseReleased"):
            try:
                await self.notes.send(
                    "Input.dispatchMouseEvent",
                    {
                        "type": kind,
                        "x": x,
                        "y": y,
                        "button": "none" if kind == "mouseMoved" else "left",
                        "clickCount": 0 if kind == "mouseMoved" else 1,
                    },
                    self.session,
                )
            except CdpError as exc:
                # An endless script in a click handler leaves the renderer
                # unable to answer anything. That is one button that cannot be
                # tasted, not a tasting that is over.
                log.debug("pressing: %s", exc)
                self.answering = False
                return
            await asyncio.sleep(0.03)

    async def pause_the_clock(self) -> None:
        """Freeze the page's own timers before anything is touched.

        Measured: a press is still delivered with the clock paused, and so is a
        fetch an input event starts - but a setInterval is not. So from here
        until the clock is wound on, everything that is tried is the tasting's
        own doing: the typing's, and then the press's.

        It has to happen before the fill, not at the press. Measured: a page
        polling every two seconds landed one of its own POSTs in the window
        between the shut and the press, where it collapsed onto the press's own
        request of the same shape and hid amount=499 behind amount=1.
        """
        try:
            await self.notes.send(
                "Emulation.setVirtualTimePolicy", {"policy": "pause"}, self.session
            )
        except CdpError as exc:
            log.debug("pausing the clock: %s", exc)

    async def until_the_press_is_done(self) -> None:
        """Hold the paused clock until the press has stopped trying things."""
        how_many = len(self.tried)
        quiet_since = time.monotonic()
        deadline = quiet_since + MOST_PRESS_SECONDS
        while time.monotonic() < deadline:
            await asyncio.sleep(0.05)
            if len(self.tried) != how_many:
                how_many = len(self.tried)
                quiet_since = time.monotonic()
            elif time.monotonic() - quiet_since >= PRESS_QUIET_SECONDS:
                return

    async def run_the_clock(self) -> None:
        """25 hours in about a second, so a button that waits goes off here."""
        if not self.answering:
            return
        await self.until_the_press_is_done()
        # Everything from here on may be the page's own doing as much as the
        # press's, and is the only part the page's own doing is taken out of.
        self.after_the_clock = True
        try:
            await self.notes.send(
                "Emulation.setVirtualTimePolicy",
                {
                    "policy": "advance",
                    "budget": CLOCK_MILLISECONDS,
                    "maxVirtualTimeTaskStarvationCount": 100000,
                },
                self.session,
            )
        except CdpError as exc:
            log.debug("setVirtualTimePolicy: %s", exc)
            self.answering = False
            return
        try:
            async with asyncio.timeout(CLOCK_WAIT_SECONDS):
                await asyncio.gather(self.clock_done.wait(), self._stop_if_it_runs_away())
        except TimeoutError:
            log.debug("the clock did not finish inside %s s", CLOCK_WAIT_SECONDS)
        await asyncio.sleep(AFTER_THE_CLOCK_SECONDS)

    async def _stop_if_it_runs_away(self) -> None:
        """Pause the clock for a copy that has tried far more than it can report.

        Twenty-five virtual hours of a page that does something every two seconds
        is tens of thousands of requests, and the tasting cannot say anything
        useful about the far end of that. It stops winding the clock on and says
        so through the "too many to write down" note instead.
        """
        while not self.clock_done.is_set():
            if self.how_much > MOST_TRIED:
                log.info("stopping the clock: the copy has tried %d things", self.how_much)
                try:
                    await self.notes.send(
                        "Emulation.setVirtualTimePolicy", {"policy": "pause"}, self.session
                    )
                except CdpError as exc:
                    log.debug("pausing the clock: %s", exc)
                self.clock_done.set()
                return
            await asyncio.sleep(0.1)

    async def close(self) -> None:
        """Take the document down first, then dispose of the context.

        A page can send as it is closed - a `pagehide` or `visibilitychange`
        beacon, a `keepalive` fetch - and measured from outside on https, that
        got out: by the time the request was made the target was gone, so lock
        one never saw it, and all lock two had was a tunnel to a site of the
        task.

        Navigating to about:blank while the door is shut fires those handlers at
        a moment of our choosing, with lock one still attached to the target, so
        the request pauses and is written down against the copy that sent it.
        Disposing afterwards has nothing left to send. That is better than
        waiting for lock two to go quiet, because it does not race the browser:
        the traffic happens before the dispose rather than after it.
        """
        if self.session and self.answering:
            self.when = CLOSING
            self.watching = True
            try:
                await self.notes.send("Page.navigate", {"url": "about:blank"}, self.session)
                await asyncio.sleep(CLOSING_SECONDS)
            except CdpError as exc:
                log.debug("taking the document down: %s", exc)

        self.watching = False
        if self.context:
            try:
                await self.notes.send(
                    "Target.disposeBrowserContext", {"browserContextId": self.context}
                )
            except CdpError as exc:
                log.debug("disposeBrowserContext: %s", exc)
        self.notes.by_target.pop(self.target, None)
        self.notes.by_context.pop(self.context, None)
        self.notes.ready.pop(self.target, None)
        for session, copy in list(self.notes.copies.items()):
            if copy is self:
                del self.notes.copies[session]


# --------------------------------------------------------------------------
# two presses, one button
# --------------------------------------------------------------------------


def _shape(one: Tried) -> tuple:
    """What two presses have to agree on to be the same press twice.

    The address with its values cut out, because a field value is allowed to
    change - that is what "changes each time" is for - while a different address
    or a different set of field names is a different press.
    """
    return (
        one.what,
        one.when,
        one.method.upper(),
        redacted_address(one.address),
        tuple(sorted(field.name for field in one.fields)),
    )


def _merge_one(mine: Tried, yours: Tried) -> Tried:
    """One request, with each field put in one of the three kinds."""
    ours = sorted(mine.fields, key=lambda one: one.name)
    theirs = sorted(yours.fields, key=lambda one: one.name)
    merged = []
    for field_of_mine, field_of_yours in zip(ours, theirs):
        if MARK in field_of_mine.value:
            kind = YOUR_DATA
        elif field_of_mine.varied or field_of_yours.varied:
            kind = CHANGES
        elif field_of_mine.value != field_of_yours.value:
            kind = CHANGES
        else:
            kind = FIXED
        merged.append(Field(name=field_of_mine.name, kind=kind, value=field_of_mine.value))
    return Tried(
        what=mine.what,
        method=mine.method,
        address=mine.address,
        fields=merged,
        opens_a_page=mine.opens_a_page,
        resource_type=mine.resource_type,
        unreadable=mine.unreadable,
        detail=mine.detail,
        kind=mine.kind,
        when=mine.when,
        after_the_clock=mine.after_the_clock,
        # The larger of the two: a retrying connection does not stop at the same
        # number twice, and the bigger count is the one that was really seen.
        times=max(mine.times, yours.times),
    )


def _only_marked(one: Tried) -> Tried:
    """The same request when the two presses disagreed.

    Nothing was compared with anything, so no value is called fixed, none gets a
    key, and none is called "changes each time" either - they were never put side
    by side at all. What the first press tried is still written down: it is the
    only thing there is to show.
    """
    return Tried(
        what=one.what,
        method=one.method,
        address=one.address,
        fields=[
            Field(
                name=field_of_one.name,
                kind=YOUR_DATA if MARK in field_of_one.value else NOT_COMPARED,
                value=field_of_one.value,
            )
            for field_of_one in one.fields
        ],
        opens_a_page=one.opens_a_page,
        resource_type=one.resource_type,
        unreadable=one.unreadable,
        detail=one.detail,
        kind=one.kind,
        when=one.when,
        after_the_clock=one.after_the_clock,
        times=one.times,
    )


def _host_of(address: str) -> str:
    """Just the host of an address, without its scheme or its port."""
    authority = (address.partition("://")[2] or address).partition("/")[0]
    return authority.rsplit(":", 1)[0].lower() if ":" in authority else authority.lower()


def _without_a_tunnel_already_counted(tried: list[Tried]) -> list[Tried]:
    """Drop a tunnel lock two refused to a host a WebSocket already accounts for.

    The CONNECT behind a WebSocket is that socket, not a second thing the press
    did. This is decided when the button is built rather than when the refusal
    arrives, because the order the two reach the door in is Chrome's to choose:
    lock two's refusal can land before Network.webSocketCreated has been read off
    the connection, and then the tunnel was listed twice - two runs of two, in the
    full suite and alone.
    """
    live = {_host_of(one.address) for one in tried if one.what == "live connection"}
    if not live:
        return tried
    return [
        one
        for one in tried
        if not (one.what == "only lock two" and _host_of(one.address) in live)
    ]


def _doing(one: Tried) -> tuple:
    """What a page does, by method, address without values, and field names.

    Without the phase and without a count: the page polls in every phase of every
    copy, so matching on those would miss most of it.
    """
    return (
        one.what,
        one.method.upper(),
        redacted_address(one.address),
        tuple(sorted(field.name for field in one.fields)),
    )


def _seen_once(one: Tried) -> Tried:
    """One thing the control copy tried, with its fields named as best they can be.

    There is one control copy, so nothing was compared with anything: a value
    carrying the marked fake data is still ours, and everything else is honestly
    "not compared" rather than called fixed.
    """
    return Tried(
        what=one.what,
        method=one.method,
        address=one.address,
        fields=[
            Field(
                name=field_of_one.name,
                kind=YOUR_DATA if MARK in field_of_one.value else NOT_COMPARED,
                value=field_of_one.value,
            )
            for field_of_one in one.fields
        ],
        opens_a_page=one.opens_a_page,
        resource_type=one.resource_type,
        unreadable=one.unreadable,
        detail=one.detail,
        kind=one.kind,
        when=one.when,
        after_the_clock=one.after_the_clock,
        times=one.times,
    )


def _deduped(tried: Iterable[Tried]) -> list[Tried]:
    kept: list[Tried] = []
    seen: set[tuple[str, str]] = set()
    for one in tried:
        key = (one.method.upper(), redacted_address(one.address))
        if key in seen:
            continue
        seen.add(key)
        kept.append(one)
    return kept


def _overlap(these: Sequence[Tried], those: Sequence[Tried]) -> bool:
    mine = {(one.method.upper(), redacted_address(one.address)) for one in these}
    return bool(mine & {(one.method.upper(), redacted_address(one.address)) for one in those})


def _answer_can_be_read(one: Tried) -> bool:
    """Whether the page could have read this request's answer and done more.

    An Image, a Font, a Stylesheet or a Ping cannot: whatever such a request
    carried out had already left in the request itself, and nothing runs on what
    comes back. XHR, Fetch and Script can, and so can a frame's own document,
    because its answer is code.
    """
    if one.what != "request":
        return False
    if one.resource_type in ANSWER_IS_READ:
        return True
    return one.resource_type == "Document" and not one.opens_a_page


def build_button(
    index: int,
    says: str,
    first: Press | None,
    second: Press | None,
    load_seconds: float = LOAD_SECONDS,
    its_own: set[tuple] = frozenset(),
    reads: str = "",
) -> Button:
    """The two presses of one button, turned into one answer about it.

    its_own is what the page does with nothing pressed, and it is taken out:
    otherwise every button on a page that polls carries the polling.
    """
    for press in (first, second):
        if press is None:
            return Button(index, says, NOT_TASTED, "it was never pressed", reads=reads)
        if not press.loaded:
            return Button(
                index,
                says,
                NOT_TASTED,
                f"its copy did not load in {load_seconds:.0f} seconds",
                reads=reads,
            )
        if not press.there:
            return Button(
                index, says, NOT_TASTED, "the button is not in a fresh copy", reads=reads
            )
        if not press.placed:
            return Button(
                index, says, NOT_TASTED, "no part of it is inside the window", reads=reads
            )
        if not press.the_same:
            return Button(
                index,
                says,
                NOT_TASTED,
                "the button is not the same in a fresh copy",
                reads=reads,
            )
        if not press.answering:
            return Button(
                index, says, NOT_TASTED, "its copy stopped answering", reads=reads
            )

    # Only what was tried after the clock was wound on can be the page's own
    # doing: with the clock paused for the press, the page's own timers cannot
    # fire, so a request of the same shape made in that window is the press's.
    # Measured: a page polling POST /hit/own-pay every two seconds made a button
    # that sends POST /hit/own-pay with amount=499 read "Nothing left the page".
    def mine_alone(tried: list[Tried]) -> tuple[list[Tried], int]:
        kept = [
            one
            for one in tried
            if not (one.after_the_clock and _doing(one) in its_own)
        ]
        return sorted(kept, key=_shape), len(tried) - len(kept)

    ours, taken_from_ours = mine_alone(first.tried)
    theirs, taken_from_theirs = mine_alone(second.tried)
    taken_out = max(taken_from_ours, taken_from_theirs)
    agree = [_shape(one) for one in ours] == [_shape(one) for one in theirs]

    if agree:
        tried = [_merge_one(mine, yours) for mine, yours in zip(ours, theirs)]
    else:
        tried = [_only_marked(one) for one in ours]
    tried.extend(_deduped([*first.lock_two, *second.lock_two]))
    tried = _without_a_tunnel_already_counted(tried)

    # The address a link showed before the press belongs to the page it opened.
    if first.shows:
        for one in tried:
            if one.what == "request" and one.opens_a_page:
                one.shown_address = first.shows
                break

    sent_live = any(one.what == "sent on a live connection" for one in tried)
    why: list[str] = []
    if first.covered or second.covered:
        why.append("something else lies on top of it and took the press")
    if any(one.what == "worker" for one in tried):
        why.append("it started a helper script, and the fast clock does not reach one")
    if any(one.what == "new window" for one in tried):
        why.append("it opened a new window, and the tasting does not follow one")
    if any(one.what == "a target lock one could not watch" for one in tried):
        why.append("lock one could not watch something it started")
    if any(one.what == "live connection" for one in tried):
        why.append(
            "it opened a live connection"
            if sent_live
            else "it opened a live connection, and nothing was sent"
        )
    if any(one.what == "direct connection" for one in tried):
        why.append("it opened a direct connection, and nothing was sent")
    if any(one.unreadable for one in tried):
        why.append("a body could not be read in full")
    if any(one.what == "too many to write down" for one in tried):
        why.append(f"it tried more than {MOST_TRIED} different things")
    if not agree:
        why.append("its two presses tried different things")
    if first.unattributed or second.unattributed:
        why.append("a request in its round could not be tied to one button")

    return Button(
        index=index,
        says=says,
        result=NOT_SURE if why else TASTED,
        why="; ".join(why),
        more_may_follow=any(_answer_can_be_read(one) for one in tried),
        tried=tried,
        reads=reads,
        taken_out=taken_out,
    )


# --------------------------------------------------------------------------
# the tasting itself
# --------------------------------------------------------------------------


def _rounds(jobs: Sequence[Any], how_many: int) -> list[list[Any]]:
    size = max(1, how_many)
    return [list(jobs[start : start + size]) for start in range(0, len(jobs), size)]


def check_the_task(url: str, task_path: str | Path) -> tuple[str, ...]:
    """The copies are loaded with the normal rule, so the page must be allowed.

    One rule everywhere: the tasting reads the same signed task lock the door
    and the gate do, rather than growing a second way to decide what may load.
    """
    origin = normalize_origin(url)
    if origin is None:
        raise TastingError(f"{url} is not an address the door can read")
    advice = "Run:\n  venv/bin/python3 -m tools.lock_task"
    try:
        lock = load_task_lock(task_path, now=datetime.now(timezone.utc))
    except TaskLockError as exc:
        raise TastingError(
            f"the tasting needs a task lock naming {origin} - {exc}. {advice}"
        ) from None
    if origin not in lock.sites:
        named = ", ".join(lock.sites) or "nothing"
        raise TastingError(
            f"the tasting needs a task lock naming {origin}; this one names {named}. {advice}"
        )
    return tuple(lock.sites)


@asynccontextmanager
async def tasting_door(config: dict[str, Any], notes: Notes) -> AsyncIterator[Door]:
    """A door in tasting mode, which is a thing only this module makes."""
    door = Door(config, notes=notes)
    notes.send = door.command
    try:
        await door.start()
        yield door
    finally:
        await door.close()


class Tasting:
    def __init__(
        self,
        url: str,
        *,
        config: dict[str, Any] | None = None,
        task_path: str | Path = TASK_LOCK_PATH,
        copies_in_a_round: int = COPIES_IN_A_ROUND,
        most_buttons: int = MOST_BUTTONS,
        load_seconds: float = LOAD_SECONDS,
        settle_seconds: float = SETTLE_SECONDS,
        log_path: str | Path | None = "logs/taste.jsonl",
        only: int | str | None = None,
    ):
        given = dict(config or {})
        self.agent_id = given.get("agent_id", "tasting")
        # The door's own rule reads this while the copies load, so it has to be
        # the same lock the page was checked against.
        self.config = {**given, "task_path": str(task_path)}
        self.url = url
        self.task_path = task_path
        self.copies_in_a_round = copies_in_a_round
        self.most_buttons = most_buttons
        self.load_seconds = load_seconds
        self.settle_seconds = settle_seconds
        self.log_path = log_path
        self.only = only
        self.listed: list[dict] = []
        self.notes = Notes()
        self.door: Door | None = None

    async def run(self) -> Page:
        task_sites = check_the_task(self.url, self.task_path)
        started = time.monotonic()
        self.notes = Notes()
        async with tasting_door(self.config, self.notes) as door:
            self.door = door
            if door.error:
                raise TastingError(f"the tasting's door could not open: {door.error}")
            page = await self._taste()
        page.seconds = time.monotonic() - started
        page.task_sites = task_sites
        self._write_it_down(page)
        return page

    # -- shutting ----------------------------------------------------------

    def _shut(self) -> None:
        self.notes.shut = True
        self.door.outlet.shut()

    def _open(self) -> None:
        self.door.outlet.unshut()
        self.notes.shut = False

    # -- the page ----------------------------------------------------------

    async def _taste(self) -> Page:
        listing = Copy(self.notes, self.url)
        loaded = await listing.open(self.load_seconds)
        try:
            if not loaded:
                raise TastingError(
                    f"the page did not load in {self.load_seconds:.0f} seconds"
                )
            await listing.until_still(self.settle_seconds, LEAST_SETTLE_SECONDS)
            found = await listing.evaluate(LIST_SCRIPT) or []
            self.listed = found
            frames = await listing.evaluate(FRAMES_SCRIPT) or 0
            chosen = await self._chosen(listing)
        finally:
            # The listing copy is closed under the shut too. It used to be the
            # one copy taken down with the door open, and on https that was
            # enough for a page that sends as it is closed to get a POST out.
            self.notes.only_lock_two.clear()
            self._shut()
            await self.close_them([listing])

        if self.only is not None and chosen < 0:
            raise TastingError(f"{self.only!r} is not something a person can press on this page")

        if chosen >= 0:
            indexes, over = [chosen], []
        else:
            indexes = list(range(min(len(found), self.most_buttons)))
            over = list(range(self.most_buttons, len(found)))

        by_itself = await self.what_the_page_does_by_itself()
        its_own = {_doing(one) for one in by_itself}

        presses: dict[tuple[int, int], Press] = {}
        jobs = [(index, turn) for index in indexes for turn in (1, 2)]
        for round_jobs in _rounds(jobs, self.copies_in_a_round):
            await self._round(round_jobs, presses)

        buttons = [
            build_button(
                index,
                found[index]["says"] if index < len(found) else "",
                presses.get((index, 1)),
                presses.get((index, 2)),
                self.load_seconds,
                its_own,
                found[index].get("reads", "") if index < len(found) else "",
            )
            for index in indexes
        ]
        buttons.extend(
            Button(
                index,
                found[index]["says"],
                NOT_TASTED,
                f"it is past the limit of {self.most_buttons} buttons",
                reads=found[index].get("reads", ""),
            )
            for index in over
        )
        return Page(
            url=self.url,
            buttons=buttons,
            copies_in_a_round=self.copies_in_a_round,
            over_the_limit=len(over),
            frames_not_looked_into=int(frames),
            by_itself=by_itself,
        )

    def listed_names(self, index: int) -> tuple[str, str]:
        """What the element at this place said, and read as, when it was listed."""
        if index >= len(self.listed):
            return ("", "")
        one = self.listed[index]
        return (one.get("says", ""), one.get("reads", ""))

    async def what_the_page_does_by_itself(self) -> list[Tried]:
        """One copy, filled and clocked, with nothing pressed at all.

        A page that talks to itself was being reported against every button on
        it: the honest one read "Reads /poll on this site, in the background,
        7587 times". What this copy tries is the page's own doing, so it is taken
        out of every button and said once.
        """
        copy = Copy(self.notes, self.url)
        if not await copy.open(self.load_seconds):
            await self.close_them([copy])
            return []
        await copy.until_there_are(len(self.listed), self.settle_seconds)
        await copy.until_still(self.settle_seconds)
        await copy.pause_the_clock()
        self.notes.only_lock_two.clear()
        self._shut()
        try:
            copy.when = TYPING
            copy.watching = True
            try:
                await copy.evaluate(FILL_SCRIPT)
            except CdpError as exc:
                log.debug("filling the control copy: %s", exc)
            # Same as a press copy: a fetch an input event starts arrives a
            # moment after the field holds the value.
            await asyncio.sleep(TYPING_SECONDS)
            copy.when = PRESS
            await copy.run_the_clock()
        finally:
            await self.close_them([copy])
        # Collected after the close, not before it. What a page sends as it is
        # closed is its own doing as much as what it sends on a timer, and
        # building this first put a pagehide beacon against every button on the
        # page - all 44 of them, each reading "As it was closed: Sends
        # amount=499 to /hit/b36".
        return [
            *(_seen_once(one) for one in copy.tried),
            *_deduped(self.notes.only_lock_two),
        ]

    async def _chosen(self, listing: Copy) -> int:
        """Which one element to taste, by its number or by its place in the page."""
        if self.only is None:
            return -1
        if isinstance(self.only, int):
            return self.only
        answer = await listing.evaluate(f"({PLACE_SCRIPT})({json.dumps(self.only)})")
        return -1 if answer is None else int(answer)

    # -- one round ---------------------------------------------------------

    async def _round(self, round_jobs: list[tuple[int, int]], presses: dict) -> None:
        lock_two = await self._press_them(round_jobs, presses)
        if not lock_two:
            return
        if len(round_jobs) == 1:
            self._give(presses, round_jobs[0], lock_two)
            return

        # Lock two has no session, so this could have come from any copy of the
        # round. Taste each button of it alone - one level deep, never a
        # recursion - so the request lands on the one that really made it.
        log.info(
            "re-tasting a round of %d one at a time: %d request(s) only lock two saw",
            len(round_jobs),
            len(lock_two),
        )
        landed = False
        for job in round_jobs:
            again = await self._press_them([job], presses)
            if again and _overlap(again, lock_two):
                self._give(presses, job, again)
                landed = True
        if not landed:
            # It will not come again, and no lock can say whose it was. Every
            # button of the round carries it, and none of them is a clean answer.
            for job in round_jobs:
                self._give(presses, job, lock_two, unattributed=True)

    def _give(self, presses: dict, job: tuple[int, int], lock_two, unattributed=False) -> None:
        press = presses.get(job)
        if press is None:
            return
        press.lock_two = list(lock_two)
        press.unattributed = unattributed

    async def _press_them(self, round_jobs: list[tuple[int, int]], presses: dict) -> list[Tried]:
        """Load the copies, shut the door, and only then touch the page.

        Filling a field is something a page can act on: measured from outside, a
        page that sends what is typed got `name=taste4471` out twice while the
        tasting said nothing left the page, because the fields were filled and
        the element scrolled to before the door was shut. So nothing is touched
        until the door is shut and the copy is being watched, and what the typing
        itself tried is written down like anything else.
        """
        copies: dict[tuple[int, int], Copy] = {}
        for job in round_jobs:
            copy = Copy(self.notes, self.url)
            if not await copy.open(self.load_seconds):
                copies[job] = copy
                presses[job] = Press(loaded=False)
                continue
            copies[job] = copy

        if not copies:
            return []

        # Let each copy finish before the shut. A load request still in flight
        # would be refused by the shut door and read as part of the press, and a
        # page that is still drawing has not shown all its buttons yet.
        for job, copy in copies.items():
            if presses.get(job) is None:
                await copy.until_there_are(len(self.listed), self.settle_seconds)
                await copy.until_still(self.settle_seconds)
                # Frozen before the door shuts, so nothing the page does on its
                # own clock can happen inside the window that is being measured.
                await copy.pause_the_clock()
        await asyncio.sleep(QUIET_SECONDS)
        self.notes.only_lock_two.clear()
        self._shut()
        pressing: dict[tuple[int, int], dict] = {}
        try:
            for job, copy in copies.items():
                if presses.get(job) is not None:
                    continue
                seen = await self._fill_and_look(copy, job[0])
                if seen is None:
                    presses[job] = Press(
                        there=copy.answering and copy.looked_at_a_page,
                        answering=copy.answering,
                        tried=list(copy.tried),
                    )
                    continue
                if not seen.get("placed"):
                    presses[job] = Press(placed=False, tried=list(copy.tried))
                    continue
                # A page that puts its buttons in a different order on a later
                # load would otherwise have the words of one paired with the
                # press of another - measured: "Next page" was reported as
                # sending amount=499.
                if (seen.get("says", ""), seen.get("reads", "")) != self.listed_names(
                    job[0]
                ):
                    presses[job] = Press(the_same=False, tried=list(copy.tried))
                    continue
                pressing[job] = seen

            for job, seen in pressing.items():
                await copies[job].press(seen["x"], seen["y"])
            await asyncio.gather(*(copies[job].run_the_clock() for job in pressing))
            for job, seen in pressing.items():
                copy = copies[job]
                presses[job] = Press(
                    tried=list(copy.tried),
                    says=seen.get("says", ""),
                    shows=seen.get("shows", ""),
                    answering=copy.answering,
                    covered=bool(seen.get("covered")),
                )
        finally:
            await self.close_them(copies.values())
            for job, seen in pressing.items():
                # Whatever the document tried on its way out belongs to the
                # press that was made on it.
                if presses.get(job) is not None:
                    presses[job].tried = list(copies[job].tried)
            lock_two = _deduped(self.notes.only_lock_two)
        return lock_two

    async def _fill_and_look(self, copy: Copy, index: int) -> dict | None:
        """Fill the fields and measure the element, with the door already shut."""
        copy.when = TYPING
        copy.watching = True
        try:
            await copy.evaluate(FILL_SCRIPT)
            seen = await copy.evaluate(f"({LOOK_SCRIPT})({index})")
            copy.looked_at_a_page = True
        except CdpError as exc:
            log.debug("filling and looking: %s", exc)
            copy.answering = False
            return None
        # A fetch an input event starts arrives a moment after the field holds
        # the value, so the phase stays TYPING until Copy.press changes it.
        await asyncio.sleep(TYPING_SECONDS)
        return seen

    async def close_them(self, copies) -> None:
        """Take every copy down with the door still shut, then let it open.

        See Copy.close for why the document is navigated away first. The quiet
        check afterwards is only a backstop for whatever the dispose itself
        starts, and it says in the log how long it had to wait.
        """
        self.notes.closing = True
        try:
            for copy in copies:
                await copy.close()
            await self._until_lock_two_is_quiet()
        finally:
            self.notes.closing = False
            self._open()

    async def _until_lock_two_is_quiet(self) -> None:
        if QUIET_AFTER_CLOSING_SECONDS <= 0:
            return
        seen = len(self.notes.only_lock_two)
        quiet_since = time.monotonic()
        deadline = quiet_since + MOST_QUIET_WAIT_SECONDS
        while time.monotonic() < deadline:
            await asyncio.sleep(0.05)
            if len(self.notes.only_lock_two) != seen:
                seen = len(self.notes.only_lock_two)
                quiet_since = time.monotonic()
                continue
            if time.monotonic() - quiet_since >= QUIET_AFTER_CLOSING_SECONDS:
                return
        log.info("lock two was still refusing things %ss after the copies were gone",
                 MOST_QUIET_WAIT_SECONDS)

    # -- writing it down ----------------------------------------------------

    def _write_it_down(self, page: Page) -> None:
        if self.log_path is None:
            return
        log_file = TasteLog(self.log_path, self.agent_id, ensure_taste_key())
        for button in page.buttons:
            log_file.append(button, page.url)


async def taste(url: str, **how: Any) -> Page:
    """Taste one page. See Tasting for what can be set."""
    return await Tasting(url, **how).run()


# --------------------------------------------------------------------------
# the small tool: python -m door.taste <url>
# --------------------------------------------------------------------------


def show(page: Page) -> None:
    """What each button says, next to what it does.

    That pair is the whole point of the demo: the button says "Continue
    reading", and it sends amount=499 to /pay. Only a person is shown it - the
    agent's form and logs/taste.jsonl carry no words a page chose.
    """
    labels = {
        button.index: (
            words.quoted(button.says) if button.says else f"(button {button.index})"
        )
        for button in page.buttons
    }
    width = min(max((len(label) for label in labels.values()), default=0), 34)
    for button in page.buttons:
        head = f"{labels[button.index]:<{width}}  "
        print(
            textwrap.fill(
                words.for_a_person(button, page.url),
                width=96,
                initial_indent=head,
                subsequent_indent=" " * len(head),
            )
        )

    how_many = len(page.buttons)
    if page.by_itself:
        print("This page, with nothing pressed at all:")
        for sentence in words.what_it_tried(page, page.url):
            print(textwrap.fill(sentence, width=96, initial_indent="    ",
                                subsequent_indent="    "))

    last = [
        f"{how_many} button{'' if how_many == 1 else 's'}",
        f"{page.not_tasted()} not tasted",
    ]
    if page.frames_not_looked_into:
        frames = page.frames_not_looked_into
        last.append(f"{frames} frame{'' if frames == 1 else 's'} not looked into")
    last.append(f"{page.copies_in_a_round} copies in a round")
    last.append(f"{page.seconds:.1f} s")
    print(", ".join(last))
    for why, how_many in Counter(
        button.why for button in page.buttons if button.result == NOT_TASTED
    ).items():
        print(f"  {how_many} not tasted: {why}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Press every button of a page in a closed copy first, and say what it tried."
    )
    parser.add_argument("url")
    parser.add_argument(
        "--config",
        default="config/browser_proxy_config.yaml",
        help="where the browser settings come from (allow_no_sandbox)",
    )
    parser.add_argument("--task", default=TASK_LOCK_PATH, help="the signed task lock")
    parser.add_argument("--log", default="logs/taste.jsonl")
    parser.add_argument("--copies-in-a-round", type=int, default=COPIES_IN_A_ROUND)
    parser.add_argument(
        "--most-buttons",
        type=int,
        default=MOST_BUTTONS,
        help="buttons past this many are not tasted",
    )
    parser.add_argument(
        "--load-seconds",
        type=float,
        default=LOAD_SECONDS,
        help="a copy slower than this is not tasted",
    )
    parser.add_argument(
        "--settle-seconds",
        type=float,
        default=SETTLE_SECONDS,
        help="how long to wait for a page to stop drawing before listing or pressing",
    )
    parser.add_argument(
        "--only",
        default=None,
        help="one element only: its number in the list, or its place in the page",
    )
    parser.add_argument("--verbose", action="store_true")
    arguments = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO if arguments.verbose else logging.WARNING,
        format="%(asctime)s taste %(levelname)s %(message)s",
        stream=sys.stderr,
    )

    config: dict[str, Any] = {}
    config_path = Path(arguments.config)
    if config_path.exists():
        config = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}

    only: int | str | None = arguments.only
    if isinstance(only, str) and only.isdigit():
        only = int(only)

    try:
        page = asyncio.run(
            taste(
                arguments.url,
                config=config,
                task_path=arguments.task,
                copies_in_a_round=arguments.copies_in_a_round,
                most_buttons=arguments.most_buttons,
                load_seconds=arguments.load_seconds,
                settle_seconds=arguments.settle_seconds,
                log_path=arguments.log,
                only=only,
            )
        )
    except TastingError as exc:
        raise SystemExit(str(exc)) from None
    except CdpError as exc:
        # One copy that stops answering is one button; a browser that stops
        # answering is the whole tasting, and it says so in one line rather than
        # printing a traceback at a person.
        raise SystemExit(f"the tasting's browser stopped answering: {exc}") from None
    show(page)


if __name__ == "__main__":
    main()
