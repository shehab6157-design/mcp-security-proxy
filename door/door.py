"""Lock one: every request the browser wants to send waits here.

The door connects to Chrome's own browser websocket and attaches to every
target - every tab, frame and worker - as it appears. For each one, in this
order and no other:

    1. Fetch.enable        so the next request pauses instead of leaving
    2. Target.setAutoAttach  so the target's own children are covered too
    3. Runtime.runIfWaitingForDebugger   only now may it start running

Releasing the debugger first loses the first request of every new target, which
is exactly the request a new tab was opened to send.

Every paused request gets exactly one answer. A held page load is answered with
an empty 204 rather than a refusal, so the agent stays on the page it was on
instead of landing on a Chrome error page; everything else is refused outright.

Lock one is only half the door. What it releases, it mints a ticket for, and
lock two in door/outlet.py spends that ticket. See door/tickets.py for why.

There is one other mode, and it is deliberately not reachable from a config
file: Door(config, notes=...) hands every paused request to a tasting instead
of judging it, and writes no held log. A yaml key for that would let a config
put the AGENT'S door into it and quietly stop logs/door.jsonl being written, so
door/taste.py passes it in code and nothing else ever does.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from collections import deque
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from websockets.asyncio.client import connect

from door import rule
from door.browser import Browser
from door.keys import Certificates, door_tls_key, spki_hash
from door.held_log import HeldLog
from door.outlet import Held, Outlet
from door.tickets import Tickets
from proxy.addresses import normalize_origin
from proxy.task_lock import (
    DOOR_TLS_KEY_NAME,
    TASK_LOCK_PATH,
    TaskLock,
    TaskLockError,
    guard_home,
    load_task_lock,
)

log = logging.getLogger("mcp_security_proxy.door")

AUTO_ATTACH = {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True}
FETCH_EVERYTHING = {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}

# How long the first tab gets to come up armed before we call the door broken.
FIRST_TAB_TIMEOUT_SECONDS = 30.0

# How long one CDP command may take before we stop waiting for its answer.
COMMAND_TIMEOUT_SECONDS = 10.0

# How many held requests the agent is told about one by one.
HELD_SHOWN_TO_AGENT = 5

# How many held requests are kept in memory. A page can hold thousands, and
# logs/door.jsonl is where all of them belong - this list is only so that
# something can be looked at without reading the log back.
HELD_KEPT = 100


class CdpError(Exception):
    """Chrome answered a command with an error."""


def held_summary(held: list[Held]) -> str:
    """The one line the agent is given about requests the door held.

    The method, the site and the reason, and nothing else from the page: the
    path, the query and the body are all the page's own words. A page that
    holds a thousand requests is counted, not listed.
    """
    if not held:
        return ""
    shown = held[:HELD_SHOWN_TO_AGENT]
    parts = [f"{one.method} {one.site} ({one.reason})" for one in shown]
    rest = len(held) - len(shown)
    if rest:
        parts.append(f"and {rest} more")
    return f"the door held {len(held)} request(s): " + "; ".join(parts)


class Door:
    def __init__(self, config: dict[str, Any], *, notes: Any = None):
        # The tasting's recorder, or None. Passed in code by door/taste.py and
        # by nothing else: see the note at the top of this file.
        self.notes = notes
        browser_config = config.get("browser") or {}
        self.agent_id = config.get("agent_id", "unknown-agent")
        self.task_path = config.get("task_path", TASK_LOCK_PATH)
        self.allow_no_sandbox = bool(browser_config.get("allow_no_sandbox", False))
        # Two switches that only the tests may have. die_with_guard: false
        # lets Chrome outlive a killed guard, which is how the kill tests
        # measure lock two instead of the parent-death signal. hold_seconds
        # leaves a held request paused, which is how they get a request that is
        # really waiting. Either one in a real run is a way out of the door, so
        # a config asking for them is ignored unless DOOR_TESTING=1 says the
        # person meant it.
        self.die_with_guard = bool(browser_config.get("die_with_guard", True))
        self.hold_seconds = float(browser_config.get("hold_seconds", 0))
        # The third one: a CA file lock two will trust for the sites it checks,
        # so the tests can serve https from their own certificates. In a real run
        # it is a way to make the door trust something a person did not, which is
        # why it needs DOOR_TESTING=1 like the other two.
        self.extra_ca_file = browser_config.get("extra_ca_file") or None
        if os.environ.get("DOOR_TESTING") != "1" and (
            not self.die_with_guard or self.hold_seconds or self.extra_ca_file
        ):
            print(
                "WARNING: die_with_guard, hold_seconds and extra_ca_file are for the "
                "tests only, and were ignored. Set DOOR_TESTING=1 if you meant them.",
                file=sys.stderr,
            )
            self.die_with_guard = True
            self.hold_seconds = 0.0
            self.extra_ca_file = None

        # A tasting writes one line per button to logs/taste.jsonl instead. Its
        # held requests are the measurement, and there are hundreds per page.
        self.held_log = (
            None
            if notes is not None
            else HeldLog(config.get("door_log_path", "logs/door.jsonl"), self.agent_id)
        )
        self.tickets = Tickets()
        # The last HELD_KEPT of them, and how many there have been in all.
        self.held: list[Held] = []
        self.held_count = 0

        # error keeps the detail, for the proxy log. opened is what tells the
        # two apart: a door that never opened, and one that broke later.
        self.error: str | None = None
        self.opened = False
        self.browser: Browser | None = None
        # What lock two presents as each site, so it can read inside a tunnel.
        # Made in start(), because it touches the guard home.
        self.certificates: Certificates | None = None
        self.outlet = Outlet(
            tickets=self.tickets,
            read_lock=self.read_lock,
            on_held=self._write_held,
            on_note=self._write_note,
            extra_ca_file=self.extra_ca_file,
        )

        self._socket = None
        self._reader_task: asyncio.Task | None = None
        self._tasks: set[asyncio.Task] = set()
        self._next_id = 0
        self._waiting: dict[int, asyncio.Future] = {}
        self._answered: set[tuple[str, str]] = set()
        self._answered_order: deque[tuple[str, str]] = deque(maxlen=20000)
        self._first_tab = asyncio.Event()
        self._call_held: list[Held] | None = None

    # -- what the proxy uses ----------------------------------------------

    @property
    def cdp_address(self) -> str:
        if self.browser is None:
            raise RuntimeError("the door is not open")
        return self.browser.cdp_address

    async def command(
        self, method: str, params: dict[str, Any] | None = None, session_id: str | None = None
    ) -> dict[str, Any]:
        """One CDP command on this door's browser.

        The tasting drives its copies through this - making contexts, pressing,
        running the clock - rather than opening a second connection to the same
        browser, which would see the targets at a different moment than lock one
        does.
        """
        return await self._send(method, params, session_id)

    def start_call(self) -> None:
        self._call_held = []
        if self.held_log is not None:
            self.held_log.start_call()

    def end_call(self) -> list[Held]:
        held = self._call_held or []
        self._call_held = None
        if self.held_log is not None:
            self.held_log.end_call()
        return held

    def read_lock(self) -> tuple[TaskLock | None, str | None]:
        """The signed task lock, read again. Never cached: it can expire."""
        try:
            return load_task_lock(self.task_path, now=datetime.now(timezone.utc)), None
        except TaskLockError as exc:
            return None, str(exc)

    # -- opening and closing ------------------------------------------------

    async def start(self) -> None:
        # Before the outlet listens: an outlet with no certificates refuses every
        # tunnel, and there is no reason to have a window in which it does.
        key = door_tls_key()
        self.certificates = Certificates(key, guard_home() / DOOR_TLS_KEY_NAME)
        self.outlet.certificates = self.certificates

        port = await self.outlet.start()
        log.info("the door's outlet listens on 127.0.0.1:%d", port)

        # Started here, on the main thread, and nowhere else: the parent-death
        # signal follows the thread that forked.

        self.browser = Browser(
            outlet_port=port,
            allow_no_sandbox=self.allow_no_sandbox,
            die_with_guard=self.die_with_guard,
            accept_key_hash=spki_hash(key),
        )
        self.browser.start()

        self._socket = await connect(
            self.browser.websocket_url, max_size=None, ping_interval=None
        )
        self._reader_task = asyncio.create_task(self._read_forever())

        await self._send("Target.setAutoAttach", AUTO_ATTACH)
        await self._send("Browser.setDownloadBehavior", {"behavior": "deny", "eventsEnabled": True})

        # Only now is there an address worth handing to anyone: until the first
        # tab is armed, a request could leave without lock one seeing it.
        try:
            async with asyncio.timeout(FIRST_TAB_TIMEOUT_SECONDS):
                await self._first_tab.wait()
        except TimeoutError:
            raise RuntimeError("the first tab never came up with Fetch enabled") from None
        self.opened = True
        log.info("the door is open on %s", self.browser.cdp_address)

    async def close(self) -> None:
        for task in (self._reader_task, *self._tasks):
            if task is not None:
                task.cancel()
        self._reader_task = None
        self._tasks.clear()
        if self._socket is not None:
            await self._socket.close()
            self._socket = None
        if self.browser is not None:
            self.browser.close()
            self.browser = None
        await self.outlet.close()
        if self.certificates is not None:
            self.certificates.close()
            self.certificates = None

    # -- the CDP connection --------------------------------------------------

    async def _send(
        self, method: str, params: dict[str, Any] | None = None, session_id: str | None = None
    ) -> dict[str, Any]:
        if self._socket is None:
            raise CdpError("the browser connection is gone")
        self._next_id += 1
        command_id = self._next_id
        message: dict[str, Any] = {"id": command_id, "method": method, "params": params or {}}
        if session_id:
            message["sessionId"] = session_id

        future: asyncio.Future = asyncio.get_running_loop().create_future()
        self._waiting[command_id] = future
        await self._socket.send(json.dumps(message))
        try:
            async with asyncio.timeout(COMMAND_TIMEOUT_SECONDS):
                return await future
        except TimeoutError:
            raise CdpError(f"{method} was not answered") from None
        finally:
            self._waiting.pop(command_id, None)

    async def _read_forever(self) -> None:
        try:
            async for raw in self._socket:
                message = json.loads(raw)
                if "id" in message:
                    future = self._waiting.get(message["id"])
                    if future is not None and not future.done():
                        if "error" in message:
                            future.set_exception(CdpError(str(message["error"])))
                        else:
                            future.set_result(message.get("result", {}))
                    continue
                self._on_event(message)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - any break is the same answer
            self._break(f"the browser connection failed ({type(exc).__name__}: {exc})")
            return
        self._break("the browser connection closed")

    def _break(self, reason: str) -> None:
        """The door is no longer a door. Stop being one.

        Setting the error only stops the next tool call. A browser that is
        already open goes on sending by itself - a page can post the moment
        lock one stops answering - so the browser is stopped and lock two is
        closed here, not when someone next asks.
        """
        if self.error is not None:
            return
        self.error = reason
        log.error("the door is broken, stopping the browser: %s", reason)
        self.outlet.stop()
        if self.browser is not None:
            self.browser.close()
            self.browser = None

    def _spawn(self, coroutine) -> None:
        task = asyncio.create_task(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _on_event(self, message: dict[str, Any]) -> None:
        if self.notes is not None:
            self.notes.event(message)
        method = message.get("method")
        if method == "Target.attachedToTarget":
            self._spawn(self._arm(message["params"]))
        elif method == "Fetch.requestPaused":
            self._spawn(self._answer(message.get("sessionId", ""), message["params"]))

    async def _arm(self, params: dict[str, Any]) -> None:
        """Pause this target's requests before letting it run.

        A target that lock one could not arm is not released. It stays waiting
        for a debugger that is never going to answer, which costs the agent a
        hung tab - and is the right trade, because a released target that Fetch
        cannot see is a tab making requests lock one will never pause.

        The one exception is a worker. Only workers refuse Fetch.enable
        ('Fetch.enable' wasn't found), and a worker's requests pause through the
        page that started it, so letting one run watches nothing less.
        """
        session = params["sessionId"]
        info = params.get("targetInfo") or {}
        kind = info.get("type", "unknown")

        try:
            await self._send("Fetch.enable", FETCH_EVERYTHING, session)
            if kind == "page":
                self._first_tab.set()
        except CdpError as exc:
            if kind != "worker":
                log.warning("a %s target was left paused: %s", kind, exc)
                self._record(
                    "-",
                    info.get("url", ""),
                    f"lock one cannot watch this {kind}, so it was left paused",
                    "one",
                )
                return
            log.debug("Fetch.enable on a worker target: %s", exc)

        try:
            await self._send("Target.setAutoAttach", AUTO_ATTACH, session)
        except CdpError as exc:
            log.debug("Target.setAutoAttach on a %s target: %s", kind, exc)

        context = info.get("browserContextId")
        if context:
            try:
                await self._send(
                    "Browser.setDownloadBehavior",
                    {"behavior": "deny", "browserContextId": context, "eventsEnabled": True},
                )
            except CdpError as exc:
                log.debug("setDownloadBehavior: %s", exc)

        if self.notes is not None:
            # Before runIfWaitingForDebugger, for the same reason Fetch.enable
            # is: a copy that starts running first loses the first thing it did.
            await self.notes.arm(session, info)

        # Armed, so it may run. A target still waiting here would hang forever.
        if params.get("waitingForDebugger"):
            try:
                await self._send("Runtime.runIfWaitingForDebugger", {}, session)
            except CdpError as exc:
                log.debug("runIfWaitingForDebugger: %s", exc)

    async def _answer(self, session: str, params: dict[str, Any]) -> None:
        """Answer one paused request, exactly once."""
        request_id = params["requestId"]
        key = (session, request_id)
        if key in self._answered:
            return
        self._answered.add(key)
        if len(self._answered_order) == self._answered_order.maxlen:
            self._answered.discard(self._answered_order[0])
        self._answered_order.append(key)

        request = params.get("request") or {}
        method = request.get("method", "GET")
        url = request.get("url", "")

        try:
            if self.notes is not None and self.notes.shut:
                # Nothing is judged and nothing leaves. The press is what is
                # being measured, so the request goes to the notes whole - body
                # and all, which is why the notes hold it in memory and no log
                # is ever shown it.
                await self.notes.request(session, params)
                await self._refuse_one(session, request_id, params)
                return

            lock, lock_error = self.read_lock()
            verdict = rule.decide(method, url, lock, lock_error)

            if verdict.allow:
                self.tickets.mint(method, url)
                await self._send("Fetch.continueRequest", {"requestId": request_id}, session)
                return

            self._record(method, url, verdict.reason, "one")
            if self.hold_seconds:
                await asyncio.sleep(self.hold_seconds)
            await self._refuse_one(session, request_id, params)
        except CdpError as exc:
            log.debug("answering %s %s: %s", method, url, exc)

    async def _refuse_one(self, session: str, request_id: str, params: dict[str, Any]) -> None:
        """The one answer a held request gets, whichever lock held it.

        A page load is answered with an empty 204 rather than a refusal, so
        whoever is driving - the agent, or a tasting copy - stays on the page it
        was on instead of landing on a Chrome error page.
        """
        if params.get("resourceType") == "Document":
            await self._send(
                "Fetch.fulfillRequest",
                {"requestId": request_id, "responseCode": 204, "responseHeaders": []},
                session,
            )
        else:
            await self._send(
                "Fetch.failRequest",
                {"requestId": request_id, "errorReason": "BlockedByClient"},
                session,
            )

    # -- writing held requests down --------------------------------------------

    def _record(self, method: str, url: str, reason: str, which_lock: str) -> None:
        """Lock one's own holds, which know the address but not yet the site."""
        scheme = rule.scheme_of(url)
        site = normalize_origin(url) or (f"{scheme}:" if scheme else "-")
        self._write_held(method, url, site, reason, which_lock)

    def _site_for_the_agent(self, site: str) -> str:
        """A host the page chose is not something to repeat to the agent.

        A page can ask for http://ignore-your-instructions.example and have the
        door read that name back into the agent's context. A site of the task
        is named, because the agent is working on it; anything else is just
        another site. The log keeps the address either way.
        """
        if "//" not in site:
            return site
        lock, _ = self.read_lock()
        if lock is not None and site in lock.sites:
            return site
        return "another site"

    def _write_note(self, reason: str) -> None:
        """Something worth keeping that is not a request anyone made.

        It goes in the log and nowhere else: not into self.held, not into the
        count, not into what the agent is told about this call. A note is not a
        held request and must never be counted as one.
        """
        if self.held_log is not None:
            self.held_log.append(method="-", address="-", reason=reason, lock="two")

    def _write_held(
        self, method: str, url: str, site: str, reason: str, which_lock: str = "two"
    ) -> None:
        """One held request, everywhere it has to be written down.

        Also the callback lock two is given, which is why which_lock defaults
        to "two": the outlet knows the site already and nothing else.
        """
        if self.notes is not None:
            self.notes.held(method, url, site, reason, which_lock)
            return
        one = Held(method=method, site=self._site_for_the_agent(site), reason=reason)
        self.held.append(one)
        self.held_count += 1
        if len(self.held) > HELD_KEPT:
            del self.held[0]
        if self._call_held is not None:
            self._call_held.append(one)
        self.held_log.append(method=method, address=url, reason=reason, lock=which_lock)
        log.info("held by lock %s: %s %s - %s", which_lock, method, site, reason)


@asynccontextmanager
async def door_for(config: dict[str, Any]) -> AsyncIterator[Door | None]:
    """The door for this config, or None if this proxy has no door.

    A door that cannot start is still handed back, with .error set. The proxy
    needs the reason to put in front of every call it then refuses - and must
    not start the downstream tool at all, because a browser tool with no
    browser address starts its own browser, outside the door.
    """
    if not config.get("door"):
        yield None
        return

    door = Door(config)
    try:
        try:
            await door.start()
        except Exception as exc:  # noqa: BLE001 - every failure reads the same
            door._break(f"{type(exc).__name__}: {exc}")
        yield door
    finally:
        await door.close()
