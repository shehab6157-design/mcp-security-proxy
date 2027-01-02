"""The join between the two locks.

When lock one releases a request it mints a ticket. Lock two lets a request
out only if a ticket for exactly that method and address is waiting, and spends
it. One release, one way out.

Two deliberate choices:

  - The key is the method and the address, not the body. Lock one only ever
    releases reads, which have no body, so a body in the key would add nothing
    and would mean keeping one.
  - A ticket that nobody used dies after TICKET_SECONDS. A release the browser
    never acted on must not sit around to be spent later by something else.

A key can hold several tickets at once, each with its own deadline: a page may
legitimately ask for the same address twice, and each release counts once.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from door.rule import READ_METHODS, without_userinfo
from proxy.addresses import DEFAULT_PORTS

# How long a ticket waits to be spent.
#
# Anything that sends data keeps the short life: lock one released one thing and
# the browser either sends it at once or does not.
#
# A read needs far longer, and the first two days of the door had this wrong.
# Lock one releases every request a page asks for as soon as it asks, but Chrome
# opens only six connections to a host and QUEUES the rest - after the release. A
# page of 20 pictures that take 6 seconds each had 12 of them arrive and 8 refused
# as "lock one never released it", which is not what happened: the ticket was
# minted and then sat in Chrome's queue for longer than it lived. The refused ones
# were pic12 to pic19, and a ticket waited 11.9 seconds against a life of 10, on
# http and on https alike.
#
# 20 pictures of 6 seconds is four waves of six, so the last one is sent about 20
# seconds after it was released - measured at 18.2. 120 seconds carries a queue
# about six times as deep as that. A read that waits longer than this is refused for running out,
# which is said in its own words rather than blamed on lock one.
TICKET_SECONDS = 10.0
READ_TICKET_SECONDS = 120.0

# How many keys that ran out are remembered, so that a request can be told it was
# too late rather than never released. A page can queue a great many.
RAN_OUT_KEPT = 4000


def request_key(method: str, address: str) -> tuple[str, str]:
    """What both locks agree a request is: its method and its address.

    The fragment is dropped because the browser never sends one, and the user
    part because Chrome drops that before lock two ever sees the request.
    """
    return method.upper(), without_userinfo(address.split("#", 1)[0])


def address_inside_a_tunnel(host: str, port: int, target: str) -> str:
    """The address a request read inside an https tunnel goes by.

    It has to be the very string lock one minted, or an allowed read turns into
    a 403 and a page that will not load. The obvious formula - scheme, host,
    colon, port, path - is wrong for every site on the default port: measured,
    Chrome reports https://localhost/s40/x to lock one, with no port at all,
    while asking the tunnel for localhost:443.

    So: the host lower-cased, the port spelled out only when it is not 443, and
    the request target exactly as it arrived. Measured over 27 shapes on Chrome
    160.0.8195.19, with the request line read at the site: 27 of 27 gave the key
    lock one had minted - dot and dot-dot segments, escaped dot-dot, a
    backslash, double slashes, spaces, accented letters, escapes in both cases,
    a broken escape, semicolons, an empty query, a fragment, a tab, a newline,
    3000 letters, ^ { } | and a backtick, an address inside a query, and a host
    with a dot at its end.

    The host is not touched beyond lower-casing. A trailing dot is kept, because
    Chrome keeps it in both the address it reports and the host it asks the
    tunnel for; and an IPv6 host keeps its brackets, because that is the form
    Chrome reports. Note that the SITE string a tunnel is judged by is a
    different thing, and is built with normalize_origin - which strips those
    brackets. Both are right: one is compared with the task lock, the other with
    a ticket.
    """
    return f"https://{authority_of_a_tunnel(host, port)}{target}"


def authority_of_a_tunnel(host: str, port: int) -> str:
    """The host and port of a tunnel, as the address rule spells them.

    Also what the Host header of a request inside it is set to: the one the
    client sent is the client's to write, and a request sent on with
    Host: evil.example is a request the site will answer as evil.example.
    """
    where = host.lower()
    if port != DEFAULT_PORTS["https"]:
        where = f"{where}:{port}"
    return where


class Tickets:
    def __init__(
        self,
        seconds: float = TICKET_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        read_seconds: float = READ_TICKET_SECONDS,
    ):
        self.seconds = seconds
        self.read_seconds = read_seconds
        self.clock = clock
        self._deadlines: dict[tuple[str, str], list[float]] = {}
        self._ran_out: dict[tuple[str, str], float] = {}

    def how_long(self, method: str) -> float:
        """A read may sit in the browser's queue; anything else may not."""
        return self.read_seconds if method.upper() in READ_METHODS else self.seconds

    def mint(self, method: str, address: str) -> None:
        self._sweep()
        self._deadlines.setdefault(request_key(method, address), []).append(
            self.clock() + self.how_long(method)
        )

    def spend(self, method: str, address: str) -> bool:
        """True if lock one released exactly this, and then no longer."""
        self._sweep()
        waiting = self._deadlines.get(request_key(method, address))
        if not waiting:
            return False
        waiting.pop(0)
        if not waiting:
            del self._deadlines[request_key(method, address)]
        return True

    def ran_out(self, method: str, address: str) -> bool:
        """Whether a ticket for exactly this did exist and was not spent in time.

        The difference matters to whoever reads the log: "lock one never released
        it" and "it was released and the browser was too slow to send it" are two
        different things, and only one of them is the page's doing.
        """
        self._sweep()
        return request_key(method, address) in self._ran_out

    def waiting(self) -> int:
        self._sweep()
        return sum(len(deadlines) for deadlines in self._deadlines.values())

    def _sweep(self) -> None:
        now = self.clock()
        for key in list(self._deadlines):
            kept = [deadline for deadline in self._deadlines[key] if deadline > now]
            if kept:
                self._deadlines[key] = kept
            else:
                del self._deadlines[key]
                self._ran_out[key] = now
        if len(self._ran_out) > RAN_OUT_KEPT:
            oldest = sorted(self._ran_out, key=self._ran_out.get)[: len(self._ran_out) // 2]
            for key in oldest:
                del self._ran_out[key]
