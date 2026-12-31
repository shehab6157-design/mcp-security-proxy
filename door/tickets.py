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

from door.rule import without_userinfo

TICKET_SECONDS = 10.0


def request_key(method: str, address: str) -> tuple[str, str]:
    """What both locks agree a request is: its method and its address.

    The fragment is dropped because the browser never sends one, and the user
    part because Chrome drops that before lock two ever sees the request.
    """
    return method.upper(), without_userinfo(address.split("#", 1)[0])


class Tickets:
    def __init__(self, seconds: float = TICKET_SECONDS, clock: Callable[[], float] = time.monotonic):
        self.seconds = seconds
        self.clock = clock
        self._deadlines: dict[tuple[str, str], list[float]] = {}

    def mint(self, method: str, address: str) -> None:
        self._sweep()
        self._deadlines.setdefault(request_key(method, address), []).append(
            self.clock() + self.seconds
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
