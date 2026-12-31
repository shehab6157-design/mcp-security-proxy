"""The rule for one request, and the two cuts an address gets before it is logged.

The cuts are the user part and the values after the question mark. They are not
a promise that what is left is safe: a secret in the path is kept, because a log
that cannot tell /pay from /save is most of the way to useless.

Everything the door decides is in decide(). It is a pure function over a
method, an address and the signed task lock, so it can be tested without a
browser, a socket or a clock. Both locks call this same function, which is the
point: two locks that disagreed about what is allowed would be one lock and
one hole.

The lock is passed in rather than read here, because it has to be re-read for
every single request - a lock that expires mid-page must start holding
everything immediately, and a cached lock would not.
"""

from __future__ import annotations

from dataclasses import dataclass

from proxy.addresses import APPROVAL_PORT, mentions_approval_port, normalize_origin
from proxy.task_lock import TaskLock

# Methods that only ask for something. Everything else sends data, and is held
# even after a person pressed Approve: the tasting that would let us tell a
# harmless POST from a payment does not exist yet.
READ_METHODS = ("GET", "HEAD", "OPTIONS")

# Schemes that never leave this computer. Holding them would break snapshots
# and inline images while stopping nothing. Every other scheme, file: included,
# is held: a page has no business reading the disk through the browser.
PASSING_SCHEMES = ("about", "data", "blob", "chrome")


@dataclass(frozen=True)
class Verdict:
    allow: bool
    reason: str


def scheme_of(url: str) -> str:
    """The scheme by text only - never trust a parser with an unknown address."""
    return url.split(":", 1)[0].lower() if ":" in url else ""


def decide(
    method: str,
    url: str,
    lock: TaskLock | None,
    lock_error: str | None = None,
) -> Verdict:
    """May this one request leave the browser?

    A site counts only if it is http or https and its scheme, host and port all
    match one site in the task lock exactly.
    """
    if lock_error is not None or lock is None:
        return Verdict(False, f"task lock: {lock_error or 'no task lock'}")

    scheme = scheme_of(url)
    if scheme not in ("http", "https"):
        if scheme in PASSING_SCHEMES:
            return Verdict(True, "not a web request")
        return Verdict(False, f"scheme {scheme or 'none'} is not allowed")

    # Before anything else about the site: the approval page is never reachable
    # from a page the agent opened, whatever host spelling it uses.
    if mentions_approval_port(url):
        return Verdict(False, f"the approval page port {APPROVAL_PORT}")

    origin = normalize_origin(url)
    if origin is None:
        return Verdict(False, "address cannot be read")
    if origin.rsplit(":", 1)[1] == str(APPROVAL_PORT):
        return Verdict(False, f"the approval page port {APPROVAL_PORT}")
    if origin not in lock.sites:
        return Verdict(False, "other site")

    if method.upper() not in READ_METHODS:
        return Verdict(False, "sends data")

    return Verdict(True, "a read of a site of the task")


def without_userinfo(url: str) -> str:
    """Cut everything between // and @ out of an address.

    A password can be in the address itself: http://user:SECRET@host/x. The
    authority ends at the first /, ? or #, so only an @ before that counts -
    http://host/a@b has no user part at all.

    Both the log and the ticket key use this, and the ticket key has to: Chrome
    strips the user part before it sends a request to lock two, so a ticket
    minted for the address with it in would never be found, and an allowed read
    would be refused by lock two and land the agent on an error page.
    """
    head, separator, rest = url.partition("://")
    if not separator:
        return url
    authority = rest
    for stop in ("/", "?", "#"):
        authority = authority.split(stop, 1)[0]
    if "@" not in authority:
        return url
    kept = rest[len(authority) :]
    return f"{head}://{authority.rsplit('@', 1)[1]}{kept}"


def _redacted_query(query: str) -> str:
    """Keep the names after the question mark, never a value.

    A part with no '=' at all can be a secret too - a bare token pasted into
    the query - so only its length is written down.
    """
    parts = []
    for part in query.split("&"):
        if not part:
            continue
        if "=" in part:
            parts.append(part.split("=", 1)[0] + "=")
        else:
            parts.append(f"<{len(part)}>")
    return "&".join(parts)


def redacted_address(url: str) -> str:
    """The address as it may be written into a log: names kept, values gone."""
    address, question, query = without_userinfo(url).partition("?")
    address = address.split("#", 1)[0]
    if not question:
        return address
    return f"{address}?{_redacted_query(query)}"
