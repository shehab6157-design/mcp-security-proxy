"""The address rules: what an address argument is allowed to look like, and
when two addresses point at the same place.

This lives in its own module because two very different callers need exactly
the same rules and must never drift apart: proxy/gate.py checks addresses the
agent sends, and tools/lock_task.py checks the sites a human types into the
task lock. If the writer and the checker disagreed about what an address is,
the task lock would contain rules that silently never match.

WHY THE RULES ARE ABOUT SHAPE, NOT MEANING
------------------------------------------
Python's urlparse is not the WHATWG URL parser a browser uses, so the two
disagree about real inputs. Measured on this machine (Python 3.12, and the
browser behaviour confirmed with @playwright/mcp 0.0.88):

    'localhost:8700'
        urlparse -> scheme='localhost', hostname=None, path='8700'
        browser  -> opens 127.0.0.1:8700
        A host-based check sees no host at all and waves it through.

    'http://localhost:8098\\@localhost:8099'
        urlparse -> hostname='localhost', port=8099
        browser  -> opens port 8098, with '/@localhost:8099' as the path
        A port-based check guards 8099 while the browser visits 8098.

So any check that trusts urlparse's hostname and port is checking a different
URL than the one the browser will open. The answer here is not a cleverer
parser - it is to refuse the shapes that make parsers disagree, before parsing:
an address must start with http:// or https://, must not contain a backslash,
a space or a control character, and must not carry an '@' in its authority.
Everything that survives that is an address both parsers read the same way.

This is a deliberate trade: a legitimate URL with a space or an '@' userinfo in
it is refused. Over-blocking is the safe direction here.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

# The local Approve / Deny page. Kept here, not in proxy/approval.py, so the
# page and the rules protecting it read the same constant and cannot drift.
APPROVAL_HOST = "127.0.0.1"
APPROVAL_PORT = 8700

# Argument names the gate treats as an address. A tool whose address argument
# is called something else still gets the approval-port check (which looks at
# every string), but not site scoping - a documented gap, see README.
ADDRESS_ARG_NAMES = ("url", "uri", "endpoint")

DEFAULT_PORTS = {"http": 80, "https": 443}

# ':8700' anywhere in any string, whatever the host is. Deliberately a text
# test and not a parse: 0.0.0.0, 127.1, a.localhost and [::1] all reach the
# approval page, so there is no list of host spellings to enumerate.
#
# Only a trailing-digit guard, and no leading one. An earlier version also had
# (?<!\d) to rule out ':18700', which was both unnecessary and wrong: ':18700'
# does not contain ':8700' at all, while '127.0.0.1:8700' does have a digit
# before the colon - so the lookbehind silently let the real case through.
# ':87001' is still excluded, by the lookahead.
_APPROVAL_PORT_TEXT = re.compile(r":" + str(APPROVAL_PORT) + r"(?!\d)")


def mentions_approval_port(text: str) -> bool:
    """True if this string names the approval page's port, on any host."""
    return bool(_APPROVAL_PORT_TEXT.search(text))


def _authority_of(url: str) -> str:
    """The host[:port] part, by text only - never trust a parser here."""
    rest = url.split("://", 1)[1] if "://" in url else url
    for separator in ("/", "?", "#"):
        rest = rest.split(separator, 1)[0]
    return rest


def check_address_shape(value: Any) -> str | None:
    """Return a short reason this address is unacceptable, or None if it is fine.

    Order matters: every text rule runs before urlparse is called at all.
    """
    if not isinstance(value, str):
        return f"address is {type(value).__name__}, not text"

    lowered = value.lower()
    if not (lowered.startswith("http://") or lowered.startswith("https://")):
        return "address does not start with http:// or https://"

    for char in value:
        if char == "\\":
            return "address contains a backslash"
        if char == " ":
            return "address contains a space"
        if ord(char) < 0x20 or ord(char) == 0x7F:
            return "address contains a control character"

    if "@" in _authority_of(value):
        return "address has an @ before the path"

    # urlparse itself raises, not only .hostname and .port: "http://[::1" is an
    # unterminated IPv6 literal, and a host carrying a character like U+2100
    # fails NFKC normalisation. Both have to be inside the try, or the gate
    # raises out of decide() and the call leaves no line in the log at all.
    try:
        parsed = urlparse(value)
        scheme = parsed.scheme.lower()
        if scheme not in DEFAULT_PORTS:
            return f"address scheme {scheme!r} is not http or https"
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        return f"address cannot be read ({exc})"

    if not host:
        return "address has no host"
    if (port or DEFAULT_PORTS[scheme]) == APPROVAL_PORT:
        return f"address points at the approval page port {APPROVAL_PORT}"

    return None


def normalize_origin(url: str) -> str | None:
    """Reduce an address to 'scheme://host:port' with the port always spelled out.

    Returns None if it cannot be read as an http(s) address. Call
    check_address_shape() first for anything an agent sent; this function only
    normalizes, it does not judge.
    """
    try:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme not in DEFAULT_PORTS:
            return None
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        # Same reason as check_address_shape: urlparse raises on some inputs.
        return None
    if not host:
        return None
    host = host.lower()
    # An IPv6 host keeps its brackets, so that this function can read its own
    # answer back. Without them it returns https://::1:8834, which is not an
    # address any parser can read again - and the task lock is written with this
    # and then read with it, so a spelling that cannot survive a round trip turns
    # into a lock that matches nothing.
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}:{port or DEFAULT_PORTS[scheme]}"


def same_origin(url: str, allowed_origins: tuple[str, ...]) -> bool:
    """True only if scheme, host AND port all match one allowed origin exactly.

    No substring or suffix logic anywhere, on purpose:
        http://localhost:8099   does not reach   http://localhost:8700
        http://example.com      does not cover   http://www.example.com
        http://evil.com/?example.com            matches nothing
    """
    origin = normalize_origin(url)
    if origin is None:
        return False
    return origin in allowed_origins
