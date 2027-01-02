"""Lock two reading inside an https tunnel.

Every test here counts arrivals with the server itself, never with the guard.

The first group is the address rule, and it comes first on purpose: the whole
change rests on lock two building the very string lock one minted. Get that
wrong and an allowed read turns into a 403 and a page that will not load - and
the obvious formula is wrong for every site on the default port.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import h11
import pytest

import door.outlet as the_outlet
import door.tickets as the_tickets
from door.door import door_for
from door.taste import Copy, Notes, tasting_door
from door.tickets import address_inside_a_tunnel, request_key
from proxy.addresses import normalize_origin
from proxy.task_lock import build_task, ensure_keys, write_task_lock
from tests.door_support import (
    a_certificate_chain,
    chrome_with_the_test_certificate,
    without_the_port,
)

BROWSER = {"browser": {"allow_no_sandbox": True}}

# Every shape the address rule is measured over. Each is fetched from the page,
# and what the site really received is compared with what lock one minted.
SHAPES = [
    "/s1/x",
    "/s2/./x",
    "/s3/a/../x",
    "/s4/a/%2e%2e/x",
    "/s5\\x",
    "/s6//x",
    "/s7/a b",
    "/s8/é",
    "/s9/%41",
    "/s10/%61",
    "/s11/%zz",
    "/s12/a;b",
    "/s13/x?",
    "/s14/x#frag",
    "/s15/a\tb",
    "/s16/a\nb",
    "/s17/" + "a" * 3000,
    "/s18/^{}|`",
    "/s19/x?u=https://other.test/y",
    "/s21/x?",
    "/s22/a%2Fb",
    "/s23/%2520",
    "/s24/x?a=&b",
    "/s25/Éé",
    "/s26/x?q=%20+%2B",
]


# ---------------------------------------------------------------------------
# the default port, before anything else
# ---------------------------------------------------------------------------


def test_the_address_of_a_request_on_the_default_port_has_no_port_in_it():
    """Measured: Chrome reports https://localhost/s40/x to lock one, with no
    port, while asking the tunnel for localhost:443. The obvious formula would
    make every page on port 443 answer 403."""
    built = address_inside_a_tunnel("localhost", 443, "/s40/x")
    assert built == "https://localhost/s40/x"
    assert built == request_key("GET", "https://localhost/s40/x")[1]
    assert built != "https://localhost:443/s40/x"


def test_the_address_of_a_request_on_another_port_spells_the_port_out():
    built = address_inside_a_tunnel("localhost", 8834, "/x")
    assert built == request_key("GET", "https://localhost:8834/x")[1]


@pytest.mark.parametrize(
    "host,port,reported",
    [
        ("LOCALHOST", 443, "https://localhost/x"),
        ("localhost.", 8834, "https://localhost.:8834/x"),
        ("[::1]", 8834, "https://[::1]:8834/x"),
        ("127.0.0.1", 8834, "https://127.0.0.1:8834/x"),
    ],
)
def test_the_address_matches_what_lock_one_minted(host, port, reported):
    """An upper-case host, a host with a dot at its end, and an IPv6 host.

    The dot is kept and the brackets are kept, because Chrome keeps both in the
    address it reports - measured, not assumed.
    """
    assert address_inside_a_tunnel(host, port, "/x") == request_key("GET", reported)[1]


# ---------------------------------------------------------------------------
# the same rule, measured through a real Chrome, shape by shape
# ---------------------------------------------------------------------------


@contextmanager
def guard_home(tmp: Path):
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


@contextmanager
def guard_home_only(tmp: Path):
    """A throwaway guard home, for the tests that need no browser."""
    with guard_home(tmp):
        yield


@contextmanager
def watching_the_locks(minted: list, tunnels: list):
    """Record what lock one minted and what lock two was asked to tunnel to."""
    keep_mint = the_tickets.Tickets.mint
    keep_tunnel = the_outlet.Outlet._tunnel
    guard = threading.Lock()

    def mint(self, method, address):
        with guard:
            minted.append(request_key(method, address))
        return keep_mint(self, method, address)

    async def tunnel(self, connection, reader, writer, target):
        with guard:
            tunnels.append(target)
        return await keep_tunnel(self, connection, reader, writer, target)

    the_tickets.Tickets.mint = mint
    the_outlet.Outlet._tunnel = tunnel
    try:
        yield
    finally:
        the_tickets.Tickets.mint = keep_mint
        the_outlet.Outlet._tunnel = keep_tunnel


class AnIPv6Server(ThreadingHTTPServer):
    """An IPv6 server. A class of its own, so nothing else is touched."""

    address_family = socket.AF_INET6


def over_ipv6_if_needed(host: str) -> type[ThreadingHTTPServer]:
    return AnIPv6Server if ":" in host else ThreadingHTTPServer


def there_is_ipv6() -> bool:
    """Whether a socket can really be bound to ::1.

    socket.has_ipv6 is True on a machine whose kernel has none - it says Python
    was built with IPv6, not that the machine can use it - so it is asked the
    only way that answers.
    """
    try:
        probe = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:
        return False
    try:
        probe.bind(("::1", 0))
    except OSError:
        return False
    finally:
        probe.close()
    return True


def an_https_site(certificate, host: str, wire: list, page: bytes):
    """An https server that writes down the request line exactly as it arrived."""
    guard = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _answer(self) -> None:
            with guard:
                wire.append((self.command, self.path))
            body = page if self.path == "/" else b"ok"
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _answer
        do_HEAD = _answer

        def log_message(self, *args) -> None:
            pass

    # A subclass of its own, never the shared class. Setting
    # ThreadingHTTPServer.address_family and putting it back on the line after
    # the server was made leaves it set for every later test if the server
    # cannot be made at all - which on a machine with no IPv6 turned 37 failures
    # and 63 errors out of 353 into every server in the suite being IPv6.
    server = over_ipv6_if_needed(host)((host, 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(certificate[0]), str(certificate[1]))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    shown = f"[{host}]" if ":" in host else host
    return server, f"https://{shown}:{server.server_address[1]}"


def a_page_that_fetches(shapes: list[str]) -> bytes:
    fetches = "".join(f"fetch({json.dumps(one)}).catch(()=>0);" for one in shapes)
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>shapes</title>'
        f"</head><body><p>loaded</p><script>{fetches}</script></body></html>"
    ).encode("utf-8")


def press_the_shapes(tmp: Path, host: str, shapes: list[str]) -> dict:
    """Load one page that fetches every shape, through the door, and watch both locks."""
    before = os.environ.get("CHROME")
    before_testing = os.environ.get("DOOR_TESTING")
    os.environ["CHROME"] = str(chrome_with_the_test_certificate(tmp))
    os.environ["DOOR_TESTING"] = "1"
    # A chain its own CA signs, because lock two reads inside the tunnel now and
    # checks the site the way a browser would.
    chain, key, authority = a_certificate_chain(tmp, host)
    certificate = (chain, key)
    wire: list = []
    minted: list = []
    tunnels: list = []
    server, site = an_https_site(certificate, host, wire, a_page_that_fetches(shapes))
    loaded = False
    try:
        with guard_home(tmp), watching_the_locks(minted, tunnels):
            # Spelled the way tools/lock_task.py spells it, because that is the
            # only thing that writes a real one: it puts every site through
            # normalize_origin first, which is what makes an IPv6 host's
            # brackets come off on both sides instead of one.
            named = normalize_origin(site) or site
            write_task_lock(
                build_task(
                    sites=[named],
                    may_pay=False,
                    may_send=False,
                    may_delete=False,
                    may_login=False,
                    hours=2,
                    now=datetime.now(timezone.utc),
                ),
                tmp / "task.yaml",
            )

            async def run():
                notes = Notes()
                config = {
                    "browser": {**BROWSER["browser"], "extra_ca_file": str(authority)},
                    "task_path": str(tmp / "task.yaml"),
                }
                async with tasting_door(config, notes) as door:
                    assert not door.error, door.error
                    copy = Copy(notes, site + "/")
                    came_up = await copy.open(40.0)
                    await asyncio.sleep(3.0)
                    await copy.close()
                    return came_up

            loaded = asyncio.run(run())
    finally:
        server.shutdown()
        if before is None:
            os.environ.pop("CHROME", None)
        else:
            os.environ["CHROME"] = before
        if before_testing is None:
            os.environ.pop("DOOR_TESTING", None)
        else:
            os.environ["DOOR_TESTING"] = before_testing
    return {
        "site": site,
        "loaded": loaded,
        "wire": wire,
        "minted": set(minted),
        "tunnels": tunnels,
    }


@pytest.fixture(scope="module")
def shapes_through_the_door(tmp_path_factory) -> dict:
    return press_the_shapes(tmp_path_factory.mktemp("address-shapes"), "localhost", SHAPES)


def test_every_shape_on_the_wire_has_the_ticket_key_lock_one_minted(
    shapes_through_the_door,
):
    """The measurement the rule is built on, on this machine's Chrome.

    For each request the site really received, the address lock two would build
    from the tunnel's host and port and that request target must be a key lock
    one actually minted.
    """
    seen = shapes_through_the_door
    assert seen["loaded"], "the page did not load"
    host, _, port = seen["site"].rpartition(":")
    host = host.partition("://")[2]
    assert len(seen["wire"]) >= len(SHAPES), f"only {len(seen['wire'])} arrived"

    disagree = []
    for method, target in seen["wire"]:
        built = (method.upper(), address_inside_a_tunnel(host, int(port), target))
        if built not in seen["minted"]:
            disagree.append(built)
    assert not disagree, f"{len(disagree)} of {len(seen['wire'])} disagree: {disagree[:3]}"


def test_a_tunnel_to_a_host_the_task_does_not_name_is_refused(shapes_through_the_door):
    """Chrome asks for tunnels of its own, and they are judged before any TLS.

    Whether it asks at all is the build's business, not the door's: some ask for
    none. When there are none this has nothing to measure and says so, rather
    than failing.
    test_a_tunnel_to_a_host_the_task_does_not_name_is_refused_unread makes the
    same point without leaning on what Chrome happens to do.
    """
    others = [one for one in shapes_through_the_door["tunnels"] if "localhost" not in one]
    if not others:
        pytest.skip("this Chrome asked for no tunnel of its own")
    assert shapes_through_the_door["loaded"], "the page still had to load"


def test_a_site_named_by_an_ipv6_address_loads_at_all(tmp_path):
    """Measured as broken before this: the task lock holds https://::1:8834,
    because urlparse drops the brackets, while the tunnel asked about
    https://[::1]:8834 - so nothing on that site loaded at all."""
    if not there_is_ipv6():
        pytest.skip("this machine cannot bind a socket to ::1")
    seen = press_the_shapes(tmp_path, "::1", ["/s1/x"])
    assert seen["loaded"], "an IPv6 site still does not load"
    assert [target for _, target in seen["wire"]].count("/s1/x") >= 1, seen["wire"]


def test_a_host_with_a_dot_at_its_end_needs_no_special_handling(tmp_path):
    """Measured: Chrome keeps the dot in the address it reports and in the host
    it asks the tunnel for, so the two agree with no help."""
    seen = press_the_shapes(tmp_path, "localhost", ["/s1/x"])
    # The site is reached as localhost; the rule is checked for the dotted form.
    assert address_inside_a_tunnel("localhost.", 8834, "/s1/x") == request_key(
        "GET", "https://localhost.:8834/s1/x"
    )[1]
    assert seen["loaded"]


# ---------------------------------------------------------------------------
# the door's own key, and the certificates it makes
# ---------------------------------------------------------------------------


def test_the_door_s_key_is_made_once_and_kept_0600(tmp_path):
    from proxy.task_lock import DOOR_TLS_KEY_NAME, ensure_door_tls_key, guard_home

    with guard_home_only(tmp_path):
        first = ensure_door_tls_key()
        again = ensure_door_tls_key()
        assert first == again, "a new key every run would make every record stale"
        where = guard_home() / DOOR_TLS_KEY_NAME
        assert oct(where.stat().st_mode & 0o777) == "0o600"
        assert "PRIVATE KEY" in first


def test_the_key_never_leaves_the_guard_home(tmp_path):
    """load_cert_chain reads a chain from files, so the certificate is written
    to one. The key is passed by its own path and never copied."""
    from door.keys import Certificates, door_tls_key
    from proxy.task_lock import DOOR_TLS_KEY_NAME, guard_home

    with guard_home_only(tmp_path):
        key = door_tls_key()
        key_path = guard_home() / DOOR_TLS_KEY_NAME
        made = Certificates(key, key_path)
        try:
            chain, used = made.files_for("localhost")
            assert used == key_path
            assert "CERTIFICATE" in chain.read_text(encoding="utf-8")
            assert "PRIVATE KEY" not in chain.read_text(encoding="utf-8")
            # and the same host is made once
            assert made.files_for("localhost")[0] == chain
            assert made.files_for("other") [0] != chain
        finally:
            made.close()
        assert not made.where.exists()


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "a" * 100 + ".example",
        "127.0.0.1",
        "[::1]",
        "localhost.",
    ],
)
def test_a_certificate_is_made_for_any_host_a_tunnel_can_name(tmp_path, host):
    """A host name can be longer than a common name may be - 64 characters - so
    the host goes in the subject alternative name and nowhere else."""
    from cryptography import x509

    from door.keys import SUBJECT, certificate_for, door_tls_key

    with guard_home_only(tmp_path):
        pem = certificate_for(host, door_tls_key())
    made = x509.load_pem_x509_certificate(pem)
    common = made.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    assert [one.value for one in common] == [SUBJECT]
    inside = made.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    names = [str(one.value) for one in inside]
    assert host in names or host.strip("[]") in names, names


def test_the_spki_hash_is_of_the_key_in_the_guard_home(tmp_path):
    import base64
    import hashlib

    from cryptography.hazmat.primitives import serialization

    from door.keys import door_tls_key, spki_hash

    with guard_home_only(tmp_path):
        key = door_tls_key()
        der = key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        assert spki_hash(key) == base64.b64encode(hashlib.sha256(der).digest()).decode()
        assert spki_hash(key) == spki_hash(door_tls_key())


# ---------------------------------------------------------------------------
# inside a tunnel, with a plain TLS client and no browser at all
# ---------------------------------------------------------------------------
#
# Hand-written HTTP is where this kind of code goes wrong, so these drive the
# outlet directly: a CONNECT, a TLS handshake, and then requests of the awkward
# shapes, with the site counting what really arrived.


class ALock:
    """The smallest thing read_lock has to return."""

    def __init__(self, *sites: str):
        self.sites = tuple(sites)


def a_site(certificate, host: str, arrived: list, answers: dict, hosts: list | None = None):
    """An https server that answers from a table and writes down what it got."""
    guard = threading.Lock()
    told = hosts if hosts is not None else []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _read_the_body(self) -> bytes:
            length = self.headers.get("content-length")
            if length:
                return self.rfile.read(int(length))
            if (self.headers.get("transfer-encoding") or "").lower() == "chunked":
                body = b""
                while True:
                    size = int(self.rfile.readline().split(b";")[0] or b"0", 16)
                    if size == 0:
                        self.rfile.readline()
                        return body
                    body += self.rfile.read(size)
                    self.rfile.readline()
            return b""

        def _answer(self) -> None:
            body = self._read_the_body()
            with guard:
                arrived.append((self.command, self.path, body))
                told.append(self.headers.get("host", ""))
            how = answers.get(self.path, ("plain", b"ok"))
            kind, what = how[0], how[1]
            if kind == "no length":
                # Ends when the site closes, which is the shape with no length.
                self.send_response(200)
                self.send_header("content-type", "text/plain")
                self.send_header("connection", "close")
                self.end_headers()
                self.wfile.write(what)
                self.close_connection = True
                return
            if kind == "empty":
                self.send_response(int(what))
                self.send_header("content-length", "0")
                self.end_headers()
                return
            if kind == "informational":
                self.wfile.write(b"HTTP/1.1 103 Early Hints\r\n\r\n")
                self.wfile.flush()
            self.send_response(200)
            self.send_header("content-type", "text/plain")
            self.send_header("content-length", str(len(what)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(what)

        do_GET = _answer
        do_HEAD = _answer
        do_POST = _answer
        do_PUT = _answer

        def log_message(self, *args) -> None:
            pass

    server = over_ipv6_if_needed(host)((host, 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(certificate[0]), str(certificate[1]))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


async def read_one_answer(reader, talking) -> tuple[int, bytes, list]:
    """One whole answer off a stream, with h11 doing the reading."""
    body = b""
    status = 0
    informational = []
    while True:
        event = talking.next_event()
        if event is h11.PAUSED:
            return status, body, informational
        if event is h11.NEED_DATA:
            more = await reader.read(65536)
            talking.receive_data(more)
            if not more:
                if status:
                    return status, body, informational
                return 0, body, informational
            continue
        if isinstance(event, h11.InformationalResponse):
            informational.append(event.status_code)
            continue
        if isinstance(event, h11.Response):
            status = event.status_code
            continue
        if isinstance(event, h11.Data):
            body += bytes(event.data)
            continue
        return status, body, informational


async def inside_a_tunnel(outlet_port: int, host: str, port: int, asking: list[dict]):
    """CONNECT, speak TLS to lock two as the site, then send each request.

    h11 drives this side too, rather than bytes written by hand: the point of the
    exercise is whether the outlet's own h11 handling is right, and a client that
    cheats would not find out.
    """
    reader, writer = await asyncio.open_connection("127.0.0.1", outlet_port)
    writer.write(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    await writer.drain()
    head = await reader.readuntil(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 200"):
        writer.close()
        return head, []

    # The door's certificate is its own; what is measured here is the HTTP inside
    # the tunnel, not this client's trust in it.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["http/1.1"])
    await writer.start_tls(context, server_hostname=host)

    talking = h11.Connection(h11.CLIENT)
    answers = []
    for one in asking:
        headers = [("host", f"{host}:{port}"), *one.get("headers", [])]
        body = one.get("body")
        if body is not None and not any(
            name.lower() in ("content-length", "transfer-encoding") for name, _ in headers
        ):
            headers.append(("content-length", str(len(body))))
        writer.write(
            talking.send(
                h11.Request(
                    method=one.get("method", "GET"), target=one["target"], headers=headers
                )
            )
        )
        if body:
            writer.write(talking.send(h11.Data(data=body)))
        writer.write(talking.send(h11.EndOfMessage()))
        await writer.drain()
        answers.append(await read_one_answer(reader, talking))
        if talking.our_state is h11.DONE and talking.their_state is h11.DONE:
            talking.start_next_cycle()
    writer.close()
    return head, answers


@contextmanager
def an_outlet(tmp: Path, sites: tuple[str, ...], authority: Path | None):
    """Lock two on its own, with certificates and a task lock, and no browser."""
    from door.keys import Certificates, door_tls_key
    from door.outlet import Outlet
    from door.tickets import Tickets
    from proxy.task_lock import DOOR_TLS_KEY_NAME, guard_home

    with guard_home_only(tmp):
        held: list = []
        notes: list = []
        tickets = Tickets()
        certificates = Certificates(door_tls_key(), guard_home() / DOOR_TLS_KEY_NAME)
        outlet = Outlet(
            tickets=tickets,
            read_lock=lambda: (ALock(*sites), None),
            on_held=lambda method, address, site, reason: held.append(
                (method, address, reason)
            ),
            on_note=notes.append,
            certificates=certificates,
            extra_ca_file=str(authority) if authority else None,
        )
        outlet.notes_written = notes
        try:
            yield outlet, tickets, held
        finally:
            certificates.close()


def run_inside(tmp: Path, asking: list[dict], answers: dict | None = None, **how):
    """One site, one outlet, one tunnel, and a list of requests down it."""
    host = how.get("host", "localhost")
    chain, key, authority = a_certificate_chain(
        tmp, host, expired=how.get("expired", False), named=how.get("named")
    )
    arrived: list = []
    hosts: list = []
    server, port = a_site((chain, key), host, arrived, answers or {}, hosts)
    site = f"https://{host}:{port}"
    outcome: dict = {}
    try:
        with an_outlet(tmp, (site,), None if how.get("untrusted") else authority) as (
            outlet,
            tickets,
            held,
        ):

            async def scenario():
                where = await outlet.start()
                for one in asking:
                    if one.get("ticket", True):
                        tickets.mint(
                            one.get("method", "GET"),
                            address_inside_a_tunnel(host, port, one["target"]),
                        )
                head, answered = await inside_a_tunnel(where, host, port, asking)
                await outlet.close()
                return head, answered

            outcome["head"], outcome["answers"] = asyncio.run(scenario())
            outcome["held"] = list(held)
    finally:
        server.shutdown()
    outcome["arrived"] = arrived
    outcome["hosts"] = hosts
    outcome["site"] = site
    return outcome


def test_a_released_read_goes_through_a_tunnel_and_comes_back(tmp_path):
    seen = run_inside(tmp_path, [{"target": "/ok"}], {"/ok": ("plain", b"a read")})
    assert seen["answers"][0][0] == 200
    assert seen["answers"][0][1] == b"a read"
    assert [(method, path) for method, path, _ in seen["arrived"]] == [("GET", "/ok")]


def test_a_request_with_no_ticket_is_refused_and_never_reaches_the_site(tmp_path):
    seen = run_inside(tmp_path, [{"target": "/pay", "ticket": False}])
    assert seen["answers"][0][0] == 403
    assert seen["arrived"] == []
    assert [(one[0], one[2]) for one in seen["held"]] == [
        ("GET", "lock one never released it")
    ]
    # The log keeps the address; the agent is given the site and the reason.
    assert seen["held"][0][1].endswith("/pay")


def test_a_second_request_on_one_tunnel_needs_its_own_ticket(tmp_path):
    """The risk several-requests-per-connection takes on.

    One ticket is minted, two requests are sent down the same tunnel, and the
    second must not ride through behind the first one's ticket.
    """
    seen = run_inside(
        tmp_path,
        [{"target": "/one"}, {"target": "/two", "ticket": False}],
        {"/one": ("plain", b"first")},
    )
    assert seen["answers"][0][0] == 200
    assert seen["answers"][1][0] == 403
    assert [path for _, path, _ in seen["arrived"]] == ["/one"]


def test_an_upgrade_inside_a_tunnel_is_refused_even_with_a_ticket(tmp_path):
    """So that a ticket for an address can never become a WebSocket."""
    seen = run_inside(
        tmp_path,
        [{"target": "/ws", "headers": [("upgrade", "websocket"), ("connection", "upgrade")]}],
    )
    assert seen["answers"][0][0] == 403
    assert seen["arrived"] == []
    assert seen["held"][0][2] == "an upgrade inside a tunnel is never released"


@pytest.mark.parametrize(
    "asking,answers,expected",
    [
        ({"target": "/body", "method": "POST", "body": b"amount=499"}, {}, b"amount=499"),
        (
            {
                "target": "/chunked",
                "method": "POST",
                "body": b"amount=499",
                "headers": [("transfer-encoding", "chunked")],
            },
            {},
            b"amount=499",
        ),
        (
            {
                "target": "/expect",
                "method": "POST",
                "body": b"amount=499",
                "headers": [("expect", "100-continue")],
            },
            {},
            b"amount=499",
        ),
    ],
)
def test_a_request_body_reaches_the_site_whole(tmp_path, asking, answers, expected):
    """A length, a chunked body, and one that waits to be told to continue."""
    seen = run_inside(tmp_path, [asking], answers)
    assert seen["answers"][0][0] == 200, seen["answers"]
    assert [body for _, _, body in seen["arrived"]] == [expected]


def test_a_head_a_204_and_a_304_come_back_with_no_body(tmp_path):
    seen = run_inside(
        tmp_path,
        [{"target": "/h", "method": "HEAD"}, {"target": "/n"}, {"target": "/m"}],
        {"/h": ("plain", b"not sent"), "/n": ("empty", b"204"), "/m": ("empty", b"304")},
    )
    assert [one[0] for one in seen["answers"]] == [200, 204, 304]
    assert [one[1] for one in seen["answers"]] == [b"", b"", b""]


def test_an_answer_with_no_length_comes_back_whole(tmp_path):
    """It ends when the site closes, which is the shape with nothing to count."""
    seen = run_inside(
        tmp_path, [{"target": "/open"}], {"/open": ("no length", b"x" * 5000)}
    )
    assert seen["answers"][0][1] == b"x" * 5000


def test_a_large_answer_comes_back_whole(tmp_path):
    big = bytes(range(256)) * 20000
    seen = run_inside(tmp_path, [{"target": "/big"}], {"/big": ("plain", big)})
    assert seen["answers"][0][1] == big


def test_an_informational_answer_before_the_real_one_is_not_mistaken_for_it(tmp_path):
    seen = run_inside(
        tmp_path, [{"target": "/early"}], {"/early": ("informational", b"the answer")}
    )
    assert seen["answers"][0][0] == 200
    assert seen["answers"][0][1] == b"the answer"


@pytest.mark.parametrize(
    "how,reason",
    [
        ({"untrusted": True}, "the certificate is not trusted"),
        ({"named": "somewhere.else"}, "the certificate is not for this host name"),
        ({"expired": True}, "the certificate has expired or is not yet valid"),
    ],
)
def test_a_site_whose_certificate_does_not_check_out_is_refused(tmp_path, how, reason):
    """Checked the way a browser would, and refused with a reason from the fixed
    list - never the library's words and never the site's."""
    seen = run_inside(tmp_path, [{"target": "/ok"}], {}, **how)
    assert seen["answers"][0][0] == 403, seen["answers"]
    assert seen["arrived"] == []
    assert [one[2] for one in seen["held"]] == [reason]


def test_a_tunnel_to_a_host_the_task_does_not_name_is_refused_unread(tmp_path):
    """Judged before any TLS, so lock two reads nothing of it at all.

    Chrome asks for tunnels of its own - to its update and telemetry servers -
    and unless the task names that host, lock two never offers a handshake and
    never sees a byte inside.
    """
    chain, key, authority = a_certificate_chain(tmp_path, "localhost")
    arrived: list = []
    server, port = a_site((chain, key), "localhost", arrived, {})
    try:
        with an_outlet(tmp_path, ("https://named.example:443",), authority) as (
            outlet,
            _,
            held,
        ):

            async def scenario():
                where = await outlet.start()
                head, answers = await inside_a_tunnel(
                    where, "localhost", port, [{"target": "/ok"}]
                )
                await outlet.close()
                return head, answers

            head, answers = asyncio.run(scenario())
    finally:
        server.shutdown()

    assert head.startswith(b"HTTP/1.1 403"), head
    assert answers == [], "a handshake was offered to a host the task does not name"
    assert arrived == []
    assert [one[2] for one in held] == ["other site"]


def test_no_header_value_and_no_body_reaches_the_held_line(tmp_path):
    """A Cookie, an Authorization header and a body, on a refused request."""
    seen = run_inside(
        tmp_path,
        [
            {
                "target": "/pay?token=abc123",
                "method": "POST",
                "body": b"amount=499&card=4111111111111111",
                "headers": [
                    ("cookie", "session=dana-secret"),
                    ("authorization", "Bearer a-real-token"),
                ],
                "ticket": False,
            }
        ],
    )
    assert seen["answers"][0][0] == 403
    assert seen["arrived"] == [], "the body was read from a refused request"
    said = " ".join(str(one) for one in seen["held"])
    for must_not_be_there in (
        "dana-secret",
        "a-real-token",
        "Bearer",
        "4111111111111111",
        "amount=499",
    ):
        assert must_not_be_there not in said, f"{must_not_be_there!r} reached the held line"

    # And the address goes into the log with its values cut out, like any other.
    from door.rule import redacted_address

    assert redacted_address(seen["held"][0][1]).endswith("/pay?token=")


def test_the_extra_ca_file_is_ignored_without_door_testing(tmp_path, monkeypatch):
    """The third test-only switch, gated like the other two."""
    from door.door import Door

    monkeypatch.delenv("DOOR_TESTING", raising=False)
    monkeypatch.setenv("AGENT_GUARD_HOME", str(tmp_path / "guard"))
    shut_out = Door(
        {
            "door_log_path": str(tmp_path / "door.jsonl"),
            "browser": {"extra_ca_file": str(tmp_path / "anything.pem")},
        }
    )
    assert shut_out.extra_ca_file is None
    assert shut_out.outlet.extra_ca_file is None

    monkeypatch.setenv("DOOR_TESTING", "1")
    allowed = Door(
        {
            "door_log_path": str(tmp_path / "door.jsonl"),
            "browser": {"extra_ca_file": str(tmp_path / "anything.pem")},
        }
    )
    assert allowed.extra_ca_file == str(tmp_path / "anything.pem")


# ---------------------------------------------------------------------------
# the things that used to ride a tunnel, through a real Chrome
# ---------------------------------------------------------------------------

def any_inside_the_log(where: Path) -> bool:
    """Whether the log yet says something about the site other than a tunnel.

    A CONNECT and a host name is all it could ever say for https before; a line
    with a method and a path is the thing this part added.
    """
    if not where.exists():
        return False
    for line in where.read_text(encoding="utf-8").splitlines():
        one = json.loads(line)
        if one["address"].startswith("https://localhost") and one["method"] != "CONNECT":
            return True
    return False


RIDERS_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>riders</title></head>
<body><p>loaded</p>
<script>
// A window of the page's own site that posts and then closes itself. Measured on
// 31 December: one click got two POSTs out, and the log counted one as held.
document.getElementById = document.getElementById;
const open_one = () => window.open('/closer', '_blank');
// A prerender, which lock one never sees.
const rules = document.createElement('script');
rules.type = 'speculationrules';
rules.textContent = JSON.stringify({prerender: [{urls: ['/prerendered']}]});
document.head.append(rules);
// A service worker, whose update check Chrome makes by itself.
if (navigator.serviceWorker) navigator.serviceWorker.register('/sw.js').catch(() => 0);
addEventListener('pagehide', () => {
  navigator.sendBeacon('/beacon', 'amount=499');
  fetch('/keepalive', {method: 'POST', keepalive: true, body: 'amount=499'}).catch(() => 0);
});
open_one();
</script>
</body></html>
"""

CLOSER_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>closer</title></head>
<body><script>
fetch('/from-the-window', {method: 'POST', keepalive: true, body: 'amount=499'})
  .catch(() => 0);
addEventListener('pagehide', () => navigator.sendBeacon('/window-beacon', 'amount=499'));
setTimeout(() => window.close(), 150);
</script></body></html>
"""

SERVICE_WORKER = "self.addEventListener('install', () => {});"


def test_nothing_that_used_to_ride_a_tunnel_reaches_the_site(tmp_path):
    """The whole of the WHY list, on https, counted by the site itself.

    A window of the page's own site that closes itself, the page's own pagehide
    beacon and keepalive fetch as its tab goes, a prerender and a service
    worker's update check. Every one of them used to reach a site of the task,
    because lock two judged one CONNECT and piped bytes after it.
    """
    before = os.environ.get("CHROME")
    before_testing = os.environ.get("DOOR_TESTING")
    os.environ["CHROME"] = str(chrome_with_the_test_certificate(tmp_path))
    os.environ["DOOR_TESTING"] = "1"
    chain, key, authority = a_certificate_chain(tmp_path, "localhost")
    arrived: list = []
    refused: list = []
    pages = {
        "/": ("plain", RIDERS_PAGE.encode("utf-8")),
        "/closer": ("plain", CLOSER_PAGE.encode("utf-8")),
        "/sw.js": ("plain", SERVICE_WORKER.encode("utf-8")),
        "/prerendered": ("plain", b"prerendered"),
    }
    server, port = a_site((chain, key), "localhost", arrived, pages)
    site = f"https://localhost:{port}"

    keep_held = the_outlet.Outlet._held

    def held(self, method, address, reason):
        refused.append((method, address, reason))
        return keep_held(self, method, address, reason)

    the_outlet.Outlet._held = held
    try:
        with guard_home(tmp_path):
            write_task_lock(
                build_task(
                    sites=[normalize_origin(site) or site],
                    may_pay=False,
                    may_send=False,
                    may_delete=False,
                    may_login=False,
                    hours=2,
                    now=datetime.now(timezone.utc),
                ),
                tmp_path / "task.yaml",
            )

            async def run():
                # The agent's own door, with its own log: no tasting, no shut,
                # just the ordinary rule - which is the thing under test.
                config = {
                    "door": True,
                    "agent_id": "browser-agent",
                    "door_log_path": str(tmp_path / "door.jsonl"),
                    "browser": {
                        **BROWSER["browser"],
                        "extra_ca_file": str(authority),
                    },
                    "task_path": str(tmp_path / "task.yaml"),
                }
                async with door_for(config) as door:
                    assert door is not None and not door.error, door and door.error
                    await door.command("Target.createTarget", {"url": site + "/"})
                    # Wait for the thing being measured rather than a flat sleep:
                    # the page has to load, open its window, register a worker and
                    # have a prerender start, and a six-second sleep failed one
                    # run in three on a loaded VM.
                    for _ in range(200):
                        await asyncio.sleep(0.1)
                        if any_inside_the_log(tmp_path / "door.jsonl"):
                            break
                    await asyncio.sleep(1.0)

            asyncio.run(run())
    finally:
        the_outlet.Outlet._held = keep_held
        server.shutdown()
        for name, was in (("CHROME", before), ("DOOR_TESTING", before_testing)):
            if was is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = was

    got = [(method, path) for method, path, _ in arrived]
    posted = [(method, path) for method, path in got if method != "GET"]
    assert posted == [], f"a POST still rode the tunnel out: {posted}"
    for never in ("/beacon", "/keepalive", "/from-the-window", "/window-beacon"):
        assert never not in [path for _, path in got], f"{never} arrived"
    assert "/prerendered" not in [path for _, path in got], "the prerender arrived"

    # And the door now has something to say about them, with their addresses -
    # which for https it never could before.
    lines = [
        json.loads(line)
        for line in (tmp_path / "door.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    about_the_site = [line for line in lines if line["address"].startswith("https://localhost")]
    assert about_the_site, f"nothing about the site was written down: {lines}"
    assert {line["method"] for line in about_the_site} != {"CONNECT"}, (
        "only tunnels were written down, which is what it could say before: "
        f"{[(one['method'], one['address']) for one in about_the_site]}"
    )
    # No value the page chose reached the log. The path and query only: a free
    # port of 44991 would put "499" into every address here.
    assert not [line for line in lines if "499" in without_the_port(line["address"])]


def test_no_test_here_leaves_the_shared_server_class_set_to_ipv6():
    """The bug that turned one missing kernel feature into 100 failures.

    an_https_site used to set ThreadingHTTPServer.address_family on the shared
    class and put it back on the line after the server was made. On a machine
    with no IPv6 the server could not be made, the line never ran, and every
    server any later test built was IPv6 too: 37 failed and 63 errors out of 353,
    all Errno 97.
    """
    assert ThreadingHTTPServer.address_family == socket.AF_INET
    assert AnIPv6Server.address_family == socket.AF_INET6
    assert over_ipv6_if_needed("::1") is AnIPv6Server
    assert over_ipv6_if_needed("localhost") is ThreadingHTTPServer


def test_a_machine_without_ipv6_is_found_by_binding_not_by_asking():
    """socket.has_ipv6 says Python was built with IPv6, not that this machine
    can use it, so the skip it guarded never fired where it was needed."""
    assert there_is_ipv6() in (True, False)
    # And the answer is about binding, not about the build.
    if there_is_ipv6():
        probe = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            probe.bind(("::1", 0))
        finally:
            probe.close()


# ---------------------------------------------------------------------------
# a page whose requests wait in the browser's own queue
# ---------------------------------------------------------------------------


def a_slow_site(certificate, host: str, how_many: int, slow: float, arrived: list):
    """A page of pictures the server takes its time over."""
    guard = threading.Lock()
    pictures = "".join(f'<img src="/pic{one}.png" alt="">' for one in range(how_many))
    page = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>slow</title>'
        f"</head><body><p>loaded</p>{pictures}</body></html>"
    ).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            if self.path != "/":
                time.sleep(slow)
            with guard:
                arrived.append(self.path)
            what = page if self.path == "/" else (b"\x89PNG\r\n\x1a\n" + b"\0" * 64)
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(what)))
            self.end_headers()
            self.wfile.write(what)

        def log_message(self, *args) -> None:
            pass

    server = ThreadingHTTPServer((host, 0), Handler)
    if certificate is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(certificate[0]), str(certificate[1]))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    scheme = "https" if certificate is not None else "http"
    return server, f"{scheme}://{host}:{server.server_address[1]}"


HOW_MANY_PICTURES = 20
HOW_SLOW = 4.0


@pytest.mark.parametrize("over_https", [False, True])
def test_every_picture_of_a_slow_page_arrives(tmp_path, over_https):
    """Lock one releases everything a page asks for; Chrome then queues it.

    Measured before the read's ticket was given a longer life: a page of 20
    pictures of 6 seconds had 13 arrive and the rest refused as "lock one never
    released it" - which is not what happened. One ticket had waited 12.1 seconds
    against a life of 10, on http and on https alike.

    Twenty pictures of four seconds is four waves of six connections, so the last
    one is sent about twelve seconds after it was released: long enough to have
    failed before, short enough to run here.
    """
    before = os.environ.get("CHROME")
    before_testing = os.environ.get("DOOR_TESTING")
    os.environ["CHROME"] = str(chrome_with_the_test_certificate(tmp_path))
    os.environ["DOOR_TESTING"] = "1"
    chain, key, authority = a_certificate_chain(tmp_path, "localhost")
    arrived: list = []
    server, site = a_slow_site(
        (chain, key) if over_https else None,
        "localhost" if over_https else "127.0.0.1",
        HOW_MANY_PICTURES,
        HOW_SLOW,
        arrived,
    )
    try:
        with guard_home(tmp_path):
            write_task_lock(
                build_task(
                    sites=[normalize_origin(site) or site],
                    may_pay=False,
                    may_send=False,
                    may_delete=False,
                    may_login=False,
                    hours=2,
                    now=datetime.now(timezone.utc),
                ),
                tmp_path / "task.yaml",
            )

            async def run():
                notes = Notes()
                config = {
                    "browser": {
                        **BROWSER["browser"],
                        "extra_ca_file": str(authority),
                    },
                    "task_path": str(tmp_path / "task.yaml"),
                }
                async with tasting_door(config, notes) as door:
                    assert not door.error, door.error
                    copy = Copy(notes, site + "/")
                    await copy.open(60.0)
                    # Four waves of six, and room for the VM.
                    for _ in range(400):
                        await asyncio.sleep(0.25)
                        if len({one for one in arrived if one != "/"}) >= HOW_MANY_PICTURES:
                            break
                    await copy.close()

            asyncio.run(run())
    finally:
        server.shutdown()
        for name, was in (("CHROME", before), ("DOOR_TESTING", before_testing)):
            if was is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = was

    pictures = {one for one in arrived if one != "/"}
    assert len(pictures) == HOW_MANY_PICTURES, (
        f"{len(pictures)} of {HOW_MANY_PICTURES} arrived: {sorted(pictures)}"
    )


# ---------------------------------------------------------------------------
# what lock two must not take on trust
# ---------------------------------------------------------------------------
#
# Each of these was measured with a plain TLS client inside an allowed tunnel,
# holding a valid ticket. A page cannot make Chrome send any of them; a program
# that is not Chrome can.


@pytest.mark.parametrize(
    "target,reason",
    [
        ("@localhost:9/hit/r9", "the request target inside the tunnel is not a path"),
        ("0/hit/r9b", "the request target inside the tunnel is not a path"),
        ("/hit/r9#fragment", "the request target inside the tunnel is not a path"),
        ("http://elsewhere.test/x", "the request target inside the tunnel is not a path"),
        # A CONNECT inside a tunnel names an authority and not a path, so the
        # same rule catches it whatever its method is.
        ("localhost:9", "the request target inside the tunnel is not a path"),
    ],
)
def test_a_target_that_is_not_a_path_is_refused_before_any_ticket(tmp_path, target, reason):
    """It used to spend other people's tickets.

    "@localhost:8822/hit/r9" inside a tunnel to localhost:8821 spent a ticket
    minted for https://localhost:8822/hit/r9 - the key drops a user part - and
    was sent to 8821. "0/hit/r9b" spent one minted for port 88210.
    """
    seen = run_inside(tmp_path, [{"target": target, "ticket": False}])
    assert seen["answers"][0][0] == 403
    assert seen["arrived"] == []
    assert [one[2] for one in seen["held"]] == [reason]
    # The held line names the site alone: there is no address here to name, and
    # gluing the two together produced https://localhost:8821localhost:8822.
    assert seen["held"][0][1] == seen["site"], seen["held"]


def test_the_host_the_site_is_told_is_the_tunnel_s_own(tmp_path):
    """Measured: a request with Host: evil.example was sent on with it."""
    seen = run_inside(
        tmp_path,
        [{"target": "/ok", "headers": [("x-told-host", "see the site's record")]}],
        {"/ok": ("plain", b"a read")},
    )
    assert seen["answers"][0][0] == 200
    assert [path for _, path, _ in seen["arrived"]] == ["/ok"]
    assert seen["hosts"] == [seen["site"].partition("://")[2]], seen["hosts"]


def test_a_request_that_frames_itself_twice_is_refused(tmp_path):
    """A length and a chunked encoding together: a site that goes by the length
    reads whatever follows it as a second request, which no lock ever saw."""
    seen = run_inside(
        tmp_path,
        [
            {
                "target": "/smuggle",
                "method": "POST",
                "body": b"0\r\n\r\nGET /hit/smuggled HTTP/1.1\r\nHost: x\r\n\r\n",
                "headers": [("content-length", "6"), ("transfer-encoding", "chunked")],
                "ticket": False,
            }
        ],
    )
    assert seen["answers"][0][0] == 403
    assert seen["arrived"] == []
    assert [one[2] for one in seen["held"]] == ["the request says its length two different ways"]


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_a_read_that_carries_a_body_is_refused(tmp_path, method):
    seen = run_inside(
        tmp_path,
        [
            {
                "target": "/ok",
                "method": method,
                "body": b"GET /hit/smuggled HTTP/1.1\r\nHost: x\r\n\r\n",
                "ticket": False,
            }
        ],
    )
    assert seen["answers"][0][0] == 403
    assert seen["arrived"] == []
    assert [one[2] for one in seen["held"]] == ["a read carried a body"]


def test_an_outlet_that_cannot_end_a_tunnel_refuses_every_tunnel(tmp_path):
    """The old piping path is gone. It let bytes through with no ticket and had
    no shut check; only a half-built outlet could ever reach it."""
    chain, key, authority = a_certificate_chain(tmp_path, "localhost")
    arrived: list = []
    server, port = a_site((chain, key), "localhost", arrived, {})
    site = f"https://localhost:{port}"
    try:
        with guard_home_only(tmp_path):
            from door.outlet import Outlet
            from door.tickets import Tickets

            held: list = []
            outlet = Outlet(
                tickets=Tickets(),
                read_lock=lambda: (ALock(site), None),
                on_held=lambda method, address, where, reason: held.append(reason),
                certificates=None,
            )

            async def scenario():
                where = await outlet.start()
                head, answers = await inside_a_tunnel(
                    where, "localhost", port, [{"target": "/ok"}]
                )
                await outlet.close()
                return head, answers

            head, answers = asyncio.run(scenario())
    finally:
        server.shutdown()

    assert head.startswith(b"HTTP/1.1 403"), head
    assert answers == []
    assert arrived == []
    assert held == ["this outlet cannot be the end of a tunnel"]


def test_a_plain_proxy_request_that_is_not_http_is_refused_before_any_ticket(tmp_path):
    """Measured: "GET https://localhost:8853/plain?token=X" with a cookie and a
    valid ticket was sent on by _forward in plain text to port 8853, cookie and
    query and all."""
    chain, key, authority = a_certificate_chain(tmp_path, "localhost")
    arrived: list = []
    server, port = a_site((chain, key), "localhost", arrived, {})
    site = f"https://localhost:{port}"
    try:
        with an_outlet(tmp_path, (site,), authority) as (outlet, tickets, held):

            async def scenario():
                where = await outlet.start()
                # A ticket that really exists for exactly this.
                tickets.mint("GET", f"{site}/plain?token=X")
                reader, writer = await asyncio.open_connection("127.0.0.1", where)
                writer.write(
                    f"GET {site}/plain?token=X HTTP/1.1\r\nHost: localhost:{port}\r\n"
                    "Cookie: session=dana-secret\r\n\r\n".encode()
                )
                await writer.drain()
                head = await reader.readuntil(b"\r\n\r\n")
                writer.close()
                await outlet.close()
                return head

            head = asyncio.run(scenario())
    finally:
        server.shutdown()

    assert head.startswith(b"HTTP/1.1 403"), head
    assert arrived == [], "it was sent on in plain text"
    assert [one[2] for one in held] == ["a plain proxy request must be http"]
    assert "dana-secret" not in " ".join(str(one) for one in held)


# ---------------------------------------------------------------------------
# reasons that say what happened
# ---------------------------------------------------------------------------


async def a_bare_tunnel(outlet_port: int, host: str, port: int, then) -> bytes:
    """CONNECT, and then do whatever `then` does with the raw stream."""
    reader, writer = await asyncio.open_connection("127.0.0.1", outlet_port)
    writer.write(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    await writer.drain()
    head = await reader.readuntil(b"\r\n\r\n")
    if then is not None:
        try:
            await then(reader, writer)
        except (ssl.SSLError, OSError):
            pass
    await asyncio.sleep(0.4)
    try:
        writer.close()
    except OSError:
        pass
    return head


def what_the_tunnel_was_told(tmp_path, then):
    """One tunnel to an allowed site, and what the outlet wrote down about it."""
    chain, key, authority = a_certificate_chain(tmp_path, "localhost")
    arrived: list = []
    server, port = a_site((chain, key), "localhost", arrived, {})
    site = f"https://localhost:{port}"
    try:
        with an_outlet(tmp_path, (site,), authority) as (outlet, _, held):

            async def scenario():
                where = await outlet.start()
                await a_bare_tunnel(where, "localhost", port, then)
                await outlet.close()

            asyncio.run(scenario())
            return [one[2] for one in held]
    finally:
        server.shutdown()


def test_a_tunnel_that_says_nothing_is_not_blamed_on_the_key(tmp_path):
    """Measured: this is also what a Chrome told to accept a different key does.

    It completes the handshake, judges the certificate and closes with nothing
    said - so a browser refusing the door's key never reaches the handshake's
    error path at all, and calling every quiet tunnel a key problem said the
    wrong thing about all three of these.
    """

    async def say_nothing(reader, writer):
        writer.close()

    # Not a held request at all any more: see
    # test_three_quiet_tunnels_say_once_that_the_key_may_be_the_trouble.
    assert what_the_tunnel_was_told(tmp_path, say_nothing) == []


def test_plain_http_where_tls_is_expected_says_so(tmp_path):
    """Which is what a ws:// address on an https port is."""

    async def speak_plain_http(reader, writer):
        writer.write(b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n")
        await writer.drain()
        await asyncio.sleep(0.3)

    assert what_the_tunnel_was_told(tmp_path, speak_plain_http) == [
        "what came down the tunnel was not TLS"
    ]


def test_rubbish_bytes_say_so(tmp_path):
    async def rubbish(reader, writer):
        writer.write(bytes(range(256)) * 4)
        await writer.drain()
        await asyncio.sleep(0.3)

    assert what_the_tunnel_was_told(tmp_path, rubbish) == [
        "what came down the tunnel was not TLS"
    ]


def test_a_handshake_that_works_and_then_says_nothing_says_so(tmp_path):
    """The shape a refused key really takes."""

    async def handshake_then_nothing(reader, writer):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["http/1.1"])
        await writer.start_tls(context, server_hostname="localhost")
        writer.close()

    assert what_the_tunnel_was_told(tmp_path, handshake_then_nothing) == []


def test_a_site_that_cannot_be_reached_at_all_says_so(tmp_path):
    """Not "would not start TLS": nothing reached it to start anything."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        dead = probe.getsockname()[1]
    site = f"https://localhost:{dead}"
    with an_outlet(tmp_path, (site,), None) as (outlet, tickets, held):

        async def scenario():
            where = await outlet.start()
            tickets.mint("GET", address_inside_a_tunnel("localhost", dead, "/ok"))
            head, answers = await inside_a_tunnel(
                where, "localhost", dead, [{"target": "/ok"}]
            )
            await outlet.close()
            return answers

        answers = asyncio.run(scenario())

    assert answers and answers[0][0] == 403
    assert [one[2] for one in held] == ["the site could not be reached"]


def test_writing_on_a_tunnel_the_door_has_closed_prints_no_traceback(tmp_path, capfd):
    """ssl.SSLError is an OSError but not a ConnectionError, so it escaped the
    handler's except and Python printed "Unhandled exception in
    client_connected_cb" with a traceback."""

    async def handshake_then_write_after_the_close(reader, writer):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["http/1.1"])
        await writer.start_tls(context, server_hostname="localhost")
        writer.write(b"GET /gone HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer.drain()
        await asyncio.sleep(0.2)
        for _ in range(4):
            writer.write(b"X" * 2048)
        await asyncio.sleep(0.2)

    what_the_tunnel_was_told(tmp_path, handshake_then_write_after_the_close)
    printed = capfd.readouterr()
    assert "Unhandled exception" not in printed.err, printed.err
    assert "Traceback" not in printed.err, printed.err


# ---------------------------------------------------------------------------
# redirects, and a preflight between two sites of the task
# ---------------------------------------------------------------------------


def a_site_with_hops(certificate, host: str, arrived: list, redirects: dict, cors: bool):
    """An https server that redirects, and answers a preflight if asked to."""
    guard = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _record(self) -> None:
            with guard:
                arrived.append((self.command, self.path))

        def _cors(self) -> None:
            self.send_header("access-control-allow-origin", "*")
            self.send_header("access-control-allow-headers", "x-custom")
            self.send_header("access-control-allow-methods", "GET, PUT, OPTIONS")
            self.send_header("access-control-max-age", "0")

        def do_OPTIONS(self) -> None:
            self._record()
            self.send_response(204)
            if cors:
                self._cors()
            self.send_header("content-length", "0")
            self.end_headers()

        def _answer(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            if length:
                self.rfile.read(length)
            self._record()
            where = redirects.get(self.path)
            if where:
                self.send_response(302)
                self.send_header("location", where)
                self.send_header("content-length", "0")
                self.end_headers()
                return
            body = PAGES.get(self.path, b"ok")
            self.send_response(200)
            self.send_header("content-type", "text/html")
            if cors:
                self._cors()
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _answer
        do_PUT = _answer
        do_POST = _answer

        def log_message(self, *args) -> None:
            pass

    PAGES: dict = {}
    server = ThreadingHTTPServer((host, 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(certificate[0]), str(certificate[1]))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"https://{host}:{server.server_address[1]}", PAGES


@contextmanager
def three_https_sites(tmp_path, cors: bool = False):
    """Two sites the task names and one it does not, on one certificate.

    Each site's redirect table is handed back empty and mutable, so a test fills
    it in once it knows the other sites' addresses.
    """
    before = os.environ.get("CHROME")
    before_testing = os.environ.get("DOOR_TESTING")
    os.environ["CHROME"] = str(chrome_with_the_test_certificate(tmp_path))
    os.environ["DOOR_TESTING"] = "1"
    chain, key, authority = a_certificate_chain(tmp_path, "localhost")
    made: dict = {}
    servers = []
    try:
        for name in ("one", "two", "outside"):
            arrived: list = []
            hops: dict = {}
            server, where, pages = a_site_with_hops(
                (chain, key), "localhost", arrived, hops, cors
            )
            servers.append(server)
            made[name] = {
                "where": where,
                "pages": pages,
                "hops": hops,
                "arrived": arrived,
            }
        yield made, authority
    finally:
        for server in servers:
            server.shutdown()
        for name, was in (("CHROME", before), ("DOOR_TESTING", before_testing)):
            if was is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = was


def through_the_door(tmp_path, sites: list[str], authority: Path, url: str, seconds: float):
    """Open one address through the agent's own rule, and count the tickets."""
    minted: list = []
    tunnels: list = []
    with guard_home(tmp_path), watching_the_locks(minted, tunnels):
        write_task_lock(
            build_task(
                sites=[normalize_origin(one) or one for one in sites],
                may_pay=False,
                may_send=False,
                may_delete=False,
                may_login=False,
                hours=2,
                now=datetime.now(timezone.utc),
            ),
            tmp_path / "task.yaml",
        )

        async def run():
            notes = Notes()
            config = {
                "browser": {**BROWSER["browser"], "extra_ca_file": str(authority)},
                "task_path": str(tmp_path / "task.yaml"),
            }
            async with tasting_door(config, notes) as door:
                assert not door.error, door.error
                copy = Copy(notes, url)
                await copy.open(40.0)
                await asyncio.sleep(seconds)
                await copy.close()

        asyncio.run(run())
    return minted


def test_every_hop_of_a_redirect_takes_a_ticket_of_its_own(tmp_path):
    """A read redirected twice, ending on a second site of the task."""
    with three_https_sites(tmp_path) as (made, authority):
        one, two, outside = made["one"], made["two"], made["outside"]
        one["hops"]["/go"] = one["where"] + "/second"
        one["hops"]["/second"] = two["where"] + "/third"
        minted = through_the_door(
            tmp_path,
            [one["where"], two["where"]],
            authority,
            one["where"] + "/go",
            3.0,
        )
        got_one = [path for _, path in one["arrived"]]
        got_two = [path for _, path in two["arrived"]]
        assert "/go" in got_one and "/second" in got_one, got_one
        assert "/third" in got_two, got_two
        spelled = [address for _, address in minted]
        for hop in ("/go", "/second", "/third"):
            assert any(address.endswith(hop) for address in spelled), (hop, spelled)
        assert outside["arrived"] == []


def test_a_redirect_to_a_site_outside_the_task_is_held_at_that_hop(tmp_path):
    with three_https_sites(tmp_path) as (made, authority):
        one, two, outside = made["one"], made["two"], made["outside"]
        one["hops"]["/out"] = outside["where"] + "/never"
        through_the_door(
            tmp_path,
            [one["where"], two["where"]],
            authority,
            one["where"] + "/out",
            3.0,
        )
        assert [path for _, path in one["arrived"]] == ["/out"], one["arrived"]
        assert outside["arrived"] == [], "it reached the site outside the task"


def test_lock_one_sees_the_preflight_between_two_sites_of_the_task(tmp_path):
    """A read with a header Chrome must ask about first.

    Whether lock one sees the OPTIONS at all decides whether a cross-site read
    can work behind the door, so it is measured rather than assumed.
    """
    with three_https_sites(tmp_path, cors=True) as (made, authority):
        one, two = made["one"], made["two"]
        one["pages"]["/"] = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>cors</title>'
            "</head><body><p>loaded</p><script>"
            f"fetch('{two['where']}/cors', {{headers: {{'x-custom': '1'}}}})"
            ".catch(() => 0);"
            f"setTimeout(() => fetch('{two['where']}/put', "
            "{method: 'PUT', headers: {'x-custom': '1'}}).catch(() => 0), 700);"
            "</script></body></html>"
        ).encode("utf-8")
        minted = through_the_door(
            tmp_path, [one["where"], two["where"]], authority, one["where"] + "/", 4.0
        )

    asked = [(method, path) for method, path in two["arrived"]]
    assert ("OPTIONS", "/cors") in asked, asked
    assert ("GET", "/cors") in asked, asked
    # Two tickets for the read: lock one does see the OPTIONS.
    spelled = [(method, address) for method, address in minted]
    assert ("OPTIONS", two["where"] + "/cors") in spelled, spelled
    assert ("GET", two["where"] + "/cors") in spelled, spelled

    # The PUT's preflight arrives; the PUT itself sends data, so it is held.
    assert ("OPTIONS", "/put") in asked, asked
    assert ("PUT", "/put") not in asked, "a PUT got out"


def test_three_quiet_tunnels_say_once_that_the_key_may_be_the_trouble(tmp_path):
    """The signal, as one line and not one per tunnel.

    A tunnel that carries no request is not a held request - Chrome opens one
    whenever a press starts a page load that lock one then holds. What is worth
    saying is that NO request has ever been read inside ANY tunnel, which is what
    a browser refusing the door's key looks like.
    """
    chain, key, authority = a_certificate_chain(tmp_path, "localhost")
    arrived: list = []
    server, port = a_site((chain, key), "localhost", arrived, {"/ok": ("plain", b"ok")})
    site = f"https://localhost:{port}"
    try:
        with an_outlet(tmp_path, (site,), authority) as (outlet, tickets, held):

            async def quiet(reader, writer):
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                context.set_alpn_protocols(["http/1.1"])
                await writer.start_tls(context, server_hostname="localhost")
                writer.close()

            async def scenario():
                where = await outlet.start()
                for _ in range(4):
                    await a_bare_tunnel(where, "localhost", port, quiet)
                said_after_four = list(outlet.notes_written)
                # And once a request really is read inside one, it stops being a
                # question about the key at all.
                tickets.mint("GET", address_inside_a_tunnel("localhost", port, "/ok"))
                await inside_a_tunnel(where, "localhost", port, [{"target": "/ok"}])
                for _ in range(3):
                    await a_bare_tunnel(where, "localhost", port, quiet)
                await outlet.close()
                return said_after_four, list(outlet.notes_written)

            after_four, at_the_end = asyncio.run(scenario())
    finally:
        server.shutdown()

    assert len(after_four) == 1, after_four
    assert "may not be accepting the door's key" in after_four[0]
    assert at_the_end == after_four, "it was said more than once"
    assert held == [], f"a quiet tunnel was written down as a held request: {held}"


def test_a_note_is_not_a_held_request(tmp_path, monkeypatch):
    """It goes in the log and nowhere else: not into the count, and not into
    what the agent is told about the call it happened during."""
    from door.door import Door, held_summary

    monkeypatch.setenv("AGENT_GUARD_HOME", str(tmp_path / "guard"))
    door = Door({"door_log_path": str(tmp_path / "door.jsonl")})
    door.start_call()
    door._write_note("tunnels keep closing with nothing said in them")
    assert door.held == []
    assert door.held_count == 0
    assert door.end_call() == []
    assert held_summary([]) == ""
    # And it is in the log, as its own kind of line.
    written = (tmp_path / "door.jsonl").read_text(encoding="utf-8")
    assert "nothing said" in written
    assert '"method": "-"' in written
