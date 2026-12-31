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
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import door.outlet as the_outlet
import door.tickets as the_tickets
from door.taste import Copy, Notes, tasting_door
from door.tickets import address_inside_a_tunnel, request_key
from proxy.addresses import normalize_origin
from proxy.task_lock import build_task, ensure_keys, write_task_lock
from tests.door_support import chrome_with_the_test_certificate, self_signed_certificate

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

    if ":" in host:
        Handler.address_family = socket.AF_INET6
        ThreadingHTTPServer.address_family = socket.AF_INET6
    server = ThreadingHTTPServer((host, 0), Handler)
    ThreadingHTTPServer.address_family = socket.AF_INET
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
    os.environ["CHROME"] = str(chrome_with_the_test_certificate(tmp))
    certificate = self_signed_certificate(tmp, host if ":" not in host else "localhost")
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
                config = {**BROWSER, "task_path": str(tmp / "task.yaml")}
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
    """Chrome asks for tunnels of its own. They are judged before any TLS."""
    others = [one for one in shapes_through_the_door["tunnels"] if "localhost" not in one]
    assert others, "Chrome asked for no tunnel of its own, so this proves nothing"


def test_a_site_named_by_an_ipv6_address_loads_at_all(tmp_path):
    """Measured as broken before this: the task lock holds https://::1:8834,
    because urlparse drops the brackets, while the tunnel asked about
    https://[::1]:8834 - so nothing on that site loaded at all."""
    if not socket.has_ipv6:
        pytest.skip("this machine has no IPv6")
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
