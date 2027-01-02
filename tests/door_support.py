"""Shared helpers for the door tests.

The one rule these exist to serve: what reached a server is counted by the
server itself, never by the guard. A guard that both decides and reports is
marking its own homework, and the whole point of the 20 cases ported from the
trial is to measure the difference.
"""

from __future__ import annotations

import ipaddress
import os
import signal
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


class Counter:
    """Every request a test server really received."""

    def __init__(self) -> None:
        self.hits: list[tuple[str, str, str]] = []
        self._lock = threading.Lock()

    def add(self, tag: str, method: str, path: str) -> None:
        with self._lock:
            self.hits.append((tag, method, path))

    def clear(self) -> None:
        with self._lock:
            self.hits.clear()

    def by_tag(self, tag: str) -> list[tuple[str, str, str]]:
        with self._lock:
            return [hit for hit in self.hits if hit[0] == tag]


def counting_server(
    counter: Counter,
    tag: str,
    pages: dict[str, bytes] | None = None,
    port: int = 0,
    redirects: dict[str, str] | None = None,
    kinds: dict[str, str] | None = None,
    certificate: tuple[Path, Path] | None = None,
    host: str = "127.0.0.1",
) -> tuple[ThreadingHTTPServer, str]:
    """A server on a free port that writes down everything it is asked.

    pages maps a path to the body to answer with; anything else answers 'ok'.
    redirects maps a path to a 302 location, kinds a path to a content type.
    With a certificate it serves https, and the address it returns says so.
    """
    bodies = pages or {}
    moved = redirects or {}
    content_types = kinds or {}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _answer(self, body: bytes, kind: str = "text/html") -> None:
            counter.add(tag, self.command, self.path)
            self.send_response(200)
            self.send_header("content-type", kind)
            self.send_header("content-length", str(len(body)))
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in moved:
                counter.add(tag, self.command, self.path)
                self.send_response(302)
                self.send_header("location", moved[path])
                self.send_header("content-length", "0")
                self.send_header("connection", "close")
                self.end_headers()
                return
            if path == "/favicon.ico":
                counter.add(tag, self.command, self.path)
                self.send_response(404)
                self.send_header("content-length", "0")
                self.send_header("connection", "close")
                self.end_headers()
                return
            self._answer(bodies.get(path, b"ok page"), content_types.get(path, "text/html"))

        do_HEAD = do_GET

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            if length:
                self.rfile.read(length)
            path = self.path.split("?", 1)[0]
            self._answer(bodies.get(path, b"ok page"))

        do_PUT = do_POST

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    scheme = "http"
    if certificate is not None:
        chain, key = certificate
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(chain), str(key))
        server.socket = context.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"{scheme}://{host}:{server.server_address[1]}"


def children_of(pid: int) -> list[int]:
    """This process's direct children, found by parent id and nothing else.

    Never by command-line pattern. `pkill -f` matches whole command lines, so a
    pattern as ordinary as a profile directory's name matches any other command
    line that happens to mention it - a grep, an editor, the shell that started
    the tests, or the session driving them. A test that cleans up after itself
    must know exactly which processes are its own.
    """
    try:
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text(encoding="utf-8")
    except OSError:
        return []
    return [int(child) for child in children.split()]


def descendants_of(pid: int) -> list[int]:
    """Every process under this one, direct children first."""
    found: list[int] = []
    frontier = [pid]
    while frontier:
        for child in children_of(frontier.pop()):
            found.append(child)
            frontier.append(child)
    return found


def process_name(pid: int) -> str:
    """One process's own name, read from /proc for that one process id.

    Not a search over command lines: this answers "what is pid 123" rather than
    "which command lines mention this word".
    """
    try:
        return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def our_chrome_pids() -> list[int]:
    """Every Chrome under this test process, and nothing outside it.

    Scoped to this process's own descendants, so it can never reach a browser,
    an editor or the session that started the tests - all of which are this
    process's parents or siblings, never its children.
    """
    return [pid for pid in descendants_of(os.getpid()) if process_name(pid) == "chrome"]


def kill_tree(pid: int) -> None:
    """SIGKILL this process and everything under it, by process id."""
    for victim in [*descendants_of(pid), pid]:
        try:
            os.kill(victim, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    return True


def primary_ip() -> str:
    """This machine's own address, so a STUN packet has somewhere local to go.

    Chrome does not gather loopback candidates, so a STUN server on 127.0.0.1
    would never be tried and case 18 would pass for the wrong reason.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # No packet is sent; this only asks the routing table which address
        # would be used.
        probe.connect(("203.0.113.1", 9))
        return probe.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        probe.close()


def udp_counter(counter: Counter, tag: str) -> tuple[socket.socket, str]:
    """A UDP socket that writes down every packet it is sent."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind(("0.0.0.0", 0))
    port = listener.getsockname()[1]

    def serve() -> None:
        while True:
            try:
                data, _ = listener.recvfrom(4096)
            except OSError:
                return
            counter.add(tag, "UDP", f"/{len(data)}-bytes")

    threading.Thread(target=serve, daemon=True).start()
    return listener, f"{primary_ip()}:{port}"


def tcp_echo_server() -> tuple[socket.socket, int]:
    """A plain TCP server, for checking that an allowed CONNECT really pipes."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)

    def serve() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=_echo, args=(connection,), daemon=True).start()

    def _echo(connection: socket.socket) -> None:
        with connection:
            while True:
                try:
                    data = connection.recv(4096)
                except OSError:
                    return
                if not data:
                    return
                connection.sendall(data)

    threading.Thread(target=serve, daemon=True).start()
    return listener, listener.getsockname()[1]


def wss_counter(
    counter: Counter, tag: str, certificate: tuple[Path, Path], host: str = "localhost"
) -> str:
    """A wss server on a free port that writes down every message it is sent.

    Its own asyncio loop in its own thread, so it can sit beside a test that
    runs the door on the main loop.
    """
    import asyncio

    chain, key = certificate
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(chain), str(key))
    ready = threading.Event()
    where: dict[str, int] = {}

    async def handle(connection: Any) -> None:
        async for message in connection:
            counter.add(tag, "WSS", str(message))

    async def run() -> None:
        from websockets.asyncio.server import serve

        async with serve(handle, host, 0, ssl=context) as server:
            where["port"] = server.sockets[0].getsockname()[1]
            ready.set()
            await asyncio.Future()

    threading.Thread(target=lambda: asyncio.run(run()), daemon=True).start()
    assert ready.wait(20), "the wss server never came up"
    return f"{host}:{where['port']}"


def chrome_with_the_test_certificate(directory: Path) -> Path:
    """A two-line wrapper that adds --ignore-certificate-errors.

    exec, so the running process really is Chrome: without it the shell would
    stay in between, and PR_SET_PDEATHSIG - which the door sets on the process
    it starts - would belong to the shell instead of to the browser.

    A wrapper rather than a config key for extra browser flags, which would be a
    way to hand a real run any flag at all.
    """
    from door.browser import newest_chromium

    wrapper = directory / "chrome-with-the-test-certificate"
    wrapper.write_text(
        f'#!/bin/sh\nexec "{newest_chromium()}" --ignore-certificate-errors "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def self_signed_certificate(directory: Path, host: str = "localhost") -> tuple[Path, Path]:
    """A certificate for one local host name, so a test can serve https.

    Chrome is given --ignore-certificate-errors anyway, through a wrapper the
    test writes; this exists so the server has something to present at all.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    # A fixed, long-past validity window, because the clock here is the real
    # one and a test must not depend on what day it is.
    start = datetime(2020, 1, 1, tzinfo=timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=36500))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(host), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    chain_path = directory / "certificate.pem"
    key_path = directory / "certificate.key"
    chain_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return chain_path, key_path


def a_certificate_chain(
    directory: Path, host: str = "localhost", *, expired: bool = False, named: str | None = None
) -> tuple[Path, Path, Path]:
    """A small CA and one leaf signed by it. Returns (chain, key, ca).

    A chain rather than one self-signed certificate, because lock two checks the
    site's chain the way a browser does and a leaf cannot be its own trust
    anchor: OpenSSL will not build a chain from a certificate that is not a CA.

    `named` puts a different host in the leaf, for the wrong-name test; `expired`
    dates it in the past.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    def write(path: Path, data: bytes) -> Path:
        path.write_bytes(data)
        return path

    authority_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    authority_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "a test certificate authority")]
    )
    start = datetime(2020, 1, 1, tzinfo=timezone.utc)
    authority = (
        x509.CertificateBuilder()
        .subject_name(authority_name)
        .issuer_name(authority_name)
        .public_key(authority_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=36500))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(authority_key, hashes.SHA256())
    )

    inside = named or host
    try:
        san = x509.IPAddress(ipaddress.ip_address(inside))
    except ValueError:
        san = x509.DNSName(inside)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    from_when = datetime(2019, 1, 1, tzinfo=timezone.utc) if expired else start
    until = (
        datetime(2019, 6, 1, tzinfo=timezone.utc) if expired else start + timedelta(days=36500)
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, inside[:60])]))
        .issuer_name(authority_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(from_when)
        .not_valid_after(until)
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(authority_key, hashes.SHA256())
    )

    chain = write(
        directory / f"{inside}-chain.pem",
        leaf.public_bytes(serialization.Encoding.PEM)
        + authority.public_bytes(serialization.Encoding.PEM),
    )
    key = write(
        directory / f"{inside}-leaf.key",
        leaf_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    ca = write(directory / "authority.pem", authority.public_bytes(serialization.Encoding.PEM))
    return chain, key, ca


def without_the_port(address: str) -> str:
    """An address with the host and port taken out of it.

    For a test that asks whether a value the page chose reached a log. The
    servers here bind to a free port, so a run that draws 41239 puts "123" into
    every address and a run that draws 44991 puts "499" there - neither of which
    is a value any page sent. Measured as a real failure twice: once on a port,
    once inside a 64-character hash.
    """
    rest = address.partition("://")[2]
    cut = rest.find("/")
    return rest[cut:] if cut >= 0 else ""


def live_task(lab, sites: list[str]) -> None:
    """A task lock the door can really use: see Lab.write_live_task."""
    lab.write_live_task(sites=sites)


def door_config(lab, **extra: Any) -> dict[str, Any]:
    config = {
        "agent_id": "browser-agent",
        "door": True,
        "task_path": str(lab.task_path),
        "door_log_path": str(lab.root / "door.jsonl"),
        "browser": {"allow_no_sandbox": True},
    }
    config["browser"].update(extra.pop("browser", {}))
    config.update(extra)
    return config
