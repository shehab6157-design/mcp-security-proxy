"""Shared helpers for the door tests.

The one rule these exist to serve: what reached a server is counted by the
server itself, never by the guard. A guard that both decides and reports is
marking its own homework, and the whole point of the 20 cases ported from the
trial is to measure the difference.
"""

from __future__ import annotations

import os
import signal
import socket
import threading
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
) -> tuple[ThreadingHTTPServer, str]:
    """An http server on a free port that writes down everything it is asked.

    pages maps a path to the body to answer with; anything else answers 'ok'.
    redirects maps a path to a 302 location, kinds a path to a content type.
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

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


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
