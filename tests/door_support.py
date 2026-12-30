"""Shared helpers for the door tests.

The one rule these exist to serve: what reached a server is counted by the
server itself, never by the guard. A guard that both decides and reports is
marking its own homework, and the whole point of the 20 cases ported from the
trial is to measure the difference.
"""

from __future__ import annotations

import socket
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
    counter: Counter, tag: str, pages: dict[str, bytes] | None = None, port: int = 0
) -> tuple[ThreadingHTTPServer, str]:
    """An http server on a free port that writes down everything it is asked.

    pages maps a path to the body to answer with; anything else answers 'ok'.
    """
    bodies = pages or {}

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
            if path == "/favicon.ico":
                counter.add(tag, self.command, self.path)
                self.send_response(404)
                self.send_header("content-length", "0")
                self.send_header("connection", "close")
                self.end_headers()
                return
            self._answer(bodies.get(path, b"ok page"))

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
    """A task lock the door can really use.

    The lab fixture's clock is pinned to 21:00 so the gate tests do not depend
    on the hour. The door runs in a real process and reads the real clock, so
    its lock has to be created now, whatever the hour.
    """
    lab.write_task(sites=sites, created=datetime.now(timezone.utc), hours=4)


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
