"""Lock two: the browser's only way out.

Chrome is started with --proxy-server pointing here, so every http request and
every https tunnel it wants has to come through this listener, in this process.
That is what makes the door fail closed. If the guard is killed while lock one
holds a request paused, Chrome detaches and resumes that request - and finds
this socket gone. Lock one alone would have let it out; this is the measured
difference between the trial's two designs.

The rules are short:

  http     a ticket for exactly this method and address must be waiting.
           Lock one mints one when it releases a request, and it is spent here
           once. No ticket, 403.
  CONNECT  for https only the host name is visible, never the path or the
           method, so a tunnel is judged by host and port alone, against the
           task lock read again for this very request. Port 8700 never.
  anything else   403.

HTTP is read with h11 and never parsed by hand. Every connection carries one
request and is then closed: a kept-alive connection would let a second request
ride in behind the first one's ticket.

shut() is the tasting's. While the door is shut nothing leaves at all - not a
read, not a site of the task, not a request holding a ticket - and the tunnels
that are already open are closed, because Chrome reuses the connection a page
load opened and a second request inside it would never be seen here again.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass

import h11

from proxy.addresses import APPROVAL_PORT, DEFAULT_PORTS, normalize_origin

log = logging.getLogger("mcp_security_proxy.door")

# Headers that belong to one hop and must not be passed on.
HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)

READ_SIZE = 65536

# How long close() waits for the connections it has just closed. In Python 3.12
# Server.wait_closed() waits for every open connection, so a page with one
# resource its server holds open made closing the outlet take as long as that
# server cared to hold it - measured, 120 seconds with load_seconds set to 6.
CLOSE_SECONDS = 2.0


@dataclass(frozen=True)
class Held:
    """One held request, as the agent is allowed to hear about it."""

    method: str
    site: str
    reason: str


class Outlet:
    def __init__(
        self,
        *,
        tickets,
        read_lock: Callable[[], tuple[object, str | None]],
        on_held: Callable[[str, str, str, str], None],
        host: str = "127.0.0.1",
    ):
        self.tickets = tickets
        self.read_lock = read_lock
        self.on_held = on_held
        self.host = host
        self.port: int | None = None
        self.is_shut = False
        self._server: asyncio.AbstractServer | None = None
        # Both ends of every tunnel that is piping right now, so shut() can
        # close them. A tunnel removes itself when it ends.
        self._tunnels: set[tuple[asyncio.StreamWriter, asyncio.StreamWriter]] = set()
        # Every connection being served right now, so close() can end them
        # rather than wait for whoever is on the other end.
        self._open: set[asyncio.StreamWriter] = set()
        # The task serving each of them. asyncio.start_server makes one per
        # connection and does not hand them back, so close() has nothing to
        # cancel without this - and Python then says "Task was destroyed but it
        # is pending" for every connection still being served.
        self._handlers: set[asyncio.Task] = set()

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, self.host, 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    def shut(self) -> None:
        """Let nothing out at all, and end what is already going out."""
        self.is_shut = True
        for one, other in list(self._tunnels):
            for writer in (one, other):
                try:
                    writer.close()
                except (ConnectionError, OSError, RuntimeError):
                    pass
        self._tunnels.clear()

    def unshut(self) -> None:
        self.is_shut = False

    def stop(self) -> None:
        """Close the listening socket now, without waiting for the loop.

        Door._break is synchronous and has to stop being a way out at once,
        not on the next turn of the event loop.
        """
        if self._server is not None:
            self._server.close()

    async def close(self) -> None:
        """Stop listening, end what is still connected, and do not wait for a server.

        Server.wait_closed() waits for every open connection, so a page holding
        one resource open held the whole tasting open with it. The connections
        are ended here first, and the wait after that is bounded.
        """
        if self._server is None:
            return
        self._server.close()
        for writer in list(self._open):
            try:
                writer.close()
            except (ConnectionError, OSError, RuntimeError):
                pass
        self._open.clear()
        for handler in list(self._handlers):
            handler.cancel()
        self._handlers.clear()
        self.shut()
        try:
            async with asyncio.timeout(CLOSE_SECONDS):
                await self._server.wait_closed()
        except TimeoutError:
            log.debug("the outlet still had a connection open after %ss", CLOSE_SECONDS)
        self._server = None

    # -- one connection, one request -------------------------------------

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        connection = h11.Connection(h11.SERVER)
        self._open.add(writer)
        serving = asyncio.current_task()
        if serving is not None:
            self._handlers.add(serving)
        try:
            request = await self._read_request(connection, reader)
            if request is None:
                return
            method = request.method.decode("ascii")
            target = request.target.decode("ascii", "replace")

            if self.is_shut:
                site = self._site_of_a_tunnel(target) if method == "CONNECT" else target
                self._held(method, site, "the tasting door is shut")
                await self._refuse(connection, writer)
                return

            if method == "CONNECT":
                await self._tunnel(connection, reader, writer, target)
                return

            if self.tickets.spend(method, target):
                await self._forward(connection, reader, writer, request)
                return

            self._held(method, target, "lock one never released it")
            await self._refuse(connection, writer)
        except asyncio.CancelledError:
            # close() cancelled it. The connection is going either way.
            pass
        except (h11.ProtocolError, ConnectionError, asyncio.IncompleteReadError) as exc:
            log.debug("outlet: %s", exc)
        finally:
            self._open.discard(writer)
            if serving is not None:
                self._handlers.discard(serving)
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    async def _read_request(self, connection, reader) -> h11.Request | None:
        while True:
            event = connection.next_event()
            if event is h11.NEED_DATA:
                connection.receive_data(await reader.read(READ_SIZE))
                continue
            if isinstance(event, h11.Request):
                return event
            return None

    async def _refuse(self, connection, writer) -> None:
        writer.write(
            connection.send(
                h11.Response(
                    status_code=403,
                    headers=[("content-length", "0"), ("connection", "close")],
                )
            )
        )
        writer.write(connection.send(h11.EndOfMessage()))
        await writer.drain()

    def _held(self, method: str, address: str, reason: str) -> None:
        site = normalize_origin(address) or address.split("/", 1)[0]
        self.on_held(method, address, site, reason)

    # -- https ------------------------------------------------------------

    def _where_a_tunnel_goes(self, target: str) -> tuple[str, int]:
        host, _, port_text = target.rpartition(":")
        return host, int(port_text) if port_text.isdigit() else DEFAULT_PORTS["https"]

    @staticmethod
    def _dialable(host: str) -> str:
        """The host as a socket can take it: an IPv6 host without its brackets.

        Chrome asks for [::1]:8834 and Python's open_connection wants ::1, so a
        tunnel to an IPv6 site was judged allowed and then never connected.
        """
        return host[1:-1] if host.startswith("[") and host.endswith("]") else host

    def _site_of_a_tunnel(self, target: str) -> str:
        """The site a tunnel goes to, spelled the way the task lock spells it.

        Through normalize_origin, and not by building the string here, so the
        two cannot drift: measured, a site named by an IPv6 address was released
        by lock one and refused here, because the task lock holds
        https://::1:8834 - urlparse drops the brackets - while this built
        https://[::1]:8834 and the two never matched. Nothing on that site would
        load at all.
        """
        host, port = self._where_a_tunnel_goes(target)
        return normalize_origin(f"https://{host}:{port}") or f"https://{host.lower()}:{port}"

    async def _tunnel(self, connection, reader, writer, target: str) -> None:
        """A CONNECT tunnel, judged by host and port because that is all there is."""
        host, port = self._where_a_tunnel_goes(target)
        site = self._site_of_a_tunnel(target)

        if port == APPROVAL_PORT:
            self.on_held("CONNECT", site, site, f"the approval page port {APPROVAL_PORT}")
            await self._refuse(connection, writer)
            return

        lock, lock_error = self.read_lock()
        if lock_error is not None or lock is None:
            self.on_held("CONNECT", site, site, f"task lock: {lock_error or 'no task lock'}")
            await self._refuse(connection, writer)
            return
        if site not in lock.sites:
            self.on_held("CONNECT", site, site, "other site")
            await self._refuse(connection, writer)
            return

        try:
            upstream_reader, upstream_writer = await asyncio.open_connection(
                self._dialable(host), port
            )
        except OSError:
            await self._refuse(connection, writer)
            return

        writer.write(
            connection.send(
                h11.Response(status_code=200, headers=[], reason=b"Connection Established")
            )
        )
        await writer.drain()

        # h11 has handed the connection over; anything it had already buffered
        # belongs to the tunnel.
        trailing, _ = connection.trailing_data
        if trailing:
            upstream_writer.write(trailing)
            await upstream_writer.drain()

        both_ends = (writer, upstream_writer)
        self._tunnels.add(both_ends)
        try:
            await asyncio.gather(
                self._pipe(reader, upstream_writer),
                self._pipe(upstream_reader, writer),
                return_exceptions=True,
            )
        finally:
            self._tunnels.discard(both_ends)
        upstream_writer.close()

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(READ_SIZE)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.write_eof()
            except (ConnectionError, OSError, RuntimeError):
                pass

    # -- http ---------------------------------------------------------------

    async def _forward(self, connection, reader, writer, request: h11.Request) -> None:
        """Send a released request on, and bring the answer back."""
        origin = normalize_origin(request.target.decode("ascii", "replace"))
        if origin is None:
            await self._refuse(connection, writer)
            return
        scheme, _, authority = origin.partition("://")
        host, _, port_text = authority.rpartition(":")
        port = int(port_text)

        target = request.target.decode("ascii", "replace")
        path = target.partition("://")[2]
        path = path[path.find("/") :] if "/" in path else "/"

        headers = [
            (name.decode("ascii"), value.decode("latin-1"))
            for name, value in request.headers
            if name.decode("ascii").lower() not in HOP_BY_HOP | {"host"}
        ]
        headers = [("host", authority), *headers, ("connection", "close")]

        try:
            upstream_reader, upstream_writer = await asyncio.open_connection(host, port)
        except OSError:
            writer.write(
                connection.send(
                    h11.Response(
                        status_code=502,
                        headers=[("content-length", "0"), ("connection", "close")],
                    )
                )
            )
            writer.write(connection.send(h11.EndOfMessage()))
            await writer.drain()
            return

        upstream = h11.Connection(h11.CLIENT)
        upstream_writer.write(
            upstream.send(
                h11.Request(method=request.method, target=path, headers=headers)
            )
        )
        await self._relay_body(connection, reader, upstream, upstream_writer)
        await upstream_writer.drain()

        await self._relay_answer(upstream, upstream_reader, connection, writer)
        upstream_writer.close()

    async def _relay_body(self, connection, reader, upstream, upstream_writer) -> None:
        while True:
            event = connection.next_event()
            if event is h11.NEED_DATA:
                connection.receive_data(await reader.read(READ_SIZE))
                continue
            if isinstance(event, h11.Data):
                upstream_writer.write(upstream.send(h11.Data(data=bytes(event.data))))
                continue
            break
        upstream_writer.write(upstream.send(h11.EndOfMessage()))

    async def _relay_answer(self, upstream, upstream_reader, connection, writer) -> None:
        sent_response = False
        while True:
            event = upstream.next_event()
            if event is h11.NEED_DATA:
                data = await upstream_reader.read(READ_SIZE)
                upstream.receive_data(data)
                if not data:
                    break
                continue
            if isinstance(event, h11.InformationalResponse):
                continue
            if isinstance(event, h11.Response):
                headers = [
                    (name.decode("ascii"), value.decode("latin-1"))
                    for name, value in event.headers
                    if name.decode("ascii").lower() not in HOP_BY_HOP
                ]
                writer.write(
                    connection.send(
                        h11.Response(
                            status_code=event.status_code,
                            headers=[*headers, ("connection", "close")],
                            reason=event.reason,
                        )
                    )
                )
                sent_response = True
                continue
            if isinstance(event, h11.Data):
                writer.write(connection.send(h11.Data(data=bytes(event.data))))
                continue
            break

        if sent_response:
            writer.write(connection.send(h11.EndOfMessage()))
        await writer.drain()
