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
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field

import h11

from door.tickets import address_inside_a_tunnel, authority_of_a_tunnel
from door.rule import READ_METHODS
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

# What is stripped from a request being sent on inside a tunnel: hop-by-hop, but
# not the header that frames the body.
FRAMING_IS_NOT_HOP_BY_HOP = HOP_BY_HOP - {"transfer-encoding"}

READ_SIZE = 65536

# How long close() waits for the connections it has just closed. In Python 3.12
# Server.wait_closed() waits for every open connection, so a page with one
# resource its server holds open made closing the outlet take as long as that
# server cared to hold it - measured, 120 seconds with load_seconds set to 6.
CLOSE_SECONDS = 2.0

# Why a request inside a tunnel was refused. A short fixed list, because a reason
# is read by a person and an agent and must never be text a site chose.
NO_TICKET = "lock one never released it"
RAN_OUT = "its ticket ran out before the browser sent it"
A_BAD_TARGET = "the request target inside the tunnel is not a path"
FRAMED_TWICE = "the request says its length two different ways"
A_BODY_ON_A_READ = "a read carried a body"
NOT_PLAIN_HTTP = "a plain proxy request must be http"
NO_CERTIFICATES = "this outlet cannot be the end of a tunnel"
NOT_TRUSTED = "the certificate is not trusted"
WRONG_NAME = "the certificate is not for this host name"
BAD_DATES = "the certificate has expired or is not yet valid"
NO_TLS = "the site would not start TLS"
NO_KEY = "the browser answered the door's certificate with a TLS alert"
# Not a held request: a note of its own kind. A tunnel that carried no request
# asked for nothing, so it must not be counted against anything.
NOTHING_SAID = "a tunnel was opened and closed with nothing said in it"
MAYBE_NOT_THE_KEY = (
    "tunnels keep closing with nothing said in them and no request has ever been "
    "read inside one: the browser may not be accepting the door's key"
)

# How many quiet tunnels with no request ever read inside it takes before that is
# said. Measured: a healthy door produces a couple as a matter of course, because
# Chrome opens a tunnel for a page load that lock one then holds, so one is no
# evidence at all. With a browser that will not accept the key every tunnel is
# quiet, so three comes round at once.
QUIET_TUNNELS_BEFORE_SAYING = 3
NOT_TLS_AT_ALL = "what came down the tunnel was not TLS"
NO_SITE = "the site could not be reached"
AN_UPGRADE = "an upgrade inside a tunnel is never released"
TOO_EARLY = "bytes arrived before the tunnel was answered"
SHUT = "the tasting door is shut"

# OpenSSL's verify codes for the two date failures. Everything else that fails
# verification is "not trusted"; a name mismatch says so in its own words.
DATE_CODES = (9, 10)


# Returned when the exchange went through but the connection cannot be kept: the
# inner connection lives on and the next released request opens a new one. None
# means the inner connection is finished.
KEEP_NOTHING = "keep nothing"


class SiteRefused(Exception):
    """The real site's certificate did not check out. Carries a fixed reason."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class Upstream:
    """One TLS connection to a real site, kept for a tunnel's life."""

    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    talking: h11.Connection = field(
        default_factory=lambda: h11.Connection(h11.CLIENT)
    )

    def usable(self) -> bool:
        return (
            self.talking.our_state is h11.IDLE
            and self.talking.their_state is h11.IDLE
            and not self.writer.is_closing()
        )

    def ready_again(self) -> bool:
        """Put h11 back to IDLE after a finished exchange, if it can go.

        Without this the connection looks unusable after its first request and a
        fresh one is opened for every single request - measured, 41 handshakes
        to the site instead of 7, and a page that took 1.26 s took 3.08.
        """
        if self.talking.our_state is h11.DONE and self.talking.their_state is h11.DONE:
            self.talking.start_next_cycle()
            return self.usable()
        return False

    def close(self) -> None:
        try:
            self.writer.close()
        except (ConnectionError, OSError, RuntimeError):
            pass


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
        on_note: Callable[[str], None] | None = None,
        host: str = "127.0.0.1",
        certificates=None,
        extra_ca_file: str | None = None,
    ):
        self.tickets = tickets
        # What lock two presents as each site, so it can be the end of a tunnel.
        # None means it still only pipes bytes, as it did before.
        self.certificates = certificates
        # A CA file for the tests' own servers. door/door.py refuses to pass it
        # unless DOOR_TESTING=1.
        self.extra_ca_file = extra_ca_file
        self.read_lock = read_lock
        self.on_held = on_held
        # Notes are not held requests: nothing counts them, nothing tells the
        # agent about them, and they are not in the count of held requests.
        self.on_note = on_note
        self.host = host
        self.quiet_tunnels = 0
        self.requests_read_inside = 0
        self._said_it_may_be_the_key = False
        self.port: int | None = None
        self.is_shut = False
        self._server: asyncio.AbstractServer | None = None
        # Both ends of every tunnel that is piping right now, so shut() can
        # close them. A tunnel removes itself when it ends.
        # Every connection being served right now, so close() can end them
        # rather than wait for whoever is on the other end.
        self._open: set[asyncio.StreamWriter] = set()
        # The Chrome side of every tunnel lock two is reading inside right now,
        # so shut() can end them: a request on a connection opened before the
        # shut must not ride through on it.
        self._inside_tunnels: set[asyncio.StreamWriter] = set()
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
        for inner in list(self._inside_tunnels):
            try:
                inner.close()
            except (ConnectionError, OSError, RuntimeError):
                pass
        self._inside_tunnels.clear()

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

            if self.is_shut and method != "CONNECT":
                self._held(method, target, SHUT)
                await self._refuse(connection, writer)
                return
            # A CONNECT goes on to _tunnel even while shut. It is judged there
            # exactly as always - a tunnel to a host the task does not name is
            # refused unread - and for a site of the task the one request inside
            # is read and written down before it is refused, so that a shut door
            # says WHAT a page tried on https and not merely where to.

            if method == "CONNECT":
                await self._tunnel(connection, reader, writer, target)
                return

            # Before a ticket is spent. A plain proxy request names its own
            # address, and _forward sends it on in plain text to the port in it:
            # measured, "GET https://localhost:8853/plain?token=X" with a cookie
            # and a valid ticket went to 8853 unencrypted, cookie and query and
            # all. Anything that is not plain http belongs in a tunnel.
            if not target.lower().startswith("http://"):
                self._held(method, target, NOT_PLAIN_HTTP)
                await self._refuse(connection, writer)
                return

            if self.tickets.spend(method, target):
                await self._forward(connection, reader, writer, request)
                return

            self._held(
                method,
                target,
                RAN_OUT if self.tickets.ran_out(method, target) else NO_TICKET,
            )
            await self._refuse(connection, writer)
        except asyncio.CancelledError:
            # close() cancelled it. The connection is going either way.
            pass
        except (h11.ProtocolError, OSError, asyncio.IncompleteReadError) as exc:
            # OSError and not ConnectionError: ssl.SSLError is an OSError but not
            # a ConnectionError, so a client writing on a tunnel the door had
            # already closed escaped this and Python printed "Unhandled exception
            # in client_connected_cb" with a traceback.
            log.debug("outlet: %s", type(exc).__name__)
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

        if self.certificates is None:
            # There is no piping path any more. An outlet that cannot be the end
            # of a tunnel refuses every tunnel: the old path let bytes through
            # without a ticket and had no shut check, and nothing but a
            # half-built outlet could reach it.
            self._held("CONNECT", site, NO_CERTIFICATES)
            await self._refuse(connection, writer)
            return

        # Nothing is opened to the site here. Inside the tunnel a connection is
        # made at the first RELEASED request, so a tunnel that carries only
        # refused requests never touches the site at all.
        writer.write(
            connection.send(
                h11.Response(status_code=200, headers=[], reason=b"Connection Established")
            )
        )
        await writer.drain()
        trailing, _ = connection.trailing_data
        if trailing:
            # start_tls cannot take bytes that have already arrived, and guessing
            # what they were is not an option.
            self._held("CONNECT", site, TOO_EARLY)
            return
        await self._inside(reader, writer, host, port, site)

    # -- inside a tunnel ----------------------------------------------------

    def _as_the_site(self, host: str) -> ssl.SSLContext:
        """What lock two presents to Chrome: a certificate for the host it asked for."""
        chain, key_path = self.certificates.files_for(host)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(chain), str(key_path))
        # HTTP/1.1 only, on both sides. h11 is the whole reason the http side is
        # trustworthy and there is no intention of hand-writing HTTP/2 framing.
        context.set_alpn_protocols(["http/1.1"])
        return context

    def _checking_the_site(self) -> ssl.SSLContext:
        """A browser's own check, with nothing turned off."""
        context = ssl.create_default_context()
        if self.extra_ca_file:
            context.load_verify_locations(cafile=self.extra_ca_file)
        context.set_alpn_protocols(["http/1.1"])
        return context

    @staticmethod
    def _why_the_handshake_failed(exc: BaseException) -> str:
        """One of the fixed reasons, and whether it is worth a warning.

        Measured on Chrome 160.0.8195.19, and it is not what the obvious guess
        would be: a Chrome told to accept a DIFFERENT key completes the TLS
        handshake and only then judges the certificate, then closes with nothing
        said. So a browser refusing the door's key does not show up here at all -
        it shows up as NOTHING_SAID, on tunnel after tunnel, which is the signal
        to look for. NO_KEY is kept for a client that really does answer with a
        TLS alert; nothing this Chrome does produces one.

        Measured, the three that do turn up here: a tunnel opened and closed with
        nothing said gives ConnectionResetError with no reason at all; plain HTTP
        where TLS is expected - which is what a ws:// address on an https port is -
        gives SSLError HTTP_REQUEST; rubbish bytes give WRONG_VERSION_NUMBER.
        """
        reason = str(getattr(exc, "reason", "") or "")
        if "ALERT" in reason.upper():
            return NO_KEY
        if isinstance(exc, ssl.SSLError):
            return NOT_TLS_AT_ALL
        return NOTHING_SAID

    @staticmethod
    def _why_the_site_was_refused(exc: Exception) -> str:
        """One of the fixed reasons. Never the library's words, never the site's."""
        if isinstance(exc, ssl.SSLCertVerificationError):
            if exc.verify_code in DATE_CODES:
                return BAD_DATES
            if "hostname mismatch" in str(exc.verify_message or "").lower():
                return WRONG_NAME
            if "Hostname mismatch" in str(exc):
                return WRONG_NAME
            return NOT_TRUSTED
        return NO_TLS

    async def _to_the_site(self, host: str, port: int) -> Upstream:
        """One verified TLS connection to the real site."""
        try:
            reader, writer = await asyncio.open_connection(
                self._dialable(host), port, ssl=self._checking_the_site(),
                server_hostname=self._dialable(host),
            )
        except ssl.SSLError as exc:
            raise SiteRefused(self._why_the_site_was_refused(exc)) from None
        except (OSError, asyncio.TimeoutError):
            # A name that does not resolve, a refused connection, a timeout. The
            # site said nothing about TLS because nothing reached it.
            raise SiteRefused(NO_SITE) from None
        return Upstream(reader=reader, writer=writer)

    @staticmethod
    def _asks_for_an_upgrade(request: h11.Request) -> bool:
        for name, value in request.headers:
            if name.decode("ascii").lower() == "upgrade":
                return True
        return False

    @staticmethod
    def _named(request: h11.Request, wanted: str) -> list[bytes]:
        return [
            value
            for name, value in request.headers
            if name.decode("ascii").lower() == wanted
        ]

    @classmethod
    def _frames_itself_twice(cls, request: h11.Request) -> bool:
        """Both a length and a chunked encoding.

        A site that goes by the length then reads whatever follows it as a second
        request - one the door never saw and never ticketed.
        """
        return bool(cls._named(request, "content-length")) and bool(
            cls._named(request, "transfer-encoding")
        )

    @classmethod
    def _carries_a_body(cls, request: h11.Request) -> bool:
        if cls._named(request, "transfer-encoding"):
            return True
        for value in cls._named(request, "content-length"):
            try:
                if int(value) > 0:
                    return True
            except ValueError:
                return True
        return False

    @staticmethod
    def _expects_to_continue(request: h11.Request) -> bool:
        for name, value in request.headers:
            if name.decode("ascii").lower() == "expect":
                return b"100-continue" in value.lower()
        return False

    async def _inside(self, reader, writer, host: str, port: int, site: str) -> None:
        """Read each request inside the tunnel, and let out only what has a ticket.

        Several requests may share one connection, each spending a ticket of its
        own. Chrome puts five or six requests on a tunnel - measured, 41 requests
        over 7 tunnels - and closing after each would turn that into 41
        handshakes. What matters is that a ticket is checked for EVERY request,
        which the loop does directly; closing the connection is how the http side
        guarantees that, not the property itself.

        After a refusal the connection is closed without the body being read.
        """
        try:
            await writer.start_tls(self._as_the_site(host))
        except (ssl.SSLError, OSError) as exc:
            why = self._why_the_handshake_failed(exc)
            if why == NOTHING_SAID:
                # Nothing was asked for, so there is nothing to hold. Chrome
                # opens and drops tunnels as a matter of course.
                self._a_tunnel_said_nothing()
                return
            # The other two ARE something a client sent: plain HTTP where TLS was
            # expected, or bytes that are not TLS at all. Those are worth a line.
            self._held("CONNECT", site, why)
            if why == NO_KEY:
                log.warning("the browser refused the door's certificate")
            return

        talking = h11.Connection(h11.SERVER)
        upstream: Upstream | None = None
        self._inside_tunnels.add(writer)
        try:
            said_something = False
            while True:
                request = await self._read_request(talking, reader)
                if request is None:
                    if not said_something:
                        self._a_tunnel_said_nothing()
                    return
                said_something = True
                self.requests_read_inside += 1
                method = request.method.decode("ascii")
                target = request.target.decode("ascii", "replace")

                # Before a ticket is so much as looked for. A target that is not
                # a path is not a thing this can build an address from, and
                # trying made it spend other people's tickets: measured,
                # "@localhost:8822/hit/r9" inside a tunnel to localhost:8821
                # spent a ticket minted for https://localhost:8822/hit/r9,
                # because the key drops a user part, and went to 8821. "0/hit/r9b"
                # spent one minted for port 88210. A "#" was sent on with the "#".
                # The held line names the site alone, because there is no address
                # here to name - it used to glue the two together.
                if not target.startswith("/") or "#" in target:
                    self._held(method, site, A_BAD_TARGET)
                    await self._refuse(talking, writer)
                    return

                if self._frames_itself_twice(request):
                    self._held(method, site, FRAMED_TWICE)
                    await self._refuse(talking, writer)
                    return

                if method.upper() in READ_METHODS and self._carries_a_body(request):
                    self._held(method, site, A_BODY_ON_A_READ)
                    await self._refuse(talking, writer)
                    return

                address = address_inside_a_tunnel(host, port, target)

                if self.is_shut:
                    # Read, written down, refused, closed - and nothing is ever
                    # opened to the real site while the door is shut.
                    self._held(method, address, SHUT)
                    await self._refuse(talking, writer)
                    return

                if method == "CONNECT" or self._asks_for_an_upgrade(request):
                    # A ticket for this address must never be able to become a
                    # WebSocket.
                    self._held(method, address, AN_UPGRADE)
                    await self._refuse(talking, writer)
                    return

                if not self.tickets.spend(method, address):
                    self._held(
                        method,
                        address,
                        RAN_OUT if self.tickets.ran_out(method, address) else NO_TICKET,
                    )
                    await self._refuse(talking, writer)
                    return

                fresh = False
                if upstream is not None and not upstream.usable():
                    upstream.close()
                    upstream = None
                if upstream is None:
                    try:
                        upstream = await self._to_the_site(host, port)
                        fresh = True
                    except SiteRefused as refused:
                        self._held(method, address, refused.reason)
                        await self._refuse(talking, writer)
                        return

                kept = await self._through_the_tunnel(
                    talking, reader, writer, request, upstream, host, port, method, fresh
                )
                if kept is None:
                    return
                upstream = None if kept is KEEP_NOTHING else kept
                if (
                    talking.our_state is h11.DONE
                    and talking.their_state is h11.DONE
                ):
                    talking.start_next_cycle()
                else:
                    return
        finally:
            self._inside_tunnels.discard(writer)
            if upstream is not None:
                upstream.close()

    def _a_tunnel_said_nothing(self) -> None:
        """A tunnel whose handshake worked and that carried no request.

        This is NOT a held request and is never written down as one. Chrome opens
        such a tunnel whenever a press starts a page load that lock one then
        holds: the tunnel is made and never used. Counting it against the button
        turned the commonest button there is - a plain link - from "tasted, opens
        /ok on this site" into "not sure", on every https site.

        It is also, measured, what a browser that will not accept the door's key
        looks like: it completes the handshake, judges the certificate and closes
        with nothing said. The difference is not one tunnel against another, it is
        whether ANY request has ever been read inside ANY tunnel since this door
        opened. So that is said once, as one line, and never per tunnel.
        """
        self.quiet_tunnels += 1
        if (
            self.requests_read_inside == 0
            and self.quiet_tunnels >= QUIET_TUNNELS_BEFORE_SAYING
            and not self._said_it_may_be_the_key
        ):
            self._said_it_may_be_the_key = True
            log.warning("%s", MAYBE_NOT_THE_KEY)
            if self.on_note is not None:
                self.on_note(MAYBE_NOT_THE_KEY)

    async def _once_to_the_site(
        self, talking, reader, writer, request, upstream, host, port
    ) -> str:
        """One attempt. 'done', 'stale' if nothing was answered, or 'broken'."""
        # transfer-encoding is hop-by-hop, and lock two is the next hop - but it
        # is also the only thing that says how the body is framed, and h11 will
        # not send a body it has no framing for. Measured: a chunked request body
        # came back as nothing at all with it stripped.
        headers = [
            (name.decode("ascii"), value.decode("latin-1"))
            for name, value in request.headers
            if name.decode("ascii").lower() not in FRAMING_IS_NOT_HOP_BY_HOP | {"host"}
        ]
        # The Host the client sent is the client's to write, and measured: a
        # request with Host: evil.example was sent on to the site with it. It is
        # the tunnel's own host and port, spelled as the address rule spells them,
        # which is what _forward has always done on http.
        headers = [("host", authority_of_a_tunnel(host, port)), *headers]
        answered = False
        try:
            upstream.writer.write(
                upstream.talking.send(
                    h11.Request(method=request.method, target=request.target, headers=headers)
                )
            )
            await self._relay_body(talking, reader, upstream.talking, upstream.writer)
            await upstream.writer.drain()
            answered = await self._relay_answer(
                upstream.talking, upstream.reader, talking, writer, keep_open=True
            )
            return "done" if answered else "stale"
        except (h11.ProtocolError, ConnectionError, OSError) as exc:
            log.debug("inside a tunnel: %s", type(exc).__name__)
            return "broken" if answered else "stale"

    async def _through_the_tunnel(
        self, talking, reader, writer, request, upstream, host, port, method, fresh
    ) -> Upstream | None:
        """Send one released request on. Returns the connection to keep, or None.

        A request goes to the real site at most once. If a connection that was
        already open turns out to have gone stale - nothing answered on it - a
        READ may be sent again on a new one, because a read has no body to send
        twice. Anything else fails rather than risk arriving twice.
        """
        if self._expects_to_continue(request):
            # h11 hands over no body until the expectation is answered, and the
            # site cannot answer it without the request, so lock two does.
            writer.write(talking.send(h11.InformationalResponse(status_code=100, headers=[])))
            await writer.drain()

        how = await self._once_to_the_site(
            talking, reader, writer, request, upstream, host, port
        )
        if how == "done":
            # Kept for the rest of this tunnel's life when it can be; a site that
            # closed after answering simply means the next request opens one.
            return upstream if upstream.ready_again() else KEEP_NOTHING

        may_try_again = (
            how == "stale" and not fresh and method.upper() in READ_METHODS
        )
        upstream.close()
        if not may_try_again:
            return None
        try:
            again = await self._to_the_site(host, port)
        except SiteRefused:
            return None
        how = await self._once_to_the_site(
            talking, reader, writer, request, again, host, port
        )
        if how != "done":
            again.close()
            return None
        return again if again.ready_again() else KEEP_NOTHING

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

    async def _relay_answer(
        self, upstream, upstream_reader, connection, writer, keep_open: bool = False
    ) -> bool:
        """Bring one answer back. Returns whether a response was sent at all."""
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
                            headers=(
                                headers if keep_open else [*headers, ("connection", "close")]
                            ),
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
        return sent_response
