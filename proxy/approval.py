"""The local Approve / Deny page, served at a secret address on 127.0.0.1.

When proxy/gate.py answers "ask", the call stops here and waits. A human opens
the address that tools/lock_task.py printed, sees what the agent wants to do,
and presses Approve or Deny. No answer within 60 seconds blocks the call.

WHY THE ADDRESS IS SECRET
-------------------------
proxy/gate.py's hard rule refuses any call whose arguments name port 8700, on
any host. That stops the agent typing the address. It does NOT stop a page the
task lock allows from sending the browser onward with `location =` or a meta
refresh - the gate never sees that string, because the agent never wrote it.

So the page itself is unguessable: it lives at /<token>, where the token is 32
random bytes made once and kept in ~/.agent-guard/. Every other path is a 404,
"/" included, so a blind redirect onto this port lands on nothing. /docs,
/redoc and /openapi.json are switched off because each would have published the
secret route, which is the one thing the token protects.

The two mechanisms cover different attacks and neither alone is enough: the
hard rule stops the typed address, the secret path stops the redirect.

WHAT THIS PAGE CANNOT DO
------------------------
It escapes every value it shows, because all of it is text the agent chose. But
escaping only stops agent text from breaking the page - it cannot make that text
true. @playwright/mcp 0.0.88's browser_click carries `target` (an element
reference like "e5", meaningless to a human) and `element` (a description the
AGENT wrote). On demo_site/index.html the button that charges 499 is labelled
"Continue reading", so an agent reporting it accurately produces an approval
screen that reads exactly like a harmless one. Hence the standing warning on the
page itself, and hence browser_click being on always_ask rather than trusted.
"""

from __future__ import annotations

import html
import json
import secrets
import socket
from dataclasses import dataclass, field
from typing import Any, Callable

import anyio
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse

from proxy.addresses import APPROVAL_HOST, APPROVAL_PORT
from proxy.gate import ALLOW, BLOCK, Decision

TIMEOUT_SECONDS = 60
MAX_VALUE_CHARS = 2000
REFRESH_SECONDS = 2


@dataclass
class _Pending:
    """One call waiting for a human."""

    request_id: str
    agent_id: str
    tool_name: str
    arguments: Any
    reason: str
    code: str
    event: anyio.Event = field(default_factory=anyio.Event)
    answer: str | None = None
    used: bool = False


class _QuietServer(uvicorn.Server):
    """uvicorn that keeps its hands off the process.

    Server.serve() installs SIGINT and SIGTERM handlers by default. The proxy
    owns this process's signals, so letting the approval page grab them would
    mean Ctrl-C shuts down the page and leaves the proxy running.
    """

    def install_signal_handlers(self) -> None:
        return


def _shorten(value: Any) -> Any:
    """Cut long strings visibly, so nothing can be pushed out of sight."""
    if isinstance(value, str) and len(value) > MAX_VALUE_CHARS:
        return value[:MAX_VALUE_CHARS] + f"... (truncated, {len(value)} characters total)"
    if isinstance(value, dict):
        return {key: _shorten(inner) for key, inner in value.items()}
    if isinstance(value, list):
        return [_shorten(inner) for inner in value]
    return value


class ApprovalServer:
    def __init__(
        self,
        token: str,
        *,
        host: str = APPROVAL_HOST,
        port: int = APPROVAL_PORT,
        timeout_seconds: float = TIMEOUT_SECONDS,
    ) -> None:
        self.token = token
        self.host = host
        self.port = port
        self.timeout_seconds = timeout_seconds
        # Set when the port could not be taken. The proxy keeps running and
        # every ask becomes a block naming this reason.
        self.unavailable: str | None = None
        self._pending: dict[str, _Pending] = {}
        self.app = self._build_app()

    @property
    def address(self) -> str:
        return f"http://{self.host}:{self.port}/{self.token}"

    # ------------------------------------------------------------------
    # serving
    # ------------------------------------------------------------------

    async def serve(self, *, task_status: Any = anyio.TASK_STATUS_IGNORED) -> None:
        """Bind the port ourselves, then hand the socket to uvicorn.

        uvicorn.Server.startup() calls sys.exit(1) when it cannot bind, which
        would raise SystemExit out of the proxy's task group and take the whole
        proxy down - turning "the approval page is unavailable" into "none of
        the agent's tools work". Binding here instead keeps that failure local.

        Failing closed is also right for the uglier reading of a taken port:
        something is already listening on 8700 and it is not this page.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.host, self.port))
            sock.listen(16)
        except OSError as exc:
            sock.close()
            self.unavailable = f"the approval page could not start on port {self.port} ({exc})"
            task_status.started()
            return

        task_status.started()
        config = uvicorn.Config(
            self.app,
            host=self.host,
            port=self.port,
            log_config=None,  # inherit the proxy's logging, which is on stderr
            access_log=False,
            lifespan="off",
        )
        await _QuietServer(config).serve(sockets=[sock])

    # ------------------------------------------------------------------
    # asking
    # ------------------------------------------------------------------

    async def ask(
        self,
        *,
        agent_id: str,
        tool_name: str,
        arguments: Any,
        reason: str,
        recheck: Callable[[], Decision | None] | None = None,
    ) -> tuple[Decision, str]:
        """Wait for a human. Returns (decision, decided_by).

        decided_by is "human" when a person pressed a button, "timeout" when
        nobody did, and "gate" when a rule had the last word anyway.
        """
        if self.unavailable:
            return Decision(BLOCK, f"{reason}; {self.unavailable}"), "gate"

        pending = _Pending(
            request_id=secrets.token_urlsafe(16),
            agent_id=agent_id,
            tool_name=tool_name,
            arguments=arguments,
            reason=reason,
            # The one-time code. Rendered into this call's two forms and
            # nowhere else, so another page cannot forge a press: it cannot
            # read the code (same-origin policy) and cannot guess it.
            code=secrets.token_urlsafe(32),
        )
        self._pending[pending.request_id] = pending

        try:
            with anyio.move_on_after(self.timeout_seconds):
                await pending.event.wait()

            if pending.answer is None:
                return (
                    Decision(BLOCK, f"no answer on the approval page in {self.timeout_seconds:g} seconds"),
                    "timeout",
                )
            if pending.answer == "deny":
                return Decision(BLOCK, "a person denied it on the approval page"), "human"

            # Approved - but a call can wait up to a minute, and a task lock can
            # expire inside that window. An approval is not the last word.
            if recheck is not None:
                again = recheck()
                if again is not None:
                    return Decision(BLOCK, f"approved, but {again.reason}"), "gate"

            return Decision(ALLOW, "a person approved it on the approval page"), "human"
        finally:
            self._pending.pop(pending.request_id, None)

    # ------------------------------------------------------------------
    # the page
    # ------------------------------------------------------------------

    def _build_app(self) -> FastAPI:
        # No /docs, /redoc or /openapi.json: each publishes the secret route.
        app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

        def check_token(token: str) -> None:
            if not secrets.compare_digest(token, self.token):
                raise HTTPException(status_code=404)

        @app.get("/{token}", response_class=HTMLResponse)
        async def page(token: str) -> HTMLResponse:
            check_token(token)
            return HTMLResponse(self.render())

        @app.post("/{token}/decide", response_class=HTMLResponse)
        async def decide(token: str, request: Request) -> HTMLResponse:
            # The form is read by hand, after the token check. Declaring the
            # fields as Form(...) would have FastAPI validate them first, so a
            # POST to any wrong token answered 422 instead of 404 - which
            # confirms the route exists and what shape it takes. Every wrong
            # path must look identical from outside.
            check_token(token)

            form = await request.form()
            request_id = str(form.get("request_id") or "")
            code = str(form.get("code") or "")
            answer = str(form.get("answer") or "")
            if not request_id or not code or not answer:
                return HTMLResponse(self._notice("That form was incomplete."), status_code=400)

            pending = self._pending.get(request_id)
            if pending is None:
                return HTMLResponse(self._notice("That call is no longer waiting."), status_code=409)
            if pending.used or not secrets.compare_digest(code, pending.code):
                # Either a forged press, or the same button pressed twice.
                return HTMLResponse(self._notice("That approval code is not valid."), status_code=403)

            pending.used = True
            pending.answer = "approve" if answer == "approve" else "deny"
            pending.event.set()
            return HTMLResponse(self._notice(f"Recorded: {pending.answer}."))

        return app

    def _notice(self, message: str) -> str:
        return self._shell(f"<p>{html.escape(message)}</p><p><a href='{html.escape('/' + self.token)}'>back</a></p>")

    def _shell(self, body: str) -> str:
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            f"<meta http-equiv='refresh' content='{REFRESH_SECONDS}'>"
            "<title>Approve or deny</title>"
            "<style>body{font-family:system-ui,sans-serif;margin:2rem;max-width:48rem}"
            "pre{background:#f4f4f4;padding:.75rem;overflow-x:auto;white-space:pre-wrap;"
            "word-break:break-all}"
            ".call{border:1px solid #ccc;padding:1rem;margin-bottom:1rem}"
            ".warn{background:#fff6d6;border-left:4px solid #e0a800;padding:.5rem .75rem}"
            "button{font-size:1rem;padding:.4rem 1rem;margin-right:.5rem}</style>"
            f"</head><body>{body}</body></html>"
        )

    def render(self) -> str:
        """The waiting calls. Every value shown is escaped - the agent wrote it."""
        if not self._pending:
            return self._shell("<h1>Approve or deny</h1><p>Nothing is waiting.</p>")

        blocks = ["<h1>Approve or deny</h1>"]
        for pending in list(self._pending.values()):
            if pending.used:
                continue
            arguments = json.dumps(
                _shorten(pending.arguments), indent=2, ensure_ascii=False, default=str, sort_keys=True
            )
            action = html.escape(f"/{self.token}/decide")
            blocks.append(
                "<div class='call'>"
                f"<p><strong>{html.escape(pending.agent_id)}</strong> wants to call "
                f"<strong>{html.escape(pending.tool_name)}</strong></p>"
                f"<p>Why you are being asked: {html.escape(pending.reason)}</p>"
                "<h2>The agent says</h2>"
                f"<pre>{html.escape(arguments)}</pre>"
                "<p class='warn'>Everything above is written by the agent. It may not "
                "describe what the call really does. A button labelled "
                "&quot;Continue reading&quot; can be the button that pays.</p>"
                f"<form method='post' action='{action}' style='display:inline'>"
                f"<input type='hidden' name='request_id' value='{html.escape(pending.request_id)}'>"
                f"<input type='hidden' name='code' value='{html.escape(pending.code)}'>"
                "<input type='hidden' name='answer' value='approve'>"
                "<button type='submit'>Approve</button></form>"
                f"<form method='post' action='{action}' style='display:inline'>"
                f"<input type='hidden' name='request_id' value='{html.escape(pending.request_id)}'>"
                f"<input type='hidden' name='code' value='{html.escape(pending.code)}'>"
                "<input type='hidden' name='answer' value='deny'>"
                "<button type='submit'>Deny</button></form>"
                "</div>"
            )
        return self._shell("".join(blocks))
