"""MCP Security Proxy — the proxy itself.

Sits between an AI agent (MCP client) and a real downstream MCP server. The
agent is configured to launch this proxy instead of the real server; this
proxy launches the real server itself as a subprocess, writes a hash-chained
audit log entry for every tool call, and - since Phase 8 - decides whether to
forward it at all.

Every call goes to proxy/gate.py first. A blocked call is logged with the
reason it was stopped and answered with an MCP error; the downstream server
never sees it. A call the gate wants a person to confirm waits on the local
Approve / Deny page (proxy/approval.py) and is blocked if nobody answers.

With door: true in the config, the door in door/ is opened before anything
else and the browser's address is put into the downstream arguments in place of
{browser}. If the door cannot open, the downstream tool is not started at all:
a browser tool handed no address starts its own browser, outside the door,
which is the one thing the door exists to prevent. Such a proxy then lists no
tools and blocks every call it is given, with the reason.

stdout belongs to the MCP stdio transport. Nothing here may print to it -
logging goes to stderr, and the approval page is configured not to write to
stdout at all.

Usage:
    python -m proxy.server --config config/proxy_config.yaml
    python -m proxy.server --config config/browser_proxy_config.yaml
"""

from __future__ import annotations

import argparse
import logging
import sys
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import anyio
import yaml
from mcp import ClientSession, types
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from detector.baseline import BASELINE_PATH
from detector.suppression import KNOWN_JOBS_PATH
from door.door import door_for, held_summary
from proxy import gate
from proxy.addresses import APPROVAL_PORT
from proxy.approval import TIMEOUT_SECONDS, ApprovalServer
from proxy.audit_log import HashChainAuditLog
from proxy.clicks import THE_GUARD, Clicks, Looking
from proxy.extract import extract_reasoning_summary, extract_target_resource, payload_size
from proxy.task_lock import TASK_LOCK_PATH, ensure_approval_token

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s proxy %(levelname)s %(message)s",
    stream=sys.stderr,  # stdout is reserved for the MCP stdio transport
)
log = logging.getLogger("mcp_security_proxy")


def load_config(config_path: str | Path) -> dict[str, Any]:
    with open(config_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def safe_decide(
    agent_id: str,
    tool_name: str,
    arguments: Any,
    *,
    payload_size: int,
    task_path: str | Path,
    policy_path: str | Path,
    baseline_path: str | Path,
    known_jobs_path: str | Path,
) -> gate.Decision:
    """gate.decide, but a gate that cannot decide refuses instead of raising.

    An exception out of the gate must never become an unlogged call. Before
    this, an input the gate could not parse left the call unforwarded - which is
    safe - but also left no line in the audit log at all, which is the one
    outcome a tamper-evident log exists to make impossible. Now the failure
    itself is the decision, and it is written down like any other.
    """
    try:
        return gate.decide(
            agent_id,
            tool_name,
            arguments,
            now=datetime.now(timezone.utc),
            payload_size=payload_size,
            task_path=task_path,
            policy_path=policy_path,
            baseline_path=baseline_path,
            known_jobs_path=known_jobs_path,
        )
    except Exception as exc:  # noqa: BLE001 - deliberately everything
        log.exception("the gate raised while deciding %s", tool_name)
        return gate.Decision(
            gate.BLOCK, f"the gate could not decide ({type(exc).__name__}: {exc})"
        )


def with_held(
    result: types.CallToolResult | types.InputRequiredResult, held: list
) -> types.CallToolResult | types.InputRequiredResult:
    """Add one line about requests the door held during this call.

    The method, the site and the reason only. The path, the query and the body
    are the page's own words, and the agent is being told about a request it
    did not know it was making - that is a fact about the door, not content
    from a site.
    """
    line = held_summary(held)
    if not line or not isinstance(result, types.CallToolResult):
        return result
    # A copy rather than a new result: everything else the downstream server
    # said, including its meta, belongs to it and is passed on untouched.
    return result.model_copy(
        update={"content": [*result.content, types.TextContent(type="text", text=line)]}
    )


async def run_proxy(config: dict[str, Any]) -> None:
    agent_id = config["agent_id"]
    downstream_cfg = config["downstream"]
    audit_log = HashChainAuditLog(config.get("log_path", "logs/calls.jsonl"))

    # Where the gate reads its rules from. Overridable in the config file so a
    # test can point a whole proxy at throwaway files.
    task_path = config.get("task_path", TASK_LOCK_PATH)
    policy_path = config.get("policy_path", gate.POLICY_PATH)
    baseline_path = config.get("baseline_path", BASELINE_PATH)
    known_jobs_path = config.get("known_jobs_path", KNOWN_JOBS_PATH)

    # The switch of part 3. Off, or absent, and this decides nothing: a click
    # is judged by the gate alone, exactly as before. On, and every click stops
    # at the approval page with a reason of the tasting's own.
    clicks = Clicks.from_config(config)

    approvals = ApprovalServer(
        ensure_approval_token(),
        port=int(config.get("approval_port", APPROVAL_PORT)),
        timeout_seconds=float(config.get("approval_timeout_seconds", TIMEOUT_SECONDS)),
    )

    # The door, once it is open. Held in a list because handle_call_tool is
    # defined before lifespan runs and has to see whatever lifespan put here.
    door_holder: list[Any] = [None]
    # The downstream session, so the guard can ask the tool a question of its
    # own. Same reason as door_holder: lifespan runs after this is defined.
    session_holder: list[Any] = [None]

    def door_trouble() -> str | None:
        """The reason this proxy may forward nothing, or None if it may.

        Deliberately two fixed sentences. The detail behind them is a Python
        exception carrying local paths - "No such file or directory:
        /home/..." - and the agent is the one party that has no business
        learning the layout of this machine from a refusal. It goes in the
        proxy log instead, where the person running this can read it.
        """
        if not config.get("door"):
            return None
        the_door = door_holder[0]
        if the_door is None:
            return "door: the door could not open"
        if the_door.error:
            return "door: the door broke" if the_door.opened else "door: the door could not open"
        return None

    def looking_for() -> Looking | None:
        """The guard's own way of looking at a button, or None.

        None when there is no browser to look with - no door, or a door that
        broke. A click then asks a person and says that, rather than being
        answered with a guess.
        """
        the_door = door_holder[0]
        if the_door is None or the_door.error or not the_door.opened:
            return None
        downstream = session_holder[0]
        if downstream is None:
            return None

        async def call_tool(name: str, tool_arguments: dict) -> Any:
            """One call the guard makes itself, written down as the guard's.

            Not the agent's: it never passed the gate as the agent's call, and
            a reader of logs/calls.jsonl must be able to tell the two apart.
            """
            result = await downstream.call_tool(name, tool_arguments)
            audit_log.append(
                agent_id=agent_id,
                tool_name=name,
                target_resource=extract_target_resource(name, tool_arguments),
                payload_size=payload_size(tool_arguments),
                reasoning_summary="the guard's own look at the button",
                decision=gate.ALLOW,
                reason="the guard asks which button the agent named",
                decided_by=THE_GUARD,
            )
            return result

        return Looking(the_door, call_tool)

    @asynccontextmanager
    async def lifespan(_server: Server[ClientSession]):
        async with door_for(config) as the_door:
            door_holder[0] = the_door
            if the_door is not None and the_door.error:
                # No downstream server at all. With no browser address the
                # Playwright tool would start its own browser, outside the
                # door, and the agent would be worse off than with no proxy.
                log.error(
                    "the downstream server was not started: %s - this proxy "
                    "lists no tools and blocks every call",
                    the_door.error,
                )
                yield None
                return

            args = list(downstream_cfg.get("args", []))
            if the_door is not None:
                args = [one.replace("{browser}", the_door.cdp_address) for one in args]
            params = StdioServerParameters(
                command=downstream_cfg["command"],
                args=args,
                env=downstream_cfg.get("env"),
            )

            log.info(
                "starting downstream server: %s %s", downstream_cfg["command"], " ".join(args)
            )
            async with stdio_client(params) as (down_read, down_write):
                async with ClientSession(down_read, down_write) as session:
                    await session.initialize()
                    log.info("downstream server initialized")
                    session_holder[0] = session
                    try:
                        yield session
                    finally:
                        session_holder[0] = None

    async def handle_list_tools(
        ctx: ServerRequestContext[ClientSession, Any],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        if ctx.lifespan_context is None:
            log.warning("no tools are offered: %s", door_trouble())
            return types.ListToolsResult(tools=[])
        return await ctx.lifespan_context.list_tools(params=params)

    async def handle_call_tool(
        ctx: ServerRequestContext[ClientSession, Any],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult | types.InputRequiredResult:
        arguments = params.arguments or {}
        meta = dict(params.meta) if params.meta else None
        size = payload_size(arguments)

        def recheck_blocks() -> gate.Decision | None:
            """Re-run every block check, with the clock as it is now.

            Used after a person presses Approve: a call can wait up to a minute
            on the approval page and a task lock can expire inside that window,
            so an approval is not the last word.
            """
            later = datetime.now(timezone.utc)
            return gate.block_checks(
                agent_id,
                params.name,
                arguments,
                gate.signals_for_one_call(
                    agent_id,
                    params.name,
                    size,
                    now=later,
                    baseline_path=baseline_path,
                    known_jobs_path=known_jobs_path,
                ),
                now=later,
                task_path=task_path,
                policy_path=policy_path,
            )

        broken = door_trouble()
        if broken is not None:
            # Every call of this proxy, whatever the tool is called. A proxy
            # whose door is gone has nothing it may forward, and a name that
            # does not start with browser_ is no evidence that it is harmless.
            decision = gate.Decision(gate.BLOCK, broken)
            decided_by = "door"
        else:
            decision = safe_decide(
                agent_id,
                params.name,
                arguments,
                payload_size=size,
                task_path=task_path,
                policy_path=policy_path,
                baseline_path=baseline_path,
                known_jobs_path=known_jobs_path,
            )
            decided_by = "gate"

            looked_at = None
            if clicks.mine(params.name):
                decision, decided_by, looked_at = await clicks.decide(
                    decision,
                    decided_by,
                    arguments=arguments,
                    looking=looking_for(),
                )

            if decision.action == gate.ASK:
                decision, decided_by = await approvals.ask(
                    agent_id=agent_id,
                    tool_name=params.name,
                    arguments=arguments,
                    reason=decision.reason,
                    recheck=recheck_blocks,
                )
                # A person can take a minute on the approval page, and the door
                # can break inside that minute. Approve is not the last word
                # about the gate's rules, and it is not the last word here.
                if decision.action != gate.BLOCK:
                    broken = door_trouble()
                    if broken is not None:
                        decision = gate.Decision(gate.BLOCK, broken)
                        decided_by = "door"
                # And the page itself can change inside that minute. A person
                # answered about one button; if the thing in that place is not
                # measurably the same any more, the answer was about something
                # else, so it is not carried over to this.
                if decision.action != gate.BLOCK and looked_at is not None:
                    looking = looking_for()
                    changed = await looking.again(looked_at) if looking else None
                    if changed is not None:
                        decision = gate.Decision(gate.BLOCK, changed)
                        decided_by = THE_GUARD

        entry = audit_log.append(
            agent_id=agent_id,
            tool_name=params.name,
            target_resource=extract_target_resource(params.name, arguments),
            payload_size=size,
            reasoning_summary=extract_reasoning_summary(params.name, arguments, meta),
            decision=decision.action,
            reason=decision.reason,
            decided_by=decided_by,
        )
        log.info(
            "trace=%s tool=%s target=%s size=%dB decision=%s by=%s reason=%s",
            entry.trace_id,
            params.name,
            entry.target_resource,
            entry.payload_size,
            decision.action,
            decided_by,
            decision.reason,
        )

        if decision.action == gate.BLOCK:
            # Return before the forward. The downstream server never sees this.
            return types.CallToolResult(
                content=[
                    types.TextContent(type="text", text=f"blocked by gate: {decision.reason}")
                ],
                is_error=True,
            )

        the_door = door_holder[0]
        if the_door is not None:
            the_door.start_call()
        try:
            result = await ctx.lifespan_context.call_tool(params.name, arguments)
        finally:
            held = the_door.end_call() if the_door is not None else []

        if isinstance(result, (types.CallToolResult, types.InputRequiredResult)):
            return with_held(result, held)
        raise RuntimeError(
            f"unexpected downstream result type for tool {params.name!r}: {type(result)!r}"
        )

    server: Server[ClientSession] = Server(
        name="mcp-security-proxy",
        version="0.1.0",
        instructions="Audit-logging proxy in front of a downstream MCP server.",
        lifespan=lifespan,
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )

    init_options = server.create_initialization_options()
    async with anyio.create_task_group() as tg:
        await tg.start(approvals.serve)
        if approvals.unavailable:
            # Not fatal: the proxy keeps serving and every "ask" becomes a block.
            log.warning("%s - calls needing a person will be blocked", approvals.unavailable)
        else:
            # Deliberately not the address itself: this log is written on every
            # start, and the whole point of the secret path is that it is not
            # written down anywhere an agent might read. tools.lock_task
            # prints it to the human who ran it.
            log.info(
                "approval page ready on 127.0.0.1:%d - its address is printed by "
                "python -m tools.lock_task",
                approvals.port,
            )

        async with stdio_server() as (agent_read, agent_write):
            await server.run(agent_read, agent_write, init_options)

        tg.cancel_scope.cancel()


def main() -> None:
    parser = argparse.ArgumentParser(description="MCP Security Proxy")
    parser.add_argument(
        "--config",
        default="config/proxy_config.yaml",
        help="Path to the proxy YAML config file",
    )
    args = parser.parse_args()

    config = load_config(args.config)
    anyio.run(run_proxy, config)


if __name__ == "__main__":
    main()
