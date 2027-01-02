"""The switch that puts every click through the tasting.

One key in the proxy's config file, `taste_clicks`. Off, or absent, and this
module decides nothing at all: a click is judged by the gate exactly as it was
before this file existed. On, and every `browser_click` stops here on its way
to the approval page, and the reason a person reads comes from here instead of
from the gate.

Two things this deliberately does not do.

It never turns a refusal into a question. `decide` is handed the gate's own
decision and gives it straight back when that decision blocks. A tasting that
could talk the gate out of a block would be a way around every rule the gate
has, and the tasting is not a rule - it is a description of one button.

It never takes `browser_click` off the policy's `always_ask` list, which is
where the review asked for it to be taken off. The list stays, and a click
that reaches the gate with the switch off still asks a person because of it.
The cost of that is one line of dead reasoning when the switch is on; the cost
of the other way round is a click forwarded with nobody asked, the first time
this key is misspelled in a config file. The reason a person sees is this
module's either way, because `decide` replaces it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from proxy.gate import ASK, BLOCK, Decision
from proxy.which_button import (
    Button,
    Place,
    not_a_plain_left_click,
    page_url_in,
    read_one_button,
    the_agents_page,
    where_is_it,
)

# The key in the proxy's config file, and the one tool it governs.
TASTE_CLICKS = "taste_clicks"
CLICK_TOOL = "browser_click"

# What a person reads when the tasting has said nothing about this click. In
# this step that is every click: the switch is built and the tasting is not
# called yet. After it is called this is what is left for the case the review
# asked to be spelled out - the tasting could not start at all - and a click
# still asks a person and still says why.
NOT_LOOKED_AT = "the tasting has not looked at this click"

# What a person reads when the guard has no browser to look with: no door, or
# a door that broke between the gate's decision and this one.
COULD_NOT_LOOK = "the guard could not look at the button the agent named"

# And when the agent named nothing to press. @playwright/mcp requires `target`,
# so this is a call that should not have got here at all.
NOTHING_NAMED = "the agent named no element to press"

# What a person reads when the page is not showing the same thing any more.
# A block and not another question: the person answered about one button, and
# the thing in that place is no longer the one they were shown.
CHANGED_AFTER = "the page changed after the guard looked at the button"

# Written into logs/calls.jsonl for the calls the guard makes itself, so a call
# of the guard's never reads as one of the agent's.
THE_GUARD = "guard"

# The name this seam writes into the audit log as the one that decided. It is
# only the last word when a person is never asked; the approval page overwrites
# it with "human", "timeout" or "gate", which is the point of asking.
DECIDED_BY = "tasting"


class Clicks:
    """The switch, and the one decision it makes about one click."""

    def __init__(self, on: bool) -> None:
        self.on = on

    @classmethod
    def from_config(cls, config: dict[str, Any]) -> Clicks:
        """Read the switch. Anything but a true `taste_clicks` is off."""
        return cls(config.get(TASTE_CLICKS) is True)

    def mine(self, tool_name: str) -> bool:
        """Does this call stop here? Only a click, and only with the switch on."""
        return self.on and tool_name == CLICK_TOOL

    async def decide(
        self,
        decision: Decision,
        decided_by: str,
        *,
        arguments: dict | None = None,
        looking: Looking | None = None,
    ) -> tuple[Decision, str, Look | None]:
        """What happens to one click, given what the gate said about it.

        A block is given back untouched. Anything else becomes a question for a
        person, and the reason is the best thing the guard could learn about
        the button - which is why the look happens here and not after.
        """
        if decision.action == BLOCK:
            return decision, decided_by, None

        arguments = arguments or {}
        not_plain = not_a_plain_left_click(arguments)
        if not_plain is not None:
            return Decision(ASK, not_plain), DECIDED_BY, None

        ref = arguments.get("target")
        if not isinstance(ref, str) or not ref.strip():
            return Decision(ASK, NOTHING_NAMED), DECIDED_BY, None

        if looking is None:
            return Decision(ASK, COULD_NOT_LOOK), DECIDED_BY, None

        look, reason = await looking.at(ref)
        if look is None:
            return Decision(ASK, reason or COULD_NOT_LOOK), DECIDED_BY, None

        return Decision(ASK, NOT_LOOKED_AT), DECIDED_BY, look


@dataclass(frozen=True)
class Look:
    """One look at one button, over both connections the guard has."""

    ref: str
    button: Button
    place: Place
    address: str
    session_id: str


async def _ask_the_tool(call_tool, arguments: dict) -> str:
    result = await call_tool("browser_snapshot", arguments)
    return "\n".join(
        part.text for part in getattr(result, "content", []) if getattr(part, "text", None)
    )


class Looking:
    """The guard's own look at the button the agent named.

    Two connections, and a different kind of trust in each. The tool is asked
    one question - where is this ref - and its answer is read as text a page
    may have written. Everything that is checked comes from the browser
    process over the door's own connection, where no page's script runs.
    """

    def __init__(self, door: Any, call_tool: Callable[[str, dict], Awaitable[Any]]) -> None:
        self.door = door
        self.call_tool = call_tool

    async def at(self, ref: str) -> tuple[Look | None, str | None]:
        answer = await _ask_the_tool(self.call_tool, {"target": ref, "boxes": True})
        try:
            button, reason = read_one_button(answer, ref)
            if button is None:
                return None, reason
            session_id, address = await the_agents_page(self.door, page_url_in(answer))
            if session_id is None:
                return None, address
            place, why = await where_is_it(self.door, session_id, button.box)
            if place is None:
                return None, why
            return Look(ref, button, place, address, session_id), None
        finally:
            # Measured, and the reason this is in a finally: a snapshot with a
            # target REPLACES the tool's stored snapshot with that one
            # element's subtree, and every other ref the agent holds stops
            # resolving until a plain snapshot is taken again. The guard's
            # question must not cost the agent its page.
            await _ask_the_tool(self.call_tool, {})

    async def again(self, look: Look) -> str | None:
        """Is the same thing still in that place? The reason it is not, or None.

        The box is deliberately left out. A page that scrolls by a pixel
        between the question and the answer would fail a box check without
        anything about the button having changed, and the place, the tag, the
        words and the address together say what a person was shown.
        """
        place, why = await where_is_it(self.door, look.session_id, look.button.box)
        if place is None:
            # It moved, or something is on top of it now. Either way the thing
            # the person answered about is not measurably there.
            return CHANGED_AFTER
        was, now = look.place, place
        if (was.place, was.tag, was.words, was.shown_address) != (
            now.place,
            now.tag,
            now.words,
            now.shown_address,
        ):
            return CHANGED_AFTER
        if look.address != (await the_agents_page(self.door, look.address))[1]:
            return CHANGED_AFTER
        return None
