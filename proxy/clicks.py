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

from typing import Any

from proxy.gate import ASK, BLOCK, Decision

# The key in the proxy's config file, and the one tool it governs.
TASTE_CLICKS = "taste_clicks"
CLICK_TOOL = "browser_click"

# What a person reads when the tasting has said nothing about this click. In
# this step that is every click: the switch is built and the tasting is not
# called yet. After it is called this is what is left for the case the review
# asked to be spelled out - the tasting could not start at all - and a click
# still asks a person and still says why.
NOT_LOOKED_AT = "the tasting has not looked at this click"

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

    async def decide(self, decision: Decision, decided_by: str) -> tuple[Decision, str]:
        """What happens to one click, given what the gate said about it.

        A block is given back untouched. Anything else becomes a question for a
        person, with the reason this module owns.
        """
        if decision.action == BLOCK:
            return decision, decided_by
        return Decision(ASK, NOT_LOOKED_AT), DECIDED_BY
