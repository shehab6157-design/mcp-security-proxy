"""One tasted button, turned into one plain sentence.

Two forms, because two readers can be told different amounts:

  for_a_person   the addresses, the field names and a fixed field's value. A
                 person can read a host name and judge it.
  for_the_agent  counts and a fixed vocabulary, and nothing a page chose: no
                 path, no field name, no value, no host, and never the words on
                 the button. A page that can get text into the agent's context
                 can write the agent's instructions, which is the reason
                 Door._site_for_the_agent exists and the same reasoning here.

Two rules that are easy to break:

  - Nothing is guessed from a word in an address. /pay is reported as /pay,
    never as "a payment" - the tasting measured a request, not a meaning.
  - Nothing is said that was not measured. A press whose answer the page would
    have read says so ("the page may do more"), because the tasting stopped at
    the first step and the sentence must not read as the whole story.

This module imports nothing from door/taste.py; it reads a Button by attribute,
so the shapes stay in one place and there is no import cycle.
"""

from __future__ import annotations

from typing import Any

# Only these two are plainly a read. OPTIONS is the browser asking a site what
# it may send - a step on the way to sending - so it is named by its method
# rather than called a read.
READ_METHODS = ("GET", "HEAD")

MORE_MAY_FOLLOW = "The page may do more after the site answers. That was not tasted."

# What the agent is told, with no text a page chose in it.
MORE_MAY_FOLLOW_FOR_THE_AGENT = "the page may do more after the site answers"

NOTHING_FOR_THE_AGENT = {
    "tasted": "nothing left the page",
    "not sure": "nothing was seen leaving the page",
}


def _site_words(address: str, page: str) -> str:
    """How an address's site is named to a person."""
    if _origin(address) == _origin(page):
        return "this site"
    return _origin(address) or "somewhere this cannot read"


def _origin(address: str) -> str:
    head, separator, rest = address.partition("://")
    if not separator:
        return ""
    return f"{head}://{rest.split('/', 1)[0]}"


def _path(address: str) -> str:
    rest = address.partition("://")[2]
    cut = rest.find("/")
    return rest[cut:].split("?", 1)[0] if cut >= 0 else "/"


def _a_or_an(word: str) -> str:
    return "an" if word[:1].upper() in "AEIOU" else "a"


def _times(one: Any) -> str:
    """How often the very same thing was tried, when it was more than once."""
    if getattr(one, "times", 1) <= 1:
        return ""
    return ", twice" if one.times == 2 else f", {one.times} times"


def _field_words(field: Any) -> str:
    if field.kind == "your data":
        shown = "(your data)"
    elif field.kind == "changes each time":
        shown = "(changes each time)"
    else:
        shown = field.value
    return f"{field.name}={shown}" if field.name else f"a body of {len(field.value)} bytes"


def _request_for_a_person(one: Any, page: str) -> str:
    where = f"{_path(one.address)} on {_site_words(one.address, page)}"

    if one.shown_address and _origin(one.shown_address) + _path(one.shown_address) != _origin(
        one.address
    ) + _path(one.address):
        shown = f"{_path(one.shown_address)} on {_site_words(one.shown_address, page)}"
        return f"Shows {shown} and opens {where}{_times(one)}."

    method = one.method.upper()
    if one.fields:
        what = ", ".join(_field_words(field) for field in one.fields)
        sentence = f"Sends {what} to {where}"
    elif one.opens_a_page:
        return f"Opens {where}{_times(one)}."
    elif method in READ_METHODS:
        sentence = f"Reads {where}"
    else:
        sentence = f"Sends {_a_or_an(method)} {method} request to {where}"

    tail = "" if one.opens_a_page else ", in the background"
    return f"{sentence}{tail}{_times(one)}."


def _other_for_a_person(one: Any, page: str) -> str:
    where = _site_words(one.address, page) if one.address else "somewhere"
    if one.what == "live connection":
        return f"Opens a live connection to {where}. Nothing was sent."
    if one.what == "direct connection":
        return "Opens a direct connection, around every lock. Nothing was sent."
    if one.what == "download":
        return f"Downloads a file from {where}."
    if one.what == "clipboard":
        return "Puts text into the clipboard."
    if one.what == "asks":
        return f"Asks for {one.detail}."
    if one.what == "question in a box":
        asked = f" It asked: {one.detail}" if one.detail else ""
        return f"Asks a question in a {one.kind or 'box'}; the tasting answered yes.{asked}"
    if one.what == "worker":
        return "Starts a helper script."
    if one.what == "new window":
        return f"Opens a new window on {where}. The tasting does not follow one."
    if one.what == "a target lock one could not watch":
        return f"Starts something lock one could not watch, pointed at {where}."
    if one.what == "only lock two":
        return f"Something only lock two saw went to {where}."
    if one.what == "too many to write down":
        return "It tried more things than the tasting writes down."
    if one.what == "sent on a live connection":
        return "Sent something on a live connection."
    return ""


# The phases a thing can be tried in, in the order they happen. The press is
# unprefixed; the other two are named, because a page that sends while a field is
# filled or while it is being closed is doing something a person should hear
# about separately from what the press did.
PRESS = "on the press"
PHASES = ("while the fields were filled", "on the press", "as it was closed")


def _one_for_a_person(one: Any, page: str) -> str:
    if one.what == "request":
        return _request_for_a_person(one, page)
    return _other_for_a_person(one, page)


def what_it_tried(button: Any, page: str) -> list[str]:
    """One sentence for each thing that was tried, grouped by when it happened."""
    said: list[str] = []
    for phase in PHASES:
        of_this_phase = [
            _one_for_a_person(one, page)
            for one in button.tried
            if getattr(one, "when", PRESS) == phase
        ]
        of_this_phase = [sentence for sentence in of_this_phase if sentence]
        if not of_this_phase:
            continue
        if phase == PRESS:
            said.extend(of_this_phase)
        else:
            said.append(phase[0].upper() + phase[1:] + ": " + " ".join(of_this_phase))
    # Anything with a phase this does not know about is still said.
    said.extend(
        sentence
        for sentence in (
            _one_for_a_person(one, page)
            for one in button.tried
            if getattr(one, "when", PRESS) not in PHASES
        )
        if sentence
    )
    return said


# What "nothing" means is not the same for the three results, and saying
# "Nothing left the page" for a button that was never pressed is the one thing
# this must not do: measured from outside, 50 buttons past the limit read as
# harmless that way, and one of them pays.
NOTHING = {
    "tasted": "Nothing left the page.",
    "not sure": "Nothing was seen leaving the page.",
}


def for_a_person(button: Any, page: str) -> str:
    """Everything that was measured about one button, in plain words."""
    said = what_it_tried(button, page)
    if not said:
        nothing = NOTHING.get(button.result)
        # For "not tasted" there is no "nothing" to report at all: the button was
        # not pressed, so the only true thing to say is why.
        said = [nothing] if nothing else []
    if button.more_may_follow:
        said.append(MORE_MAY_FOLLOW)
    if button.why:
        said.append(f"{button.result.capitalize()}: {button.why}.")
    return " ".join(said)


# --------------------------------------------------------------------------
# the agent's form: counts and a fixed vocabulary, and no text a page chose
# --------------------------------------------------------------------------


def _site_for_the_agent(address: str, page: str, task_sites: tuple[str, ...]) -> str:
    origin = _origin(address)
    if origin == _origin(page):
        return "this site"
    if origin in task_sites:
        return "a site of the task"
    return "another site"


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one}" if number == 1 else f"{number} {many}"


def for_the_agent(button: Any, page: str, task_sites: tuple[str, ...] = ()) -> str:
    """The same button, with nothing in it that a page wrote."""
    parts: list[str] = []
    your_data = 0
    for one in button.tried:
        where = _site_for_the_agent(one.address, page, task_sites)
        your_data += sum(1 for field in one.fields if field.kind == "your data")
        if one.what == "request":
            if one.shown_address and _origin(one.shown_address) != _origin(one.address):
                parts.append(f"opens a page on {where}, which is not the site it shows")
            elif one.fields:
                parts.append(
                    f"sends {_count(len(one.fields), 'field', 'fields')} to {where}, "
                    + ("opening a page" if one.opens_a_page else "in the background")
                )
            elif one.opens_a_page:
                parts.append(f"opens a page on {where}")
            elif one.method.upper() in READ_METHODS:
                parts.append(f"reads {where} in the background")
            else:
                # A DELETE with no fields, and a POST whose body could not be
                # read, both used to read as "reads this site in the background".
                # The method itself is never shown: it is a word a page chose.
                parts.append(f"sends a request that is not a read to {where}")
        elif one.what == "live connection":
            parts.append(f"opens a live connection to {where}, and nothing was sent")
        elif one.what == "direct connection":
            parts.append("opens a direct connection, and nothing was sent")
        elif one.what == "download":
            parts.append(f"downloads a file from {where}")
        elif one.what == "clipboard":
            parts.append("puts text into the clipboard")
        elif one.what == "asks":
            parts.append("asks for a permission")
        elif one.what == "question in a box":
            parts.append("asks a question in a box, which the tasting answered yes")
        elif one.what == "worker":
            parts.append("starts a helper script")
        elif one.what == "new window":
            parts.append(f"opens a new window on {where}, which was not followed")
        elif one.what == "a target lock one could not watch":
            parts.append(f"starts something lock one could not watch, pointed at {where}")
        elif one.what == "only lock two":
            parts.append(f"sent something only lock two saw to {where}")
        elif one.what == "too many to write down":
            parts.append("tried more things than the tasting writes down")
        elif one.what == "sent on a live connection":
            parts.append("sent something on a live connection")

    if not parts:
        nothing = NOTHING_FOR_THE_AGENT.get(button.result)
        if nothing:
            parts.append(nothing)
    if your_data:
        parts.append(f"{_count(your_data, 'field holds', 'fields hold')} your data")
    if button.more_may_follow:
        parts.append(MORE_MAY_FOLLOW_FOR_THE_AGENT)
    if button.why:
        parts.append(f"{button.result}: {button.why}")
    return "; ".join(parts)
