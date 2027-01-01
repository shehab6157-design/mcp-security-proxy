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

import unicodedata
from typing import Any

# Only these two are plainly a read. OPTIONS is the browser asking a site what
# it may send - a step on the way to sending - so it is named by its method
# rather than called a read.
READ_METHODS = ("GET", "HEAD")

# How much of one piece of a page's own text a person is shown, and what says it
# was cut.
MOST_CHARACTERS = 60
WAS_CUT = "..."

# Unicode categories that have no business reaching a terminal or a person's
# eye: control characters, the format characters (which include the zero-width
# joiners and the right-to-left overrides that can reorder a line), surrogates,
# private use, and the unassigned.
HIDDEN_CATEGORIES = ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp")

# Anything that could pass for the straight quote this puts round a page's text.
# Measured: words holding U+201D and U+201C came out as Z next page, curly quote,
# Nothing left the page, curly quote, Z - inside the tool's own straight quotes,
# and reading like the tool's own words. The Pi and Pf categories cover the curly
# pairs and the guillemets; these are the rest, which sit in other categories.
OTHER_QUOTE_LOOKALIKES = frozenset(
    "\u201a\u201e"  # low quotation marks, category Ps
    "\u2032\u2033\u2034\u2035\u2036\u2037"  # primes
    "\u301d\u301e\u301f"  # the CJK quotation marks
    "\uff02\uff07"  # fullwidth quotation mark and apostrophe
    "\u02ba\u02bb\u02bc\u02dd"  # modifier letters that look like quotes
    "\u00b4`"  # acute accent and backtick
)

MUST_BE_ESCAPED = frozenset('"\\') | OTHER_QUOTE_LOOKALIKES


def quoted(text: Any, most: int = MOST_CHARACTERS) -> str:
    """One piece of a page's own text, as a person may safely be shown it.

    Every page-chosen piece in a person's sentence goes through here - the words
    on a button, a field name, a fixed value, a path, a host, a method, the
    question in a dialog box, a downloaded file's name - for three reasons,
    each of which was measured from outside as a real line of the tool's output:

      a field named 'nothing. Nothing left the page. x' gave the sentence
          Sends nothing. Nothing left the page. x=1 to /hit/c3
      so the quotes are what tells the tool's own words from the page's;

      words holding a double quote broke the line open, so a quote inside is
          escaped - and so is anything that could pass for one, the curly pairs
          and the primes and the guillemets included;

      words holding ESC[2K ESC[1A reached the terminal raw and erased the line
          above, so control and format characters are dropped rather than shown.

    A long piece is cut, and says it was cut.
    """
    said = str(text)
    # Any run of whitespace, of any kind, becomes one plain space.
    said = " ".join(said.split())
    said = "".join(
        character
        for character in said
        if unicodedata.category(character) not in HIDDEN_CATEGORIES
    )
    if len(said) > most:
        said = said[: most - len(WAS_CUT)] + WAS_CUT
    said = "".join(
        "\\" + character
        if character in MUST_BE_ESCAPED or unicodedata.category(character) in ("Pi", "Pf")
        else character
        for character in said
    )
    return f'"{said}"'


MORE_MAY_FOLLOW = "The page may do more after the site answers. That was not tasted."

# What the agent is told, with no text a page chose in it.
MORE_MAY_FOLLOW_FOR_THE_AGENT = "the page may do more after the site answers"

NOTHING_FOR_THE_AGENT = {
    "tasted": "nothing left the page",
    "not sure": "nothing was seen leaving the page",
}


def _site_words(address: str, page: str) -> str:
    """How an address's site is named to a person.

    "this site" is the tool's own word for it; any other host is the page's, so
    it is quoted like every other piece a page chose.
    """
    if _origin(address) == _origin(page):
        return "this site"
    origin = _origin(address)
    return quoted(origin) if origin else "somewhere this cannot read"


# A WebSocket to the page's own host and port is the page's own site. Comparing
# ws with http made every one of them read as "another site".
AS_GOOD_AS = {"ws": "http", "wss": "https"}


def _origin(address: str) -> str:
    head, separator, rest = address.partition("://")
    if not separator:
        return ""
    return f"{AS_GOOD_AS.get(head.lower(), head)}://{rest.split('/', 1)[0]}"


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
    elif field.kind == "not compared":
        shown = "(not compared)"
    else:
        shown = quoted(field.value)
    if not field.name:
        return f"a body of {len(field.value)} bytes"
    return f"{quoted(field.name)}={shown}"


def _request_for_a_person(one: Any, page: str) -> str:
    where = f"{quoted(_path(one.address))} on {_site_words(one.address, page)}"

    if one.shown_address and _origin(one.shown_address) + _path(one.shown_address) != _origin(
        one.address
    ) + _path(one.address):
        shown = (
            f"{quoted(_path(one.shown_address))} on {_site_words(one.shown_address, page)}"
        )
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
        sentence = f"Sends {_a_or_an(method)} {quoted(method)} request to {where}"

    tail = "" if one.opens_a_page else ", in the background"
    return f"{sentence}{tail}{_times(one)}."


def _other_for_a_person(one: Any, page: str) -> str:
    where = _site_words(one.address, page) if one.address else "somewhere"
    if one.what == "live connection":
        return f"Opens a live connection to {where}. Nothing was sent."
    if one.what == "direct connection":
        return "Opens a direct connection, around every lock. Nothing was sent."
    if one.what == "download":
        named = f" It is called {quoted(one.detail)}." if one.detail else ""
        return f"Downloads a file from {where}.{named}"
    if one.what == "clipboard":
        return f"Puts {quoted(one.detail)} into the clipboard."
    if one.what == "asks":
        return f"Asks for {quoted(one.detail)}."
    if one.what == "question in a box":
        if one.kind == "alert":
            shown = f" It said {quoted(one.detail)}." if one.detail else ""
            return f"Shows a message in a box; the tasting closed it.{shown}"
        asked = f" It asked {quoted(one.detail)}." if one.detail else ""
        box = quoted(one.kind) if one.kind else "box"
        return f"Asks a question in a {box}; the tasting answered yes.{asked}"
    if one.what == "worker":
        return "Starts a helper script."
    if one.what == "new window":
        return f"Opens a new window on {where}. The tasting does not follow one."
    if one.what == "a target lock one could not watch":
        return f"Starts something lock one could not watch, pointed at {where}."
    if one.what == "only lock two":
        # On https this used to be a host and nothing else, because lock two
        # judged a tunnel and then piped bytes. It reads inside one now, so it
        # has a method and an address to say.
        method = (one.method or "").upper()
        if method not in ("", "-", "CONNECT"):
            return (
                f"Sends {quoted(method)} to {quoted(_path(one.address))} on {where}"
                " - only lock two saw it."
            )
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
    """One sentence for each thing that was tried, grouped by when it happened.

    Takes anything with a `tried` list, so the page's own doing - what one copy
    tries with nothing pressed at all - reads the same way one button's does.
    """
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

# When something was taken out of a button because the page does the same thing
# by itself, "nothing left the page" would be a flat claim about a button whose
# request was simply attributed elsewhere.
NOTHING_BEYOND = {
    "tasted": "Nothing left the page beyond what this page also does by itself.",
    "not sure": "Nothing was seen leaving the page beyond what this page also does by itself.",
}
NOTHING_BEYOND_FOR_THE_AGENT = {
    "tasted": "nothing left the page beyond what this page also does by itself",
    "not sure": (
        "nothing was seen leaving the page beyond what this page also does by itself"
    ),
}


def also_called(button: Any) -> str:
    """The other name a button goes by, when the two do not agree.

    An agent reads the aria-label out of a snapshot and a person reads the words
    on the screen, and a page can make those two say different things. Both are
    shown, so a person can see the gap the agent cannot.
    """
    reads = getattr(button, "reads", "")
    if reads and reads != button.says:
        return f"The agent reads it as {quoted(reads)}."
    return ""


def for_a_person(button: Any, page: str) -> str:
    """Everything that was measured about one button, in plain words."""
    said = what_it_tried(button, page)
    if not said:
        which = NOTHING_BEYOND if getattr(button, "taken_out", 0) else NOTHING
        nothing = which.get(button.result)
        # For "not tasted" there is no "nothing" to report at all: the button was
        # not pressed, so the only true thing to say is why.
        said = [nothing] if nothing else []
    if button.more_may_follow:
        said.append(MORE_MAY_FOLLOW)
    other_name = also_called(button)
    if other_name:
        said.append(other_name)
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
            parts.append(
                "shows a message in a box, which the tasting closed"
                if one.kind == "alert"
                else "asks a question in a box, which the tasting answered yes"
            )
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
        which = (
            NOTHING_BEYOND_FOR_THE_AGENT
            if getattr(button, "taken_out", 0)
            else NOTHING_FOR_THE_AGENT
        )
        nothing = which.get(button.result)
        if nothing:
            parts.append(nothing)
    if your_data:
        parts.append(f"{_count(your_data, 'field holds', 'fields hold')} your data")
    if button.more_may_follow:
        parts.append(MORE_MAY_FOLLOW_FOR_THE_AGENT)
    if button.why:
        parts.append(f"{button.result}: {button.why}")
    return "; ".join(parts)
