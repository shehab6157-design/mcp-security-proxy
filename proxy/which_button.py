"""Reading the tool's own answer about one button, and trusting none of it.

The guard asks `@playwright/mcp` one question before a click is forwarded:
`browser_snapshot` with `target` set to the ref the agent named and `boxes`
true. The answer names the thing the agent is about to press, and this module
reads it.

Every measurement behind the reading is in README.md under "Which button".
The two that shape this file:

  The name is the page's. A page can put `[ref=e5]` and `[box=1,2,3,4]` inside
  a button's text, and the tool prints them inside the quotes, exactly as a
  real ref and a real box would look:

      - button "Press [ref=e5] me [box=1,2,3,4]" [ref=e4] [box=116,25,203,21]

  So nothing here searches the line for `[ref=`. The quoted name is read first,
  as a quoted string with `\\"` escapes, and only what is left after its closing
  quote is read as attributes. A page's own text can say anything it likes and
  it is never read as a measurement.

  The attributes are not in a fixed order or a fixed set. A link carries
  `[cursor=pointer]` between its ref and its box. So they are scanned, not
  counted off.

And one thing the tool's answer is NOT: an address. The `/url:` line under a
link is the href as the page wrote it - `href="/go?x=1"` comes back as
`go?x=1`, with the leading slash gone. It is kept here as the page's own text,
to be shown to a person in quotes, and the address the guard checks comes from
the browser itself over the door's connection.
"""

from __future__ import annotations

from dataclasses import dataclass

# The arguments of @playwright/mcp 0.0.88's browser_click, measured from its
# own README: element (optional), target (required), doubleClick, button,
# modifiers. The last three are the ones that make a press something other
# than the one plain left click a tasting presses.
PLAIN_BUTTON = "left"


@dataclass(frozen=True)
class Button:
    """One line of the tool's narrowed snapshot, read.

    `name` and `shown_address` are the page's own text. They are never logged
    and never shown to a person except through door.words.quoted.
    """

    role: str
    name: str | None
    ref: str
    box: tuple[float, float, float, float]
    shown_address: str | None


def not_a_plain_left_click(arguments: dict) -> str | None:
    """The reason this press is not one plain left click, or None.

    A tasting presses once, with the left button and no modifier. Anything else
    was not the thing that was tasted, whatever the tasting found, so it asks a
    person instead of leaning on a measurement of a different press.
    """
    if arguments.get("doubleClick"):
        return "the agent asked for a double click, and a tasting presses once"
    pressed = arguments.get("button")
    if pressed is not None and pressed != PLAIN_BUTTON:
        return "the agent asked for a press that is not the left button"
    if arguments.get("modifiers"):
        return "the agent asked for a press with a modifier key held down"
    return None


def _read_quoted(line: str, start: int) -> tuple[str, int] | None:
    """Read a quoted string at `start`. Returns the text and where it ended.

    The tool escapes a quote inside a name as `\\"`, measured: a button reading
    a "quoted" name comes back as "a \\"quoted\\" name".
    """
    if start >= len(line) or line[start] != '"':
        return None
    out: list[str] = []
    i = start + 1
    while i < len(line):
        character = line[i]
        if character == "\\" and i + 1 < len(line):
            out.append(line[i + 1])
            i += 2
            continue
        if character == '"':
            return "".join(out), i + 1
        out.append(character)
        i += 1
    return None


def _attributes(rest: str) -> dict[str, str]:
    """Every `[key=value]` in what is left of the line, after the name."""
    found: dict[str, str] = {}
    i = 0
    while i < len(rest):
        if rest[i] != "[":
            i += 1
            continue
        end = rest.find("]", i)
        if end < 0:
            break
        key, sign, value = rest[i + 1 : end].partition("=")
        if sign:
            found.setdefault(key.strip(), value.strip())
        i = end + 1
    return found


def _box(text: str) -> tuple[float, float, float, float] | None:
    parts = text.split(",")
    if len(parts) != 4:
        return None
    try:
        x, y, width, height = (float(part) for part in parts)
    except ValueError:
        return None
    if width <= 0 or height <= 0:
        return None
    return x, y, width, height


def _the_yaml_block(answer: str) -> list[str] | None:
    """The lines inside the one ```yaml fence of the tool's answer."""
    lines = answer.splitlines()
    try:
        opened = lines.index("```yaml")
    except ValueError:
        return None
    body: list[str] = []
    for line in lines[opened + 1 :]:
        if line.startswith("```"):
            return body
        body.append(line)
    return None


def read_one_button(answer: str, ref: str) -> tuple[Button | None, str | None]:
    """Read the tool's narrowed snapshot. Returns (button, the reason it is not).

    Exactly one element is expected: the one the guard asked about. Its own
    children are allowed and ignored - a button can hold a span and an image -
    but a second element at the top level is not, because then the answer does
    not say which one the agent meant.
    """
    if "### Error" in answer:
        # Measured: a ref the tool cannot resolve comes back as
        # "Error: Ref e9 not found in the current page snapshot."
        return None, "the tool could not find the button the agent named"

    body = _the_yaml_block(answer)
    if not body:
        return None, "the tool said nothing about the button"

    first = body[0]
    if not first.startswith("- "):
        return None, "the tool's answer is not one element"
    indent = len(first) - len(first.lstrip(" "))
    for line in body[1:]:
        if line.strip() and (len(line) - len(line.lstrip(" "))) <= indent:
            return None, "the tool's answer names more than one element"

    line = first[2:]
    cut = 0
    while cut < len(line) and line[cut] not in ('"', "["):
        cut += 1
    role = line[:cut].strip()
    if not role:
        return None, "the tool's answer has no kind of element in it"

    name: str | None = None
    quoted = _read_quoted(line, cut)
    if quoted is not None:
        name, cut = quoted

    found = _attributes(line[cut:])
    if found.get("ref") != ref:
        # Either the tool answered about something else, or the page put a ref
        # where a ref is read. Neither is a thing to guess about.
        return None, "the tool's answer is about a different element"
    box = _box(found.get("box", ""))
    if box is None:
        return None, "the tool gave no box for the button"

    shown: str | None = None
    for child in body[1:]:
        stripped = child.strip()
        if stripped.startswith("- /url:"):
            shown = stripped[len("- /url:") :].strip()
            break

    return Button(role=role, name=name, ref=ref, box=box, shown_address=shown), None


# ---------------------------------------------------------------------------
# where that box is, over the door's own connection
# ---------------------------------------------------------------------------

# How far the tool's box may sit from the browser's own measurement of the same
# element. Measured: the tool prints whole numbers, so a button the browser
# measures at 72.3 x 21 comes back as 72 x 21 and one at 98.2 comes back as 98.
# 1.5 covers the rounding with nothing to spare for a second element.
CLOSE_ENOUGH = 1.5

# What a snapshot of the whole tree costs. Measured on this VM over the door's
# own connection, 37 nodes: 1 ms, against 1 ms for DOM.getDocument with depth
# -1 and pierce true. One call carries every box, the scroll offset, the parent
# of every node, its backendNodeId, its attributes, whether it is in an open
# shadow root, and whether the browser itself calls it clickable - so nothing
# here walks the tree with a command per node.
CAPTURE = {"computedStyles": [], "includeDOMRects": True}


@dataclass(frozen=True)
class Place:
    """Where the button is, as the browser itself describes it.

    `words` and `shown_address` are the page's own text. They are never written
    to a log and never shown to a person except through door.words.quoted.
    """

    place: str
    backend_node_id: int
    tag: str
    words: str
    shown_address: str | None
    the_browser_calls_it_clickable: bool


def _rare(field: dict | None, index: int) -> bool:
    """A DOMSnapshot RareBooleanData: the indexes where the answer is yes."""
    return bool(field) and index in set(field.get("index", ()))


class _Tree:
    """One document of a DOMSnapshot, read by index."""

    def __init__(self, document: dict, strings: list[str]) -> None:
        self.strings = strings
        self.nodes = document["nodes"]
        self.layout = document["layout"]
        self.scroll_x = document.get("scrollOffsetX", 0) or 0
        self.scroll_y = document.get("scrollOffsetY", 0) or 0
        self._shadow: set[int] | None = None
        self.children: dict[int, list[int]] = {}
        for index, parent in enumerate(self.nodes.get("parentIndex", ())):
            self.children.setdefault(parent, []).append(index)

    def word(self, index: int | None) -> str:
        if index is None or index < 0:
            return ""
        return self.strings[index]

    def name_of(self, index: int) -> str:
        return self.word(self.nodes["nodeName"][index])

    def attribute(self, index: int, wanted: str) -> str | None:
        flat = (self.nodes.get("attributes") or [])[index] or []
        for i in range(0, len(flat) - 1, 2):
            if self.word(flat[i]) == wanted:
                return self.word(flat[i + 1])
        return None

    def in_a_shadow_tree(self, index: int) -> bool:
        """Is this node inside a shadow tree?

        Measured, and not what the field's name suggests: DOMSnapshot sets
        shadowRootType on every node *inside* the shadow tree, not on its root,
        and the root itself is not in the node list at all - a button in an
        open shadow root has the host element as its parent. So the crossing is
        where a marked node has an unmarked parent.
        """
        if self._shadow is None:
            self._shadow = set((self.nodes.get("shadowRootType") or {}).get("index", ()))
        return index in self._shadow

    def viewport_box(self, layout_index: int) -> tuple[float, float, float, float]:
        """One layout box, moved from the document to the window.

        Measured, with the page scrolled 1563 px down: the browser puts the
        button at y 925 and the tool prints y -638, and 925 - 1563 is -638. The
        tool's number comes from Element.getBoundingClientRect, which is
        window-relative by definition; DOMSnapshot's bounds are
        document-relative. So the scroll offset comes off, it does not go on.
        """
        x, y, width, height = self.layout["bounds"][layout_index]
        return x - self.scroll_x, y - self.scroll_y, width, height

    def text_under(self, index: int, budget: int = 400) -> str:
        """Every text node under this one, in document order."""
        out: list[str] = []
        stack = [index]
        while stack and budget > 0:
            here = stack.pop(0)
            if self.name_of(here) == "#text":
                said = self.word(self.nodes["nodeValue"][here]).strip()
                if said:
                    out.append(said)
                    budget -= len(said)
            stack.extend(self.children.get(here, ()))
        return " ".join(out)[:400]

    def place_of(self, index: int) -> str:
        """The element's place in the page, as door/taste.py spells one.

        A CSS path of tag plus nth-of-type from the document root, with ' >> '
        where it crosses into an open shadow root - the same form the tasting
        already takes for `only=`.
        """
        steps: list[str] = []
        here = index
        while here > 0:
            parent = self.nodes["parentIndex"][here]
            if parent < 0:
                break
            tag = self.name_of(here)
            if tag.startswith("#"):
                break
            if self.in_a_shadow_tree(here) and not self.in_a_shadow_tree(parent):
                # The host is the parent, and the shadow root between them is
                # not a node here at all, so the step onto the host is the
                # crossing.
                steps.append(tag.lower())
                steps.append(">>")
                here = parent
                continue
            same = [
                brother
                for brother in self.children.get(parent, ())
                if self.name_of(brother) == tag
            ]
            if len(same) > 1:
                steps.append(f"{tag.lower()}:nth-of-type({same.index(here) + 1})")
            else:
                steps.append(tag.lower())
            here = parent
        steps.reverse()
        path = ""
        for step in steps:
            if step == ">>":
                path += " >> "
            elif not path or path.endswith(" "):
                path += step
            else:
                path += f" > {step}"
        return path


def matches(here: tuple[float, float, float, float], there: tuple[float, float, float, float]) -> bool:
    return all(abs(a - b) <= CLOSE_ENOUGH for a, b in zip(here, there))


async def where_is_it(
    door, session_id: str, box: tuple[float, float, float, float]
) -> tuple[Place | None, str | None]:
    """Find the one element the tool's box belongs to. Returns (place, reason).

    Everything here comes from the browser process over the door's own
    connection. No script of the guard's runs in the agent's page, so a page
    that has rewritten its own JS globals changes nothing about this answer.
    """
    answer = await door.command("DOMSnapshot.captureSnapshot", CAPTURE, session_id)
    documents = answer.get("documents") or []
    if not documents:
        return None, "the browser described no page at all"
    strings = answer.get("strings") or []

    hits: list[tuple[int, _Tree, int]] = []
    for number, document in enumerate(documents):
        tree = _Tree(document, strings)
        for layout_index, node_index in enumerate(tree.layout["nodeIndex"]):
            if matches(tree.viewport_box(layout_index), box):
                hits.append((number, tree, node_index))

    if not hits:
        return None, "nothing on the page is where the tool says the button is"
    if len(hits) > 1:
        # Two elements exactly on top of each other: a button under a label, a
        # link wrapped in a span of the same size. Which one the press belongs
        # to is a guess, and a guess is not a measurement.
        return None, "more than one thing on the page is where the button is"

    number, tree, node_index = hits[0]
    if number != 0:
        # Not the page the agent is looking at: a frame, with its own address
        # and its own rules. The tasting works on a page, so this asks.
        return None, "the button is inside a frame of the page"

    nodes = tree.nodes
    return (
        Place(
            place=tree.place_of(node_index),
            backend_node_id=nodes["backendNodeId"][node_index],
            tag=tree.name_of(node_index),
            words=tree.text_under(node_index),
            shown_address=tree.attribute(node_index, "href"),
            the_browser_calls_it_clickable=_rare(nodes.get("isClickable"), node_index),
        ),
        None,
    )


# ---------------------------------------------------------------------------
# which page, and what the tool said its address was
# ---------------------------------------------------------------------------


def page_url_in(answer: str) -> str | None:
    """The `- Page URL:` line of the tool's answer, as the tool wrote it.

    Untrusted twice over: it is the tool's text, and a page can navigate
    between the answer and the next look. It is used for one thing only -
    picking which of the browser's page targets the tool was talking about -
    and the address that is checked against the task lock is the one the
    browser itself holds for that target.
    """
    for line in answer.splitlines():
        if line.startswith("- Page URL:"):
            return line[len("- Page URL:") :].strip()
    return None


async def the_agents_page(door, named: str | None) -> tuple[str, str] | tuple[None, str]:
    """Attach to the page the tool was looking at. Returns (session, address).

    A second session on the same target, alongside the one lock one already
    holds. CDP allows it, and it keeps this reading out of the way of the
    door's own event stream.
    """
    answer = await door.command("Target.getTargets")
    pages = [
        info
        for info in answer.get("targetInfos", [])
        if info.get("type") == "page" and (info.get("url") or "").startswith(("http://", "https://"))
    ]
    if not pages:
        return None, "the browser has no page open"
    if named is not None:
        pages = [info for info in pages if info.get("url") == named] or pages
    if len(pages) > 1:
        # Several tabs on the same address. Nothing here can say which one the
        # tool meant, and pressing in the wrong tab is not a thing to risk.
        return None, "the browser has more than one page that could be this one"
    target = pages[0]
    attached = await door.command(
        "Target.attachToTarget", {"targetId": target["targetId"], "flatten": True}
    )
    return attached["sessionId"], target["url"]
