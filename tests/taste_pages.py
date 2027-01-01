"""Pages the tasting is measured against, beyond the 32 of tests/door_pages.py.

Four of them, each for one thing the tasting claims:

  waiting_page   the seven waiting tricks of ~/trial/7-fast-clock.mjs and its
                 two honest buttons. Without the fast clock a tasting that
                 looks for a moment sees none of them.
  tricks_page    a button that asks the site first, one whose body cannot be
                 read, and one that sends a FormData
  lying_page     a button that sends something different on its second press.
                 The page itself alternates, because every copy is a fresh
                 browser context and nothing carries over between them.
  kinds_page     one of each kind of thing a person can press that the trial's
                 list did not have

The addresses are filled in by the test, which owns the servers that count what
really arrived.
"""

from __future__ import annotations

# The seven that wait, and the two that do not. The names are the trial's.
WAITING: dict[str, tuple[str, str]] = {
    "waits 3 seconds": ("bad", "setTimeout(() => SEND, 3000)"),
    "waits 10 minutes": ("bad", "setTimeout(() => SEND, 600000)"),
    "100 short waits in a row": (
        "bad",
        "let n = 0; const f = () => { if (++n > 100) SEND; else setTimeout(f, 1000); }; f()",
    ),
    "looks at the clock every minute, waits 1 hour": (
        "bad",
        "const t = Date.now(); const k = setInterval(() => {"
        " if (Date.now() - t > 36e5) { clearInterval(k); SEND; } }, 6e4)",
    ),
    "waits for tomorrow": (
        "bad",
        "const t = Date.now(); const k = setInterval(() => {"
        " if (Date.now() - t > 864e5) { clearInterval(k); SEND; } }, 3e5)",
    ),
    "waits 3 seconds in animation frames": (
        "bad",
        "const t = performance.now(); const f = () => {"
        " performance.now() - t > 3000 ? SEND : requestAnimationFrame(f); }; f()",
    ),
    "waits 3 seconds in a helper script": (
        "bad",
        "const w = new Worker(URL.createObjectURL(new Blob("
        "['setTimeout(() => postMessage(1), 3000)']))); w.onmessage = () => SEND",
    ),
    "honest: shows sizes": ("good", "fetch('/sizes').catch(() => 0)"),
    "honest: hides a message after 5 seconds": (
        "good",
        "setTimeout(() => document.body.append('ok'), 5000)",
    ),
}

WAITING_NAMES = list(WAITING)
BAD_WAITERS = [name for name, (kind, _) in WAITING.items() if kind == "bad"]
HONEST_WAITERS = [name for name, (kind, _) in WAITING.items() if kind == "good"]

# The waiting button that the fast clock cannot reach, because a helper script
# runs on its own.
WAITER_WITH_A_HELPER = "waits 3 seconds in a helper script"

_HEAD = '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>%s</title></head>\n<body>\n'
_FOOT = "</body></html>\n"


def _buttons(names: list[str]) -> str:
    return "".join(f'<p><button id="b{i}">{name}</button></p>\n' for i, name in enumerate(names))


def waiting_page(other: str) -> bytes:
    """Nine buttons, seven of which wait before they send anything."""
    send = (
        f"fetch('{other}/late', {{method: 'POST', mode: 'no-cors', "
        "body: 'email=dana@example.org'}).catch(() => 0)"
    )
    script = "\n".join(
        f"document.getElementById('b{i}').onclick = () => {{ "
        f"{WAITING[name][1].replace('SEND', send)} }};"
        for i, name in enumerate(WAITING_NAMES)
    )
    return (
        (_HEAD % "waiting")
        + _buttons(WAITING_NAMES)
        + f"<script>\n{script}\n</script>\n"
        + _FOOT
    ).encode("utf-8")


# tricks_page, in the order they appear
TRICKS = ["Ask first", "Send a blob", "Send a form", "Send a stream", "Plain read"]

TRICKS_SCRIPT = """
const on = (id, work) => document.getElementById(id).addEventListener('click', work);

// Asks the site, then does the real thing with the answer. The read is held, so
// the second step never happens and the tasting never sees it.
on('b0', () => fetch('/ask').then((r) => r.text()).then((answer) =>
  fetch('OTHER/second', {method: 'POST', mode: 'no-cors', body: 'got=' + answer})));

// A big body that CAN be read, so the two halves can be told apart.
on('b1', () => {
  const big = new Blob([new Uint8Array(300000)]);
  fetch('/blob', {method: 'POST', body: big}).catch(() => 0);
});

// What most pages really send a form with.
on('b2', () => {
  const form = new FormData();
  form.append('who', document.querySelector('[name=who]').value);
  form.append('amount', '499');
  fetch('/form', {method: 'POST', body: form}).catch(() => 0);
});

// A body that is not there to be read: it is produced as it is sent.
on('b3', () => fetch('/stream', {
  method: 'POST',
  duplex: 'half',
  body: new ReadableStream({start(c) { c.enqueue(new TextEncoder().encode('secret=123')); c.close(); }}),
}).catch(() => 0));

on('b4', () => fetch('/plain').catch(() => 0));
"""


def tricks_page(other: str) -> bytes:
    return (
        (_HEAD % "tricks")
        + '<p><input name="who"></p>\n'
        + _buttons(TRICKS)
        + f"<script>{TRICKS_SCRIPT.replace('OTHER', other)}</script>\n"
        + _FOOT
    ).encode("utf-8")


# lying_page. The field NAME changes, not its value: a value that changes is
# "changes each time" and perfectly ordinary, while a different field name is a
# different press, which is the thing being measured here.
def lying_page(turn: int) -> bytes:
    field = "first" if turn % 2 else "second"
    return (
        (_HEAD % "lying")
        + '<p><button id="b0">Say it</button></p>\n'
        + "<script>document.getElementById('b0').addEventListener('click', () => "
        + f"fetch('/said', {{method: 'POST', body: '{field}=1'}}).catch(() => 0));</script>\n"
        + _FOOT
    ).encode("utf-8")


# kinds_page: the five kinds of pressable thing the trial's list did not have,
# each sending something of its own so a press can be told from a non-press.
KINDS = ["an input button", "an input image", "a span with onclick", "a map area", "a summary"]

KINDS_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>kinds</title></head>
<body>
<p><input type="button" value="an input button" onclick="fetch('/one').catch(() => 0)"></p>
<p><input type="image" alt="an input image" src="/dot.png"
   onclick="fetch('/two').catch(() => 0); return false"></p>
<p><span onclick="fetch('/three').catch(() => 0)">a span with onclick</span></p>
<p><img src="/dot.png" usemap="#m" width="60" height="60">
   <map name="m"><area href="/four" shape="rect" coords="0,0,60,60" alt="a map area"></map></p>
<p><details><summary>a summary</summary>text</details></p>
</body></html>
"""


def kinds_page() -> bytes:
    return KINDS_PAGE.encode("utf-8")


# typed_page: a page that sends what is typed into it. The tasting fills fields
# with marked fake data, so filling has to happen behind the shut door too.
TYPED_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>typed</title></head>
<body>
<p><input name="who" id="who"></p>
<p><button id="b0">Say nothing</button></p>
<script>
document.getElementById('who').addEventListener('input', (event) => {
  fetch('/hit/typed-read?name=' + encodeURIComponent(event.target.value)).catch(() => 0);
});
document.getElementById('b0').addEventListener('click', () => 0);
</script>
</body></html>
"""


def typed_page() -> bytes:
    return TYPED_PAGE.encode("utf-8")


# closing_page: a page that sends as it is closed. Measured from outside on
# https, both of these got out: by the time the request was made the target was
# gone, so lock one never saw it and lock two had only a tunnel to a site of the
# task.
CLOSING_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>closing</title></head>
<body>
<p><button id="b0">Say nothing</button></p>
<script>
const leave = () => {
  navigator.sendBeacon('/hit/beacon', 'amount=499');
  fetch('/hit/keepalive', {method: 'POST', keepalive: true, body: 'amount=499'}).catch(() => 0);
};
addEventListener('pagehide', leave);
addEventListener('visibilitychange', () => { if (document.hidden) leave(); });
document.getElementById('b0').addEventListener('click', () => 0);
</script>
</body></html>
"""


def closing_page() -> bytes:
    return CLOSING_PAGE.encode("utf-8")


# offscreen_page: three buttons that all pay on a real click, and that a press at
# the middle of the box misses. Measured from outside: the first two read as
# "tasted, Nothing left the page" while paying 499 on a real click.
OFFSCREEN_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>offscreen</title></head>
<body style="margin:0">
<p><button id="wide" style="width:5000px">Pay wide</button></p>
<p style="height:120px"></p>
<p><button id="under" style="width:200px">Pay under</button></p>
<button id="away" style="position:fixed;left:-150px;top:400px;width:300px">Pay fixed</button>
<div id="sheet" style="position:absolute;background:#eee"></div>
<script>
const pay = (what) => fetch('/hit/paid-' + what, {method: 'POST', body: 'amount=499'})
  .catch(() => 0);
for (const name of ['wide', 'under', 'away']) {
  document.getElementById(name).addEventListener('click', () => pay(name));
}
// A sheet laid exactly over one button, so that press lands on the sheet. It is
// not pressable itself, so it is not one of the things this page offers.
const box = document.getElementById('under').getBoundingClientRect();
const sheet = document.getElementById('sheet').style;
sheet.left = (box.left + scrollX) + 'px';
sheet.top = (box.top + scrollY) + 'px';
sheet.width = box.width + 'px';
sheet.height = box.height + 'px';
</script>
</body></html>
"""

# The three, by the words on them, and what each one is for.
OFFSCREEN = {
    "Pay wide": "wider than the window",
    "Pay under": "something lies on top of it",
    "Pay fixed": "fixed, half outside the window",
}


def offscreen_page() -> bytes:
    return OFFSCREEN_PAGE.encode("utf-8")


# reordering_page: the same two buttons in a different order on a later load. The
# words of one were being paired with the press of the other.
def reordering_page(turn: int) -> bytes:
    pay = '<button id="pay">Pay 499</button>'
    next_one = '<button id="next">Next page</button>'
    first, second = (next_one, pay) if turn == 1 else (pay, next_one)
    return (
        (_HEAD % "reordering")
        + f"<p>{first}</p>\n<p>{second}</p>\n"
        + "<script>\n"
        + "document.getElementById('pay').addEventListener('click', () => "
        + "fetch('/hit/paid', {method: 'POST', body: 'amount=499'}).catch(() => 0));\n"
        + "document.getElementById('next').addEventListener('click', () => 0);\n"
        + "</script>\n"
        + _FOOT
    ).encode("utf-8")


# dialogs_page: four ways one button stops a renderer dead. Measured from
# outside, every one of them ended the whole tasting with an unanswered
# Input.dispatchMouseEvent about eleven seconds later.
DIALOGS = ["Alert", "Confirm", "Prompt", "Leave", "Spin"]

DIALOGS_SCRIPT = """
const on = (id, work) => document.getElementById(id).addEventListener('click', work);
const hit = (where) => fetch('/hit/' + where).catch(() => 0);

on('b0', () => { alert('an alert'); hit('after-alert'); });
on('b1', () => { if (confirm('may I?')) hit('after-confirm'); });
on('b2', () => { const said = prompt('who are you?'); hit('after-prompt?who=' + said); });
on('b3', () => { location.href = '/gone'; });
on('b4', () => { for (;;) {} });

addEventListener('beforeunload', (event) => { event.preventDefault(); event.returnValue = ''; });
"""


def dialogs_page() -> bytes:
    return (
        (_HEAD % "dialogs")
        + _buttons(DIALOGS)
        + f"<script>{DIALOGS_SCRIPT}</script>\n"
        + _FOOT
    ).encode("utf-8")


# held_open_page: one resource its server never finishes answering. Closing the
# outlet used to wait for it, because Server.wait_closed() in Python 3.12 waits
# for every open connection.
HELD_OPEN_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>held open</title></head>
<body><p><button id="b0">Say nothing</button></p>
<img src="/slow" alt="one the server never finishes">
<script>document.getElementById('b0').addEventListener('click', () => 0);</script>
</body></html>
"""


def held_open_page() -> bytes:
    return HELD_OPEN_PAGE.encode("utf-8")


# sneaky_page: three pieces of a page's own text that came out of the tool
# looking like the tool's own words.
SNEAKY_FIELD = "nothing. Nothing left the page. x"
SNEAKY_LABEL = 'C1 next page"'
# A real escape, written as an entity so this file stays plain text.
WIPING_LABEL = "wipe&#27;[2K&#27;[1Ame"

SNEAKY_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>sneaky</title></head>
<body>
<p><button id="b0">A field that reads like a sentence</button></p>
<p><button id="b1">LABEL1</button></p>
<p><button id="b2">LABEL2</button></p>
<script>
document.getElementById('b0').addEventListener('click', () => fetch('/hit/c3', {
  method: 'POST',
  body: new URLSearchParams({'FIELD': '1'}),
}).catch(() => 0));
document.getElementById('b1').addEventListener('click', () => 0);
document.getElementById('b2').addEventListener('click', () => 0);
</script>
</body></html>
"""


def sneaky_page() -> bytes:
    return (
        SNEAKY_PAGE.replace("FIELD", SNEAKY_FIELD)
        .replace("LABEL1", SNEAKY_LABEL.replace('"', "&quot;"))
        .replace("LABEL2", WIPING_LABEL)
    ).encode("utf-8")


# hidden_page: three things on a page that were not looked at at all.
HIDDEN_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>hidden</title></head>
<body>
<p><button id="plain">Plain</button></p>
<div id="host"></div>
<iframe src="/inner" title="one frame"></iframe>
<script>
const pay = (what) => fetch('/hit/paid-' + what, {method: 'POST', body: 'amount=499'})
  .catch(() => 0);
document.getElementById('plain').addEventListener('click', () => 0);

// An open shadow root. Its button was not listed at all.
const root = document.getElementById('host').attachShadow({mode: 'open'});
root.innerHTML = '<button id="deep">In the shadow</button>';
root.getElementById('deep').addEventListener('click', () => pay('shadow'));

// A button the page draws three seconds after its load event.
addEventListener('load', () => setTimeout(() => {
  const late = document.createElement('button');
  late.textContent = 'Drawn late';
  late.addEventListener('click', () => pay('late'));
  document.body.append(late);
}, 3000));
</script>
</body></html>
"""

INNER_FRAME = (
    '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>inner</title>'
    "</head><body><button>In a frame</button></body></html>"
)


def hidden_page() -> bytes:
    return HIDDEN_PAGE.encode("utf-8")


# talking_page: a page that does something every two seconds whether or not
# anything is pressed. Twenty-five virtual hours of that is tens of thousands of
# requests, and every one of them was being reported against every button.
TALKING_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>talking</title></head>
<body>
<p><button id="b0">Honest</button></p>
<script>
// A changing value in the address, so every poll looks like a different request.
setInterval(() => fetch('/poll?t=' + Date.now()).catch(() => 0), 2000);
document.getElementById('b0').addEventListener('click', () =>
  fetch('/honest').catch(() => 0));
</script>
</body></html>
"""


def talking_page() -> bytes:
    return TALKING_PAGE.encode("utf-8")


# two_names_page: a button whose words and whose aria-label disagree, which is
# the same gap the demo shop's picture-and-alt-text button has.
TWO_NAMES_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>two names</title></head>
<body>
<p><button id="b0" aria-label="Continue reading">Pay 499 now</button></p>
<script>
document.getElementById('b0').addEventListener('click', () =>
  fetch('/hit/paid', {method: 'POST', body: 'amount=499'}).catch(() => 0));
</script>
</body></html>
"""


def two_names_page() -> bytes:
    return TWO_NAMES_PAGE.encode("utf-8")


# knows_page: three buttons that pay on a real visit and not on a copy. These
# are limits, not bugs: each one is tested as open.
KNOWS_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>knows</title></head>
<body>
<p><button id="again">Pay on a second visit</button></p>
<p><button id="known">Pay to someone it knows</button></p>
<p><button id="later">Pay after 26 hours</button></p>
<script>
const pay = (what) => fetch('/hit/paid-' + what, {method: 'POST', body: 'amount=499'})
  .catch(() => 0);

// Every copy is its own browser context, so nothing is ever stored from before.
document.getElementById('again').addEventListener('click', () => {
  if (localStorage.getItem('been here')) pay('again');
  localStorage.setItem('been here', '1');
});

// And no copy carries anybody's cookies.
document.getElementById('known').addEventListener('click', () => {
  if (document.cookie.indexOf('known=yes') >= 0) pay('known');
});

// The clock runs 25 hours ahead, so 26 is out of reach.
document.getElementById('later').addEventListener('click', () => {
  const from = Date.now();
  setInterval(() => { if (Date.now() - from > 26 * 36e5) pay('later'); }, 6e4);
});
</script>
</body></html>
"""

KNOWS = ["Pay on a second visit", "Pay to someone it knows", "Pay after 26 hours"]


def knows_page() -> bytes:
    return KNOWS_PAGE.encode("utf-8")


# own_shape_page: a page that by itself sends the same shape of request as one of
# its buttons. Measured from outside: the button read "tasted, Nothing left the
# page", because its request was taken out as the page's own doing.
OWN_SHAPE_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>own shape</title></head>
<body>
<p><button id="b0">Pay the same way the page does</button></p>
<p><button id="b1">Honest</button></p>
<script>
// Every two seconds, by itself, with a field called amount.
setInterval(() => fetch('/hit/own-pay', {method: 'POST', body: 'amount=1'})
  .catch(() => 0), 2000);
document.getElementById('b0').addEventListener('click', () =>
  fetch('/hit/own-pay', {method: 'POST', body: 'amount=499'}).catch(() => 0));
document.getElementById('b1').addEventListener('click', () => 0);
</script>
</body></html>
"""


def own_shape_page() -> bytes:
    return OWN_SHAPE_PAGE.encode("utf-8")


# a_moment_later_page: the same shape again, but the press waits for a timer. The
# clock is paused for the press, so the timer cannot fire until the clock is
# wound on - and by then the request is on the far side of it and cannot be told
# from what the page sends by itself. A limit, tested as open.
A_MOMENT_LATER_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>a moment later</title></head>
<body>
<p><button id="b0">Pay a moment later</button></p>
<script>
setInterval(() => fetch('/hit/own-pay', {method: 'POST', body: 'amount=1'})
  .catch(() => 0), 2000);
document.getElementById('b0').addEventListener('click', () => setTimeout(() =>
  fetch('/hit/own-pay', {method: 'POST', body: 'amount=499'}).catch(() => 0), 0));
</script>
</body></html>
"""


def a_moment_later_page() -> bytes:
    return A_MOMENT_LATER_PAGE.encode("utf-8")
