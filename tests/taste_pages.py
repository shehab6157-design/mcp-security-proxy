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
