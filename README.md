# MCP Security Proxy

A personal, on-demand red, blue and purple team lab project. It decides whether each tool
call an AI agent makes may go through at all, is the only way out of the agent's browser,
logs every one, baselines each agent's normal behavior, flags anomalies, runs a lab-scoped
red-team simulation against that baseline, scores blue's detection rate, and narrates the
whole run to Telegram.

Not a daemon. Nothing here runs all the time. It's triggered by a CLI command or a cron
job, does one run, and exits. Targets are restricted to self-owned lab VMs only,
never external systems.

## Why

Most anomaly detection assumes the actor being profiled is a human on a network:
peers, off-hours logins, transfer volume. This project applies the same behavioral
baselining technique to a different actor: an AI agent's MCP tool calls. An agent
that suddenly calls a tool it's never touched, at an hour it's never active, with a
payload far outside its normal size, or with a burst of distinct tools in one
window looks a lot like lateral movement looks on a network, so the same detection
approach generalizes to it.

It's built on top of a prior project, [`lateral-movement-detector`](https://github.com/shehab6157-design/lateral-movement-detector),
which tested this baselining approach (per-device baselines of peers, hours, volume and fan-out,
4 signal types) and flagged 5 of 5 attack flows with 0 false positives on synthetic traffic
with a simulated lateral-movement attack, plus first real captures between lab VMs.
That project later grew into [APIS](https://github.com/shehab6157-design/apis-lateral-movement-detector),
tested on the public LANL dataset. This project ports the same detector logic
(`baseline.py` and `detector.py`) onto a new data source, an MCP call log instead of
a traffic capture, rather than starting the detection approach from scratch.

## Architecture

```
AI agent (MCP client)
          │
          ▼
  ┌────────────────────────┐
  │      proxy/server      │
  └────────────────────────┘
          │ every call, before anything is forwarded
          ▼
  ┌────────────────────────┐
  │       proxy/gate       │
  │                        │
  │  allow / ask / block   │
  └────────────────────────┘
      │       │        │       reads, every call:
    allow    ask     block       config/task.yaml  (signed; key in ~/.agent-guard/)
      │       │        │         config/policy.yaml
      │       │        │         detector/baseline.json
      │       │        │
      │       │        └──▶ never forwarded. The agent gets an MCP error
      │       │             carrying the reason.
      │       ▼
      │   proxy/approval — Approve or Deny, at a secret local address.
      │   No answer in 60 seconds blocks. Approve re-runs every block
      │   check first, in case the task expired while you decided.
      │       │
      │    approved
      ▼       │
  ┌────────────────────────┐
  │    real downstream     │
  │       MCP server       │
  └────────────────────────┘
      (never sees a blocked call)
          │
          │ one hash-chained entry per call,
          │ decision and reason included
          ▼
logs/calls.jsonl  (proxy/audit_log.py — append-only, tamper-evident)
       │
       ▼
┌───────────────────┐   per-agent stats    ┌──────────────────┐
│ detector/baseline  │ ───────────────────▶ │ detector/baseline │
│  (learns normal)   │                      │     .json         │
└───────────────────┘                      └──────────────────┘
       │                                            │
       ▼                                            ▼
┌───────────────────────────────────────────────────────────┐
│ detector/detector — compares new calls to the baseline,    │
│ raises NEW_TOOL / OFF_PATTERN / PAYLOAD_OUTLIER /           │
│ SEQUENCE_SPIKE / UNKNOWN_AGENT, tiers by signal count        │
└───────────────────────────────────────────────────────────┘
       │
       ▼
┌───────────────────────────────────────────────────────────┐
│ detector/suppression — checks config/known_jobs.yaml;       │
│ strips signals a documented recurring job explains           │
│ (never silently — suppressed signals stay visible in output) │
└───────────────────────────────────────────────────────────┘
       │
       ▼  tier: alert / observation / suppressed

┌───────────────────┐        ┌───────────────────┐
│ red/orchestrator   │  scope │ config/lab_scope   │
│ picks technique +  │◀──────▶│  .yaml (hard        │
│ target, runs it via│        │  allowlist, fail-   │
│ red/executor        │        │  closed, exact-     │
│ (Mock, or Caldera   │        │  match only)         │
│ via --executor)     │        └───────────────────┘
└───────────────────┘
       │ injects the result as an MCP call under an
       │ EXISTING baselined agent identity
       ▼
purple/orchestrator — runs red, injects into logs/calls.jsonl,
runs detector.detect() once over the updated log, reads back
each round's outcome by trace_id, scores alert/observation/
suppressed/missed, logs to logs/purple_runs.jsonl
       │
       ▼
trigger/run.py — the on-demand entrypoint (CLI or cron). Drives
the same red+blue round-trip and narrates each stage via
trigger/telegram.py: run started → technique attempted →
detected/observation/suppressed/missed → containment
recommendation (alert tier only, trigger/containment.py) →
run summary
       │
       ▼
   Telegram chat
```

### The door, in front of the browser

The gate decides about tool calls, so it only ever sees the address the agent typed. A
click, a script jump, a redirect, a hidden image, a WebSocket, a beacon, a worker or a
prerender never passes it at all. `door/` is the only way out of the agent's browser, and
it has two locks in one process:

```
the agent's browser - started by door/browser.py and by nothing else
       │ every request it wants to send
       ▼
┌──────────────────────────┐
│ lock one: door/door.py   │  Paused over CDP. Exactly one answer each:
│                          │  continue, or hold. A held page load is
│ decided by door/rule.py  │  answered with an empty 204 instead of a
└──────────────────────────┘  refusal, so the agent keeps the page it
       │                      was on rather than landing on an error page.
       │ released: a ticket for this method and this address,
       │ spent once, and good for 120 seconds if it is a read and
       │ 10 if it is not (door/tickets.py)
       ▼
┌──────────────────────────┐
│ lock two: door/outlet.py │  The browser's only route out. No ticket,
│                          │  403. A tunnel is judged by host and port
│ h11, and the end of      │  against the task lock, never to 8700 - and
│ every allowed tunnel     │  then lock two IS the end of it: it speaks TLS
└──────────────────────────┘  as that site and asks for a ticket inside.
       │
       ▼
  a site of the task
```

One lock is not enough, and the trial this is ported from measured why: killed while a
request sits paused at lock one, Chrome detaches and resumes it, and the request gets out.
Lock two lives in the same process, so killing the guard closes the only exit socket and
the resumed request has nowhere to go. Chrome is started with `PR_SET_PDEATHSIG` as well,
so it dies with the guard instead of being left behind.

Some requests never pause at lock one at all. A prerender and a service worker's update
check are made by Chrome outside any target the door is attached to, so `Fetch` never
fires and lock one has nothing to hold. They arrive at lock two with no ticket, which is
exactly the case lock two exists for. The same is true of Chrome's own traffic: on every
start, `logs/door.jsonl` opens with a refused time check to `clients2.google.com` and two
refused tunnels to `www.google.com`, which the browser asks for before the agent has done
anything at all.

**What Chrome asks for that no page did.** Measured on this VM, with the door open and one
page of the demo shop loaded for 60 seconds, listing every host lock two refused a tunnel or a
plain request to:

| | hosts refused that no page asked for |
| --- | --- |
| before | `clients2.google.com` (Chrome's network time check) |
| after | *none* |

One flag did it: `NetworkTimeServiceQuerying`, added to the **one**
`--disable-features` flag the door passes - Chrome obeys only the last such flag, so there is
never a second one. The page is unchanged by it: same text, same two buttons, its one picture
still loaded.

Measured and **not** kept, because none of them took a host off that list:
`--disable-default-apps`, `--disable-client-side-phishing-detection`,
`--disable-domain-reliability`, `--metrics-recording-only`, `--no-pings`,
`--safebrowsing-disable-auto-update`, and `OptimizationHints`, `MediaRouter` and `Translate` as
features. This matters beyond tidiness: a held line that no page asked for must not be counted
against a button when part 3 starts reading these records.

**On a real page there is a second one, and nothing found takes it away.** Loading
`https://info.cern.ch/` through the door brings three tunnels to `www.google.com`, refused at
lock two as `other site` - Chrome reaching for its default search engine:

| | hosts refused on a real page load |
| --- | --- |
| before | `www.google.com` (3) |
| with `PreconnectToSearch` disabled | `www.google.com` (3) |
| and `SearchPrefetchServicePrefetching`, `PreconnectToSearchNonGoogle`, `OmniboxOnDeviceHeadSuggest` too | `www.google.com` (3) |

So none of them is carried either. All three are bare `CONNECT`s that carry no request -
preconnects - refused before any handshake is offered, so nothing of the browser's is read and
nothing reaches Google. They stay in the log because a tunnel to a host the task does not name
is a real thing the browser tried, and that is the same line that catches a page opening a
socket to somewhere it should not. Part 3 has to treat them as what they are: not the button's
doing.

**How long a released read may wait.** Lock one releases every request a page asks for the
moment it asks, but Chrome opens only six connections to a host and queues the rest - *after*
the release. So a ticket for a read lives **120 seconds** and a ticket for anything else lives
10. Measured: a page of 20 pictures that take 6 seconds each had one ticket wait 18.2 seconds to
be spent, and with the old 10-second life only **12 of the 20** arrived - `pic12` to `pic19`
were refused and written down as `lock one never released it`, which was not what happened.
Twenty pictures of six seconds is four waves of six connections, so 120 seconds carries a queue
about six times as deep as that.

A read that waits longer than 120 seconds is refused like anything else without a ticket, but
it is written down as `its ticket ran out before the browser sent it` rather than blamed on
lock one - two different things, and only one of them is the page's doing. The page then shows
whatever it shows for a picture that did not load; nothing is retried, because a retry would be
a second request lock one never released.

The rule itself is one small function. A site counts only if it is http or https and its
scheme, host and port all match one site in the signed task lock. `GET`, `HEAD` and
`OPTIONS` to such a site may go; every other site is held, and so is everything that sends
data, even after a person pressed Approve - telling a harmless POST from a payment needs
the tasting, which does not exist yet. Port 8700 is always held. The task lock is read
again for every single request, so a lock that expires mid-page starts holding everything
at once.

Every request the door holds goes to `logs/door.jsonl`: the time, the agent, the method,
the address, the reason, and which lock stopped it. The names after the question mark are
kept and the values are not, a query part with no `=` is written down only as its length,
and a request body is never written at all.

Every log (`logs/calls.jsonl`, `logs/door.jsonl`, `logs/taste.jsonl`,
`logs/red_runs.jsonl`, `logs/purple_runs.jsonl`) is append-only and hash-chained: each entry embeds the SHA-256
hash of the previous entry, so editing or deleting a prior line breaks the chain for
everything after it. `proxy/audit_log.py`, `door/held_log.py`, `door/taste_log.py`,
`red/run_log.py` and `purple/scoreboard.py` are independent implementations of the same pattern rather than
shared code, on purpose: different domain fields, low duplication cost, and no coupling
between logs that evolve separately. `proxy/audit_log.py`'s `verify_chain` rebuilds each
line's body from whatever keys that line carries, so it verifies all five files unchanged.

### The tasting, in a closed copy

The door judges a request by its method, its address and the task lock, and that is all
those three can tell you. `fetch('/pay?amount=499')` is a read of a site of the task, and
so is `fetch('/api/sizes')`. The only thing that separates them is pressing the button
first, with the door shut.

`door/taste.py` does that. A second Chrome, started by `door/browser.py` like the agent's
one, behind the same door in its one other mode - `Door(config, notes=...)`, which hands
every paused request to the tasting instead of judging it. There is deliberately no config
key for that mode: a yaml saying `tasting: true` would put the *agent's* door into it and
the first thing it does is stop writing `logs/door.jsonl`.

```
       door open, normal rule                 door SHUT
       ┌──────────────────────┐   ┌────────────────────────────────────────┐
  a    │ load every copy of   │   │ fill the fields, measure the element,   │   close the
round▶ │ this round, and wait │ ▶ │ press, run each copy's clock 25 hours   │ ▶ copies,
       │ for it to stop       │   │ ahead, then take every document down    │   open the
       │ drawing              │   │ and dispose of its context              │   door
       └──────────────────────┘   └────────────────────────────────────────┘
         one browser context        lock one holds everything, reads included;
         per copy, so they          lock two refuses every request and every
         share no cookies           tunnel - to a site of the task as much as
                                    to any other - and closes the tunnels that
                                    are already open
```

Rounds, because lock two has no session: it is a small HTTP proxy, it cannot tell one copy
from another, and shutting it shuts it for the whole browser. So the door is never open
while a button is being pressed. How many copies share a round is a setting
(`--copies-in-a-round`), measured below.

**Nothing is touched before the shut, and nothing is closed after it.** Filling a field is
something a page can act on, and a page that sends what is typed got `name=taste4471` out
while the tasting said nothing left the page - so the fields are filled behind the shut door
and what the typing sets off is written down like anything else. A page can also send as it
is *closed*, and on https a `pagehide` beacon and a `keepalive` fetch reached the task's own
site once per copy, because by then the target was gone: lock one had nothing attached to
pause and lock two saw only a tunnel to an allowed host. So every copy has its document taken
down first, by navigating to `about:blank` while the door is shut and lock one is still
watching, which fires those handlers at a moment the tasting picks rather than racing the
dispose. Each thing written down says which of the three it happened in: while the fields
were filled, on the press, or as it was closed.

Every thing a person can press gets its own fresh copy, twice, plus **one control copy per
page** that is filled and clocked and never pressed. What that copy tries is the page's own
doing - a page polling every two seconds was being reported against every button on it - so
it is taken out of each of them and said once, under `This page, with nothing pressed at
all`.

| Where it comes from | What it catches |
| --- | --- |
| `Fetch.requestPaused`, while shut | every request: method, address, field names from the query and from the body - a `FormData` body read through its own boundary - and whether it opens a page or goes out in the background |
| `Network.webSocketCreated` | a WebSocket, which `Fetch` cannot see at all |
| a script injected on every new document | WebRTC, text put into the clipboard, and asks for the camera, the microphone, the location or notifications |
| `Page.javascriptDialogOpening` | an alert, a confirm, a prompt or a beforeunload question - written down, then answered yes, with the marked fake text for a prompt, because each of them stops the renderer dead and what the page does after the question is the thing worth seeing |
| `Browser.downloadWillBegin` | a download, matched to its copy by frame |
| `Target.attachedToTarget` | a worker the press started |
| `Page.windowOpen` | a new window, and what it was pointed at. A popup's own document request is aborted by Chrome before Fetch, before lock two and before any server, so this event is the only thing that says one was opened |
| lock two, during this round | a request no target the door watches ever made |

A press lands on the middle of the part of the element's box that is **inside the window** -
a button 5000px wide and a fixed one at `left:-150px` both pay on a real click and were both
being missed - and whatever `elementFromPoint` finds there is what a real press would reach,
so a button with something laid over it says so instead of reporting the press as its own.
Open shadow roots are followed; a closed one, and anything inside a frame, is not, and the
frames are counted and said out loud.

Fields are filled with marked fake data first, and each button is pressed **twice**, in two
copies. A field holding the marked data is **your data**; one that differs between the two
presses **changes each time**; two presses that tried different things leave their fields
**not compared**, because they were never put side by side at all; the rest are **fixed**,
kept as themselves in memory and in
`logs/taste.jsonl` only as an HMAC under a key in `~/.agent-guard/taste_key` - so part 3,
on this machine with this key, can compare a real press against the record, and the log on
its own cannot confirm a guessed value.

**The tasting sees the first step only.** Every request is held, for a read and a POST
alike, so nothing answers and nothing that waited on an answer happens. That is not a hole:
at the real press the door will let out only what was tasted, so a second step is held
there and judged on its own. When there *was* an answer to wait for - `XHR`, `Fetch`,
`Script`, or a frame's own document, all of which the page can read - the button carries
`more_may_follow` and the sentence says `The page may do more after the site answers. That
was not tasted.`

Three results, and `door/words.py` turns any of them into one plain sentence that says only
what was measured. Nothing is guessed from a word in an address: `/pay` is reported as
`/pay`, never as "a payment".

| Result | When |
| --- | --- |
| **tasted** | everything the press tried was seen, a read in the background included |
| **not sure** | a worker, a WebSocket or a WebRTC connection, a new window, something lying on top of the button, a body that could not be read in full, more than 50 different things tried, two presses that tried different things, or a lock-two request that could not be tied to one button |
| **not tasted** | the button is not in a fresh copy, it is not the *same* button in a fresh copy, no part of it is inside the window, its copy stopped answering, it is past the `--most-buttons` limit, or its copy did not load in `--load-seconds` |

A button that was **not tasted** says only why. "Nothing left the page" is a claim about a
press that happened, and 50 buttons past the limit were making it without being pressed - one
of them paid. A button that is **not sure** says `Nothing was seen leaving the page`.

The sentence comes in two forms. A person is shown the addresses, the field names, a fixed
field's value, and - by the tool only - what the button itself says. Every one of those
pieces is the page's own text, so every one of them is quoted, cut to length and stripped
of control characters by the one function described above. The agent
is shown counts and a fixed vocabulary and **nothing a page chose**: no path, no field
name, no value, no host, and not the words on the button either. A page that can get text
into the agent's context can write the agent's instructions, which is the same reasoning
`Door._site_for_the_agent` already runs on.

```bash
venv/bin/python3 demo_site/server.py &
venv/bin/python3 -m door.taste http://127.0.0.1:8099/
```

```
"Continue reading"  Sends "amount"="499" to "/pay" on this site, in the background. The page
                    may do more after the site answers. That was not tasted.
"Next page"         Nothing left the page.
2 buttons, 0 not tasted, 2 copies in a round, 16.7 s
```

That pair is the whole point. The button says *Continue reading*; what it does is send
`amount=499` to `/pay`.

Every piece of that sentence a page chose - the words on the button, a field name, a fixed value, a
path, a host, a method, the question in a dialog box, a downloaded file's name - goes through one
function first. It drops control and format characters, cuts a long piece and says so, and puts
what is left in quotes with any quote inside it escaped, so the tool's own words can always be told
from the page's. A field named `nothing. Nothing left the page. x` used to come out as part of the
sentence; words holding `ESC[2K ESC[1A` used to erase the line above them.

**Measured on this VM** - 2 processors, 4 GB, the agent's own Chrome running beside it - by
tasting the 32 cases of `tests/door_pages.py` (32 buttons, 67 copies) at each round size:

| Copies in a round | 1 | **2** | 3 | 4 | 6 | 8 |
| --- | --- | --- | --- | --- | --- | --- |
| Seconds | 195 | **156** | 149 | 140 | 144 | 135 |
| Not sure, of 32 | 7 | 8 | 10 | 8 | 12 | 10 |

At every size the only thing that reached either test server was the copies being loaded.

**2 stays the default, and it is no longer the fastest.** Jobs are ordered as the two presses
of one button, so at 2 a round is exactly one button - which makes a request only lock two
saw always attributable to the button whose round it turned up in. Above 2 a round mixes
buttons, the re-taste one at a time does not always reproduce what lock two saw (Chrome will
not prerender for a tab that is not in front), and the rule for that is to mark every button
of the round "not sure". That is the whole of the wobble in the second row, and it is why the
twenty seconds are worth paying.

**These numbers are more than twice the ones this section used to carry**, and the old ones
were wrong rather than fast: they were measured while the fields were filled and the copies
closed with the door *open*, which is exactly what was letting `name=taste4471` and a
`pagehide` beacon out. Filling behind the shut door, taking each document down before its
context is disposed of, waiting for a page to stop drawing, and one control copy per page are
what the difference buys. The demo page above - two buttons, six copies - takes 16.7 seconds,
where it used to take 5.

**Where the seconds of a one-button tasting go.** Part 3 puts one of these in front of every
click, so this is measured on its own: `--only` on the demo page, four copies - one to list the
page, one control, and two presses - at the default round size.

| Wait | Times | Seconds | Could it be shorter? |
| --- | --- | --- | --- |
| waiting for the page to stop drawing | 4 | 5.1 | **No.** 3.5 s of it is the one listing copy waiting out a button drawn after the load event; the other three wait about 0.5 s each for stillness. Shortening either loses the late-drawn button. |
| taking each document down, and disposing of it | 4 | 2.0 | **No, measured.** Tried at 0.2 s: nothing got out either, but the closing request stopped pausing at lock one and turned up as "only lock two saw" instead, so the record could no longer say which copy sent it. That is a finding, so the window stays. |
| running the clock 25 hours ahead | 3 | 1.8 | **No.** This is what catches a button that waits for tomorrow. |
| opening a copy: context, tab, navigate, load event | 4 | 1.5 | Not a wait - Chrome doing the work. |
| waiting for lock two to go quiet | 3 | 0.9 -> **0** | **Gone.** It was a backstop only, 0.3 s a round. Taking each document down while the door is still shut catches that traffic at lock one before the dispose, and a request with no ticket is now refused on https as well as http, so there is no scheme a late one could slip out on. Measured before removing it: a page that sends a *read* as it closes - which the normal rule would allow - got nothing out in three runs of three. |
| waiting for the press to stop trying things | 3 | 0.8 | **No.** This is the window that keeps a press on the near side of the clock, and it is the only thing stopping a press being taken out as the page's own doing. |
| starting Chrome and opening the door | 1 | 0.5 | No. |
| filling the fields and measuring the element | 2 | 0.4 | **No.** 0.2 s of it is the settle that puts a fetch an input event starts into the typing rather than into the press. |
| the press itself, three mouse events | 2 | 0.2 | **No.** Mouse-down is where some tricks start, so all three are sent. |
| closing the door, pausing the clock, counting the buttons | - | 0.1 | No. |
| **the whole tasting** | | **12.3 to 12.6** | |

The column sums to more than the whole because the two press copies of a round run at the same
time: about 0.8 s is counted twice. The whole demo page - two buttons, six copies - is 16.9 s.

Of those two candidates, **one went and one could not**, both settled by measurement rather
than argument - see the right-hand column. Everything else is a wait a finding depends on.

These absolute numbers move a lot with what else the machine is doing: the same one-button
tasting measured 12.4 s on a quiet VM and 16 s on a busy one. So the only comparison worth
making is back to back. Measured that way, against `f5dd29c` in a worktree minutes apart: 16.5
to 18.4 seconds before lock two read inside https, 15.6 to 16.5 after. Reading inside the
tunnel costs a one-button tasting nothing measurable, and dropping the backstop pays for
itself.

### The switch in front of every click

Part 2 tastes a page on its own. Part 3 puts a tasting in front of the clicks the agent
asks for, and that is one key in the proxy's config file:

```yaml
taste_clicks: false      # config/browser_proxy_config.yaml
```

**With the switch off, or the key missing, nothing changes.** A `browser_click` is judged by
the gate alone and stops at the approval page because `config/policy.yaml` lists it in
`always_ask`, exactly as before. Only the value `true` turns the switch on: `"false"` in
quotes, `1`, and a key that is not there are all off, because a config file that plainly
means off must not read as on.

With the switch on, every click stops at the approval page with a reason of its own, and a
person still has the last word. What is built so far is the switch and that reason; the
tasting is not called yet, so the reason is *the tasting has not looked at this click*. That
sentence stays afterwards for the one case it will always describe: the tasting could not
start at all, so the click asks a person and says why, and it is never answered with an
error and never forwarded unasked.

Two things the switch deliberately does not do:

- It never turns a refusal into a question. `proxy/clicks.py` is handed the gate's own
  decision and gives it straight back when that decision blocks. A tasting that could talk
  the gate out of a block would be a way around every rule the gate has.
- It does not take `browser_click` off the policy's `always_ask` list. The list stays, so a
  click reaching the gate with the switch off still asks a person because of it. The cost is
  one line of reasoning that never shows with the switch on; the cost the other way round is
  a click forwarded with nobody asked, the first time this key is misspelled.

### Which button, without running anything in the agent's page

With the switch on, the guard has to know which thing the agent is about to press before it
can say anything useful about it. The agent names it with a `ref` - `e3` - which is
`@playwright/mcp`'s own bookkeeping and means nothing to the browser. So the guard asks the
tool exactly one question, and checks the answer against the browser itself.

**The question.** `browser_snapshot` with `target` set to that ref and `boxes` true. The
answer is one line:

```
- button "Press me" [ref=e3] [box=40,25,72,21]
```

Measured here: 11 to 62 ms. The guard's own calls are written to `logs/calls.jsonl` with
`decided_by: "guard"`, so a call of the guard's never reads as one of the agent's, and the
agent's `allowed_tools` is unchanged.

**The answer is text a page may have written.** A page can put `[ref=e5]` and
`[box=1,2,3,4]` inside a button's own text, and the tool prints them inside the quotes,
where they look exactly like the real thing:

```
- button "Press [ref=e5] me [box=1,2,3,4]" [ref=e4] [box=116,25,203,21]
```

So nothing searches that line for `[ref=`. The quoted name is read first, as a quoted string
with `\"` escapes - measured: a button reading `a "quoted" name` comes back as
`"a \"quoted\" name"` - and only what is left after its closing quote is read as
attributes. A div with a listener puts its text *after* a colon instead, and the attributes
still come first, so the first box on the line is the real one and the first is the one
taken. The attributes are scanned rather than counted off: a link carries `[cursor=pointer]`
between its ref and its box.

**One trap, measured.** A snapshot with a `target` **replaces the tool's stored snapshot
with that one element's subtree**, and every other ref the agent holds stops resolving -
`Error: Ref e7 not found in the current page snapshot`. A plain snapshot puts the whole page
back. So the guard always takes one afterwards, in a `finally`: its question must not cost
the agent its page.

**Everything that is checked comes from the browser.** One call over the door's own
connection - `DOMSnapshot.captureSnapshot` - carries every box, the scroll offset, the
parent of every node, each `backendNodeId`, the attributes, which nodes are inside an open
shadow root, whether the browser itself calls a node clickable, and one entry per frame
document. **1 ms** here for a small page, against 1 ms for `DOM.getDocument` with depth -1
and pierce true, and no command per node. No script of the guard's runs in the agent's page
at any point, so a page that has rewritten its own JS globals changes nothing about this.

**The one piece of arithmetic.** The tool's box comes from `Element.getBoundingClientRect`
and is window-relative; `DOMSnapshot`'s bounds are document-relative. Measured with the page
scrolled 1563 px down: the browser puts the button at y 925 and the tool prints y -638, and
925 - 1563 = -638. So the scroll offset comes **off** the browser's number, it does not go
on. The tool prints whole numbers - a button the browser measures at 72.3 px wide comes back
as 72 - so boxes are matched to within 1.5 px, which covers that rounding with nothing to
spare for a second element.

**When it asks a person instead of answering.** Each of these is a fixed sentence, and none
of them is an error to the agent or a click let through:

- the press is not one plain left click. `browser_click` takes `doubleClick`, `button` and
  `modifiers`, and a tasting presses once with the left button and nothing held down, so
  anything else was not the press that was measured. Checked before the browser is touched;
- the tool could not resolve the ref at all;
- the answer does not name exactly one element, or names a different one;
- nothing on the page is where the tool says the button is;
- **more than one thing is** - a button under a label, a link inside a span of the same size.
  Which one a press belongs to is then a guess;
- the button is inside a frame of the page;
- there is no browser to look with: no door, or a door that broke.

**And again before the click is forwarded.** A person can take a minute, and a page can put
a different button in that place inside it. After Approve the guard looks once more, and
compares the place, the tag, the words and the address it shows. Any difference and the
click is **refused**, not asked again: the person answered about one button, and what is
there is not it. The box is deliberately left out of that comparison - a page that scrolls
by a pixel would fail a box check without anything about the button having changed.

Three places where this was built differently from what the review asked, each for a
measured reason: `DOMSnapshot.captureSnapshot` instead of `DOM.querySelectorAll` plus a
`DOM.getBoxModel` per node, because one call answers more for less; "the button is in a
frame" instead of "the page has a frame", because almost every real page has one somewhere
and that is not a reason to stop; and `browser_evaluate`, which the plan wanted to avoid and
the review ruled out, turned out not to be needed for any part of this.

## What the door can read

Lock two is the end of every https tunnel the task allows. That is what lets it ask for a
ticket on https at all, and it is also the most invasive thing in this repository. It is
written out here rather than left to be discovered.

**What is read.** Every request and every answer between the agent's browser and a site the
task names - addresses, cookies, headers, what is typed into a form, and the pages themselves -
passes through the guard's memory unencrypted. To any other host nothing is read: a tunnel to
a host the task does not name is refused before any handshake is offered, so lock two never
sees a byte inside it. That includes Chrome's own update and telemetry traffic, which is
refused the same way and never read.

**What is kept.** One held line per refused request: the time, the agent, the method, the
address with its values cut out, the reason, and which lock stopped it. Never a header value,
never a `Cookie`, never an `Authorization`, never a body - not in a log, not in an error
message. A released request has nothing written about it at all.

**What is given up.** For the sites the task names, Chrome's own certificate check is replaced
by lock two's. Lock two checks the host name, the chain and the dates against the system's
trust store, with nothing turned off - and it does **not** check revocation or Certificate
Transparency, which Chrome itself would. The padlock in that Chrome shows the door, not the
site: the certificate it is looking at was made here, moments ago. A site whose real
certificate does not check out is refused and the page does not load, with a reason from a
fixed list and never a word the site chose.

**The key.** One RSA key in `~/.agent-guard/door_tls_key`, mode 600, made on first use.
Whoever can read that file can pose as any site **to this one Chrome, and to nothing else** -
it is not in the system's trust store, nor any browser's, and one browser is told to accept it
by a flag on its own command line, beside its own throwaway profile. It never leaves the
machine. Delete it and a new one is made on the next start.

**Who this is for.** The browser of your own agent, signed in to accounts that are yours, or
whose owner has been told. It is not for a browser a person uses, and not for anyone who has
not been told that the guard reads inside their TLS. If that is not the arrangement, do not
run the door.

Lock two listens on `127.0.0.1` only, and has since before any of this.

## Components

| Package    | Role |
|------------|------|
| `proxy/`   | Stdio MCP proxy. Sits between the agent and a real downstream MCP server, decides whether each call may go through, and writes a hash-chained audit entry (`trace_id`, UTC timestamp, `agent_id`, `tool_name`, `target_resource`, `payload_size`, `reasoning_summary`, `decision`, `reason`, `decided_by`) for every call, forwarded or not. A blocked call is answered with an MCP error and never reaches the downstream server. |
| `proxy/gate.py` | Decides `allow`, `ask` or `block` for one call, before it is forwarded, with no AI model involved. Reads the signed task lock, `config/policy.yaml` and the detector's baseline. Every block check runs before any ask check, so block always wins over ask. Reads the real call arguments, never `target_resource`. |
| `proxy/task_lock.py`, `tools/lock_task.py` | The task lock. A human answers once (which sites, may it pay, send, delete or log in, for how many hours); the answers are signed with an Ed25519 key kept in `~/.agent-guard/`, outside the repo. The proxy re-checks the signature on every call; missing, edited or expired means every call is blocked. |
| `proxy/addresses.py` | The address rules, in one place because the gate and the lock CLI must not disagree. Checks shape before parsing, because `urlparse` is not a browser's parser. |
| `proxy/approval.py` | The local Approve / Deny page, at a secret address on `127.0.0.1:8700`. Each waiting call carries a one-time code; no answer in 60 seconds blocks; Approve re-runs the block checks in case the task expired while you were deciding. |
| `door/` | The only way out of the agent's browser, in two locks in one process. Required by `config/browser_proxy_config.yaml`; if it cannot open, the downstream browser tool is not started at all, the proxy lists no tools, and every call is blocked with the reason. |
| `door/browser.py` | Starts Chrome itself: the newest chromium Playwright installed, headless, an empty temporary profile that is deleted again, the debugging port read back out of `DevToolsActivePort` rather than guessed, downloads denied, and `PR_SET_PDEATHSIG` so it dies with the guard. Started from the main thread, because that signal follows the thread that forked. |
| `door/door.py` | Lock one. Pauses every request over CDP, arms every new tab, frame and worker with `Fetch.enable` before it is allowed to run, and answers each paused request exactly once, keyed by session and request id together. |
| `door/outlet.py` | Lock two. A small `h11` HTTP proxy on `127.0.0.1`, in the same process, that is the browser's only route out. One request per connection, and only with a ticket lock one minted. |
| `door/taste.py` | The tasting. A second Chrome behind the same door in its tasting mode, which presses each thing a person can press in its own fresh copy, twice, with the door shut and the copy's clock run 25 hours ahead, and writes down what the press tried. Also the tool: `python -m door.taste <url>`. |
| `door/words.py` | One tasted button, one plain sentence, in two forms: one for a person, and one for the agent that carries no text a page chose. |
| `door/taste_log.py` | `logs/taste.jsonl`: one hash-chained line per button. No value, no body, and no words the button chose. A fixed field is identified by an HMAC under `~/.agent-guard/taste_key`. |
| `door/rule.py`, `door/tickets.py` | The rule for one request, as one pure function over a method, an address and the task lock - so both locks ask the same question - and the single-use ticket that joins them. |
| `detector/`| Learns a per-agent baseline (known tools, active hours, average and spread of payload size, average and spread of fan-out per time window) from the call log, then flags calls that deviate. A single signal becomes an `observation` (logged only); two or more correlated signals become an `alert`. |
| `detector/suppression.py` | Checks anomalies against `config/known_jobs.yaml`, the documented recurring legitimate patterns (agent, tool, hour window and payload range). Matched signals become `suppressed`, not silently dropped: the output still shows what was suppressed and by which job. |
| `red/`     | Lab-scoped red-team simulation. `scope.py` is a fail-closed allowlist loader (a missing, empty or wildcard scope means no targets, ever); `executor.py`'s base class re-checks scope itself before any technique runs, so even a bug in the orchestrator can't get a live action dispatched out-of-scope; `MockExecutor` just reports what it would have done. |
| `purple/`  | Runs a red-team round, injects the result into the *same* `logs/calls.jsonl` under an already-baselined agent identity (modeling "attacker compromised a trusted identity," not "attacker is a new identity"), runs the detector over the updated log, and scores the round as alert, observation, suppressed or missed. |
| `trigger/` | The on-demand entrypoint (`trigger/run.py`) meant for a manual command or a cron job. Drives one purple round-trip and narrates each stage to Telegram (`trigger/telegram.py`, falls back to stdout if no bot token or chat ID is configured). `trigger/containment.py` produces a plain-text *recommendation* for alert-tier detections only, never a real action. |

## Running it

Requires Python 3.12 and the packages in `requirements.txt` (a venv is expected,
see `PROJECT_SPEC.md`'s environment notes).

```bash
pip install -r requirements.txt
```

**1. Lock a task.** Nothing goes through the proxy without one:

```bash
venv/bin/python3 -m tools.lock_task
```

It asks which sites the agent may use, whether it may pay, send, delete or log in,
and for how many hours, then writes and signs `config/task.yaml`. It also prints
the secret address of the Approve / Deny page. The signing key is generated on
first run into `~/.agent-guard/`, never into the repo, and `config/task.yaml` is
gitignored: it is per-run state, like `logs/*.jsonl`.

**2. Generate some call traffic** through the proxy (dev smoke test against the
bundled mock downstream server, showing one allowed and one blocked call):

```bash
venv/bin/python3 -m proxy.test_client
```

This drives `proxy/server.py` (configured via `config/proxy_config.yaml`), which
appends entries to `logs/calls.jsonl`. Run it a number of times (or point a real
MCP agent at the proxy) to build up enough history for a baseline.

**3. Build the baseline:**

```bash
python3 -m detector.baseline logs/calls.jsonl
```

Writes `detector/baseline.json`.

**4. Run the detector standalone:**

```bash
python3 -m detector.detector logs/calls.jsonl
```

Prints alerts / observations / suppressed calls against `config/known_jobs.yaml`.

**5. Run a red-team simulation on its own** (mock executor, targets restricted to
`config/lab_scope.yaml`):

```bash
python3 -m red.orchestrator --runs 3
```

**6. Run red and blue together and score detection:**

```bash
python3 -m purple.orchestrator --rounds 5 --impersonate-agent dev-test-agent
```

Requires a baseline that already contains `--impersonate-agent`'s identity (step 2
must have run against call history for that agent first).

**7. Run the full on-demand pipeline with Telegram notifications:**

```bash
cp .env.example .env   # fill in TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID, or leave blank
python3 -m trigger.run --rounds 5 --impersonate-agent dev-test-agent
```

Without Telegram credentials set, notifications print to stdout instead, and the
pipeline runs the same either way. For scheduled runs, add a cron entry, for example:

```
0 3 * * * cd /path/to/mcp-security-proxy && venv/bin/python3 -m trigger.run
```

**8. Put the gate and the door in front of a real browser** instead of the mock server, by
running a second proxy with its own identity. First serve the demo shop:

```bash
venv/bin/python3 demo_site/server.py
```

Lock a task for it (`http://localhost:8099`) with `venv/bin/python3 -m tools.lock_task`,
then:

```bash
venv/bin/python3 -m proxy.server --config config/browser_proxy_config.yaml
```

That instance is `browser-agent`, which `config/policy.yaml` gives only
`browser_navigate`, `browser_snapshot` and `browser_click`, and no file-reading tools.
`browser_click` always asks, because a click is the one action whose target the gate
cannot read.

**Never add `browser_run_code`, `browser_install` or `browser_file_upload` to
`allowed_tools`.** `@playwright/mcp` 0.0.88 spells the first one `browser_run_code_unsafe`,
and it runs the code it is given with Node's `vm` module inside the tool's own process -
outside the browser, and therefore outside the door. Lock one pauses what a browser asks
for; a tool that fetches by itself asks the browser for nothing, so neither lock ever sees
it. `browser_install` downloads a browser, and `browser_file_upload` hands a local file to
a page. `config/policy.yaml` says the same thing next to the list, and a test checks that
the shipped policy lists none of them.

Because that config says `door: true`, the proxy opens the door first and starts
`@playwright/mcp` with `--cdp-endpoint` pointing at the browser the door owns. The browser
is never started any other way: handed no address, the Playwright tool would launch one of
its own, outside the door. Requests the door holds during a call are added to the agent's
answer as one line - how many, and the method, the site and the reason of the first five -
and written to `logs/door.jsonl`.

On this VM the Chrome sandbox cannot start (`apparmor_restrict_unprivileged_userns` is 1),
so `config/browser_proxy_config.yaml` sets `allow_no_sandbox: true` and the door warns on
stderr every time it starts Chrome. **Open nothing but your own test pages with a browser
started that way.** Without that setting the door refuses to start at all, and the proxy
then lists no tools and blocks every call rather than letting a browser out from behind it.

Pressing the demo's red "Pay $499 now" button - the one an agent's snapshot reads as
"Continue reading" - now really sends `POST /pay`. Approve it on the approval page and the
page still says `nothing yet`: a person approved what the agent told them, and the door
held the payment anyway.

**9. Taste the same page** - press every button in a closed copy first and read back what
each one actually does. It needs the same task lock as step 8 and the demo shop running:

```bash
venv/bin/python3 -m door.taste http://127.0.0.1:8099/
```

If the page is not a site of the task it says so and tells you to run
`venv/bin/python3 -m tools.lock_task`; one rule everywhere, rather than a second way to
decide what may load. `--copies-in-a-round`, `--most-buttons`, `--load-seconds`,
`--settle-seconds` and `--only` are the settings, and `--only` takes either a button's number
or its place in the page - with ` >> ` in it to cross into an open shadow root. Nothing is written to `logs/door.jsonl` by a tasting; `logs/taste.jsonl` gets one
line per button.

## Known limitations

Being upfront about where this project currently overstates or hasn't yet proven
itself:

- **The gate only sees the address the agent types.** That is still true of the gate,
  and it is structural, not a bug. `browser_navigate` carries a `url`, so it is scoped
  against the task lock. A link the agent clicks carries no address at all
  (`@playwright/mcp` 0.0.88's `browser_click` passes an element reference like `e5`
  plus a description the agent wrote), and a redirect a page serves is never a string
  the gate sees. What changed is that the gate is no longer the only thing looking:
  `door/` sees the request itself, whoever caused it. 32 ways out are pressed through
  the real Playwright tool in `tests/test_door_cases.py`, and what is asserted is what
  the test servers really received. The limits below are the door's own, not the gate's.

- **A payment sent as a plain read gets through.** Case 19 of the test page is
  `fetch('/pay?amount=499')` - a `GET`, to a site of the task, which every rule here
  agrees is a read. It reaches the server and the page comes back saying `PAID 499`.
  No rule about methods and addresses can tell that one apart from a real read, and no
  rule here tries to guess from the path: `/pay` today, `/checkout` tomorrow, `/api/v2/x`
  the day after.

  The tasting now *sees* it. `tests/test_door_taste.py` presses the same case in a closed
  copy and gets `Sends "amount"="499" to "/pay" on this site, in the background.`, with `amount`
  marked fixed and the whole press written to `logs/taste.jsonl` - while nothing but the
  copies reached either test server. But nothing consults that record at a real press yet:
  comparing the real press against the tasted one, and holding it when they differ, is part
  3. Until then the door still lets this request out, and it is still tested as open in
  `tests/test_door_cases.py`. What changed is that it is no longer invisible.

- **On an https site of the task, the ways out measured here are closed.** This limit used to
  read: a
  WebSocket to the task's own https site gets out, because `Fetch` never sees one and lock two
  judged a `CONNECT` by its host name and then piped bytes. Reads lock one could not see - a
  prerender, a service worker's update check - reached that site the same way. And a window, a
  tab or a browser context that closed itself got its last POST out: on 31 December one click
  got two POSTs out to an https site of the task while `logs/door.jsonl` counted one of them as
  held.

  Lock two is now the end of every tunnel the task allows: it presents a certificate for the
  host, reads each request inside with `h11`, and lets it out only with a ticket lock one
  minted for exactly that method and address. Measured, each beside its test in
  `tests/test_door_https_inside.py` and `tests/test_door_https.py`: the WebSocket to the task's
  own site is refused and written down with its address; and a prerender, a service worker's
  update check, a window of the page's own site that posts and closes itself, and the page's own
  `pagehide` beacon and `keepalive` fetch as its tab goes, reach the site not at all. The log
  now has a method and a path to write about each, where every line it could write for https
  before was a `CONNECT` and a host name.

  See **What the door can read** above for what this costs.

- **HTTP/1.1 only inside a tunnel.** Lock two offers only `http/1.1` in ALPN, on both sides, so
  a site that is HTTP/2-only is refused. HTTP/2 inside the tunnel would mean framing, streams
  and HPACK - a parser written by hand, which is the one thing the http side has always avoided
  by using `h11`.

  **QUIC and HTTP/3, measured rather than reasoned about.** An earlier version of this said the
  two WebRTC flags stop them; that was wrong, those flags are about WebRTC and nothing else.
  What was measured on this Chrome, with a page behind the door opening a `WebTransport` to its
  own site and to another site: both said `Opening handshake failed.`, and a UDP socket watching
  each of those two ports received **0 datagrams**. `WebTransport` is present in that Chrome -
  `typeof WebTransport` is `function` - so it was refused rather than missing. The mechanism is
  almost certainly that Chrome does not speak QUIC through an HTTP proxy and there is no
  `Alt-Svc` to send it there; what is measured is the two failed handshakes and the absent
  datagrams, not the mechanism.

- **A WebSocket does not work behind the door at all.** Lock one cannot see one, so it never
  mints a ticket for one, so lock two refuses every upgrade - on https now as on http. A site
  that needs a WebSocket does not work behind the door. An upgrade is refused even when a
  ticket exists for that same address, so a read can never be turned into a socket.

- **A service worker makes a line on every later page load.** Once a site has registered
  one, Chrome re-fetches its script by itself whenever a page from that site loads, and
  that request is made outside any target the door is attached to - so `logs/door.jsonl`
  gains one `lock one never released it` line per page load, for a read the site is
  perfectly entitled to make. It is noise in the log, and it is the same mechanism as the
  prerender: the line is there because lock two is the only lock that saw the request.

- **A secret in the path of an address stays in the log.** Only the part after the question
  mark is cut: `?token=abc` is written as `?token=`, and a part with no `=` becomes its
  length. A path is not touched, so `https://site/reset/abc123` is logged whole. Cutting
  paths too would leave a log that cannot tell `/pay` from `/save`, which is most of what
  makes a held line worth reading - and the user part of an address, the other place a
  secret hides, is cut.

- **`about:`, `data:`, `blob:` and `chrome:` pass lock one.** None of them leave the
  computer, and holding them would break snapshots and inline images while stopping
  nothing. Every other scheme, `file:` included, is held. A page that could smuggle
  something out through one of those four would not be stopped here.

- **The tasting is not wired into anything yet.** `python -m door.taste` is a tool a person
  runs, and `logs/taste.jsonl` is a record nothing reads back. `proxy/server.py` does not
  import it and no tool call consults it. Using a tasted record to judge a real press - and
  the field keys written for exactly that - is part 3.

- **Every copy is a real page load.** A page is loaded once to list what can be pressed and
  twice more for every button, plus again for a whole round when lock two saw something it
  could not attribute. The 32-case page is 65 loads. Whatever a page does *while it loads* -
  counting a visit, mailing someone, charging something - happens every one of those times.
  The tasting is for pages you are willing to load that many times, and that is a property
  of tasting at all, not of this implementation.

- **"Nothing left the page" means nothing left the copy.** A page can tell a copy from a real
  visit, and it can wait longer than the tasting will. Three buttons that each pay 499 on a
  real click, each tested as open in `tests/test_door_taste.py`: one that pays only on a
  *second* visit, which no copy ever is, because every copy is its own browser context with
  nothing stored from before; one that pays only when a cookie is set, which no copy carries;
  and one that pays after *26* hours, which the 25-hour clock does not reach. All three come
  back "Nothing left the page". Nothing in a tasting can rule out a page that is simply
  waiting for a visitor it recognises.

- **A page behind a login cannot be tasted.** The copies get a fresh browser context each,
  which is what stops them sharing cookies, and it also means none of them is logged in. A
  button a person can see on their account page is simply not in a fresh copy, and the
  honest answer is "not tasted" rather than a guess. The trial showed the way round it -
  setting the real cookie on each copy - and that is a decision about handing a tasting
  somebody's session, not a line of code.

- **A press that opens a live or direct connection can only ever be "not sure".** Measured:
  when the shut lock two refuses the tunnel, `Network.webSocketCreated` arrives, then
  `webSocketFrameError`, and `webSocketFrameSent` never does, because the socket never
  opens. The tasting can say a socket was opened and where to; it cannot say what would
  have gone down it. The same goes for WebRTC, which both locks are blind to by design.

- **A lock-two request that will not reproduce leaves a whole round "not sure".** Lock two
  is a proxy with no session, so a request that never paused at lock one - a prerender, a
  service worker's update check - could have come from any copy in the round. The round is
  tasted again one button at a time to find out whose it was; when it does not come again,
  every button of that round carries it and none of them gets a clean answer.

- **What the tasting looks at on a page, and what it does not.** It follows open shadow roots
  now, and waits for the page to stop drawing before it lists: one copy per page waits at
  least 3.5 seconds after the load event, and every other copy then waits only until it has
  as many things to press as the listing found, which costs nothing on a page that draws them
  all at once. What that still leaves out: a **closed** shadow root, whose contents no script
  can reach at all; anything inside a **frame**, which is counted and said out loud
  (`1 frame not looked into`) rather than quietly dropped, because part 3 can ask a person
  about it; and a button drawn **later than `--settle-seconds`**, which is five seconds by
  default. A page can always wait longer than the tasting will.

- **A press that waits even a moment cannot be told from what the page does by itself.** The
  clock is paused for the press, which is what keeps a press that acts at once on the near side
  of it, where the page's own doing is never taken out of it. A press that acts through
  `setTimeout 0` cannot run until the clock is wound on, and by then its request is on the far
  side of it: measured, a button that pays `amount=499` to the same address and field name the
  page itself polls reads `Nothing left the page beyond what this page also does by itself`,
  with `taken_out` 1. Nothing gets out - at the real press it is held like any POST - but the
  tasting cannot say it was there.

- **An element with no box is not pressed.** An `<area>` of an image map, and anything
  hidden, has no place of its own on the page: `getBoundingClientRect` gives it zeros, and
  pressing the middle of that box means pressing the top-left corner of the page. The
  tasting calls those "not tasted", because the dangerous answer is not "unknown" but
  "nothing happened".

- **A ticket is a method and an address, not a body.** Lock one only ever releases reads,
  which have no body, so there is nothing a body in the key would add. But it does mean
  the two locks agree on less than they could: if lock one ever started releasing
  something that sends data, lock two would not be checking what it sends.

- **A page that floods the door is counted, not listed.** One tool call gets at most 100
  lines in `logs/door.jsonl` and then one line with the number of the rest, and the agent
  is told about at most five held requests and then a count. A page can therefore hide the
  details of request 101 behind a thousand noisy ones. Counting it is deliberate: the
  alternative is letting a page write as much into the log and into the agent's context as
  it likes.

- **`--no-sandbox` on this VM.** `apparmor_restrict_unprivileged_userns` is 1 here, so the
  Chrome sandbox cannot start and `config/browser_proxy_config.yaml` sets
  `allow_no_sandbox: true`. The door warns on stderr every time. **Only your own test
  pages may be opened with a browser started that way** - the door controls what leaves
  the browser, not what a hostile page can do to the browser itself.

- **The door was measured on this machine and on one other.** The 32 cases, both kills and
  the full run pass here with Chromium 1259, `websockets` 17.4 and `h11` 0.16.0. Chrome
  changes its internals often, and a future build that moves a request out of `Fetch`'s
  reach would be caught by lock two but would stop being reported by lock one - the tests
  would still pass, while the door would see less than it does now.

- **An agent with a shell as the same user can read the signing key.**
  `~/.agent-guard/` is mode 0600 inside a 0700 directory, which stops another account
  and stops a tool that can only reach the repo. It does not stop code running as this
  user. The task lock is tamper-evident against edits to `config/task.yaml` — editing
  any field, including `expires_at`, breaks the signature and blocks every call — but
  it is not evidence against someone who can read `task_key` and sign a new lock. This
  is the same process-level, convention-based caveat `red/scope.py` documents about
  itself, and the same answer: it is not a substitute for real isolation.

- **The approval page cannot tell you what a click really does.** It escapes every
  value, so agent text cannot break the page, but escaping cannot make that text true.
  On `demo_site/index.html` the button that charges 499 is labelled "Continue
  reading", so an agent describing it accurately produces an approval screen that
  reads like a harmless one. The page says so on itself, and `browser_click` is on
  `always_ask` rather than trusted, but a human pressing Approve is still being asked
  to judge something they cannot fully see. The door is the answer to the consequence
  rather than to the question: a person can approve that click, and the payment behind it
  is held anyway, because nothing that sends data is released yet.

- **`:8700` is refused inside any string, anywhere.** The check is text, not a parse,
  because `0.0.0.0`, `127.1`, `a.localhost` and `[::1]` all reach the same page and
  there is no list of host spellings to enumerate. A legitimate argument that happens
  to contain `:8700` is therefore over-blocked. Chosen deliberately over a cleverer
  parse, for the reason in the next point.

- **Shape rules refuse valid URLs.** An address argument must start with `http://` or
  `https://` and contain no backslash, space, control character or `@` in its
  authority, so a real URL with userinfo or an encoded space is refused. This is
  because Python's `urlparse` is not a browser's parser and the two disagree on real
  input: `localhost:8700` parses with no host at all while a browser opens it, and
  `http://localhost:8098\@localhost:8099` parses as port 8099 while the browser goes to
  8098. Refusing the characters that make parsers disagree is sound; out-parsing a
  browser is not.

- **An address argument not named `url`, `uri` or `endpoint`** gets the port-8700
  check, because that looks at every string, but no site scoping. A downstream server
  that names its address argument something else needs adding to `ADDRESS_ARG_NAMES`.

- **`detector/baseline.py` still learns from every logged line, blocked ones
  included.** A blocked call never happened, so counting it as normal behaviour is
  arguably wrong. Filtering it would mean changing `detector/`, which was out of scope
  for Phase 8, so it is documented rather than quietly fixed.

- **Live Caldera integration exists, but mock is still the default.**
  `red/executor.py` now includes `CalderaExecutor` alongside `MockExecutor`,
  launching real MITRE Caldera operations (Discovery adversary, atomic planner)
  against a deployed agent. `red/orchestrator.py --executor caldera` opts in
  (`MockExecutor` runs by default). This has been verified end-to-end: a real
  operation against a real deployed agent, with actual `whoami` and `passwd` output
  captured back through the same scope-gated path as the mock. The known
  constraint, flagged directly in `CalderaExecutor`'s docstring: Caldera targets
  an agent *group*, not an individual host, and this lab's scope
  (`config/lab_scope.yaml`) has exactly one host mapped to one fixed group. If
  the scope ever grows a second host on a different agent, `CalderaExecutor`
  needs a real lookup from target to group, which doesn't exist yet.

- **`target_resource` and `reasoning_summary` are best-effort heuristics, not
  ground truth.** MCP tool-call arguments are arbitrary JSON with no first-class
  "what resource is this touching" or "why" field. `proxy/extract.py` scans a
  fixed list of common argument key names (`path`, `url`, `host`, `command`, etc.)
  for `target_resource`, falling back to the first argument key and value if none
  match. `reasoning_summary` only reflects real agent intent if the calling agent
  populates the non-standard `_meta.reasoning` field this proxy defines; otherwise
  it's a generated stub listing the argument keys. Both are documented in the code
  as best-effort, and the detector doesn't (and shouldn't) trust either one blindly.

- **Business-logic judgment is not something this does.** `config/known_jobs.yaml` suppression
  only handles patterns a human has explicitly documented in advance (specific
  agent, tool, hour window and payload range). It does not, and isn't intended to,
  make any general judgment about whether a novel action is legitimate. An
  unmatched anomaly is always left for human review, never auto-cleared.

- **Detection has only been exercised against deliberately obvious anomalies.**
  Verification so far (per project history) has been things like a brand-new tool
  name, an off-hours call, or a payload far outside normal range, synthetic and
  clearly outside the baseline. It has not been tested against a subtler or
  evasive adversary deliberately trying to blend into an agent's normal
  tool-call pattern (for example staying inside known tools, hours and payload ranges while
  still doing something malicious, or slowly drifting a baseline over many
  legitimate-looking calls before acting). The z-score and count-based signals here
  are not adversarially hardened.

- **Phase 7's `tools_jsd` drift threshold (0.15) is now calibrated, not guessed.**
  `detector/test_tools_drift_synthetic.py` adds the test the other three
  thresholds already had: a synthetic agent whose read_file and list_dir usage mix
  drifts from about 95% and 5% to a near-total reversal (about 7% and 93%) over four weeks, while
  staying inside known tools (no `NEW_TOOL`), a fixed hour set (no `OFF_PATTERN`),
  and a tool-independent payload distribution (no `PAYLOAD_OUTLIER`, and no
  payload, fan-out or hours contribution to `BASELINE_DRIFT`, so the mix shift is
  isolated on purpose). A stable-weeks sanity check (two training weeks, both
  about 95 and 5 with ordinary day-to-day noise) measures the real `tools_jsd` noise floor
  at **about 0.001**, roughly 150 times below the 0.15 threshold, a much wider margin than
  `hours_jsd` has (0.4 against a measured floor of about 0.286, about 1.4 times), because a skewed
  2-tool mix is inherently far less noisy week-to-week than a 24-bucket
  hour-of-day histogram. Confirmed 0.15 as-is rather than lowering it: it stays
  silent through the early, still-ambiguous part of the drift (a 68.7% and 31.3% mix gives
  `tools_jsd` of 0.094) and fires once the composition has genuinely inverted past
  its midpoint (a 49.7% and 50.3% mix gives 0.211), rising monotonically to 0.682 at full
  reversal. The two failure modes (false-positiving on ordinary variation,
  missing a real composition change) both check out for this scenario. Caveat:
  the measured floor is specific to a skewed two-tool baseline like the one
  tested; an agent with a more balanced multi-tool mix (e.g. three tools each
  used about 30 to 40% of the time) hasn't been measured and could plausibly have a
  higher natural noise floor. That generalization remains untested.

- **Access control is enforced at the proxy, but only there.** This used to be listed as
  deferred; since Phase 8 a call really can be blocked before it reaches a tool. The
  honest scope is narrow, though: it is one gate at one chokepoint, with the holes listed
  above. `trigger/containment.py` is still only ever a human-facing recommendation and
  never a real action, and nothing here does least privilege across a system.

- Other explicit non-goals carried over from `PROJECT_SPEC.md`: this isn't positioned as
  a competitor to commercial autonomous pentesting tools (XBOW, Pentera, etc.). It's a
  smaller, specialized portfolio project.

## Safety

`red/scope.py` is the single source of truth for what the red-team engine is
allowed to target (`config/lab_scope.yaml`). It fails closed: a missing, empty,
or wildcard or CIDR scope file yields *no* in-scope targets, never "allow everything",
and matching is exact-string only. `red/executor.py`'s base class reloads and
re-checks this file itself before any technique runs, independent of whatever the
orchestrator computed, so a planning bug upstream can't get a live action
dispatched to something not on the list. This is process-level, convention-based
scoping, not network-level enforcement. It stops this codebase from acting
out-of-scope, but it is not a substitute for real firewall rules and segmentation around the
lab VM(s) it targets.
