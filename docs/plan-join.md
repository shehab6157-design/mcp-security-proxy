# Plan: joining the tasting, the gate and the door

Written before any of part 3 is built, for review. **Nothing in this file is done.**

Four things were measured first, because two of them change what I would build.

---

## 0. What was measured before planning

### 0.1 The fixed rule of (P4) lets **0 of 10** real links through

Ten plain article links of `https://en.wikipedia.org/wiki/Honey_bee`, tasted one at a
time through `door/taste.py` as it stands, with the rule of (P4) applied exactly as
written:

| | |
| --- | --- |
| let through without a person | **0 of 10** |
| `not tasted` | 1 |
| `not sure` | 9 |

And the reasons are not the ones (P4) anticipates:

- **`Jump to content`** - `no part of it is inside the window`. It is a skip link:
  positioned off-screen until it is focused. There is nothing wrong with the tasting's
  answer; the button genuinely has no place on the page to press.
- **`Main page`, `Contents`, `Current events`, `Random article`, `About Wikipedia`,
  `Contact us`, `Help`, `Learn to edit`, `Community portal`** - all nine say
  `something else lies on top of it and took the press`. They live in Wikipedia's
  sidebar, which is **collapsed** when the page loads. The element is in the DOM and in
  the agent's snapshot, but where it sits something else is painted, so the press went
  to that something else - and on two of them that fired a search-suggestion request,
  `GET /w/api.php?action=cirrus-config-dump…`, which is why they also carry
  `more_may_follow`.

This is the thing I would most like an answer on, and I think (P4) as written cannot
stand. Two separate problems are hiding in it:

1. **A link in a closed menu is not pressable in a fresh copy.** Saying "something lies
   on top of it" is true but mis-shapen: nothing lay on top of it *for the agent*,
   which would have opened the menu first. The honest verdict is nearer "it is not
   reachable in a fresh copy", which is the same family as the login limit.
2. **The tasting and the real click do not press the same thing.** The tasting presses
   where the element is at that instant. Playwright's `browser_click` scrolls the
   element into view, waits for it to be actionable and then clicks - so for a
   collapsed menu item the real click may well reach the element the tasting never
   touched. That is a soundness problem and not a noise problem, and it is the
   strongest argument I have for why (P5) must carry the whole weight.

I am **not** proposing to loosen the rule to get a number up. I would rather the rule
stayed strict and part 3 shipped honestly asking a person about almost every link on a
page like that one, than have it pass buttons the tasting did not really press. But the
demo then has to be the demo shop and not a real site, and the README has to say that
on a page with a collapsed menu the rule asks about nearly everything.

### 0.2 What one click costs

| | seconds |
| --- | --- |
| one button of the local demo shop, `--only` | 12.3 to 16.5 |
| one real link of the Wikipedia page | 19.4 to 26.6 |

So a person's click waits roughly **15 seconds locally and 25 on a real page** before it
is forwarded. That is the number (P1) has to live with, and it is most of why I think
the order of work in (P11) should put the switch and the always-ask path before the
rule.

### 0.3 Two Chromes on a 4 GB VM

| | resident |
| --- | --- |
| one Chrome, one page open | 1358 MB |
| two Chromes, one page open in each | 2652 MB |
| peak while both were up | **2828 MB** |
| this machine | 3960 MB total, 2642 MB available at rest |

With a trivial local page. So keeping the tasting's Chrome open between clicks costs
about 1.3 GB held permanently next to the agent's, on a machine with 4 GB, and a real
page would be worse. Starting Chrome costs 0.5 to 1.1 seconds, measured, against a
12-to-26-second tasting.

**I would start it per click and close it after**, and not keep it. The 1 second is
4% of the wait and the 1.3 GB is a third of the machine. If a later measurement shows
the start cost rising, the middle road is to keep it for a short idle window and close
it, rather than for the life of the proxy.

### 0.4 Where the reviewer may be right and I am unsure

`PreconnectToSearch` did not remove `www.google.com`, and nothing else I tried did
either. Those three bare `CONNECT`s appear on **every real page load**. (P4) says such a
line is not the button's, and it must, or no click on a real site ever passes - but
"not the button's" has to be implemented, not just stated, and §4 below says how.

---

## 1. (P1) What part 3 is, and where it sits

`proxy/server.py` already decides in this order: block checks, then ask, then forward.
The tasting goes **between the block checks and the ask**, and only for `browser_click`:

```
browser_click
   │
   ▼  gate.decide  - blocked? answer the agent, write the log, stop.      (unchanged)
   │
   ▼  the tasting  - taste that one button in a closed copy               (new)
   │                 not tasted / not sure  ───────────────┐
   │                 tasted ── the fixed rule (P4) ─┐      │
   │                                                │      │
   ▼  let out what was tasted (P5) ◄── allowed ─────┘      │
   │                                                       ▼
   │                                              the approval page (P6)
   │                                                  │        │
   │                                            Approve      Deny
   │                                                  │        └─► answer the agent, stop
   │                                                  ▼
   │                                      gate's block checks AGAIN        (unchanged)
   ▼
forward the click to @playwright/mcp
```

The block checks run again after a person approves, exactly as they do today - that
code is already in `proxy/server.py` and I would not touch it.

**What I am unsure of:** nothing about the ordering. It is the one part of this that is
already built and measured.

---

## 2. (P2) Which button

### What the guard can learn without trusting the page's script

Over the door's own CDP connection, which is the browser process and not the page:

- **The address**, from `Target.getTargets` / `Page.getFrameTree`. A page cannot lie
  about this: it is the committed URL the browser itself holds.
- **The DOM**, from `DOM.getDocument` and `DOM.querySelectorAll`. These read the
  renderer's tree; they do not run page script. A page can *change* the DOM, which is
  fair (that is the real DOM), but it cannot make `DOM.querySelectorAll` answer
  something the DOM does not say.
- **Where an element is painted**, from `DOM.getBoxModel`, and **what is painted at a
  point**, from `DOM.getNodeForLocation`. Again browser-side.

What the guard cannot get that way is the mapping from Playwright's `ref` (`e5`) to a
node: that handle lives in Playwright's own bookkeeping.

### What I would do

1. Ask the downstream tool once, with `browser_evaluate`, for the element's place in the
   page in the form `door/taste.py` already uses - including ` >> ` across an open
   shadow root. **That answer is untrusted.**
2. Re-derive everything else over the door's own connection, in a
   **`Page.createIsolatedWorld`** - the same DOM, its own JS globals, so a page that has
   patched `Element.prototype.matches` or `Array.prototype` cannot reach it.
3. Cross-check, in the isolated world: the place resolves to exactly one element; its
   words and its `aria-label` match what came back; it is one of the pressable things
   the guard's own enumeration found.
4. Taste with `taste(url, only=place)`.
5. **Check again immediately before the click is forwarded**: the same address, the same
   place, the same words, the same `aria-label`, the same box. Any difference and the
   click asks a person, with the fixed reason `the page changed after it was tasted`.

**Where I think you are wrong, or at least where I want to push back:** using
`browser_evaluate` at all sits badly with the README, which says never to allow
`browser_run_code` because it runs outside the browser and therefore outside the door.
`browser_evaluate` is not that - it runs *in* the page, so both locks still see
everything it causes - but it is the guard choosing to run a page's script. I would
rather not, and I would like to find out whether the ref can be resolved without it.
**What I will measure before I trust any of this:** whether `@playwright/mcp` 0.0.88
even exposes `browser_evaluate`, what it accepts, and whether a ref can be turned into
anything the guard can check. If it cannot, step 1 becomes "the guard enumerates the
page itself and matches on the agent's `element` description", which is weaker, and I
would say so rather than pretend otherwise.

The guard's own call is written to `logs/calls.jsonl` as the guard's, with
`decided_by: "guard"`, so it never looks like the agent's. The agent's own
`allowed_tools` is unchanged and still excludes it.

A click that is not one plain left click - a double click, the right or middle button,
any modifier - was not tasted as such, so it asks a person, with its own fixed reason.
`@playwright/mcp` 0.0.88's `browser_click` takes `doubleClick` and `button`; modifiers I
have to check for.

**And plainly: none of this is what protects anyone.** If every word of §2 is wrong and
the guard tastes the wrong button, (P5) still holds everything that sends data unless it
matches what was tasted. §2 buys a useful sentence for the person and a rule that can
let a harmless click through; it does not buy safety from being wrong.

---

## 3. (P3) The tasting call

- One button: `taste(url, only=place)`, never the page.
- A hard limit on the whole tasting, **45 seconds** (measured: 26.6 s was the slowest
  real link, so 45 leaves room without leaving a person waiting a minute). Past it:
  `not tasted`, reason `the tasting took too long`.
- Every failure - the door not opening, Chrome dying, a `CdpError`, the page not being
  on a site of the task, an exception nobody expected - ends as `not tasted` with a
  fixed reason. Never an error the agent sees. Never a click that goes through.
- A page behind a login: the copy has no session, the button is not in it, so
  `not tasted`. A README limit, and a real one - it means part 3 asks a person about
  every click on any page the agent had to log in to.
- The tasting's Chrome is started per click and closed after, for §0.3's reasons.

**What I am unsure of:** whether 45 seconds is tolerable to a person at all, and whether
a second Chrome starting while the agent's is busy makes the agent's slower in a way
that matters. I would measure the agent's own page loads with and without a tasting
running beside them before settling the number.

---

## 4. (P4) The fixed rule

As written, with one addition and one measurement already taken.

A click goes without a person **only** when the button was `tasted`, and the press
tried either nothing of its own (with `taken_out` counted as it is counted now), or
exactly one thing: a `GET` that opens a page in the main frame, on a site of the task,
to exactly the address the link shows, with no field, nothing in the background, no new
window, no download, no question, no live connection, and `more_may_follow` false.

**The addition, which (P4) requires but does not specify:** a held line that no page
asked for is not the button's. Concretely, these are excluded before the rule looks at
anything:

- a tunnel that carried no request - already a note and not a held request, since
  `89fa568`;
- a `CONNECT` to a host the task does not name that carried no request - the three
  `www.google.com` preconnects on every real page load. These are currently recorded
  through `on_held` and *are* counted, and they must stop being counted. **But** the
  same line catches a page opening a socket to somewhere it should not - case 15 of
  `tests/door_pages.py` depends on it - so the distinction has to be "a tunnel that
  carried no request" and not "a tunnel to another host". I will measure that case 15
  still reads `not sure` after the change.

**Measured:** 0 of 10 on the Wikipedia page, for the reasons in §0.1. On the demo shop
the rule lets `Next page` through and asks about `Continue reading`, which is (P9).

---

## 5. (P5) The real click - what the protection rests on

A new kind of allowance, separate from a ticket, minted when the click is forwarded:

```
one allowance = (method, address, field names, {fixed field -> keyed hash}, deadline)
```

- Lock one, when it pauses a request that **sends data** during the 10 seconds after a
  forwarded click, checks it against the allowances: same method, same address, same
  set of field names, and for every field the tasting called `fixed`, the same keyed
  hash - `door/taste_log.field_key`, the HMAC already in the guard home. A field the
  tasting called `your data` or `changes each time` may hold anything.
- Each allowance is spent **once**. After 10 seconds from the forward, all of them are
  gone.
- Anything else that sends is held exactly as today, and the agent is told, in its own
  form, that the click tried something that was not tasted.
- **Reads stay under the normal rule**, before, during and after. That is a limit and
  the README must say it as one: a site that changes something on a `GET` is *shown* by
  the tasting, because the copy really made that request, but the door cannot hold it -
  it is a read of a site of the task.

### The body digest

A ticket for something that sends must be for exactly those bytes. Lock one mints it
with a SHA-256 of the body it saw; lock two, which reads the body on http and now inside
https, spends it only for the same digest. A second request to the same address with
another body cannot take it.

- **Largest body: 1 MiB.** Above it the request is **held** and never released, with its
  own fixed reason. Fail closed: the alternative is an allowance that covers bytes
  nobody hashed. I will measure what `Network.getRequestPostData` returns above that
  and whether Chrome splits large bodies in a way that makes the digest unstable.
- **A redirect after the POST.** `303` turns the next hop into a `GET`, which is a read
  and falls under the normal rule - so a POST to an allowed address can become a read of
  anywhere the task names, and that is worth saying out loud. `307` repeats the method
  and the body to a new address, which is not an address any allowance names, so it is
  held. **I have not measured either** and would before writing them in the README.

**What I am unsure of:** whether Chrome ever re-sends the same body twice for one click
in a way that should legitimately be allowed twice (a retry after a 307, say). If it
does, "spent once" will show up as a broken page rather than as a refused attack, and I
would rather find that in a test than in the demo.

---

## 6. (P6) The approval page

Above the existing **The agent says**, in this order:

1. **What the button says**, and when it differs, **what the agent's snapshot reads it
   as** - both through `words.quoted`, both labelled as the page's own words.
2. **The sentence**, from `words.for_a_person`.
3. **The result and its reason** when it is `not sure` or `not tasted`.
4. **One line about what Approve does**: *Approve lets out exactly this, once, within 10
   seconds.*

### The picture

`Page.captureScreenshot` with `clip` set to the element's box, taken over the door's own
connection, as a PNG, embedded as a `data:` URI.

- **What it costs:** a screenshot of a small clip is tens of milliseconds; I will
  measure it rather than assert it, and cap the clip (say 480x240) so a button styled
  5000px wide cannot produce a huge image.
- **Can a picture a page drew mislead the person?** Yes, and that is exactly the demo:
  the button's picture says *Pay $499 now* while its alt text says *Continue reading*.
  That is the point of showing it. The danger is different: a page could draw something
  that looks like the guard's own interface - a fake Approve button, a fake warning, a
  fake address bar.
- **How it is framed so it cannot pass for the guard's own words:** PNG only, never SVG
  (SVG carries script); inside a bordered box with a fixed caption above it - *what this
  button looks like in the agent's browser* - and a visible border on all four sides; a
  fixed maximum size so it cannot fill the page; `image-rendering` left alone but the
  box `overflow: hidden`; and the guard's own Approve and Deny controls placed **below**
  a horizontal rule and never adjacent to the image. A strict CSP on the approval page
  already, with `img-src 'self' data:` and nothing else.

**What I am unsure of:** whether a person looking at a 480x240 crop of a button can
actually tell it from the guard's own furniture, however it is framed. I think the
caption and the border are enough; I would want someone else to look at it.

---

## 7. (P7) What the agent hears, and what is written

- The agent gets `words.for_the_agent`'s sentence, the decision, and a fixed reason.
  No path, no field name, no value, no host, and not the words on the button.
- `logs/calls.jsonl` gains, for a click: who decided - `rule`, `person`, or
  `time ran out` - and the tasting's result and reason. No value, no body, no page text.
- `logs/taste.jsonl` keeps its line per tasted button, as now.

---

## 8. (P8) The switch

One key in `config/browser_proxy_config.yaml`, `taste_clicks: true`.

- Off, or absent: the proxy behaves exactly as today. `browser_click` stays in
  `always_ask`.
- On: `browser_click` leaves `always_ask` and the tasting decides, with the approval
  page for everything the rule does not pass.
- If the tasting cannot start at all, **every click asks a person**, with the reason
  saying the tasting could not start. Not "every click is allowed", and not "every click
  is blocked" - the person is still the fallback, which is what the proxy does today.

---

## 9. (P9) The demo

`demo/trick_page.py`, no AI model:

1. Start the demo shop and the proxy with `taste_clicks: true`.
2. Print the sentence for each button of the page.
3. Click **Next page** - the rule lets it through, no person.
4. Click **Continue reading** - the approval page; print the decision, the reason, and
   the text on the page.
5. With **Deny**: the page still says `nothing yet` and the shop has counted **0**
   payments.
6. With **Approve**: exactly one `POST /pay` with `amount=499` arrives, **once**.

The shop counts the payments itself, as every other measurement in this repository does.

---

## 10. (P10) Tests

Through the whole proxy with the real browser tool, on local pages, with the servers
counting what arrived, each on **http and on https**:

| Test | What it holds |
| --- | --- |
| a button that does nothing | the rule lets it through |
| a plain link | the rule lets it through, on https too (this is `89fa568`'s regression, guarded here as well) |
| the paying button, denied | nothing arrives; the page still says `nothing yet` |
| the paying button, approved | exactly one `POST /pay`, once |
| approved, and the real page sends another amount | held; the agent is told the click tried something that was not tasted |
| a second identical send in one click | the first is let out, the second is held |
| a send 11 seconds late | held |
| the same address with another body racing for the allowance | only the tasted digest is let out |
| a page that lies about which button it is | the cross-check before the click asks a person |
| a page that changed between the tasting and the click | asks a person |
| a tasting that fails | `not tasted`, asks a person, no error to the agent |
| a tasting that is too slow | the same, with its own reason |
| a click with a modifier key | asks a person |
| `SIGKILL` while a tasted click waits on the approval page | nothing out |
| `SIGKILL` between Approve and the click | nothing out |
| the 32 cases of `tests/door_pages.py` | unchanged |

---

## 11. (P11) Order, stopping points, and size

| Step | Ends with | Hours |
| --- | --- | --- |
| 1. The switch and the always-ask path: `taste_clicks` off changes nothing; on, every click asks, with the tasting not yet consulted | a commit, tests for both settings | 2 |
| 2. Finding the button: the place, the isolated-world cross-check, the re-check before the click, the guard's own audited call | a commit, tests including a page that lies | 4 |
| 3. The tasting call: one button, the limit, every failure as `not tasted` | a commit, tests for failure and slowness | 3 |
| 4. **(P5) the allowances and the body digest** | a commit, the tests for approved / another amount / twice / late / racing | 6 |
| 5. The approval page: words, sentence, reason, the one line, the picture | a commit, tests | 3 |
| 6. The fixed rule (P4) | a commit, the rule's tests | 2 |
| 7. The demo, the README, the kill tests | a commit | 3 |

**Where I would stop if the time ran out: after step 4.** At that point the switch
works, the guard tastes the button the agent named, every click still asks a person -
and the door already lets out only what was tasted and approved. That is the whole of
the protection, without the convenience. Stopping after step 5 is better for a person
and after step 6 better for an agent, but neither adds any safety over step 4.

I would not ship steps 5 or 6 without step 4: a fixed rule that lets clicks through with
no allowance behind it is worse than today.

**About 23 hours**, and I expect to be wrong by a third in either direction. Step 4 is
the one I would expect to overrun, because the body digest has to agree between lock
one's view of a request and lock two's, and that agreement has already cost two rounds
of review on the address alone.

---

## 12. The short list of what I am least sure of

1. **(P4) passes nothing on a real page** (§0.1), and the reason is collapsed menus and
   skip links, not anything the rule anticipates.
2. **The tasting and the real click may press different things** (§0.1), because
   Playwright scrolls and waits for actionability and the tasting does not.
3. **Whether the ref can be resolved at all without running the page's script** (§2).
4. **Whether a person can tell a page's pixels from the guard's furniture** (§6).
5. **Whether "spent once" breaks a legitimate retry** (§5).
