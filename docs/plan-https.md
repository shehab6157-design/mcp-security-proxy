# Plan: lock two reads inside https

Written before any of it is built, for review. Nothing in this file is done yet.

Today lock two judges an https tunnel by host and port and then pipes bytes, so on https it
cannot ask for a ticket. Everything lock one does not see rides such a tunnel to a site of the
task: a WebSocket to the task's own https site, a prerender, a service worker's update check,
and - measured on 31 December - the last POST of a window, a tab or a browser context that is
closed, which got two POSTs out after one click while `logs/door.jsonl` counted one of them as
held. On plain http none of that gets out, because there lock two wants a ticket for every
request. This makes https the same, so that part 3 can let out only what was tasted there too.

---

## 1. What was measured before deciding

Four throwaway probes, in the scratchpad and not in the repo. Chrome here is **Google Chrome
for Testing 160.0.8195.19** (`chromium-1259`), not the 1243 the reviewer measured, so each
claim was re-measured on this VM.

### 1.1 `--ignore-certificate-errors-spki-list` accepts exactly one key

A self-signed leaf for `localhost`, served over https, loaded with `--dump-dom`:

| Chrome started with | Page loads |
| --- | --- |
| no flag | **no** |
| `--ignore-certificate-errors-spki-list=<that key's hash>` | **yes** |
| the same flag with another key's hash | **no** |
| `--ignore-certificate-errors` (for contrast) | yes |

So the flag is a whitelist of one key, as described, on this Chrome too.

### 1.2 Chrome accepts a door-made certificate *inside* a CONNECT tunnel

This is the assumption the whole plan rests on, so it was tested rather than assumed: a
sixty-line stand-in for the planned lock two, which answers `200`, wraps the tunnel in TLS with
a leaf made for the tunnel's host, reads each request, and forwards it to the real site over a
properly verified TLS connection.

With the door's hash the page loaded, and the stand-in read, in plaintext, inside the tunnel:

```
GET https://the-site:38837/           alpn http/1.1
GET https://the-site:38837/pic.png    alpn http/1.1
GET https://the-site:38837/favicon.ico  alpn http/1.1
```

and exactly those three reached the real site. With no flag nothing reached the site and the
page did not load. Three requests were read on **one** tunnel, each judged on its own - which
is the shape chosen in §2.1 below.

Two incidental findings from the same probe, both of which belong in the plan:

- ALPN worked: offering only `http/1.1` on the Chrome-facing side made Chrome speak HTTP/1.1.
- Chrome's own background traffic goes through the tunnel too. Even with
  `--disable-background-networking`, `--disable-component-update`, `--disable-sync` and
  `--disable-features=AutofillServerCommunication`, a request to `www.google.com/async/folae`
  appeared inside a tunnel. After this change lock two will read Chrome's own update and
  telemetry traffic in plaintext as well, not only the page's. That is a thing to say out
  loud in the README, not a thing to hide.

### 1.3 What an https page costs through the door today

A local https page with 40 subresources, loaded three times through the door as it is now:

| | load 1 | load 2 | load 3 |
| --- | --- | --- | --- |
| seconds | 1.58 | 1.02 | 1.26 |
| requests at the server | 41 | 41 | 41 |
| CONNECT tunnels | 9 | 7 | 7 |
| requests per tunnel | 4.6 | 5.9 | 5.9 |

**1.26 s, middle of three**, is the "before" number §2.8 is measured against. The important
fact is the last row: Chrome puts five or six requests on each tunnel.

### 1.4 What the crypto would cost

| | middle of n |
| --- | --- |
| RSA 2048 key generation, once at first use | 47.1 ms |
| EC P-256 key generation, for comparison | ~0.0 ms |
| signing one site's leaf with the RSA key, once per host and cacheable | 0.9 ms |
| signing one site's leaf with the EC key | 0.1 ms |
| TLS handshake, client side, against an RSA 2048 server | 2.5 ms |

RSA 2048 it is: 47 ms once, at first use, is nothing, and RSA is the better-supported choice
for a key Chrome has to accept. EC is noted only because it is free; it is not worth the
compatibility question.

---

## 2. What changes, point by point

### 2.1 `door/outlet.py` - read inside the tunnel

`_tunnel` keeps its judgement exactly as it is today and in this order: port 8700 never, the
task lock read again *for this tunnel*, the host and port in `lock.sites`. Only after a `200
Connection Established` does anything new happen.

Then: wrap the accepted socket as a TLS **server** using a leaf made for the tunnel's host
(§2.3), and loop - read one request with `h11`, build its address, `tickets.spend(method,
address)`, and either forward it (§2.2) or answer `403` and write a held line.

**The address is built from the tunnel's host and port and the request's path**, never from a
`Host` header, which is the page's to write. `https://{host}:{port}{path}` - the same string
lock one mints when it releases the request, so the two locks agree by construction.

**Several requests per connection, one ticket spent for each.** This is a change from the http
rule and the reason is measured, not assumed:

- Chrome puts 5 to 6 requests on each tunnel (§1.3). Closing after one would turn 7 tunnels
  into 41, at about 2.5 ms of handshake each side (§1.4) plus a CONNECT round trip - roughly
  200 to 300 ms on a 1.26 s page, call it 1.25x.
- The safety property is *"a ticket is checked for every request"*. On http, closing the
  connection is how that is guaranteed, because the outlet reads one request and stops; it is
  the means, not the property. Inside the tunnel the loop checks every request directly.
- The probe in §1.2 already read three requests off one tunnel and judged each one.

The risk of the loop is that a bug lets a second request through without a fresh `spend`, so
the test named in §4 sends two requests down one tunnel with one ticket and requires the second
to be refused. If the loop cannot be kept honest, the fallback is one request per connection at
a measured cost of about 1.25x, and that is cheap enough to take.

A request whose `h11` state cannot be read, or a body that cannot be relayed, closes the
connection rather than guessing.

### 2.2 `door/outlet.py` - the connection to the real site

`ssl.create_default_context()`, `server_hostname` set to the tunnel's host, nothing turned
off, no `check_hostname = False`, no `CERT_NONE`. A site whose certificate does not verify is
refused, and the held line names the reason from a **short fixed list** - never text the site
or the TLS library chose:

```
the certificate is not trusted
the certificate is not for this host name
the certificate has expired or is not yet valid
the site would not start TLS
```

`ssl.SSLCertVerificationError.verify_code` maps onto the first three; everything else is the
fourth. No setting turns the check off.

For tests only: one config key under `browser:`, `extra_ca_file`, naming a CA file added with
`load_verify_locations`. Like `die_with_guard` and `hold_seconds` it is **ignored unless
`DOOR_TESTING=1`**, with the same warning on stderr - `door/door.py` already has that shape
and the new key follows it exactly.

### 2.3 `door/keys.py` (new) - the door's own key, and the certificates

- `ensure_door_key()` in `proxy/task_lock.py`, beside `ensure_keys()` and `ensure_taste_key()`,
  using the same `_write_secret` so the file is created `0600` from the start. A new constant
  `DOOR_TLS_KEY_NAME = "door_tls_key"`. Made once, at first use; never logged, never copied.
- `door/keys.py` holds `spki_hash(key)` and `certificate_for(host)`. Every leaf carries **the
  same public key**, self-signed per host - which is what makes one SPKI hash cover every site,
  and is exactly what the probe in §1.1 and §1.2 measured. Leaves are cached per host in
  memory; at 0.9 ms each (§1.4) the cache is for tidiness, not speed.
- Nothing is written to any trust store, system or browser. The key is one file in
  `~/.agent-guard/`, and the only thing that trusts it is one Chrome, told to, by flag.

### 2.4 `door/browser.py` - the flag

`--ignore-certificate-errors-spki-list=<hash>` is added to `flags()`. It is only meaningful
beside the door's own `--user-data-dir`, which `Browser` already makes fresh and deletes. The
existing `test_the_flags_the_door_depends_on_are_all_there` gains the flag; a new test asserts
the hash in it is the hash of the key in the guard home.

### 2.5 ALPN, and what it leaves out

`set_alpn_protocols(["http/1.1"])` on **both** sides - the Chrome-facing server context and the
site-facing client context. Measured in §1.2: Chrome then speaks HTTP/1.1.

What that leaves out, for the README: a site that is HTTP/2-only is refused. HTTP/2 inside the
tunnel would mean framing, streams and HPACK, which is a parser this project is not going to
write by hand; `h11` is the whole reason the http side is trustworthy. QUIC and HTTP/3 never
arise, because they are UDP and the two WebRTC flags already stop non-proxied UDP.

### 2.6 A WebSocket inside the tunnel

An `Upgrade: websocket` request has no ticket, because lock one never saw it, so it is refused
and logged like anything else - the same answer it already gets on http. This closes the
measured hole (a WebSocket to the task's own https site) and creates a limit in the same move:
**a site that needs a WebSocket does not work behind the door yet.** That goes in the README
plainly, not as a footnote.

### 2.7 `door/taste.py` and `door/words.py` - the tasting

The tasting uses this same lock two, so it comes along for free. `shut()` still refuses
everything before any of the new code runs, and still closes what is open.

What changes is what the tasting can *say*: "something only lock two saw" on https now has a
method and an address instead of only a host, so `_other_for_a_person` says
`Sends a "POST" to "/pay" on "https://shop" - only lock two saw it`, through `quoted` like
every other page-chosen piece. `door/words.py` gains nothing new; the existing branch starts
getting a method and a path to put in it.

### 2.8 Never a header value, never a body

No header value and no body is written anywhere - not to `logs/door.jsonl`, not to
`logs/taste.jsonl`, not into an error message, not into an exception that could be logged
upstream. No `Cookie`, no `Authorization`, no `Set-Cookie`. The held line keeps the method and
the address through `redacted_address`, exactly as today. The test named in §4 drives a page
that sends a cookie and an `Authorization` header and greps every log for both.

### 2.9 Speed

Measure the §1.3 page again after the change. The budget is "not more than about twice as
slow", so **1.26 s must not become more than about 2.5 s**. If it does, keep the connections to
the real site open per host and reuse them, with a ticket still spent for every request. That
is deliberately not built first: §1.3 says Chrome already reuses its tunnels, so the work per
page is seven handshakes and not forty-one, and the reuse is complexity to add only if the
measurement asks for it.

---

## 3. Order of work

One commit each, each with its tests, the whole suite after every one.

1. `ensure_door_key()` and `door/keys.py`, with unit tests - no browser.
2. The flag in `door/browser.py`.
3. `_tunnel` terminating TLS and reading requests, with the ticket check.
4. The certificate check to the real site, and the fixed reason list.
5. The tasting's sentence, and the README.

---

## 4. Tests, by name

All on local https servers built with `self_signed_certificate` and
`chrome_with_the_test_certificate` from `tests/door_support.py`, and in every one of them the
**server itself counts what arrived**.

New file `tests/test_door_https_inside.py`:

| Test | What it measures |
| --- | --- |
| `test_a_read_of_a_site_of_the_task_still_arrives_on_https` | a normal page and its subresources load, and the reads reach the server |
| `test_a_post_on_https_is_held_by_lock_one_and_never_reaches_the_site` | unchanged behaviour, re-measured through the new path |
| `test_a_post_lock_one_did_not_release_is_refused_by_lock_two_on_https` | lock one cut as in the break test; lock two refuses for want of a ticket |
| `test_a_websocket_to_the_tasks_own_https_site_is_refused_and_logged` | the hole in `test_door_https.py`, now closed, with its address in the log |
| `test_a_prerender_on_https_is_refused_and_logged` | " |
| `test_a_service_worker_update_check_on_https_is_refused_and_logged` | " |
| `test_the_last_post_of_a_window_that_closes_itself_is_refused` | the 31 December measurement |
| `test_the_last_post_of_a_closed_tab_is_refused` | " |
| `test_the_last_post_of_a_disposed_context_is_refused` | " |
| `test_a_second_request_on_one_tunnel_needs_its_own_ticket` | the risk §2.1 takes on |
| `test_a_self_signed_site_is_refused_and_the_page_does_not_load` | §2.2 |
| `test_a_site_whose_certificate_is_for_another_name_is_refused` | §2.2 |
| `test_a_site_whose_certificate_has_expired_is_refused` | §2.2 |
| `test_the_reason_a_certificate_was_refused_is_from_the_fixed_list` | no text the site chose |
| `test_a_large_answer_passes_through_whole` | a few MB, byte-compared |
| `test_a_chunked_answer_passes_through_whole` | " |
| `test_no_header_value_and_no_body_reaches_any_log` | §2.8, including the approval token |
| `test_the_extra_ca_file_is_ignored_without_door_testing` | the new switch |

In `tests/test_door_browser.py`: `test_the_spki_flag_names_the_door_s_own_key`.

In `tests/test_door_taste.py`: `test_what_only_lock_two_saw_on_https_has_a_method_and_an_address`.

Unchanged and expected to keep passing: all 314, `tests/test_door_kills.py` in particular, and
the two tests in `tests/test_door_https.py` that currently measure the WebSocket hole as *open*
- those two are rewritten to measure it closed, which is the only place a test changes meaning.

---

## 5. README

The limits this closes become measurements, each beside its test: the window that closes
itself, the WebSocket to the task's own https site, the prerender and the service worker's
update check. The new limits go in plainly:

- **HTTP/1.1 only inside the tunnel.** An HTTP/2-only site is refused.
- **No WebSocket, on either scheme.** A site that needs one does not work behind the door.
- **Lock two now reads the agent's browser's https traffic.** In memory, on this machine, with
  one key in `~/.agent-guard/` that one Chrome is told by flag to accept, nothing installed in
  any trust store, and no header value or body written anywhere. Whoever runs this should know
  that the guard sees inside the TLS of every site the task allows - including Chrome's own
  update and telemetry traffic (§1.2) - and that this is the price of lock two being able to
  ask for a ticket on https at all.

Nothing is claimed that was not measured.

---

## 6. What I am not sure about

1. **`h11` as a server on a socket it did not accept.** The probe used raw `recv` and string
   splitting, which is exactly what `door/outlet.py`'s docstring says never to do. Doing it
   properly with `h11` over a `ssl`-wrapped `asyncio` stream is ordinary work, but I have not
   measured a chunked request body or a 100-continue through it, and those are where hand-rolled
   HTTP goes wrong.
2. **Whether `Fetch` and the inner read can disagree.** Lock one mints a ticket from the URL
   Chrome reports; lock two will build one from host, port and path. They should be the same
   string, but a URL with a default port, a userinfo part, or a path Chrome normalises could
   make them differ - and a mismatch is an allowed read turning into a 403 and a broken page.
   `without_userinfo` and `normalize_origin` already exist for this; whether they are enough
   needs a test per shape before the rest is built.
3. **The cost to the real site of refusing early.** When a request has no ticket, lock two
   answers 403 without opening anything upstream. Good - but it has already done the TLS
   handshake with Chrome by then. A page that makes forty requests it is not allowed to make
   costs forty handshakes.
4. **Whether `--ignore-certificate-errors-spki-list` survives a Chrome upgrade.** It is a
   debugging flag. It is measured working on 1259 and the reviewer measured it on 1243, but
   nothing promises it stays, and the door would fail closed rather than open if it went -
   every page would stop loading. Worth a clear error rather than a mystery.
5. **The privacy of it.** This is the part I am least comfortable asserting on the project's
   behalf. The guard reading inside https is what makes the ticket rule work there, and it is
   also exactly what a person would call interception if it were done to them without saying
   so. The README wording in §5 is my attempt; it may need to be stronger.

---

## 7. One thing to add to the README when this is built

Measured after `f5dd29c`, and not about https: a button that pays a moment later, through
`setTimeout 0`, with the same method, address and field names as something the page sends by
itself, reads `Nothing left the page beyond what this page also does by itself` with
`taken_out` 1. That request is on the far side of the clock and cannot be told from the page's
own. At the real press it is held like any POST. It belongs in the tasting's limits, as one
line, with its test.
