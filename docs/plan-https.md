# Lock two reads inside https: what was built

This file was the plan, reviewed on GitHub at `59a0462`. It is now a note of what
was built, so the repository does not carry a document saying nothing in it is
done. The plan itself is in the history of this file; the reasoning that survived
it is in `README.md`, under **What the door can read** and in the known
limitations.

## What it does now

Lock two is the end of every https tunnel the task allows. A tunnel is judged
exactly as it always was - the approval port, the task lock read again, a site of
the task - and a tunnel to any other host is refused before a handshake is
offered. For a site of the task, lock two answers `200`, presents a certificate
it made for that host, reads each request inside with `h11`, and lets it out only
if lock one released exactly that method and address. No ticket, `403`, and a
held line with the method and the address - which the log could never show for
https before.

## The pieces

| Where | What |
| --- | --- |
| `door/tickets.py` | `address_inside_a_tunnel` - the string lock one minted, rebuilt from the tunnel's host and port and the request target |
| `door/keys.py` | the door's own key, the certificate it makes per host, and the SPKI hash |
| `proxy/task_lock.py` | `ensure_door_tls_key()`, beside the other two guard-home secrets |
| `door/browser.py` | `--ignore-certificate-errors-spki-list`, passed in by the door |
| `door/outlet.py` | `_inside` - the TLS, the loop, the ticket per request, the certificate check, the fixed reasons |
| `door/words.py` | what only lock two saw now has a method and an address to say |

## What was measured, and what it changed

- **The address rule.** The obvious formula was wrong for every site on the
  default port: Chrome reports `https://localhost/s40/x` to lock one, with no
  port, while asking the tunnel for `localhost:443`. Measured over 25 path shapes
  on Chrome 160.0.8195.19, 27 of 27 requests gave the key lock one had minted.
- **Two shapes the review could not finish.** A host with a dot at its end needs
  nothing - Chrome keeps the dot on both sides. An IPv6 site needed three fixes,
  and the fault was not where it looked: lock one *holds* it, because
  `rule.decide` normalizes the brackets away while `build_task` keeps them; and
  `asyncio.open_connection` will not take `[::1]`.
- **The SPKI flag** accepts exactly one key on this Chrome: the page loads with
  that key's hash, not without the flag, not with another's.
- **Chrome accepts a door-made certificate inside a tunnel**, which the plan
  tested with a throwaway stand-in before any of this was written.
- **Speed.** A local https page of 40 subresources: 1.26 s before, 1.89 s after.
  Getting there found a real bug - h11's client state must be cycled with
  `start_next_cycle()` or the kept connection looks unusable after its first
  request, and the site was dialled 41 times instead of 7.
- **A chunked request body** came back as nothing, because `transfer-encoding` is
  hop-by-hop and was being stripped - and it is also the only thing that says how
  the body is framed.
- **The plan was wrong about Chrome's own traffic.** It said lock two would read
  it. It does not: a tunnel to a host the task does not name is refused unread.

## The two tests the note used to say were missing

Both are written now, and both hold, in `tests/test_door_https_inside.py`:

- `test_every_hop_of_a_redirect_takes_a_ticket_of_its_own` - a read redirected
  twice, ending on a second site of the task, arrives at all three addresses with
  a ticket minted for each.
- `test_a_redirect_to_a_site_outside_the_task_is_held_at_that_hop` - the first hop
  arrives and the site outside the task receives nothing.
- `test_lock_one_sees_the_preflight_between_two_sites_of_the_task` - a read with a
  custom header arrives as `OPTIONS` and then `GET`, with a ticket for each, so
  lock one does see the preflight. For a `PUT` the `OPTIONS` arrives and the `PUT`
  is held, because it sends data.

## One real site on the internet, by hand

Not in the suite: the suite must not need the internet. Run by hand with a task
lock in a temporary guard home and **no** `extra_ca_file`, so the sites were
checked against the system's trust store on their own certificates.

| | `info.cern.ch` | `en.wikipedia.org/wiki/Honey_bee` |
| --- | --- | --- |
| loaded | yes | yes |
| seconds | 1.2, 1.3, 2.2 | 2.4, 2.8, 3.2, 3.5 |
| title | `http://info.cern.ch` | `Honey bee - Wikipedia` |
| requests released | 2 | 25 |
| requests refused | 3 | 21 to 22 |
| pictures drawn | none on the page | 3 of 47 |

What was refused, and why:

- **`info.cern.ch`**: 3 tunnels to `www.google.com`, all `other site` at lock two.
  Chrome preconnects to its default search engine on a real navigation; nothing of
  the page was refused at all.
- **`en.wikipedia.org`**: 18 `other site` at lock one, 3 `other site` at lock two,
  and 1 `sends data` at lock one. By host: `thumb.wikimedia.org` 14,
  `upload.wikimedia.org` 3, `www.google.com` 3, `auth.wikimedia.org` 1,
  `en.wikipedia.org` 1. The article's pictures live on the wikimedia hosts, which
  the task lock did not name, so 44 of the 47 did not draw - the page loads and
  reads correctly without them. The one `sends data` is a POST the page makes to
  its own site, held as any POST is.

Two things this turned up that the local tests could not.

**A task lock must be written the way `tools/lock_task.py` writes it.** The first
attempts loaded nothing at all, and the fault was the probe's: `build_task`
stores the sites it is handed verbatim, so a lock naming `https://info.cern.ch`
never matches the `https://info.cern.ch:443` that `rule.decide` computes, and
every request is held with no held line the tasting could show. The only thing
that writes a real lock puts every site through `normalize_origin` first. This is
the same trap the IPv6 host fell into.

**`example.com` could not be tested.** It does not resolve on this machine - nor
does `example.org` - while `en.wikipedia.org` and `info.cern.ch` do, so the
resolver here answers for some public names and not others. The second site asked
for was substituted with `info.cern.ch`, which is a plain site on no preload
list.
