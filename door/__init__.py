"""The door: the only way out of the agent's browser.

The gate in proxy/ decides about tool calls, so it only ever sees the address
the agent typed. A click, a script jump, a redirect, a hidden image, a worker
or a prerender never passes it at all. This package is the door that does see
them.

Two locks, deliberately in one process:

    lock one   door/door.py    every request Chrome wants to send is paused
                               over CDP and answered exactly once
    lock two   door/outlet.py  a small HTTP proxy that is the browser's only
                               route out, and lets a request through only if
                               lock one released exactly that method and
                               address

One lock is not enough. If the guard is killed while a request sits paused,
Chrome detaches and resumes it - measured in the trial this is ported from.
Lock two is in the same process, so killing the guard closes the only exit
socket and the resumed request has nowhere to go. Fail-closed here is
architectural, not a signal handler.
"""
