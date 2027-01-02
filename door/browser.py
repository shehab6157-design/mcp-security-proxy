"""Starting Chrome, and making sure it cannot outlive the guard.

The door starts the browser itself. Nothing else may: a browser the guard did
not start has an exit the guard does not control, which is the whole hole this
package exists to close. That is why proxy/server.py refuses to start the
downstream tool at all when the door is broken - with an empty {browser} the
Playwright tool would helpfully launch its own browser.

Three things here are easy to get wrong:

  - The profile is a fresh temporary directory, deleted on close. A shared
    profile would carry cookies between runs.
  - The debugging port is asked for with --remote-debugging-port=0 and read
    back out of DevToolsActivePort, not guessed. Picking a free port and then
    passing it is a race; the file is written after the socket is bound.
  - PR_SET_PDEATHSIG belongs to the thread that forked, not to the process. If
    Chrome were started from a worker thread, it would be killed the moment
    that thread finished its job. start() therefore refuses to run anywhere but
    the main thread.
"""

from __future__ import annotations

import ctypes
import glob
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

log = logging.getLogger("mcp_security_proxy.door")

PR_SET_PDEATHSIG = 1

# Where Playwright keeps the browsers it downloaded.
BROWSER_DIRECTORIES = ("~/.cache/ms-playwright", "/opt/pw-browsers")

# How long Chrome gets to write DevToolsActivePort before we give up on it.
START_TIMEOUT_SECONDS = 20.0

# How long the temporary profile's removal is retried for.
PROFILE_REMOVAL_SECONDS = 1.0


class BrowserError(Exception):
    """Chrome could not be started, or did not come up far enough to use."""


def newest_chromium() -> Path:
    """The newest chromium Playwright installed.

    Playwright names its builds chromium-<build number>, so 'newest' is the
    highest number, not the newest mtime - a re-downloaded old build must not
    win over a newer one.
    """
    if os.environ.get("CHROME"):
        return Path(os.environ["CHROME"])

    found: list[str] = []
    directories = [os.environ.get("PLAYWRIGHT_BROWSERS_PATH"), *BROWSER_DIRECTORIES]
    for directory in directories:
        if not directory:
            continue
        pattern = os.path.expanduser(directory) + "/chromium-[0-9]*/chrome-linux*/chrome"
        found.extend(glob.glob(pattern))

    if not found:
        raise BrowserError(
            "no chromium from Playwright found - run: "
            "npx playwright install --with-deps chromium"
        )

    def build_number(path: str) -> int:
        match = re.search(r"chromium-(\d+)", path)
        return int(match.group(1)) if match else 0

    return Path(max(found, key=build_number))


def _die_with_parent() -> None:
    """Ask the kernel to SIGKILL this child when its parent thread dies.

    Runs in the child between fork and exec. Belt to lock two's braces: if the
    guard is killed, Chrome goes with it instead of being left behind with a
    paused request it is free to resume.
    """
    ctypes.CDLL("libc.so.6", use_errno=True).prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)


class Browser:
    """One headless Chrome, on a temporary profile, behind the door's outlet."""

    def __init__(
        self,
        *,
        outlet_port: int,
        allow_no_sandbox: bool = False,
        die_with_guard: bool = True,
        executable: Path | None = None,
        accept_key_hash: str | None = None,
    ):
        self.outlet_port = outlet_port
        self.allow_no_sandbox = allow_no_sandbox
        # The one key this browser is told to accept, so that lock two can be
        # the end of an https tunnel and ask for a ticket inside it. Passed in
        # by the door, which is the only thing that knows the guard home.
        self.accept_key_hash = accept_key_hash
        self.die_with_guard = die_with_guard
        self.executable = executable or newest_chromium()
        self.profile = Path(tempfile.mkdtemp(prefix="door-profile-"))
        self.process: subprocess.Popen[bytes] | None = None
        self.port: int | None = None
        self.websocket_url: str | None = None

    @property
    def cdp_address(self) -> str:
        if self.port is None:
            raise BrowserError("the browser is not running")
        return f"http://127.0.0.1:{self.port}"

    def flags(self) -> list[str]:
        flags = [
            "--headless=new",
            f"--user-data-dir={self.profile}",
            # Port 0 means "pick one and write it down", which is the only
            # race-free way to get a free port from Chrome itself.
            "--remote-debugging-port=0",
            "--remote-debugging-address=127.0.0.1",
            # Lock two. Everything the browser sends goes through the guard.
            f"--proxy-server=http://127.0.0.1:{self.outlet_port}",
            # Chrome skips the proxy for localhost by default, and every page
            # in this lab is on localhost, so without this lock two sees
            # nothing at all.
            "--proxy-bypass-list=<-loopback>",
            # Fetch.enable cannot see WebRTC. These two stop a page opening a
            # direct UDP path around both locks.
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-background-networking",
            # ONE --disable-features flag, because Chrome obeys only the last
            # one given. Both of these were measured: with the door open and one
            # page of the demo shop loaded for 60 seconds, lock two refused a
            # request to clients2.google.com that no page asked for, and nothing
            # else. NetworkTimeServiceQuerying is what makes that request;
            # turning it off leaves the list empty and the page unchanged - same
            # text, same two buttons, its one picture still loaded.
            #
            # AutofillServerCommunication was measured the same way: Chrome asks
            # a Google server what a form's fields mean as soon as a page has an
            # input, which landed in logs/door.jsonl and against every tasted
            # button on a page with a form.
            #
            # Measured and NOT kept, because none of them took a host off that
            # list: --disable-default-apps,
            # --disable-client-side-phishing-detection,
            # --disable-domain-reliability, --metrics-recording-only, --no-pings,
            # --safebrowsing-disable-auto-update, and OptimizationHints,
            # MediaRouter and Translate as features.
            "--disable-features=AutofillServerCommunication,NetworkTimeServiceQuerying",
            "--disable-component-update",
            "--disable-sync",
            "--no-first-run",
        ]
        if self.accept_key_hash:
            # Exactly one key, and only for this browser: the flag is scoped to
            # this process, and nothing is installed in any trust store. Measured
            # on Chrome 160.0.8195.19: a page signed with that key loads with the
            # flag, and does not load without it or when the flag names another
            # key's hash.
            flags.append(
                f"--ignore-certificate-errors-spki-list={self.accept_key_hash}"
            )
        if self.allow_no_sandbox:
            flags.append("--no-sandbox")
        return flags + ["about:blank"]

    def start(self) -> None:
        if self.die_with_guard and threading.current_thread() is not threading.main_thread():
            raise BrowserError(
                "the browser must be started from the main thread: PR_SET_PDEATHSIG "
                "follows the thread that forked, so Chrome would be killed when a "
                "worker thread finished"
            )

        if self.allow_no_sandbox:
            # Not a log line. A person running this has to see it even when
            # logging is turned down.
            print(
                "WARNING: the door started Chrome with --no-sandbox. Open nothing "
                "but your own test pages with it.",
                file=sys.stderr,
            )

        self.process = subprocess.Popen(
            [str(self.executable), *self.flags()],
            # Chrome must never inherit stdout: that belongs to the MCP stdio
            # transport, and one line of Chrome chatter on it breaks the agent.
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=_die_with_parent if self.die_with_guard else None,
        )
        self._read_devtools_port()

    def _read_devtools_port(self) -> None:
        """Wait for DevToolsActivePort, then take the port and the socket path."""
        active_port = self.profile / "DevToolsActivePort"
        deadline = time.monotonic() + START_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if active_port.exists():
                lines = active_port.read_text(encoding="utf-8").splitlines()
                if len(lines) >= 2 and lines[0].strip().isdigit():
                    self.port = int(lines[0].strip())
                    self.websocket_url = f"ws://127.0.0.1:{self.port}{lines[1].strip()}"
                    return
            if self.process is not None and self.process.poll() is not None:
                break
            time.sleep(0.05)

        code = self.process.poll() if self.process is not None else None
        self.close()
        if self.allow_no_sandbox:
            raise BrowserError(f"Chrome did not start (it exited with {code})")
        raise BrowserError(
            f"Chrome could not start with its sandbox (it exited with {code}). "
            "On a machine where the sandbox cannot start, set "
            "allow_no_sandbox: true under browser: in the config - and then open "
            "nothing but your own test pages with it."
        )

    def close(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.process = None
        self.port = None
        self.websocket_url = None
        self._remove_the_profile()

    def _remove_the_profile(self) -> None:
        """Delete the temporary profile, retrying for a second.

        Measured: one run in four left a folder in /tmp, because a helper of
        Chrome was still writing into it when the tree was removed. Chrome's own
        children are killed with it, but not always before this line runs.
        """
        deadline = time.monotonic() + PROFILE_REMOVAL_SECONDS
        while True:
            shutil.rmtree(self.profile, ignore_errors=True)
            if not self.profile.exists() or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        if self.profile.exists():
            log.warning("the profile at %s could not be removed", self.profile)
