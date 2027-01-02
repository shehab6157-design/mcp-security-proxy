"""Tests for door/browser.py - the browser the door owns.

Grouped so each group says what it is defending:

  which chrome    the newest build Playwright installed, not the newest file
  starting        a real headless Chrome, on a port it tells us itself
  the sandbox     no silent --no-sandbox, and a clear message without it
  dying together  Chrome must not outlive the guard, and the switch that
                  lets the kill tests measure lock two instead

The two process tests start a small guard of their own, kill it with SIGKILL
and then look for Chrome, because that is the only way to check a parent-death
signal: it is set in the child between fork and exec and is invisible from here.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import httpx2 as httpx
import pytest

from door.browser import Browser, BrowserError, newest_chromium
from tests.door_support import alive, kill_tree

REPO = Path(__file__).resolve().parent.parent

GUARD = """
import sys, time
from door.browser import Browser
browser = Browser(outlet_port=1, allow_no_sandbox=True, die_with_guard=sys.argv[1] == "yes")
browser.start()
print(f"{browser.process.pid}\t{browser.profile}", flush=True)
time.sleep(120)
"""


def _start_guard(tmp_path, die_with_guard: str):
    script = tmp_path / "guard.py"
    script.write_text(GUARD, encoding="utf-8")
    guard = subprocess.Popen(
        [sys.executable, str(script), die_with_guard],
        cwd=str(REPO),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env=dict(os.environ, PYTHONPATH=str(REPO)),
    )
    line = guard.stdout.readline().strip()
    assert line, "the guard never said which Chrome it started"
    chrome_pid, profile = line.split("\t")
    return guard, int(chrome_pid), Path(profile)


def _clean_up(chrome_pid: int, profile: Path) -> None:
    # By process id, never by a pattern over command lines: Chrome's helpers
    # are its own children, and a pattern would also match any unrelated
    # command line that happens to mention this profile.
    kill_tree(chrome_pid)
    shutil.rmtree(profile, ignore_errors=True)


# ---------------------------------------------------------------------------
# which chrome
# ---------------------------------------------------------------------------


def test_the_newest_chromium_is_the_highest_build_number(tmp_path, monkeypatch):
    for build in ("chromium-9", "chromium-1259", "chromium-120"):
        binary = tmp_path / build / "chrome-linux64" / "chrome"
        binary.parent.mkdir(parents=True)
        binary.write_text("", encoding="utf-8")
    monkeypatch.delenv("CHROME", raising=False)
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(tmp_path))
    assert newest_chromium() == tmp_path / "chromium-1259" / "chrome-linux64" / "chrome"


def test_no_chromium_at_all_says_how_to_install_one(tmp_path, monkeypatch):
    monkeypatch.delenv("CHROME", raising=False)
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(tmp_path))
    monkeypatch.setattr("door.browser.BROWSER_DIRECTORIES", (str(tmp_path / "nothing"),))
    with pytest.raises(BrowserError) as caught:
        newest_chromium()
    assert "playwright install" in str(caught.value)


# ---------------------------------------------------------------------------
# starting
# ---------------------------------------------------------------------------


def test_chrome_starts_and_says_which_port_it_is_on():
    browser = Browser(outlet_port=1, allow_no_sandbox=True)
    try:
        browser.start()
        assert browser.port and browser.port > 0
        assert browser.websocket_url.startswith(f"ws://127.0.0.1:{browser.port}/devtools/browser/")
        # Straight to Chrome on loopback, not through the outlet.
        answer = httpx.get(browser.cdp_address + "/json/version", timeout=10)
        assert answer.status_code == 200
    finally:
        browser.close()


def test_the_profile_is_empty_and_is_deleted_again():
    browser = Browser(outlet_port=1, allow_no_sandbox=True)
    profile = browser.profile
    assert list(profile.iterdir()) == []
    try:
        browser.start()
        assert (profile / "DevToolsActivePort").exists()
    finally:
        browser.close()
    assert not profile.exists()


def test_the_flags_the_door_depends_on_are_all_there():
    flags = Browser(outlet_port=8800, allow_no_sandbox=False).flags()
    for flag in (
        "--proxy-server=http://127.0.0.1:8800",
        "--proxy-bypass-list=<-loopback>",
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-sync",
        "--no-first-run",
    ):
        assert flag in flags
    assert "--no-sandbox" not in flags


# ---------------------------------------------------------------------------
# the sandbox
# ---------------------------------------------------------------------------


def test_without_the_sandbox_the_message_names_the_config_key():
    # This machine cannot start the Chrome sandbox (apparmor restricts
    # unprivileged user namespaces), so a sandboxed start must fail clearly
    # rather than hang or start something half-working.
    browser = Browser(outlet_port=1, allow_no_sandbox=False)
    try:
        with pytest.raises(BrowserError) as caught:
            browser.start()
    finally:
        browser.close()
    assert "allow_no_sandbox" in str(caught.value)
    assert "your own test pages" in str(caught.value)


def test_allowing_no_sandbox_warns_on_stderr(capfd):
    browser = Browser(outlet_port=1, allow_no_sandbox=True)
    try:
        browser.start()
    finally:
        browser.close()
    assert "--no-sandbox" in capfd.readouterr().err


# ---------------------------------------------------------------------------
# dying together
# ---------------------------------------------------------------------------


def test_the_browser_refuses_to_start_on_a_worker_thread():
    import threading

    caught: list[BaseException] = []

    def start_it():
        browser = Browser(outlet_port=1, allow_no_sandbox=True)
        try:
            browser.start()
        except BaseException as exc:  # noqa: BLE001 - carried back to the test
            caught.append(exc)
        finally:
            browser.close()

    worker = threading.Thread(target=start_it)
    worker.start()
    worker.join(timeout=60)
    assert caught and isinstance(caught[0], BrowserError)
    assert "main thread" in str(caught[0])


def test_chrome_dies_when_the_guard_is_killed(tmp_path):
    guard, chrome_pid, profile = _start_guard(tmp_path, "yes")
    try:
        assert alive(chrome_pid)
        guard.kill()
        guard.wait(timeout=10)
        for _ in range(100):
            if not alive(chrome_pid):
                break
            time.sleep(0.05)
        assert not alive(chrome_pid), "Chrome outlived the guard"
    finally:
        _clean_up(chrome_pid, profile)


def test_the_switch_lets_chrome_outlive_the_guard(tmp_path):
    # Only the kill tests turn this off, so that they measure lock two instead
    # of measuring this death signal.
    guard, chrome_pid, profile = _start_guard(tmp_path, "no")
    try:
        assert alive(chrome_pid)
        guard.kill()
        guard.wait(timeout=10)
        time.sleep(1.0)
        assert alive(chrome_pid), "the switch did not keep Chrome alive"
    finally:
        _clean_up(chrome_pid, profile)


def test_the_spki_flag_names_the_door_s_own_key(tmp_path, monkeypatch):
    """One key, named by its hash, for this browser and nothing else.

    Lock two is the end of an https tunnel, so Chrome has to accept a
    certificate the door made. It is told which key by hash, beside its own
    throwaway --user-data-dir; nothing is installed in any trust store.
    """
    monkeypatch.setenv("AGENT_GUARD_HOME", str(tmp_path / "guard"))
    from door.keys import door_tls_key, spki_hash

    wanted = spki_hash(door_tls_key())
    flags = Browser(outlet_port=8800, accept_key_hash=wanted).flags()
    assert f"--ignore-certificate-errors-spki-list={wanted}" in flags
    # And a browser that is not told stays as it was.
    assert not [
        one
        for one in Browser(outlet_port=8800).flags()
        if one.startswith("--ignore-certificate-errors")
    ]


def test_there_is_exactly_one_disable_features_flag():
    """Chrome obeys only the last --disable-features it is given, so a second one
    would silently undo the first."""
    quiet = [
        one for one in Browser(outlet_port=1).flags()
        if one.startswith("--disable-features=")
    ]
    assert len(quiet) == 1, quiet
    asked = quiet[0].partition("=")[2].split(",")
    assert "AutofillServerCommunication" in asked
    assert "NetworkTimeServiceQuerying" in asked


def test_no_flag_is_carried_that_was_not_measured_to_earn_it():
    """Measured with the door open and one page of the demo shop for 60 seconds:
    none of these took a host off the list of what lock two refused, so none of
    them is carried."""
    flags = " ".join(Browser(outlet_port=1).flags())
    for not_kept in (
        "--disable-default-apps",
        "--disable-client-side-phishing-detection",
        "--disable-domain-reliability",
        "--metrics-recording-only",
        "--no-pings",
        "--safebrowsing-disable-auto-update",
        "OptimizationHints",
        "MediaRouter",
        "Translate",
    ):
        assert not_kept not in flags, not_kept
