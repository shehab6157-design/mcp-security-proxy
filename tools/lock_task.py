"""Ask the human what this agent run may do, then write and sign the task lock.

Run this before starting the proxy:

    venv/bin/python3 -m tools.lock_task

It asks which sites the agent may use, whether it may pay, send, delete or log
in, and for how many hours. It writes config/task.yaml, signs it with the key in
~/.agent-guard/ (made on first run), and prints the secret address of the
Approve / Deny page.

Nothing the agent can call writes this file. There is deliberately no tool for
editing a task lock, and proxy/gate.py blocks any call whose arguments so much
as name config/task.yaml or ~/.agent-guard/.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone

from proxy.addresses import APPROVAL_HOST, APPROVAL_PORT, check_address_shape, normalize_origin
from proxy.task_lock import (
    TASK_LOCK_PATH,
    TaskLockError,
    build_task,
    ensure_approval_token,
    ensure_keys,
    guard_home,
    write_task_lock,
)


def ask_yes_no(question: str) -> bool:
    while True:
        answer = input(f"{question} [y/N] > ").strip().lower()
        if answer in ("", "n", "no"):
            return False
        if answer in ("y", "yes"):
            return True
        print("  please answer y or n")


def ask_hours() -> float:
    while True:
        raw = input("For how many hours? > ").strip()
        try:
            hours = float(raw)
        except ValueError:
            print("  please give a number, for example 4")
            continue
        if hours <= 0:
            print("  the number of hours must be more than zero")
            continue
        if hours > 24:
            print("  24 hours is the most this will write - lock a shorter task")
            continue
        return hours


def ask_sites() -> list[str]:
    """Collect sites, checked with the same rules proxy/gate.py will apply.

    Checking here matters: a site the gate would never match is worse than no
    site at all, because the file looks like it grants something it does not.
    """
    print("Which sites may the agent use? (comma separated, scheme://host:port)")
    while True:
        raw = input("  > ").strip()
        if not raw:
            print("  name at least one site, for example http://127.0.0.1:8099")
            continue

        entries = [part.strip() for part in raw.split(",") if part.strip()]
        sites: list[str] = []
        problem = None

        for entry in entries:
            reason = check_address_shape(entry)
            if reason:
                problem = f"  {entry}: {reason}"
                break
            origin = normalize_origin(entry)
            if origin is None:
                problem = f"  {entry}: cannot be read as an address"
                break
            if origin not in sites:
                sites.append(origin)

        if problem:
            print(problem)
            print("  wanted: scheme://host:port, for example http://127.0.0.1:8099")
            continue

        return sites


def main() -> int:
    ensure_keys()
    token = ensure_approval_token()

    print(f"Keys and approval token are in {guard_home()} (never in the repo)\n")

    sites = ask_sites()
    may_pay = ask_yes_no("May it pay?    ")
    may_send = ask_yes_no("May it send?   ")
    may_delete = ask_yes_no("May it delete? ")
    may_login = ask_yes_no("May it log in? ")
    hours = ask_hours()

    task = build_task(
        sites=sites,
        may_pay=may_pay,
        may_send=may_send,
        may_delete=may_delete,
        may_login=may_login,
        hours=hours,
        now=datetime.now(timezone.utc),
    )

    try:
        written = write_task_lock(task)
    except TaskLockError as exc:
        print(f"\nCould not write the task lock: {exc}")
        return 1

    granted = [
        name
        for name, allowed in (
            ("pay", may_pay),
            ("send", may_send),
            ("delete", may_delete),
            ("login", may_login),
        )
        if allowed
    ]

    print(f"\nWrote {written}, signed, expires {task['expires_at']}")
    print(f"  sites:  {', '.join(sites)}")
    print(f"  may:    {', '.join(granted) if granted else 'nothing - read only'}")
    if granted:
        print("          (each of those still stops at the approval page)")
    print(f"\nApproval page: http://{APPROVAL_HOST}:{APPROVAL_PORT}/{token}")
    print("  Keep that address to yourself. Every other path on that port is a 404,")
    print("  which is what stops a page from redirecting the browser onto it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
