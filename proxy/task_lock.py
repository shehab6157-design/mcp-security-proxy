"""The task lock: a signed statement of what this agent run is allowed to do.

Before an agent runs, a human answers a few questions once (python -m tools.lock_task)
and the answers are written to config/task.yaml and signed with an Ed25519 key.
The proxy re-checks that signature on every single call. A missing file, an
edited file or an expired one means every call is blocked - there is no
"carry on without a lock" path.

WHERE THE KEYS LIVE, AND WHY NOT IN THE REPO
--------------------------------------------
~/.agent-guard/ (override with AGENT_GUARD_HOME, which only the tests do):

    task_key          private key, 0600
    task_key.pub      public key
    approval_token    the secret address of the Approve / Deny page

The public key lives out there too, not in the repo. If it were in the repo,
anything that could rewrite the repo could drop in its own key pair and sign
whatever it liked - the signature would still verify, against the wrong key.
Keeping the public key outside the repo means a repo-only writer can break the
lock (which blocks everything, the safe direction) but cannot forge one.

The signature covers every field including expires_at, so a deadline cannot be
extended by editing it - that is the first thing anyone would try.

KNOWN LIMIT, stated plainly: this is file-permission security. It stops another
account and it stops a tool that can only reach the repo. It does not stop code
running as this same user, which can read task_key and sign a new lock. See
README.md's limitations section.
"""

from __future__ import annotations

import json
import os
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DEFAULT_GUARD_HOME = "~/.agent-guard"
TASK_LOCK_PATH = "config/task.yaml"

PRIVATE_KEY_NAME = "task_key"
PUBLIC_KEY_NAME = "task_key.pub"
APPROVAL_TOKEN_NAME = "approval_token"
# The key the tasting makes its field keys with. Named like the others:
# a secret of this install, not a file anyone outside it is meant to read.
TASTE_KEY_NAME = "taste_key"
# The key lock two presents as every site of the task, so that it can read inside
# an https tunnel and ask for a ticket there. One Chrome is told by flag to
# accept exactly this key; nothing else on the machine trusts it.
DOOR_TLS_KEY_NAME = "door_tls_key"

# The four things the lock says yes or no to.
CAPABILITIES = ("pay", "send", "delete", "login")

_REQUIRED_TIMES = ("created_at", "expires_at")


class TaskLockError(Exception):
    """The lock is missing, unreadable, tampered with or expired.

    Every caller turns this straight into "block the call".
    """


@dataclass(frozen=True)
class TaskLock:
    task_id: str
    created_at: str
    expires_at: str
    sites: tuple[str, ...]
    may_pay: bool
    may_send: bool
    may_delete: bool
    may_login: bool

    def allows(self, capability: str) -> bool:
        """Did the human say yes to 'pay' / 'send' / 'delete' / 'login'?"""
        return bool(getattr(self, f"may_{capability}"))


# --------------------------------------------------------------------------
# where things live
# --------------------------------------------------------------------------


def guard_home() -> Path:
    return Path(os.environ.get("AGENT_GUARD_HOME", DEFAULT_GUARD_HOME)).expanduser()


def _ensure_home() -> Path:
    home = guard_home()
    home.mkdir(parents=True, exist_ok=True)
    home.chmod(0o700)
    return home


def _write_secret(path: Path, text: str) -> None:
    """Write a secret so it is never briefly world-readable.

    os.open with 0o600 creates the file with the right mode from the start;
    path.write_text would create it under the process umask first.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text + "\n")
    path.chmod(0o600)  # in case it already existed with other bits


def _read_text(path: Path, what: str) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise TaskLockError(f"cannot read the {what} at {path}: {exc}") from exc


# --------------------------------------------------------------------------
# keys
# --------------------------------------------------------------------------


def ensure_keys() -> tuple[Path, Path]:
    """Make the key pair if it is not there yet. Returns (private, public)."""
    home = _ensure_home()
    private_path = home / PRIVATE_KEY_NAME
    public_path = home / PUBLIC_KEY_NAME

    if private_path.exists() and public_path.exists():
        return private_path, public_path

    key = Ed25519PrivateKey.generate()
    _write_secret(private_path, key.private_bytes_raw().hex())
    _write_secret(public_path, key.public_key().public_bytes_raw().hex())
    return private_path, public_path


def load_private_key() -> Ed25519PrivateKey:
    path = guard_home() / PRIVATE_KEY_NAME
    raw = _read_text(path, "private key")
    try:
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw))
    except ValueError as exc:
        raise TaskLockError(f"the private key at {path} is not readable: {exc}") from exc


def load_public_key() -> Ed25519PublicKey:
    path = guard_home() / PUBLIC_KEY_NAME
    raw = _read_text(path, "public key")
    try:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw))
    except ValueError as exc:
        raise TaskLockError(f"the public key at {path} is not readable: {exc}") from exc


def ensure_approval_token() -> str:
    """The secret path the Approve / Deny page is served at.

    Made once and reused, so the address a human was told stays valid for the
    life of the install rather than changing every time the proxy restarts.
    """
    home = _ensure_home()
    path = home / APPROVAL_TOKEN_NAME
    if path.exists():
        existing = path.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    token = secrets.token_urlsafe(32)
    _write_secret(path, token)
    return token


def ensure_taste_key() -> bytes:
    """The key door/taste_log.py makes a fixed field's key with.

    A bare hash of a field's value would let anyone holding logs/taste.jsonl
    confirm a guessed value by hashing it, which is most of what the log is
    careful not to say. An HMAC under a key only this install has says nothing
    to a reader without the key, and part 3 runs on this same machine and reads
    this same file, so it can still compare a real press against a tasted one.

    Made once and reused: a key that changed per run would make every record
    written before it useless.
    """
    home = _ensure_home()
    path = home / TASTE_KEY_NAME
    if path.exists():
        existing = path.read_text(encoding="utf-8").strip()
        if existing:
            return bytes.fromhex(existing)
    key = secrets.token_bytes(32)
    _write_secret(path, key.hex())
    return key


def ensure_door_tls_key() -> str:
    """The key lock two speaks TLS with, in PEM. Made once, at first use.

    Whoever can read this file can pose as any site to the one Chrome that is
    told to accept it, and to nothing else: it is not in any trust store, system
    or browser. It is written 0600 the way the other two secrets here are, it is
    never logged, and deleting it only means a new one is made.

    RSA 2048 rather than an elliptic curve: measured at 47 ms to generate, once,
    which is nothing, and it is the better-supported choice for a key a browser
    has to accept.
    """
    home = _ensure_home()
    path = home / DOOR_TLS_KEY_NAME
    if path.exists():
        existing = path.read_text(encoding="utf-8").strip()
        if existing:
            return existing + "\n"

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    _write_secret(path, pem.strip())
    return pem


# --------------------------------------------------------------------------
# signing
# --------------------------------------------------------------------------


def _canonical_json(body: dict[str, Any]) -> str:
    """The exact rule proxy/audit_log.py uses for the hash chain.

    Sorted keys and no spaces means "what was signed" is byte-stable however
    YAML chose to order keys or wrap lines.
    """
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def _signable_bytes(task: dict[str, Any]) -> bytes:
    try:
        return _canonical_json(task).encode("utf-8")
    except TypeError as exc:
        # A hand-edited task.yaml can unquote a timestamp, and then YAML hands
        # back a datetime instead of text. Treat it as a broken lock, not a crash.
        raise TaskLockError(
            f"the task block holds a value that is not plain text, number or yes/no: {exc}"
        ) from exc


def sign_task(task: dict[str, Any]) -> str:
    return load_private_key().sign(_signable_bytes(task)).hex()


def _verify_signature(task: dict[str, Any], signature: str) -> None:
    key = load_public_key()
    try:
        key.verify(bytes.fromhex(signature), _signable_bytes(task))
    except (InvalidSignature, ValueError) as exc:
        raise TaskLockError(
            "the task lock signature does not match its contents - "
            "the file was changed after it was signed"
        ) from exc


# --------------------------------------------------------------------------
# building and writing
# --------------------------------------------------------------------------


def _the_one_spelling(site: str) -> str:
    """The one spelling of a site that both locks will match.

    Through normalize_origin, always, and inside build_task rather than left to
    whoever calls it: a lock naming https://info.cern.ch matches nothing the rule
    computes, because the rule computes https://info.cern.ch:443, and then every
    request is held with no line anyone can read to explain it. That cost two
    rounds of review - once as an IPv6 host whose brackets came off on one side
    only, once as a real site loading nothing at all - and writing it down did not
    stop it happening twice.
    """
    from proxy.addresses import normalize_origin

    spelled = normalize_origin(site)
    if spelled is None:
        raise TaskLockError(
            f"{site!r} cannot be read as an http or https address, so no request "
            "could ever match it"
        )
    return spelled


def build_task(
    *,
    sites: list[str],
    may_pay: bool,
    may_send: bool,
    may_delete: bool,
    may_login: bool,
    hours: float,
    now: datetime,
) -> dict[str, Any]:
    """The task block, ready to sign. Times are UTC text, like the call log."""
    expires = now + timedelta(hours=hours)
    return {
        "task_id": uuid.uuid4().hex,
        "created_at": now.isoformat(),
        "expires_at": expires.isoformat(),
        "sites": [_the_one_spelling(one) for one in sites],
        "may_pay": bool(may_pay),
        "may_send": bool(may_send),
        "may_delete": bool(may_delete),
        "may_login": bool(may_login),
    }


def write_task_lock(task: dict[str, Any], path: str | Path = TASK_LOCK_PATH) -> Path:
    """Sign the task, write it, then read it back and check it still verifies.

    The read-back is not ceremony. YAML can change a value's type on the way
    through (an unquoted ISO timestamp comes back as a datetime), which would
    produce a file that cannot be verified and would block every call. Better
    to fail here, in front of the human who ran this, than at the first call.
    """
    signature = sign_task(task)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    with target.open("w", encoding="utf-8") as f:
        f.write("# Written by tools/lock_task.py - do not edit.\n")
        f.write("# Any edit breaks the signature, which blocks every call.\n")
        yaml.safe_dump(
            {"task": task, "signature": signature},
            f,
            sort_keys=True,
            default_flow_style=False,
            allow_unicode=True,
        )

    written = yaml.safe_load(target.read_text(encoding="utf-8"))
    if written.get("task") != task:
        raise TaskLockError(
            f"{target} did not survive being written - the saved task does not "
            "match what was signed"
        )
    return target


# --------------------------------------------------------------------------
# loading and checking
# --------------------------------------------------------------------------


def _parse_time(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise TaskLockError(f"{field} is not written as text")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise TaskLockError(f"{field} is not a readable time: {value!r}") from exc
    if parsed.tzinfo is None:
        raise TaskLockError(f"{field} has no time zone: {value!r}")
    return parsed


def _validate_fields(task: dict[str, Any]) -> None:
    for field in _REQUIRED_TIMES:
        if field not in task:
            raise TaskLockError(f"the task lock has no {field}")

    if not isinstance(task.get("task_id"), str) or not task["task_id"]:
        raise TaskLockError("the task lock has no task_id")

    sites = task.get("sites")
    if not isinstance(sites, list) or not all(isinstance(s, str) for s in sites):
        raise TaskLockError("the task lock's sites must be a list of addresses")

    for capability in CAPABILITIES:
        key = f"may_{capability}"
        if not isinstance(task.get(key), bool):
            raise TaskLockError(f"the task lock's {key} must be true or false")


def load_task_lock(
    path: str | Path = TASK_LOCK_PATH, *, now: datetime | None = None
) -> TaskLock:
    """Load, verify and expiry-check the lock, or raise TaskLockError.

    `now` is a parameter so tests and the proxy can both be explicit about the
    clock rather than depending on the hour the test happens to run at.
    """
    now = now or datetime.now(timezone.utc)
    target = Path(path)

    if not target.exists():
        raise TaskLockError(
            f"no task lock at {target} - run: venv/bin/python3 -m tools.lock_task"
        )

    try:
        document = yaml.safe_load(target.read_text(encoding="utf-8"))
    except OSError as exc:
        raise TaskLockError(f"cannot read {target}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise TaskLockError(f"{target} is not readable YAML: {exc}") from exc

    if not isinstance(document, dict):
        raise TaskLockError(f"{target} does not hold a task lock")

    task = document.get("task")
    signature = document.get("signature")
    if not isinstance(task, dict):
        raise TaskLockError(f"{target} has no task block")
    if not isinstance(signature, str) or not signature:
        raise TaskLockError(f"{target} has no signature")

    # Signature first: everything below reads values out of the task block, and
    # there is no reason to interpret a block we have not confirmed is ours.
    _verify_signature(task, signature)
    _validate_fields(task)

    expires_at = _parse_time(task["expires_at"], "expires_at")
    if now >= expires_at:
        raise TaskLockError(f"the task lock expired at {task['expires_at']}")

    return TaskLock(
        task_id=task["task_id"],
        created_at=task["created_at"],
        expires_at=task["expires_at"],
        # Spelled the one way on the way out too, so a lock written by an older
        # version, or by hand, still matches what the rule computes.
        sites=tuple(_the_one_spelling(one) for one in task["sites"]),
        may_pay=task["may_pay"],
        may_send=task["may_send"],
        may_delete=task["may_delete"],
        may_login=task["may_login"],
    )
