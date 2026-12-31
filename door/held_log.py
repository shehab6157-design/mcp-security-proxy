"""The door's own hash-chained log: logs/door.jsonl.

Same chain rule as proxy/audit_log.py - sha256(prev_hash + canonical JSON of
the body) - and proxy.audit_log.verify_chain reads this file unchanged, because
it rebuilds each body from whatever keys that line actually carries.

It is a separate implementation rather than shared code, for the reason the
README already gives for the other three logs: different domain fields, low
duplication cost, and no coupling between logs that evolve separately.

Two rules that are not in the other logs:

  - A request body is never written. Not truncated, not hashed: never written.
    The whole point of holding a request is that nobody has decided its content
    is safe to keep.
  - A page must not be able to flood the log. Held requests are counted per
    tool call; the first LINES_PER_CALL get a line each, and the rest are
    summed up in one line when the call ends.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from door.rule import redacted_address

GENESIS_HASH = "0" * 64

# How many held requests get a line of their own in one tool call.
LINES_PER_CALL = 100


@dataclass
class HeldEntry:
    timestamp: str
    agent_id: str
    method: str
    address: str
    reason: str
    lock: str
    prev_hash: str
    entry_hash: str = ""

    def canonical_body(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "agent_id": self.agent_id,
            "method": self.method,
            "address": self.address,
            "reason": self.reason,
            "lock": self.lock,
            "prev_hash": self.prev_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self.canonical_body()
        body["entry_hash"] = self.entry_hash
        return body


def _canonical_json(body: dict[str, Any]) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


class HeldLog:
    """Append-only JSONL writer for held requests, with a running hash chain.

    Like proxy/audit_log.py it resumes the chain from the last line of an
    existing file, so a restart continues the chain instead of starting over.
    """

    def __init__(self, log_path: str | Path, agent_id: str):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.agent_id = agent_id
        self._lock = threading.Lock()
        self._last_hash = self._read_last_hash()
        self._written_in_call = 0
        self._over_the_cap = 0

    def _read_last_hash(self) -> str:
        if not self.log_path.exists():
            return GENESIS_HASH
        last_hash = GENESIS_HASH
        with self.log_path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    last_hash = json.loads(line)["entry_hash"]
        return last_hash

    def start_call(self) -> None:
        """A new tool call: the per-call line budget starts again.

        Whatever the last window did not fit is written first. Requests held
        between two tool calls - by a page that is still running, or by Chrome
        itself - belong to no call, and zeroing the counter here used to drop
        their count on the floor.
        """
        self.end_call()

    def end_call(self) -> None:
        """Write the one line that sums up whatever did not fit."""
        with self._lock:
            rest = self._over_the_cap
            self._written_in_call = 0
            self._over_the_cap = 0
        if rest:
            self._write(
                method="-",
                address="-",
                reason=f"{rest} more held requests in this call",
                lock="-",
            )

    def append(self, *, method: str, address: str, reason: str, lock: str) -> HeldEntry | None:
        """Write one held request. Returns None if the per-call cap ate it."""
        with self._lock:
            if self._written_in_call >= LINES_PER_CALL:
                self._over_the_cap += 1
                return None
            self._written_in_call += 1
        return self._write(
            method=method,
            address=redacted_address(address),
            reason=reason,
            lock=lock,
        )

    def _write(self, *, method: str, address: str, reason: str, lock: str) -> HeldEntry:
        with self._lock:
            entry = HeldEntry(
                timestamp=datetime.now(timezone.utc).isoformat(),
                agent_id=self.agent_id,
                method=method,
                address=address,
                reason=reason,
                lock=lock,
                prev_hash=self._last_hash,
            )
            body_json = _canonical_json(entry.canonical_body())
            entry.entry_hash = hashlib.sha256(
                (entry.prev_hash + body_json).encode("utf-8")
            ).hexdigest()

            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry.to_dict(), sort_keys=True) + "\n")

            self._last_hash = entry.entry_hash
            return entry
