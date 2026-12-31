"""The tasting's own hash-chained log: logs/taste.jsonl.

Same chain rule as proxy/audit_log.py and door/held_log.py -
sha256(prev_hash + canonical JSON of the body) - and
proxy.audit_log.verify_chain reads this file unchanged, because it rebuilds
each body from whatever keys that line actually carries.

One line per button, and these rules about what may be in it:

  - No value a page chose. A field's name is kept, its value never.
  - No body. Not truncated, not hashed: never written.
  - No words the button chose. The tool prints what a button says next to what
    it does, because that pair is the whole point; a log that kept the words
    would be a log a page can write into.
  - A fixed field's value is identified by an HMAC under a key only this
    install has (proxy.task_lock.ensure_taste_key), not by a bare hash of the
    value. A bare hash would let anyone holding this file confirm a guessed
    value by hashing it, which is most of what the two rules above are for.
    Part 3 runs on this machine and reads the same key, so it can still compare
    a real press against the tasted record.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from door.rule import redacted_address

GENESIS_HASH = "0" * 64


def field_key(key: bytes, page: str, name: str, value: str) -> str:
    """The name a fixed field's value goes by in the log and in part 3.

    The page and the field name are in the message, so the same value under two
    different names is two different keys: a key lifted from one line cannot be
    matched against another field that happens to hold the same thing.
    """
    message = "\0".join((page, name, value)).encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


@dataclass
class TasteEntry:
    timestamp: str
    agent_id: str
    page: str
    button: int
    result: str
    more_may_follow: bool
    tried: list[dict[str, Any]]
    prev_hash: str
    entry_hash: str = ""

    def canonical_body(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "agent_id": self.agent_id,
            "page": self.page,
            "button": self.button,
            "result": self.result,
            "more_may_follow": self.more_may_follow,
            "tried": self.tried,
            "prev_hash": self.prev_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self.canonical_body()
        body["entry_hash"] = self.entry_hash
        return body


def _canonical_json(body: dict[str, Any]) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def line_for(one: Any, key: bytes, page: str) -> dict[str, Any]:
    """One thing a press tried, with everything a page chose taken out.

    Only the field's name, which of the three kinds it is, and - for a fixed one
    - its key. Never the value, and never the body it came in.
    """
    fields = [
        {
            "name": field.name,
            "kind": field.kind,
            **(
                {"key": field_key(key, page, field.name, field.value)}
                if field.kind == "fixed"
                else {}
            ),
        }
        for field in one.fields
    ]
    line = {
        "what": one.what,
        "method": one.method,
        "address": redacted_address(one.address),
        "fields": fields,
        "goes": "opens a page" if one.opens_a_page else "in the background",
    }
    if one.shown_address and one.shown_address != one.address:
        line["shown_address"] = redacted_address(one.shown_address)
    return line


class TasteLog:
    """Append-only JSONL writer for tasted buttons, with a running hash chain.

    Like the other two it resumes the chain from the last line of an existing
    file, so a second tasting continues the chain instead of starting over.
    """

    def __init__(self, log_path: str | Path, agent_id: str, key: bytes):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.agent_id = agent_id
        self.key = key
        self._lock = threading.Lock()
        self._last_hash = self._read_last_hash()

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

    def append(self, button: Any, page: str) -> TasteEntry:
        """Write one button. The Button comes from door/taste.py."""
        with self._lock:
            entry = TasteEntry(
                timestamp=datetime.now(timezone.utc).isoformat(),
                agent_id=self.agent_id,
                # Cut like every other address: a page can be opened with a
                # token in its query as easily as anything else can.
                page=redacted_address(page),
                button=button.index,
                result=button.result,
                more_may_follow=button.more_may_follow,
                tried=[line_for(one, self.key, page) for one in button.tried],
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
