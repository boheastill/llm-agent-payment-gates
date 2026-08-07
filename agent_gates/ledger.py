"""Append-only, hash-chained audit log — plus the idempotency store.

Two jobs, both boring on purpose:

* **Every consequential act is recorded before it happens**, in an entry that
  points at the hash of the one before it. You cannot quietly rewrite history;
  a tampered entry breaks the chain from that point on, and `verify()` says so.
* **The same effect never happens twice.** Payment webhooks are delivered
  at-least-once. Without a dedup key on the *database*, a duplicate delivery
  captures the money twice, and "we'll check before we act" loses the race.

There is no delete, no update, and no "admin fix" path here. That is the point.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

GENESIS = "0" * 64


def _digest(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Entry:
    seq: int
    kind: str
    data: dict
    prev: str
    this: str


class Ledger:
    """An append-only log. The only mutation is `append`."""

    def __init__(self) -> None:
        self._entries: list[Entry] = []

    @property
    def head(self) -> str:
        return self._entries[-1].this if self._entries else GENESIS

    def append(self, kind: str, data: dict) -> Entry:
        prev = self.head
        body = json.dumps({"seq": len(self._entries), "kind": kind, "data": data,
                           "prev": prev}, sort_keys=True, separators=(",", ":"))
        entry = Entry(len(self._entries), kind, data, prev, _digest(body))
        self._entries.append(entry)
        return entry

    def verify(self) -> bool:
        """Recompute the whole chain. Any edit anywhere makes this False."""
        prev = GENESIS
        for e in self._entries:
            body = json.dumps({"seq": e.seq, "kind": e.kind, "data": e.data,
                               "prev": prev}, sort_keys=True, separators=(",", ":"))
            if e.prev != prev or e.this != _digest(body):
                return False
            prev = e.this
        return True

    def of_kind(self, kind: str) -> list[Entry]:
        return [e for e in self._entries if e.kind == kind]

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self):
        return iter(self._entries)


@dataclass
class IdempotencyStore:
    """Remembers effects that must happen at most once.

    `claim()` is the whole idea: it returns True exactly once per key, for the
    first caller. Everything after that is a replay and gets False — a retried
    webhook, a double-clicked button, a queue redelivery. In a real system this
    is a unique index in the database, so two concurrent workers cannot both
    win; here a set does the same job single-threaded.
    """

    _seen: set[str] = field(default_factory=set)

    def claim(self, key: str) -> bool:
        if key in self._seen:
            return False
        self._seen.add(key)
        return True

    def already(self, key: str) -> bool:
        return key in self._seen
