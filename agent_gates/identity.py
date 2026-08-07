"""Why a hashed phone number is not an anonymous phone number.

Phone numbers live in a tiny space. A plain hash of one is a lookup table
problem, not a cryptography problem — anybody who can read the column can
recover the number offline, in about the time it takes to read this docstring.

The fix is a keyed hash (HMAC) with a server-held secret: same determinism,
same joinability, but useless to whoever ends up holding a copy of the table.

`brute_force` below is real, not rhetorical: it enumerates the candidate space
and tells you how many tries it took.
"""
from __future__ import annotations

import hashlib
import hmac


def plain_hash(e164: str) -> str:
    """What "we hashed it, so it's anonymous" usually means in practice."""
    return hashlib.sha256(e164.encode()).hexdigest()


def keyed_hash(e164: str, secret: bytes) -> str:
    """Same shape, same joins — but not invertible without the secret."""
    return hmac.new(secret, e164.encode(), hashlib.sha256).hexdigest()


def brute_force(target_digest: str, prefix: str, digits: int,
                hasher=plain_hash, limit: int = 2_000_000) -> tuple[str | None, int]:
    """Enumerate `prefix` + every `digits`-long suffix; return (number, tries).

    Returns (None, tries) if the space is exhausted or `limit` is hit — which is
    what happens against a keyed hash, since the attacker cannot compute it.
    """
    tries = 0
    for n in range(10 ** digits):
        if tries >= limit:
            break
        candidate = f"{prefix}{n:0{digits}d}"
        tries += 1
        if hasher(candidate) == target_digest:
            return candidate, tries
    return None, tries
