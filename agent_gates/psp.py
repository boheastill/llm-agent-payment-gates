"""A mock payment provider — modelled on the ways real ones actually bite.

This is not a Stripe client. It is a small simulator that reproduces the four
places money really escapes an escrow flow, so each one can be demonstrated
failing and then demonstrated contained:

1. **Off-session charge on a 3DS card.** Comes back "authentication required",
   and in a zero-UI flow there is no screen to authenticate on — so the hold
   silently never happens. Containment: establish the mandate *before* the
   negotiation, and treat a challenge as a defined fallback, not a surprise.
2. **Hold expiry.** An uncaptured authorization lapses (7 days here). Capturing
   after that fails — and "released because fulfilled" must never be logged as
   the same event as "expired because we were late".
3. **At-least-once webhooks.** The same event *will* arrive twice. Without
   dedup at the database, a retry captures the deposit twice.
4. **Unverified webhook endpoints.** An endpoint that doesn't check the
   signature over the raw body is a public "capture this hold" button.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field

from .ledger import IdempotencyStore, Ledger

HOLD_TTL_S = 7 * 24 * 3600


class PspError(Exception):
    pass


@dataclass
class Card:
    token: str
    requires_3ds: bool = False
    mandate_on_file: bool = False   # set up before negotiation → off-session OK


@dataclass
class Hold:
    id: str
    amount_cents: int
    created_at: float
    captured: bool = False
    released: bool = False


@dataclass
class MockPsp:
    """The provider side. Knows nothing about proposals or approvals."""

    ledger: Ledger
    now: callable
    webhook_secret: bytes = b"whsec_demo_not_a_real_secret"
    holds: dict[str, Hold] = field(default_factory=dict)
    idem: IdempotencyStore = field(default_factory=IdempotencyStore)
    captured_total_cents: int = 0
    _n: int = 0

    # ---- authorization holds ---------------------------------------------
    def place_hold(self, card: Card, amount_cents: int) -> Hold:
        if card.requires_3ds and not card.mandate_on_file:
            raise PspError(
                "authentication_required: off-session charge on a 3DS card with no "
                "mandate on file — and there is no UI to authenticate on")
        self._n += 1
        hold = Hold(f"hold_{self._n}", amount_cents, self.now())
        self.holds[hold.id] = hold
        self.ledger.append("hold_placed", {"hold": hold.id, "amount_cents": amount_cents})
        return hold

    def capture(self, hold_id: str, idempotency_key: str) -> str:
        hold = self.holds[hold_id]
        if self.now() - hold.created_at > HOLD_TTL_S:
            self.ledger.append("capture_failed", {"hold": hold_id, "reason": "hold_expired"})
            raise PspError("hold_expired: authorization lapsed before capture")
        # Idempotency is checked at the store, not by reading-then-writing.
        if not self.idem.claim(f"capture:{idempotency_key}"):
            self.ledger.append("capture_deduped", {"hold": hold_id, "key": idempotency_key})
            return "duplicate_ignored"
        if hold.captured:
            return "duplicate_ignored"
        hold.captured = True
        self.captured_total_cents += hold.amount_cents
        self.ledger.append("captured", {"hold": hold_id, "amount_cents": hold.amount_cents})
        return "captured"

    def release(self, hold_id: str, reason: str) -> None:
        """Release a hold. `reason` matters: two very different events share a shape."""
        hold = self.holds[hold_id]
        hold.released = True
        self.ledger.append("released", {"hold": hold_id, "reason": reason})

    # ---- webhooks ---------------------------------------------------------
    def sign(self, raw_body: bytes) -> str:
        return hmac.new(self.webhook_secret, raw_body, hashlib.sha256).hexdigest()

    def deliver(self, event_id: str, kind: str, payload: dict) -> tuple[bytes, str]:
        raw = json.dumps({"id": event_id, "type": kind, **payload},
                         sort_keys=True, separators=(",", ":")).encode()
        return raw, self.sign(raw)


@dataclass
class WebhookEndpoint:
    """The receiving side — where the two webhook mistakes actually live."""

    psp: MockPsp
    ledger: Ledger
    seen_events: IdempotencyStore = field(default_factory=IdempotencyStore)
    verify_signature: bool = True

    def receive(self, raw_body: bytes, signature: str | None) -> str:
        # 1. Verify against the RAW body. Parsing first and re-serializing is how
        #    signatures quietly stop matching — or quietly stop being checked.
        if self.verify_signature:
            if signature is None or not hmac.compare_digest(self.psp.sign(raw_body), signature):
                self.ledger.append("webhook_rejected", {"reason": "bad_signature"})
                return "rejected_bad_signature"

        event = json.loads(raw_body)

        # 2. Drop repeats by event id. At-least-once means this WILL happen.
        if not self.seen_events.claim(f"event:{event['id']}"):
            self.ledger.append("webhook_deduped", {"event": event["id"]})
            return "duplicate_ignored"

        if event["type"] == "capture_requested":
            return self.psp.capture(event["hold"], idempotency_key=event["id"])
        return "ignored"
