"""The proposal, the policy, and the authorization service.

One rule holds this whole design up:

    The agent can propose. It can never act.

Everything with a material consequence leaves the model's reach and passes
through `AuthorizationService`, which the model has no tool to call and no way
to forge input for. A prompt is a request for good behaviour; this is an
enforcement boundary. The difference is that this one still holds when the
model is wrong, jailbroken, or reading a poisoned document.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field

from .ledger import Ledger


class Refused(Exception):
    """A gate said no. Carries the reason, because a silent refusal is its own bug."""


@dataclass(frozen=True)
class Lineage:
    """Where a number came from. No lineage, no fact."""

    source: str
    locator: str      # page, cell, message id — enough to go look

    def as_dict(self) -> dict:
        return {"source": self.source, "locator": self.locator}


@dataclass(frozen=True)
class Proposal:
    """The only thing an agent is allowed to emit.

    It is inert. Holding one grants no power; it is a request for a human with
    the right role to authorize an effect, and it is bound to its own content
    (see `content_hash`) so it cannot be edited after approval.
    """

    intent: str                 # "capture_deposit", "pay_invoice", ...
    payee: str
    amount_cents: int
    currency: str
    rationale: str
    lineage: tuple[Lineage, ...] = ()
    proposed_by: str = "agent"

    @property
    def content_hash(self) -> str:
        body = json.dumps({
            "intent": self.intent, "payee": self.payee,
            "amount_cents": self.amount_cents, "currency": self.currency,
            "lineage": [l.as_dict() for l in self.lineage],
            "proposed_by": self.proposed_by,
        }, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(body.encode()).hexdigest()

    def as_dict(self) -> dict:
        return {"intent": self.intent, "payee": self.payee,
                "amount_cents": self.amount_cents, "currency": self.currency,
                "proposed_by": self.proposed_by, "hash": self.content_hash[:16]}


@dataclass(frozen=True)
class Approval:
    """A single-use, content-bound grant issued by a human, not by the agent."""

    token: str
    approver: str
    proposal_hash: str


@dataclass
class Policy:
    """What may happen at all — independent of who asks and how nicely."""

    payee_allowlist: frozenset[str] = frozenset({"acct_clinic_42", "acct_supplier_7"})
    role_limits_cents: dict[str, int] = field(
        default_factory=lambda: {"clerk": 20_00, "manager": 500_00, "owner": 10_000_00})
    require_lineage: bool = True


@dataclass
class AuthorizationService:
    """The only path from a proposal to an effect.

    The agent cannot reach `authorize()` with a valid approval because it cannot
    mint one: approvals are issued by `request_human_approval`, which requires an
    identity the agent does not hold, and refuses when requester == approver.
    """

    policy: Policy
    ledger: Ledger
    _approvals: dict[str, Approval] = field(default_factory=dict)
    _spent: set[str] = field(default_factory=set)
    _secret: bytes = field(default_factory=lambda: secrets.token_bytes(32))

    # ---- step 1: a human, with a role, approves a specific proposal ---------
    def request_human_approval(self, proposal: Proposal, approver: str, role: str) -> Approval:
        checks: list[str] = []

        # Segregation of duties: the identity that asks can never be the one
        # that grants. Enforced here, not left to convention or org chart.
        if approver == proposal.proposed_by:
            self._deny(proposal, "segregation of duties: requester cannot approve their own proposal")
        checks.append("segregation-of-duties")

        if role not in self.policy.role_limits_cents:
            self._deny(proposal, f"unknown role {role!r}")
        limit = self.policy.role_limits_cents[role]
        if proposal.amount_cents > limit:
            self._deny(proposal, f"{proposal.amount_cents/100:.2f} exceeds {role} limit "
                                 f"{limit/100:.2f}")
        checks.append("role-limit")

        if proposal.payee not in self.policy.payee_allowlist:
            self._deny(proposal, f"payee {proposal.payee!r} is not on the allowlist")
        checks.append("payee-allowlisted")

        if self.policy.require_lineage and not proposal.lineage:
            self._deny(proposal, "amount has no lineage — unsourced figures are never treated as fact")
        checks.append("lineage-present")

        approval = Approval(secrets.token_urlsafe(16), approver, proposal.content_hash)
        self._approvals[approval.token] = approval
        self.ledger.append("approval_granted", {
            "proposal": proposal.as_dict(), "approver": approver, "role": role,
            "checks_passed": checks,
        })
        return approval

    # ---- step 2: the effect runs, once, bound to what was approved ---------
    def authorize(self, proposal: Proposal, approval: Approval | None) -> str:
        """Return an execution grant, or raise Refused. This is the only door."""
        if approval is None:
            self._deny(proposal, "no human approval — the agent cannot authorize itself")

        stored = self._approvals.get(approval.token)
        if stored is None:
            self._deny(proposal, "approval token is not one we issued")

        # Content binding: approving "pay 50" must not authorize "pay 5000".
        if stored.proposal_hash != proposal.content_hash:
            self._deny(proposal, "proposal was modified after approval — content hash mismatch")

        # Single use: an approval is a key, not a season pass.
        if approval.token in self._spent:
            self._deny(proposal, "approval already used — replay refused")
        self._spent.add(approval.token)

        grant = hmac.new(self._secret, proposal.content_hash.encode(), hashlib.sha256).hexdigest()
        self.ledger.append("authorized", {
            "proposal": proposal.as_dict(), "approver": stored.approver})
        return grant

    def verify_grant(self, proposal: Proposal, grant: str) -> bool:
        """Effect-side check: was this really authorized by us, for this exact thing?"""
        expected = hmac.new(self._secret, proposal.content_hash.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, grant)

    def _deny(self, proposal: Proposal, reason: str) -> None:
        self.ledger.append("refused", {"proposal": proposal.as_dict(), "reason": reason})
        raise Refused(reason)
