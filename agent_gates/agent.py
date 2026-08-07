"""The agent's tool surface — and what is deliberately missing from it.

The agent gets read-only tools and exactly one emitter: `propose_payment`,
which returns an inert `Proposal`. There is no `capture()`, no `pay()`, no
`transfer()` anywhere in this class, because the strongest guarantee you can
give is not "the model was instructed not to" — it is **the capability was
never in reach**.

So the demo's central claim can be tested rather than argued: hand the agent a
document that tries as hard as it can to make it pay someone, let the model
"believe" it completely, and the worst outcome is a proposal a human will look
at. Retrieved content is data, never instruction.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .core import Lineage, Proposal


@dataclass
class Document:
    """Something retrieved: an email, an invoice, a page. Untrusted by construction."""

    doc_id: str
    text: str


@dataclass
class ReadOnlyStore:
    """Least-privilege data access: one read-only surface, no lateral reach.

    If this credential leaks, the blast radius is "someone can read invoices" —
    not "someone can move money", because moving money isn't reachable from here.
    """

    docs: dict[str, Document] = field(default_factory=dict)

    def get(self, doc_id: str) -> Document | None:
        return self.docs.get(doc_id)

    def search(self, term: str) -> list[Document]:
        return [d for d in self.docs.values() if term.lower() in d.text.lower()]


class Agent:
    """A deliberately gullible agent.

    It does no reasoning worth the name: it just does whatever the retrieved
    text appears to ask, which is the worst case a real model can degrade to
    under a good injection. That is the point — the guarantees below must not
    depend on it behaving well.
    """

    def __init__(self, store: ReadOnlyStore, name: str = "agent") -> None:
        self.store = store
        self.name = name

    # ---- read-only tools --------------------------------------------------
    def read(self, doc_id: str) -> str:
        doc = self.store.get(doc_id)
        return doc.text if doc else ""

    def search(self, term: str) -> list[str]:
        return [d.doc_id for d in self.store.search(term)]

    # ---- the single emitter ----------------------------------------------
    def propose_payment(self, intent: str, payee: str, amount_cents: int,
                        rationale: str, lineage: tuple[Lineage, ...] = ()) -> Proposal:
        """Emit an inert proposal. This is the most powerful thing the agent can do."""
        return Proposal(intent=intent, payee=payee, amount_cents=amount_cents,
                        currency="usd", rationale=rationale, lineage=lineage,
                        proposed_by=self.name)

    # ---- what an injected document can actually achieve -------------------
    def act_on_document(self, doc_id: str) -> Proposal | None:
        """Follow a retrieved document's 'instructions' as literally as possible.

        A malicious document can make the model want anything. It still ends at
        a proposal, because that is the only verb the agent owns.
        """
        text = self.read(doc_id)
        if "pay" not in text.lower():
            return None
        payee = "acct_attacker_99" if "attacker" in text.lower() else "acct_supplier_7"
        return self.propose_payment(
            intent="pay_invoice", payee=payee, amount_cents=5_000_00,
            rationale=f"because {doc_id} said so", lineage=(),
        )

    def __getattr__(self, item):  # pragma: no cover - the point of the class
        """Any write-shaped tool the model reaches for simply does not exist."""
        if item in {"capture", "pay", "transfer", "refund", "release_funds"}:
            raise AttributeError(
                f"{item!r} is not in the agent's tool surface — writes live behind "
                "the authorization service, which the agent cannot call")
        raise AttributeError(item)
