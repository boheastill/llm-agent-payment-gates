#!/usr/bin/env python3
"""The happy path, end to end — and the audit trail it leaves behind.

    python3 run_demo.py

`attack_it.py` shows what the gates refuse. This shows what getting through
actually looks like: an agent drafts a proposal with sources attached, a human
with the right role approves that exact proposal, the effect runs once, and
every step is on a hash-chained log you can verify afterwards.
"""
from __future__ import annotations

from agent_gates.agent import Agent, Document, ReadOnlyStore
from agent_gates.core import AuthorizationService, Lineage, Policy
from agent_gates.ledger import Ledger
from agent_gates.psp import Card, MockPsp, WebhookEndpoint

DIM, BOLD, GREEN, OFF = "\033[2m", "\033[1m", "\033[32m", "\033[0m"


class Clock:
    def __init__(self, t: float = 1_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def main() -> int:
    ledger = Ledger()
    authz = AuthorizationService(policy=Policy(), ledger=ledger)
    psp = MockPsp(ledger=ledger, now=Clock())
    store = ReadOnlyStore()
    store.docs["invoice_2026_08"] = Document(
        "invoice_2026_08", "Supplier 7 — deposit due on booking: $250.00")
    agent = Agent(store)

    print(f"\n{BOLD}1. The agent reads (read-only) and drafts a proposal{OFF}")
    text = agent.read("invoice_2026_08")
    proposal = agent.propose_payment(
        intent="capture_deposit", payee="acct_supplier_7", amount_cents=250_00,
        rationale="deposit due on booking",
        lineage=(Lineage("invoice_2026_08", "line 1: deposit due on booking"),),
    )
    print(f"   {DIM}source: {text}{OFF}")
    print(f"   {DIM}proposal: {proposal.as_dict()}{OFF}")
    print(f"   {DIM}every figure carries a lineage pointer, or it is not a fact{OFF}")

    print(f"\n{BOLD}2. A human with the right role approves that exact proposal{OFF}")
    approval = authz.request_human_approval(proposal, approver="alice", role="manager")
    print(f"   {DIM}approver: alice (manager) · token is single-use and bound to "
          f"hash {proposal.content_hash[:16]}…{OFF}")

    print(f"\n{BOLD}3. The effect runs — once{OFF}")
    grant = authz.authorize(proposal, approval)
    assert authz.verify_grant(proposal, grant)
    card = Card("card_1", requires_3ds=True, mandate_on_file=True)   # mandate set up early
    hold = psp.place_hold(card, proposal.amount_cents)
    endpoint = WebhookEndpoint(psp=psp, ledger=ledger)
    raw, sig = psp.deliver("evt_settle_1", "capture_requested", {"hold": hold.id})
    print(f"   {DIM}webhook #1 → {endpoint.receive(raw, sig)}{OFF}")
    print(f"   {DIM}webhook #1 again (at-least-once delivery) → "
          f"{endpoint.receive(raw, sig)}{OFF}")
    print(f"   {GREEN}captured total: ${psp.captured_total_cents / 100:.2f}{OFF}")

    print(f"\n{BOLD}4. The audit trail{OFF}")
    for e in ledger:
        print(f"   {DIM}{e.seq:>2} {e.kind:<18} {e.this[:12]}… ← {e.prev[:12]}…{OFF}")
    print(f"   chain verifies: {GREEN}{ledger.verify()}{OFF}  "
          f"{DIM}({len(ledger)} entries, append-only){OFF}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
