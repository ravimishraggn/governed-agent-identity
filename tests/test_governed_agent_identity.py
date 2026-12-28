"""Acceptance tests: each test names the claim it proves.

Run:  PYTHONPATH=src python3 -m unittest discover -s tests -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from governed_agent_identity import (  # noqa: E402
    AuditLog,
    AuthorityService,
    DuplicateBusinessReference,
    FakePaymentGateway,
    GatewayMode,
    GatewayOutcome,
    GatewayReceipt,
    IdempotencyConflict,
    MandateAlreadyConsumed,
    MandateService,
    MandateState,
    PaymentDeclined,
    PolicyDenied,
    PolicyEnforcementPoint,
)

T0 = 1_800_000_000.0  # fixed synthetic epoch; tests move the clock by hand


class FakeClock:
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class Fixture(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.audit = AuditLog(clock=self.clock)
        self.authority = AuthorityService(self.audit, clock=self.clock,
                                          revoke_sla_ms=500.0)
        self.mandates = MandateService(self.authority, self.audit,
                                       clock=self.clock)
        self.authority.register_agent(
            "agent-payments-01", owner="treasury-ops",
            scopes={"payments:execute", "payments:read"},
            max_amount_minor=100_000, expires_at=T0 + 3600)

    def issue(self, mandate_id="m-001", amount=25_000, agent="agent-payments-01",
              beneficiary="vendor-acme", expires_at=T0 + 600,
              business_reference=None):
        # Default: one synthetic invoice per mandate, so unrelated tests
        # never collide. Tests for the duplicate-reference rule pass the
        # same reference explicitly.
        if business_reference is None:
            business_reference = f"invoice:INV-{mandate_id}"
        return self.mandates.issue(
            mandate_id, principal="treasury-ops", agent_id=agent,
            purpose="pay synthetic vendor invoice", amount_minor=amount,
            currency="INR", beneficiary=beneficiary, expires_at=expires_at,
            business_reference=business_reference)


class TestDelegation(Fixture):
    def test_delegation_only_narrows(self):
        child = self.authority.delegate(
            "agent-payments-01", "agent-payments-01-sub",
            scopes={"payments:read"}, max_amount_minor=10_000,
            expires_at=T0 + 600)
        self.assertEqual(child.parent_id, "agent-payments-01")

    def test_delegation_cannot_widen_scope_ceiling_or_expiry(self):
        for kwargs in (
            dict(scopes={"payments:execute", "admin:all"},
                 max_amount_minor=10_000, expires_at=T0 + 600),
            dict(scopes={"payments:read"},
                 max_amount_minor=200_000, expires_at=T0 + 600),
            dict(scopes={"payments:read"},
                 max_amount_minor=10_000, expires_at=T0 + 7200),
        ):
            with self.assertRaises(PolicyDenied):
                self.authority.delegate("agent-payments-01", "child-x", **kwargs)


class TestRevocationSLA(Fixture):
    def _peps(self, count=3, reachable=True):
        peps = []
        for i in range(count):
            pep = PolicyEnforcementPoint(f"pep-{i}", self.authority,
                                         cache_ttl_seconds=30.0,
                                         reachable=reachable, clock=self.clock)
            self.authority.register_enforcement_point(pep)
            # Prime each cache with an allow, as a busy gateway would have.
            self.assertTrue(pep.authorize("agent-payments-01", "payments:execute"))
            peps.append(pep)
        return peps

    def test_time_to_revoke_sla_measured_and_met(self):
        """Claim: a misbehaving agent is cut off everywhere, fast, and
        the cut-off is measured — including cached allows."""
        peps = self._peps(3)
        receipt = self.authority.revoke("agent-payments-01",
                                        "anomalous behaviour", actor="soc")
        self.assertLessEqual(receipt.elapsed_ms, receipt.sla_ms)
        self.assertEqual(receipt.acknowledged, 3)
        self.assertTrue(receipt.sla_met)
        for pep in peps:
            self.assertFalse(pep.authorize("agent-payments-01",
                                           "payments:execute"))

    def test_unreachable_enforcement_point_breaks_sla_honestly(self):
        """Claim: if a PEP cannot be reached, the SLA is reported as
        NOT met, and its cached allow is bounded by the cache TTL."""
        peps = self._peps(2)
        partitioned = PolicyEnforcementPoint("pep-partitioned", self.authority,
                                             cache_ttl_seconds=30.0,
                                             reachable=False, clock=self.clock)
        self.authority.register_enforcement_point(partitioned)
        self.assertTrue(partitioned.authorize("agent-payments-01",
                                              "payments:execute"))
        receipt = self.authority.revoke("agent-payments-01", "compromise",
                                        actor="soc")
        self.assertFalse(receipt.sla_met)          # 2/3 acknowledged
        self.assertEqual(receipt.acknowledged, 2)
        # Reachable PEPs deny immediately; the partitioned one serves its
        # stale cache only until TTL expiry — that TTL is the real bound.
        for pep in peps:
            self.assertFalse(pep.authorize("agent-payments-01",
                                           "payments:execute"))
        self.assertTrue(partitioned.authorize("agent-payments-01",
                                              "payments:execute"))
        self.clock.advance(31)
        self.assertFalse(partitioned.authorize("agent-payments-01",
                                               "payments:execute"))

    def test_revoke_cascades_to_delegates(self):
        self.authority.delegate("agent-payments-01", "sub-agent",
                                scopes={"payments:read"},
                                max_amount_minor=10_000, expires_at=T0 + 600)
        receipt = self.authority.revoke("agent-payments-01", "kill switch",
                                        actor="soc")
        self.assertIn("sub-agent", receipt.cascaded_to)
        self.assertFalse(self.authority.is_active("sub-agent"))

    def test_validity_at_execution_not_issue(self):
        """A mandate issued while the agent was valid must still be
        refused if the agent is revoked before dispatch."""
        self.issue()
        self.authority.revoke("agent-payments-01", "kill switch", actor="soc")
        gateway = FakePaymentGateway()
        with self.assertRaises(PolicyDenied):
            self.mandates.dispatch("m-001", gateway)
        self.assertEqual(gateway.debit_count, 0)
        self.assertIs(self.mandates.get("m-001").state, MandateState.ISSUED)


class TestMandateLifecycle(Fixture):
    def test_happy_path_settles_with_one_debit(self):
        self.issue()
        gateway = FakePaymentGateway()
        mandate = self.mandates.dispatch("m-001", gateway)
        self.assertIs(mandate.state, MandateState.SETTLED)
        self.assertEqual(gateway.debit_count, 1)
        self.assertEqual(gateway.total_debited_minor, 25_000)

    def test_over_ceiling_denied_without_consuming_mandate(self):
        self.issue(amount=500_000)  # above the agent's 100_000 ceiling
        gateway = FakePaymentGateway()
        with self.assertRaises(PolicyDenied):
            self.mandates.dispatch("m-001", gateway)
        self.assertEqual(gateway.debit_count, 0)
        self.assertIs(self.mandates.get("m-001").state, MandateState.ISSUED)

    def test_expired_mandate_denied(self):
        self.issue(expires_at=T0 + 60)
        self.clock.advance(61)
        with self.assertRaises(PolicyDenied):
            self.mandates.dispatch("m-001", FakePaymentGateway())

    def test_decline_marks_failed_and_cannot_redispatch(self):
        self.issue()
        gateway = FakePaymentGateway(GatewayMode.DECLINE)
        mandate = self.mandates.dispatch("m-001", gateway)
        self.assertIs(mandate.state, MandateState.FAILED)
        with self.assertRaises(MandateAlreadyConsumed):
            self.mandates.dispatch("m-001", gateway)
        self.assertEqual(gateway.debit_count, 0)

    def test_settled_mandate_cannot_dispatch_twice(self):
        self.issue()
        gateway = FakePaymentGateway()
        self.mandates.dispatch("m-001", gateway)
        with self.assertRaises(MandateAlreadyConsumed):
            self.mandates.dispatch("m-001", gateway)
        self.assertEqual(gateway.debit_count, 1)


class TestTimeoutAndIdempotency(Fixture):
    def test_timeout_after_commit_unknown_then_reconciles_settled(self):
        """The double-spend case: the gateway paid but the answer was
        lost. Retry must be refused; reconciliation, not re-payment,
        resolves it. Exactly one debit throughout."""
        self.issue()
        gateway = FakePaymentGateway(GatewayMode.TIMEOUT_AFTER_COMMIT)
        mandate = self.mandates.dispatch("m-001", gateway)
        self.assertIs(mandate.state, MandateState.UNKNOWN)
        self.assertEqual(gateway.debit_count, 1)   # it did pay

        with self.assertRaises(MandateAlreadyConsumed):
            self.mandates.dispatch("m-001", gateway)   # the fatal retry
        self.assertEqual(gateway.debit_count, 1)        # still one debit
        self.assertEqual(gateway.execute_calls, 1)      # gateway not re-hit

        mandate = self.mandates.reconcile("m-001", gateway)
        self.assertIs(mandate.state, MandateState.SETTLED)
        self.assertIsNotNone(mandate.gateway_receipt_id)
        self.assertEqual(gateway.debit_count, 1)

    def test_timeout_before_commit_reconciles_failed_no_reuse(self):
        """CHANGED (correction, 28 Dec 2026): this test originally asserted
        that reconcile() marks FAILED as soon as no receipt is found.
        That assumption was the double-payment flaw: "no receipt yet"
        does not mean "no payment will ever commit". The mandate now
        stays UNKNOWN while the gateway outcome is pending, and only a
        gateway-confirmed final failure lets reconcile mark FAILED."""
        mandate = self.issue()
        gateway = FakePaymentGateway(GatewayMode.TIMEOUT_BEFORE_COMMIT)
        mandate = self.mandates.dispatch("m-001", gateway)
        self.assertIs(mandate.state, MandateState.UNKNOWN)
        self.assertEqual(gateway.debit_count, 0)
        # No receipt, but also no final outcome: still UNKNOWN.
        mandate = self.mandates.reconcile("m-001", gateway)
        self.assertIs(mandate.state, MandateState.UNKNOWN)
        # The gateway now confirms the payment will never commit.
        gateway.confirm_final_failure(mandate.idempotency_key)
        mandate = self.mandates.reconcile("m-001", gateway)
        self.assertIs(mandate.state, MandateState.FAILED)
        # Even a reconciled-failed mandate is never reused; issue a new one.
        with self.assertRaises(MandateAlreadyConsumed):
            self.mandates.dispatch("m-001", gateway)

    def test_gateway_idempotency_key_defence_in_depth(self):
        """If a caller bypasses the mandate layer and retries the raw
        gateway call with the same mandate-derived key, the gateway
        returns the original receipt and does not debit again."""
        mandate = self.issue()
        gateway = FakePaymentGateway()
        first = gateway.execute(mandate.idempotency_key, 25_000, "vendor-acme")
        second = gateway.execute(mandate.idempotency_key, 25_000, "vendor-acme")
        self.assertEqual(first.receipt_id, second.receipt_id)
        self.assertEqual(gateway.debit_count, 1)

    def test_idempotency_key_reuse_with_different_details_conflicts(self):
        mandate = self.issue()
        gateway = FakePaymentGateway()
        gateway.execute(mandate.idempotency_key, 25_000, "vendor-acme")
        with self.assertRaises(IdempotencyConflict):
            gateway.execute(mandate.idempotency_key, 99_000, "vendor-acme")
        self.assertEqual(gateway.debit_count, 1)


class TestLateCommitAndBusinessReference(Fixture):
    """Correction tests: a timed-out payment that commits late must not
    be payable a second time under a fresh mandate for the same invoice.
    Two controls, either of which alone would have prevented the double
    debit: (1) UNKNOWN until the gateway confirms a final outcome;
    (2) one live mandate per business reference (invoice)."""

    def test_late_commit_after_timeout_cannot_double_pay_invoice(self):
        mandate = self.issue(business_reference="invoice:INV-1")
        gateway = FakePaymentGateway(GatewayMode.TIMEOUT_BEFORE_COMMIT)
        mandate = self.mandates.dispatch("m-001", gateway)
        self.assertIs(mandate.state, MandateState.UNKNOWN)
        # Reconcile finds no receipt, but the outcome is not final.
        self.assertIs(gateway.status(mandate.idempotency_key).outcome,
                      GatewayOutcome.PENDING)
        mandate = self.mandates.reconcile("m-001", gateway)
        self.assertIs(mandate.state, MandateState.UNKNOWN)
        # A replacement mandate for the same invoice is refused.
        with self.assertRaises(DuplicateBusinessReference):
            self.issue("m-002", business_reference="invoice:INV-1")
        # The first payment commits late; reconciliation settles it.
        gateway.commit_pending(mandate.idempotency_key)
        mandate = self.mandates.reconcile("m-001", gateway)
        self.assertIs(mandate.state, MandateState.SETTLED)
        self.assertEqual(gateway.debit_count, 1)
        self.assertEqual(gateway.total_debited_minor, 25_000)
        # Settled also blocks: the invoice is paid, full stop.
        with self.assertRaises(DuplicateBusinessReference):
            self.issue("m-003", business_reference="invoice:INV-1")
        self.assertEqual(gateway.debit_count, 1)

    def test_reissue_allowed_only_after_confirmed_final_failure(self):
        mandate = self.issue(business_reference="invoice:INV-2")
        gateway = FakePaymentGateway(GatewayMode.TIMEOUT_BEFORE_COMMIT)
        self.mandates.dispatch("m-001", gateway)
        with self.assertRaises(DuplicateBusinessReference):
            self.issue("m-002", business_reference="invoice:INV-2")
        gateway.confirm_final_failure(mandate.idempotency_key)
        # Final failure is final: the late commit is now impossible.
        with self.assertRaises(ValueError):
            gateway.commit_pending(mandate.idempotency_key)
        with self.assertRaises(PaymentDeclined):
            gateway.execute(mandate.idempotency_key, 25_000, "vendor-acme")
        mandate = self.mandates.reconcile("m-001", gateway)
        self.assertIs(mandate.state, MandateState.FAILED)
        # Only now may a new mandate for the same invoice be issued.
        self.issue("m-002", business_reference="invoice:INV-2")
        gateway.mode = GatewayMode.SUCCESS  # gateway recovered
        mandate = self.mandates.dispatch("m-002", gateway)
        self.assertIs(mandate.state, MandateState.SETTLED)
        self.assertEqual(gateway.debit_count, 1)

    def test_business_reference_blocks_while_issued(self):
        self.issue(business_reference="invoice:INV-3")
        with self.assertRaises(DuplicateBusinessReference):
            self.issue("m-002", business_reference="invoice:INV-3")
        # A different invoice is unaffected.
        self.issue("m-002", business_reference="invoice:INV-4")

    def test_business_reference_blocks_while_consumed_on_dispatch(self):
        # CONSUMED_ON_DISPATCH is transient inside dispatch(); set it
        # directly to prove the guard covers that state too.
        mandate = self.issue(business_reference="invoice:INV-5")
        mandate.state = MandateState.CONSUMED_ON_DISPATCH
        with self.assertRaises(DuplicateBusinessReference):
            self.issue("m-002", business_reference="invoice:INV-5")

    def test_decline_is_confirmed_failure_so_reissue_is_allowed(self):
        self.issue(business_reference="invoice:INV-6")
        gateway = FakePaymentGateway(GatewayMode.DECLINE)
        mandate = self.mandates.dispatch("m-001", gateway)
        self.assertIs(mandate.state, MandateState.FAILED)
        self.issue("m-002", business_reference="invoice:INV-6")
        gateway.mode = GatewayMode.SUCCESS
        self.assertIs(self.mandates.dispatch("m-002", gateway).state,
                      MandateState.SETTLED)
        self.assertEqual(gateway.debit_count, 1)

    def test_business_reference_is_required_and_non_empty(self):
        with self.assertRaises(TypeError):
            self.mandates.issue(
                "m-001", principal="treasury-ops",
                agent_id="agent-payments-01", purpose="pay invoice",
                amount_minor=25_000, currency="INR",
                beneficiary="vendor-acme", expires_at=T0 + 600)
        for bad in ("", "   ", None):
            with self.assertRaises(PolicyDenied):
                self.mandates.issue(
                    "m-bad", principal="treasury-ops",
                    agent_id="agent-payments-01", purpose="pay invoice",
                    amount_minor=25_000, currency="INR",
                    beneficiary="vendor-acme", expires_at=T0 + 600,
                    business_reference=bad)

    def test_legacy_gateway_without_finality_never_marks_failed(self):
        """Backward compatibility, safely: a gateway whose status()
        still returns receipt-or-None (the old contract) can settle a
        mandate, but a None can no longer mark it FAILED, because the
        old contract cannot distinguish pending from final failure."""
        mandate = self.issue(business_reference="invoice:INV-7")
        gateway = FakePaymentGateway(GatewayMode.TIMEOUT_BEFORE_COMMIT)
        self.mandates.dispatch("m-001", gateway)

        class LegacyGateway:
            def __init__(self, receipt):
                self._receipt = receipt

            def status(self, idempotency_key):
                return self._receipt

        mandate = self.mandates.reconcile("m-001", LegacyGateway(None))
        self.assertIs(mandate.state, MandateState.UNKNOWN)
        receipt = GatewayReceipt("rcpt-legacy", mandate.idempotency_key,
                                 25_000, "vendor-acme")
        mandate = self.mandates.reconcile("m-001", LegacyGateway(receipt))
        self.assertIs(mandate.state, MandateState.SETTLED)

    def test_reconcile_refuses_receipt_that_does_not_match_mandate(self):
        mandate = self.issue(business_reference="invoice:INV-8")
        gateway = FakePaymentGateway(GatewayMode.TIMEOUT_BEFORE_COMMIT)
        self.mandates.dispatch("m-001", gateway)

        class WrongReceiptGateway:
            def status(self, idempotency_key):
                return GatewayReceipt("rcpt-wrong", idempotency_key,
                                      99_000, "vendor-acme")

        with self.assertRaises(IdempotencyConflict):
            self.mandates.reconcile("m-001", WrongReceiptGateway())
        self.assertIs(self.mandates.get("m-001").state, MandateState.UNKNOWN)


class TestAuditEvidence(Fixture):
    def test_hash_chain_verifies_and_detects_tampering(self):
        self.issue()
        self.mandates.dispatch("m-001", FakePaymentGateway())
        self.assertTrue(self.audit.verify())
        # Rewrite history: pretend the amount was smaller.
        for event in self.audit._events:
            if event.event_type == "mandate.issued":
                event.details["amount_minor"] = 1
        self.assertFalse(self.audit.verify())

    def test_every_transition_is_audited(self):
        self.issue()
        gateway = FakePaymentGateway(GatewayMode.TIMEOUT_AFTER_COMMIT)
        self.mandates.dispatch("m-001", gateway)
        self.mandates.reconcile("m-001", gateway)
        types = [e.event_type for e in self.audit.events]
        for expected in ("agent.registered", "mandate.issued",
                         "mandate.consumed_on_dispatch", "mandate.unknown",
                         "mandate.reconciled"):
            self.assertIn(expected, types)
        self.assertTrue(self.audit.verify())


if __name__ == "__main__":
    unittest.main()
