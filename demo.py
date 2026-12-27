"""Run the three scenarios end to end:  PYTHONPATH=src python3 demo.py"""

import time

from governed_agent_identity import (
    AuditLog,
    AuthorityService,
    FakePaymentGateway,
    GatewayMode,
    MandateAlreadyConsumed,
    MandateService,
    PolicyEnforcementPoint,
)

audit = AuditLog()
authority = AuthorityService(audit, revoke_sla_ms=500.0)
mandates = MandateService(authority, audit)
now = time.time()

authority.register_agent("agent-payments-01", owner="treasury-ops",
                         scopes={"payments:execute", "payments:read"},
                         max_amount_minor=100_000, expires_at=now + 3600)
peps = []
for name in ("api-gateway", "mcp-tool-gateway", "payments-service"):
    pep = PolicyEnforcementPoint(name, authority)
    authority.register_enforcement_point(pep)
    pep.authorize("agent-payments-01", "payments:execute")  # prime cache
    peps.append(pep)

print("1) Happy path: mandate consumed on dispatch, settles once")
mandates.issue("m-001", "treasury-ops", "agent-payments-01",
               "pay synthetic vendor invoice", 25_000, "INR",
               "vendor-acme", now + 600)
gateway = FakePaymentGateway()
print("  ", mandates.dispatch("m-001", gateway).state.value,
      "| debits:", gateway.debit_count)

print("2) Timeout after commit: UNKNOWN, retry refused, reconcile settles")
mandates.issue("m-002", "treasury-ops", "agent-payments-01",
               "pay synthetic vendor invoice", 40_000, "INR",
               "vendor-acme", now + 600)
flaky = FakePaymentGateway(GatewayMode.TIMEOUT_AFTER_COMMIT)
print("  ", mandates.dispatch("m-002", flaky).state.value,
      "| debits:", flaky.debit_count)
try:
    mandates.dispatch("m-002", flaky)
except MandateAlreadyConsumed as exc:
    print("   retry refused:", exc)
print("  ", mandates.reconcile("m-002", flaky).state.value,
      "| debits:", flaky.debit_count)

print("3) Kill switch: measured time-to-revoke across enforcement points")
receipt = authority.revoke("agent-payments-01", "anomalous behaviour",
                           actor="soc")
print(f"   revoked in {receipt.elapsed_ms:.2f} ms "
      f"(SLA {receipt.sla_ms:.0f} ms), acknowledged "
      f"{receipt.acknowledged}/{receipt.enforcement_points}, "
      f"sla_met={receipt.sla_met}")
print("   all enforcement points deny:",
      all(not p.authorize("agent-payments-01", "payments:execute")
          for p in peps))
print("Audit chain verifies:", audit.verify(),
      f"({len(audit.events)} events)")
