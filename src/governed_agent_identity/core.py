"""Governed agent identity: a small, runnable reference implementation.

Synthetic demonstration only. It models three controls from the paper
"Agent Identity Is the New IAM":

1. Agents are first-class, revocable identities; delegation only narrows.
2. Revocation is measured against a time-to-revoke SLA, and the SLA is
   only claimed when every enforcement point acknowledges invalidation.
3. A payment mandate is consumed on dispatch and reconciled on
   settlement, so a timeout leaves an explicit UNKNOWN state that can
   never double-spend on retry.

Correction (28 December 2026): the first version resolved UNKNOWN to
FAILED whenever reconciliation found no receipt. That was wrong — "no
receipt yet" is not "no payment will ever commit", so a payment that
committed late could be paid a second time under a fresh mandate for
the same invoice. UNKNOWN now resolves only on a gateway-confirmed
final outcome, and each mandate carries a required business reference
(e.g. invoice ID) of which only one live mandate may exist. See
ADR-001, amendment of 28 December 2026.

Standard library only. Money is integer minor units (paise/cents), never
floats. Time is injected (`clock`) so tests are deterministic.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Dict, FrozenSet, List, Optional

Clock = Callable[[], float]


# ---------------------------------------------------------------- errors
class PolicyDenied(Exception):
    """Deterministic policy said no. The mandate is NOT consumed."""


class MandateAlreadyConsumed(Exception):
    """Dispatch was attempted on a mandate that already left ISSUED."""


class DuplicateBusinessReference(PolicyDenied):
    """A live mandate already exists for this business reference.

    Raised when issuing a second mandate for the same invoice (or other
    business reference) while an earlier one is ISSUED, dispatched,
    UNKNOWN or SETTLED. A new mandate is allowed only after the earlier
    one is confirmed FAILED. Subclasses PolicyDenied so existing
    policy-denial handling catches it.
    """


class IdempotencyConflict(Exception):
    """Same idempotency key, different payment details. Never guess."""


class PaymentDeclined(Exception):
    """Gateway definitively refused. Safe to mark the mandate FAILED."""


class PaymentTimeout(Exception):
    """No answer from the gateway. The payment may or may not exist.

    This is the dangerous case: treating it as failure and retrying is
    how double-spends happen. The mandate goes to UNKNOWN instead.
    """


# ------------------------------------------------------------------ audit
@dataclass
class AuditEvent:
    seq: int
    at: float
    event_type: str
    actor: str
    details: Dict[str, object]
    prev_hash: str
    event_hash: str


class AuditLog:
    """Append-only, hash-chained evidence log.

    Each event hashes the previous event's hash plus its own canonical
    content, so editing history breaks verification. This gives tamper
    *evidence*, not tamper *proof*: a real deployment anchors the chain
    head in WORM/external storage (see ADR-001).
    """

    GENESIS = "0" * 64

    def __init__(self, clock: Clock = time.time) -> None:
        self._clock = clock
        self._events: List[AuditEvent] = []

    @staticmethod
    def _hash(prev_hash: str, seq: int, at: float, event_type: str,
              actor: str, details: Dict[str, object]) -> str:
        canonical = json.dumps(
            {"seq": seq, "at": at, "type": event_type, "actor": actor,
             "details": details, "prev": prev_hash},
            sort_keys=True, separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode()).hexdigest()

    def record(self, event_type: str, actor: str,
               details: Optional[Dict[str, object]] = None) -> AuditEvent:
        details = dict(details or {})
        prev = self._events[-1].event_hash if self._events else self.GENESIS
        seq = len(self._events) + 1
        at = self._clock()
        event = AuditEvent(
            seq=seq, at=at, event_type=event_type, actor=actor,
            details=details, prev_hash=prev,
            event_hash=self._hash(prev, seq, at, event_type, actor, details),
        )
        self._events.append(event)
        return event

    @property
    def events(self) -> List[AuditEvent]:
        return list(self._events)

    def verify(self) -> bool:
        prev = self.GENESIS
        for event in self._events:
            if event.prev_hash != prev:
                return False
            expected = self._hash(prev, event.seq, event.at,
                                  event.event_type, event.actor, event.details)
            if expected != event.event_hash:
                return False
            prev = event.event_hash
        return True


# --------------------------------------------------------------- identity
@dataclass
class AgentIdentity:
    agent_id: str
    owner: str                       # named human/function accountable
    scopes: FrozenSet[str]
    max_amount_minor: int            # per-action value ceiling
    expires_at: float
    parent_id: Optional[str] = None  # set when created by delegation
    revoked_at: Optional[float] = None
    revoke_reason: Optional[str] = None


@dataclass
class RevocationReceipt:
    agent_id: str
    revoked_at: float
    elapsed_ms: float                # measured, not asserted
    sla_ms: float
    enforcement_points: int
    acknowledged: int
    cascaded_to: List[str] = field(default_factory=list)

    @property
    def sla_met(self) -> bool:
        """The SLA is met only if revocation was fast AND complete.

        A fast revoke that one enforcement point never heard about is
        not a met SLA; it is an incident with good latency.
        """
        return (self.elapsed_ms <= self.sla_ms
                and self.acknowledged == self.enforcement_points)


class PolicyEnforcementPoint:
    """A tool gateway / API front door that caches authorisations.

    Caching is why revocation is hard: a cached "allow" outlives the
    revoke unless it is actively invalidated or its TTL expires. The
    cache TTL therefore bounds worst-case time-to-revoke for any
    enforcement point that cannot be reached.
    """

    def __init__(self, name: str, authority: "AuthorityService",
                 cache_ttl_seconds: float = 30.0, reachable: bool = True,
                 clock: Clock = time.time) -> None:
        self.name = name
        self._authority = authority
        self._ttl = cache_ttl_seconds
        self.reachable = reachable   # False simulates a partitioned PEP
        self._clock = clock
        self._cache: Dict[str, tuple] = {}  # (agent,scope) -> expiry

    def authorize(self, agent_id: str, scope: str) -> bool:
        key = (agent_id, scope)
        cached_until = self._cache.get(key)
        if cached_until is not None and self._clock() < cached_until:
            return True              # served from cache; see class docstring
        allowed = self._authority.check(agent_id, scope)
        if allowed:
            agent = self._authority.get(agent_id)
            self._cache[key] = min(agent.expires_at, self._clock() + self._ttl)
        return allowed

    def invalidate(self, agent_id: str) -> bool:
        """Drop cached allows for an agent. Returns True if acknowledged."""
        if not self.reachable:
            return False
        self._cache = {k: v for k, v in self._cache.items() if k[0] != agent_id}
        return True


class AuthorityService:
    """Registry of agent identities and the revocation control plane."""

    def __init__(self, audit: AuditLog, clock: Clock = time.time,
                 revoke_sla_ms: float = 500.0) -> None:
        self._audit = audit
        self._clock = clock
        self._sla_ms = revoke_sla_ms
        self._agents: Dict[str, AgentIdentity] = {}
        self._peps: List[PolicyEnforcementPoint] = []

    # -- registration --------------------------------------------------
    def register_agent(self, agent_id: str, owner: str, scopes,
                       max_amount_minor: int, expires_at: float) -> AgentIdentity:
        if agent_id in self._agents:
            raise PolicyDenied(f"agent {agent_id!r} already registered")
        agent = AgentIdentity(agent_id, owner, frozenset(scopes),
                              max_amount_minor, expires_at)
        self._agents[agent_id] = agent
        self._audit.record("agent.registered", owner,
                           {"agent": agent_id, "scopes": sorted(agent.scopes)})
        return agent

    def delegate(self, parent_id: str, child_id: str, scopes,
                 max_amount_minor: int, expires_at: float) -> AgentIdentity:
        """Create a sub-agent. Authority only ever narrows (attenuation)."""
        parent = self.get(parent_id)
        if not self.is_active(parent_id):
            raise PolicyDenied("cannot delegate from an inactive agent")
        child_scopes = frozenset(scopes)
        if not child_scopes <= parent.scopes:
            raise PolicyDenied("delegation cannot widen scopes")
        if max_amount_minor > parent.max_amount_minor:
            raise PolicyDenied("delegation cannot raise the value ceiling")
        if expires_at > parent.expires_at:
            raise PolicyDenied("delegation cannot outlive the parent")
        child = AgentIdentity(child_id, parent.owner, child_scopes,
                              max_amount_minor, expires_at, parent_id=parent_id)
        if child_id in self._agents:
            raise PolicyDenied(f"agent {child_id!r} already registered")
        self._agents[child_id] = child
        self._audit.record("agent.delegated", parent.owner,
                           {"parent": parent_id, "child": child_id,
                            "scopes": sorted(child_scopes)})
        return child

    def register_enforcement_point(self, pep: PolicyEnforcementPoint) -> None:
        self._peps.append(pep)

    # -- checks ----------------------------------------------------------
    def get(self, agent_id: str) -> AgentIdentity:
        try:
            return self._agents[agent_id]
        except KeyError:
            raise PolicyDenied(f"unknown agent {agent_id!r}") from None

    def is_active(self, agent_id: str) -> bool:
        agent = self._agents.get(agent_id)
        return bool(agent and agent.revoked_at is None
                    and self._clock() < agent.expires_at)

    def check(self, agent_id: str, scope: str,
               amount_minor: Optional[int] = None) -> bool:
        """Validity is evaluated at execution time, not issue time."""
        agent = self._agents.get(agent_id)
        if agent is None or not self.is_active(agent_id):
            return False
        if scope not in agent.scopes:
            return False
        if amount_minor is not None and amount_minor > agent.max_amount_minor:
            return False
        return True

    # -- revocation ------------------------------------------------------
    def revoke(self, agent_id: str, reason: str, actor: str) -> RevocationReceipt:
        """Revoke an agent and its delegates; measure time-to-revoke.

        The receipt reports measured elapsed time and how many
        enforcement points acknowledged cache invalidation. Callers
        must check `receipt.sla_met` — a partial revoke needs incident
        handling (e.g. blocking at the network layer), not silence.
        """
        started = time.perf_counter()
        now = self._clock()
        targets = [agent_id] + self._descendants(agent_id)
        for target in targets:
            agent = self.get(target)
            if agent.revoked_at is None:
                agent.revoked_at = now
                agent.revoke_reason = reason
        acknowledged = sum(
            1 for pep in self._peps
            if all(pep.invalidate(t) for t in targets)
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        receipt = RevocationReceipt(
            agent_id=agent_id, revoked_at=now, elapsed_ms=elapsed_ms,
            sla_ms=self._sla_ms, enforcement_points=len(self._peps),
            acknowledged=acknowledged, cascaded_to=targets[1:],
        )
        self._audit.record("agent.revoked", actor, {
            "agent": agent_id, "reason": reason,
            "cascaded_to": targets[1:],
            "elapsed_ms": round(elapsed_ms, 3),
            "acknowledged": f"{acknowledged}/{len(self._peps)}",
            "sla_met": receipt.sla_met,
        })
        return receipt

    def _descendants(self, agent_id: str) -> List[str]:
        children = [a.agent_id for a in self._agents.values()
                    if a.parent_id == agent_id]
        result: List[str] = []
        for child in children:
            result.append(child)
            result.extend(self._descendants(child))
        return result


# ---------------------------------------------------------------- mandate
class MandateState(Enum):
    ISSUED = "issued"
    CONSUMED_ON_DISPATCH = "consumed_on_dispatch"  # transient, pre-gateway
    UNKNOWN = "unknown"          # dispatched, outcome not yet reconciled
    SETTLED = "settled"          # gateway confirms the payment exists
    FAILED = "failed"            # gateway confirms no payment was made


@dataclass
class Mandate:
    """A signed, bounded authorisation for one consequential action.

    One mandate, one payment, ever. If it fails or expires, issue a new
    mandate — reuse is where double-spends are born.
    """

    mandate_id: str
    principal: str                   # who authorised (human/function)
    agent_id: str
    purpose: str
    amount_minor: int
    currency: str
    beneficiary: str
    business_reference: str          # e.g. "invoice:INV-1"; see issue()
    expires_at: float
    state: MandateState = MandateState.ISSUED
    gateway_receipt_id: Optional[str] = None

    @property
    def idempotency_key(self) -> str:
        """Derived from the mandate ID, so every retry of the same
        mandate presents the same key and the gateway can dedupe."""
        return hashlib.sha256(f"mandate:{self.mandate_id}".encode()).hexdigest()


@dataclass
class GatewayReceipt:
    receipt_id: str
    idempotency_key: str
    amount_minor: int
    beneficiary: str


class GatewayOutcome(Enum):
    """What the gateway can say about an idempotency key.

    PENDING is not a failure: the payment may still commit. Only
    SETTLED and FAILED are final, and only a final outcome may resolve
    a mandate out of UNKNOWN.
    """

    PENDING = "pending"    # not final; may still commit (or fail)
    SETTLED = "settled"    # final: the payment exists
    FAILED = "failed"      # final: the payment will never commit


@dataclass
class GatewayStatus:
    outcome: GatewayOutcome
    receipt: Optional[GatewayReceipt] = None  # set iff outcome is SETTLED

    @property
    def is_final(self) -> bool:
        return self.outcome is not GatewayOutcome.PENDING


class GatewayMode(Enum):
    SUCCESS = "success"
    DECLINE = "decline"                              # final refusal
    TIMEOUT_AFTER_COMMIT = "timeout_after_commit"    # paid, answer lost
    # Timed out before commit: the request is in flight and MAY STILL
    # COMMIT LATE. Its outcome is PENDING until the gateway confirms a
    # final result (commit_pending / confirm_final_failure below, which
    # simulate the gateway reaching that final state).
    TIMEOUT_BEFORE_COMMIT = "timeout_before_commit"


class FakePaymentGateway:
    """Synthetic gateway honouring idempotency keys, as real ones should.

    Defence in depth: even if a caller retries past the mandate layer,
    the same key returns the original receipt and never debits twice.
    """

    def __init__(self, mode: GatewayMode = GatewayMode.SUCCESS) -> None:
        self.mode = mode
        self._ledger: Dict[str, GatewayReceipt] = {}
        # In-flight payments that timed out before commit. They have not
        # debited yet, but they still may: that is the whole point.
        self._pending: Dict[str, tuple] = {}   # key -> (amount, beneficiary)
        # Keys the gateway has confirmed will never commit (declined, or
        # final failure confirmed). Tombstoned: a late arrival for such
        # a key is refused, never debited.
        self._final_failed: set = set()
        self.execute_calls = 0

    @property
    def debit_count(self) -> int:
        return len(self._ledger)

    @property
    def total_debited_minor(self) -> int:
        return sum(r.amount_minor for r in self._ledger.values())

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def execute(self, idempotency_key: str, amount_minor: int,
                beneficiary: str) -> GatewayReceipt:
        self.execute_calls += 1
        existing = self._ledger.get(idempotency_key)
        if existing is not None:
            if (existing.amount_minor != amount_minor
                    or existing.beneficiary != beneficiary):
                raise IdempotencyConflict(
                    "idempotency key reused with different payment details")
            return existing          # retry: original receipt, no new debit
        if idempotency_key in self._final_failed:
            raise PaymentDeclined(
                "gateway confirmed final failure for this key; "
                "it will never commit")
        pending = self._pending.get(idempotency_key)
        if pending is not None:
            if pending != (amount_minor, beneficiary):
                raise IdempotencyConflict(
                    "idempotency key reused with different payment details")
            raise PaymentTimeout(
                "no response; payment is still pending, outcome not final")
        if self.mode is GatewayMode.DECLINE:
            self._final_failed.add(idempotency_key)
            raise PaymentDeclined("gateway declined the payment")
        if self.mode is GatewayMode.TIMEOUT_BEFORE_COMMIT:
            self._pending[idempotency_key] = (amount_minor, beneficiary)
            raise PaymentTimeout(
                "no response; payment not yet committed and may still "
                "commit late — outcome pending, not failed")
        receipt = GatewayReceipt(
            receipt_id=f"rcpt-{len(self._ledger) + 1:04d}",
            idempotency_key=idempotency_key,
            amount_minor=amount_minor, beneficiary=beneficiary,
        )
        self._ledger[idempotency_key] = receipt
        if self.mode is GatewayMode.TIMEOUT_AFTER_COMMIT:
            raise PaymentTimeout("no response; payment WAS committed")
        return receipt

    def status(self, idempotency_key: str) -> GatewayStatus:
        """Reconciliation lookup with explicit finality.

        SETTLED and FAILED are final. Anything else — in flight, or a
        key the gateway has never seen (it may still arrive late) — is
        PENDING. The previous contract returned None for "no receipt",
        which callers could not distinguish from final failure; that
        ambiguity caused the double-payment flaw corrected here.
        """
        receipt = self._ledger.get(idempotency_key)
        if receipt is not None:
            return GatewayStatus(GatewayOutcome.SETTLED, receipt)
        if idempotency_key in self._final_failed:
            return GatewayStatus(GatewayOutcome.FAILED)
        return GatewayStatus(GatewayOutcome.PENDING)

    def commit_pending(self, idempotency_key: str) -> GatewayReceipt:
        """Simulate an in-flight payment finally committing (late).

        Test/demo control representing the gateway reaching a final
        settled state after a timeout. Impossible after a confirmed
        final failure: final means final.
        """
        if idempotency_key in self._final_failed:
            raise ValueError(
                "cannot commit: gateway already confirmed final failure")
        pending = self._pending.pop(idempotency_key, None)
        if pending is None:
            raise ValueError("no pending payment for this idempotency key")
        amount_minor, beneficiary = pending
        receipt = GatewayReceipt(
            receipt_id=f"rcpt-{len(self._ledger) + 1:04d}",
            idempotency_key=idempotency_key,
            amount_minor=amount_minor, beneficiary=beneficiary,
        )
        self._ledger[idempotency_key] = receipt
        return receipt

    def confirm_final_failure(self, idempotency_key: str) -> None:
        """Simulate the gateway confirming a payment will never commit.

        In a real deployment this confirmation must come from the
        gateway/rail itself — e.g. a definitive rejection record, a
        closed settlement window, or a tombstoned idempotency key that
        makes any late arrival refuse rather than debit. Without such
        a guarantee, UNKNOWN must stay UNKNOWN (operations queue), not
        be guessed into FAILED.
        """
        if idempotency_key in self._ledger:
            raise ValueError("cannot fail: payment already settled")
        self._pending.pop(idempotency_key, None)
        self._final_failed.add(idempotency_key)


class MandateService:
    """Issues mandates and drives consume-on-dispatch / reconcile."""

    PAYMENT_SCOPE = "payments:execute"

    def __init__(self, authority: AuthorityService, audit: AuditLog,
                 clock: Clock = time.time) -> None:
        self._authority = authority
        self._audit = audit
        self._clock = clock
        self._mandates: Dict[str, Mandate] = {}

    # States in which a mandate still owns its business reference.
    # FAILED is absent: a confirmed-failed mandate releases the
    # reference so a replacement may be issued. Every other state —
    # including SETTLED (already paid) and UNKNOWN (may yet pay) —
    # blocks a second mandate for the same invoice.
    _REFERENCE_BLOCKING_STATES = frozenset({
        MandateState.ISSUED,
        MandateState.CONSUMED_ON_DISPATCH,
        MandateState.UNKNOWN,
        MandateState.SETTLED,
    })

    def issue(self, mandate_id: str, principal: str, agent_id: str,
              purpose: str, amount_minor: int, currency: str,
              beneficiary: str, expires_at: float, *,
              business_reference: str) -> Mandate:
        """Issue a mandate for one business obligation.

        `business_reference` (keyword-only, required) identifies the
        obligation being paid — e.g. "invoice:INV-1". It is required,
        not optional, because an optional guard is no guard: a caller
        who forgets it would silently lose duplicate protection, which
        is exactly how the same invoice gets paid twice. Callers should
        namespace references ("invoice:...", "refund:..."); uniqueness
        is enforced across this service, not per agent or beneficiary.

        A second mandate for the same reference is refused while an
        earlier one is ISSUED, CONSUMED_ON_DISPATCH, UNKNOWN or
        SETTLED. It is allowed after the earlier mandate is confirmed
        FAILED (declined, or reconciliation on a gateway-confirmed
        final failure) — never merely because no receipt was found.
        """
        if mandate_id in self._mandates:
            raise PolicyDenied(f"mandate {mandate_id!r} already exists")
        if amount_minor <= 0:
            raise PolicyDenied("amount must be positive minor units")
        if not isinstance(business_reference, str) \
                or not business_reference.strip():
            raise PolicyDenied(
                "business_reference is required and must be non-empty "
                "(e.g. 'invoice:INV-1')")
        business_reference = business_reference.strip()
        for existing in self._mandates.values():
            if (existing.business_reference == business_reference
                    and existing.state in self._REFERENCE_BLOCKING_STATES):
                raise DuplicateBusinessReference(
                    f"business reference {business_reference!r} already "
                    f"has mandate {existing.mandate_id!r} in state "
                    f"{existing.state.value}; reconcile it, or wait for "
                    "a confirmed failure before issuing a replacement")
        mandate = Mandate(mandate_id, principal, agent_id, purpose,
                          amount_minor, currency, beneficiary,
                          business_reference, expires_at)
        self._mandates[mandate_id] = mandate
        self._audit.record("mandate.issued", principal, {
            "mandate": mandate_id, "agent": agent_id,
            "amount_minor": amount_minor, "currency": currency,
            "beneficiary": beneficiary,
            "business_reference": business_reference,
        })
        return mandate

    def get(self, mandate_id: str) -> Mandate:
        return self._mandates[mandate_id]

    def dispatch(self, mandate_id: str,
                 gateway: FakePaymentGateway) -> Mandate:
        """Consume the mandate, then call the gateway exactly once.

        Order matters: the state leaves ISSUED *before* the external
        call. Any crash or timeout after that point leaves a consumed
        mandate that cannot be dispatched again — the safe failure.
        Policy checks run first and do not consume the mandate, so a
        denied attempt can be corrected and re-presented while valid.
        """
        mandate = self.get(mandate_id)
        if mandate.state is not MandateState.ISSUED:
            raise MandateAlreadyConsumed(
                f"mandate {mandate_id!r} is {mandate.state.value}; "
                "reconcile it or issue a new mandate")
        # Validity at execution: re-check identity, scope, ceiling and
        # expiry now — a mandate issued while valid may since have been
        # revoked, narrowed or expired.
        if self._clock() >= mandate.expires_at:
            raise PolicyDenied("mandate expired before dispatch")
        if not self._authority.check(mandate.agent_id, self.PAYMENT_SCOPE,
                                     mandate.amount_minor):
            raise PolicyDenied(
                "agent not authorised at execution time "
                "(revoked, expired, missing scope, or over ceiling)")

        mandate.state = MandateState.CONSUMED_ON_DISPATCH
        self._audit.record("mandate.consumed_on_dispatch", mandate.agent_id,
                           {"mandate": mandate_id,
                            "idempotency_key": mandate.idempotency_key[:12]})
        try:
            receipt = gateway.execute(mandate.idempotency_key,
                                      mandate.amount_minor, mandate.beneficiary)
        except PaymentDeclined:
            mandate.state = MandateState.FAILED
            self._audit.record("mandate.failed", mandate.agent_id,
                               {"mandate": mandate_id, "reason": "declined"})
        except PaymentTimeout:
            # Explicit unknown. Not failed, not retryable: reconcile.
            mandate.state = MandateState.UNKNOWN
            self._audit.record("mandate.unknown", mandate.agent_id,
                               {"mandate": mandate_id,
                                "reason": "gateway timeout; reconcile required"})
        else:
            mandate.state = MandateState.SETTLED
            mandate.gateway_receipt_id = receipt.receipt_id
            self._audit.record("mandate.settled", mandate.agent_id,
                               {"mandate": mandate_id,
                                "receipt": receipt.receipt_id})
        return mandate

    def reconcile(self, mandate_id: str,
                  gateway: FakePaymentGateway) -> Mandate:
        """Resolve UNKNOWN only on a gateway-confirmed final outcome.

        Pending is not failed. If the gateway cannot yet confirm a
        final settled/failed outcome, the mandate stays UNKNOWN — the
        payment may still commit late, and its business reference stays
        blocked meanwhile. Never re-pay to resolve an unknown.

        Backward compatibility: a legacy gateway whose status() returns
        a receipt or None (the old contract) can still settle a mandate
        by returning the receipt, but None no longer marks FAILED,
        because the old contract cannot distinguish "pending" from
        "final failure". Such a gateway needs a finality signal before
        its unknowns can ever be failed.
        """
        mandate = self.get(mandate_id)
        if mandate.state is not MandateState.UNKNOWN:
            return mandate
        status = gateway.status(mandate.idempotency_key)
        if isinstance(status, GatewayStatus):
            if not status.is_final:
                self._audit.record("mandate.reconcile_pending",
                                   "reconciliation",
                                   {"mandate": mandate_id,
                                    "outcome": "pending_not_final"})
                return mandate
            if status.outcome is GatewayOutcome.FAILED:
                mandate.state = MandateState.FAILED
                self._audit.record("mandate.reconciled", "reconciliation",
                                   {"mandate": mandate_id,
                                    "outcome": "failed_confirmed_final"})
                return mandate
            receipt = status.receipt
        else:
            receipt = status  # legacy receipt-or-None contract
            if receipt is None:
                self._audit.record("mandate.reconcile_pending",
                                   "reconciliation",
                                   {"mandate": mandate_id,
                                    "outcome": "legacy_no_receipt_not_final"})
                return mandate
        if (receipt is None
                or receipt.idempotency_key != mandate.idempotency_key
                or receipt.amount_minor != mandate.amount_minor
                or receipt.beneficiary != mandate.beneficiary):
            # A receipt that does not match this mandate proves nothing
            # about this payment. Stay UNKNOWN; surface the conflict.
            self._audit.record("mandate.reconcile_conflict",
                               "reconciliation",
                               {"mandate": mandate_id,
                                "outcome": "receipt_mismatch"})
            raise IdempotencyConflict(
                "gateway receipt does not match mandate "
                f"{mandate_id!r}; mandate remains UNKNOWN")
        mandate.state = MandateState.SETTLED
        mandate.gateway_receipt_id = receipt.receipt_id
        self._audit.record("mandate.reconciled", "reconciliation",
                           {"mandate": mandate_id, "outcome": "settled"})
        return mandate
