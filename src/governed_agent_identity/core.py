"""Governed agent identity: a small, runnable reference implementation.

Synthetic demonstration only. It models three controls from the paper
"Agent Identity Is the New IAM":

1. Agents are first-class, revocable identities; delegation only narrows.
2. Revocation is measured against a time-to-revoke SLA, and the SLA is
   only claimed when every enforcement point acknowledges invalidation.
3. A payment mandate is consumed on dispatch and reconciled on
   settlement, so a timeout leaves an explicit UNKNOWN state that can
   never double-spend on retry.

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


class GatewayMode(Enum):
    SUCCESS = "success"
    DECLINE = "decline"
    TIMEOUT_AFTER_COMMIT = "timeout_after_commit"    # paid, answer lost
    TIMEOUT_BEFORE_COMMIT = "timeout_before_commit"  # never paid


class FakePaymentGateway:
    """Synthetic gateway honouring idempotency keys, as real ones should.

    Defence in depth: even if a caller retries past the mandate layer,
    the same key returns the original receipt and never debits twice.
    """

    def __init__(self, mode: GatewayMode = GatewayMode.SUCCESS) -> None:
        self.mode = mode
        self._ledger: Dict[str, GatewayReceipt] = {}
        self.execute_calls = 0

    @property
    def debit_count(self) -> int:
        return len(self._ledger)

    @property
    def total_debited_minor(self) -> int:
        return sum(r.amount_minor for r in self._ledger.values())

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
        if self.mode is GatewayMode.DECLINE:
            raise PaymentDeclined("gateway declined the payment")
        if self.mode is GatewayMode.TIMEOUT_BEFORE_COMMIT:
            raise PaymentTimeout("no response; payment was not committed")
        receipt = GatewayReceipt(
            receipt_id=f"rcpt-{len(self._ledger) + 1:04d}",
            idempotency_key=idempotency_key,
            amount_minor=amount_minor, beneficiary=beneficiary,
        )
        self._ledger[idempotency_key] = receipt
        if self.mode is GatewayMode.TIMEOUT_AFTER_COMMIT:
            raise PaymentTimeout("no response; payment WAS committed")
        return receipt

    def status(self, idempotency_key: str) -> Optional[GatewayReceipt]:
        """Reconciliation lookup: the receipt, or None if never paid."""
        return self._ledger.get(idempotency_key)


class MandateService:
    """Issues mandates and drives consume-on-dispatch / reconcile."""

    PAYMENT_SCOPE = "payments:execute"

    def __init__(self, authority: AuthorityService, audit: AuditLog,
                 clock: Clock = time.time) -> None:
        self._authority = authority
        self._audit = audit
        self._clock = clock
        self._mandates: Dict[str, Mandate] = {}

    def issue(self, mandate_id: str, principal: str, agent_id: str,
              purpose: str, amount_minor: int, currency: str,
              beneficiary: str, expires_at: float) -> Mandate:
        if mandate_id in self._mandates:
            raise PolicyDenied(f"mandate {mandate_id!r} already exists")
        if amount_minor <= 0:
            raise PolicyDenied("amount must be positive minor units")
        mandate = Mandate(mandate_id, principal, agent_id, purpose,
                          amount_minor, currency, beneficiary, expires_at)
        self._mandates[mandate_id] = mandate
        self._audit.record("mandate.issued", principal, {
            "mandate": mandate_id, "agent": agent_id,
            "amount_minor": amount_minor, "currency": currency,
            "beneficiary": beneficiary,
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
        """Resolve UNKNOWN by asking the gateway, never by re-paying."""
        mandate = self.get(mandate_id)
        if mandate.state is not MandateState.UNKNOWN:
            return mandate
        receipt = gateway.status(mandate.idempotency_key)
        if receipt is not None:
            mandate.state = MandateState.SETTLED
            mandate.gateway_receipt_id = receipt.receipt_id
            outcome = "settled"
        else:
            mandate.state = MandateState.FAILED
            outcome = "failed_no_payment_found"
        self._audit.record("mandate.reconciled", "reconciliation",
                           {"mandate": mandate_id, "outcome": outcome})
        return mandate
