# ADR-001: Consume mandates on dispatch, reconcile on settlement; revocation is a measured SLA

**Status:** Accepted (demonstration artefact, synthetic context)
**Date:** 26 December 2026
**Companion to:** the paper "Agent Identity Is the New IAM"

## Context

An agent authorised to make payments holds a *mandate*: a bounded
authorisation (principal, agent identity, purpose, amount, beneficiary,
expiry). Two operational questions decide whether the design is safe, and
both were sharpened by peer discussion after the paper was published:

1. **When is a mandate consumed?** If consumption is recorded only when
   the payment settles, a gateway timeout — where the payment may already
   have committed but the response was lost — leaves a mandate that looks
   unused. Retrying it double-spends. This is not an edge case; it is the
   normal failure mode of distributed payment calls.
2. **How fast is revocation, really?** "We have a kill switch" is an
   assertion. Enforcement points cache authorisation decisions for
   latency, so a revoked agent can keep acting on a cached "allow" unless
   invalidation is actively pushed and acknowledged, or the cache TTL
   bounds the exposure.

## Decision

**Mandates are consumed on dispatch and reconciled on settlement.**

- Lifecycle: `issued → consumed_on_dispatch → settled | failed`, with
  `unknown` as a first-class state when the gateway times out.
- The state leaves `issued` *before* the external call. Policy denial
  happens before consumption and does not consume the mandate.
- `unknown` is resolved only by reconciliation — querying the gateway by
  the mandate-derived idempotency key — never by re-dispatching.
- One mandate, one payment, ever. A failed or expired mandate is replaced
  by a new mandate, never reused.
- The idempotency key is derived from the mandate ID and honoured at the
  gateway, so retries below the mandate layer return the original
  receipt; key reuse with different details is a hard conflict.

**Revocation is a measured SLA with acknowledgements.**

- `revoke()` cascades to delegates, invalidates cached allows at every
  registered enforcement point, and returns a receipt with measured
  elapsed time and acknowledgement count.
- The SLA is met only if revocation was both fast *and* complete. An
  unreachable enforcement point fails the SLA explicitly; its cache TTL
  is the stated worst-case bound on continued access.
- Validity is checked at execution time: a mandate issued while an agent
  was valid is refused if the agent has since been revoked or expired,
  or the amount exceeds its ceiling. Delegation only attenuates scopes,
  ceiling and expiry.

## Alternatives considered

- **Consume on settlement.** Simpler mental model ("used when paid"), but
  the timeout-after-commit case leaves a live mandate over a completed
  payment. Rejected: it makes the dangerous state invisible.
- **Treat timeout as failure and retry with backoff.** Standard for
  idempotent reads; for payments it is precisely the double-spend path
  unless every downstream honours idempotency — which cannot be assumed
  of external rails. Rejected as the primary mechanism; idempotency keys
  remain as defence in depth.
- **Two-phase commit with the gateway.** Strongest semantics where
  available, but most payment rails and tool APIs do not offer prepare/
  commit. Reconciliation is the portable equivalent. Rejected as a
  requirement; compatible as an optimisation.
- **Short token expiry instead of revocation.** Bounds exposure but
  cannot react to compromise inside the token lifetime, and pushes
  refresh load everywhere. Retained as a complement (mandate/agent
  expiry), rejected as the sole control.
- **Fire-and-forget revocation broadcast.** Fast, but silent partial
  failure is indistinguishable from success. Rejected: acknowledgements
  are what make the SLA claim honest.

## Consequences

- **Positive:** the double-spend path is closed by construction and
  covered by tests; `unknown` payments become an explicit operations
  queue instead of silent risk; revocation quality is measurable and
  drillable like a fire drill; every transition is hash-chained audit
  evidence.
- **Negative:** `unknown` mandates need a reconciliation process and an
  owner; consume-on-dispatch means a declined-then-corrected payment
  needs a fresh mandate (extra issuance step); acknowledgement tracking
  adds control-plane complexity; cache TTLs must be chosen as a security
  parameter, not only a performance one.
- **Follow-up:** signed mandates and sender-constrained tokens
  (RFC 8693/9396/9449, SPIFFE), durable mandate store with crash-recovery
  test, asynchronous revocation with deadline and breach alerting,
  risk-tiered maker–checker approval state.
