# Governed Agent Identity — reference implementation

[![tests](https://github.com/ravimishraggn/governed-agent-identity/actions/workflows/tests.yml/badge.svg)](https://github.com/ravimishraggn/governed-agent-identity/actions/workflows/tests.yml)

**Proof build #1 · 26 December 2026 · companion code for the paper
"Agent Identity Is the New IAM" (Governed Autonomy for BFSI)**

A small, runnable, fully tested model of three controls the paper argues
for. Synthetic data only; no employer or client material. Standard-library
Python — nothing to install.

> Autonomy with accountability: agents that act, controls that prove it.

> **Correction, 28 December 2026 — a double-payment flaw in the first
> version, fixed here.** Originally, `reconcile()` marked a timed-out
> mandate `FAILED` whenever the gateway had no receipt. That is wrong:
> "no receipt yet" does not mean "no payment will ever commit". A
> payment could time out, reconcile to `FAILED`, be re-issued as a new
> mandate for the same invoice and pay — and then the first payment
> could commit late, debiting the invoice twice. The fix has two
> independent controls: (1) a mandate stays `UNKNOWN` until the gateway
> confirms a **final** outcome (`pending` is not `failed`); and (2)
> every mandate carries a required **business reference** (e.g. invoice
> ID), and a second mandate for the same reference is refused while the
> first is issued, dispatched, `UNKNOWN` or settled — allowed only
> after a confirmed failure. See
> [`test_late_commit_after_timeout_cannot_double_pay_invoice`](tests/test_governed_agent_identity.py)
> and the ADR-001 amendment. The original flaw is kept visible rather
> than quietly rewritten, because the lesson is the point: *a timeout
> is an unknown, and an unknown is not a failure.*

## The three claims, and the tests that prove them

| # | Claim | Acceptance test (failure case first) |
|---|---|---|
| 1 | **Time-to-revoke is an SLA, not a hope.** Revoking a misbehaving agent cuts it off at every enforcement point — including cached "allow" decisions — and the cut-off time is *measured*. If an enforcement point cannot be reached, the SLA is reported as **not met**, and its stale cache is bounded by TTL. | `test_time_to_revoke_sla_measured_and_met`, `test_unreachable_enforcement_point_breaks_sla_honestly`, `test_revoke_cascades_to_delegates` |
| 2 | **Consume on dispatch, reconcile on settlement — and pending is not failed.** A mandate leaves `ISSUED` *before* the gateway call. A payment timeout lands in an explicit `UNKNOWN` state — never "failed, retry it" — and only a gateway-confirmed **final** outcome resolves it: pending stays `UNKNOWN`. Each mandate also carries a required business reference (invoice ID); a second mandate for the same invoice is refused while the first is issued, dispatched, `UNKNOWN` or settled, and allowed only after a confirmed failure. A late-committing payment therefore cannot be paid twice. | `test_timeout_after_commit_unknown_then_reconciles_settled`, `test_timeout_before_commit_reconciles_failed_no_reuse`, `test_late_commit_after_timeout_cannot_double_pay_invoice`, `test_reissue_allowed_only_after_confirmed_final_failure` |
| 3 | **Validity at execution, attenuation on delegation.** Authority is re-checked when the action runs, not when the mandate was issued; a sub-agent's scopes, value ceiling and expiry can only narrow. | `test_validity_at_execution_not_issue`, `test_delegation_cannot_widen_scope_ceiling_or_expiry`, `test_over_ceiling_denied_without_consuming_mandate` |

Defence in depth: the idempotency key is derived from the mandate ID, so
even a caller that bypasses the mandate layer and retries the raw gateway
call gets the original receipt, not a second debit — and reusing the key
with different payment details is a hard conflict, never a guess
(`test_gateway_idempotency_key_defence_in_depth`,
`test_idempotency_key_reuse_with_different_details_conflicts`).

These acceptance tests were sharpened by peer discussion following the
paper's publication — in particular, specifying *when* a mandate is
consumed relative to dispatch and settlement, and treating revocation
speed as a tested SLA rather than an asserted feature.

## Run it

```bash
PYTHONPATH=src python3 demo.py                          # 4 scenarios
PYTHONPATH=src python3 -m unittest discover -s tests -v # 25 tests
```

Verified 28 Dec 2026 on Python 3.12: **25/25 tests pass** (17 original,
one of them corrected as described above, plus 8 correction tests);
demo revokes
across 3 enforcement points in well under the 500 ms SLA (in-process —
see limitations; the number that matters is the acknowledgement logic,
not the microseconds).

## Architecture

```mermaid
flowchart LR
    P[Principal<br/>human / function] -->|issues mandate| M[MandateService<br/>consume on dispatch]
    A[Agent<br/>first-class identity] -->|presents mandate| M
    M -->|validity at execution| AU[AuthorityService<br/>registry + revocation]
    AU -->|invalidate cache, collect acks| PEP[Policy enforcement points<br/>API / MCP tool gateway / payments]
    M -->|idempotency key = hash of mandate ID| G[Payment gateway]
    M -.->|UNKNOWN: reconcile, never re-pay| G
    AU --> L[(Hash-chained audit log)]
    M --> L
```

Mandate lifecycle — note there is **no arrow back to `ISSUED`**:

```mermaid
stateDiagram-v2
    [*] --> issued
    issued --> consumed_on_dispatch: dispatch (policy passed)
    issued --> issued: policy denied (not consumed)
    consumed_on_dispatch --> settled: gateway confirms
    consumed_on_dispatch --> failed: gateway declines
    consumed_on_dispatch --> unknown: timeout — outcome not known
    unknown --> unknown: reconciliation: outcome pending, not final
    unknown --> settled: gateway confirms final settled outcome
    unknown --> failed: gateway confirms final failure (never merely "no receipt yet")
    settled --> [*]: business reference stays blocked (invoice paid)
    failed --> [*]: only now may a NEW mandate reuse the business reference
```

## Design decisions

See [`docs/ADR-001-consume-on-dispatch-and-revoke-sla.md`](docs/ADR-001-consume-on-dispatch-and-revoke-sla.md)
for the full record: why consume-on-dispatch beats consume-on-settlement,
why `UNKNOWN` must be a first-class state, why the revocation SLA requires
acknowledgements (not just speed), and what was rejected.

## Honest scope and limitations

- **Demonstration, not a product.** In-memory, single-process, synthetic
  gateway. It proves the *state machine and control logic*, not scale.
- **Revocation here is synchronous in-process invalidation.** A real
  deployment needs push invalidation (or token introspection) across
  services; the transferable ideas are the acknowledgement requirement
  and the cache-TTL bound on worst-case time-to-revoke.
- **No cryptography yet.** Mandates are not signed, identities have no
  keys. Production mapping: OAuth 2.0 token exchange (RFC 8693), Rich
  Authorization Requests (RFC 9396), DPoP (RFC 9449), SPIFFE/SPIRE
  workload identity — as discussed in the paper.
- **The audit chain gives tamper evidence, not tamper proof.** Without
  anchoring the chain head in external/WORM storage, an attacker who can
  rewrite the whole log can recompute the chain.
- **Reconciliation requires a gateway finality signal.** `status()` now
  returns `pending | settled | failed`, and only the final two resolve
  `UNKNOWN`. A real gateway must be able to *confirm* final failure —
  a definitive rejection record, a closed settlement window, or a
  tombstoned idempotency key that refuses late arrivals — otherwise
  `UNKNOWN` correctly stays `UNKNOWN` in an operations queue with a
  human/settlement-file process. It must never be guessed into `FAILED`.
  A legacy gateway returning receipt-or-`None` can still settle a
  mandate, but its `None` can no longer fail one.
- **Business-reference uniqueness here is an in-memory check.** A real
  deployment needs the same rule as a database unique constraint /
  transactional check, or two concurrent issuances can race past it.
  References should be namespaced by the caller (`invoice:...`,
  `refund:...`); uniqueness is enforced across the service.
- **An expired-but-never-dispatched `ISSUED` mandate still blocks its
  business reference.** There is no cancel/expire sweep in this model;
  production needs one (with audit) so a stale mandate cannot block an
  invoice forever. Blocking is the safe default until then.

## Reverse-engineering walkthrough (study guide)

Read in this order; each step names the one idea to take away.

1. **`core.py` — `MandateService.dispatch`** (~40 lines). The whole
   double-spend defence is ordering: policy checks first (denial does
   not consume), then the state leaves `ISSUED`, *then* the external
   call. Ask: what breaks if the state change moved after the gateway
   call? (A crash in between = a paid mandate that still looks issuable.)
2. **`FakePaymentGateway`** — the two timeout modes are the point.
   `TIMEOUT_AFTER_COMMIT` is the case most designs silently get wrong:
   the money moved and the answer was lost. `TIMEOUT_BEFORE_COMMIT` is
   the correction case: the request is in flight, `status()` says
   `pending`, and it may still commit late (`commit_pending`) or be
   confirmed finally failed (`confirm_final_failure`, after which a
   late commit is refused). The gateway's idempotency ledger is the
   second line of defence; the business-reference guard in
   `MandateService.issue` is the third.
3. **`AuthorityService.revoke` + `RevocationReceipt.sla_met`** — speed
   alone does not meet the SLA; unacknowledged enforcement points fail
   it. Then read `PolicyEnforcementPoint`: the cache is *why* revocation
   is hard, and its TTL is the honest worst-case bound.
4. **`AuthorityService.delegate`** — attenuation as three subset/ceiling
   checks. Authority only narrows; there is no code path that widens.
5. **`AuditLog`** — hash chaining in ~20 lines, and its stated limit.
6. **Tests as specification** — each test docstring states the claim;
   the timeout test asserts `debit_count == 1` at every step. If you
   change the design, change the claim first.

### Things to change (exercises)

- Add a **risk-tiered approval gate**: mandates above a threshold need a
  second principal's approval before dispatch (maker–checker). Where
  does the state machine gain a state?
- Make revocation **asynchronous with a deadline**: PEPs ack within the
  SLA window or the receipt reports breach. What clock do you trust?
- Persist mandates + audit log to SQLite and kill the process mid-dispatch.
  Which state must be durable *before* the gateway call, and why?
- Sign the mandate (HMAC is enough for the exercise) and verify at the
  gateway. What new failure modes appear?

### Interview talking points

- "Guardrails are probabilistic; identity and policy are deterministic.
  The control plane sits outside the model."
- "A timeout is not a failure — it's an unknown. Systems that retry
  unknowns double-spend; we consume on dispatch and reconcile."
- "No receipt yet is not a final failure. Pending stays unknown until
  the gateway confirms a final outcome — and one invoice gets one live
  mandate, so a late commit can never be paid twice."
- "Kill switches that have never been exercised are decorations. We
  measure time-to-revoke, require acknowledgements from every
  enforcement point, and bound the worst case with cache TTL."
- "Delegation attenuates: scopes, ceiling and expiry only narrow, and
  validity is checked at execution, not at issue."
- "One mandate, one payment, ever. Retry means a new mandate — reuse is
  where double-spends are born."

## Layout

```
src/governed_agent_identity/core.py   # the whole implementation, one file
tests/test_governed_agent_identity.py # 25 acceptance tests
demo.py                               # four scenarios end to end
.github/workflows/tests.yml           # CI: unittest + demo
docs/ADR-001-....md                   # decision record
```

*Views and code are the author's; synthetic demonstration only.*
