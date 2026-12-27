# Governed Agent Identity — reference implementation

**Proof build #1 · 26 December 2026 · companion code for the paper
"Agent Identity Is the New IAM" (Governed Autonomy for BFSI)**

A small, runnable, fully tested model of three controls the paper argues
for. Synthetic data only; no employer or client material. Standard-library
Python — nothing to install.

> Autonomy with accountability: agents that act, controls that prove it.

## The three claims, and the tests that prove them

| # | Claim | Acceptance test (failure case first) |
|---|---|---|
| 1 | **Time-to-revoke is an SLA, not a hope.** Revoking a misbehaving agent cuts it off at every enforcement point — including cached "allow" decisions — and the cut-off time is *measured*. If an enforcement point cannot be reached, the SLA is reported as **not met**, and its stale cache is bounded by TTL. | `test_time_to_revoke_sla_measured_and_met`, `test_unreachable_enforcement_point_breaks_sla_honestly`, `test_revoke_cascades_to_delegates` |
| 2 | **Consume on dispatch, reconcile on settlement.** A mandate leaves `ISSUED` *before* the gateway call. A payment timeout therefore lands in an explicit `UNKNOWN` state — never "failed, retry it" — and reconciliation (asking the gateway, not re-paying) resolves it. A retry can never double-spend. | `test_timeout_after_commit_unknown_then_reconciles_settled`, `test_timeout_before_commit_reconciles_failed_no_reuse` |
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
PYTHONPATH=src python3 demo.py                          # 3 scenarios, ~10 lines of output
PYTHONPATH=src python3 -m unittest discover -s tests -v # 17 tests
```

Verified 26 Dec 2026 on Python 3.12: **17/17 tests pass**; demo revokes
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
    unknown --> settled: reconciliation finds the payment
    unknown --> failed: reconciliation finds no payment
    settled --> [*]
    failed --> [*]: issue a NEW mandate to retry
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
- **Reconciliation assumes the gateway can answer status by idempotency
  key.** Where it cannot, `UNKNOWN` needs an operations queue with a
  human/settlement-file process — the state still must exist.

## Reverse-engineering walkthrough (study guide)

Read in this order; each step names the one idea to take away.

1. **`core.py` — `MandateService.dispatch`** (~40 lines). The whole
   double-spend defence is ordering: policy checks first (denial does
   not consume), then the state leaves `ISSUED`, *then* the external
   call. Ask: what breaks if the state change moved after the gateway
   call? (A crash in between = a paid mandate that still looks issuable.)
2. **`FakePaymentGateway`** — the two timeout modes are the point.
   `TIMEOUT_AFTER_COMMIT` is the case most designs silently get wrong:
   the money moved and the answer was lost. The gateway's idempotency
   ledger is the second line of defence.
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
tests/test_governed_agent_identity.py # 17 acceptance tests
demo.py                               # three scenarios end to end
docs/ADR-001-....md                   # decision record
```

*Views and code are the author's; synthetic demonstration only.*
