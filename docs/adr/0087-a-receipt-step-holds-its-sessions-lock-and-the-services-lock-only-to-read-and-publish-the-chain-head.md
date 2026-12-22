---
status: accepted
date: 2026-12-22
deciders: maintainer
---

# A receipt step holds its session's lock, and the service's lock only to read and publish the chain head

## Context and problem statement

An acquisition's receipt step (build, sign, retain the payload, make the series, write the
receipt) runs under two locks: the session's receipt lock (`receiptLocks`, `go/serve.go:2235`)
and the service-wide lock `g.mu` (`go/serve.go:2243`). The service's lock is let go across the
durable part only when the store is the filesystem's, the signer a seed, and there is no sink
and no short-lived receipt key (`go/serve.go:2309-2317`):

```go
_, local := st.signing.key().signer.(seedSigner)
if local && g.kind == nil && g.forwarder == nil && st.receiptKeys == nil {
```

Everywhere else (the PostgreSQL kind, a sink, receipt keys, a key-service signer) receipts are
written one at a time for the whole instance, and every admission, release and seal waits behind
the one in progress. `/act` holds both locks across its whole receipt step on every
configuration (`go/act.go:834-946`). Gateway #770 asks what the service's lock protects there,
what it costs, and whether the step can hold only the session's lock.

The condition came with #726 (commit `b74ece1`, 2026-12-16), which scoped the release to the
configuration its capacity probe measured: "Other signer and store paths retain the original lock
during stamping" (`docs/design/http-capacity.md`, "Local filesystem acquisitions"). Neither the
commit, the pull request nor its review gives a reason per term. What the records say of each:

- **The PostgreSQL kind.** Not measured by the probe. When #726 merged, the database did not yet
  hold a receipt to follow the session's last row; that check came five days later (#740,
  `go/store_pg.go:925-1000`).
- **A sink.** ADR-0049 §4 states that a receipt is held for the sink "in the same hold of the
  gateway's lock that stamped it". Excluding the sink kept that sentence literally true.
- **Receipt keys.** The ring's `keyFor` may renew: a key-service call, a store write and a sink
  delivery (`go/receipt_keys.go:284-325`, `396-436`). Under the service's lock it has one caller
  at a time.
- **A key-service signer.** ADR-0050 ("Effect on other calls"): signing runs under the service's
  lock, "which orders a session's receipts ... Moving the signing out of the lock needs ordering
  for each session, which is a later change." The session's receipt lock of #726 is that ordering.

## What the service's lock protects during the receipt step

Every field read or written between the lock and its release on the acquisition's path and on
`/act`'s, and everything a seal, a release, a hand-over, a stop, a re-read or a rotation relies on
while a stamp is in progress.

| # | What | Where | Held without `g.mu` by | Order needed | Two sessions stamping at once |
|---|---|---|---|---|---|
| 1 | The session's `index` and `prev`: read into the core, then published | read `serve.go:2301`, `act.go:898`; published `serve.go:2347-2348`, `act.go:938-939` | The session's receipt lock: the only writers are these two paths, both under it (`serve.go:2235`, `act.go:834`). A take-up sets them at admission, before any stamp of the session exists (`serve.go:3043-3053`) | Per session, by the session's lock and, on the PostgreSQL kind, by the database: unique `(series, name)` and the follow check (`store_pg.go:925-1000`) | Nothing shared. Every reader that acts on them requires no call in flight: the seal (`serve.go:3223`), the hand-over (`handover_write.go:109`), a release's removal (`serve.go:3101`), an action's first admission (`act.go:1113-1138`) |
| 2 | `g.sessions` membership | `serve.go:2255`, `act.go:838` | The call's own reservation: an entry is removed only by `release` when nothing is in flight and nothing was minted (`serve.go:3101-3102`), and the call's release is deferred past the step (`serve.go:2033`) | none | none |
| 3 | In-flight count and the gate's count | written at admission and release only (`serve.go:3075-3076`, `3095-3097`) | the reservation spans the step and the sink delivery | none | none; a seal is refused (`serve.go:3223`), a hand-over skips the session (`handover_write.go:109`), the drain waits on the gate (`serve.go:1149-1189`) |
| 4 | The session's scope salt, drawn once | `serve.go:2273`, `act.go:867` (`scopeSaltOf`, `serve.go:181-191`); read by the seal | stays under `g.mu` in every option (the build) | per session | none |
| 5 | `servedAt` and the salts | `serve.go:2258-2265`, `act.go:854-862` | the build | per session (session lock); no order across sessions is checked anywhere (SPEC.md has none) | stamps may be written in another order than their `servedAt` across sessions; nothing reads that order |
| 6 | Configuration the build reads: receipt version, authority, named witnesses, the seed for argument commitments | `serve.go:2264-2302`, `witness_named.go:254` | swapped under `g.mu` at a re-read (`platform_reread.go:1741`); the build stays under `g.mu` | none | none |
| 7 | The signing key | read once (`store.go:221-223`) | `signerHolder`, an atomic pointer (`signer.go:96-109`); a rotation while serving does not take `g.mu` (`rotate_serving.go:91-138`) and is refused on the PostgreSQL kind (`errRotationOnKind`) | none | none; unchanged by any option |
| 8 | The receipt-key ring | `store.go:224-233` → `receipt_keys.go:284-325` | its own mutex, a `renewing` flag, renewal outside that mutex (`receipt_keys.go:396-436`); a dropped key waits for its signatures in flight and signs nothing after (`receipt_keys.go:122-140`, `179-186`) | the sink acknowledges a key's admission before the key joins the ring (`receipt_keys.go:407-436`, `776-783`), whatever the lock | today one caller at a time. Concurrently: a caller arriving while another renews signs with the key that still covers it, or is refused (`errAdmissionRenewing`, back-off) where none does; a receipt whose key is retired between choice and signature fails closed and writes nothing. Not exercised today: needs tests |
| 9 | The sink's queue: created and appended | `serve.go:2339-2345`, `act.go:930-936` | per session; appended after the write, under the session's lock; delivered outside `g.mu` under the queue's own one-place semaphore (`receipt_sink.go:225-240`, `373-412`) | per session, oldest first (ADR-0049 §5: "No order holds across sessions") | none: each session's queue is its own. The seal refuses while it holds (`serve.go:3238`); the hand-over requires it empty (`handover_write.go:110`) |
| 10 | `created`, `stampFailed`, `wentBack` | `serve.go:2349-2356`; `writeReceipt`, after the relock (`serve.go:129-145`) | written under `g.mu` after the write | none | none |
| 11 | The store view `st` | chosen before the step | a removed scope is torn down only once every request admitted before the swap has ended (ADR-0064 §6, `rereadFlights`) | none | none; a test of a re-read removing the scope mid-stamp should show it |
| 12 | The payload's retention | inside the stamp, after the signature (`store.go:262-266`); `/act` retains before signing (`act.go:849`) | content-addressed; a removal between the put and the write is answered by retaining again (ADR-0072 §2, `store.go:291-306`) | none | two sessions keeping the same bytes write one row (the filesystem kind already locks the path; the PostgreSQL insert is idempotent) |
| 13 | Labels, limits, delegation, redelivery of held receipts | before the step (`serve.go:1974-2106`) | their own locks and the admission | none | untouched |

Two instances: `g.mu` is one process's. What keeps two instances out of one session is the
holder row taken at admission and, at the write, the database's unique index and follow check.
No option here changes that.

What else holds `g.mu` across durable I/O, outside this decision: a seal appends to the registry
under it (`serve.go:3184`), and admission of a session this instance does not hold reads the
store under it (`leftInStore`). Each still serializes admissions behind its own I/O.

## Measurements

On a development machine: a local PostgreSQL 16 server on the same host, a seed signer, no sink,
no receipt keys, a source that is a small subprocess, 25 acquisitions per session, N sessions at
once, read from `/posture`'s `timings` (#775). "Busy" is the receipt steps' summed time over the
wall time: 1.0 is one step at every moment. Synthetic numbers, one run each.

| Pool | N | Calls/s | Receipt step mean (ms) | Lock wait mean / max (ms) | Busy | Total mean (ms) |
|---|---|---|---|---|---|---|
| 4 | 1 | 22.9 | 7.1 | 0 / 0 | 0.16 | 44 |
| 4 | 4 | 76.8 | 7.2 | 1.2 / 18.5 | 0.55 | 51 |
| 4 | 16 | 93.4 | 9.9 | 85.9 / 219.6 | 0.93 | 163 |
| 16 | 1 | 19.4 | 8.3 | 0 / 0 | 0.16 | 52 |
| 16 | 4 | 62.5 | 9.1 | 2.9 / 27.4 | 0.57 | 63 |
| 16 | 16 | 74.7 | 11.4 | 103.8 / 485.2 | 0.85 | 208 |

Signing was 0.09–0.15 ms; the three transactions were nearly the whole step (6.9–10.9 ms). At 16
sessions the instance spends nearly all its time in one receipt step at a time, and a larger pool
gains nothing: the lock, not the pool, is the bound, about 1 / (receipt step).

The same runs with the service's lock let go across the durable part on the PostgreSQL kind (the
condition without its kind term; an experiment, not a change):

| Pool | N | Calls/s | Receipt step mean (ms) | Lock wait mean / max (ms) | Connection wait mean (ms) | Total mean (ms) |
|---|---|---|---|---|---|---|
| 4 | 4 | 77.5 | 8.6 | 0.06 / 3.7 | 0.1 | 51 |
| 4 | 16 | 115.0 | 36.9 | 0.7 / 48.7 | 9.8 | 137 |
| 16 | 4 | 68.3 | 9.9 | 0.07 / 4.7 | 0.1 | 58 |
| 16 | 16 | 119.1 | 27.4 | 0.75 / 47.8 | 0.3 | 130 |

The wait for the service's lock falls from about 100 ms to under 1 ms at 16 sessions, and
throughput rises by a quarter to a half. On this machine the bound then moves to the machine
itself (16 source processes and the database share its processors; the sources' own time rose
from 58–75 ms to about 100 ms) and, with 4 connections, to the pool, as it should. Not measured:
receipt keys, a key-service signer (its round trip is inside the step today), a sink, a remote
database.

## Decision drivers

- A session's receipts are minted in index order, each chained to the one before, and a seal
  counts them all: never weakened.
- A seal, a hand-over and a stop never act on a session while a receipt of it is being written.
- The sink receives a session's receipts in index order; no order across sessions is promised
  (ADR-0049 §5) and none is checked.
- A failure fails closed as today: nothing written for a receipt not signed, the session stopped
  at this instance where the write did not follow the store.
- One instance's throughput should grow with its pool, not stop at one receipt step at a time.

## Considered options

- **(a)** Hold only the session's lock across the durable part on every configuration, taking
  the service's lock to build the core (read `index` and `prev`, draw `servedAt`, salts and the
  scope salt) and again to publish (`index`, `prev`, the sink's queue, `created`, the failure
  marks), as the filesystem case does today. Same for `/act`.
- **(b)** As (a), but keep the signature (and with it a receipt key's choice and renewal) under
  the service's lock; only the store's transactions run outside it.
- **(c)** Keep the lock; shrink the step: the payload, the series and the receipt in one
  transaction on the PostgreSQL kind.
- **(d)** Change nothing and document the bound.

### What each does to the cases asked about

| Case | (a) | (b) | (c) | (d) |
|---|---|---|---|---|
| A seal of the same session racing a stamp | refused while the call is in flight, as today (the reservation spans the step) | same | same | same |
| A seal of another session | no longer waits for the stamp's I/O | waits only for a signature | waits for one shorter step | waits for the whole step |
| Two instances | unchanged: holder row, unique index, follow check | unchanged | unchanged | unchanged |
| The sink's order | per session, by the session's lock; enqueued in index order under both locks | same | same as today | same as today |
| A receipt-key renewal mid-stamp | other stamps sign with the covering key meanwhile, or are refused where none covers; a key retired between choice and signature fails closed | one renewal at a time under `g.mu`, blocking every admission for its round trip, as today | as today | as today |
| A stop's drain | waits on the gate and the in-flight counts, as today; the ring closes after serving ends | same | same | same |
| Hand-over and take-up | a session mid-stamp is not eligible (in flight), as today | same | same | same |
| `/act`'s dispatch markers | written after the stamp, outside both locks, as today; only the stamp's I/O moves | same | same | same |

- **(a)** Keeps every invariant in the table above on the session's lock, the reservation and the
  database; moves no field out from under a lock it is read under. Risks: the receipt-key ring's
  concurrent paths and a key-service signer's concurrent calls become reachable for the first
  time; a re-read removing a scope while its stamp is in progress. Size: small in code (the
  condition, and `/act`'s step split like the acquisition's), most of it tests: races of
  acquisitions across sessions with a seal, a sink, a key renewal and retirement, a re-read and a
  stop, under the race detector, and a test that a receipt step on the PostgreSQL kind does not
  hold the service's lock. Medium overall.
- **(b)** Keeps the ring and the key service with one caller at a time. A key-service round trip
  stays serialized, which is the largest step where one is used. Needs the store's stamp split
  into a signing phase and a writing phase. Medium.
- **(c)** Fewer commits per receipt (one in place of three); keeps the lock and its bound, only
  lower. Changes the PostgreSQL kind's write contract (one transaction holding the payload, the
  series and the entry) and its tests. Medium. Composes with (a).
- **(d)** Nothing to build; the bound stays at about 1 / (receipt step) per instance, with a
  key-service round trip inside it.

## Decision outcome

Chosen: **(a)**, in two steps, then (c) where measurements on a production-like database ask
for it. The owner decided to build it for every configuration; receipt-key renewal stays on the
request path, with race tests; no order across sessions is promised or added; seals' and
admissions' own holds of the lock, and a one-transaction write, are out of scope.

1. Drop the kind, the sink and the signer terms: these rely only on the per-session order the
   session's lock already gives, on the reservation for seals, hand-overs and stops, and on the
   database's own checks. `/act` takes the same shape.
2. Drop the receipt-key term once tests race renewal and retirement against concurrent stamps and
   show that a covering key is always found while a renewal runs, so no receipt is refused that
   today's serial path would have signed.

Because the lock today costs about 100 ms of waiting per call at 16 sessions on one development
machine, and every invariant it held during the step is held by the session's lock, the
reservation or the database.

### Consequences

- Good, because an instance's receipts are written in parallel up to its pool, and admissions,
  releases and seals no longer wait for another session's I/O or a key service's round trip.
- Good, because the filesystem and PostgreSQL paths take one shape.
- Bad, because concurrency reaches code that has had one caller at a time (the ring's renewal, a
  key service's signer), and the receipt step's time per call rises under load as the database is
  shared.
- Revisit when a sink or a verifier is asked to see an order across sessions, or when a seal or a
  new session's admission, which still hold the lock across their own I/O, becomes the bound.

## What was built

**Step 1.** The acquisition's receipt step lets the service's lock go across its durable part
wherever no short-lived receipt key is configured: the PostgreSQL kind, a sink and a key service's
signer no longer keep it (`go/serve.go`, the receipt step). `/act` takes the same shape
(`go/act.go`): the session's receipt lock throughout; the payload retained under it alone; the
service's lock to read the chain head, draw `servedAt`, the salts and the scope salt and build the
core; let go across signing and the write; taken again by `writeReceipt` to publish the index, the
previous signature and the sink's queue, or to mark the failure. The lock order is written where
the step is: the session's receipt lock, then the service's; the ring's mutex and the store's pool
only inside the durable part. What covers each item of the table above now:

1. `index` and `prev`: the session's receipt lock, held from before the read to after the publish.
2. `g.sessions` membership: the call's reservation (`release` removes an entry only with nothing
   in flight).
3. In-flight counts: unchanged; written at admission and release.
4. The scope salt: drawn in the first hold, in today's order.
5. `servedAt` and the salts: drawn in the first hold, in today's order; a single request's receipt
   bytes are unchanged.
6. Configuration the build reads: read in the first hold; a re-read swaps it under the lock.
7. The signing key: its atomic holder, unchanged.
8. The receipt-key ring: its own mutex (step 2, below).
9. The sink's queue: created and appended in the second hold, in index order by the session's
   lock; nothing is queued for a receipt not written.
10. `created`, `stampFailed`, `wentBack`: set in the second hold, taken again on success and
    failure alike (`writeReceipt`).
11. The store view: chosen before the step; a removed scope is torn down after its requests end.
12. The payload's retention: content-addressed, held by the write.
13. Labels, limits, delegation, redelivery: before the step, untouched.

A seal of the session is refused while the call is in flight; a hand-over skips it; a release of
another reservation keeps it; an action's admission proceeds on the same state it would read
afterwards; a stop's drain waits for it; a failure or a panic between the holds leaves neither
lock held (tests in `go/receipt_step_lock_test.go`).

**Step 2.** The term for short-lived receipt keys is dropped too: every receipt step lets the
service's lock go across its durable part, on every kind, signer and sink. The ring
(`go/receipt_keys.go`) is unchanged: it was built for concurrent callers -- its own mutex, one
renewal at a time (under the mutex, or flagged by `renewing` while it runs outside it), a key
joining only once the store holds its admission and the sink has acknowledged it, a retired key
zeroed only after the signatures in flight under it and failing closed after. Tested under the
race detector with many signers across renewal boundaries and a key service that is slow, then
fails, then answers (`go/receipt_keys_concurrent_test.go`). One difference from one stamp at a
time remains: a renewal outside the mutex starts with a quarter of the usable window left (7.5 s
at the 60-second minimum); a receipt drawn after the current key's end while that renewal still
runs is refused, naming the renewal (`errAdmissionRenewing`), where behind the service's lock it
would have waited and been signed under the next key. Only a renewal that outlasts that lead
reaches it.

Measured again after step 1 on the same development machine (`BenchmarkReceiptStepAcrossSessions`,
one run, synthetic): at 16 sessions the mean wait for the service's lock fell from 85.9 / 103.8 ms
(pool 4 / 16) to 2.1 / 0.75 ms, and calls a second rose from 93.4 / 74.7 to 112.9 / 104.3; the
receipt step's mean rose to about 31 ms, the pool and the machine now shared by the steps in
flight. `docs/postgresql-store.md` ("Sizing the pool") has the table.

## More information

- Gateway #770; #726 (`b74ece1`); #740 (the follow check); #775 (the timings).
- ADR-0049 §4–5 (the sink's order), ADR-0050 ("Effect on other calls"), ADR-0068 (receipt keys),
  ADR-0072 §2 (payload holds), ADR-0035 (several instances), ADR-0064 §6 (removed scopes),
  ADR-0084 (hand-over).
- A security review is required before (a) is built: it changes the lock that orders a session's
  chain.
