---
status: proposed
date: 2026-12-23
deciders: maintainer
---

# A stopping instance hands over its idle sessions first, and each busy one once nothing is in flight in it

## Context and problem statement

ADR-0084 writes the hand-over records only once serving has ended: after the drain, after the wait
for the calls in flight, and after serving's own grace for the requests still open. A stop then
needs a termination grace above `drainSeconds` plus twice `operationSeconds` plus 20 seconds
(`docs/postgresql-store.md`). Many platforms give a stopping process 10 or 30 seconds and then end
it. Such a stop writes no record at all: every session is left open and sealed after the
interruption, though most of them had nothing in flight at the signal and could have been handed
over at once. ADR-0087 made the per-session state that says "nothing in flight" exact, under the
lock a receipt step's admission takes.

## Decision drivers

- A record's count and head must be final: once a session is chosen for a record, this instance
  neither makes a receipt in it nor seals it (ADR-0084 decision 3), decided under the lock a receipt
  step's admission takes and keeps until the step ends (ADR-0087).
- The record's other conditions stay exactly as they are: open, at least one receipt, no failed
  write, no seal held, every receipt acknowledged by the receipt sink (`handoverEligible`).
- The take-up stays as it is. The mark permits nothing. A take-up waits for the holder's row to end
  (ADR-0084 decision 4, step 1).
- No schema change, no new record form, no new answer code.
- A configuration of version 68 or earlier stops as before.

## Considered options

- A. Keep the order and document a longer grace.
- B. Hand each session over as soon as nothing is in flight in it. Idle sessions go first, at the
  signal; each busy one follows once its calls end, as far as the stop's bound allows.
- C. Cut the calls in flight at the signal and write every record at once.
- D. Write a busy session's record at its count before its receipt step.

## Decision outcome

Chosen option: B, from engine version 69 with `storage.handOver` on. It hands over what can be
handed over at the moment it can be, so a short grace keeps the sessions that were idle. C and D
are refused: a receipt step's durable part runs outside the service's lock (ADR-0087), so a call cut
or overtaken there can leave a receipt past the record's count.

### 1. The order

1. The stopping mark, at the first stop signal (ADR-0084 decision 3, unchanged).
2. The instance is stopping. With no drain, its gate closes for the stop. With a drain, the drain
   begins.
3. **The first pass.** One record for each session the instance holds that `handoverEligible`
   admits, appended in batches of 64, the lowest session ids first, one append transaction per
   batch, as before.
4. The drain, where `drainSeconds` is set, and then the wait for the calls in flight, as before. At
   each of their polls (every 50 ms), and once nothing is in flight, a pass hands over the sessions
   that have become eligible since: their calls have ended, or the sink has acknowledged their
   receipts.
5. Serving ends. Then **the last pass**, where the stop ended cleanly with the lease held, as the
   records were written before this version.
6. The release of the lease.

### 2. The choice and the flag, under one lock

A pass chooses each batch under the service's lock and sets the flag of ADR-0084 decision 3
(`handedOver`) on every session chosen, there, before any record is signed. Admission, the `/act`
admission and `/seal` read the flag under that same lock, before a call is counted in flight. A
call is counted in flight from its admission to the end of its receipt step, the durable part
included, and is let go under that lock (`release`). So a session is chosen only while no receipt
of it is being made at this instance. After it is chosen, none is made and no seal is appended,
whether its record's append succeeds or not. One exception: where an early pass's bound passes
before a chosen session's record is signed, no record of it exists and no append carries it, and
the pass clears its flag again under that same lock. Nothing was admitted into it or sealed
meanwhile, so it is as it was: served as the stop serves, and handed over by a later pass.

### 3. The answers

- **At the stopping instance**, a call into or a seal of a session handed over is answered as the
  stop answers: `503` `instance_stopping` with `Retry-After`, nothing admitted. This applies during
  the drain too. This amends ADR-0084 decision 6: the drain serves only the sessions it holds open
  and has not handed over, and it ends once no such session is left.
- **At another instance**, unchanged: `503` `session_handing_over` while the holder's row lives and
  its mark counts, then the take-up once the row has ended.

### 4. The bounds

- Each pass ends by the earliest of three times: its start plus `operationSeconds`; the end of the
  drain or wait it runs in, which a pass does not prolong; and the stop's records' bound. That bound
  is `drainSeconds` plus twice `operationSeconds` plus serving's grace (15 seconds) from the signal,
  the bound the records had before.
- An early pass (the first, and those of the drain and of the wait) chooses nothing where less than
  1 second is left to the end of the drain or wait it runs in. Its sessions wait for a later pass,
  the last one at the latest, which is where version 68 would have handed them over.
- A record not signed by its pass's end is not written. At an early pass its session's flag is
  cleared again (section 2); at the last pass its session is left open.
- A batch's records are signed, and delivered to the sink, before the registry writer's hold that a
  seal takes is taken. That hold covers the judged append alone, so a seal at the stopping instance,
  which takes it under the service's lock, never waits for a signer or the sink. The key is read
  once, before the records are signed. Where the key in force is another by the append, the batch is
  refused and nothing is appended; on this registry no rotation runs while serving.
- A key service that signs seals signs the records of the early passes within the service's
  lifetime, as it signs receipts, each signature bounded by 5 seconds. The last pass alone gives it
  a lifetime of its own, as before.
- The stop writes no more records after any of these: an append fails; the lease's renewal has
  ended; the database was found gone back; the stop did not end cleanly. The sessions not handed
  over are left open. Records written earlier stay written: each was final when it was appended,
  and its take-up still waits for the row to end.
- An early pass's append that ran out of that pass's own bound is not such a failure where its
  transaction never reached its commit or was rolled back, no lease was lost and the answer came at
  or after the bound. Its sessions, their records signed, stay chosen and are left open; they are
  never signed again, and the later passes go on. An append whose commit is not known is such a
  failure: its sessions stay chosen, refused as the stop refuses, and the stop writes no more
  records. At the last pass every append failure is one.

### 5. What it amends

- ADR-0084 decision 3, "A clean stop": a record is written as soon as its session is eligible, from
  the signal on, not only after every request has ended. The conditions and the batching are
  unchanged.
- ADR-0084 decision 5, row "acquisitions in flight": none **in the session**. The condition is per
  session, no longer per instance.
- ADR-0084 decision 6: the drain no longer serves a session handed over (section 3).

Decision 4 (the take-up), the mark, the record and the take-up line are unchanged.

### Consequences

- Good, because a stop ended seconds after its signal leaves its idle, acknowledged sessions handed
  over. Another instance takes them up once the row has ended, at the release or within 30 seconds
  of the last renewal, instead of sealing them after the interruption.
- Good, because a drain ends once every session it holds is handed over, often as soon as the
  calls in flight have ended, so the lease is released sooner.
- Bad, because, with a drain, a call into a session that was idle at the signal is no longer served
  at the stopping instance. It is answered `503` and served elsewhere after the release, as a
  session handed over is.
- Bad, because a call in flight longer than the grace still leaves its session open, as do
  sessions the sink has not acknowledged.
- Revisit when a stop needs to hand over a session with a call in flight. That needs the receipt
  step's durable part to be cancellable before its write.

## More information

Gateway #778. `go/handover_stop.go`, `go/handover.go` (`drainOnStop`, `drainSessions`),
`go/handover_write.go` (`handoverEligible`, `appendHandovers`, `handedOverRefusal`). ADR-0084,
ADR-0087. The operator's guide: `docs/postgresql-store.md`, "A stop inside a short grace".
