---
status: accepted
date: 2026-12-23
deciders: maintainer
---

# A session left open by an ended instance is taken up from its whole chain, by a signed line of its own

## Context and problem statement

On the PostgreSQL kind with several instances and `storage.handOver` on (ADR-0084), an instance
that stops cleanly hands its open sessions over by a signed registry record, and another instance
takes each one up. An instance that is killed, or loses its connection to the database for longer
than its lease, writes no record. Its sessions stay refused for good: once its row of the start
lease has ended, a call into such a session reaches step 3 of the take-up (`go/takeup.go:571`),
finds no record (`takeupNoRecord`), and is answered `400` `session_left_open` with the sentence that
no hand-over record could be used (`refusalNotTakenUp`, `go/takeup.go:61`). The caller has to open a
new session, and the old one waits for `gateway seal-open`.

Gateway #778 (point 2) asks for the same session to be taken up without a record. The maintainer
decided: "A session left open by an ended instance: another instance may take it up once the
holder's lease has expired, only after verifying the whole chain to its head from the store, and it
writes its own signed take-up record stating that no hand-over record existed. The ended instance
stays fenced out by the holder turn. This gets a decision record and a security review before merge.
The sink's acknowledgment is not a condition."

The record of ADR-0084 carries what the stopping holder knew in memory: the count and the head. With
no record, the only source of the count and the head is the store, which the database's owner can
change and a failover can roll back. This record says exactly what the taking instance checks, what
it signs, how the ended instance is kept out, and what stays outside the design.

## Decision drivers

- No session is continued from a chain that does not verify: every receipt from index 0 to the
  store's last one, by the verifier's own ladder.
- Nothing is signed for the ended instance. The taking instance signs only what it checked, under
  its own name.
- The ended instance writes no receipt after the take-up, even where its row of the start lease is
  live again (a database that went back, or a row the database's owner wrote).
- A later verifier, offline, tells a session taken up after it was left open from one handed over.
- A refusal stays a refusal: any step that does not hold answers what is answered today. Nothing is
  written, with one exception stated below: a refusal at the claim, after the line is appended,
  leaves the line.
- Engine version 68 behaves exactly as before.

## Considered options

- **A. Keep the refusal.** A killed holder's sessions stay `session_left_open` until `gateway
  seal-open` seals them. Safe; the caller loses the session.
- **B. Take the session up from its whole chain verified in the store, and sign a take-up line of
  a kind of its own that names no record** (chosen).
- **C. Take the session up from the head the holder table, or the series row, names.** The run-time
  login writes those tables; nothing in them is signed, so a head read from them is not evidence.
- **D. Write a hand-over record on the ended holder's behalf, then take it up as today.** The record
  would state a release the holder never made, under its holder digest. A verifier could not tell it
  from a real one.
- **E. Require the receipt sink to have acknowledged the head.** Rejected by the maintainer: the
  sink's acknowledgment is not a condition.

## Decision outcome

Chosen option: "B", because it continues the session only from evidence any verifier can check
again (the signed receipts), and the line it adds states in its kind that no record was there.

### 1. When a session is taken up without a record

All of these must hold. Steps 1 and 2 are ADR-0084's, unchanged; the others are this record's.

1. Engine configuration version 69 or later, `storage.handOver` `true`, the PostgreSQL kind in the
   several-instances mode (`pgKind.takesUpLeftOpen`, `go/store_pg_takeup.go`).
2. Step 1: the series' latest holder is another instance whose row of the start lease is not live,
   the session holds a receipt, and that row is held `FOR UPDATE` and the holding read again
   (`settleTakeUp`). From there every write of the ended instance has ended or fails at its fence.
   The settle holds the row of every instance named at a turn of the series, not the ended
   holder's alone (ADR-0084, amendment of 2026-12-23).
3. Step 2: the registry is the one this instance walked, and its own row has not gone back.
4. Step 3: **no loadable line names the session**: no hand-over record, no take-up line of either
   kind, no seal. A record that exists but cannot be used never falls back to this path: it is
   refused as today. A session whose latest line is a take-up line (of either kind) is refused as
   today (open point 2).
5. The session is of a scope identifier that a source in force serves, and the call's scope is that
   scope. A session of no scope is refused (open point 1).
6. Step 5, the chain, as point 3 states.
7. Step 6, the line, appended under the registry's lock; the append reads the registry again and
   finds no line naming the session still (`appendTakeup`, `go/takeup.go`).
8. Step 7, the turn: in one transaction, the ended holder's row held `FOR UPDATE` again, the holding,
   the count and the head read again and found unchanged, and this instance inserted at the series'
   next turn (`claimTakeUp`). Two instances racing meet at that turn's key, or at the append; one
   wins. The settle again holds the row of every instance named at a turn of the series, not the
   ended holder's alone (ADR-0084, amendment of 2026-12-23).

A failure at any step answers what a failure answers today: `400` `session_left_open` with the
sentence that no hand-over record could be used, `409` `session_held_elsewhere` where another
instance took the turn or appended its line first, or `503` `store_unavailable` where the store
could not be read. The operator's diagnostics line names the step.

### 2. The take-up line of a session left open

One canonical registry line (SPEC.md §3h):

| Member | Value |
|---|---|
| `kind` | `"session-takeup-left-open"` |
| `takeupVersion` | `"1"` |
| `sessionId` | the session |
| `count` | the number of receipts the store held, all of them verified (point 3) |
| `headSignature` | the signature of the receipt at `count − 1` |
| `holderDigest` | the taking instance, as a take-up line names it (`handoverHolderDigest`) |
| `scopeDigest` | the session's scope over the receipts' salt, as a record names it |
| `takenUpAt` | the time of the take-up, `YYYY-MM-DDThh:mm:ssZ` |
| `keyId`, `alg` | the key that signs it, `alg` only for a P-256 key |
| `signature` | over the prefix `judgment-pack-gateway/session-takeup-left-open/1:` and the canonical form of the other members |

The kind is the statement that no hand-over record existed: the line names no record
(`handoverDigest` is not a member, and a line that carries it loads nothing). It names no ended
holder either: the holder table is written by the run-time login, so a name read from it would be
signed without evidence.

**Who signs it.** The taking instance, with the key that signs its seals and its take-up lines of
ADR-0084, not with the key that signs its receipts where the two differ. Where receipts are signed
by the key in force, that is the same key. Under key admission (ADR-0068, SPEC.md §3g) receipts are signed by
short-lived admitted keys, and registry lines load only under the key in force at their place
(SPEC.md §3b): a line signed by an admitted key would load nothing. So the line is signed as every
registry line is, by the key that signs seals. Its own prefix keeps it from being read as a seal, a
rotation statement, a record or a take-up line of ADR-0084.

### 3. "The whole chain verified to its head"

Exactly:

- **One consistent view.** The session's every entry, and what the scope holds of every payload they
  name, are read in one read-only snapshot transaction of the session's scope
  (`pgSealOpenStore.reading`, through `readTakeUp`); a session another live instance holds in that
  snapshot is refused. The store's removal records are read as `gateway verify` reads them. The head is the
  store's last entry in that snapshot, whatever the sink holds.
- **Every receipt.** `verifySessionRead` (`go/verify.go`), the verifier's own ladder, over that read:
  each receipt's signature verifies under a key the registry walk reached for its time, or a key an
  admission covers; each one's status is `ok`; the names run from `0` to `count − 1` with no gap;
  each receipt's `prevSignature` is the signature of the one before. `count` is at least 1.
- **One scope.** Every receipt carries the call's scope identifier, with one salt.
- **Unchanged until the turn.** Step 7 reads the count and the signature at `count − 1` again in the
  transaction that inserts the turn, after holding the ended holder's row: a head that went back,
  a receipt removed, or one added since the read, refuses.

Any failure of any of these is today's refusal, unchanged: nothing is written. One refusal comes
later and leaves a line behind: where the claim that follows the appended line fails (the store
cannot be reached, the count or the head changed since the read, or the ended holder's row is live
again), the line stays in the registry and its signer holds no turn. The session is then refused as
one a take-up line names, a verifier reports the take-up, and `gateway seal-open` is the way out;
where the holder's row is live again, that holder goes on past the line's count. A hand-over
record's take-up has the same order. The verifier's
refusal of the rows is remembered for the session (`takeupRefusals`), as ADR-0084 remembers a
record's, so a call into it is refused again without the rows being read. A chain not whole by the
ladder, and one whose read and verification passed the bound (§6), is remembered for one minute. A
chain refused though whole is remembered with no expiry: one that holds no receipt to continue
from, whose last receipt carries no signature, or whose receipts are not of the call's scope with
one salt. It is remembered until the instance stops, or until 128 later refusals push it out
(`takeupRefusalsHeld`), since only its database's owner changes it (#792).

### 4. How the ended instance is kept out

Two fences, either of which stops it.

- **The lease.** Its row has ended, a renewal never makes an ended row live again
  (`pgStartLeaseRenew`), and every write transaction ends with the fence on its row
  (`pgStartLeaseFence`). Step 1 held the row `FOR UPDATE`, so every write it had begun has ended.
- **The holder turn** (new at version 69). Every chained receipt write holds the writer's own row
  `FOR KEY SHARE`, then, in a statement of its own, reads the series' latest turn, which must be the
  writer's (`pgSeriesTurnHeld`, `go/store_pg.go`). Another instance's turn, or a sealer's, refuses
  the write: nothing is kept, the fault is `not-following` (#740), the writer stops the session,
  says so once on its control line, and refuses it from then on (`writeReceipt`, `go/serve.go`). The
  take-up's claim holds the ended holder's row `FOR UPDATE` before it reads the count and the head,
  so the two are ordered: a write of the ended instance that holds its row first has committed by
  the time the claim reads the count, and the claim refuses; a claim that holds the row first has
  committed by the time the write reads the turn, and the write refuses.

The turn fence is what keeps the ended instance out where its row is live again: a database that
lost commits it acknowledged, or a row its owner wrote. The ended instance's next receipt write
fails and it stops the session.

### 5. What a later verifier sees

The registry holds the line; the store holds the receipts. Both verifiers (`gateway verify`,
`verify-ts`), offline, load the line under the key in force at its place and over its own prefix,
and judge it with the session's other lines (SPEC.md §3h):

- it stands first among the session's lines, before its seal (`handover-order` otherwise);
- the store holds at least `count` receipts, the one at `count − 1` carrying `headSignature`
  (`handover-rollback`, `handover-head-mismatch`);
- its `scopeDigest` names the receipts' scope, as a record's does (`handover-scope-mismatch`);
- a record after it carries its `holderDigest`, since the taking instance is the next to release.

Where no finding holds, the receipt at `count − 1` carries the observation `taken-up-left-open`, and,
under `--ordinary-seals-only`, the session is the finding `taken-up-left-open`. A hand-over is
`handed-over`; the two are never the same answer. A verifier written before version 69 reads the line
as a line that loads nothing.

### 6. What it costs, and its bound

The chain is read and verified whole at every take-up: one snapshot read of `count` entries and
`count` signature verifications in memory, as ADR-0084's step 5 does for a record. Both are made
with the gateway's lock let go (#792): steps 1 to 4 are judged under it, the read and the
verification are made without it, and steps 6 and 7 under it again. Every other call of the
instance goes on meanwhile. One take-up at a time reads a session. A second call into it waits for
the first's read, then is judged under the lock again from its start: it finds the session held, or
goes on from the first's chain at step 6, or is refused as the first was. What steps 6 and 7 use is
read again there (the registry by the append; the holding, the count and the head by the claim, §3)
or does not change (the record, the served scopes, the keys walked), as before.

From the start of the read to the end of the verification the take-up must end within
`storage.operationSeconds`. Every transaction of the read, and every read the verification makes
(key admissions, descriptor captures), ends at that bound at the latest: a statement still running
then is cut off. The bound is also checked before each statement of the read and before each
receipt's check, so a read or a verification that passes it ends at the next check. Where it does
not end within the bound, the session is refused `session_left_open`, nothing is written, the
refusal is remembered for a minute, and the way out is `gateway seal-open`, as today. Not measured
on a long chain.

### 7. The version

Engine configuration version 69 changes no member. A file of version 68 or earlier answers such a
session `session_left_open`, as before, writes no turn fence, and holds no claim to the ended
holder's row again. SPEC.md's closed lists grow at 69: the line kinds of §3h, the observations, and
the findings under `--ordinary-seals-only`.

### 8. What is deliberately not covered

- **A rollback before the take-up.** A database owner who removes the session's last receipts, or a
  failover that loses them, before the take-up leaves a shorter chain that verifies whole. It is
  taken up from there, and the receipts lost fork from the line's head. Only receipts kept outside
  the database (the sink, the caller) show it. ADR-0084 §9's duty stands: `storage.handOver` asks
  for a database that loses no acknowledged commit, and after a failover that may have lost some,
  every instance stopped and every open session sealed before any serves.
- **Registry lines of the ended instance under a live row again.** The turn fence covers receipt
  writes. A seal or a hand-over record the ended instance appends under a row made live again is
  fenced by its row alone; a verifier then finds the session's lines out of order, or receipts past
  its seal.
- **The sink.** The taking instance sends its own receipts from `count` on. Receipts the ended
  instance wrote that the sink never acknowledged are not sent again.
- **Instances of versions 68 and 69 on one database.** They do not serve one database together:
  from schema version 17 a start is refused, `instance-mismatch`, beside a live instance at another
  engine version
  ([ADR-0091](0091-postgresql-instances-of-one-database-run-one-engine-version.md)). Before it, an
  instance of 68 read the line as one that loads nothing and writes no turn fence, and the guide
  asked for every instance at 69 before relying on this; the order is now held at the start: stop
  every instance, set 69 in each file, and start them all.
- **The filesystem kind.** One instance serves a store. A session a killed instance left open is
  refused `session_left_open` by the next start in the same way (SPEC.md §6, `/acquire`); this record
  builds nothing there.
- **`/act`.** An action never takes a session up, as before.

### Open points

1. **A session of no scope** (recommendation: keep refusing). With no record, nothing signed by the
   ended holder states that the session had no scope; any caller without a scope identifier would
   continue it. Refused until decided.
2. **A second take-up without a record** (recommendation: allow later, under the same chain check,
   only where the latest line's taker has ended). A session whose latest line is a take-up line, of
   either kind, and whose taker was killed in turn, is refused as today.
3. **Fencing registry lines by the turn** (recommendation: a later change, beside a seal's append).

### Consequences

- Good, because a killed instance's sessions continue on another instance, and nothing is continued
  that the verifier would not accept.
- Good, because the ended instance is kept out by two fences, the second independent of its row.
- Bad, because every chained receipt write at version 69 reads one row more and holds the writer's
  own row earlier in its transaction.
- Good, because a long chain is read and verified with the gateway's lock let go, as a record's
  rows are, and a call waits for it only in the session taken up (#792).
- Bad, because a call into a session whose chain is being read waits for that read, within the
  bound, and is then judged again from its start.
- Revisit when receipts are fenced by something other than the series' turn, when the sink's
  acknowledgment becomes a condition elsewhere, or when the open points are decided.

## More information

- SPEC.md §3h, "The take-up line of a session left open"; §6, `/acquire`.
- ADR-0084 (hand-over), ADR-0068 (key admission), #740 (a write that does not follow).
- Code: `go/takeup_left_open.go`, `go/takeup.go` (step 3), `go/store_pg.go` (`pgSeriesTurnHeld`),
  `go/store_pg_takeup.go` (`claimTakeUp`), `go/handover_lines.go`, `verify-ts/src/handover.ts`.
- Tests: `go/takeup_left_open_pg_test.go`, the corpus vectors `takeup-left-open*`.
