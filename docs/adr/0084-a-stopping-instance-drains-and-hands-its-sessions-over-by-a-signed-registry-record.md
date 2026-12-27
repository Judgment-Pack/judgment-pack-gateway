---
status: proposed
date: 2026-12-20
deciders: maintainer
---

# A stopping instance drains, hands its open sessions over by a signed registry record, and the front resends once

## Context and problem statement

In the several-instances mode (ADR-0035, option C) a session is held by the instance that admitted
its first call. When that instance stops, a later call in the session is refused before anything
runs: `409` `session_held_elsewhere` while the holder's row of the start lease is live, `400`
`session_left_open` once it has ended and the session holds receipts (SPEC.md §6, `/acquire`;
`go/open_sessions.go:52`, `71`, `80-81`). A caller that keeps one session for a run of several calls
therefore loses the rest of the run at a rollout (gateway #694).

ADR-0076 weighed the ways out and recommended none for now. On 2026-12-20 the maintainer decided,
for v0.53.0, to build three things: a **drain**, a **signed hand-over** that lets a live instance
take up a stopped holder's session with its receipts, and a **resend** at the MCP front. This record
settles what each one is, so that each can be built. It decides the hand-over record first, since
the drain writes it at its end.

## Decision drivers

- A gateway keeps a session's count and chain in memory. The store is outside the trust boundary,
  and a session whose last receipts were taken away reads, in the store, as a whole shorter session
  (SPEC.md §2, "Final-tail rollback"; §3c, first paragraph; ADR-0035, option C). A count read from
  the rows alone is never continued. That stays: a take-up continues a count from signed registry
  lines and holds the rows to them. One thing does not stay. Today nothing makes the gateway
  continue one chain twice. With a hand-over, the database's owner can, and so can a failover that
  loses acknowledged commits (decision 9).
- A count may cross instances only in lines signed by the key, kept where the registry's records
  are kept, and read by both verifiers and the corpus (#694, analysis).
- A table the run-time login may write is never the evidence for a take-up. It may only make one
  refuse (decided 2026-12-21).
- No refusal becomes a pass. Where a hand-over cannot be proved, the session is left open and
  sealed after the interruption (SPEC.md §3c), exactly as today.
- Nothing runs twice. Every refusal the front resends on comes before the source runs.
- A store written without the new lines verifies as it does today, to every verifier.
- Every write stays fenced on the writer's row of the start lease, by the database's clock
  (ADR-0032, decision 4; ADR-0035).

## Considered options

The three parts are decided. What was weighed inside them:

- **Where the hand-over's count lives.** (1) A registry line of a new kind, signed by the key
  (chosen). (2) A signed document in the store's scoped rows: the run-time login may change
  documents (ADR-0031, decision 6), so an older signed copy could replace a newer one, and no
  verifier reads documents. (3) A member of the last receipt: a change to the receipt form, which
  the specification's dialect reads (ADR-0068, §10), and the holder only knows it is stopping after
  its last receipt is minted. (4) An unsigned marker in the kind's tables, or the rows' count: not
  allowed (first driver).
- **How a record is bound to one take-up.** (1) By the series' latest holder in
  `gateway.series_holders`, compared with a digest of the releasing instance's name. Rejected after
  an independent security review (decided 2026-12-21): the run-time login inserts into that table
  and its owner deletes from it, so a deleted take-up row lets a record serve a second take-up and
  fork the chain. (2) By an ordinal of the session's hand-overs, compared with a count of take-ups
  the store keeps, which its owner rewinds the same way. (3) By a signed take-up line in the
  registry that names the record by digest, with the rule that a record is used only while it is
  the session's latest signed line (chosen, decision 4). The holder digest stays, as a check that
  may only refuse.
- **A failover that loses acknowledged commits** (the tower's fix for a review finding,
  2026-12-21). Chosen: the hand-over stays off by default and asks, in its documentation, for a
  database that loses no acknowledged commit, and for every instance stopped and every open
  session sealed after a failover that may have lost some (decision 1). A take-up also refuses
  where the instance's own lease row has gone back (decision 4, step 2). Rejected: a check of
  `synchronous_standby_names` at the start, since a service may replicate below PostgreSQL with
  the setting empty and lose nothing, and the check would refuse it.
- **The front.** Resend for every refused call; resend only for the two session refusals on the
  front's own session (chosen, decision 7).
- **A call into a session whose holder is stopping** (decided 2026-12-21, decision 4). Rejected:
  `409` as today, since the front would resend and split a run seconds before its hand-over.
  Rejected: a front that waits one renewal interval and tries the same session again, since it adds
  that wait to every `409`, the misrouted ones included.
- **What `--ordinary-seals-only` makes of a handed-over session** (decided 2026-12-21, decision 2).
  Rejected: the observation only, since a hand-over's count rests on the registry's protection,
  which one who can delete its lines defeats.

## Decision outcome

### 1. Where this applies

The drain and the hand-over are of the PostgreSQL kind in the several-instances mode
(`storage.instances` `"several"`) alone. The code forces it:

- Only that mode records a session's holder (`claimsSeries`, `go/store_pg_instances.go:58-62`), and
  the take-up below checks that record.
- In the one-instance mode a waiting instance serves nothing while the old one holds the lease
  (`go/handover.go:10-27`), so a longer drain only keeps new sessions waiting.
- The filesystem kind stays one instance per store and registry (ADR-0035, question 12).

Each part comes with a new engine configuration version (the newest on main is 64, `go/engine.go`;
each pull request takes the next free number when it lands). The drain is enabled by
`storage.drainSeconds` (decision 6). The hand-over is enabled by `storage.handOver`, a boolean,
false by default, refused outside the several-instances mode. The front's resend (decision 7)
applies from its version on. Below those versions, or without the members, nothing changes.

**What `storage.handOver` asks of the database.** The hand-over writes records and takes sessions
up only where the operator sets the member. Its documentation, in `docs/postgresql-store.md`,
states two duties, without which a failover alone can fork a session (decision 9):

- **The database loses no acknowledged commit at a failover.** Every transaction of the gateway
  commits with `synchronous_commit` `on` (`go/store_pg.go:424-443`), so a commit is acknowledged
  only once the standbys named in `synchronous_standby_names` hold it. The operator names a
  synchronous standby and fails over only to one, or uses a service whose failover loses no
  acknowledged commit. The guide says nothing of replication today. It names a failover that lost
  its last commits only as a registry walked again (`docs/postgresql-store.md:602-603`).
- **After a failover that may have lost commits, every instance stops, and the open sessions are
  sealed after the interruption** (`gateway seal-open`, or a start with `sealOpenAtStart`) before
  any instance serves again. A restart alone is not enough. A restarted instance would take up a
  record written before the loss, and sign again at the indexes a lost take-up's receipts hold.

The hand-over also needs the next schema version of this kind, for the stopping mark and its bound
(decision 3). The migrations on main end at 0014, so that is schema version 15.

### 2. The hand-over record and the take-up line (A)

**The hand-over record.** A registry line of a new kind:

```
{ "count": <integer>, "handoverVersion": "1", "headSignature": <hex>, "holderDigest": <string>,
  "keyId": <hex>, "kind": "session-handover", "releasedAt": <string>,
  "sessionId": <string>, "signature": <hex> }
```

| Member | Form and meaning |
|---|---|
| `sessionId` | the session, a §3a identifier |
| `count` | the releasing instance's count from its memory: receipts minted in the session, 1 to 2^53−1 |
| `headSignature` | the `signature` of the receipt at `count − 1`, 128 lowercase hexadecimal characters |
| `holderDigest` | `"sha256:"` and the hexadecimal SHA-256 over `"judgment-pack-gateway/handover-holder/1:"` + `canon({"holder": <the releasing instance's name>, "sessionId": <id>})` |
| `releasedAt` | the releasing instance's clock, `YYYY-MM-DDThh:mm:ssZ` |
| `keyId`, `alg` | the signing key's id; `alg` `"ES256"` exactly when that key is a P-256 key (§1.5) |
| `scopeDigest` | present exactly when the session is of a scope identifier: seal version 3's digest over the session's salt (§3, "A seal of version 3") |
| `signature` | over `"judgment-pack-gateway/session-handover/1:"` + `canon(the record without signature)` |

- **Who signs.** The releasing instance, with the key that signs seals: the key in force at the
  registry's end in §3b's walk, from the seed or the key service's key version (ADR-0050). Never a
  short-lived admitted key (ADR-0068 keeps seals, rotations and key history with the key-service
  key). Every instance holds one key and one authority (ADR-0035, decision 8).
- **Why a holder digest.** It ties the record to the instance that released the session. A take-up
  compares it with the series' holder, a check that may only refuse (decision 4, step 4). A record
  after a take-up line must carry that line's holder digest (below). The instance name
  (`instance-` and 32 random hexadecimal characters, ADR-0066) is told only to callers that reach
  the session's scope; `/registry` is open. A digest of a random name keeps the name out of the
  registry. A verifier compares digests and checks their form only.
- **What it discloses.** An open session's id, its count and a time, on `/registry`, before its seal
  would. A seal discloses the same once it is written. A take-up line discloses no more.

**The take-up line.** Every take-up writes a signed line of its own (decision 4, step 6). It is the
remedy the maintainer chose on 2026-12-21 for a fork through the holder table:

```
{ "count": <integer>, "handoverDigest": <string>, "headSignature": <hex>, "holderDigest": <string>,
  "keyId": <hex>, "kind": "session-takeup", "sessionId": <string>, "signature": <hex>,
  "takenUpAt": <string>, "takeupVersion": "1" }
```

| Member | Form and meaning |
|---|---|
| `sessionId` | the session |
| `handoverDigest` | `"sha256:"` and the hexadecimal SHA-256 of the hand-over record's registry line, without its line feed |
| `count`, `headSignature` | the hand-over record's: where the taker's chain goes on from |
| `holderDigest` | the taking instance's name, digested as the hand-over record digests the releaser's |
| `takenUpAt` | the taking instance's clock, `YYYY-MM-DDThh:mm:ssZ` |
| `keyId`, `alg` | as for the hand-over record |
| `signature` | over `"judgment-pack-gateway/session-takeup/1:"` + `canon(the line without signature)` |

Its prefix is its own, so no take-up line can be presented as a hand-over record, a seal or a
receipt, or the reverse. The key that signs seals signs it. With it, the registry holds in signed
lines each hand-over of a session, each take-up, and the seal. The holder table,
`gateway.series_holders`, stops being evidence.

**The order of a session's lines.** A session's loadable lines of both kinds and its seals, in
registry order, read: a hand-over record, then the take-up line that names it, any number of times;
then at most one hand-over record that no take-up line names; then the seal, if any. A take-up line
names the record just before it and carries its `count` and `headSignature`. A record after a
take-up line carries that line's `holderDigest`, since the taker is the next releaser. No `count`
is below an earlier one. A seal after a record no take-up line names is a seal after an
interruption. No line of either kind follows the session's first loaded seal.

**Where they are kept: the registry.** On this kind that is `gateway.log_records`. `gateway export`
writes it byte for byte, so a verifier reads both lines in any registry (SPEC.md §3d).

**What "the registry's protection" is on main**, exactly:

1. **The signature.** A line loads only where its `keyId` is the key current at its line in §3b's
   walk and its signature verifies under that key (§4 step 2). One without the key forges nothing.
2. **Append-only to the run-time login.** It holds SELECT and INSERT on `gateway.logs` and
   `gateway.log_records` (`go/store_pg/grants.sql:45`; `docs/postgresql-store.md:816`). From schema
   version 4 an insert not at the log's end is refused, whoever inserts
   (`docs/postgresql-store.md:841-846`). That rule binds inserts only. The database's owner may
   delete records or change the schema, and nothing in the kind refuses it.
3. **A live instance's walk.** An instance keeps its walk of the registry from its first read, and
   a seal's append reads only what was appended since (`registryRead`, `go/store.go:325-336`). Where
   the line it last walked is not found again in its place, the append drops the walk, reads and
   walks the registry whole again, and goes on (`go/store.go:389-391`). It does not refuse. A
   registry that was restored, cut back by a failover or rewritten by its owner is walked again,
   not reported. From this change a take-up refuses there instead (decision 4, step 2).
4. **Outside the database, where it is configured.** The receipt sink holds what is delivered to it
   (SPEC.md §6a). The checkpoint witness (§8) signs the runtime's audit checkpoints, not this
   registry, so it is no anchor here.

What it is not: the database's owner can delete or rewrite any line, the newest included, and an
instance that had not walked the line cannot tell. SPEC.md §3c states this bound for a seal line.
The hand-over record and the take-up line have exactly this protection, no more. Decision 9 says
what that costs.

**The verifiers and the corpus.** Both verifiers (`go/verify.go`, `verify-ts/src/verify.ts`) read
both kinds in §4 step 2, under the key condition seals have. The Go verifier and the gateway's
appends share one walk (`engineWalk`, `go/rotation.go:793`). Neither kind is ever a seal, a
rotation statement or a continuation. A line that does not hold exactly its members, or does not
verify, loads nothing and is no finding, as a forged seal is dropped. For each session, the
loadable lines of both kinds are held to the store and to the order above:

| Finding | When |
|---|---|
| `handover-session-missing` | a line of either kind names a session the store does not hold, and no `session-removal` record names it |
| `handover-rollback` | the store holds fewer receipts than a line's `count` |
| `handover-head-mismatch` | the receipt at a line's `count − 1` does not carry its `headSignature` |
| `handover-scope-mismatch` | the receipts' scope and salt do not give a record's `scopeDigest`, or a record of a session of a scope has none |
| `takeup-without-handover` | a take-up line's `handoverDigest` is the digest of no loadable hand-over record of the session before it |
| `takeup-mismatch` | a take-up line's `count` or `headSignature` is not its record's |
| `handover-taken-twice` | two take-up lines name one record |
| `handover-not-taken-up` | after a record, a line names the session that is neither a take-up line naming it nor a seal after an interruption; or the store holds a receipt past the `count` of a record no take-up line names |
| `handover-order` | any other break of the order: a take-up line not directly after its record; a record whose `holderDigest` is not that of the take-up line before it; a line of either kind after the session's first loaded seal; a `count` below an earlier line's |

Where none holds, the report carries the observation `handed-over` on the receipt at each record's
`count − 1`. Under `--ordinary-seals-only` it is instead the finding `handed-over`,
`{sessionId, status}`, as `sealed-after-interruption` is under that flag (decided 2026-12-21). A
verifier written before this reads either line as a seal that loads nothing. It reports nothing of
them and verifies the session as before. That is the path the store continuation took (§3d, "Older
verifiers"). New store vectors go under `corpus/stores/`, beside the `interruption-seal-*` ones:

- a whole hand-over (record, take-up line, later receipts, seal), and two in a row;
- a record never taken up, sealed after an interruption;
- a take-up line whose taker signed nothing, sealed after an interruption;
- each finding of the table;
- a forged line, and a member more, of each kind;
- after a rotation, and under a P-256 key;
- under key admission, with the receipts under two instances' admitted keys;
- `ordinary-seals-only-*`.

**No specification repository change.** No receipt changes form, and every registry record form
(the seal versions, §3c's seal, the rotation statements, the store continuation, the key history)
is this repository's SPEC.md alone (docs/adr/README.md: the specification repository takes
cross-implementation proposals). The change is a normative SPEC.md change under CONTRIBUTING.md,
"Changing SPEC.md": a new section beside §3c for both lines and their order, §4 steps 2 to 4, §3c's
first paragraph, §6's `/acquire` and `/seal` rows, and the code `session_handing_over`.

### 3. When a record is written, and when it is not (B)

**The stopping mark.** At the first stop signal, before it drains, an instance with
`storage.handOver` on marks its own row of `gateway.start_lease` as stopping. Two columns of schema
version 15 hold the mark: `stopping_since timestamptz`, the database's now when the mark is
written, and `stopping_seconds integer`, the instance's own stop bound (`drainSeconds` plus twice
`operationSeconds`, decision 6). Both are NULL on a row not marked. They are added as migrations 9
and 12 added `labels` and `key_history` to the row (`docs/postgresql-store.md:318-322`,
`1405-1407`). The run-time login already holds UPDATE on the table (`go/store_pg/grants.sql:47`;
`docs/postgresql-store.md:819`), and the write is fenced as every write of the instance is.

- **Cleared by a take of the row.** The instance never clears its own mark, since it does not serve
  again. Rows are reused: the takeover of an expired row (`pgStartLeaseTakeOver`,
  `go/store_pg_lease.go:130-136`) sets each member of the row but these. It must also set both
  columns to NULL, and a new row's take (`pgStartLeaseTakeNew`, `138-140`) writes them NULL.
  Otherwise an instance that took over a stopped instance's row would inherit its mark.
- **Bounded.** A mark counts while the row is live and the database's now is before
  `stopping_since` plus `stopping_seconds` plus the lease's period (30 seconds,
  `pgStartLeasePeriod`, `go/store_pg_lease.go:89`). A `stopping_seconds` above 1,800, the largest
  bound a configuration allows, is read as 1,800. Past that, a holder that still renews is answered
  as one not marked: `409` `session_held_elsewhere`.
- **It permits nothing.** A take-up still waits for the row to end (decision 4, step 1). The mark
  only changes what another instance answers meanwhile. Where it cannot be written, the stop goes on
  without it, and other instances answer `409` as before.

**A clean stop.** After the drain (decision 6) and the stop's wait for acquisitions in flight
(`go/handover.go:466-488`), once every request has ended and before the lease is released, the
instance writes one record for each session it holds in memory that:

- is open, neither sealed nor held for a seal;
- holds at least one receipt (a session that holds none is taken up today without a record,
  `go/store_pg_instances.go:163-191`);
- has every receipt acknowledged by the receipt sink, where one is named. The sink's queue is in
  memory (`go/serve.go:39-75`, `forward`) and does not travel.

Where `receiptSink.seals` is on, each record is delivered first, under `deliveryVersion` `"3"` as an
envelope of kind `"session-handover"` (the path of the key admission, SPEC.md §3g), and appended
only once the sink acknowledges it. The records are appended in batches, each batch one append
transaction under the registry's lock, fenced on the instance's row. All of it must finish within
`storage.operationSeconds`. Once a session's record is appended, the instance neither mints into
the session nor seals it: a flag in memory beside `sealed`, under the same lock. A session not
written within the bound is left open, and stderr names how many were handed over and how many left
open.

**A crash, or a second stop signal.** No record is written. The session is left open and sealed
after the interruption by `gateway seal-open` or by a start with `sealOpenAtStart`
(`go/seal_open_pg.go:9-25`). `sealed-after-interruption` stays the answer. A holder that crashes
after its mark leaves its row live and marked until the row expires, within 45 seconds of its last
renewal. Until then its sessions are answered `503` `session_handing_over`, and after that they
take this path: `400` `session_left_open`.

**A holder that is alive but cut off from the database.** It cannot renew. Its row expires within
45 seconds of its last renewal (ADR-0035, option D), every write of it fails at its fence, and it
stops (`start-lease-lost`). Its append fails, so no record is written, and its sessions take the
crash's path. A record it appended before it was cut off was written under a live row, and it mints
nothing into that session after it. A paused holder whose fence passes again after a clock step
(ADR-0035, "The lease's clock") still cannot write a second receipt at an index: one series index
takes one entry (ADR-0035, (a3)).

**A session that is handed over and never taken up** stays open, with its holder's row ended.
`gateway seal-open` and the start seal it after the interruption, as today. Their judgment is the
verifier's own ladder (`go/seal_open_pg.go`, "What is read"). A session whose rows contradict its
lines therefore fails it, and is refused and named, not sealed. From this change a seal after an
interruption also records its sealer at the series' next turn in `gateway.series_holders` before
it reads the session. A take-up and a seal meet at that turn's key, and the second gives way: a
sealer that loses it seals nothing, and a taker that loses it signs nothing, so the seal's count
is the rows'. A take-up also refuses a seal appended before its own line (decision 4, step 6).

### 4. Take-up (C)

**While the holder stops.** A call or a seal reaches an instance with `storage.handOver` on, and the
series' holder's row is live and its mark counts (decision 3; `pgSeriesHolder`,
`go/store_pg_lease.go:175-182`, reads the mark beside `live`). The instance answers `503`
`session_handing_over` with `Retry-After`, before the source runs and before anything is written.
Where the row is live and its mark does not count, or the instance has `storage.handOver` off, the
answer is `409` `session_held_elsewhere`, as now. The `503` promises no take-up. Once the row has
ended, a session the holder could not hand over (decision 3) is answered `400` `session_left_open`.

**The take-up.** A call or a seal reaches an instance with `storage.handOver` on. The series holds
receipts, and its holder's row is not live: today that is `seriesLeftOpen`
(`go/store_pg_instances.go:160`). The instance takes the session up only where every step holds, in
this order. A step that fails refuses the take-up with nothing written.

1. **The holder has stopped writing.** The holder's row is held FOR UPDATE (`pgStartLeaseSettle`,
   `go/store_pg_lease.go:198`), and the holding is read again: the turn is unchanged and the row is
   not live (`go/store_pg_instances.go:166-186`). Every write of the old holder has ended, or fails
   at its fence from here.
2. **The registry is the one this instance walked, and its database has not gone back.** The
   instance reads what was appended since its walk, as a seal's append does. One that has walked
   nothing yet reads the registry whole. Either of two findings refuses the take-up. From the
   first one on, until it stops, the instance takes up no session, and stderr says so once.
   - The line it last walked is not found again in its place, whichever path found it missing, a
     take-up or a seal's append (decision 2, item 3). Without that, the seal's whole walk would
     replace the walk that held the missing line, and a later take-up would trust the changed
     registry.
   - Its own row of `gateway.start_lease` has gone back. Each renewal (`pgStartLeaseRenew`,
     `go/store_pg_lease.go:147-153`) also reads the row's `renewed` before it writes it, and
     returns both. The instance keeps the `renewed` that its take or its last acknowledged renewal
     wrote. A `renewed` read earlier than the one kept means a commit the database acknowledged is
     gone.

   Both are new behaviour. Neither covers an instance that had not walked a lost line and whose
   acknowledged renewals were all kept: a loss shorter than the renewal interval, 10 seconds, may
   hold none of them. Neither covers an instance started after the loss. Decision 9 says what that
   leaves.
3. **The record is the session's latest signed line.** In the instance's walk (every line it has
   read since its first read, kept in memory, and what step 2 read), the latest loadable line that
   names the session is a hand-over record, no take-up line names its digest, and the session's
   lines hold the order of decision 2. Any later line that names the session refuses: a take-up
   line, a seal of any form, a seal after an interruption, or another record. A record is therefore
   used once, and only while it is the session's latest line. A copy of it appended again has the
   digest its take-up line already names. Where the latest line is a seal, the call gets the refusal
   of a sealed session, `400`, as now.
4. **The holder table, which may only refuse.** The record's `holderDigest` is the digest of the
   series' latest holder (the holder `pgSeriesHolder` reads). Where it is not, the take-up refuses.
   Where it is, that allows nothing: the run-time login inserts into `gateway.series_holders`
   (`go/store_pg/grants.sql:45`), and the database's owner deletes from it.
5. **The rows.** The session holds exactly `count` receipts. The one at `count − 1` carries
   `headSignature`. Every receipt has ladder status `ok`, in sequence and chained, which is what
   §3c asks of a session it seals. `scopeDigest` is the digest of the series' scope and the
   receipts' salt, and is present exactly when the session has a scope. The call's scope is the
   series' scope (as now, `seriesOfOtherScope`). The whole read is made before step 6. The claim's
   transaction (step 7) reads the count and the head again and goes on only if both are unchanged.
   The read and its verification are made with the gateway's lock let go, and one take-up at a
   time reads a session; steps 1 to 4, 6 and 7 are made under the lock (#792, ADR-0088 §6).
6. **The take-up line, before anything else is written.** The instance appends its take-up line in
   one append transaction under the registry's lock, fenced on its own row. In that transaction it
   reads what was appended since step 2 and holds step 3 again. A take-up line, a seal or a record
   that names the session and was appended meanwhile refuses the append, and nothing is appended.
   Appends are made one at a time under the lock, so no two instances both append a take-up line
   for one record. The line is not delivered to the sink: the taker's receipts are, and they are
   what proves a fork (decision 9).
7. **The turn.** The claim's transaction inserts the instance at the series' next turn in
   `gateway.series_holders`. A second instance at that turn, or a sealer that recorded itself there
   first, meets the key, and this instance is answered `409` `session_held_elsewhere`
   (`go/store_pg_instances.go:188`, `195`). Like step 4, the turn can only refuse.

It then holds the session in memory: the next index is `count`, the previous signature is
`headSignature`, the scope and salt are as the receipts carry them, `created` is false, and
`opened` is now. It signs the receipt at index `count` only once steps 6 and 7 have committed. A
`/seal` takes the session up by the same steps and seals it at once, from the carried count. A
caller told `session_handing_over` on a seal can therefore send the seal again. An `/act` never
takes up a session holding receipts (decision 5, `created`). One holding none, whose holder's
row has ended, it takes up as an acquisition does, by `claimSeries`' rule, and holds as one it
made (ADR-0086, "Slice 4, as built").

**Why the take-up line is written first.** It is the write that every later take-up trusts, so it
is durable before anything the taker signs. Once it has committed, no instance passes step 3 for
the record, whatever happens to the taker.

- A crash before the line commits leaves nothing written. The record is still the session's latest
  line, and another instance may take it up.
- A crash after the line and before the turn, or after the turn and before the first receipt,
  leaves the take-up line as the session's latest line and the rows at `count`. Every later take-up
  refuses at step 3, the session is answered `400` `session_left_open`, and it is sealed after the
  interruption at `count`. That fails closed.
- The other order, the turn first, would also stop a second take-up after a crash, but only through
  the table, which the run-time login writes.

**The answers.** Each one comes before the source runs.

| Status | Code | When | `Retry-After` |
|---|---|---|---|
| `503` | `session_handing_over` (new; joins ADR-0074's closed table, `go/refusal_log.go`) | the holder's row is live and its mark counts (decision 3) | the lease's renewal interval in whole seconds, at least 1 (`retryAfterOf`, `go/handover.go:84-88`) |
| `400` | `session_left_open` | step 2, 3, 4 or 5 refuses, as now; a seal found at step 3 or 6 is answered as a sealed session is | none |
| `409` | `session_held_elsewhere` | the holder's row is live and its mark does not count; step 6 finds another instance's take-up line; or step 7's turn is lost, as now | none |
| `503` | `store_unavailable` | a fault of the store, as now | as now |

For `session_left_open`, the sentence says no hand-over record could be used. The operator's
refusal line names which step refused. A caller recovers as it does now.

The `Retry-After` of `session_handing_over` is the renewal interval, not the holder's remaining
drain. The answering instance does not know the remaining drain. The drain ends early once no
session is open, and the wait for acquisitions and the records follow it, each for an unknown time
up to its bound. The release sets the row's expiry to the database's now (`pgStartLeaseRelease`,
`go/store_pg_lease.go:155-157`, run by `release`, `582-588`, at the stop, `go/main.go:1016`), and
the next read of the row sees it. Polling at the renewal interval finds the release within one
interval, as the waiting instance's `not_serving` answer does.

**How a taken-up session reads.** Its receipts are one chain. The first receipt the taker signs
holds `headSignature` as its `prevSignature`, so the chain shows nothing new. They are not always
of one key. Without key admission every instance signs with the one key (ADR-0035, decision 8).
Under key admission (ADR-0068) each instance signs receipts with a key admitted for it alone (the
statement's `instance`, `go/receipt_admission.go:42`, `123`), so a handed-over session's receipts
carry the releaser's admitted key and then the taker's. A verifier checks each receipt alone, by
its `keyId` and `servedAt` against the admissions that load (SPEC.md §3g, "What it admits").
Neither verifier asks a session's receipts to share a key, and the session verifies. The record and
the take-up line are signed by the key that signs seals, never by an admitted key. The registry
shows the hand-over and the take-up, and the verifier reports `handed-over` (decision 2). A
session's receipts then carry two instances' clocks, perhaps out of order. ADR-0035 option C said
"one clock per session", and that no longer holds. Neither verifier reads `servedAt` for order
(ADR-0035, "What a verifier reads").

### 5. What does not travel (D)

| State (`go/serve.go:39-75`, SPEC.md §11) | Answer |
|---|---|
| count and chain head | **carried** in the record, and named again by the take-up line |
| scope identifier and salt | **carried** by `scopeDigest`; re-read from the receipts and checked |
| `created`, which permits an action | **not carried**. An action into a taken-up session is refused as an action into any session this process did not create. Nothing is minted on a count from disk. |
| `opened` (seal grace after a scope's removal, ADR-0078) | **re-established** at the take-up. A removed scope admits no take-up, since the call has no source. |
| receipt sink queue, seal held for the sink | **must be empty**, or no record is written (decision 3) |
| a delegation credential bound at the old instance, and its DPoP window (§11.3, "in memory only") | **not carried**: the registry is open and a binding is held in memory. The taker answers `credential-mismatch` until the host binds the credential again there (ADR-0035, (b5)). The admission read at every dispatch is unchanged. |
| limits counted in memory | **nothing to carry**: they are counted by scope and by caller, not by session (`go/limits.go`). Shared rates are in `gateway.limit_rates` already. |
| descriptor snapshot and pins | **nothing to carry**: a call is held to its snapshot by `_meta` or the front's listing (`go/mcp.go`, `heldSnapshot`; ADR-0073 §6), not by its session |
| session labels | **shared already**: they are in `gateway.session_labels` |
| acquisitions in flight | **none**: a record is written only once every request has ended |

### 6. The drain (E)

- **The bound.** `storage.drainSeconds`, an integer from 0 to 600, 0 by default, which is today's
  stop. It is refused in the one-instance mode (decision 1). A stop then takes at most
  `drainSeconds`, then `operationSeconds` for the acquisitions in flight, then `operationSeconds`
  for the records, then the release. That sum is the stop bound a mark records (decision 3).
- **While it drains**, from the first stop signal: a call or a seal into a session this instance
  holds in memory, open, is served as now. Every other call is answered as the stop answers today:
  `503` `instance_stopping` with `Retry-After`, nothing admitted (`go/serve.go:3159-3166`,
  `go/gate.go:31-41`). Its sentence changes to say that another instance continues the session once
  this one has handed it over. The drain ends at the bound, or earlier once the instance holds no
  open session. The stop of today follows (`go/handover.go:466-488`), then decision 3, then the
  release (`go/store_pg_lease.go:582-588`, from `go/main.go:1016`).
- **With the existing states.** A second signal ends the process at once, as now, with no record.
  A maintenance closure (SIGUSR1) during the drain closes everything, as now. SIGUSR2 does not
  reopen admission while the instance stops (`go/serve.go:979-985`). A waiting or starting instance
  answers every route `503` `not_serving` (`go/handover.go:64`).
- **Not-ready.** No readiness route exists on main. A new open route, `GET /ready`, on every
  listener the instance serves, reads no body and names nothing:
  - `200` `{"ready":true}` while serving with admission open;
  - `503` with `Retry-After` and `{"code":"instance_stopping","error":...}` from the stop signal on;
  - `503` `{"code":"admission_closed","error":...}` with no `Retry-After` while closed for
    maintenance;
  - `503` `not_serving` while waiting, as every route answers then.
- **The operator's router** must:
  - send new sessions only to instances whose `/ready` answers `200`;
  - send a session's calls to the instance its answers named in `Gateway-Instance` (ADR-0066,
    decisions 2 and 5), even while that instance is not ready;
  - on `503` `instance_stopping` or `session_handing_over`, send the call again after
    `Retry-After`, in the same session;
  - give the old instance a termination grace above the stop's bound.

  A platform that moves all traffic by revision should set `drainSeconds` to 0. Its calls in the
  short window before the release meet `503` `session_handing_over` at the new instance, and are
  taken up once the old one has released.

### 7. The resend at the front (F)

- **What triggers it.** A `/acquire` the front forwarded for its own receipt session is refused
  with code `session_held_elsewhere` (`409`) or `session_left_open` (`400`). The front's own
  session is `receiptSession`, drawn by `randomSessionName` (`go/mcp.go:437-448`), not one named in
  `_meta` (`go/mcp.go:1107-1115`). These are two of the codes the front already relays
  (`relayedCode`, `go/mcp.go:1692-1695`). Nothing else triggers it:
  - not `instance_stopping`: the session is sound, and the front relays the refusal with
    `Retry-After`;
  - not `session_handing_over`: the session is being handed over. The front relays the refusal with
    its `Retry-After` and keeps its session, so the caller's next call is taken up. `relayedCode`
    gains the code, so the caller sees it;
  - not an unknown outcome: a receipt may have been minted;
  - not the seal tool;
  - not a session the caller named.
- **Once.** The front draws a new session and puts it in place of the transport session's
  `receiptSession` under its lock (a call that finds it replaced already uses the replacement). It
  sends the call once more, within the same forward slot and deadline. That answer, whatever it is,
  is the call's answer. The front's window counts the call once; the signer counts each request by
  its own limits.
- **What the caller is told.** The result names the new session as every result does, and a member
  `resentFrom` names the refused one. A diagnostics line says so. `docs/design/mcp-server.md` states it,
  so a caller that verifies a run by session joins the two.
- **Why it is safe.** Both refusals come before the source runs (SPEC.md §6, `/acquire`;
  `go/open_sessions.go:74-78`), so nothing ran or was minted. A freshly drawn session cannot be held
  elsewhere or left open.
- **Writes.** The front forwards no `/act`: it sends `/seal` or `/acquire` alone
  (`go/mcp.go:1361-1381`). The resend is therefore defined for `/acquire` only. A later front that
  forwards writes does not resend them, since an action's approvals and the `created` rule bind it
  to its session.
- **The old session** is handed over or sealed by its holder, or sealed after the interruption.

### 8. Threats to the hand-over (G)

| Threat | What answers it |
|---|---|
| The store replays an older record: a copy of an earlier line appended at the log's end | Step 3: the copy has the digest a take-up line already names, or a later line names the session. Step 5: its `count` and head are not the rows'. The verifier finds `handover-order` or `handover-not-taken-up`. |
| The run-time login inserts a row into `gateway.series_holders` | Steps 4 and 7 can only refuse. Of the instances named at a turn of the series, one whose row of the start lease is live holds it, whatever a later turn names, and a take-up holds the row of every instance named at a turn before it reads the series again (amendment below). A row the gateway did not write makes a take-up refuse, and never allows one. From version 69 it also refuses the live holder's own next receipt write in the session (ADR-0088 §4): a denial, as an entry the login inserts at the session's next index is. |
| The newest record is removed, the receipts after it remain | Step 3: the session's latest line is then a take-up line, or there is none. Step 5: the rows exceed the older record's `count`. The session is left open. The verifier finds nothing it can tie to the removal. |
| The database's owner removes a take-up line with the taker's receipts, seal and turn | Decision 9: a fork, unless the taking instance's walk had passed the removed line (steps 2 and 3). No other check inside the database answers it. Two receipts at one index, held outside the database, prove it. |
| The registry is restored, or rewritten under a live instance | Step 2: an instance that had walked a changed line takes up no session until it stops. A seal's append walks the registry again and goes on, as now. |
| A failover loses acknowledged commits, a taker's take-up line among them, while the taker runs | Step 2 refuses at an instance that had walked the lost line, or whose own acknowledged renewal was lost. An instance that finds neither takes the session up again: a fork with no adversary (decision 9). The database's duties answer it (decision 1): no acknowledged commit lost, and after a loss every instance stopped and every open session sealed before any serves. |
| A record or take-up line of another session | `sessionId` is signed, and the taker reads only the lines naming the session. |
| A record of another scope | `scopeDigest` against the series' scope (row security, ADR-0033) and the receipts' salt, and the call's scope against the series' (step 5). |
| A forged line of either kind | It does not load (§4 step 2). |
| A stolen line | It is open on `/registry` and grants nothing. A take-up reads lines only from the registry, never from a caller. A copy appended to the registry is a replay (first row). |
| Two instances take up at once | Step 6: appends are one at a time under the registry's lock, and the second finds the first's take-up line. Step 7's turn as well. The second is answered `409`. |
| A take-up beside a seal after an interruption | They meet at the turn, and the second gives way (decision 3). A take-up refuses a seal appended before its line (step 6). |
| A record or take-up line appended after a seal's read of the session | The seal's append reads the registry under its lock and refuses where it holds a record or take-up line naming the session that the seal did not judge: the session is not sealed, is named, and the next `gateway seal-open` judges it again (`refusalSealLinesChanged`, `go/seal_open.go`). |
| A take-up while the releaser still writes, or a holder cut off from the database | The settle and the fence (step 1). A holder that cannot write writes no record (decision 3). Calls meanwhile are answered `503` `session_handing_over` where the holder marked its row. |
| The taker crashes between its writes | The take-up line comes first (step 6), so every later take-up refuses, and the session is sealed after the interruption (decision 4, "Why the take-up line is written first"). |
| A record used a second time after a later holder crashed | Step 3: the later holder's take-up line names it. Step 4 as well, where the table is whole. |
| A stopping mark written by another party, or left by a crashed holder | The mark permits nothing, since a take-up waits for the row to end (step 1). A false mark turns `409` into `503` for that row's sessions until its bound, read as at most 1,800 seconds, plus 30 seconds. A crashed holder's mark lasts until its row expires, within 45 seconds. |
| A stopping mark inherited by an instance that takes the row over | The take of a row clears it (decision 3). |

### 9. The bounds that remain

Two things can make the gateway continue one chain twice: a database owner who rewrites the
registry, and a failover that loses acknowledged commits. No check in this record stops either in
every case.

**A database owner who rewrites the registry.** Instance A hands a session over at count `n`.
Instance B takes it up, signs receipts at `n` and after, and perhaps seals it. The owner deletes
B's take-up line, B's receipts, B's seal line and B's row in `gateway.series_holders`. The registry
and the rows then read as they did before B's take-up. Instance C takes the session up from A's
record and signs a second receipt at index `n`. Only an instance whose walk had passed B's take-up
line before the deletion refuses, and only until it stops (decision 4, steps 2 and 3).

This is new, and it is the price of the hand-over. Today such an owner can hide a session's last
receipts or its seal (SPEC.md §2, §3c). It can also delete a whole open session, so that a caller
naming it again starts it anew at index 0 (`go/store_pg_instances.go:134-140`). It cannot make the
gateway continue one chain twice: sign two receipts at index `n` that both follow the same receipt
at `n − 1`. With the hand-over it can. That is one reason `storage.handOver` is off by default. The
run-time login alone cannot do it, since it deletes nothing.

**A failover that loses acknowledged commits**, with no adversary. Instance B takes a session up
from A's record and signs receipts at `n` and after. The database fails over to a standby that had
not yet received B's take-up line. B wrote that line before its turn and its first receipt
(decision 4, step 6), so the standby lacks all three. B is alive and holds the session in memory. A
call in the session that reaches instance C finds A's record the session's latest line, the rows
at `n` and A the series' holder. C takes the session up and signs a second receipt at index `n`.

What holds B back on main:

- **A long failover.** B's renewals fail while the database is down. Once less than one renewal
  interval of its lease is certain, 20 seconds after its last acknowledged renewal was sent, it
  stops (`go/store_pg_lease.go:541`, `572-574`). Where the new primary's copy of its row, which
  carries only its last replicated renewal, has expired, B's next renewal finds no row and it stops
  (`go/store_pg_lease.go:537-538`, `569-570`). Every later write of B fails at its fence
  (`go/store_pg_lease.go:163-165`). B then signs nothing more.
- **Nothing else.** A failover that ends sooner leaves B's row live. B's lease opens its connection
  again (`onItsConnection`), and its renewals and its fence pass. Its receipt writes go on: the
  write checks neither the series' holder nor that its index follows the last one
  (`go/store_pg.go:876-878`; `gateway.entries` is keyed by series and name alone, migration 0001).
  B signs at its own count, past the gap, without bound, and its seal's append walks the registry
  again and goes on (`go/store.go:389-391`).

Step 2 refuses at C only where C had walked B's take-up line, or had an acknowledged renewal of its
own among the lost commits. The rest is answered by the database's duties (decision 1): no
acknowledged commit lost at a failover, and after one that may have lost some, every instance
stopped and every open session sealed after the interruption before any serves. Without them, a
fork needs no adversary, only a failover. Today such a failover hides receipts, as a final-tail
rollback does, and B goes on past the gap, but no second instance continues the chain.

**What shows either.** Two receipts of one session at one index, both signed under the gateway's
keys, held by callers or by the receipt sink. That proves a fork. A verifier given only the store
cannot see it, since the store holds one entry per index. Every handed-over session is marked to a
verifier: the observation `handed-over`, and the finding `handed-over` under
`--ordinary-seals-only` (decision 2). A relying party that needs a count that neither a database
owner nor a failover could fork refuses handed-over sessions.

### 10. Build order and size (H)

| # | Pull request | Size | Needs first |
|---|---|---|---|
| 1 | This record | small | — |
| 2 | The drain and `GET /ready`: `storage.drainSeconds`, the gate's drain state, the sentence of `instance_stopping`, SPEC.md §6's route table, `docs/postgresql-store.md` | medium, about 500–700 lines with tests | 1 |
| 3 | The resend at the front, and the relay of `session_handing_over` without a resend: `go/mcp.go`, `resentFrom`, `docs/design/mcp-server.md` | small, about 300–400 | 1 |
| 4 | Both lines and their order in SPEC.md (its own commit, leading), with `session_handing_over` and the `/seal` take-up in §6; both verifiers and the shared walk, with the nine findings of decision 2 and `handed-over`; the corpus vectors; `gateway conform` | large, about 1,800–2,500 with vectors | 1 |
| 5 | Schema version 15: migration 0015, `stopping_since` and `stopping_seconds` on `gateway.start_lease`, the takeover and the new row's take writing them NULL, the start's check of the definitions, `docs/postgresql-store.md` | medium, about 300–450 | 1 |
| 6 | The stopping mark with its bound and `session_handing_over`; writing the records at the drain's end and their delivery; `storage.handOver`; `docs/postgresql-store.md`, with the database's duties of decision 1 | medium, about 750–950 | 2, 4 and 5 merged |
| 7 | The take-up: step 2's two refusals (the walk not found again, and the renewal's read of its row's `renewed`) and the instance's refusal from then on, all new; the take-up line appended first under the lock, the holder table as a refusal only, the turn, the take-up at `/seal`; the sealer's turn | large, about 1,100–1,500 | 6 merged |

Pull requests 2, 3, 4 and 5 are independent of each other. Pull request 4 is the specification
change. It must merge before 6, so that no release writes a line its own verifiers do not read.
No release of the specification repository is needed. Pull request 5 is one-way: a gateway of an
earlier release refuses a database at the new version. The release that carries it therefore says
to stop every instance and back the database up first, as for migrations 0010 and 0011
(`docs/postgresql-store.md:304-316`). Pull requests 5, 6 and 7 change claims, leases or signing,
so each is a security-boundary change. Pull requests 6 and 7 ship in one release: without 7, a
record is never taken up and its session is sealed after the interruption.

### Consequences

- Good, because an orderly rollout continues a session in place, with its receipts, and with a
  count the minting processes kept from first receipt to last.
- Good, because a crash, a partition, a mismatch, a missing record or a taker's crash all end where
  they end today: left open, then sealed after the interruption.
- Good, because a store with no hand-over line verifies as before, to every verifier.
- Bad, because a database owner who rewrites the registry, or a failover that loses acknowledged
  commits, can now make the gateway continue one chain twice (decision 9). The hand-over therefore
  asks for a database that loses no acknowledged commit (decision 1). Only receipts held outside
  the database show a fork.
- Bad, because the front's resend splits a run over two sessions, after a crash or a misrouted
  call. `resentFrom` names the split; it does not join them.
- Bad, because the hand-over needs a one-way migration, run with every instance stopped. A holder
  that crashes after its mark has its sessions answered `503` for up to 45 seconds before `400`.
- Bad, because an instance that finds its walk not found again, or its own row gone back, takes up
  nothing until it stops, and a failover that lost commits does that to every live instance whose
  last walked line or acknowledged renewal it lost.
- Bad, because a handed-over session's receipts carry several clocks, and under key admission
  several keys, and a delegated run binds its credential again after a take-up.
- Revisit when the filesystem kind takes several instances, when key rotation reaches this kind,
  when the registry gains an anchor outside the database, or when the run-time login gains any
  privilege on the registry beyond SELECT and INSERT.

This record supersedes ADR-0076's recommendation (option 4 now, option 3 not recommended). Its
analysis stands, with one correction. ADR-0076 said a drain needs the start lease "held through the
drain or shared for it, which is a change to ADR-0035's lease". In the several-instances mode each
instance has a row of its own (schema version 6), live while it drains. The drain needs no shared
or extended lease. The hand-over adds only a mark on the instance's own row (decision 3).

## Decided

On 2026-12-21 the maintainer decided the two questions this record had left open, and the remedy
for the security review's finding (items 1 to 3). Item 4 is the tower's fix for a re-check's
finding, the same day, not a maintainer decision.

1. **A call into a session whose holder is stopping.** The holder marks its own lease row, and
   another instance answers `503` `session_handing_over` with `Retry-After`; the front does not
   resend on it (decisions 3, 4 and 7). Reason: it is the only answer under which a hand-over
   carries a front run across a rollout that moves traffic by revision. The decision named schema
   version 7. The migrations on main end at 0014, so the mark is schema version 15.
2. **`--ordinary-seals-only` and a handed-over session.** The finding `handed-over` (decision 2).
   Reason: the flag is for counts that one minting process sealed (SPEC.md §3c).
3. **A signed take-up line.** An independent security review found that binding a record to the
   series' latest holder let a store table decide a take-up: the run-time login inserts into
   `gateway.series_holders`, and an owner who deleted a taker's row, receipts and seal let a record
   be used again, with a second receipt at one index. Every take-up now writes a signed take-up
   line naming the record by digest. A record is used once, and only while it is the session's
   latest signed line. The holder table may only refuse. The take-up line is durable before the
   first receipt at its `count`. The bounds that remain are stated in decision 9. The review's
   other findings are folded in: the registry's protection as the code gives it (decision 2, item
   3), and the take-up's refusal where a walk is not found again (decision 4, step 2); the mark
   cleared by a take of the row, and bounded by its recorded time (decision 3); the keys of a
   taken-up session (decision 4); the release cited from its code.
4. **A failover that loses acknowledged commits** (the tower's fix for a review finding,
   2026-12-21; not a maintainer decision). The re-check found that such a failover forks a
   handed-over session with no adversary, where the taker's take-up line is lost while the taker
   runs. `storage.handOver` stays off by default, and its documentation states the database's two
   duties (decision 1). A take-up also refuses at an instance whose own lease row has gone back
   (decision 4, step 2). Decision 9 states what holds the taker back on main and what remains.

## Amendment (2026-12-23): a holder row the gateway did not write (#761)

Decision 8 said a row the run-time login inserts into `gateway.series_holders` only makes a
take-up refuse. On the code it described that held for step 4 and not for every take-up: the
holding read (`pgSeriesHolder`) asked only whether the instance at the latest turn was live, and
the settle held only that instance's row. A row inserted at a series' next turn naming an
instance with no live row of the start lease therefore made a series held by a live instance read
as held by none. Another instance then took an empty series up (`claimSeries`, an action's
admission), settling only the inserted name, while the live holder still wrote: the holder's
receipt write met the taker's entry at its index and was refused, so an action it had sent was
left without its receipt. From version 69 the same row let a session holding receipts be taken up
from its live holder (ADR-0088), and let `gateway seal-open` read it as not held.

Now the read also finds, of the instances named at a turn of the series other than the reader,
the one at the highest turn whose row is live, and that instance holds the series: claims,
take-ups of either kind, an action's admission, a sealer's turn and a seal-open reading answer it
`409` as they answer a live latest holder. Every take-up, ADR-0088's steps 1 and 8 among them,
and a claim of a series this instance holds at a later turn, holds the row of each instance named
at a turn `FOR UPDATE`, in byte order, before it reads the series again: an earlier turn's
in-flight write has ended, or fails at its fence, as the latest's does. So does
`gateway seal-open` before its turn: its listing holds the row of every instance named at a turn
of a series whose row is not live, before any session is read, and the sealer's turn (decision
3), in its own transaction, holds the row of each instance named at a turn of the series, reads
the series again, and records the turn only where the holder and the turn are unchanged and no
other named instance is live. The session's reading takes its snapshot after that turn has
committed, so it holds every receipt such a write committed, and no write of those instances
commits into the series after it while their rows are not live.

- **A row naming no live instance** over a live holder: refused while the holder's row lives; once
  it ends, the series is taken up at the turn after the inserted one. Two turns ahead, or past a
  gap, is the same.
- **A row naming another live instance** that never took the series up: that instance is answered
  as any other is, naming the holder, and a third instance is answered naming the instance the row
  names. Neither writes into the series.
- **A session holding receipts, at version 69:** no other instance takes it up and seal-open does
  not seal it while the holder's row lives. The holder's next receipt write reads a latest turn
  not its own and is refused (`request_refused`, then `session_left_open`). The session stops
  there, one chain, and is taken up from it, or sealed, once the holder's row ends. That is an
  availability loss, not a fork. At version 68 the holder check (step 4) refuses the take-up of a
  record, as before.

The gateway writes a turn only once the instance named before it is not live, and a row that is
not live is never renewed (`pgStartLeaseRenew`), so in a database whose holder rows the gateway
wrote no earlier turn is live and no answer changes: the fix is not versioned. A rule inside the
database, a trigger or a check on the table's inserts that requires a live named instance and
the previous one ended, would refuse such a row where it is written. It is a schema migration
under a stopped deployment, it cannot tell which instance inserts (every instance runs as one
login), and the owner role can still change the table, so it is not taken here.

What remains. The settle makes every write an instance had begun end first, and every later write
of it fail at its fence while its row is not live. At engine configuration version 68 the
run-time login can make an ended row of the start lease live again after a take-up or a sealer's
turn, and a write of that instance then passes its fence into the series; from version 69 that
write reads a latest turn not its own and is refused (the turn fence, ADR-0088 §4). At any
version the run-time login can deny a receipt by inserting an entry at its index: a denial, never
two receipts at one index.

## More information

- Gateway #694 and its comments (decided 2026-12-20; open questions and the review's remedy
  decided 2026-12-21); ADR-0076; ADR-0035 (options C and D, questions 9 to 12); ADR-0066;
  ADR-0031, decision 6; ADR-0033; ADR-0049; ADR-0050; ADR-0068; ADR-0073 §6; ADR-0074; ADR-0078.
- SPEC.md §2, §3, §3b, §3c, §3d ("Older verifiers"), §3g, §4 steps 2 to 4, §5, §6 (`/acquire`),
  §6a, §8, §11.3.
- `go/handover.go`, `go/gate.go`, `go/serve.go` (`sessionState`, `closeForStop`, the refusals),
  `go/open_sessions.go`, `go/store_pg_instances.go`, `go/store_pg_lease.go`, `go/store.go`
  (`registryRead`), `go/rotation.go` (`engineWalk`), `go/receipt_admission.go`,
  `go/store_pg/grants.sql`, `go/main.go` (the stop), `go/seal_open_pg.go`, `go/seal_sink.go`,
  `go/mcp.go`; `docs/postgresql-store.md`, "Several instances on one database" and "What the
  run-time login may do".
