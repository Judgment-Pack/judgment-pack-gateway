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
  the rows alone is never continued. That stays.
- A count may cross instances only in a record signed by the key, kept where the registry's
  records are kept, and read by both verifiers and the corpus (#694, analysis).
- No refusal becomes a pass. Where a hand-over cannot be proved, the session is left open and
  sealed after the interruption (SPEC.md §3c), exactly as today.
- Nothing runs twice. Every refusal the front resends on comes before the source runs.
- A store written without the new record verifies as it does today, to every verifier.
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
- **How a record is bound to one take-up.** By an ordinal of the session's hand-overs; by the
  series' turn in `gateway.series_holders`; or by a digest of the releasing instance's name, which
  the taker compares with the series' latest holder (chosen, decision 4).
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
  the take-up below is bound to that record.
- In the one-instance mode a waiting instance serves nothing while the old one holds the lease
  (`go/handover.go:10-27`), so a longer drain only keeps new sessions waiting.
- The filesystem kind stays one instance per store and registry (ADR-0035, question 12).

Each part comes with a new engine configuration version (the newest on main is 64, `go/engine.go`;
each pull request takes the next free number when it lands). The drain is enabled by
`storage.drainSeconds` (decision 6). The hand-over is enabled by `storage.handOver`, a boolean,
false by default, refused outside the several-instances mode. The front's resend (decision 7)
applies from its version on. Below those versions, or without the members, nothing changes.

The hand-over also needs the next schema version of this kind, for the stopping mark (decision 3).
The migrations on main end at 0014, so that is schema version 15.

### 2. The hand-over record (A)

**Form.** A registry line of a new kind:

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
- **Why a holder digest.** It binds the record to the one take-up that may use it (decision 4). The
  instance name (`instance-` and 32 random hexadecimal characters, ADR-0066) is told only to callers
  that reach the session's scope; `/registry` is open. A digest of a random name keeps the name out
  of the registry. A verifier checks its form only.
- **What it discloses.** An open session's id, its count and a time, on `/registry`, before its seal
  would. A seal discloses the same once it is written.

**Where it is kept: the registry.** On this kind that is `gateway.log_records`; `gateway export`
writes it byte for byte, so a verifier reads it in any registry (SPEC.md §3d).

**What "the registry's protection" is on main**, exactly:

1. **The signature.** A line loads only where its `keyId` is the key current at its line in §3b's
   walk and its signature verifies under that key (§4 step 2). One without the key forges nothing.
2. **Append-only to the run-time login.** It holds SELECT and INSERT on `gateway.logs` and
   `gateway.log_records`, and nothing else (`docs/postgresql-store.md:816`). From schema version 4
   the records are one chain by their offsets, and an insert not at the log's end is refused
   (`docs/postgresql-store.md:841-846`). The gateway therefore never removes or rewrites a line.
3. **A live instance's walk.** Each instance keeps its walk from its start. A registry that is not
   the one it read, such as a restored database or a failover that lost commits, is found and
   walked whole again (`docs/postgresql-store.md:595-604`).
4. **Outside the database, where it is configured.** The receipt sink holds what is delivered to it
   (SPEC.md §6a). The checkpoint witness (§8) signs the runtime's audit checkpoints, not this
   registry, so it is no anchor here.

What it is not: a party that can delete rows as the database's owner can take the newest line
away. SPEC.md §3c already states this bound for a seal line. The hand-over record inherits exactly
this protection, no more. Decision 8 says what that leaves.

**The verifiers and the corpus.** Both verifiers (`go/verify.go`, `verify-ts/src/verify.ts`) read
the kind in §4 step 2, under the key condition seals have. A line of the kind is never a seal, a
rotation statement or a continuation, and one that does not hold exactly its members, or does not
verify, loads nothing and is no finding, as a forged seal is dropped. For each session, in registry
order, the loadable hand-over records are held to the store:

- the session absent, with no `session-removal` record naming it → `handover-session-missing`;
- fewer receipts than a record's `count` → `handover-rollback`;
- the receipt at `count − 1` not carrying `headSignature` → `handover-head-mismatch`;
- a receipt's scope and salt not giving `scopeDigest`, or `scopeDigest` absent from a session of a
  scope → `handover-scope-mismatch`;
- a record's `count` below an earlier record's, an equal `count` naming another head, or a record
  after the session's first loaded seal → `handover-order`.

Where none holds, the report carries the observation `handed-over` on the receipt at `count − 1`.
Under `--ordinary-seals-only` it is instead the finding `handed-over`, `{sessionId, status}`, as
`sealed-after-interruption` is under that flag (decided 2026-12-21). A verifier written
before this reads the line as a seal that loads nothing: it reports nothing of it and verifies the
session as before. That is the path the store continuation took (§3d, "Older verifiers"). New
store vectors go under `corpus/stores/`, beside the `interruption-seal-*` ones: a whole hand-over,
each finding, a forged line, a member more, after a rotation, under a P-256 key, and
`ordinary-seals-only-*`.

**No specification repository change.** No receipt changes form, and every registry record form
(the seal versions, §3c's seal, the rotation statements, the store continuation, the key history)
is this repository's SPEC.md alone (docs/adr/README.md: the specification repository takes
cross-implementation proposals). The change is a normative SPEC.md change under CONTRIBUTING.md,
"Changing SPEC.md": a new section beside §3c, §4 steps 2 to 4, §3c's first paragraph, §6's
`/acquire` and `/seal` rows, and the code `session_handing_over`.

### 3. When a record is written, and when it is not (B)

**The stopping mark.** At the first stop signal, before it drains, an instance with
`storage.handOver` on marks its own row of `gateway.start_lease` as stopping. That is one column of
schema version 15, `stopping boolean NOT NULL DEFAULT false`, added as migrations 9 and 12 added
`labels` and `key_history` to the row (`docs/postgresql-store.md:318-322`, `1405-1407`). The
run-time login already holds UPDATE on the table (`docs/postgresql-store.md:819`), and the write is
fenced as every write of the instance is. The mark is never cleared, since a stopping instance does
not serve again. Where it cannot be written, the stop goes on without it, and other instances
answer `409` as before. The mark permits nothing: a take-up still waits for the row to end
(decision 4, step 1). It only changes what another instance answers meanwhile (decision 4).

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
the session nor seals it: a flag in memory beside `sealed`, under the same lock. A session not written within
the bound is left open, and stderr names how many were handed over and how many left open.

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
hand-over record therefore fails it, and is refused and named, not sealed. From this change, a
seal after an interruption also records its sealer at the series' next turn in
`gateway.series_holders` before it reads the session. A take-up and a seal then meet at that turn's
key, and the second gives way (decision 8).

### 4. Take-up (C)

**While the holder stops.** A call or a seal reaches an instance with `storage.handOver` on, and the
series' holder's row is live and marked stopping (`pgSeriesHolder`, `go/store_pg_lease.go:175`,
reads the mark beside `live`). The instance answers `503` `session_handing_over` with
`Retry-After`, before the source runs and before anything is written. Where the row is live and not
marked, or the instance has `storage.handOver` off, the answer is `409` `session_held_elsewhere`,
as now. The `503` promises no take-up. Once the row has ended, a session the holder could not hand
over (decision 3) is answered `400` `session_left_open`.

**The take-up.** A call or a seal reaches an instance with `storage.handOver` on. The series holds receipts,
and its holder's row is not live: today that is `seriesLeftOpen` (`go/store_pg_instances.go:160`).
The instance takes the session up only where all of these hold, in this order:

1. **The holder has stopped writing.** The holder's row is held FOR UPDATE (`pgStartLeaseSettle`,
   `go/store_pg_lease.go:198`), and the holding is read again: the turn is unchanged and the row is
   not live (`go/store_pg_instances.go:166-186`). Every write of the old holder has ended, or fails
   at its fence from here.
2. **The registry is read to its end.** The instance reads the lines appended since its walk, and
   walks a registry that is not the one it read whole again, as a seal does.
3. **No seal.** No loadable seal of either kind names the session. Otherwise the call gets the
   refusal of a sealed session, `400`, as now.
4. **The latest record.** The session's last loadable hand-over record, in registry order, is the
   one used, and the session's records hold the order of decision 2. No such record, or records out
   of order, takes the path of today.
5. **The holder.** The record's `holderDigest` is the digest of the series' latest holder (the
   holder `pgSeriesHolder` reads, `go/store_pg_lease.go:175`). The record was written by the
   instance whose take-up is the last one recorded, so a record serves one take-up, and an older
   record is never used again.
6. **The rows.** The session holds exactly `count` receipts. The one at `count − 1` carries
   `headSignature`. Every receipt has ladder status `ok`, in sequence and chained, which is what
   §3c asks of a session it seals. `scopeDigest` is the digest of the series' scope and the
   receipts' salt, and is present exactly when the session has a scope. The call's scope is the
   series' scope (as now, `seriesOfOtherScope`). The whole read is made before the claim's
   transaction. The claim's transaction reads the count and the head again after step 1 and goes
   on only if both are unchanged.
7. **The turn.** The instance inserts itself at the series' next turn in
   `gateway.series_holders`. A second instance that takes the series up at that turn meets the key
   and is answered `409` `session_held_elsewhere` (`go/store_pg_instances.go:188`, `195`).

It then holds the session in memory: the next index is `count`, the previous signature is
`headSignature`, the scope and salt are as the receipts carry them, `created` is false, and
`opened` is now. It serves the call. A `/seal` takes the session up by the same steps and seals it
at once, from the carried count. A caller told `session_handing_over` on a seal can therefore send
the seal again. An `/act` never takes a session up (decision 5, `created`).

**The answers.** Each one comes before the source runs.

| Status | Code | When | `Retry-After` |
|---|---|---|---|
| `503` | `session_handing_over` (new; joins ADR-0074's closed table, `go/refusal_log.go`) | the holder's row is live and marked stopping | the lease's renewal interval in whole seconds, at least 1 (`retryAfterOf`, `go/handover.go:84-88`) |
| `400` | `session_left_open` | steps 4 to 6 fail, as now | none |
| `409` | `session_held_elsewhere` | the holder's row is live and not marked, or step 7 is lost, as now | none |
| `503` | `store_unavailable` | a fault of the store, as now | as now |

For `session_left_open`, the sentence says no hand-over record matched. The operator's refusal line
names which step failed. A caller recovers as it does now.

The `Retry-After` of `session_handing_over` is the renewal interval, not the holder's remaining
drain. The answering instance does not know the remaining drain. The drain ends early once no
session is open, and the wait for acquisitions and the records follow it, each for an unknown time
up to its bound. The release sets the row's expiry to the database's now (`go/handover.go:22-30`),
and the next read of the row sees it. Polling at the renewal interval finds the release within one
interval, as the waiting instance's `not_serving` answer does.

**How a taken-up session reads.** Its receipts are of one key and one chain. The first receipt the
taker mints holds `headSignature` as its `prevSignature`, so the chain shows nothing new. The
registry shows the hand-over, and the verifier reports `handed-over` (decision 2). A session's
receipts then carry two instances' clocks, perhaps out of order. ADR-0035 option C said "one clock
per session", and that no longer holds. Neither verifier reads `servedAt` for order (ADR-0035,
"What a verifier reads").

### 5. What does not travel (D)

| State (`go/serve.go:39-75`, SPEC.md §11) | Answer |
|---|---|
| count and chain head | **carried** in the record |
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
  for the records, then the release.
- **While it drains**, from the first stop signal: a call or a seal into a session this instance
  holds in memory, open, is served as now. Every other call is answered as the stop answers today:
  `503` `instance_stopping` with `Retry-After`, nothing admitted (`go/serve.go:3159-3166`,
  `go/gate.go:31-41`). Its sentence changes to say that another instance continues the session once
  this one has handed it over. The drain ends at the bound, or earlier once the instance holds no
  open session. The stop of today follows (`go/handover.go:466-488`), then decision 3, then the
  release (`go/handover.go:22-30`).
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
  `resentFrom` names the refused one. A diagnostics line says so. `docs/mcp-clients.md` states it,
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
| The store replays an older record: a copy of an earlier line appended at the log's end | Decision 4, step 5: its `holderDigest` is not the latest holder's. Step 6: its `count` and head are not the rows'. The verifier finds `handover-order`. |
| The newest record is removed, the receipts after it remain | Step 6: the rows exceed the older record's `count`. The session is left open. The verifier finds nothing it can tie to the removal. |
| The newest record, its receipts and the latest take-up row are all removed, by one who can delete as the database's owner | No check inside the database answers it. This is the bound SPEC.md §3c states for a removed seal line. It is narrowed by the sink, where seals are delivered: the record is acknowledged there before it is appended. `--ordinary-seals-only` reports every handed-over session as the finding `handed-over`. |
| A record of another session | `sessionId` is signed, and the taker reads only the records naming the session. |
| A record of another scope | `scopeDigest` against the series' scope (row security, ADR-0033) and the receipts' salt, and the call's scope against the series' (step 6). |
| A forged record | It does not load (§4 step 2). |
| A stolen record | It is open on `/registry` and grants nothing. A take-up reads records only from the registry, never from a caller. It needs the caller's reach to the scope and the instance's key. |
| Two instances take up at once | The turn's key in `gateway.series_holders`. The second is answered `409`. |
| A take-up beside a seal after an interruption | The sealer records itself at the next turn first (decision 3). |
| A take-up while the releaser still writes, or a holder cut off from the database | The settle and the fence (step 1). A holder that cannot write writes no record (decision 3). Calls meanwhile are answered `503` `session_handing_over` where the holder marked its row. |
| A stopping mark written by another party, or left by a crashed holder | The mark permits nothing, since a take-up waits for the row to end (step 1). A false mark turns `409` into `503` for that instance's sessions. A crashed holder's mark lasts until its row expires, within 45 seconds, and the session then takes the crash's path. |
| A record used a second time after a later holder crashed | Step 5: the latest holder is the crashed one, not the record's. |

### 9. Build order and size (H)

| # | Pull request | Size | Needs first |
|---|---|---|---|
| 1 | This record | small | — |
| 2 | The drain and `GET /ready`: `storage.drainSeconds`, the gate's drain state, the sentence of `instance_stopping`, SPEC.md §6's route table, `docs/postgresql-store.md` | medium, about 500–700 lines with tests | 1 |
| 3 | The resend at the front, and the relay of `session_handing_over` without a resend: `go/mcp.go`, `resentFrom`, `docs/mcp-clients.md` | small, about 300–400 | 1 |
| 4 | The record in SPEC.md (its own commit, leading), with `session_handing_over` and the `/seal` take-up in §6, both verifiers with the `handed-over` finding, the corpus vectors, `gateway conform` | large, about 1,300–1,900 with vectors | 1 |
| 5 | Schema version 15: migration 0015, the `stopping` column on `gateway.start_lease`, the start's check of the definitions, `docs/postgresql-store.md` | medium, about 250–400 | 1 |
| 6 | The stopping mark and `session_handing_over`, writing the record at the drain's end, its delivery, the take-up in `claimSeries` and at `/seal`, the sealer's turn, `storage.handOver`, `docs/postgresql-store.md` | large, about 1,000–1,400 | 2, 4 and 5 merged |

Pull requests 2, 3, 4 and 5 are independent of each other. Pull request 4 is the specification
change. It must merge before 6, so that no release writes a record its own verifiers do not read.
No release of the specification repository is needed. Pull request 5 is one-way: a gateway of an
earlier release refuses a database at the new version. The release that carries it therefore says
to stop every instance and back the database up first, as for migrations 0010 and 0011
(`docs/postgresql-store.md:304-316`). Pull request 6 changes claims, leases and signing, so it is a
security-boundary change.

### Consequences

- Good, because an orderly rollout continues a session in place, with its receipts, and with a
  count the minting processes kept from first receipt to last.
- Good, because a crash, a partition, a mismatch or a missing record all end where they end today:
  left open, then sealed after the interruption.
- Good, because a store with no hand-over record verifies as before, to every verifier.
- Bad, because a session's count may now cross instances. Against one who can delete registry
  lines it is as strong as the registry, which is the bound seals already have.
- Bad, because the front's resend splits a run over two sessions, after a crash or a misrouted
  call. `resentFrom` names the split; it does not join them.
- Bad, because the hand-over needs a one-way migration, run with every instance stopped. A holder
  that crashes after its mark has its sessions answered `503` for up to 45 seconds before `400`.
- Bad, because a handed-over session's receipts carry several clocks, and a delegated run binds its
  credential again after a take-up.
- Revisit when the filesystem kind takes several instances, when key rotation reaches this kind,
  or when the run-time login gains any privilege on the registry beyond SELECT and INSERT.

This record supersedes ADR-0076's recommendation (option 4 now, option 3 not recommended). Its
analysis stands, with one correction. ADR-0076 said a drain needs the start lease "held through the
drain or shared for it, which is a change to ADR-0035's lease". In the several-instances mode each
instance has a row of its own (schema version 6), live while it drains. The drain needs no shared
or extended lease. The hand-over adds only a mark on the instance's own row (decision 3).

## Decided

On 2026-12-21 the maintainer decided the two questions this record had left open.

1. **A call into a session whose holder is stopping.** The holder marks its own lease row, and
   another instance answers `503` `session_handing_over` with `Retry-After`; the front does not
   resend on it (decisions 3, 4 and 7). Reason: it is the only answer under which a hand-over
   carries a front run across a rollout that moves traffic by revision. The decision named schema
   version 7. The migrations on main end at 0014, so the mark is schema version 15.
2. **`--ordinary-seals-only` and a handed-over session.** The finding `handed-over` (decision 2).
   Reason: the flag is for counts that one minting process sealed (SPEC.md §3c).

## More information

- Gateway #694 and its comments (decided 2026-12-20; open questions decided 2026-12-21); ADR-0076; ADR-0035 (options C and D,
  questions 9 to 12); ADR-0066; ADR-0031, decision 6; ADR-0033; ADR-0049; ADR-0050; ADR-0068;
  ADR-0073 §6; ADR-0074; ADR-0078.
- SPEC.md §2, §3, §3b, §3c, §3d ("Older verifiers"), §3g, §4 steps 2 to 4, §5, §6 (`/acquire`),
  §6a, §8, §11.3.
- `go/handover.go`, `go/gate.go`, `go/serve.go` (`sessionState`, `closeForStop`, the refusals),
  `go/open_sessions.go`, `go/store_pg_instances.go`, `go/store_pg_lease.go`,
  `go/seal_open_pg.go`, `go/seal_sink.go`, `go/mcp.go`; `docs/postgresql-store.md`, "Several
  instances on one database" and "What the run-time login may do".
