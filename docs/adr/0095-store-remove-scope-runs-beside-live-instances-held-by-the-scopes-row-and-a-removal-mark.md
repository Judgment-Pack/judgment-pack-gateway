---
status: proposed
date: 2026-12-25
deciders: maintainer
---

# `gateway store remove-scope` runs beside live instances, held by the scope's row and a mark of its removal

## Context and problem statement

On the PostgreSQL kind `gateway store remove-scope` holds the migration's lock, the start lease's
lock and every row of the lease to its commit (`pgHoldEveryInstance`,
`go/store_remove_scope.go:373`, `go/store_pg_lease.go:589`), and is refused `start-lease-held`
while any row is live. A deployment that serves many scopes from one gateway must stop serving
all of them to delete the rows of one that left, so a departed scope's sessions, receipts and
labels stay (#767). `gateway store retain` has run beside live instances since schema version 13
(ADR-0072), but what holds retain does not hold a scope's removal:

- **Retain takes sealed sessions alone,** which no instance writes into again. A removal takes
  every session of the scope, open ones too: sessions an instance holds in memory and is still
  appending to.
- **No row of a scope names the scope's record.** A view of a scope writes once its identifier is
  in the instance's memory (`pgRecorded`, `go/store_pg.go:657`), filled by the start and by a
  re-read that adds the scope (`recordScopeRows`, `go/store_pg_scopes.go:93`) and never read from
  the database again. Once a removal commits, every write of a live instance that still serves
  the scope succeeds: a new session's series (`makeSeries`, `go/store_pg.go:941`, sent before
  every receipt, `go/store.go:276`), its receipts, payloads, labels, documents, the shared rate's
  row (`go/limits_shared.go:571`) and the action journal's rows. They are rows of a scope
  `gateway.scope_identifiers` no longer records, so every reader that walks the scopes by that
  table -- the export's cut, the start's question, retain (`go/store_retain.go:940`), `seal-open`,
  `rotate-key` -- never reaches them, until a second removal of the identifier.
- **A held session is made again.** `makeSeries` is `ON CONFLICT DO NOTHING`, so a held session's
  next receipt makes its series again in the removed scope; the receipt is then refused as not
  following (#740), and the empty series stays.
- **A seal reads nothing of its session's rows.** A seal of a session the instance holds is
  judged against the registry under the log's lock and appended (`sealHeld`,
  `go/serve.go:3481`; `appendSealJudged`, `go/store.go:846`). One appended after the removal read
  the registry names a session the store lacks and no `session-removal` record names:
  `sealed-session-missing`, and the store-wide verdict fails (SPEC.md §4 step 4; ADR-0034).
- **The pending-key refusal reads the journal once** (ADR-0086, slice 5). It holds because no
  instance runs; beside one, a dispatch claim committed after the read leaves a key pending whose
  rows the removal then deletes.
- **An instance never learns of a store removal.** ADR-0078 §3 knows a removal only from the
  instance's own re-reads: `gateway remove-scope` "runs with the gateway stopped … and is never
  seen".

The scope's refusal journal is the exception: its writer already reads the journal's key under
the journal's lock and refuses each entry once the key is gone, so the journal is not begun again
while the instance runs (`errRefusalKeyLost`, `go/refusal_journal_pg.go:124`; ADR-0059, its
amendment of the writer's key).

This record sets out what holds the instances beside a removal, what an instance does with a
session of the scope it holds, when the identifier leaves the record, and what stays. It is a
proposal: the choices marked below are the maintainer's, and nothing of it is built.

## Decision drivers

- No row of a scope is written after its removal commits, by any interleaving of the removal and
  the writes of any number of live instances, in either `instances` mode.
- No seal, hand-over record or take-up line names a session the removal took and no record
  names: every other scope verifies as before, and the store-wide verdict is what it was.
- No key of the scope's action journal becomes pending after the removal judged it.
- An instance that served the scope finds out by name, at its next write of the scope, and does
  not begin the scope anew from what its memory holds.
- The lease's guarantees unchanged, and no wider grant for the run-time role: it still holds no
  `UPDATE` or `DELETE` on a table it holds none on today.
- Small cost on the write path, and no stall of other scopes' writes while a removal runs.
- The signed removal records, their form and the verifier unchanged (ADR-0034).

## Considered options

What holds an instance from writing into the scope (choice 1 below):

- **A. Refuse while a live instance's configuration serves the scope.** A row of the start lease
  records neither the scopes its instance serves nor its configuration's digest (migrations 0006,
  0009, 0012, 0015, 0017), so a column of either is needed, rewritten at every re-read under the
  lease's lock.
- **B. The database holds the writes.** Every row of a scope identifier is referenced, by a
  foreign key, to one row for its scope, which the removal holds `FOR UPDATE` first and deletes
  last: a write racing the removal waits, and fails once it commits. A seal and a hand-over
  record read their session's row under the log's lock.
- **C. A mark of the removal,** naming the instances live at its commit, which a start and a
  re-read read before they record the identifier again.
- **B and C together.**

What the removal does with a session an instance holds open (choice 2), when the identifier may
be recorded again (choice 3), the answer a caller is given (choice 4), and whether the refusal
stays as the default (choice 5), are set out below with the recommendation first.

## Decision outcome

Recommended: "B and C together", with the removal of a held session that then fails its next
call by name, because the database then refuses every write of a removed scope whatever the
instance's memory says, with no new privilege and no statement added to a receipt's write; the
log's lock already orders a seal against the removal's reading of the registry; and the mark
keeps a configuration that still names the scope from beginning it anew while an instance that
holds the scope's old sessions in memory runs. A refuses too late (a re-read can add the scope
back after the check) and still needs B for the writes in flight.

### 1. Schema version 18

One migration, `0018_scope_rows.sql` (version 18, or the next free one when this is built):

- `gateway.scope_rows (scope, row)`, `row` the primary key, `'none'` or the scoped tables' form
  of an identifier (`'scope:'` and the identifier): one row for each value a scoped table's
  `scope` column may hold. It carries `scope = 'none'` and the row security of
  `gateway.scope_identifiers`. The migration inserts `'none'` and one row for each identifier
  recorded. The run-time role is granted `SELECT, INSERT`.
- `FOREIGN KEY (scope) REFERENCES gateway.scope_rows (row)` on `series`, `session_labels`,
  `blobs`, `capture_pins`, `documents`, `limit_rates`, `action_entries`, `action_records`,
  `action_attempts` and `action_key_index`. `entries`, `series_holders` and `entry_citations` are
  held through their series' key already, and `scope_identifiers` and `removal_records` are of no
  scope. Each key is added `NOT VALID` and validated in the migration, the forcing of row security
  on the owner lifted for that statement and restored, as 0013 did. A row of a scope no identifier
  records refuses the migration, naming the table and the scope: the gateway writes none (#447).
- An index on `action_attempts (scope)`, the one table whose keys do not lead with the scope, so
  the key's check when a scope's row is deleted reads no table whole.
- `gateway.scope_removals (scope, identifier, holder, removed)`, primary key
  `(identifier, holder)`, `scope = 'none'` and the same row security: one row for each instance
  whose row of the start lease was live when a removal of the identifier committed, with the
  removal's time by the database's clock. The owner writes it; the run-time role is granted
  `SELECT` alone.

`grants.sql`, the definitions list, the checksums, the tables `store migrate` holds the grants
to, `store remove-scope` and `store rotate` (which records each identifier in the new database,
and so its row) take them in. The migration runs with every instance stopped, as every migration
does.

### 2. A write holds its scope

From version 18 every insert of a row of a scope identifier into the tables of §1 takes the
scope's row `FOR KEY SHARE` by the key's check, to its commit, and is refused where the row is
gone. The run-time role takes no lock by a statement of its own.

- **Cost on the write path.** None for a receipt: `makeSeries` of a series there inserts nothing
  and checks nothing, and a receipt's insert is held by its series. One key check for a session's
  first receipt, a payload put that inserts, a label, a capture's pin, a document's first
  revision (a replacement updates and checks nothing), a rate row's making (a lease updates and
  checks nothing) and each action row. Concurrent inserts of one scope share the lock on one row,
  which the database then holds as a multi-transaction lock, as the fence's lock on an instance's
  row of the lease is held today for every write.
- **The refusal.** A write the scope's key refuses is a store fault of its own,
  `faultScopeRemoved`, *the scope identifier was removed from the store while the call ran*;
  nothing of it is written. The probe of a session's name (`pgNameFree`) refused by the key
  answers the same fault, not a failure of the store.

### 3. The order of the removal beside writers

`gateway store remove-scope` keeps its one transaction, its records, its counts held to each
`DELETE`, its pending-key refusal and its refusals of a rotated database and of a schema not at
the binary's version. It no longer calls `pgHoldEveryInstance`. Its order, by the order writes
take their locks:

1. The migration's lock, waited for as today: no migration, retain, rotation or second removal
   runs beside it.
2. **The scope first.** The scope's row of `gateway.scope_rows`, `FOR UPDATE`. A write of the
   scope that held it first has committed before the hold is granted; every later insert of the
   scope waits from here, and fails once the removal commits.
3. **The sessions.** The row of every session of the scope, `FOR UPDATE`, in name order, the
   order retain and a write citing several take them in. A receipt, a take-up or a citation of
   one waits from here, and fails once the removal commits.
4. **The counts and the journal,** read after the holds (`pgScopeHeld`,
   `pgScopeActionsPending`): no row is added, and no key becomes pending, after they are read. A
   pending key refuses as today, and the rollback releases every write that waited.
5. **The rows,** in today's order: labels, citations, receipts, take-ups, sessions, pins,
   payloads, documents; the action journal's rows; the shared rate's row. Every `DELETE` but two
   is held to its count, as today. The documents and the rate row, which the run-time role
   replaces (and, for a document, removes) without inserting, are removed uncounted, the note on
   stderr saying what the `DELETE` removed: no record counts them. A replacement or a rate lease
   in flight on a row is waited for by its `DELETE`; a rate lease after it holds its row
   `NOWAIT`, is refused at once, and is tried again (`leaseBusy`).
6. **The refusal journal,** its key and its cursor, under the journal's lock, as today.
7. **The registry, late.** The log's append lock (`pgLogAppendLock`), taken here and held to the
   commit, and the registry read again from the end of the first read. A seal or a hand-over
   record of one of the scope's sessions appended in between is a change: the run is rolled back
   with nothing removed and run again, three times in all, as ADR-0072 §3.4 runs retain again.
   Seals of every scope wait for the removal's last moments alone.
8. **The records,** the kept acknowledgment lines of the sessions, and the operator journal's
   entry; an entry another writer inserted meanwhile runs the removal again, as for retain.
9. **The instances, late.** The start lease's lock (`pgStartLeaseLock`), taken here and held to
   the commit, and the rows of the lease that are live read under it: one row of
   `gateway.scope_removals` for each (§6), and stderr names them. A start in these moments is
   refused `start-lease-held` and starts again (`startWaitSeconds`).
10. **The identifier,** its row of `gateway.scope_identifiers` and of `gateway.scope_rows`. The
    second is checked by every key of §1: a row of the scope left anywhere refuses it, and the
    removal rolls back whole. No such row is expected; the check is the backstop of steps 2 to 5.
11. The commit.

A writer takes only key-share locks on the scope's row and on session rows, and a seal holds the
log's lock and takes no row lock (§4). The removal takes the scope's row before any session's,
and the log's lock and the lease's lock after every row. So no wait of the removal's is on a
writer that waits on it. A deadlock the database finds all the same fails the write as a store
write does, or runs the removal again (step 7).

`--timeout` bounds the transaction as today. The scope's writes wait for its whole time and then
fail; other scopes' writes do not wait, and their seals wait for steps 7 to 11 alone.

### 4. A seal holds its session

On this kind every registry line that names a session goes through one judged append
(`pgLog.appendJudged`, `go/store_pg.go:1294`): a seal (`go/store.go:846`), a hand-over record
(ADR-0084, `go/handover_write.go:298`), a take-up line (ADR-0088, `go/takeup.go:456`) and a seal
by `seal-open`. From version 18 that append reads the named session's row of `gateway.series` in
its transaction, after the log's lock, by a plain `SELECT` (a row lock would need `UPDATE`,
ADR-0072). No row: the line is refused with `faultScopeRemoved`, and nothing is appended. With
step 7 a line is appended either before the removal takes the log's lock, and the removal runs
again and records the session as it then stands, or after the removal's commit, and is refused.
Cost: one read of a primary key per line.

A seal refused this way after its forwarding mark was written (`sealForwarding().mark`) leaves
the mark with no seal behind it, as a seal whose append fails leaves one today. §5 refuses before
the mark in every case but this race.

### 5. What an instance does once the scope is removed (choices 2 and 4)

At the first write or seal of the scope refused with `faultScopeRemoved`, the instance:

- records the scope as removed from the store, in memory, with the time, beside ADR-0078 §3's
  removals by re-read, and takes it out of `pgRecorded`, so no view of it writes again;
- drops every session of the scope it holds, and every label of the scope it holds in memory;
- tears the scope down once the calls admitted before have ended, as a re-read's removal does
  (ADR-0064 §6): its limiter scope, its shared refill, its refusal journal and every cached token
  of its sources;
- says so once on stderr: *store: the scope identifier was removed from the store while this
  instance served it; it is no longer served here until a restart*.

The call that met the refusal: an `/acquire` admitted before the removal has run its source, and
its receipt was not written; it is answered as a receipt write that failed after its source ran,
as ADR-0072's cited-session fault is, with the fault's sentence. A `/seal` is refused before
anything is appended. From then on, until the instance stops, the scope is answered as ADR-0078
answers a removed one: to a caller granted the scope, `/acquire` with the code of choice 4 and
the sentence *scope: the request's scope was removed from the store*, and a `/seal` of a session
the instance dropped likewise, no seal grace applying since the rows are gone; to every other
caller, as for a source never configured and a session not held. `limits.shared`: a rate row's
making refused by the key is the scope's removal, not the database unreachable
(`go/limits_shared.go:571`, which today marks the shared count unavailable for every scope on any
failure but the row's lock); the other scopes stay counted together.

The session itself is counted open in the `scope-removal` record, as an empty series and every
session left open are today, and no seal of it can follow (§4).

### 6. When the identifier leaves the record (choice 3)

The identifier's rows go at the removal's commit (step 10), as today. A start, and a re-read that
adds a scope, read `gateway.scope_removals` in the transaction that records the identifier, after
its insert. While any instance a mark of that identifier names has a live row of the start lease,
the record is refused and rolled back:

- a start, by name: `scope-removed: the scope identifier <id> was removed from the store at
  <time> while gateway instance <holder> served it; take it out of the configuration, or start
  once that instance has stopped`, exit status 1; a start does not wait for it;
- a re-read, with the reason *an added scope was removed from the store while an instance that
  served it still runs*, journaled as a refused re-read is, nothing changed.

Once none of them is live, the identifier is recorded again and the scope begins anew, as a
start after a removal does today. An instance never records again an identifier it held at a
removal: its holder is named in the mark, and a new holder is drawn only at a start. The mark's
rows stay, inert once their instances have ended; a later removal of the identifier adds its
own. The check is the gateway's: whoever holds the run-time login's password can insert a row of
`gateway.scope_rows` itself, as SECURITY.md says of the rows that login inserts today.

### 7. The two modes

- **One instance** (`storage.instances` `"one"`): at most one live row, so the mark names that
  instance or none, and no session is taken up.
- **Several instances:** each instance finds the removal at its own first refused write, and
  until then serves the scope's calls that write nothing. A take-up of an empty series of the
  scope (ADR-0084, ADR-0088) waits at step 3 and fails; a take-up line or hand-over record of
  one is held by §4. The mark names every instance live at the commit, so a rolling
  replacement whose configuration still names the scope is refused at each new start until
  every instance that served it has stopped: take the scope out of every configuration first.
- **`limits.shared`:** N stays the count of live rows of the lease. The scope's rate row is
  removed with its rows; §5 says what a refill then meets.

The order the guide gives the operator: take the scope out of every instance's configuration (a
re-read), wait for its teardown and for `removedScopeSealGraceSeconds` where it is set, then run
`gateway store remove-scope`. The store does not hold the operator to it; §5 and §6 hold what
happens when an instance was missed.

### 8. What stays after a removal, and for how long

Stated once, in the guide's "What a removal of a scope identifier leaves" and here:

| What | Where | For how long |
|---|---|---|
| Each removed sealed session's seal: its id, count, time, key id and signature | the registry | the store's life; the registry is append-only |
| A `session-removal` record for each sealed session, a `scope-removal` record for the call: the identifier, the sessions, their seals, the counts, the time, the `--by` label | `gateway.removal_records`; an export's `artifact-removals.jsonl` | the store's life |
| The operator journal's entry of the removal | `gateway.journal_records` | the store's life |
| The marks: the identifier, each instance live at the commit, the time | `gateway.scope_removals` (new) | the store's life; inert once those instances have ended |
| The takes of single-use records, of no scope | `gateway.record_takes` | the store's life, and carried by a rotation (ADR-0085, ADR-0086) |
| A kept acknowledgment line of a removed session that arrives later, its seal delivered late | `gateway.documents`, of no scope | until the next `gateway store retain` (its stale pass) |
| A seal's forwarding mark left by §4's race | `gateway.documents`, of no scope | as a mark left by a failed seal is today |
| The scope's sessions, labels and tokens in an instance's memory | each live instance | until its first refused write and its teardown (§5), or its stop |
| The removed rows' bytes | the database's table, TOAST and index pages | until the server's vacuum reuses the space; the gateway sets no bound |
| The removed rows and the statements that removed them | the write-ahead log, archived segments, base backups, a standby | as long as the operator keeps them |
| Copies made before or outside the store | exports, the receipt sink's copies of receipts and seals, decision records | the operator's |

On this kind no payload stays in another scope's row: each scope holds its own row of a payload.
The command sends the identifier as a bound parameter; whether the server's log holds it is the
server's logging setting.

### Consequences

- Good, because a scope is removed with the other scopes serving: no stop, no lease taken or
  lost, and no wait for other scopes' writes.
- Good, because the database refuses every write of a removed scope whatever an instance's memory
  holds, and refuses the removal itself where a row of the scope is left (step 10).
- Good, because no seal or hand-over record can name a session the removal took unrecorded, so
  every other scope verifies as before.
- Good, because an instance that was missed finds out by name and stops serving the scope, as its
  refusal journal already does (ADR-0059).
- Good, because the run-time role's grants widen only by `SELECT, INSERT` on a new table of no
  scope and `SELECT` on another.
- Bad, because the schema moves to version 18: one `gateway store migrate` with the instances
  stopped, which validates ten keys by reading each table's `scope` column.
- Bad, because an `/acquire` admitted into a session of the scope before the removal can fail
  after its source ran. It needs the removal to run while the scope is still served, the case the
  guide's order excludes.
- Bad, because the scope's writes wait for the removal's whole time, then fail, and every seal
  waits for its last moments.
- Bad, because a start whose configuration still names the removed scope is refused while an
  instance that served it runs: a rolling replacement becomes a stop until the configuration is
  fixed.
- Bad, because `store remove-scope` no longer refuses beside a live instance (choice 5): an
  operator who relied on the refusal as a guard no longer has it.
- Revisit when the store records which instances serve a scope, which would let the mark name
  only those, or when instances share their configuration through the store.

## Choices for the maintainer

Each is open; the recommendation is first.

1. **What holds an instance from writing.**
   - *B and C (recommended):* §1 to §6. Schema version 18; no statement added to a receipt; one
     new store fault, one new start refusal and one new re-read reason.
   - *A, a lease column of the served scopes or a configuration digest:* schema change too, and
     every re-read takes the lease's lock to rewrite the row; ADR-0091 did not take the same for
     the platforms, which go stale at a re-read. The run-time login holds `UPDATE` on the lease
     and can rewrite it; calls in flight and ADR-0078's seals after a re-read are not covered;
     and B is still needed for what is in flight.
   - *B alone:* as recommended, without the mark: a start or re-read anywhere records the
     identifier again at once, and an instance that served the scope writes into the new one from
     its old memory.
2. **A session an instance holds open.**
   - *Remove it, and its next call fails by name (recommended):* §4, §5.
   - *Refuse while a session of the scope is unsealed and its holder live:* no schema change (a
     series records its holder and its take-ups), but a departed scope's callers seldom seal, so
     the removal waits for those instances to stop all the same.
   - *Seal it first:* not available beside its holder: the count is in the holder's memory, and
     another instance takes a session up only once its holder has ended (ADR-0088).
3. **When the identifier may be recorded again.**
   - *Once every instance live at the removal has stopped (recommended):* §6.
   - *Never, until the operator releases it:* the identifier's row stays, marked removed, and a
     store command clears it. Strongest; every start naming it is refused, and today's "begins
     anew" goes.
   - *At once, no mark:* cheapest; the silent beginning anew of choice 1's "B alone".
4. **The answer to a granted caller.**
   - *ADR-0078's `scope_revoked`, with its own sentence (recommended):* no new code.
   - *A code of its own, `scope_removed`:* tells a store removal from a re-read's, at the cost of
     a new answer every client reads.
5. **The refusal as the default.**
   - *Replace it, as ADR-0072 replaced retain's (recommended):* one behaviour to test; stderr
     names the instances live at the commit.
   - *Keep it, and run beside instances under `--beside-instances`:* an operator's guard stays,
     at the cost of two behaviours to test and document.

### Options not taken

- **The key on `gateway.scope_identifiers` itself,** with a row for `'none'`: no new table, but
  every reader that walks that table as the scopes (nine statements today) must leave the row
  out, and one that does not reads no scope twice.
- **The key on a column the table computes** (`NULLIF(scope, 'none')`, stored): no row for
  `'none'` and no change to a reader, but adding the column rewrites each table, payloads among
  them, with the instances stopped.
- **An advisory lock per scope, shared by writes:** the check a write made before its
  transaction is stale, as ADR-0072 option D found.

## What is not established

- Whether an `INSERT … ON CONFLICT DO NOTHING` of a start's record waits on a row the removal
  holds `FOR UPDATE` and has not yet deleted; the build tests a start at each of §3's steps.
- What the multi-transaction lock on one scope's row costs under many concurrent sessions of that
  scope; the build measures it beside the fence's.
- That no write transaction takes a session row's lock before a key check on its scope's row:
  `createIndexed`, `claimSeries` and its take-up, `/act`'s admission and the action journal's
  writes were read, and each takes them in §3's order or one alone; the build surveys every write
  and pins it.
- How the verifier reads a hand-over record or a take-up line naming a session the store lacks
  and no record names; §4 keeps one from being written, and the build states which finding one
  would be.
- The status a receipt write refused after its source ran is answered with today, on which §5's
  answer builds.

## More information

- #767 (this record); #764 (retention left running); ADR-0034 (amends its driver that the gateway
  is stopped), ADR-0059, ADR-0064 §6 (amends "Removing a scope's records stays `gateway
  remove-scope` with the gateway stopped"), ADR-0072, ADR-0078 §3 (amends "is never seen"),
  ADR-0084, ADR-0086 (slice 5), ADR-0088, ADR-0091.
- `go/store_remove_scope.go`, `go/store_remove_scope_actions.go`, `go/store_pg_scopes.go`,
  `go/store_pg.go`, `go/store.go`, `go/serve.go`, `go/handover_write.go`, `go/takeup.go`,
  `go/limits_shared.go`, `go/store_pg_lease.go`,
  `go/store_retain.go`, `go/store_pg/migrations`.
- Tests the build carries, each against a real database with live instances:
  - a removal beside an instance that keeps acquiring into the scope and another scope: the
    other scope's receipts are written throughout; no row of the removed scope is there
    afterwards, read with row security lifted; the instance's next call is refused by name;
  - a new session, a label, a payload, a pin, a document, a rate row and each action row,
    written at each of §3's steps: written before step 2 and removed, or waiting and refused;
  - a seal and a hand-over record at each step: in the registry and recorded `session-removal`,
    or refused; an export after verifies `ok`;
  - a dispatch claim at each step: pending at step 4 and the removal refused, or refused itself;
  - a start and a re-read naming the scope during the removal and after it, while an instance
    the mark names runs and once none does;
  - `limits.shared`: a refill during and after the removal; the other scopes stay counted
    together;
  - an operator journal entry inserted during the removal, and a seal appended between the two
    registry reads: the removal runs again and succeeds;
  - the migration on a store holding a row of a scope no identifier records: refused by name;
  - each safeguard above removed in turn makes its test fail.
