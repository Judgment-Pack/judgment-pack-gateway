---
status: accepted
date: 2026-12-26
deciders: maintainer
---

# `gateway store remove-scope` runs beside live instances, and a removed identifier waits for an explicit release

> **Summary.** On the PostgreSQL kind, `gateway store remove-scope` no longer needs every instance
> stopped: it replaces today's `start-lease-held` refusal, with no flag. The database holds the
> removal against live instances, not the start lease. Every write of a scope's rows references one
> row for that scope by a foreign key. The removal holds that row first and deletes it last, so a
> write that races it waits and then fails. A seal, a hand-over record and a take-up line read their
> session's row under the log's lock, so none names a session the removal took. A session of the
> scope that is open when the removal runs is removed; the instance that holds it learns of the
> removal at its next write, and the call is refused by name, with ADR-0078's `scope_revoked`. The
> identifier is then marked removed, in its own row, by a key the run-time login cannot pass. A
> start whose configuration names a marked scope is refused, naming the scope and the command that
> releases it. A re-read that adds one is refused. Nothing releases the mark but `gateway store
> release-scope`, an owner command that writes an operator-journal entry of a new kind,
> `release-scope`, and is refused while an instance live at the removal still runs. No timeout,
> restart, rotation or second removal releases it. The pending-key check of ADR-0097 stays one read,
> and is sound beside instances because every row it reads is held by the scope's row or written
> only under the migration's lock. Schema version 22 (migration 0022) carries the keys and the mark;
> no engine configuration version goes with it. The filesystem kind is out of this record and has an
> issue of its own. Amends ADR-0034, ADR-0054 ("Removal"), ADR-0056 §4, ADR-0064 §6, ADR-0078 §3,
> ADR-0096 §1, ADR-0097 §7, ADR-0098 §5 and SPEC.md §3f.

## Decided

The maintainer decided points 1 to 3 on #767, and points 4, 7, 8 and 9 on this record. Points 5 and
6 are decided as this record proposed them. The record follows all nine; the alternative to each of
points 4 to 9 is under "Options not taken", with the reason.

1. **What holds the removal against live instances is in the database:** the scope's key (its
   row) and a removal mark. Not the start lease.
2. **A session of the scope open when the removal runs is removed.** Its next call fails by name:
   a refusal that says the scope was removed.
3. **The identifier is used again only after an explicit release command.** After a removal the
   identifier stays marked. A start whose configuration names a marked scope is refused; the
   refusal names the scope and says how to release it. Nothing releases it implicitly: no timeout,
   no restart, no next removal.
4. **The new behaviour replaces today's `start-lease-held` refusal, with no flag** (§3), as
   ADR-0072 replaced retain's. One behaviour to test, and stderr names the instances live at the
   commit.
5. **A granted caller reads ADR-0078's `scope_revoked`, with its own sentence,** *scope: the
   request's scope was removed from the store* (§6). No new code.
6. **The mark is enforced in the identifier's own row, by a key** (§1, §7). The run-time login can
   then neither record the identifier again nor write a row of it into a scoped table of §1,
   whatever it sends. Rows that only name it, in tables of no scope, are outside the key (§7, §14).
7. **`gateway store release-scope` is refused while an instance that was live at the removal still
   runs, naming each** (§8). Such an instance may still hold the scope's old sessions in memory, and
   once the identifier is recorded again its writes pass the key.
8. **The PostgreSQL kind only** (§13). The filesystem kind is out of this record, with an issue of
   its own.
9. **A request of the scope that arrives while its removal runs is refused at once** (§2), by a
   try of the scope's advisory key in the transaction's own settings statement. It does not wait
   on the scope's row and holds no connection. The keys stay the authority.

## Context and problem statement

On the PostgreSQL kind `gateway store remove-scope` takes the migration's lock, then the start
lease's lock and every row of the lease, to its commit (`pgHoldEveryInstance`,
`go/store_remove_scope.go:391`; `go/store_pg_lease.go:589`). It is refused `start-lease-held`
while any row is live. A deployment that serves many scopes from one gateway must stop serving
all of them to delete the rows of one. So, in practice, a departed scope's sessions, receipts and
labels stay (#767). `gateway store retain` has run beside live instances since schema version 13
(ADR-0072).

**Scenario.** Instances X and Y serve scopes `team-a` and `team-b` from one database. `team-b`
leaves. The operator takes `team-b` out of X's configuration by a re-read and forgets Y. Then the
operator runs `gateway store remove-scope --scope team-b` with both instances serving. Y holds an
open session of `team-b` in memory, and a caller of `team-b` is mid-`/acquire` on it. A week later,
a new deployment starts from a configuration file that still names `team-b`.

What holds retention does not hold this removal:

- **Retain takes sealed sessions alone,** which no instance writes into again. A removal takes
  every session of the scope, open ones too: sessions an instance holds in memory and is still
  appending to.
- **No row of a scope names the scope's record.** A view of a scope writes once its identifier is
  in the instance's memory (`pgRecorded`, `go/store_pg.go:99`, checked at `:658`). The start fills
  it, and so does a re-read that adds the scope (`recordScopeRows`, `go/store_pg_scopes.go:95`).
  It is never read from the database again. Once a removal commits, every write of a live instance
  that still serves the scope succeeds: a new session's series (`makeSeries`,
  `go/store_pg.go:927`, sent before every receipt, `go/store.go:276`), its receipts, payloads,
  labels, documents, the shared rate's row (`go/limits_shared.go:573`) and the action journal's
  rows. They are rows of a scope that `gateway.scope_identifiers` no longer records. Every reader
  that walks the scopes by that table never reaches them: the export's cut, retain
  (`go/store_retain.go:1051`), `seal-open`, `rotate-key`, `record-references` and the rotation.
- **A held session is made again.** `makeSeries` inserts `ON CONFLICT DO NOTHING`
  (`go/store_pg.go:942`). A held session's next receipt makes its series again in the removed
  scope. The receipt is then refused as not following (#740), and the empty series stays.
- **A seal reads nothing of its session's rows.** A seal of a session the instance holds is judged
  against the registry under the log's lock and appended (`sealHeld`, `go/serve.go:3408`;
  `appendSealJudged`, `go/store.go:846`). One appended after the removal read the registry names a
  session the store lacks and no `session-removal` record names. That is `sealed-session-missing`,
  and the store-wide verdict fails (SPEC.md §4 step 4; ADR-0034).
- **The pending-key check reads the journal once** (ADR-0086, slice 5; ADR-0097 §7 and §9;
  `go/store_remove_scope.go:496–514`). It is sound today because no instance runs. Beside one, a
  dispatch claim, an answer or a later attempt committed after the read changes a key's state
  after the removal judged it, and the removal then deletes its rows.
- **An instance never learns of a store removal.** ADR-0078 §3 knows a removal only from the
  instance's own re-reads: `gateway remove-scope` "runs with the gateway stopped (ADR-0034) and is
  never seen".
- **A removed identifier begins again at the next start.** The removal deletes the identifier's
  row (`go/store_remove_scope.go:641`). A start that names it records it again
  (`go/store_pg_scopes.go:102`), and the scope begins anew with nobody deciding so.

The scope's refusal journal is the one exception today. Its writer reads the journal's key under
the journal's lock, and refuses each entry once the key is gone (`errRefusalKeyLost`,
`go/refusal_journal_pg.go:124`; ADR-0059). So that journal is not begun again while an instance
runs.

### Premises checked on `main`

- **Schema version 21 is the last.** Migrations 0020 (an index on `gateway.action_attempts
  (scope)`) and 0021 (`gateway.action_abandonments`) are on `main` (ADR-0097). The next free
  number is 0022. No open change claims it.
- **The run-time role is insert-only on the action tables and on the identifiers.** It holds
  `SELECT, INSERT` on `gateway.scope_identifiers` (`go/store_pg_migrate.go:473`) and on the four
  action tables, and `SELECT` alone on `gateway.action_abandonments` (grants.sql). So every change
  an instance makes to a scope's action journal is an insert.
- **Only the owner writes abandonments and removal records,** each under the migration's lock.
  `gateway store abandon-action-key` tries that lock and exits 3 while another command holds it
  (`go/store_abandon_action_key.go:219`). Retain tries it in each phase (`go/store_retain.go:886`).
  The removal waits for it (`go/store_remove_scope.go:374`).
- **The removal already deletes and counts the scope's abandonments** in its transaction, with the
  scope's journal (`go/store_remove_scope.go:581–599`, counted at `:734`).
- **An answer's insert checks its session by a plain `EXISTS`** on `gateway.series`
  (`go/action_space_pg.go:1150`), which takes no lock.
- **A platform re-read's reasons are a fixed set** that both verifiers check
  (`rereadReasons`, `go/platform_reread.go:90`; `go/operator_journal.go:459`). One of them is *the
  added scope identifiers could not be recorded* (`reasonRecord`, `go/platform_reread.go:82`).
- **An export by scope carries its scope's `scope-removal` records**
  (`removalsOfCut`, `go/export_scope.go:573`).
- **The start lease records neither the scopes an instance serves nor its configuration's
  digest** (migrations 0002 and 0006, and the columns of 0009, 0012, 0015 and 0017).
- **No table, function or trigger beside the store's is admitted** (the definitions list, and
  the guide's "What the run-time login may do"). This record adds none of the last two.

## Decision drivers

- No row of a scope is written after its removal commits, by any interleaving of the removal and
  the writes of any number of live instances, in either `instances` mode.
- No seal, hand-over record or take-up line names a session the removal took and no record
  names. Every other scope verifies as before, and the store-wide verdict is what it was.
- No action key of the scope changes state after the removal judged it, retired and abandoned keys
  included.
- An instance that served the scope finds out by name at its next write of the scope. It does not
  begin the scope anew from what its memory holds.
- A removed scope begins again only by a person's explicit decision, which the operator journal
  records.
- The lease's guarantees are unchanged. The run-time role gains no `UPDATE` or `DELETE` on any
  table.
- Small cost on the write path, and no stall of other scopes' writes while a removal runs.
- The signed removal records and their form are unchanged (ADR-0034).

## Considered options

The decided points fix the shape. These options are about how to hold it.

| Option | What holds the writes | What holds the identifier | Cost | Risk |
|---|---|---|---|---|
| **A. A lease column of the served scopes** | the removal refuses while a live row serves the scope | nothing new | a schema change; the lease's lock at every re-read, to rewrite the row | the run-time login can rewrite its row (it holds `UPDATE`); calls in flight are not covered, so B is still needed; ADR-0091 did not take the same for platforms |
| **B. The scope's row, by a foreign key, alone** | the database | nothing: a start records it again at once | eleven keys and one table | a scope begins anew silently; an instance writes old sessions into the new scope |
| **C. B, and a mark table the gateway reads** | the database | the gateway, at a start and a re-read | B and one table | a holder of the run-time login records the identifier again and writes into it |
| **D. B, and the mark in the identifier's own row** (chosen) | the database | the database: a key that refers to a live identifier | B, a column and a unique key on `gateway.scope_identifiers`; the readers of that table read live rows | a reader that is not changed reads a marked identifier as a scope that holds nothing |

**Chosen: D,** because decided point 1 puts the hold in the database, and decided point 6 puts the
mark there too. C is not taken: the check is then the gateway's, and a holder of the run-time
login's password records the identifier again and writes into it. A is not taken: it is not held
by the database and still needs B.

**What comparable practice does.**

- **A parent row's lock.** In a relational database, a transaction that locks a parent row `FOR
  UPDATE` makes every insert of a child row that references it wait, since the key's check takes a
  share lock on the parent (§2). Once the parent is deleted, the insert fails. That is how writers
  into one set are stopped without stopping the writers: B.
- **Ending the sessions of a dropped database.** PostgreSQL's `DROP DATABASE ... WITH (FORCE)`
  ends the sessions connected to the database instead of waiting for them (PostgreSQL manual,
  `DROP DATABASE`, parameter `FORCE`, since version 13). A session so ended is told so with the
  error code `57P01`, `admin_shutdown` (Appendix A, "PostgreSQL Error Codes"), not left to wait.
  That is decided point 2.
- **An identifier kept from reuse.** System administrators are advised not to reuse a removed
  account's numeric id, because files and grants left under the id pass to the new account.
  Directories keep a removed identifier reserved (a tombstone) until an administrator frees it.
  Public package registries refuse or delay a removed name's reuse, because its users would
  receive the new holder's code. That is decided point 3, and the reason for decided point 7.

## Decision outcome

D, with the removal of a held session that then fails its next call by name, and a release only by
`gateway store release-scope`.

### 1. Schema version 22, and the engine version rule

One migration, `0022_scope_rows.sql` (schema version 22):

- **`gateway.scope_identifiers` gains the mark.** A column `state`, `'live'` (the default) or
  `'removed'`, and a column `removed_at`, the time of the removal's commit by the database's clock,
  present exactly where `state` is `'removed'`: `state` is `NOT NULL` with `CHECK (state IN ('live',
  'removed'))`, and `CHECK ((state = 'removed') = (removed_at IS NOT NULL))`. A unique key on
  `(identifier, state)`, which the key below refers to. Both columns are added with a constant
  default or none, so the table is not rewritten: a column added with a non-volatile default, or
  with none, needs no rewrite of the table (PostgreSQL manual, `ALTER TABLE`, "Notes", since version
  11). The store requires PostgreSQL 16 (`pgMinServerVersion`, `go/store_pg.go:52`; refused below it
  at `go/store_pg_migrate.go:380`). The unique key builds an index and rewrites nothing. The
  run-time role keeps `SELECT`, and holds no `UPDATE`, so it cannot change a row's state. Its
  `INSERT` is narrowed to the two columns it writes today, `scope` and `identifier`, so a row it
  inserts is always live. The start's check of the grants reads privileges by column already ("What
  the run-time login may do").
- **`gateway.scope_rows (scope, row, state)`,** a new table. `row` is the primary key: `'none'`, or
  the scoped tables' form of an identifier (`'scope:'` and the identifier). One row for each value a
  scoped table's `scope` column may hold. `state` is absent (NULL) for `'none'` and `'live'` for
  every other row. A foreign key `(row, state)` refers to `gateway.scope_identifiers (identifier,
  state)`; the `'none'` row, whose `state` is NULL, refers to nothing. The key is `MATCH SIMPLE`,
  which checks no row with a NULL column, so two checks close that gap: `CHECK ((row = 'none') =
  (state IS NULL))` and `CHECK (state = 'live')`. Without them the run-time login, which may insert
  into this table, could insert `('scope:S', NULL)` after S's removal, and every key of §1 would
  pass rows of S again. `MATCH FULL` does not fit: it refuses a NULL `state` beside a `row` that is
  not NULL, as the primary key never is, and so would refuse the `'none'` row, which refers to no
  identifier. So a row of `gateway.scope_rows` exists for an identifier only while that identifier's
  row is live. It carries `scope = 'none'` and the row security of `gateway.scope_identifiers`. The
  migration inserts `'none'` and one row for each identifier recorded. The run-time role is granted
  `SELECT, INSERT`.
- **`gateway.scope_removal_holders (scope, identifier, holder)`,** primary key `(identifier,
  holder)`, `scope = 'none'` and the same row security. One row for each instance whose row of the
  start lease was live when the removal committed (§3, step 9). The owner writes it. The run-time
  role is granted `SELECT` alone.
- **`FOREIGN KEY (scope) REFERENCES gateway.scope_rows (row)`** on `series`, `session_labels`,
  `blobs`, `capture_pins`, `documents`, `limit_rates`, `action_entries`, `action_records`,
  `action_attempts`, `action_key_index` and `entry_citations`. `entries` and `series_holders` are
  held through their series' key already (migrations 0001 and 0006), whose columns name the scope.
  A citation is not held through its receipt: its key to the receipt (0013) names the series and
  the receipt, not the scope, so a citation of a scope no identifier records, from another scope's
  receipt, passes it, and it takes a key of its own.
  `scope_identifiers` and `removal_records` are of no scope. `action_abandonments` has no key: no
  instance writes it. Each key is added `NOT VALID` and validated in the migration, with the
  forcing of row security on the owner lifted for that statement and restored, as 0013 does. A row
  of a scope that no identifier records refuses the migration, naming the table and the scope: the
  gateway writes none (#447). A key's check reads past row security, so a write of one scope checks
  a row of no scope: referential integrity checks, foreign key references among them, always
  bypass row security (PostgreSQL 16 manual, §5.8, "Row Security Policies").

Migration 0022 names each of the eleven keys `<table>_scope_row_fkey`, so a refusal is told by its
name (§2).

The index on `gateway.action_attempts (scope)` that an earlier draft of this record asked for is
on `main` already (migration 0020).

`grants.sql`, the definitions list, the checksums, the tables `store migrate` holds the grants to
(`go/store_pg_migrate.go:473`, `:495`, `:509`), `store remove-scope`, `store rotate` and the new
`store release-scope` take them in.

**The engine version rule.** The repository's rule is that a migration is one-way, and a gateway
whose migrations end at version N refuses a database at N + 1, at its start and at its `gateway
store migrate`; going back means restoring a backup. An engine configuration version goes with a
change only where a configuration member is added or a behaviour is chosen by the configuration
file's `engineVersion`. A rule of the binary and the schema holds at every engine version, as
ADR-0091's did. This record adds no member, so **no engine configuration version goes with it**.
Every instance that serves a database at version 22 runs a binary that knows the keys and the mark,
because an older binary refuses the database. The migration runs with every instance stopped, as
every migration does. The caller's answers keep their engine version gate: ADR-0078's answers from
version 60 (`scopeAnswersVersion`, `go/scope_answers.go:19`), and before it today's answer to a
scope the source does not serve.

### 2. A write holds its scope

From version 22 every insert of a row of a scope identifier into the tables of §1 is checked by its
key. The server's check runs `SELECT ... FOR KEY SHARE` on the scope's row of `gateway.scope_rows`
as the table's owner, bypassing row security, and holds that lock to the commit. It waits on a `FOR
UPDATE` of the row or on a delete of it in progress, and at READ COMMITTED fails with `23503` once
the deleter commits. The manual states the conflict of the two locks (§13.3.2, "Row-Level Locks")
but not the check's own statement; test 2 pins it at each step. The run-time role takes no row lock
by a statement of its own.

- **Cost on the write path.** None for a receipt: `makeSeries` of a series that is there inserts
  nothing, and a receipt's insert is held by its series. One key check for a session's first
  receipt, a payload put that inserts, a label, a capture's pin, a document's first revision (a
  replacement updates and checks nothing), a rate row's making (a lease updates and checks nothing),
  each action row and each citation. Concurrent inserts of one scope share the lock on one row.
  The database then holds it as a multi-transaction lock, as it holds the fence's lock on an
  instance's row of the lease for every write today.
- **The refusal.** A write the key refuses is a store fault of its own, `faultScopeRemoved`: *the
  scope identifier was removed from the store while the call ran*. Nothing of it is written. The
  probe of a session's name (`pgNameFree`, `go/store_pg_scopes.go:250`) refused by the key answers
  the same fault, not a failure of the store.
- **Which refusals are the removal's.** A `23503` naming one of the eleven keys
  (`<table>_scope_row_fkey`) is `faultScopeRemoved`. So is a `23503` naming
  `entries_scope_series_fkey` (a receipt of a session the removal took;
  `go/store_pg_definitions.go:133`) or `series_holders_scope_series_fkey` (a turn of one;
  PostgreSQL's default name, which the build confirms against the definitions), where a read of the
  scope's row of `gateway.scope_rows` after the rollback, in a transaction of no scope, finds none.
  Otherwise either stays today's `pgAbsent` (`go/store_pg.go:1125`). `entry_citations_cited_fkey`
  keeps `faultCitedGone`.
- **Refused at once while a removal runs.** Every transaction of a scope's view takes that scope's
  advisory key, shared, by a try in its settings statement (`pgSettings`, `go/store_pg.go:545`), so
  no round trip is added: `pg_try_advisory_xact_lock_shared` on the two-key form, a fixed class and
  a hash of the scope's row. The removal takes the same key exclusive before the scope's row (§3,
  step 2). A try refused is `faultScopeRemoving`, *the scope is being removed from the store;
  nothing was written*: the transaction ends without waiting and gives its connection back, and the
  call is answered as a store failure. The key stays the authority: a statement that skips the try
  waits on the key and fails as above. A hash two scopes share refuses the other scope's writes for
  the removal's time and changes no outcome of the keys. The two-key form's space does not overlap
  the one-key form's, which the gateway's other locks use (PostgreSQL manual, "Advisory Lock
  Functions").

### 3. The order of the removal beside writers

`gateway store remove-scope` keeps its one transaction, its records, its counts held to each
`DELETE`, its pending-key refusal, and its refusals of a rotated database and of a schema not at
the binary's version. It no longer calls `pgHoldEveryInstance`, and its `start-lease-held` refusal
goes, with no flag that keeps it (decided point 4). Its order follows the order in
which writes take their locks:

1. **The migration's lock,** waited for as today. No migration, retain, rotation, abandonment,
   release or second removal runs beside it.
2. **The scope first.** The scope's advisory key of §2, exclusive and waited for: a gateway
   transaction of the scope that began before it ends first, and every later one is refused at once.
   Then the scope's row of `gateway.scope_rows`, `FOR UPDATE`. A write of the scope that held it
   first has committed before the hold is granted. Every later insert of the scope waits from here,
   and fails once the removal commits.
3. **The sessions.** The row of every session of the scope, `FOR UPDATE`, in name order, the order
   retain and a write citing several take them in. A receipt, a take-up or a citation of one waits
   from here, and fails once the removal commits.
4. **The counts and the journal,** read after the holds (`pgScopeHeld`, `pgActionAbandonments`,
   `pgScopeActionsPending`; `go/store_remove_scope.go:484–514`). A pending key refuses as today,
   and the rollback releases every write that waited. §4 says why this one read is sound.
5. **The rows,** in today's order: labels, citations, receipts, take-ups, sessions, pins, payloads,
   documents; then the action journal's rows, abandonments first, each counted
   (`go/store_remove_scope.go:581–599`); then the shared rate's row. Every `DELETE` but two is held
   to its count, as today. The documents and the rate row, which the run-time role replaces (and,
   for a document, removes) without inserting, are removed uncounted, and the note on stderr says
   what the `DELETE` removed: no record counts them. A replacement or a rate lease in flight on a
   row is waited for by its `DELETE`. A rate lease after it finds no row and makes one, which the
   key refuses (§6). A scope that holds no session can still hold citations, from receipts of
   other scopes, which no gateway writes and a statement of the run-time login can: they go after
   its labels, counted, with no record, since no session is removed.
6. **The refusal journal,** its key and its cursor, under the journal's lock, as today.
7. **The registry, late.** The log's append lock (`pgLogAppendLock`), taken here and held to the
   commit, and the registry read again from the end of the first read. A seal, hand-over record or
   take-up line of one of the scope's sessions appended in between is a change. The run is rolled
   back with nothing removed and run again. Seals of every scope wait for the removal's last
   moments alone.
8. **The records,** the kept acknowledgment lines of the sessions, and the operator journal's
   `remove-scope` entry. From version 22 the entry is written whenever the call marks the
   identifier, with `removalBytes` 0 where no record is made, as an entry naming only a refusal
   journal is today. An entry another writer inserted meanwhile runs the removal again.
9. **The instances, late.** The start lease's lock (`pgStartLeaseLock`), taken here and held to the
   commit, and the live rows of the lease read under it. One row of `gateway.scope_removal_holders`
   for each, and stderr names them. A start in these moments waits for the lease's lock, as it waits
   for any holder of it today. A start's `INSERT ... ON CONFLICT DO NOTHING` of the scope's row does
   not wait on a row that is only locked: between steps 2 and 10 it skips at once. It waits only on
   a delete or an update in progress: after step 10 it waits for the commit, and its insert is then
   refused by the key. A start therefore reads the identifier's state again once its row of the
   lease is live, and is refused there where it is marked: its row is either live at step 9, and it
   is a holder, or taken after the commit, and the second read sees the mark. Test 9 pins each case.
10. **The identifier.** Its row of `gateway.scope_rows` is deleted. Every key of §1 checks that
    delete: a row of the scope left anywhere refuses it, and the removal rolls back whole. No such
    row is expected; the check is the backstop of steps 2 to 5. Then its row of
    `gateway.scope_identifiers` is set to `state = 'removed'` and `removed_at` to the database's
    clock (`clock_timestamp()`, as the lease reads its times). It is not deleted (today's `DELETE`
    at `go/store_remove_scope.go:641` goes).
11. **The commit.**

A run that meets a change (steps 7 and 8) or a deadlock is run again, three runs in all, as retain
runs again (`retainRuns` and `retainRaced`, `go/store_retain.go:379` and `:382`). The third refused
run removes nothing and says why, exit 1: *the registry or the operator journal changed in each of
three runs; nothing was removed; run it again*. From step 2 the gateway appends no line of the scope
(§5), so only lines appended between a run's first read of the registry and its step 2 change it. A
scope sealed that steadily is one whose callers still call: the operator takes its platforms out of
the configuration, re-reads, and runs it again.

A writer takes only key-share locks on the scope's row and on session rows. A seal holds the log's
lock and takes no row lock (§5). The removal takes the scope's row before any session's, and the
log's lock and the lease's lock after every row. So no wait of the removal's is on a writer that
waits on it, given the lock order every write keeps ("Not established"). A deadlock the database
finds all the same fails the write as a store write fails, or runs the removal again.

`--timeout` bounds the transaction as today. The gateway's writes of the scope do not wait for it:
from step 2 each is refused at once (§2), and holds no connection. A statement of the scope that
skips the try waits on the key up to its own `lock_timeout`, which the gateway sets to the
operation's bound (`pgSettings`, `go/store_pg.go:549`; 30 seconds by default, `pgDefaultOperation`,
`:47`), and then fails `55P03`, a store failure with no name, holding a connection of its pool
meanwhile. Other scopes' writes do not wait, and their seals wait for steps 7 to 11 alone.

**An identifier that is marked already.** A second `remove-scope` of it finds no row of the scope,
since the keys refuse every write. It answers *the scope identifier was removed from this store at
<time> and is not released; nothing was removed*, exit 0, and changes nothing: the mark, its time
and its holders stay, and no entry is written. A second removal never releases an identifier.

**An identifier never recorded and holding nothing** is left unmarked, *nothing was removed*, as
today. A typing error in `--scope` does not reserve an identifier.

### 4. The pending-key check beside instances

ADR-0097 decided what is pending: a key whose answer is uncertain and that no read-back in the
store resolves, or one dispatched without an answer. A key is **retired** where the session of its
action receipt is recorded as removed under a removal record that verifies and no row of
`gateway.series` holds that session (ADR-0097 §7). A key is **abandoned** where a row of
`gateway.action_abandonments` names its entry and its present state (ADR-0097 §9). Retired and
abandoned keys are not pending, and each is named in a note.

The check stays one read, made at step 4. It is sound beside instances because every input it
reads is fixed from step 2 to the commit:

| Input | Written by | Held from step 4 to the commit by |
|---|---|---|
| The scope's entries, records (answers), attempts (dispatch claims, markers, closes) and first-scope index | an instance, by insert alone | step 2: each insert's key check waits on the scope's row, and fails after the commit |
| The scope's receipts, read-backs among them | an instance, by insert alone | step 3 (a session that is there) and step 2 (a new session) |
| The scope's rows of `gateway.series`, which decide retirement | an instance, by insert alone | step 2 |
| `gateway.action_abandonments` | the owner alone, by `abandon-action-key` under the migration's lock | step 1: that command tries the lock and exits 3 |
| `gateway.removal_records`, which decide retirement | the owner alone, by retain and `remove-scope`, under the migration's lock | step 1 |
| The registry's seals, read with the records | an instance, under the log's lock | §5: a seal of a session that no row holds is refused, so no seal can un-retire a key; a seal of a session of the scope appended before step 7 runs the removal again, which judges again |

So, beside instances:

- **A key becomes pending only before step 2.** A dispatch claim, an answer or a later attempt
  committed before step 2 is read at step 4. A later attempt of an abandoned key then no longer
  matches its abandonment, and the key is pending again: the removal is refused, naming it. Any
  such insert after step 2 waits and fails, and changes nothing the removal judged.
- **A dispatch that never began sends nothing.** A dispatch claim is an insert made before the
  dispatch (`claimDispatchTaking`, `go/action_space.go:115`, called at `go/act.go:780`). A claim
  that waits at step 2 fails, and nothing is sent.
- **A retired key stays retired.** Its session's series cannot be made again in the scope once
  step 2 holds, and no seal of a session no row holds is appended (§5).
- **An abandoned key's abandonment cannot change.** No instance can write one, and no owner command
  runs beside the removal.
- **The race ADR-0097 §2 states for retention does not arise here.** There, an answer's insert
  checks its session by a plain `EXISTS` (`go/action_space_pg.go:1150`), which retention's lock on
  the series row does not block. Here the answer's insert also takes the scope's row by its key, so
  it waits at step 2. Retention's stated limit is unchanged by this record.
- **The abandonment rows go in the removal's transaction.** Step 5 deletes them with the scope's
  journal, abandonments first, each count held to step 4's read, and the note says how many
  (*removed the scope identifier's action journal, with its N abandonment(s)*). A removal refused
  for a pending key, or rolled back for any reason, leaves every abandonment as it was. So no
  abandonment outlives its scope, and none applies to a scope released and re-created (§9).

### 5. A seal holds its session

On this kind every registry line that names a session goes through one judged append
(`pgLog.appendJudged`, `go/store_pg.go:1338`): a seal (`go/store.go:846`), a hand-over record
(ADR-0084, `go/handover_write.go:298`), a take-up line (ADR-0088, `go/takeup.go:456`) and a seal by
`seal-open`. From version 22 that append reads the named session's row of `gateway.series` in its
transaction, after the log's lock, by a plain `SELECT`. The registry's transactions run with
`gateway.scope` at `'none'` (`go/store_pg.go:1675`; the writer, `go/serve.go:904`), and the row
security of `gateway.series` hides every scoped row from such a read. So the append sets
`gateway.scope` to the session's scope for that read, as `recordScopeRows` sets it for each
identifier (`go/store_pg_scopes.go:134`), takes that scope's key of §2 shared by a try, and sets
`gateway.scope` back to `'none'` before it appends. A try refused refuses the line with
`faultScopeRemoving`, nothing appended. Each of the four writers passes the session's scope with the
line ("Not established"). (A row lock would need `UPDATE` on the table, ADR-0072.) Where there is no
row, the append reads the scope's row of `gateway.scope_rows` in the same transaction, under
`'none'`, as a refusal by a key to `gateway.series` is read (§2). Only where that row is gone is the
line refused with `faultScopeRemoved`, nothing appended; with it there the line goes on to the
judgment it had before. A missing series is not by itself a removal: `gateway store retain` deletes
the rows of a sealed session beside the instances and leaves its scope's row, and an instance keeps
that session sealed in memory, so a seal asked of it again names a series that is gone and is
answered *session already sealed*, as before. The key held shared, no removal runs beside the read.

With step 7, a line is appended either before the removal takes the log's lock, and the removal
runs again and records the session as it then stands, or after the removal's commit, and it is
refused. Cost: one read of a primary key per line, two where the series is gone.

A seal refused this way after its forwarding mark was written (`sealForwarding().mark`) leaves the
mark with no seal behind it, as a seal whose append fails leaves one today. §6 refuses before the
mark in every case but this race.

### 6. What an instance does once the scope is removed (decided point 2)

At the first write or seal of the scope refused with `faultScopeRemoved`, the instance:

- records the scope as removed from the store, in memory, with the time, beside ADR-0078 §3's
  removals by re-read, and takes it out of `pgRecorded`, so no view of it writes again;
- drops every session of the scope it holds, and every label of the scope it holds in memory;
- tears the scope down once the calls admitted before have ended, as a re-read's removal does
  (ADR-0064 §6): its limiter scope, its shared refill, its refusal journal and every cached token of
  its sources;
- says so once on stderr: *store: the scope identifier was removed from the store while this
  instance served it; it is no longer served here until a restart, and a restart refuses it while it
  is marked removed*.

**The call that met the refusal.** An `/acquire` admitted before the removal has run its source,
and its receipt was not written. It is answered as a receipt write that failed after its source
ran, as ADR-0072's cited-session fault is, with the fault's sentence. A `/seal` is refused before
anything is appended.

**Every later call.** Until the instance stops, the scope is answered as ADR-0078 answers a removed
one. To a caller granted the scope, `/acquire` is refused with ADR-0078's `scope_revoked` and its
own sentence, *scope: the request's scope was removed from the store* (decided point 5); no new
code. A `/seal` of a session the
instance dropped is refused the same way; no seal grace applies, since the rows are gone. As every
ADR-0078 answer, it quotes no identifier: the caller's grant names it. Every other caller is
answered as for a source never configured and a session not held.

**`limits.shared`.** A rate row's making refused by the key is the scope's removal, not the database
unreachable. Today any failure but the row's lock marks the shared count unavailable for every scope
(`go/limits_shared.go:568` and `:573`). The shared rates use one connection behind one mutex for
every scope (`pgSharedRates.on`, `go/limits_shared.go:694`), bounded to two seconds
(`sharedRefillBound`, `:70`). A `makeRow` that waited on the key would hold every scope's refill for
those seconds and then fail `55P03`, which marks the count unreachable for all (`:572`). With §2's
try it does not wait: `faultScopeRemoving`, or the key's refusal, takes that scope out of the shared
count, and the other scopes stay counted together.

The session itself is counted `open` in the `scope-removal` record, as an empty series and every
session left open are today. No seal of it can follow (§5).

### 7. The mark: what a start and a re-read do (decided points 3 and 6)

From the removal's commit the identifier's row is `removed` (§3, step 10). While it is:

- **No row of the scope can be written.** `gateway.scope_rows` has no row for it, and the key of §1
  refuses a new one: its `(row, 'live')` refers to no row of `gateway.scope_identifiers`. The
  run-time role cannot change the state (no `UPDATE`) or insert a second row of the identifier (the
  primary key). This holds against any statement the run-time login sends into the eleven keyed
  tables, not only the gateway's. It does not reach rows that only name the identifier in tables of
  no scope: the login can still write a refusal journal's key in `gateway.secrets`, a record of
  `gateway.journal_records` or `gateway.log_records`, or a document of no scope that names it, and
  an instance can append a seal naming a removed session, which fails the store-wide verdict (§14,
  threat 14). None of them is a row of the scope.
- **A start whose configuration names the scope is refused,** before it writes anything of any
  scope. `recordScopeRows` reads each identifier's state in the transaction that records it, after
  its insert into `gateway.scope_identifiers` and before its insert into `gateway.scope_rows`. A
  marked one rolls the transaction back, and the start ends:

  ```text
  scope-removed: the scope identifier <id> was removed from this store at <time> and is not
  released; take its platforms out of the configuration, or release it with
  gateway store release-scope --scope <id> (as the migration login)
  once no instance live at its removal still runs
  ```

  Exit status 1. A start does not wait for a release. The key is the backstop where the read is
  missed: the insert of the scope's row is then refused, and the start ends with the same refusal.
- **A re-read that adds a platform of a marked scope is refused,** nothing changed, with today's
  fixed reason *the added scope identifiers could not be recorded* (`reasonRecord`,
  `go/platform_reread.go:82`). It is journaled as a refused re-read is, and `/posture` shows the
  reason. Stderr names the platform entry and its `scope` member, as a re-read's stderr names an
  entry and a member and never a value, and says that the identifier is marked removed and that
  `gateway store release-scope` releases it. A new fixed reason was weighed and not taken: every
  reason is held to a fixed set by both verifiers, so a new one is a change of the format, and an
  earlier verifier would find the entry `journal-entry-forged`.
- **A rotation carries the mark** (`go/store_rotate_actions_pg.go:257`). The new database receives
  the identifier's row with its state and `removed_at`, and no holder row. For each live identifier
  it inserts the scope's row of `gateway.scope_rows` after the identifier's row and before it
  carries any row of the scope (`pgCarryScope`, `:280`), since the keys refuse a row of a scope with
  no such row; a marked identifier gets none. Its start lease begins empty, and no instance of the
  old database serves the new one without a start. A rotation that dropped the mark would release
  the identifier with nobody deciding so.
- **A descriptor capture** (`go/descriptor_provenance.go:348`) records its scope as a start does
  (`recordScopes`), so it is refused with the same sentence where the identifier is marked. It holds
  no row of the start lease and so is never a holder (§3, step 9). Beside a removal its writes are
  refused (§2). A capture that recorded the scope before a removal and still writes after a release
  and a later start's record would write into the re-created scope: `release-scope` cannot see it,
  and the guide says to let captures end before a release.
- **Nothing else releases it.** Not a timeout: the mark has no bound. Not a restart: the start is
  refused. Not a second removal (§3). Not retain, `seal-open`, `rotate-key` or `record-references`,
  which never write the table.

**The readers of the identifiers.** Ten statements walk `gateway.scope_identifiers` as the scopes:
`go/store_retain.go:1051`, `go/store_rotate_key_pg.go:298`, `go/store_pg_scopes.go:125`, `:193`
and `:452`, `go/store_record_references.go:342`, `go/seal_open_pg.go:237`, and
`go/store_rotate_actions_pg.go:62`, `:181` and `:311`. Each reads the live rows from version 22,
but the rotation's, which reads both states and carries both. A reader left unchanged reads a
marked identifier as a scope that holds no row. That costs its statements and changes no outcome,
and a test pins each reader. The rotation's comparison of the two databases (`:311–329`) compares
the state too.

### 8. `gateway store release-scope`

```text
gateway store release-scope (--connection-file <path> | --connection-env <NAME>) --owner <role>
  --runtime <role> (--seed <file> | --config <engine.json>) --scope <identifier> --by <label>
  [--timeout <seconds>]
```

- **Who runs it.** The migration login, acting as the owner, as `remove-scope` and
  `abandon-action-key` run. Under the migration's lock, tried and never waited for: exit 3 while
  another command holds it. It refuses a schema not at the binary's version and a database rotated
  from (`pgRefuseRotated`), as `remove-scope` does. Instances may serve meanwhile.
- **What it reads.** The identifier's row of `gateway.scope_identifiers`, its rows of
  `gateway.scope_removal_holders`, and, under the start lease's lock held to the commit, the live
  rows of the lease. It reads the registry's walk for the key in force, as `remove-scope` does.
- **Its refusals.** Each writes nothing and exits 1:
  - *the scope identifier <id> is not marked removed in this store; nothing was released*: no row
    of it, or a live one;
  - *gateway instance <holder>, live when the scope identifier was removed, still runs; stop it
    first: it may hold the scope's old sessions in memory; nothing was released*, naming each such
    instance (decided point 7). A holder whose row of the lease is no longer live, stopped or
    expired after a crash, does not refuse it;
  - the operator journal's refusals of `remove-scope` (an entry staged, a journal the gateway does
    not know), in its words.
- **What it deletes,** in one transaction, each count held to what it read: the identifier's rows
  of `gateway.scope_removal_holders`, then its row of `gateway.scope_identifiers` (`DELETE 1`). The
  identifier is then unrecorded, as before any start recorded it. The next start or re-read that
  names it records it anew. Nothing else is deleted: no row of the scope is there (§7).
- **Its entry.** In the same transaction, one operator-journal entry of a new kind,
  `release-scope`, signed by the signing key in force, as `remove-scope`'s entry is. Its members
  beside `kind`, `registryFrom` and `removalFrom` are exactly `by`, a label recorded and not
  checked, and `scope`, the identifier. On this kind the row is the authority, not the entry: an
  instance holds the signing key and can insert operator-journal entries, but cannot delete or
  change the identifier's row. A forged `release-scope` entry releases nothing.
- **What it prints.** The entry inserted, as its line, and one note: *store release-scope: the
  scope identifier <id> is released; the next start or re-read that names it begins it with no
  session, label, action key or abandonment. An action key the removal named as retired or
  abandoned may be sent again by its caller: check its target, through the write source itself,
  first* (ADR-0097 §7).
- **No approval record is required** in the first build, as for an abandonment (ADR-0097 §9). A
  policy that requires one (ADR-0085) can follow.

**The format.** A new entry kind is a change of SPEC.md §3f and ADR-0056 §4. Its row in §3f's table:
`release-scope`, written by `store release-scope`, members `by` and `scope`. `operatorBodies`
(`go/operator_journal.go:154`) and verify-ts learn the body. The corpus gains vectors under
`corpus/v3/stores/`: an entry that loads beside the `remove-scope` entry it follows; one without
`scope`; one with a member of another kind; one whose `scope` is not an identifier. Both verifiers
read them. Neither cross-checks an entry against an earlier `remove-scope` of the same scope: on
this kind the row is the authority, as for an abandonment.

**An earlier verifier.** Every release before the one that builds this, in Go and in TypeScript,
holds `release-scope` to no kind it knows. It finds the entry `journal-entry-forged`, and fails the
store, and passes nothing this release fails. SPEC.md §3f says so beside its note on
`abandon-action-key` (SPEC.md:2206). So a store in which a scope was released verifies `ok` only
under a verifier of this release or later. That is the cost of a signed trail.

**ADR-0096.** Both `remove-scope` and `release-scope` entries name `scope` at the top level, so
each is the scope's own in the projection an export by that scope carries. ADR-0096 §1 hides a kind
added later unless its record says otherwise; this record says `release-scope` is the scope's own.

### 9. What a scope re-created after a release inherits

| What | After the release and the scope's re-creation |
|---|---|
| Action keys: entries, answers, attempts, the first-scope index, a delegated subject's first scope | none. They went with the removal; a re-created scope starts with no keys (ADR-0054, "Removal"). A key retired or abandoned at the removal may be sent again and dispatch: stated, not prevented (ADR-0097 §7) |
| Abandonments | none. They went in the removal's transaction (§4) |
| Takes of single-use records (`gateway.record_takes`, of no scope) | kept. A record taken before stays taken (ADR-0085) |
| Scope salts | none to inherit. Each session draws its own salt (`scopeSaltOf`, `go/serve.go:214`), and no session of the scope is left |
| The refusal journal, its key and its cursor | none. They went with the removal; the new journal begins under a new key |
| The shared rate's row | none. The new scope's bucket begins full at its first lease |
| Limits in the engine configuration | as configured; the store holds none of them |
| Session labels | none |
| The old sessions' seals, removal records and journal entries | kept, of no scope, for the store's life. An export of the scope carries its `scope-removal` records beside the new sessions (`go/export_scope.go:573`) |
| Instances' memory of the old scope | none. The release is refused while any instance live at the removal runs (§8) |
| The mark | none. The release deletes it; a later removal marks the identifier again |

### 10. Exports, `export --check` and retention beside a removal and a mark

- **An export by scope during a removal** (ADR-0093) reads in one snapshot. The removal commits the
  rows' deletion, the records, its entry and the mark at once. So an export holds all of the scope
  as it was, or none of its rows and its new records. No export holds a part.
- **An export by a marked scope** reads no row of the scope. It carries the scope's
  `scope-removal` and `session-removal` records, as an export after a removal does today. Stderr
  adds *the scope identifier is marked removed since <time> and is not released*. The manifest does
  not change. With `--sealed-only` (ADR-0098), `leftOpen` is empty: the scope holds no session.
- **A session that an earlier export named in `leftOpen`** and that the removal took while it was
  open is ADR-0098 §5's case 4 in the next export ("none of these"). This record adds what explains
  it: the next export carries a `scope-removal` record of the scope, later than the earlier export,
  whose `open` count counts it. The record names no open session, and its form does not change, so a
  consumer matches the count, not the name. ADR-0098 §5 gains this as a fifth case.
- **`gateway export --check`** reads no mark: an export holds none. It changes in nothing.
- **Retention at the same moment** (ADR-0072, ADR-0094, ADR-0097). Retain tries the migration's
  lock in each phase, and ends at once with nothing done while the removal holds it. A removal waits
  for a phase that holds it. A removal between retain's two phases makes phase two choose other than
  phase one (`errRetainChanged`), and the run runs again (`go/store_retain.go:392–396`). `retain
  --scope` of a marked identifier reads no row and removes nothing.
- **The operator journal's projection** (ADR-0096): §8.

### 11. The two modes

- **One instance** (`storage.instances` `"one"`): at most one live row, so the holders are that
  instance or none, and no session is taken up.
- **Several instances:** each instance finds the removal at its own first refused write. Until then
  it serves the scope's calls that write nothing. A take-up of an empty series of the scope
  (ADR-0084, ADR-0088) waits at step 3 and fails. A take-up line or hand-over record of one is held
  by §5. The holders are every instance live at the commit, so a release waits until each of them
  has stopped: a rolling replacement of every instance, which the operator makes before the release.
- **`limits.shared`:** N stays the count of live rows of the lease. The scope's rate row goes with
  its rows; §6 says what a refill then meets.

The order the guide gives the operator: take the scope out of every instance's configuration (a
re-read), wait for its teardown and for `removedScopeSealGraceSeconds` where it is set, then run
`gateway store remove-scope`. The store does not hold the operator to it; §6 and §7 hold what
happens when an instance was missed. To use the identifier again: stop or replace every instance
that was live at the removal, then run `gateway store release-scope`, then start.

### 12. What stays after a removal, and for how long

Stated once, in the guide's "What a removal of a scope identifier leaves", and here:

| What | Where | For how long |
|---|---|---|
| Each removed sealed session's seal: its id, count, time, key id and signature | the registry | the store's life; the registry is append-only |
| A `session-removal` record for each sealed session, a `scope-removal` record for the call: the identifier, the sessions, their seals, the counts, the time, the `--by` label | `gateway.removal_records`; an export's `artifact-removals.jsonl` | the store's life |
| The operator journal's `remove-scope` entry, and a later `release-scope` entry | `gateway.journal_records` | the store's life |
| The mark: the identifier, its state, the removal's time | the identifier's row of `gateway.scope_identifiers` (new columns) | until `gateway store release-scope`; carried by a rotation |
| The instances live at the removal | `gateway.scope_removal_holders` (new) | until the release; not carried by a rotation |
| The takes of single-use records, of no scope | `gateway.record_takes` | the store's life, and carried by a rotation (ADR-0085, ADR-0086) |
| A kept acknowledgment line of a removed session that arrives later, its seal delivered late | `gateway.documents`, of no scope | until the next `gateway store retain` (its stale pass) |
| A seal's forwarding mark left by §5's race | `gateway.documents`, of no scope | as a mark left by a failed seal is today |
| The scope's sessions, labels and tokens in an instance's memory | each live instance | until its first refused write and its teardown (§6), or its stop |
| The removed rows' bytes | the database's table, TOAST and index pages | until the server's vacuum reuses the space; the gateway sets no bound |
| The removed rows and the statements that removed them | the write-ahead log, archived segments, base backups, a standby | as long as the operator keeps them |
| Copies made before or outside the store | exports, the receipt sink's copies of receipts and seals, decision records | the operator's |

On this kind no payload stays in another scope's row: each scope holds its own row of a payload.
The command sends the identifier as a bound parameter; whether the server's log holds it is the
server's logging setting. A backup restored from before the removal holds the scope's rows and no
mark: restoring it undoes the removal, as it undoes any change.

### 13. The filesystem kind

Out of this record (decided point 8), with an issue of its own. On that kind one process serves a
store, and `gateway remove-scope` holds the registry as `seal-open` does (`holdEngineRegistryKey`,
`go/remove_scope.go:210`), so a running gateway refuses it. Nothing runs beside a removal there,
which is what #767 asks for. Decided point 3's case, a configuration that still names a removed
scope at the next start, exists there too. On that kind a mark would be a file the serving process
can write, as an abandonment there is only a journal entry (ADR-0097 §9). It would guard against a
mistake, and would not be an authority. The operator journal there already holds the `remove-scope`
entry that such a start check would read. Until its own issue is built, a start on that kind begins
a removed scope anew, as today. The guide says so.

### 14. Threats and failure cases

The change needs a security review before release: it changes scope isolation, a grant and a
migration.

1. **A live instance writes into the removed scope from its memory.** The key refuses it (§2). The
   mark keeps the scope's row from being made again (§7). That holds against the run-time login's
   own statements into the scoped tables too (decided point 6); rows of no scope that name it are
   threat 14.
2. **A start whose configuration still names the scope** (the scenario's new deployment) is refused
   by name with the release command (§7). It writes nothing of any scope.
3. **A re-read that adds such a platform** is refused, nothing changed (§7).
4. **A release while an old instance runs.** Refused (§8, decided point 7). Where it were allowed,
   an instance that never wrote after the removal still holds the scope in `pgRecorded`. Once a
   start records the identifier again, that instance's writes pass the key, and its old sessions
   write into the new scope.
5. **A forged release.** Instances hold the signing key, and the run-time login can insert
   operator-journal entries, so a `release-scope` entry can be forged. The login cannot delete or
   change the identifier's row, so the mark stays. The entry is the trail, not the authority.
6. **A mark the run-time login makes.** With a table-wide `INSERT`, it could insert a row of
   `gateway.scope_identifiers` for an identifier never recorded with `state` `'removed'`, and so
   reserve an unused identifier: a denial, which a release would end. §1 narrows its `INSERT` to
   `scope` and `identifier`, so every row it inserts is live.
7. **A seal racing the removal** (§5). Before step 7: the removal runs again. After the commit:
   refused. A forwarding mark can be left, as today for a failed seal.
8. **A key that changes state during the removal** (§4). Before step 2: judged. After: the insert
   waits and fails, and nothing is dispatched.
9. **An abandonment that outlives its scope.** None: the rows go in the removal's transaction, or
   the removal does not commit.
10. **A rotation that drops the mark** would release the identifier silently. The rotation carries
    the state; a test pins it.
11. **A removal before version 22.** It deleted the identifier's row and left no mark. Such an
    identifier is free, as it was. The migration marks nothing from the journal's past
    `remove-scope` entries: an instance can insert such an entry, so marking from it would let an
    instance reserve any identifier. The guide says so.
12. **A deadlock between a writer and the removal.** One fails. A write fails as a store write; the
    removal runs again, three runs in all.
13. **A long removal.** The gateway's writes of the scope are refused at once with
    `faultScopeRemoving` and hold no connection. A statement that skips the try waits up to its
    `lock_timeout`, 30 seconds by default, holding a connection of its pool, and fails `55P03`;
    enough of them on one instance would take its pool and stall its other scopes, which the try
    exists to prevent. Every seal waits for steps 7 to 11. Other scopes' receipts do not wait.
14. **Rows of no scope that name a removed identifier.** The run-time login can write them (§7).
    None is a row of the scope. A seal naming a removed session fails the store-wide verdict, which
    a verifier reports; nothing hides it.
15. **A gap in the key.** A row of `gateway.scope_rows` with a NULL `state` is not checked by a
    `MATCH SIMPLE` key. §1's two checks refuse every such row but `'none'`.

### 15. Test obligations

Each on the PostgreSQL kind, against a real database with live instances.

1. A removal beside an instance that keeps acquiring into scope S and scope T, with no flag: it is
   not refused `start-lease-held`, and stderr names the instances live at the commit. T's receipts
   are written throughout. No row of S is there afterwards, read with row security lifted. S's
   identifier row is `removed` with its time. The instance's next call of S is refused
   `scope_revoked` with the sentence *scope: the request's scope was removed from the store*, and
   stderr says so once.
2. A new session, a label, a payload, a pin, a document's first revision, a rate row, each
   action row and a citation, written at each of §3's steps: written before step 2 and removed,
   counted; or waiting and refused `faultScopeRemoved`, with nothing written. This settles the
   key's lock of "Not established".
3. A seal, a hand-over record and a take-up line at each step: in the registry and recorded
   `session-removal`, the removal run again; or refused. An export after verifies `ok`. On a store
   with no removal, a seal, a hand-over record and a take-up line of a scoped session append: the
   read sees its row.
4. A dispatch claim, an answer, a read-back receipt and a later attempt of an abandoned key, each
   at each step. Before step 2: judged at step 4 (pending refuses, a read-back settles, a later
   attempt makes the abandoned key pending again). After step 2: waiting and refused, the judgment
   unchanged, and nothing dispatched.
5. A retired key: the removal names it. A series of the retired session's name inserted after step
   2 waits and fails.
6. Abandonment rows: deleted in the removal's transaction and counted in the note. An
   `abandon-action-key` during the removal exits 3. A removal refused for a pending key leaves every
   abandonment.
7. A start naming a marked scope: refused by name with the release command, exit 1. It adds no row
   to `gateway.scope_identifiers`, `gateway.scope_rows`, `gateway.secrets`,
   `gateway.journal_records` or `gateway.limit_rates`.
8. A re-read adding a platform of a marked scope: refused with `reasonRecord`; its entry loads under
   today's verifiers; nothing changed.
9. A start beside the removal at each step. Before step 10: named among the holders, and its first
   write of the scope refused by name. After the commit: refused by name. This settles the
   `ON CONFLICT DO NOTHING` point of "Not established".
10. As the run-time login: no `UPDATE` of `gateway.scope_identifiers`, and an insert there that
    names `state` or `removed_at` refused by the column grant; a row of `gateway.scope_rows` for a
    marked identifier refused by its key; no second row of the identifier; no write of
    `gateway.scope_removal_holders`; after S's removal, an insert of `('scope:S', NULL)` into
    `gateway.scope_rows` refused by its checks; and a citation of S, of a scope not recorded and of
    one recorded with no row, from a live scope's receipt, refused by its own key and not
    committed.
11. `release-scope`: refused where not marked, where a named holder is live (each named), and not
    refused by a holder that crashed and whose row of the lease expired, where the migration's lock
    is held (exit 3), and in a database rotated from. After it: the identifier unrecorded, its
    holder rows gone, one `release-scope` entry. The next start records it anew, with no session,
    label, key, abandonment or refusal journal; a single-use record taken before is still refused as
    taken.
12. No implicit release: after a removal, a restart of every instance, a second `remove-scope` (exit
    0, nothing changed, no entry), `retain`, `seal-open`, `rotate-key`, an injected clock far past
    the removal, and `store rotate`. The identifier stays marked; the rotated-to database holds the
    mark and no holder row.
13. `release-scope` vectors in Go and verify-ts: one that loads, one without `scope`, one with a
    member of another kind, one whose `scope` is not an identifier.
14. Exports: an export by S during the removal holds all of S or none of its rows. An export by a
    marked S carries S's `scope-removal` record and notes the mark. With `--sealed-only`, `leftOpen`
    is empty. A session an earlier export named in `leftOpen` is counted `open` in that record.
15. With ADR-0096 built: S's `remove-scope` and `release-scope` entries are projected as S's own.
16. `limits.shared` and the pool: a refill during and after the removal; the other scopes stay
    counted together. An instance whose callers of S keep calling through a long removal keeps its
    pool for its other scopes: S's writes are refused at once and none waits on the key.
17. Migration 0022: refused on a row of a scope no identifier records, naming the table and the
    scope. On a store at 21 with N identifiers: N live rows and `'none'` in `gateway.scope_rows`. A
    gateway whose migrations end at 21 refuses a database at 22.
18. Each of §7's ten readers on a store with a marked identifier: it reads no statement of that
    identifier.
19. An operator journal entry inserted during the removal, and a deadlock forced by a test hook: the
    removal runs again and succeeds; three refused runs remove nothing and say why, exit 1.
20. The filesystem kind, unchanged until its own issue: `gateway remove-scope` is still refused
    beside a running gateway, and a start naming a scope removed there begins it anew, as the guide
    says.

21. Each refusal of §2 by name: a `23503` of each of the eleven keys, and of the two keys to
    `gateway.series` with the scope's row gone, is `faultScopeRemoved`; the same `23503` of a key to
    `gateway.series` with the scope's row present is today's answer; a try refused is
    `faultScopeRemoving`; and while the removal waits for the scope's key, every later try is
    refused ("Not established").

### 16. Mutants worth running

One each, in a scratch copy:

1. The key on `gateway.series` left out of the migration: test 2 (a new session) fails.
2. Step 2 skipped: tests 2 and 4 fail.
3. The removal deletes the identifier's row instead of marking it: tests 7 and 12 fail.
4. `gateway.scope_rows`' key on `identifier` alone, not `(identifier, state)`: test 10 fails.
5. The start's read of the state skipped, the key alone left: test 7 fails (a store failure, not
   the named refusal).
6. `release-scope` not reading the holders: test 11 fails.
7. The rotation not carrying the state: test 12 fails.
8. The judged append not reading its session's row: test 3 fails.
9. The abandonments left out of step 5: test 6 fails.
10. A rate row's making refused by the key read as the database unreachable: test 16 fails.
11. The run-time role's `INSERT` on `gateway.scope_identifiers` left table-wide: test 10 fails.
12. A later call of the removed scope answered to a granted caller as a source never configured, not
    `scope_revoked`: test 1 fails.
13. `gateway.scope_rows`' two checks left out: test 10's NULL insert passes, and the test fails.
14. §5's read left with `gateway.scope` at `'none'`: test 3 fails, every line refused.
15. Step 7 skipped: test 3 fails, a seal appended between the reads naming a session the removal
    took.
16. Step 9's lease lock skipped: test 9 fails, a start in those moments neither a holder nor
    refused.
17. The try left out of the settings: test 16 fails.
18. The key on `gateway.entry_citations` left out of the migration: test 10 fails, a citation of a
    scope not recorded, from a live scope's receipt, committed.

### 17. Build order

Four pull requests, in this order. Each leaves the tree safe with only those before it merged.

1. **The keys.** Migration 0022: `gateway.scope_rows` with its two checks, the eleven named keys,
   `state` and `removed_at` with their checks, `gateway.scope_removal_holders`, the column grant;
   definitions, grants and checksums. A start, a re-read, a rotation and a descriptor capture insert
   the scope's row; the ten readers read live rows. `store remove-scope` still runs under
   `pgHoldEveryInstance`, deletes the scope's citations before the scope's row, those of a scope
   that holds no session among them, and the scope's row before the identifier's. Safe: every
   instance is stopped during a removal, so the keys never refuse a gateway write; they only add
   refusals.
2. **The writers.** §5's read with the session's scope, the mapping of §2's refusals to
   `faultScopeRemoved`, the try and `faultScopeRemoving`, `limits.shared`'s mapping, and §6's
   instance: the scope dropped from memory and `scope_revoked`. Safe: no removal runs beside an
   instance yet, so the read finds every row it reads, and the mapping changes only the answer to
   refusals that cannot yet arise.

   As built: a lease of `limits.shared` refused by the try (`faultScopeRemoving`) is busy and tried
   again, not the scope out, since the removal may roll back; only `faultScopeRemoved` takes the
   scope out of the shared count. A stop's hand-over batch refused by one session's scope leaves that
   scope's sessions out, names each to the stop's output, and is appended again, one scope fewer each
   time, and the stop goes on with its next batches: a refusal of one scope does not leave every
   other scope's sessions without a record. A session of a scope being removed is left as it is for
   that stop; it goes with its scope if the removal completes, and is left open, to be sealed after
   the interruption, if it does not. A `/seal` refused by the try is answered 503 with `Retry-After`,
   as an `/acquire` is. §6 drops a session with a call in flight at that call's release, once the
   call has finished its admission at the gate, so a closure waiting for the call is not held to its
   bound. §6's teardown of the scope's limiter scope, shared refill, refusal journal and
   cached tokens is left to part 4, with the removal that makes it reachable. A platform re-read
   begins an added scope's refusal journal, and so draws its key into `gateway.secrets`, before it
   records the scope; part 3 moves that after the record, or test 8's "nothing changed" fails.
3. **The mark and the release.** The removal marks the identifier instead of deleting it; a start, a
   re-read and a capture are refused by name; a second removal answers as §3 says; a rotation
   carries the state; `gateway store release-scope` and the `release-scope` kind (SPEC.md §3f, both
   verifiers, vectors, ADR-0056 §4). Safe: the mark and its only release land together, so no
   identifier is held without a way out; with every instance still stopped at a removal, no holder
   is recorded and a release can follow at once.

   As built: the start's record reads each identifier's state in the transaction that inserts it,
   and a marked one refuses the whole record, rolled back, by name; the record is made after the
   start's row of the lease is live, so its one read is step 9's second. A record that finds no
   row after its insert, a release having deleted a marked one between the two, inserts once more.
   An identifier never recorded is not marked, the refusal journal of one alone among them. A
   re-read reads its added identifiers' state before its entry, on the PostgreSQL kind, and refuses
   a marked one there, so the journal holds the refused entry alone; it then begins the added
   scopes' refusal journals, and the record after the entry reads the state again. The release
   refuses only a holder whose row of the lease is live, and with every instance stopped
   at a removal none is recorded: step 9's insert of the holders, and the teardown of §6, are part
   4's. `gateway store release-scope --config` of the filesystem kind is refused, saying no
   identifier is marked there (#852).
4. **Beside instances, last.** `pgHoldEveryInstance` and the `start-lease-held` refusal go (decided
   point 4); the order of §3 runs beside instances: the scope's key and row at step 2, the sessions,
   the late registry and lease, the holders, the reruns; the guide's removal section. Safe: every
   hold, read, answer and mark it relies on is merged; until it merges, a removal still needs every
   instance stopped. Two points part 3 leaves to it. The removal decides whether it marks
   (`marks := mark.recorded`, `go/store_remove_scope.go:676`) from the state it read before the
   holds and the counts; beside instances a start can record the identifier and write a session
   after that read, and the removal would delete the rows but neither its row of
   `gateway.scope_rows` nor the mark. Part 4 decides it after step 2's holds. And a re-read's two
   reads of the state, before its entry and in the record after it, can then see a mark land
   between them: the re-read is refused after its applied entry, a refused entry follows it, and
   the added scopes' refusal journal keys stay unused in `gateway.secrets`. Part 4 says whether that
   stands or the read moves under a hold.


### Consequences

- Good, because a scope is removed with the other scopes serving: no stop, no lease taken or lost,
  and no wait for other scopes' writes.
- Good, because the database refuses every write of a removed scope whatever an instance's memory
  holds, and refuses the removal itself where a row of the scope is left (step 10).
- Good, because no seal or hand-over record can name a session the removal took unrecorded, so
  every other scope verifies as before.
- Good, because the pending-key check, retired and abandoned keys included, is sound beside
  instances with no new read.
- Good, because a removed scope begins again only by a person's decision, with a signed trail, and
  the mark holds against the run-time login's own statements into the scoped tables.
- Good, because the run-time role's grants widen only by `SELECT, INSERT` on one new table of no
  scope and `SELECT` on another, and its `INSERT` on the identifiers narrows to two columns.
- Bad, because the schema moves to version 22: one `gateway store migrate` with the instances
  stopped, which validates eleven keys by reading each table's `scope` column.
- Bad, because an `/acquire` admitted into a session of the scope before the removal can fail after
  its source ran. It needs the removal to run while the scope is still served, which the guide's
  order excludes.
- Bad, because the scope's writes are refused for the removal's whole time, a statement that skips
  the try waits up to its lock bound holding a connection, and every seal waits for the removal's
  last moments.
- Bad, because a start whose configuration still names a removed scope is refused until the
  configuration changes or a release runs, and a release waits until every instance live at the
  removal has stopped, including those that never served the scope.
- Bad, because a new entry kind fails the store under every earlier verifier once a scope is
  released.
- Bad, because the two kinds differ: a removed scope begins anew at the next start on the
  filesystem kind, and not on this one, until §13's issue is built.
- Bad, because `store remove-scope` no longer refuses beside a live instance, and no flag keeps the
  refusal (decided point 4): an operator who relied on it as a guard no longer has it.
- Revisit when the store records which instances serve a scope, which would let the holders be only
  those.

### Options not taken

- **The key on `gateway.scope_identifiers` itself,** with a row for `'none'`. No new table. But
  every reader of that table as the scopes would read the `'none'` row as a scope, and its checks
  would need relaxing for it.
- **The key on a column each table computes** (`NULLIF(scope, 'none')`, stored). No row for
  `'none'`, and no change to a reader. But adding the column rewrites each table, payloads among
  them, with the instances stopped.
- **An incarnation number per scope,** carried by every scoped row, so that an old instance's
  writes fail after a release without waiting for it to stop. Every scoped table would need the
  column, which rewrites each.
- **An advisory lock per scope, shared by writes, as the hold.** The check a write made before its
  transaction is stale, as ADR-0072 option D found, and a statement that skips it is not held. §2
  takes one inside each transaction, beside the key, only to refuse at once.
- **Requests of the scope wait on its row while the removal runs** (the alternative to decided
  point 9). No new lock. Each waits up to its lock timeout holding a connection, so traffic for the
  scope during a long removal can use up an instance's pool and stall other scopes, and can mark
  the shared count unreachable for all.
- **A short lock timeout for every scoped write** (the other alternative to point 9). Writers of a
  scope being removed fail quickly, but so does ordinary brief contention on a busy scope, which
  succeeds today.
- **The mark committed first, in a short transaction, and the rows deleted in a second.** Writers of
  the scope would fail at once instead of waiting. It is not sound with the keys. The scope's row of
  `gateway.scope_rows` is what every key refers to, so it cannot be deleted while a row of the scope
  is left: the keys refuse that delete, step 10's backstop. Marking the identifier alone stops no
  write, since the eleven keys refer to the scope's row, not to the mark. Between the two
  transactions the scope's writes would pass again, so the second would need the same hold, and the
  pending-key check would have to be read again there, judging the removal twice. A crash between
  them would leave an identifier marked with its rows present: a release would free an identifier
  that still holds rows, and an export by it would read a scope half removed. The hold is bounded
  instead by §2's try, which refuses the gateway's writes of the scope at once and keeps them from
  holding connections, and by `--timeout`.
- **A trigger that refuses the record of a marked identifier.** The store admits no trigger beside
  its tables today, and §1's keys hold the same without one.
- **A release after every instance live at the removal has stopped, with no command** (this
  record's first draft). Decided point 3 asks for an explicit decision.
- **A flag, `--beside-instances`, with today's `start-lease-held` refusal kept as the default**
  (decided point 4). An operator's guard would stay, but there would be two behaviours to test and
  to document, and the guard holds nothing the keys do not: the removal is sound beside a live
  instance with or without it.
- **A code of its own, `scope_removed`, for a granted caller** (decided point 5). It would tell a
  store removal from a re-read's, at the cost of a new answer every client must read. ADR-0078's
  `scope_revoked` already says the caller's scope is gone, and the sentence tells the two apart.
- **A mark table that each start and re-read reads before it records an identifier** (option C;
  decided point 6). Cheaper, and no reader of the identifiers changes. But the check is then the
  gateway's, and a holder of the run-time login's password can record the identifier again and
  write into it.
- **A release allowed while an instance live at the removal still runs** (decided point 7). The
  operator need not stop the old instances first, but their old sessions, held in memory, then
  write into the re-created scope once a start records the identifier again (§14, threat 4).
- **The filesystem kind in this record** (decided point 8): a start on that kind reading the
  operator journal, and refusing a scope that a `remove-scope` entry names with no later
  `release-scope` entry. Nothing runs beside a removal on that kind, and the check would rest on a
  file the serving process can write. It is an issue of its own.

## Not established

- That each of the four writers of §5 passes the session's scope with its line. The build confirms
  it.
- What the multi-transaction lock on one scope's row costs under many concurrent sessions of that
  scope. The build measures it beside the fence's.
- That no write transaction takes a session row's lock before a key check on its scope's row.
  `createIndexed`, `claimSeries` and its take-up, `/act`'s admission and the action journal's writes
  were read; each takes them in §3's order or one alone. The build surveys every write and pins it.
- How the verifier reads a hand-over record or take-up line naming a session the store lacks and no
  record names. §5 keeps one from being written; the build states which finding one would be.

Established by the build of §17 item 1 (tests in `go/store_pg_scope_rows_pg_test.go`, PostgreSQL
16):

- A key's check waits on the scope's row held `FOR UPDATE` by another transaction (a
  `lock_timeout` ends it with `55P03`, not at once), and at READ COMMITTED fails with `23503`
  naming the key once that transaction deletes the row and commits; where it rolls back, the write
  goes in. At REPEATABLE READ the same check would fail `40001` instead; no writer of the gateway
  runs at that level against these tables.
- The scope row's `INSERT ... ON CONFLICT DO NOTHING` answers at once, inserting nothing, while
  another transaction only holds the row `FOR UPDATE`. Where that transaction has deleted the row
  and marked the identifier, the insert waits for it (`55P03` under a `lock_timeout`), and once it
  commits the insert is refused `23503` by `scope_rows_identifier_fkey`.
- A start records its scopes before it writes anything of them: the views are recorded
  (`scopeViews`) before the shared rates make their rows, and the refusal journals' keys are rows
  of no scope. A platform re-read made an added scope's rate row before it recorded the scope; the
  build moves the row after the record, or the key would refuse it and the shared count would fall
  back to counting alone.
- Migration 0022 on a store held in memory, 1.5 GB with two million sessions, two million blobs of
  200 bytes and a million dispatch claims of 1000 scopes: under a second in all, 63 ms of it the
  check for rows of a scope not recorded. The store held no citation. On disk the validation is one
  sequential read of each of the eleven tables' heaps, and the check reads
  `gateway.entry_citations`, which has no index on the scope, once more.
- A citation is held by no key to its scope before version 22: the run-time login, in a scope no
  identifier records, commits a citation from another scope's receipt. The eleventh key refuses it,
  and the migration's check names the table.

Established by the build of §17 items 2 to 4 (PostgreSQL 16; tests in
`go/store_pg_scope_writers_pg_test.go`, `go/store_remove_scope_order_pg_test.go`,
`go/store_remove_scope_beside_pg_test.go`, `go/store_release_scope_pg_test.go` and
`go/scope_teardown_test.go`):

- A try of the scope's shared key is refused while the removal's exclusive request for it waits,
  as a request queued behind a conflicting one is (test 21,
  `TestAPostgresATryOfAScopeWhoseRemovalWaitsIsRefused`).
- A start takes its row of the lease, in a transaction of its own, before it records its scopes. A
  start at step 9 waits for the lease's lock and, once the removal commits, its record is refused
  by name; a start whose lease was live before step 9 is a holder, and its record at step 10 waits
  for the deleted row and is refused by name
  (`TestPostgresRemoveScopeBesideStartsAndCapturesAtEachPoint`,
  `TestPostgresRemoveScopeLockOrderBesideWritersSealsAndStarts`).
- A receipt refused after its source ran across the removal's commit is answered *the scope
  identifier was removed from the store while the call ran*; the removal does not wait for the
  source, and no row of the scope is left
  (`TestPostgresRemoveScopeBesideAnAcquireWhoseSourceStillRuns`).

As built (§17 item 4):

- `pgHoldEveryInstance` and the `start-lease-held` refusal are gone from `store remove-scope`, with
  no flag; `migrate`, `rotate-key` and `journal-reset` keep them. The transaction's `lock_timeout`
  is its `--timeout` to step 7 and 2 seconds from there (below), so no wait of the removal outlasts
  its caller.
- §3's order is one transaction; a dropped connection after any of its ten steps leaves every table
  as it was, and a run after it completes (`TestPostgresRemoveScopeCutOffAtEachStepLeavesTheStoreAndRunsAgain`).
  Whether the call marks is decided after step 2's holds: an identifier recorded between the first
  reads and the key is held and marked, and one recorded live whose row is not there runs the
  removal again and, after three, removes nothing (`TestPostgresRemoveScopeDecidesItsMarkAfterItsHolds`).
  A change at step 8 (the registry's or the operator journal's), or a deadlock, runs it again (`TestPostgresRemoveScopeRunsAgainOnAChangeAndStopsAfterThree`,
  `TestPostgresRemoveScopeBesideASealAndAHandOver`). Documents and the shared rate's row go
  uncounted, as §3 says.
- The re-read's two reads of the state: the read moves under a hold. A re-read holds its added
  identifiers' keys shared, on a connection of its own, from before its read of their state to after
  the record, so a removal's exclusive request waits for the record; a key a removal holds refuses
  the re-read before its entry, and in practice the added scope's set-up, whose read of the scope's
  sessions tries the key, refuses it first (`TestAPostgresARereadHoldsItsAddedScopesFromItsReadToItsRecord`).
  No instance of an earlier release runs at schema version 22 (§1's rule, enforced by the start's
  check of the schema version), so none re-reads without the hold.
- §6's teardown runs once the scope's last session is dropped, and again at every later drop: the
  scope's limiter, its part of the shared count, its refusal journal (discarded, no tally, nothing
  written after) and its sources' tokens (`TestTheTeardownOfAScopeRemovedFromTheStoreLeavesNothingOfIt`).
  A new session's call of a scope being removed, or removed, is answered as every other call of it,
  not as a session that could not be read.
- The order differs from §3 at steps 7 to 9, so that no lock other scopes' writers need is held
  across a long wait. The records and the kept acknowledgment lines move before the shared locks
  (step 7), so the log's lock is not held while one row per record is written; the start lease's
  lock moves from step 9 to step 8, before the log's, so a removal waiting for it holds no lock a
  seal needs; and from step 7 the transaction's `lock_timeout` is 2 seconds (`removalSharedLockBound`),
  not `--timeout`: a wait past it ends the run, nothing removed, naming the lock. No writer takes
  the log's lock and then the lease's (a start takes the lease's alone; migrate, rotate-key,
  release-scope and the retention removal take either under the migration's lock, which the
  removal holds from step 1), so the new order adds no cycle. The operator journal's entry is
  signed at step 7, before either shared lock (`removalLine`), and inserted under them
  (`insertLine`, which reads the journal's end again and runs the removal again where it moved),
  as `gateway store retain` does: everything the entry binds -- the journal's end, ordinal and
  previous digest, and the registry's and removal file's lengths, read at step 1; the records; the
  body -- is fixed before step 8, and the registry's read under the log's lock adds nothing to it.
  A key-service signer's call (`keyServiceDeadline`, 5 s) is so made with neither lock held
  (`TestPostgresRemoveScopeSignsItsJournalEntryBeforeTheSharedLocks`). The 2 s bound is per wait,
  not a total: under the lease's lock the removal can wait for the log's, and under both for the
  operator journal's next row, so a start waits at most about 4 s of waits and a seal about 2, beside
  the statements' own time (the registry's read grows with it), and the run stops at `--timeout`.
  Measured with the in-process seed signer on a small store, the log's lock was held about 6 ms
  (`TestPostgresRemoveScopeBesideAHostileLeaseOrLogLockHolder`, which also holds each lock from a
  run-time login and finds the other scope's seal answered).
- §9 for the refusal journal: the removal deletes the scope's refusal key, records and cursor at
  step 6 whatever the journal holds, a key with no entry included. An instance's append to the
  journal, and its draw of the key, read under the journal's lock in their transaction whether the
  scope's identifier is recorded and its row of `gateway.scope_rows` gone; the removal takes the
  same lock at step 6 and deletes the row at step 10 in its one transaction, so each read comes
  before the removal's deletes (what it wrote is removed with them) or after its commit. An append
  that finds the scope removed writes nothing and tells the instance, which tears the scope down; a
  draw finds it removed and draws nothing, the journal then writing nothing
  (`TestPostgresRemoveScopeTakesASessionlessScopesRefusalKeyAndItsJournalStops`,
  `TestPostgresRemoveScopeBesideARacingDrawOfTheScopesRefusalKey`). A scope re-created after a
  release begins a new journal under a new key (`TestPostgresRemoveScopeThenReleaseBeginsTheScopesRefusalJournalAnew`).
- The holders are recorded at step 9 and `release-scope` names each one live
  (`TestPostgresRemoveScopeRecordsItsHoldersAndReleaseWaitsForThem`).
- Beside the removal, `seal-open` is refused while any scope's key is held, since it reads every
  scope's sessions, and an export of the scope is refused at once
  (`TestPostgresRemoveScopeBesideTheOtherOwnerCommands`). §10's "reads in one snapshot" holds for an
  export that read before the key.
- Departure: step 10's own window -- a start's record that read the state live before the mark --
  is closed by the record's mapping of `scope_rows_identifier_fkey` to the named refusal, not by a
  second read; mutant 5 is the loss of both.

## Amendment (2026-12-27): an index of the citations by scope

A release review found that step 10, the delete of the scope's row of `gateway.scope_rows`, read
every citation of every scope. Every key of the scope's rows checks that delete (§1), and the key
of `gateway.entry_citations` (`entry_citations_scope_row_fkey`) had no index to check it by: the
table's primary key starts with the series, and its other index is on the cited session
(migration 0013). The delete runs under the start lease's lock and the log's append lock (§3,
steps 7 and 9), which every scope's seals, hand-overs, take-ups and starts need, so §3's "seals of
every scope wait for the removal's last moments alone" did not hold of a store with many
citations: beside 2,000,000 citations of another scope the check took 178 ms, the ten other keys'
checks 3 ms or less each. The bound of 2 seconds (§3) bounds lock waits, not this read.

1. Schema version 25 (migration 0025) makes `entry_citations_scope_idx` on
   `gateway.entry_citations (scope)`. With it the same check took 0.5 ms, and the removal's count
   and delete of the scope's citations read that scope's citations alone. No row changes, no grant
   goes with it, and no engine version is added; a gateway whose migrations end at 24 refuses the
   database at 25.
2. Every table keyed to `gateway.scope_rows` now has an index whose first column is `scope`, and
   `go/store_pg_citations_scope_index_pg_test.go` holds that from the live catalog of a migrated
   database, so a table keyed later without one fails it.
3. Migration 0022's check of the rows of scopes not recorded still reads `gateway.entry_citations`
   in one pass: it runs before migration 0025, in the same transaction, where the index is not yet
   there.

## More information

- #767 (this record); #764 (retention left running); #839 (ADR-0097); #841 (ADR-0098).
- ADR-0034 (amends its driver that the gateway is stopped, on this kind); ADR-0054 ("Removal": a
  scope re-created under the identifier, now after a release); ADR-0056 §4 (the new kind);
  ADR-0059; ADR-0064 §6 (amends "Removing a scope's records stays `gateway remove-scope` with the
  gateway stopped"); ADR-0072; ADR-0078 §3 (amends "is never seen"); ADR-0084; ADR-0085; ADR-0086
  (slice 5); ADR-0088; ADR-0091 (the rule of the binary and the schema); ADR-0093; ADR-0094;
  ADR-0096 §1 (amends: `release-scope` is the scope's own); ADR-0097 §2, §7 and §9 (amends §7's
  "re-created under the same identifier": after a release); ADR-0098 §5 (amends: a fifth case).
- SPEC.md §3f (the `release-scope` row and its note on earlier verifiers), §4 step 4.
- `docs/postgresql-store.md`: "Schema version 22" (new), "Removing one scope identifier's rows",
  "What the run-time login may do", "Rotating the store", to change with the build; `SECURITY.md`,
  on what the run-time login can write.
- Code: `go/store_remove_scope.go`, `go/store_remove_scope_actions.go`, `go/action_abandon.go`,
  `go/store_pg_scopes.go`, `go/store_pg.go`, `go/store.go`, `go/serve.go`, `go/handover_write.go`,
  `go/takeup.go`, `go/limits_shared.go`, `go/store_pg_lease.go`, `go/store_retain.go`,
  `go/store_rotate_actions_pg.go`, `go/platform_reread.go`, `go/operator_journal.go`,
  `go/store_pg_migrate.go`, `go/store_pg_definitions.go`, `go/descriptor_provenance.go`,
  `go/store_pg/migrations`, `verify-ts`.
