---
status: proposed
date: 2026-12-21
deciders: maintainer
---

# The action journal on the PostgreSQL kind is insert-only tables behind a contract, and one dispatch per key holds across instances

> **Summary.**
>
> - **Decided by the maintainer (gateway #755, 2026-12-21), recorded here and not reopened:** the
>   action journal on the PostgreSQL kind is new insert-only tables, the scoped ones under forced
>   row security and the existing scope policy, SELECT and INSERT alone for the run-time role. A
>   key's dispatch marker names the instance that holds it: while that instance's row of the start
>   lease is live another instance answers `409` with a new retry-later refusal and sends nothing;
>   once it has ended, the request takes the uncertain-dispatch path and its read-back. A dead
>   instance's action is recovered only by the next request under its key. A single-use record's
>   mark, take and dispatch marker are one transaction, and one take per record and tool holds by a
>   unique key. Decision and approval records stay operator-filled directories on each instance's
>   disk. Engine version `69`, with `write: true` the per-platform opt-in. A write platform needs a
>   database that loses no acknowledged commit at a failover. An export leaves the journal out; a
>   rotation carries the takes and the first-scope index, and is refused while a key is unsettled
>   (decision 8, amended); compaction is deferred; no foreign key ties an action row to its
>   receipt. A session with an action in flight
>   is not handed over. Migration 0016 is one-way.
> - **Chosen here:** the journal's operations as one contract in Go, `actionSpace`, with each
>   operation's atomicity stated and the filesystem kind behind it unchanged (option 11); the
>   tables' outline; six slices, of which this record is the first. All six are built: from
>   engine version `69` a write platform loads and `/act` is served on this kind ("Slices",
>   "Slice 6, as built").
> - **The first-scope index** (and a delegated subject's record) is kept per scope, as the
>   filesystem kind keeps it per journal ("The first-scope index").

## Context and problem statement

On the PostgreSQL kind a platform's `write: true` is refused when the configuration loads
(`go/storage_kind.go:277-281`), and `/act` answers 501 before its body is read
(`go/serve.go:3828-3834`): an action keeps its journal and its evidence on disk. A deployment of
several instances on one database therefore has no governed actions (gateway #755). This record
settles how `/act`, its dry run, the recovery of an uncertain dispatch and the action receipts are
served there with the guarantees the filesystem kind gives: one dispatch per action key, a retry
answered from the first result, an uncertain dispatch never sent again and read back instead, and
one take of a single-use record per tool (ADR-0085).

What the filesystem kind keeps (`go/action_journal.go`, `go/act_scope.go`,
`go/action_key_index.go`, `go/record_use.go`; `docs/design/action-reconciliation.md`):

| What | Where | How it is made |
|---|---|---|
| the journal of no scope; each scope identifier's journal (ADR-0054) | `actions/`; `actions/scopes/<hash>/` | made where it is not there, its ancestry synced |
| a key's reservation: its intent and, under a delegation, the scope it was reserved in | `<journal>/<namespace>/{scope.json,intent.json}` | staged, synced, then renamed onto the name: whole, and created once |
| attempt n's dispatch marker, or a close in its place | `<entry>/dispatch-<n>.json` | created exclusively (`O_EXCL`), or staged and linked under a delegation; the one dispatch claim |
| attempt n's not-dispatched answer | `<entry>/not-dispatched-<n>.json` | created exclusively |
| the answer, which cites the action receipt | `<entry>/action.json` | staged and linked, after the receipt's directories are synced (`syncActionEvidence`) |
| a key's first scope (SPEC.md §1.2b) | `<journal>/index/<sha256>.json` | staged and linked, created once |
| a delegated subject's first scope | `<journal>/<subject namespace>/scope.json` | as a reservation |
| a single-use record's mark; its take | `<entry>/record-use.json`; `actions/used/<id>`, one directory for the store | each staged and linked, mark first |

A key is held to one request at a time in a process by an in-process lock (`actionLocks`,
`go/act.go:381`); across processes and restarts the exclusive creations hold it alone.

## Decision drivers

- The maintainer's decisions on #755, recorded below and not reopened.
- The filesystem kind's guarantees, held across instances that share nothing but the database: at
  most one dispatch per key, and a marker without its answer never dispatched again.
- The database is outside the trust boundary for receipts already (SPEC.md §2). The run-time login
  changes and removes no action row, as it changes and removes no receipt.
- Nothing changes on the filesystem kind, byte for byte: its files, their order and fsyncs, its
  refusal sentences and its receipts.
- Each slice reviewable alone, with the slices that touch claims, grants or the dispatch named as
  security-boundary changes.

## Considered options

1. **Where the journal is kept on the PostgreSQL kind.**
   - (a) **chosen (decided)**: new tables, insert-only. The scoped ones carry a scope, with row
     security enabled and forced under the existing policy (`scope_of_the_transaction`, as
     `gateway.entry_citations`, migration 0013), so a transaction reads and writes the rows of the
     scope it sets alone. The run-time role is granted SELECT and INSERT on each and nothing else.
   - (b) the document space (`gateway.documents`): rejected; a document is replaced and removed by
     the run-time role under compare-and-set, and a dispatch claim must be a row no role of the
     gateway can replace.
   - (c) a directory on each instance's disk: rejected; a retry routed to another instance would
     find no reservation and dispatch again.

2. **The same action key at two instances at once.**
   - (a) **chosen (decided)**: the dispatch marker names the instance that holds it (its start
     lease row's holder, `instance-` and 32 hexadecimal digits, ADR-0066). While that row is live,
     judged as a session's holder is judged (`go/store_pg_instances.go`), another instance answers
     `409` with a new retry-later refusal and sends nothing. Once the row has ended, the request
     takes the existing uncertain-dispatch path: an uncertain receipt and the binding's read-back
     (`go/act.go:650-825`, `go/action_execution.go:298`), as a second request finds a marker on the
     filesystem kind. On the filesystem kind nothing changes: the in-process lock stays.
     The `409` is bounded twice. A row another holder has since taken over counts as ended, not
     live. And a marker older than the binding's dispatch bound, with a margin, is no longer
     answered `409` whatever its holder's row says: a holder that goes on renewing its lease
     after its answer's write failed would otherwise hold the key from its read-back for as long
     as it runs. Past that age the request takes the uncertain path. Slice 4 writes the bound and
     the clock it is read on.
   - (b) a database lock held through the dispatch (`FOR UPDATE`, an advisory lock): rejected; it
     holds a connection and a transaction open while the write program runs, and a lock a crash
     released says nothing of whether the write was sent.
   - (c) the uncertain path at once: rejected; a live holder may be sending now, and a read-back
     made before its write lands answers the caller with a state the write then changes.
   - The new refusal, proposed here for slice 4: `409`, code `action_held_elsewhere` in ADR-0074's
     table, `refusedAt: "action-key"`, `Retry-After` the start lease's renewal interval, naming no
     instance, with one fixed sentence: "this action key is being acted on by another instance of
     this gateway; nothing was sent under this request, and the same request may be sent again
     later". Nothing is admitted, counted, minted or sent before it.

3. **Recovery of a dead instance's action.**
   - (a) **chosen (decided)**: only by the next request under the key, on any instance, as on the
     filesystem kind. No instance recovers another's action of its own motion, and no command does.
   - (b) an instance that reads back every marker of an ended row: rejected; a read-back is
     receipted in the session of the request it answers, and there is none.
   - (c) an operator command: rejected; it would decide what a caller's retry decides today.

4. **Single use of a signed record (ADR-0085) across instances.**
   - (a) **chosen (decided)**: the key's mark, the take and the dispatch marker are written in one
     transaction. The take's key is its id (`recordUseID`), unique across all instances, so one
     take per record and tool holds. The crash windows of ADR-0085's table (after the mark, after
     the take) do not exist on this kind: a crash leaves all three or none.
   - (b) three transactions in the filesystem kind's order: rejected; it adds crash windows the
     filesystem kind has only because it has no transaction.

5. **Decision records and approval records.**
   - (a) **chosen (decided)**: they stay operator-filled directories on each instance's disk in
     this change. Every instance must hold the same content; an instance that lacks a record
     refuses the action as it does today (`decision`, `approvals`), and nothing is sent.
   - (b) records in the store: approval records there are gateway #756, a later design.

6. **The opt-in.** (a) **chosen (decided)**: engine version `69`; below it a write platform on this
   kind stays refused at the load and `/act` answers 501 as today. From it, `write: true` remains
   the opt-in, per platform.

7. **What a write platform asks of the database.** (a) **chosen (decided)**: a database that loses
   no acknowledged commit at a failover, stated in `docs/postgresql-store.md` as ADR-0084, decision
   1, states it for `storage.handOver`: every transaction commits with `synchronous_commit` `on`,
   the operator names a synchronous standby and fails over only to one, or uses a service whose
   failover loses none. A lost dispatch marker lets the next request dispatch again, and a lost take
   lets another key act on the record. The database's going back is found after the fact
   (`kindWentBackRefusal`, #740), and from then no action is admitted; a request served between the
   failover and that finding is not held by it.

8. **Export, rotation, compaction and the receipts.**
   - An export leaves the action journal out, as the filesystem kind's export does (decided; the
     correction on #755).
   - `gateway store rotate` carries into the new database the takes and the first-scope index, and
     is refused while a key is unsettled (decided; amended from carrying the unsettled entries).
     A key is unsettled while it is dispatched without an answer, or answered uncertain with no
     read-back in the store that resolves it. Its entry is not carried, because a carried entry
     could not be read back: in a database that holds none of the receipts a retry cites, the
     retry is refused at its citations before its key is read. A settled key is not carried
     either: its retry after the rotation is refused at its citations and sends nothing, and a
     request under the same key citing the new database's receipts is a first reservation there
     and may dispatch, as on the filesystem kind. The filesystem kind's rotation carries the
     takes alone (ADR-0085, decision 10), and this record does not change it.
   - Journal compaction on this kind is deferred (decided). The tables grow by one entry per key,
     one row per attempt and per named record, and one per take; `docs/postgresql-store.md` states
     the growth.
   - No foreign key ties an action row to the receipt its answer cites (decided): `gateway store
     retain` removes an acknowledged session's rows beside live instances (ADR-0072), and the
     journal is read by neither retain nor `/verify`, as on the filesystem kind.

9. **The hand-over and the sealer.** (a) **chosen (decided)**: a session with an action in flight is
   not handed over; ADR-0084's rule that a record is written only for a session with nothing in
   flight (`go/handover_write.go:109`) stays. The sealer (`gateway seal-open`, a start's seals)
   reads no action row, so a journal that does not read never stops a seal.

10. **The schema step.** (a) **chosen (decided)**: migration 0016, one-way and with no rolling
    upgrade, stated as migration 0015's note states it (`docs/postgresql-store.md`, "Schema
    version 15"): a gateway whose migrations end at 15 refuses a database at 16, by its start and by
    its `gateway store migrate`; stop every instance and back the database up first.

11. **How the code reaches the journal.**
    - (a) **chosen**: one contract in Go, `actionSpace` (`go/action_space.go`), named as the store
      contract's spaces are (`go/store_contract.go`). Its methods are the journal's operations, each
      with its atomicity in its doc comment, not file names. `act.go`, `record_use.go`, the dry
      run and `gateway remove-scope` reach the journal through it, and `act_scope.go`'s journal
      code is the filesystem kind behind it. The filesystem kind's code stays behind it unchanged (slice 2), and the
      PostgreSQL kind implements it beside the filesystem kind (slice 3), both held by one
      conformance suite with a table of implementations.
    - (b) a second `/act` for the PostgreSQL kind: rejected; the ladder, its refusals and its order
      would be kept twice.

## Decision outcome

Chosen: options 1(a) to 10(a) as decided, and 11(a), because they keep one dispatch claim per key
and attempt, and one take per record and tool, in rows a unique key arbitrates across instances,
and refuse a second instance before anything is sent while the first may still be sending.

### The contract

| Method | Promise | Filesystem kind |
|---|---|---|
| `actionSpace.journal(scope)` | the journal of a scope identifier, or of none, made where it is not there, durable before it is used | `openScopedActionJournal` |
| `has(namespace)` | whether an entry is there, making none | `Lstat` of the entry |
| `reserveEntry` | create-once reservation: the intent and delegated scope appear whole or not at all; one there already is held to the request's identity | `reserveScoped`: staged, renamed |
| `openEntry` | the reservation there, held to the request's identity, making none | `openReservation` |
| `reserveClosed` | create-once reservation whose first attempt is closed, in one step | `publishEntry` with the close |
| `keyIndexed`, `holdKeyIndex` | a key's first scope, read; or created once, durable, another's refused | `index/` records, staged and linked |
| `holdSubjectKey` | a delegated subject's first scope, created once | an entry of `scope.json` |
| `entry.settle` | what the entry holds is durable, whoever wrote it | sync of the entry's directory |
| `entry.attempt`, `entry.closed`, `entry.dispatchDelegation` | the attempt state, read | the markers and answers |
| `entry.closeDispatch(n)` | create-once close at attempt n's claim | the marker's name, linked |
| `entry.claimDispatchTaking(n, …, use)` | the record's mark and take where `use` names one, then the create-once dispatch marker; a take refused writes no marker and is `recordTakeRefused` | `take` then the marker, in today's order and syncs |
| `entry.releaseDispatch(n)` | create-once not-dispatched answer | `O_EXCL` |
| `entry.answer`, `entry.recordAnswer` | the answer read; written whole and once, after the receipt it cites is durable | `action.json`, after `syncActionEvidence` |
| `entry.ownsTake`, `actionSpace.recordTaken` | whether a take is the entry's own, by its mark; a record's take, read | `record-use.json`; `actions/used/<id>` |
| `actionSpace.pendingKeys(scope)` | each pending key of a scope, an entry that does not read counted pending | `pendingScopedKeys` |
| `actionSpace.removeScope(scope)` | the scope's journal removed whole once none is pending; takes stay | `removeScopedActionJournal` |

The session claims (`receipts/<session>` made by `Mkdir`, its removal and its lookup,
`go/act.go:1040-1148`), the citations' lookup (`go/act.go:1246-1319`) and the offline commands'
walks of the journal (`gateway journal compact`, the rotation's carry) are not in slice 2; each is
named in "Slices".

### The tables (slice 3)

| Table | Holds | Key | Scope |
|---|---|---|---|
| `gateway.action_entries` | an entry: a key's reservation (intent, and the delegated scope it was reserved in), or a delegated subject's first scope | `(scope, name)` | scoped |
| `gateway.action_records` | an entry's named records: the answer, the record-use mark, each not-dispatched answer | `(scope, entry, name)` | scoped |
| `gateway.action_attempts` | attempt n's dispatch marker or close, naming the instance that holds it, and under a delegation the admission and the credential's digest | `(namespace, attempt)`, the one dispatch claim | scoped |
| `gateway.action_key_index` | a key's first scope | `(scope, key)` | scoped |
| `gateway.record_takes` | a single-use record's take, naming its entry and the mark's nonce | `(id)` | none: a take is the store's (ADR-0085, decision 8) |

Every table is insert-only for the run-time role: SELECT and INSERT, no UPDATE, DELETE or TRUNCATE.
A reservation's namespace hashes its scope identifier where it has one (`actionNamespaceIn`), so
two journals never hold one reservation's namespace and `(namespace, attempt)` is one claim across
the store. The migration login, acting as the owner, removes a scope's rows with the scope
(`gateway store remove-scope`, slice 5).

### The first-scope index

The design brought to this record gave the first-scope index no scope column, on the premise that
the filesystem kind shares it across scopes. The filesystem kind does not share it: each scope identifier's journal keeps its
own `index/` (`go/act_scope.go:351-356`, `go/action_key_index.go:138-150`), and a delegated
subject's record is an entry of that journal (`go/action_journal.go:314-344`). Only the takes
are shared (`actions/used/`). The options:

- (A) **chosen**: index rows carry the scope, under the scope policy, as the reservations do.
  A key's first scope is per journal, as on the filesystem kind, and goes with its scope.
- (B) no scope column, the journal's name (`scopedActionJournalName`, or none) in the key. The same
  behaviour as (A); the rows (a key, an issuer and subject) are readable across scopes, which the
  filesystem kind's files are to its one process too.
- (C) no scope column and one index for the store, keyed by the key's hash alone: a key that took a
  first scope in one scope identifier is then refused (`action-key-scope-conflict`) in every other,
  where the filesystem kind admits it. A change of behaviour: rejected.

(A) is chosen on the rule the other decisions follow: the PostgreSQL kind does what the filesystem
kind does. The contract's index methods are a journal's, and slice 3 writes the table's key so.

### Slices

| # | Slice | Security boundary |
|---|---|---|
| 1 | This record | — |
| 2 | The contract, `actionSpace`, with the filesystem kind behind it and no behaviour changed; a conformance suite with a table of implementations | no |
| 3 | Migration 0016, the tables and grants; the PostgreSQL implementation of the contract, in the conformance suite; SECURITY.md and `docs/postgresql-store.md` on the action rows; the refusal stays | yes: grants, row security, claims |
| 4 | The `/act` path on the kind: the marker's instance and `action_held_elsewhere`, the one transaction of option 4, the dry run, the session claims and the citations' lookup through the store contract; crash and race tests across two instances | yes: claims, dispatch |
| 5 | `gateway store remove-scope`, `gateway store rotate` and retention over the action rows; the growth documented | yes: scope removal |
| 6 | Engine version `69` lifts the load's refusal and `/act`'s 501 for a write platform; `docs/postgresql-store.md` with the database's duty of option 7 | yes |

Slice 3, as built: migration 0016 makes the five tables of "The tables" with their grants, row
security and bounds (`go/store_pg/migrations/0016_action_journal.sql`), and `go/action_space_pg.go`
implements the contract on them, each create-once operation an insert whose unique violation is told
by the constraint the server names. The conformance suite runs it beside the filesystem kind on the
PostgreSQL CI jobs. The kind's start still answers the refusing space, the load still refuses a
write platform and `/act` still answers `501`: only tests construct the new space. Its
`removeScope` is refused, the rows being the migration login's to remove (slice 5). A dispatch
claim's row records the instance's row of the start lease and a time of the instance's own clock,
for slice 4.

Slice 4, as built, behind a switch only tests set (`actOnPostgreSQLForTests`, `go/act_pg.go`),
which slice 6 replaced with engine version `69`. With it off, as every build ran, the load still
refused a write platform on this kind and `/act` still answered `501`. With it on:

- **Every step of `/act` that touched the disk reads the kind.** The session's claim is its series:
  admission inserts it for this instance, or finds it this instance's own (turn 0 held by this
  instance's row of the start lease, holding no receipt this process does not hold), where the
  filesystem kind makes the directory. A series of the request's scope holding no receipt is
  judged as an acquisition's claim judges it (`claimSeries`, ADR-0084): another live instance's
  is answered `409` `session_held_elsewhere` naming that instance in `Gateway-Instance` (`503`
  `session_handing_over` where it hands its sessions over), in the form `/acquire` answers it,
  before the source runs and, on every path but one, before the key is read. The one: a request
  under a label whose minted-id record another request recorded first is admitted into the
  session the label names, which is judged there again (`go/act.go`, after `recordMinted`), after
  its key was opened and its delegation counted; the answer is the same `409`, and nothing is
  sent or minted. One whose holder's row has ended is taken
  up at admission by that rule (the old holder's row held, the series read again, this instance
  at the next turn, whose key a second taker meets and is answered `409`), and is this run's own
  once taken, since nothing in it was minted by another. ADR-0084's "an `/act` never takes a
  session up" is of a session holding receipts. Any other series of the name -- one holding a
  receipt this process does not hold, or of another scope -- is refused in the filesystem kind's
  sentence. Each request refused after its admission leaves one empty series row, held by the
  instance that admitted it, where the filesystem kind removes the directory: the same request
  is acted on at that instance, or at any once its row has ended. No instance removes a series;
  the scope's removal takes these rows (slice 5), and the sealer and retention pass them over.
  Seals come through the kind's
  registry. Citations, and the receipt a key's answer carries, are read through the store contract
  in the cited session's scope, under the removal records of no scope, each step in the filesystem
  kind's sentence.
- **The bound.** A marker is answered `409` while its `written`, the holder's clock at the claim,
  is less than the bound before this instance's clock: the kind's operation bound (the claim's
  transaction commits within it or is not made), plus the write's timeout (the default where it
  states none; its context is made after the commit), plus the wait for its process, plus a margin
  of five minutes. The margin takes the time between the clock reading and the commit beyond the
  operation bound, and the difference between the two instances' clocks. A reader's clock behind the
  holder's only lengthens the `409`; one ahead shortens it by its lead, which the margin covers up to
  five minutes. Instances whose clocks differ by more are outside this guarantee, as they are for
  the start lease. The bound is read from the reader's configuration: instances serving one database
  are configured alike (decision 5). Liveness is read by the statement every other look at the
  instances' rows makes: no further statement reads the database's clock.
- **Where the `409` is answered.** At the key's first read, before anything is admitted, counted,
  minted or sent; and where a request that read no marker loses the claim to another instance's.
  There admission and the delegation's count have happened, and the session the request was
  admitted into is given up, holding no receipt; nothing is sent and no receipt is minted. What
  stays is the session's empty series row and, where the request's session was a label it
  minted, the label's record naming that session: the same request under the label resolves to
  it at every instance. A marker this instance
  holds is read back as before.
- **The claim.** The mark is inserted where the entry holds none and held to the one there from
  attempt 2 on. A refused take rolls the whole claim back, the mark with it, where the filesystem
  kind keeps a mark it made: neither is read except beside a take naming its nonce, so the next
  request is refused the same on both kinds. The take's conflict and the marker's are told by the
  constraint the server names. A claim whose commit goes unanswered is refused as
  `action-journal-unavailable`, and never answered as not dispatched: where it was recorded, the
  same request sent again is read back as uncertain at this instance; at another, in a session
  of its own it is answered `409` `action_held_elsewhere` until the bound passes or this
  instance's row ends, then read back; in the same session it is answered `409`
  `session_held_elsewhere` while this instance's row is live, then read back there, the session
  taken up.
- **Columns.** An integer or boolean column of the journal that does not read is a refusal, never
  zero or false.
- **Went back.** The went-back refusal is read again just before the claim: a finding between
  admission and claim claims nothing.

Slice 5, as built: what each store command does with the action rows.

- **`gateway store remove-scope`** counts the scope's rows of the four scoped action tables with
  its other rows, in one statement, and reads the scope's journal in the removal's transaction
  after the count, by the read the instance's `pendingKeys` makes (`pgReadJournal`). It is
  refused, naming each key, while one is pending (ADR-0054, "Removal"): dispatched without an
  answer, or answered uncertain with no read-back of the scope resolving it, as the filesystem
  kind's `gateway remove-scope` refuses it, and nothing is removed. An uncertain answer's action
  receipt and each receipt of the scope carrying a reconciliation are judged by the verifier's
  ladder in that transaction, under the registry walk's keys, the removal records, and the
  payloads, captures and key admissions the transaction reads, each under the authority it names
  (`reconciliationMatches` holds the read-back's to the action's). Otherwise the rows go after
  the scope's sessions, each `DELETE` held to its count, in the one transaction; the takes,
  which carry no scope, stay. No signed record names the journal, as on the filesystem kind, whose
  command notes its removal alone. A scope holding a journal and no session loses the journal
  and its row of `gateway.scope_identifiers`. The empty series a refused request leaves, and its
  label's record, go with the scope's sessions and labels; the scope-removal record counts the
  series as an open session (`go/store_remove_scope.go`, `go/store_remove_scope_actions.go`).
- **`gateway store retain`** reads and removes no action row (decision 8), so a key's journal
  entry stays as long as its scope does, and a key answered before a session of its scope was
  retained is answered after it as before. Retention takes a sealed session alone, and an empty
  series is never sealed: `gateway seal-open --all` passes it over and `--session` refuses it as
  holding no receipt. A key whose answer cites a receipt of a session retained is refused on its
  retry, nothing sent (`action-journal-invalid`, the evidence not verifying), as on the
  filesystem kind.
- **`gateway store rotate-key`** appends to the registry and re-signs no row. No action row
  carries a signature of its own (#759 would add one), and the receipts the answers cite verify
  under the key history: after a rotation a key answered before it is answered as before, and a
  key an ended instance dispatched is read back, its receipts under the key rotated to.
- **`gateway store rotate`** carries every take and every scope's first scopes: its rows of
  `gateway.action_key_index`, and each delegated subject's first scope in `gateway.action_entries`
  (`go/store_rotate_actions_pg.go`). They are read from the old database under the start lease and
  the migration's lock, each scope in its own view, and written in the migration's transaction that
  makes the new registry, each under its own scope, with the identifier of each scope that holds
  one recorded first in `gateway.scope_identifiers`, so they commit with the continuation or not at
  all. Every action row the new database then holds is held to them byte for byte: a row of other
  bytes, one more or one missing refuses the rotation. The rerun of a rotation cut off before its
  mark writes a row missing and holds the rest. The old database is read alone. A record taken
  there is refused as taken in the new database, and a key's first scope and a delegated subject's
  refuse another there as they did. The command says on stderr how many it carried. A key's entry,
  its attempts and its named records are not carried (decision 8, amended). Before anything is
  sealed or written, and before the new database is migrated, every journal of the old database,
  of no scope and of each scope identifier recorded, is read under the lease and the migration's
  lock by the predicate `gateway store remove-scope` holds a scope to (`pgScopeActionsPending`),
  and the rotation is refused, naming each unsettled key and its scope: nothing is sealed or
  written in the old database, and the new one is not migrated. The lease is taken in the
  one-instance mode, so no instance serves until it is released after the mark, and no key
  becomes unsettled after the check. The rerun of a rotation cut off before its mark makes the
  same check, since an instance may have served the unmarked old database in between.
- **The take-up of an empty series** by a kind that holds no row of the start lease is refused
  before the ended holder's writes are settled or a row is written (`errPgTakeUpUnheld`,
  `go/store_pg_instances.go`); before, the row was sent with an empty holder and the table's check
  refused it.
- **The session step** reads the seals from the database's registry (`engineSeals`, `go/serve.go`),
  not a registry file: an action into a session sealed there is refused as sealed.

Slice 6, as built: engine version `69` (`actOnPostgreSQLVersion`, `go/engine.go`) replaces the
switch, which is removed. From it the load admits `write: true` on this kind (`storageRefusals`,
`go/storage_kind.go`) and the start serves `/act` there (`engineServeOptions`; the service's
`actionKind`, `go/act_pg.go`). A file of version 68 or earlier is refused at the load and its
`/act` answered `501`, each byte for byte as before (tests hold both to the earlier bytes), and a
kind that keeps no action journal answers `501` at 69 too. No package-level hook of the action
path or of the store commands is set outside tests (a static test). Tested at 69 with a write
platform and no switch: one dispatch and its receipt, a retry answered from the first result, a
dry run that writes no action row, two instances sending one key once, and a killed instance's key
read back by another. Pinned besides: an action cites at least one receipt, and each citation
resolves before the key is read, on the keyed, dry-run, minted-label and delegated-actor paths,
leaving no action row, series or label; and each write of a scope's action rows is refused until
the instance has recorded the scope identifier (`heldToRecord`). The rerun of a rotation now reads
the scopes the four scoped action tables hold across every scope, the forcing of row security on
the owner lifted for that read and restored in the same transaction, so a row of a scope the new
database records no identifier of refuses it. `docs/postgresql-store.md` ("Actions on this kind")
states decision 7's duty, the upgrade from version 68 with several instances, and the limits.
Pinned since, for slice 4's claim and receipts: from the second attempt a claim taking a record
holds the key's mark to the one the first claim made with its take, on both kinds (the
conformance suite); an action receipt is the one after its session's last receipt, chained from
it, and a read-back's follows the uncertain action receipt it cites, in one chain.

Not built here: a start beside live instances compared neither the engine version nor the
platforms (`admitBeside`, `go/store_pg_lease.go`; the start lease had no column for either), so an
instance at 68 served beside one at 69 and answered `/act` `501`, and the guide gave the upgrade's
order instead. The engine version is compared from schema version 17
([ADR-0091](0091-postgresql-instances-of-one-database-run-one-engine-version.md)): an instance at
68 is refused beside a live one at 69, and the other way round. The platforms are still not
compared. The store commands of v0.54.0 and v0.55.0 read no action row, and they refuse a database
at schema version 17, so a database acted on at 69 is rotated, and its scopes removed, with this
release or later.

What remains: signing of the action rows (#759) and approval records in the store (#756). The
start's comparison of the platforms, left above, was not taken (ADR-0091, option C): two instances
at one version with different write platforms answer `/act` differently, and the platforms stay
the operator's to keep alike, as the sources are. Decision 8's carry of the
unsettled entries is replaced by the refusal above: after a rotation no request reaches a key's
entry under the content it was reserved for, since `/act` resolves every citation in the store it
serves before it reads the key, an action cites at least one receipt, and the new database holds
none of the old one's. A carried unsettled entry would so never be read back, and would hold its
scope's `gateway store remove-scope` refused with no read-back that could resolve it. The
operator retries each key named on the old database, where it is read back, and then rotates.

SECURITY.md is not changed by this record or by slice 2: what it would say of the action rows is
true only once migration 0016 makes them. Slice 3 states what the run-time login can do to them,
and slice 6 replaced the sentence that a write platform is refused on this kind with the
database's duty and the rerun's hold on every scope (SECURITY.md, "Durable action identity").

### Consequences

- Good, because `/act` on the PostgreSQL kind keeps the filesystem kind's ladder, refusals and
  receipts, behind one contract both kinds pass.
- Good, because a second instance never dispatches a key a live instance may be sending, and a
  dead instance's key is read back, never sent again.
- Good, because a single-use record's mark, take and marker commit together.
- Bad, because a request that ended at its holder without an answer (its answer's write failed) is
  answered `409` at every other instance until its marker passes the dispatch bound or that
  holder's lease ends, and until then is read back only at the holder itself.
- Bad, because a holder paused past its lease may still send after another instance has read the
  key back: the read-back may then precede the write. Nothing is sent twice.
- Bad, because a failover that loses acknowledged commits can let a key dispatch twice or a record
  be taken twice; the database's duty (option 7) is what answers it.
- Bad, because decision and approval records must be the same on every instance, and nothing checks
  that they are.
- Bad, because the journal grows on this kind until compaction is designed.
- Revisit when approval records move into the store (#756), when compaction is designed for this
  kind, or when the filesystem kind takes several instances.

## More information

- Gateway #755 and its comment of 2026-12-21; #756; ADR-0035 (option C), ADR-0054, ADR-0066,
  ADR-0072, ADR-0074, ADR-0084 (decisions 1 and 9), ADR-0085.
- SPEC.md §1.2b, §1.2c, §11.5, §11.7, §11.8; `docs/design/action-reconciliation.md`;
  `docs/postgresql-store.md`, "Not available with this kind yet" and "Schema version 15".
- `go/action_journal.go`, `go/act.go`, `go/act_scope.go`, `go/action_key_index.go`,
  `go/record_use.go`, `go/record_use_carry.go`, `go/act_dry_run.go`, `go/storage_kind.go`,
  `go/serve.go`.
