---
status: proposed
date: 2026-12-25
deciders: maintainer
---

# `gateway store retain` reads only what it removes, where the store records its references complete

> **Summary.** Schema version 18 adds a marker that says a store's references are recorded
> complete: every session a receipt cites is a `gateway.entry_citations` row, and every payload a
> receipt keeps is its `gateway.entries.payload`. Where the marker is set, `gateway store retain`
> reads the citations of the sessions it removes by their index and the receipts of those
> sessions alone, and runs neither byte scan. Where it is not set, retain reads as today, and says
> so on stderr and in a new member of its summary line. The migration sets the marker only in a
> database that holds no receipt. A new command, `gateway store record-references`, records what
> the receipts already there name, in pages, resumably, beside serving instances, and sets it.
> One reference written since schema 13 has no row: a read-back's `reconciliation.action`. From
> schema 18 its write records it. Retain also clears the empty series rows a refused first call
> leaves, once they are older than the retention window, signing nothing and counting them apart.
> Amends ADR-0072 §3.

## Context and problem statement

`gateway store retain` on the PostgreSQL kind reads every receipt of every scope, in both of its
phases, twice:

- To find a receipt left in the store that names a session it would remove, it reads the bytes
  of every receipt of every row scope and looks for `"sessionId":` followed by each session's id
  (`go/store_retain.go:1086–1112`, `sessionSpelled` at line 417). It also reads the citations a
  write recorded (line 1114).
- To find which payloads no receipt left still names, it reads every receipt of each scope again
  and looks for each payload's hexadecimal digest in its bytes (`retainUnspelled`, line 237;
  `pgRetainSpelledPayloads`, line 224).

So a run that removes ten sessions costs a read of the whole store, and grows with it (#829).
Schema version 13 (ADR-0072 §1) records the references a write makes: `entry_citations` for the
sessions a receipt cites, and `entries.payload` for the payload it retained. Migration 0013
backfilled nothing ("No row is backfilled"), and a row does not say which schema wrote it, so no
read of the rows can tell whether they are complete.

The direction is decided: retain reads only what it removes, where the store shows that its
references are complete. This record settles whether a reference is written without a row since
schema 13, the marker and the command that sets it, the fallback, what phase two still reads, and
rotation. It also settles the sweep of empty series rows that was added to retain.

## Decision drivers

- A run costs what it removes, plus the material of no scope, not the whole store.
- Nothing a receipt left in the store needs is removed. A reference the byte scan finds and a
  reader relies on is kept by a row, or the run reads as it does today.
- The marker is written only where it is true, and by the owner alone.
- The command that fills in what the rows lack runs beside serving instances, under the same
  lock as retain, and can stop and start again.
- No receipt, seal, registry line, journal entry body or verifier changes.

## Considered options

- **A. A marker, a command that records the references the rows lack, and the writer recording
  the one reference it does not record today.** Where the marker is set, the rows are the
  references; where it is not, the byte scans run.
- **B. A narrower byte scan, always.** Keep reading receipt bytes, but only those that can name a
  reference without a row: no index finds them, so the read stays the store's size.
- **C. A backfill in the migration.** The migration runs with every instance stopped (`gateway
  store migrate` holds every row of the start lease), and a backfill of a large store would hold
  them stopped for its length.

## Decision outcome

Chosen option: "A", because it bounds the read wherever the rows are complete, keeps today's
read everywhere else, and moves the backfill out of the migration's stop into a command that
runs beside the instances.

### 1. The references a receipt makes, and the one without a row

A survey of every write of `gateway.entries`: the one writer is `createIndexed`
(`go/store_pg.go:1038`), reached through `stampInto` (`go/store.go:192`) from two callers, an
acquisition (`go/serve.go:2477–2481`) and an action (`go/act.go:982`). No other statement inserts
into `gateway.entries` or `gateway.entry_citations`.

| # | What a receipt written at schema 13 or later names | Where | Row today | Today's byte scan | Intended or incidental | From schema 18 |
|---|---|---|---|---|---|---|
| 1 | The action's session, in a read-back's `acquisition.reconciliation.action.sessionId` | member built at `go/action_execution.go:333–338`, set at `go/serve.go:2429`; the write holds no citation (`go/serve.go:2477–2480`). The read-back is acquired in the request's session (`go/action_execution.go:350`), which differs from the action's where a retry finds the key's evidence by key (`go/act.go:521`, `:550`); it is the same session after a dispatch in the same request (`go/act.go:1043`) | none | keeps the action's session: the run is refused where the read-back's session stays (`go/store_retain.go:1102–1108`), and the cut closes over both where both are due (`:1093–1099`) | intended: SPEC.md §1.2b requires the reconciliation to resolve (`action-reconciliation-unresolved`, `go/verify.go:908`), and `gateway remove-scope` counts it a citation (`receiptCitations`, `go/remove_scope.go:649–654`). No foreign key holds it either, so ADR-0072 §2's hold does not cover it | recorded at write (§2.3) |
| 2 | Each session in `action.cites` | `go/act.go:955–959`, held at `:982`, rows at `go/store_pg.go:1072–1075` | `entry_citations` | finds it too | intended | unchanged |
| 3 | The receipt's own `sessionId` | `go/receipt_builder.go:52` | n/a | passed over (`spellsNoOtherSession`, `go/store_retain.go:1092`) | not a reference | unchanged |
| 4 | A session id in any other member | the caller (`go/act.go:1304–1306`), witness (`go/witness_named.go:259–262`), delegation (`go/delegation_admission.go:126–134`), reconciler (`:116–120`) and admission (`go/config_admission.go:55–59`) objects have fixed members, none `sessionId`; the adapter-reported `adapter` and `server` objects are held to their members by the signer (`go/serve.go:2938–2944`, `:3000–3006`; `go/remote_acquisition.go`), and every other reported member is a string or null (`go/serve.go:3007–3014`). Canonical JSON escapes a quotation mark in a string, so no string spells `"sessionId":` | n/a | no match | none found | none |
| 5 | The payload of a retaining receipt, by `resultDigest` | `go/store_pg.go:1079` (`NULLIF($5, '')`) | `entries.payload` | finds it too | intended | unchanged |
| 6 | `resultDigest` of a source that keeps no payload, naming a payload another receipt of the same bytes retained | `go/serve.go:2477–2479`; `artifact` `not-retained`, `go/receipt_builder.go:90` | none (`NULL` by design) | keeps that payload while the receipt is left | incidental: the receipt says its payload is not kept, and no reader asks for it (`go/verify_v3.go:160`) | not kept by it |
| 7 | `pageItems` digests | `go/serve.go:3100–3106` | none | keeps a payload whose bytes equal one page item | incidental | not kept by it |
| 8 | `schema`, `adapter.digest`, `argumentsDigest`, the commitments | `go/serve.go:3012`, `:3097`, `go/receipt_builder.go:64`, `:99` | none | keeps a payload only where its bytes equal a schema document or an adapter's executable; the commitments and the digest of the arguments are salted or keyed | incidental | not kept by it |
| 9 | A descriptor capture's snapshot and statement, in `descriptorProvenance` | `go/serve.go:2425`, `go/action_execution.go:252` | `capture_pins` (`go/store_pg.go:778–839`); a capture from before version 13 by the configuration's pins (`go/store_retain.go:323–345`, `:1357`) | finds it too | intended; a capture from before version 13 that the configuration no longer names and no start pinned is kept by a receipt's bytes alone | pinned by the command (§3) |

So one reference that a reader relies on is written without a row at schema 13 or later: case 1.
The direction holds once the write records it. The byte scan's other keeps (cases 6 to 8) are
incidental, and the bounded read drops them. A narrower byte scan for case 1 (option B) would need
to find read-back receipts, and no index does.

### 2. Schema version 18

Migration 0018:

1. **The marker.** A table of no scope, `gateway.references_recorded`, of one row at most: whether
   the references are complete, the key of the next receipt the command reads (row scope, series,
   name), and when it completed. It is owned by the owner. `grants.sql` gives the run-time role no
   privilege on it, so an instance can neither read nor write it. No command removes its row, and
   no command sets it back to incomplete.
2. **Set only where it is true.** The migration inserts the row, complete, only where
   `gateway.entries` holds no row of any scope, read with the forcing of row security lifted for
   that statement and restored in the transaction, as migration 0013 reads both tables. A store
   with receipts gets no row, and `gateway store record-references` writes it (§3). The migration
   still backfills nothing.
3. **The read-back's citation.** From this schema, an acquisition whose receipt carries
   `reconciliation` holds the action's session among its citations (`receiptHolds.cites`) where
   it is not the receipt's own session. Its write inserts the `entry_citations` row with the
   receipt, as an action's write does, and its key holds the action's series until the write
   commits (ADR-0072 §2): a read-back whose action's session was removed while it ran fails its
   write. An instance starts only on the schema its binary carries, so every writer at version 18
   records it.
4. **The age of a series.** `gateway.series` gains `made timestamptz NOT NULL DEFAULT
   pg_catalog.now()`. Rows already there get the migration's time. No run-time insert names the
   column (`go/store_pg.go:941`, `go/store_pg_instances.go:176`, `go/store_pg_scopes.go:252`,
   `go/act_pg.go:123`), so each gets the time of its own transaction, by the database's clock.
   Only the sweep (§7) reads it.

No engine version is added: no receipt, seal, registry line or configuration member changes.

### 3. `gateway store record-references`

A command of the migration login acting as the owner, as `gateway store retain` is.

- **Refused** where the schema version is not 18 (below it, by name of `gateway store migrate`),
  where the database is marked rotated (`pgRefuseRotated`), where another command holds the
  migration's lock, and where a receipt in a page does not read as a receipt object; that page is
  rolled back, the receipt is named, and the marker is not set, so retain keeps today's read and
  `gateway verify` names what the receipt is. A store whose marker is complete reads nothing,
  says so, and exits 0.
- **What it reads.** Every recorded row scope and the row of no scope, each under its own row
  security (`gateway.scope` set to that row, as every command of the owner reads), in pages of
  256 receipts in `(scope, series, name)` order, the order of #826's index on `gateway.entries`.
- **What it writes, for each receipt read:**
  - an `entry_citations` row, `ON CONFLICT DO NOTHING`, for each session id the receipt names in
    a member `sessionId` at any depth, other than its own, that a series of the store holds. This
    is the set today's byte scan matches. It is case 1 and case 2 for any receipt form, and what
    `receiptCitations` reads on the filesystem kind. A name no series holds needs no hold and is
    counted;
  - `entries.payload`, where it is `NULL`, the receipt does not say `artifact` `not-retained`,
    and its scope's `gateway.blobs` holds the name its `resultDigest` gives;
  - a `capture_pins` row, `ON CONFLICT DO NOTHING`, for each capture its `descriptorProvenance`
    names that its scope's blobs hold;
  - a count on stderr, by scope, of receipts whose bytes spell another payload of their scope,
    the incidental keeps of cases 6 to 8 that the bounded read drops. They are counted, not
    refused.
- **Pages.** Each page is one transaction: `READ COMMITTED READ WRITE`, the migration's lock
  tried in it (`pg_try_advisory_xact_lock`, never waited), the page's changes, and the marker's
  next key advanced to the page's last receipt. The transaction after the last page of the last
  row scope sets the marker complete. A page that loses a deadlock is run again.
- **Resumable and idempotent.** A run starts from the marker's next key. Every change is
  conditional: a payload only where `NULL`, a citation and a pin on conflict nothing. A page run
  twice changes nothing the second time, and a run interrupted anywhere leaves the marker
  incomplete.
- **Beside serving instances.** Instances insert entries and citations, and from schema 18 every
  receipt they write carries its references, so a receipt written after the command's key passed
  its place needs nothing from it. Updating `entries.payload` changes no key column, so it does
  not conflict with the `FOR KEY SHARE` lock a citation's foreign-key check takes on the entry.
  Its own key check holds the payload's row `FOR KEY SHARE`, the lock a write takes. Inserting a
  citation holds the cited series `FOR KEY SHARE`, as a write does. Retain, remove-scope,
  rotate-key, rotate and migrate take the same migration lock, so none runs between a page's
  reads and its commit.
- **Row security.** The owner is held to row security as the instances are (it is forced). The
  command writes the rows of every scope by setting each row scope in turn. The foreign keys are
  checked as the referenced table's owner, not under row security (migration 0013). The run-time
  login cannot run it: it holds no `UPDATE` on `gateway.entries` and no privilege on the marker.
- **A store created at schema 13 or later** that holds receipts runs it once too, since its rows
  do not say when they were written. There it sets no payload and records no action's citation,
  because every write since 13 recorded those. It records the case 1 citations of read-backs
  written at versions 13 to 17 that name another session's action, then sets the marker.
- **A store whose receipts are all of no scope** never needs it: retain removes no session of no
  scope (`go/retain.go:795–806`), so no run reaches the reads the marker bounds.

### 4. Retain where the marker is complete

Phase one (the read-only snapshot) and phase two (`READ COMMITTED`, under the migration's lock
tried, `go/store_retain.go:790`) each read the marker. Where it is complete, each phase:

- reads, for the sessions it would remove, the `entry_citations` rows that cite them, in every
  row scope, by the index on the cited session (line 1114). That read alone refuses a receipt
  left that cites one, and gives the edges that close the cut among the due sessions
  (`closeOverCitations`). The byte scan (lines 1086–1112) is not run;
- reads the removed sessions' own receipts, as today, for their records and the payload names
  they hold in `entries.payload`;
- for the payloads, skips the first pass (`retainUnspelled`) and runs the second as today.

Phase two still re-reads, under the migration's lock:

- the schema version, the rotated mark and the marker. A marker complete in phase one and not in
  phase two cannot happen, since nothing clears it; it would be `errRetainChanged`;
- the registry, the removal records, the operator journal and the kept acknowledgments, as
  today, choosing again;
- the series row of every session it removes, `FOR UPDATE`, in name order (line 1047), and only
  then the `entry_citations` that cite them. A write citing one that committed first is read
  here and refuses, and one after waits on the hold and fails at its key;
- the removed sessions' receipts, which it compares with what phase one signed (`differs`);
- each payload's row `FOR UPDATE`, in `(scope, name)` order, kept where a receipt left in its
  scope names it by `entries.payload`, a `capture_pins` row, a document of its scope or the
  configuration's pins name it (lines 1340–1360).

It no longer reads the bytes of any receipt it does not remove. The registry, the removal records
and the journals are still read whole.

### 5. Retain where the marker is not complete

A run reads as today, both byte scans in both phases, and says so in one line on stderr:
`store retain: the store does not record its references complete; this run read the receipts of
every scope; gateway store record-references records them`. The summary line carries `read=whole`
(§8). Nothing else changes.

### 6. Rotation

A rotation migrates the new database and holds it to hold no store (`pgRotationTargetEmpty`,
`go/store_rotate_pg.go:384–433`: no series, no blobs, no registry, among the rest) in the
migration's transaction. Its migration therefore sets the marker. No step of a rotation writes an
entry, so the marker stays true. `pgRotationTargetEmpty` and `pgRotationTargetContinued` do not
read the marker's table, since its row is the schema's state and not a store's row. A rotation
rerun after it was cut off before its mark finds the marker the first run's migration committed.

### 7. The empty series a refused first call leaves

A request refused after its admission leaves one empty `gateway.series` row, held by the instance
that admitted it (`docs/postgresql-store.md`; ADR-0042 decision 10). Retain clears such rows. It
needs no acknowledgment and no permit line, and signs no record.

**Which rows.** A row of a row scope the run reads (below) that:

1. holds no entry;
2. is named by no registry line and no removal record, the rule `holdingNothing` applies
   (`go/export_scope.go:200–221`), so it is unsealed;
3. is cited by no `entry_citations` row;
4. was `made` longer ago than the retention window the run uses, by the database's clock;
5. has a holder, and a holder at its latest `series_holders` turn where it has one, that names no
   live row of the start lease.

Condition 5 rests on what an instance holds. It keeps a session with no receipt in memory only
while a call into it is in flight (`go/serve.go:3295–3297`, and the comment of `release` above
it), and it does not seal one while a call is in flight (`go/serve.go:3437–3441`). `gateway
seal-open` refuses a session holding no receipt. The instance that made the row is its holder. One
that takes the row up in the several-instances mode records a turn
(`go/store_pg_instances.go:252`). In the one-instance mode, an instance that admits a call into a
row an ended instance made writes nothing to it (`go/open_sessions.go:256–267`), which is the
case the lock order below meets.

**Its own transaction**, after the removal's transaction has committed or found nothing to remove
(`go/store_retain.go:992`), so it adds nothing to the removal's holds, signatures or retries:

1. `BEGIN READ COMMITTED READ WRITE`, and the migration's lock tried. If it is not had, nothing
   is cleared, stderr says so, and the run exits as for a lock held by another (`retainExitHeld`).
2. Choose the rows by conditions 1 to 5, oldest `made` first, then by name, up to the limit.
3. Hold them `FOR UPDATE`, in name order.
4. Take the registry's append lock (`pgLogAppendLock`, waited: an append holds it only to its
   commit).
5. Read again, for the rows held, conditions 1, 3 and 5, and the registry lines and removal
   records past what the run read; drop any row that no longer qualifies.
6. Delete its `series_holders` rows, then the row. A label's `gateway.session_labels` row stays,
   so a minted label still answers its own session id.
7. Commit. A deadlock is a lost race, run again, `retainRuns` times in all.

**The lock order against a writer about to write the row's first receipt.** The write
(`createIndexed`) inserts the entry with a key on its series, which holds the series row `FOR
KEY SHARE` until the write commits.

- If the write's insert comes first, the sweep's `FOR UPDATE` waits for its commit. The sweep's
  re-read in step 5 is a new statement, which sees the entry, and the row is dropped.
- If the sweep's hold comes first, the write's insert waits, then finds no row once the sweep
  commits. Condition 5 leaves this one case: the one-instance mode, a row an ended instance made,
  older than the window, a call admitted into it in flight at that moment. The call has run its
  source. Chosen: a write at index 0 that finds its series' row gone, where no scope holds the
  name, makes the row again in the same transaction (the insert `makeSeries` makes, `ON CONFLICT
  DO NOTHING`) and writes the entry. Where another scope holds the name, it is refused as today
  (`errPgSeriesNotOfScope`).

**The operator journal.** The sweep appends no entry under either key. Where no removal key is
in force and the run removes sessions, the run's entry is the one ADR-0072 gives it, signed by
the signing key. Where a removal key is in force, it is the one ADR-0092 gives it, signed by the
removal key. Its body is the closed member set (`go/operator_journal.go:151`), and it names the
sessions removed and nothing of the sweep. A run under a removal key given the signing key is
refused whole, as ADR-0092 refuses it, the sweep with it. The precedent is a run whose sessions
are all ones whose records exist already, which removes rows and signs no journal entry.

**`--scope` and `--limit`.** `--scope S` bounds the sweep to S's rows. Without it, the sweep
reads every recorded scope's rows and the rows of no scope. An empty series of no scope is not a
session of no scope that "goes only with its whole store": it holds nothing. `--limit` bounds the
sweep separately: at most that many rows a run, oldest first, and 0 is no limit, as it is for
sessions.

The sweep reads no receipt's bytes and needs no marker. It runs on the PostgreSQL kind alone.

### 8. The summary line and the exit

`retainSummaryLine` (`go/retain.go:129`) gains two members at the end: `cleared=<n>`, the rows the
sweep cleared, and `read=bounded` or `read=whole`, the read §4 or §5 made. `removed=` and
`empty=` are unchanged. The filesystem kind's `gateway retain` prints `cleared=0 read=whole`.
`retainExit` (`go/retain.go:153`) is unchanged, so a run that clears rows alone, with nothing
refused or kept for a person, exits 0. The line is fixed-form: the tests and documents that match
it change with it.

### Consequences

- Good, because a run on a store whose references are recorded reads the citations of what it
  removes and the receipts it removes, and no other receipt's bytes.
- Good, because the backfill runs beside the instances, in pages, and can stop and start again,
  and a store that never runs it keeps today's behaviour, saying so.
- Good, because a read-back's reference to its action is held by a key from schema 18, closing a
  case ADR-0072 §2's hold did not cover.
- Good, because empty series no longer pile up in a store that retain serves.
- Bad, because the bounded read drops the incidental keeps of cases 6 to 8: a payload that only a
  not-retained receipt's `resultDigest`, a page item's digest, or a schema or adapter digest
  spelled goes once its retaining receipts go.
- Bad, because a capture from before version 13 that the command pins stays until its scope is
  removed, where today it goes once the last receipt naming it goes.
- Bad, because one write path changes for the sweep: a first receipt whose series' row is gone
  makes the row again instead of being refused.
- Bad, because the summary line gains two members, which anything that parses it must accept.
- Revisit when a new member of a receipt names a session or a payload: its write must record it,
  or the marker no longer holds.

### Not established

- Whether every receipt form written before schema 13 names its payload by `resultDigest`. The
  command counts receipts whose bytes spell another payload of their scope, and does not refuse.
- Whether any registry line an instance appends can name a session holding no receipt (a take-up
  line of ADR-0088 among them). The sweep reads the lines again under the append lock either way.
- Whether any instance transaction holds a series row and then takes the append lock. If one
  does, it meets the sweep's order as a deadlock, which the database ends by rolling one back.
- Whether every path that admits a call into an empty series in the several-instances mode
  records a turn (`claimSeries`, `takeUpUnheld`). Condition 5 relies on it.
- How `/act` answers where its receipt's series was cleared after the write ran, if the
  alternative to the re-made row is taken.
- The command's time on a large store: one read of every receipt, once, in pages. It is not
  measured.

## More information

- Issues #829 (this record), #826 (paged reads and the schema 18 index on `gateway.entries`),
  #816 (sessions that hold nothing), #828 and ADR-0093 (an export by scope).
- ADR-0072 §1–§3 (amended), ADR-0092 (removal keys and the journal), ADR-0088 (take-up turns),
  ADR-0042 decision 10.
- `docs/postgresql-store.md`, "Retention by acknowledgment" and the table of what a refused
  request leaves (to change with the build).
