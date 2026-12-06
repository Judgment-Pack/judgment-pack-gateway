---
status: accepted
date: 2026-12-06
deciders: maintainer
---

# `gateway store retain` runs beside live instances, held by foreign keys

## Context and problem statement

On the PostgreSQL kind, `gateway store retain` holds every instance (`pgHoldEveryInstance`: the
start lease's lock and every lease row `FOR UPDATE NOWAIT`) and is refused while any lease row is
live, in both `instances` modes. Retention on a served store therefore needs every instance
stopped, each time, so it cannot run on a schedule where a deployment keeps an instance up (#690).

The hold is what makes today's removal safe. Without it, two writes of a live instance can leave a
reference that resolves to nothing:

- **A payload.** An instance retains a result payload (`putBlob`, `ON CONFLICT DO NOTHING`) and
  writes the receipt that names it in a later transaction. A payload that a removed session also
  named is already there, so the put writes nothing. Retain, finding no other receipt naming it,
  removes it between the two transactions, and the new receipt names a payload the store lacks.
- **A citation.** An action's receipt cites receipts of sealed sessions. The instance resolves the
  citation, runs the source, then writes the receipt. Retain removes the cited session between the
  resolution and the write, and its scan for citing receipts ran before the receipt was there.

A descriptor capture (ADR-0071) is the same case with no receipt at all: the configuration names
it, and nothing in the store's rows does (#689).

The run-time role holds `SELECT` and `INSERT` alone on `gateway.blobs`, `gateway.series` and
`gateway.entries`. A row lock (`FOR KEY SHARE`) needs `UPDATE`, so an instance cannot hold a row
it names by a statement of its own without a wider grant.

## Decision drivers

- No reference left unresolved, by any interleaving of a removal and an instance's writes.
- The lease's guarantees unchanged: no write after a lost lease, and one writer per session.
- No wider grant for the run-time role: it still cannot change or remove a blob row.
- Small cost on the write path, and no stall of the instances while a removal runs.
- The signed removal records, the operator journal's entry and the acknowledgments unchanged.

## Considered options

- **A. Foreign keys hold what a write names.** The row a write names is referenced by a foreign
  key in the transaction that writes the reference; the database takes the lock, and refuses the
  write where the row is gone.
- **B. Explicit row locks by the instance** (`SELECT … FOR KEY SHARE` in the write's
  transaction). The same protocol, written by hand; it needs `UPDATE` granted to the run-time role
  on blobs and series.
- **C. A grace period.** Retain removes a payload only where it was not put for some interval. The
  interval between a put, or a citation's resolution, and the receipt's write has no bound: a
  source runs in between.
- **D. One advisory lock, shared by receipt writes and exclusive to retain.** The check an
  instance made before its write's transaction is still stale; and every write waits for the
  removal's whole time.
- **E. Retain as a short-lived instance** taking a lease row. It fences nothing an instance of
  its own row writes, so it needs A as well.

## Decision outcome

Chosen option: "A", because the database then refuses the dangling reference itself, under the
lock an insert already takes for `entries → series`, with no new privilege and one statement on
the write path.

### 1. Schema version 13

One migration, `0013_held_references.sql`:

- `gateway.entries` gains `payload text NULL` with
  `FOREIGN KEY (scope, payload) REFERENCES gateway.blobs (scope, name)`, and an index on
  `(scope, payload) WHERE payload IS NOT NULL`. It is the receipt's `resultDigest` where the write
  retained the payload, and `NULL` otherwise (a payload not retained, and every row from before).
- `gateway.entry_citations (scope, series, name, cited)`, primary key `(series, name, cited)`,
  `FOREIGN KEY (series, name) REFERENCES gateway.entries DEFERRABLE INITIALLY DEFERRED`, and
  `FOREIGN KEY (cited) REFERENCES gateway.series (name)`: one row for each session a receipt
  cites. The reference to the entry is checked at the commit, so the citation rows are inserted
  before the entry (§2). The reference is by the session's name alone, which is one across scopes, so an action of
  no scope holds a scoped session it cites; a foreign key's check is not subject to row security.
  An index on `cited` serves the key's check when a session's row is removed, and retain's
  question of whether a receipt cites a session it removes.
- `gateway.capture_pins (scope, blob)`, primary key, and
  `FOREIGN KEY (scope, blob) REFERENCES gateway.blobs (scope, name)`: the snapshot and the
  statement of each descriptor capture.

The new tables carry the scope column, the scope check and the row security of
`gateway.entries`; the run-time role is granted `SELECT, INSERT` on them, and nothing more on
any table. `gateway store remove-scope`, the definitions list and the checksums take them in.
No row is backfilled: a row from before names what it names by its bytes, and retain still reads
those (§3).

An instance starts only on the schema its binary carries, and `gateway store migrate` holds every
instance. So on a database at version 13 every writer is one that writes these references, and
no lease column says so.

### 2. A write holds what it names

- **A receipt.** `createIndexed` takes the names the receipt holds: the payload it retained, if
  any, and the sessions it cites. In one transaction it inserts the citation rows in name order,
  then the entry with `payload`. The filesystem kind takes the names and ignores them.
- **A payload gone** (the entry's foreign key on `payload` is violated): the store retains the
  payload again and writes the receipt again, twice at most, then fails as a store write does.
  Nothing of the first attempt was written.
- **A cited session gone** (the citation's foreign key is violated): the write fails with its
  own fault, `the cited session <id> was removed while the call ran`, and is handled as any
  receipt write that failed after its source ran. The receipt is not written.
- **A capture.** `gateway connect` puts the snapshot and the statement and inserts their
  `capture_pins` rows in one transaction, `ON CONFLICT DO NOTHING`. A start that has checked a
  capture inserts its rows where they are missing, so a capture from before version 13 is pinned
  by the first start after the migration. A pin is never removed but with its scope: a replaced
  capture is still what the receipts under it name in `descriptorProvenance`.

An instance takes no lock by a statement of its own: the foreign keys' checks take them. The
order in its transaction is the cited sessions, in name order, then the entry, whose insert holds
its own session and its payload. Retain takes sessions, in name order, before payloads (§3), and
a session an instance appends to is never one retain removes. So an instance that waits for a
session holds no payload, and the two orders do not cross. A deadlock the database finds all the
same fails the write as a store write does, or runs the removal again (§3).

### 3. `gateway store retain`

Retain keeps its one transaction, the migration's advisory lock, the registry's walk, the
refusals of `chooseRetained` and the records it signs. It changes in four places:

1. **No instance is held.** `pgHoldEveryInstance` and the start lease's lock are not taken. Retain
   runs whether or not a lease row is live, in both `instances` modes, and a start is not kept
   waiting by it. `store remove-scope`, `store migrate` and `store rotate-key` are unchanged.
   `store rotate` holds the migration's lock on the old database for its run: at session level,
   on a connection of its own, from before it reads the old registry and operator journal until
   its mark is committed, which it commits on that connection; a lock another command holds
   refuses it before anything is sealed. The start lease kept retain out of a rotation while
   retain held every instance; it no longer does, and a removal committed between the
   rotation's read and its mark would be in the old database past what the continuation and the
   `store-continued` entry name. With the lock, a removal commits before the rotation reads, or
   takes the lock once the mark is committed and is refused as rotated (`pgRefuseRotated`, which
   each run of retain reads after it has the lock).
2. **The sessions first.** Before the scan for citing receipts, it holds the `gateway.series` row
   of every session it removes, `FOR UPDATE`, in name order. A write citing one of them, or a
   take-up of one, waits from then on, and fails once the removal commits. A write that held one
   first is committed before retain's hold is granted, so the scan that follows reads its
   receipt and refuses, as today. The scan is unchanged, and reads `entry_citations` as well.
   Every removed session's citation rows are deleted before any session's row, since a receipt
   of one removed session may cite another.
3. **The payloads last.** It collects the digests the removed sessions' receipts name, and removes
   the payloads after every session's rows, immediately before the journal's entry and the
   commit, in two passes. The first holds no payload's row: it keeps every payload whose name the
   bytes of a receipt left in its scope spell. A row from before version 13 does not change, and
   every write since that retains a payload names it in `entries.payload`, so what this pass
   keeps stays kept, and the byte scan, the long read, holds nothing while it reads. The second,
   in `(scope, name)` order, holds each payload's row left `FOR UPDATE`, then keeps it where any
   of these names it still: a receipt left in its scope by `entries.payload` (indexed), a
   `capture_pins` row, a document of its scope, or, for a capture from before version 13,
   `operationDescriptors` or `descriptorStatements` of the configuration it was given. Only then
   is it deleted. A payload's row is held for the transaction's last moments alone, so a write
   that names it waits briefly.
4. **A run that lost a race is run again.** A deadlock, a unique violation on the journal's
   ordinal, and `the operator journal changed while the call ran` roll the transaction back with
   nothing removed, and retain runs it again, three times in all, as a re-read's entry does.
   Each run reads the registry, the removal records and the journal afresh.

A session is removed only if the registry retain read holds its seal, as today. A session sealed
after that read is `open` to this run and is refused by name; the next run takes it.

### 4. What an instance does beside a removal

- It reads the removal records with each request that resolves a citation, as today, so a
  citation of a session removed a moment ago is answered as one removed is after a restart.
- A call into a removed session is answered as it is after a restart, from the registry's seal;
  the build confirms it with a test, for the instance that held the session and for another.
- Every read that compares the removal records with the rows they explain — a start's walk,
  `store seal-open`, an export's cut, `gateway verify` — reads both in one snapshot, or reads the
  records after the rows. The build surveys them and gives each a test with a removal committed
  between its statements.

### Consequences

- Good, because retention runs on a schedule with the instances serving: no stop, and no lease
  taken or lost.
- Good, because the database refuses a dangling payload, citation or capture whatever a writer
  does: an instance that named nothing would be refused where it matters, not trusted.
- Good, because #689 is settled by the same mechanism, with no dependence on which configuration
  file a run was given once the pins are in the rows.
- Good, because the run-time role's grants do not widen.
- Bad, because the schema moves to version 13: one `gateway store migrate` with the instances
  stopped, once.
- Bad, because an action that cites a session while that session is being removed can fail after
  its source ran. It needs a session past its retention window and acknowledged, cited in the
  seconds a removal of it runs. It is handled as any receipt write lost after the source ran.
- Bad, because a write naming a payload under removal waits for the removal's last moments, and
  a write citing a session under removal waits for the removal's whole time, then fails; where
  the removal is refused instead, a write that waited past its own bound failed for nothing.
- Bad, because `store retain` no longer refuses beside a live instance: an operator who relied on
  the refusal as a guard no longer has it.
- Neutral, because `/act` is not served on this kind today (it answers 501): no
  `entry_citations` row is written, and an action failing after its source ran for a removed
  citation is not reachable, until it is served.
- Revisit when an action failing after its source for a removed citation is seen in practice: a
  hold recorded before the source runs (a row naming the instance and the cited session, which
  retain refuses on) closes it, at the cost of a write before every citing action.

## More information

- #690 (this record), #689 (a pinned capture is kept).
- ADR-0032 (the start lease and its fence), ADR-0035 (several instances), ADR-0056 (the operator
  journal), ADR-0071 (descriptor captures in the scope's rows).
- Tests the build carries, each against a real database with a live instance:
  - a removal beside an instance that keeps acquiring: the acknowledged sessions go, every
    receipt written before, during and after names a payload the store holds;
  - a put of a payload a removed session named, interleaved at each point of the removal: the
    receipt's payload is there afterwards, by the retry or by retain keeping it;
  - a citation interleaved the same way: either the receipt is written and the removal refuses,
    or the removal commits and the write fails with its fault; never both;
  - a capture pinned before and during a removal is kept, and the source starts afterwards;
  - a capture from before version 13 is kept by the configuration's pin, and pinned by the next
    start;
  - a journal entry inserted by an instance during the removal: retain runs again and succeeds;
  - a removal started while a rotation is between its read and its mark waits and is refused as
    rotated; a rotation started while a removal holds the lock is refused, and once the removal
    commits, the rotation's `store-continued` entry names the journal with its entry;
  - a payload named by a receipt committed between the two passes is kept by the held re-check
    of `entries.payload`, in the one run;
  - two sessions removed together, one citing the other, are removed;
  - each safeguard above removed in turn makes its test fail.
