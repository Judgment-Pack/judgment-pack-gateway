---
status: proposed
date: 2026-12-27
deciders: maintainer
---

# `gateway store retain` clears the empty series rows a refused first call leaves

> **Summary.** On the PostgreSQL kind, `gateway store retain` ends a run that removed what was
> due (or found nothing due) by clearing each series row that holds no receipt, is closed by no
> seal, was made longer ago than the retention window, and that nothing names. Schema version 23
> (migration 0023) adds `gateway.series.made`, the time the database made the row, written by the
> column's default alone; a row made before the migration reads NULL, its age unknown, and is
> never cleared. A row whose holder's start lease is live is not cleared, and an instance whose
> first receipt finds its row gone makes the row again and writes the receipt into it, so a sweep
> never leaves a receipt refused after its source ran. The run's summary line gains one member at
> its end, `cleared=<n>`; no operator-journal entry and no removal record is written, and the exit
> codes keep their meaning. The filesystem kind is unchanged and says `cleared=0`. Decided by the
> maintainer (#816): the rule, that the count is in the summary line alone, and that it needs a
> column for a row's age and touches the write path. Amends ADR-0031 (decision 9, the database's clock),
> ADR-0048 (amendment of 2026-12-22, the summary line), ADR-0094 §2 (what a run reads) and ADR-0097
> §4 (the line's last members).

## Context and problem statement

A first call of a session is admitted before its source runs. In the several-instances mode the
admission makes the session's series row (`claimSeries`), and the keyed write of `/act` makes it
in both modes (ADR-0086, the action journal). Where the call is then refused -- the source fails, the write is not
dispatched -- the row stays, empty, and no instance ever removes it: an instance's run-time login
holds SELECT and INSERT on `gateway.series` and nothing more. ADR-0042 (decision 10, and its
amendment) made such a session harmless to an export by scope and to a verdict by scope, which
pass it over and count it (`passedOverUnnamed`); #813 tested it. Nothing removed it. On a store
taking many refused first calls, the rows grow without bound, and every export by scope, verdict
by scope and `gateway store remove-scope` reads and counts them.

`gateway store retain` is the store's one removal that runs on a schedule beside live instances
(ADR-0072), under the migration's lock. #816 asked that it clear these rows. Two findings of the
review of #816 bound the design:

1. In the one-instance mode an instance that takes a call on an empty row an ended instance made
   writes nothing to that row: `makeSeries` is `INSERT ... ON CONFLICT DO NOTHING`, so the row
   keeps the ended instance as its holder. Nothing in the row shows that a call is in flight.
2. A first receipt whose row a sweep removed while its source ran is refused (`createIndexed`
   finds no row, `faultAbsent`): the source ran, its effect is real, and no receipt says so.

## Decision drivers

* A sweep never causes a receipt to be refused after its source ran, and never removes a row
  something names: a seal, a hand-over, a take-up, a citation, a label, an action row, a kept
  acknowledgment, a live holder.
* A row whose age is not known is never taken as old.
* Nothing an instance writes changes in shape; the run-time login gains no privilege. It loses
  one: it may no longer name the column `made` in an INSERT.
* A scope's sweep reads and removes nothing of another scope, and says nothing of one.
* The migration is cheap on a large series table and safe to interrupt.

## Considered options

* **A. The row's age from a column the database writes; a live holder keeps it; the writer makes
  its row again.** (Chosen.)
* B. The age from the row's own transaction id or the commit timestamp. The commit timestamp
  needs `track_commit_timestamp`, a server setting the gateway does not own; a transaction id
  wraps. Not taken.
* C. The migration writes its own time into every existing row, so every row has an age. Safe
  -- no row is taken older than it is -- and the sweep would then clear today's rows a window
  after the migration. Not taken: a row of unknown age stays unknown, as the maintainer's rule
  reads, and option C can be a later migration's choice (see "Not established").
* D. The writer and the sweep exclude each other by a lock the writer takes on every first call.
  Not taken: it adds a statement to every admission, and a call whose instance ends keeps nothing
  locked, so the sweep still needs the holder's lease and the writer still needs to make its
  row again.

## Decision outcome

Chosen option A.

### 1. The rule

A run clears a row of `gateway.series` exactly where, read in the transaction that removes it:

1. its `made` is not NULL, and is no later than the database's `clock_timestamp()` less the
   configuration's `retention.window`;
2. `gateway.entries` holds no row of its series (no receipt);
3. `gateway.series_holders` holds no row of it (no take-up turn);
4. its `holder` names no row of `gateway.start_lease` whose `expires` is later than the
   database's `clock_timestamp()` (no live holder; a NULL holder is no one's);
5. no row of `gateway.entry_citations` cites it, and no row of `gateway.session_labels` names
   it, in any scope row the store holds (§3);
6. no row of the action journal of its scope or of no scope names it (§3);
7. no document of no scope is the kept acknowledgment of the session
   (`pgRetentionAckName`), and no acknowledgment the run was given names it;
8. no line of the registry, no removal record and no journal line names it (§3) -- a seal among
   them, so a sealed empty session is kept.

Each is a positive test: a row is cleared only where every one of them finds nothing, and a
statement that fails ends the sweep with nothing of its page removed (§6). No step reads "no row
found" as consent: a series row that is not there is not cleared, and is not counted.

### 2. The column `made`

Migration 0023 adds `gateway.series.made timestamptz`, with no default, then sets its default to
`pg_catalog.clock_timestamp()`. Every row there at the migration reads NULL: its age is unknown,
and §1.1 keeps it for ever. Every row made after it reads the database's time at its insert.
Neither statement rewrites the table: a column added with no default is a catalog change, and a
default set afterwards applies to rows inserted later alone. No check is added, so nothing scans
the table either; each statement holds the table's ACCESS EXCLUSIVE lock for a catalog update.
Interrupted, the migration's transaction leaves schema version 22 as it was, and a rerun runs it
whole.

Only the database writes it. `grants.sql` narrows the run-time role's INSERT on `gateway.series`
to the columns `scope`, `name` and `holder` (as 0022 did for `gateway.scope_identifiers`), and
the start holds the role to exactly those columns: a run-time login that could write `made` --
a row back-dated into the sweep -- is refused at the start. Every insert the gateway makes names
those three columns. The migration login, acting as the owner, writes the default too; the
owner's rows (an import) are aged from their insert.

The sweep compares `made` with the database's clock, never the gateway's: the two are read by
the same server in the same statement, so a skewed host clock moves nothing.

**The database's clock (amends ADR-0031, decision 9).** Receipt and seal times stay the
gateway's. A series row's time made is a third time the kind takes from the database, beside the
start lease's expiry and the shared rates' buckets, for the same reason: it is judged against a
lease's expiry, which is the database's, and a time the run-time login wrote would be one it could
back-date. The column's default, set by migration 0023, is the one schema file that names the
clock, and the sweep's conditions (`pgSweepConditions`) the one statement that reads it; the test
that holds the kind to no other clock (`TestThePostgresKindReadsNoDatabaseClock`) pins both.

### 3. What "named by nothing" reads, table by table

The sweep reads as the migration login acting as the owner, under forced row security, with
`gateway.scope` set for each statement.

| Name | Where | How read |
|---|---|---|
| receipt | `entries`, the series' scope | `NOT EXISTS`, by the primary key |
| take-up | `series_holders`, the series' scope | `NOT EXISTS`, by the primary key |
| holder | `start_lease` (of no scope) | live where `expires > clock_timestamp()` |
| citation | `entry_citations`, every scope row | `cited = ANY(page)`, by `entry_citations_cited_idx` |
| label | `session_labels`, every scope row | `series = ANY(page)`, by its unique key |
| action row | `action_records.data`, `action_key_index.record`, `action_entries` (intent, delegated scope), the series' scope and no scope | the bytes hold the name as a JSON string, `"<name>"` |
| acknowledgment | `documents` of no scope; the run's own acknowledgments | the kept acknowledgment's document name; the session ids of the run's lines |
| signed line | `log_records` (the registry), `removal_records`, `journal_records` | the bytes hold the name as a JSON string, `"<name>"` |

A citation and a label are read in every scope row (every row of `gateway.scope_identifiers`,
whatever its state, and no scope), since the foreign key of a citation crosses scopes and a label
is of its namespace's scope. Each such statement answers only which names of the page it found:
it reads another scope's rows, by index, for the page's own names alone, and nothing of them is
said. Action rows are read in the series' scope and in no scope: an action's receipt is written
into a session of its journal's scope (ADR-0086). Should an action of another scope name the
session, its later receipt finds the row gone and makes it again (§4); nothing is refused.

Session ids match `^[A-Za-z0-9._-]{1,128}$`, so a name spelled as a JSON string needs no escape,
and canonical JSON writes none: the bytes `"<name>"` are in every line that holds the name as a
string, in any member. The match is of those bytes, read by the database: one pattern of the
page's names, `"(a|b|...)"`, run once over each row's bytes (a name outside the session id's
form is kept, as named). So a string equal to the name in any member keeps the row, which keeps more than the export's reading
(ADR-0042 reads `sessionId` alone) and never less. A string that merely contains the name does
not, and neither does a name spelled with an escape, which no gateway writes. A record of the
registry is one or more whole lines, so no name is split between two records.

A page reads, holding no lock, everything that names its rows and is read whole: it notes the
oldest transaction then running and where each signed line ended (the registry's last offset,
each journal's last ordinal, the last removal record's), and reads the signed lines, the scope
identifiers (again each page, so a scope recorded during the run is read), the citations and
labels of every scope row, the action rows of the series' scope and of no scope, and the kept
acknowledgments; last, the action rows written since its first read (below). It then takes the
registry's append lock (`pgLogAppendLock`), held to its commit,
and under it reads only what was appended past those ends, each by its key (the registry from its
last offset, the removal records past their last ordinal, each journal past its own, the
journals listed by their key), before it holds any row: a seal, a hand-over or a journal line
committed before the page's lock is seen there, and a seal appended after it waits for the
page's commit. A page that finds no candidate reads none of them.

What a read before the lock misses is kept by: a seal, a hand-over or a journal line, the tail
read; a citation, its key, which refuses the removal or waits for the page (§4); a label, its
order, since a label is recorded for an id no session holds (`labelledSession`) before its row is
made, so a label of a row older than the window was there before the read; an action row, a read
of the action rows written by a transaction at or after the oldest one running before the first
read (a pass over the action rows that reads the bytes of those alone), the page's last read
before its lock; an action written after that and before the commit, the receipt it writes, which
finds the row gone and makes it again (§4); a kept acknowledgment, written by `gateway store
retain` alone, which the run's lock holds off.

The read of the recent action rows takes no lock and needs none. No writer of an action row takes
the registry's append lock or a series row's, so the sweep holding either while it reads holds no
such write off: an action row committed after the read is not seen, under a lock or not, and what
keeps its session is the receipt it writes after the row, which makes the row again. Read before
the hold, it leaves nothing between the hold and the removal whose time grows with a table (§4).

### 4. The writer and the sweep

**A live holder keeps its row.** In the several-instances mode the admission that makes a row,
or takes up an ended holder's, makes the instance its holder (`claimSeries`) or adds a take-up
turn (§1.3); in both modes a session an instance holds in memory with no receipt is one whose
row it made (`sessionState.created`), so it is the holder. While that instance's lease is live
(§1.4) no sweep takes the row, whatever its age. An instance whose lease has expired writes
nothing: every write transaction ends in the start lease's fence (`pgStartLeaseFence`), and its renewal refuses an
expired row.

**Finding 1: a call on an ended holder's row in the one-instance mode.** The row's holder is the
ended instance, so §1.4 does not keep it, and the sweep may remove it while the call's source
runs. The write path then answers finding 2.

**Finding 2: the writer makes its row again.** `stampInto` makes the series (`makeSeries`) and
then writes the receipt (`createIndexed`). Where `createIndexed` finds no row of the series
(`faultAbsent`) and `makeSeries` did not make it in this call, the write makes the row again and
writes the receipt into the new row, once; the row is then made by this call (it reads `made` as
now, and this instance is its holder), so a later sweep keeps it (§1.1, §1.4). Where the second
write also finds no row, the receipt is refused as before. A row made again is the row a call on
a session with no row makes today: nothing new is admitted, the session's scope is the call's,
and the scope's row still holds the insert (ADR-0095 §2).

**The order.** The sweep takes the page's rows `FOR UPDATE SKIP LOCKED` in name order after the
registry's append lock, then reads §1 again, by fresh statements, for the rows it holds, and removes
those that still pass it. Between the hold and the removal it reads only that: §1 for the rows held,
each by its key, so the span does not grow with any table (5 to 6 ms on the store of §8). A row a
writer holds -- a receipt's insert holds it FOR KEY SHARE through its foreign key, a take-up's turn
likewise -- is skipped and kept this run. A writer that reaches a row the sweep holds waits for the
page's commit, and the page does not wait for the writer: its key checks read committed rows alone,
and the writer's insert is not committed, so the two make no cycle and never deadlock. Where the
sweep removed the row, the writer's key check fails (`23503`), `createIndexed` answers that as no
row of the series (`faultAbsent`), and the receipt is written by making the row again (finding 2); a
take-up's turn is refused before its source runs (`claimSeries` answers the store's fault), and a
seal finds no row and is written as the seal of a session with no row is today (ADR-0095 §5). In the
several-instances mode, a take-up that meets a row a page holds fails its turn's key once the page
removes the row and is answered as a store failure, not a conflict: it is transient, comes before
the source runs, and the call may be sent again.

**A page that waits.** From the lock to the commit every statement waits at most 100 ms for a
lock (`lock_timeout`): a page that waits longer -- its removal's key check waiting on a
transaction that changes a row naming a held row, say, or a table lock -- is rolled back whole
and kept, as a page whose removal a citation's key refuses is (a citation committed after the
page's read, a scope recorded after it among them); the run counts only the pages that committed,
goes on to the next page, and says `the empty series of <n> page(s) were kept`, its exit
unchanged.

**The one deadlock that remains.** A writer waiting on a held row is in a cycle only through a
third transaction: the page waits on one that itself waits on the writer. The server then ends
the waiter whose `deadlock_timeout` (1 s as shipped) passes first while the cycle stands, and the
page's own wait ends at 100 ms. The writer began waiting no earlier than the hold, so it is the
one ended only where, a second after it began, the page is still waiting in such a cycle: where the
page spent the 900 ms before that wait in waits of its own, nine of them at the bound. There the
writer's statement meets `40P01`, which `createIndexed` answers as a store failure
(`faultDurability`): the receipt is refused after its source ran, as a receipt whose write fails
for any other reason is. The run cannot narrow that further without holding writers off.

### 5. The two modes, and the commands beside the sweep

**Several instances.** A refused first call's row is held by its instance until that instance
ends; then, a window later, the sweep clears it.

**One instance.** A refused first call makes no row (the row is made with the first receipt),
but a crash between `makeSeries` and the receipt, or a keyed write refused after its admission,
leaves one; it is cleared as above.

**`gateway store remove-scope`, `gateway store rotate` and the migration** hold the migration's
lock; the sweep holds it at session level for its whole run, tried without waiting, so none of
them runs beside it. **`gateway store seal-open` and a rotation** pass over a session of no
receipt today (ADR-0076); fewer such sessions are there after a sweep. **An export by scope and a
verdict by scope** pass over a session that holds nothing and count it (`passedOverUnnamed`,
ADR-0042); after a sweep the count drops by the rows cleared in that scope, and the sessions
exported are the same. **`gateway verify --scope`** of an export made after a sweep reports the
lower count. **Removal records and the operator journal** are not written: a cleared row held
nothing signed, and the maintainer chose the summary line alone. The store's own count of series
drops; nothing that verifies a store reads it.

### 6. The run, the summary line and the exit

The sweep runs once a run's removal transaction committed, or found nothing due, with the run's
own migration-login connection: never after a refusal, an error or a held lock. With `--scope S`
it clears rows of S's scope row alone; with no `--scope`, of every scope identifier's row whose
state is `live`, and of no scope. It holds the migration's lock at session level across its
pages, and reads the schema version and the rotation mark once it holds it (no migration and no
rotation runs while it does). It works in pages of at most 64 rows, each page one transaction of
READ COMMITTED. It reads the window from the configuration the run was given.

The summary line gains one member at its end:

`store retain: summary removed=<n> ... read=<bounded|whole> unsettled=<n> overdue=<n> cleared=<n>`

`cleared` counts the rows removed by the run's committed pages. Every other member keeps its
place and meaning. Where the migration's lock is held by another command when the sweep tries
it, the run says `store retain: the empty series were not cleared: the migration's lock is held`
on standard error and `cleared=0`, and its exit is unchanged: the removal it did is done, and the
next run clears them. Where a statement of the sweep fails, the page is rolled back, the run says
`store retain: the empty series were not cleared: <error>`, the summary line says what the
committed pages cleared, and the run exits 1, or 4 where a session was kept for a person, so
that status is not lost. A rerun after an interrupted sweep starts over:
each page commits whole or not at all, and a row a committed page removed is not there to count.

The filesystem kind's `gateway retain` and `gateway store retain` on it print `cleared=0` and are
otherwise unchanged: a session directory a refused first call left (the gateway makes it with
the first receipt, so a crash alone leaves one) stays, and the verdict by scope passes it over as
today.

### 7. Threats and failure cases

* **A row in use removed.** A live holder keeps its row (§4), and every write of a receipt makes
  its row again where it is gone; a take-up's turn and a seal never follow their source after a
  removal. A writer that holds the row is skipped.
* **A row back-dated by the run-time login.** It cannot name `made` (§2); the start refuses a
  login that can.
* **An instance whose lease expired while its call ran.** It writes nothing (the fence), as
  today; the sweep adds no refusal.
* **Clock skew.** The age and the lease are read from the database's clock in one statement.
* **Another scope read or revealed.** A sweep's candidates are of one scope row at a time;
  statements in other scope rows read citations and labels of the page's names by index, and
  only the count is said. With `--scope`, no other scope's row is removed.
* **A large store.** The candidates are read by `series_made_idx`, its scan ending at the
  window's bound, so a run that finds no candidate reads the index alone and never a younger
  row. A row that stays named for good (a sealed empty session, a labelled one, one an action
  row names) is a candidate on every run and is read, with what names it, again each time: the
  bound is the number of such rows older than the window, a page of 64 each. A run that finds
  candidates reads, in each page, the signed lines and the action rows once, all before its
  hold; §8 records the cost.
* **A stale schema-22 gateway beside schema 23.** It is refused by the schema version rule; a
  schema-22 store that is not migrated is never swept (the sweep needs the column) and still
  starts, migrates and serves as before.

### 8. Cost

The migration, one transaction: two catalog updates, no rewrite and no scan, and the build of
`series_made_idx` on `(scope, made, name) WHERE made IS NOT NULL`, which reads the table once and
indexes no row (every row there reads NULL). The first update takes the table's ACCESS EXCLUSIVE
lock once the transactions already reading the table end, and the transaction holds it to its
commit, through the build: no reader or writer of `gateway.series` runs until then. The cost is one
pass over `gateway.series`, with every instance stopped, as every migration runs.
A sweep: for each scope row, a scan of `series_made_idx` to the window's bound, each row's
conditions of §1.1--§1.4 probed by key; where a page has candidates, before the lock, one pass over
the registry, the removal records and the journals, per scope row an index probe of citations and
labels for the page's names, one pass over the action rows of the series' scope and of no scope, and
a pass over them that reads the bytes of the recent ones alone; under the lock, the tails by key,
the hold, the re-read by key and the removal. Each read is the database's: no bytes cross the
connection, and each row is read once with one pattern of the page's names.

Measured on one server (PostgreSQL 16, a test container) with 302,000 series rows, 150,000 receipts,
200,000 action rows of the scope and 400,000 journal lines: a run that finds no candidate read two
pages of the index and no page of the table; a page of 64 read for 2.4 s holding no lock (the pass
over the recent action rows 25 ms of it), held the registry's append lock 88 ms, most of it the
tails' read before the hold, and held its rows 5 to 6 ms, from the hold to its commit. Before this
order, a page held the lock for its every read: 5.8 s for one pass over the action rows alone.
Instances' appends to the registry wait for a page for that hold.

### 9. Test obligations

On the PostgreSQL kind, as a superuser and as an administrator that is no superuser:

1. a refused first call's empty row, made older than the window with no live holder, is cleared
   and counted, and the summary line ends `cleared=1`;
2. a row younger than the window is kept; a row of unknown age (`made` NULL) is kept;
3. one test per name of §3 keeps the row: a take-up turn, a live holder, a citation, a label, an
   action row, a kept acknowledgment, a registry line, a removal record and a journal line;
4. a sealed empty session is kept;
5. the sweep beside a live call on the same empty session, on two connections with the call's
   wait observed in `pg_locks`: the call's receipt is written into a row made again, and nothing
   is orphaned;
6. scope A's run (`--scope`) clears A's rows and never B's;
7. the run-time login cannot delete a series row, and cannot insert one naming `made`; the start
   refuses a login that can;
8. the counts of an export by scope and of `gateway verify --scope` before and after a sweep;
9. a rerun after a sweep interrupted between pages clears the rest and counts only what it
   cleared;
10. a schema-22 store migrated to 23 reads NULL in every row there before, and the schema number
    and definitions tests hold version 23;
11. a page whose removal waits on a lock past its bound is rolled back whole: its rows are kept,
    the count is of the pages that committed, the run goes on to the next page, says how many it
    kept, and exits as it would have;
12. an action row committed once a page holds its rows is not read by it (the page's read of the
    recent action rows is its last before the lock), and the session's first receipt makes the
    row again.

### 10. Mutants worth running

The age condition dropped; `made IS NOT NULL` dropped (unknown age read as old); one name of §3
dropped (the citation check); the live-holder check dropped; the writer's second `makeSeries`
dropped; the run-time column grant widened to the table; the read of the recent action rows
dropped, or moved after the hold.

### Consequences

* Good: the empty rows of refused first calls stop growing without bound; exports and verdicts
  by scope read fewer.
* Good: the run-time login loses the power to write a row's age, and the write path survives a
  missing row it could not survive before.
* Bad: a row made before schema 23 is never cleared by this rule.
* Bad: each page that finds candidates scans the whole registry, removal records and journals.
* Neutral: nothing signed changes; an export made before a sweep and one made after differ in
  `passedOverUnnamed` alone.

### Not established

* Whether rows made before schema 23 should be aged from the migration (option C): a later
  migration may write a time into them, and then this rule clears them a window after.
* `gateway store retain --dry-run`: the command has no dry run today, for its removal or for
  this sweep. Adding one is a decision of its own (what it prints, whether it signs); this
  record does not make it. Since made: ADR-0094, amendment of 2026-12-27, counts this sweep's rows
  read-only, with no lock.
* The cost of the signed-line read and the action-row scan on a store whose registry or action
  journal is large and that finds many candidates: not measured. An index of the names the
  registry holds would bound it.
* A journal line naming a candidate committed after the page's tail read and before its
  commit is not seen where its writer does not take the registry's append lock; no writer of the
  journals names an unsealed empty session today.

## More information

* #816; #813 (an export by scope beside an empty series); ADR-0042 decision 10 and its
  amendment; ADR-0048 and its amendment of 2026-12-22; ADR-0072; ADR-0076;
  ADR-0086 (the keyed write); ADR-0094; ADR-0095 (schema version 22); ADR-0097.
