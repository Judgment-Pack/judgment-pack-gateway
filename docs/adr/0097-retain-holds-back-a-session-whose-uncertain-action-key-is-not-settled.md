---
status: accepted
date: 2026-12-26
deciders: maintainer
---

# `gateway store retain` and `gateway retain` hold back a session whose uncertain action key is not settled

> **Summary.** A retention run no longer removes a session that holds the receipt of an action
> answered uncertain, while no read-back in the store resolves its key. It holds that session
> back, with each due session it cites, until the key settles or an operator abandons it. Held
> sessions leave the run's order before the `--limit` cut, so they never use up a run. The
> summary line gains two members at its end, `unsettled=<n> overdue=<n>`; every other member
> keeps its place and meaning. Each hold is named by its key. A run exits 4 once a session has
> been held more than 7 days past its due date, or an answer does not read, and `overdue` tells
> that exit from the others. The rule is the one `gateway store remove-scope` and `gateway store
> rotate` refuse by, in the same words. On the PostgreSQL kind it reads the action journal of
> each scope that holds a due session, and no receipt beyond what the run reads today; migration
> 0020 adds an index on the attempts by scope, and migration 0021 the abandonment table. The filesystem kind's
> `gateway retain` takes the same rule. Two parts were the maintainer's choice and are decided:
> a key whose action receipt's session a removal record names, and no series holds, stops
> counting as pending for scope removal and rotation, and is named as retired (§7); and a command
> abandons a key that will never settle (§9, option B with A's reporting). A retired or abandoned
> key may dispatch again after its scope is re-created or the store rotated: stated, not
> prevented (§7). Corrects ADR-0094 §2.3 on what a retry does after the removal. Amends ADR-0048
> (amendment, §3.6), ADR-0086 (decision 8, slice 5) and ADR-0094 §7.

## Context and problem statement

`gateway store retain` removes a sealed session once its window has passed under an
acknowledgment. It reads no action row (ADR-0086, slice 5). No statement of `go/store_retain.go`
names an action table. No action table has a column that names a session, or a foreign key to
`gateway.series` (migration 0016). The filesystem kind's `gateway retain` reads no action journal
either.

An action answered uncertain is settled only by its read-back. A retry by its key, from the
caller that made it, runs the binding's read-back and writes its receipt (`go/act.go:522–550`,
`go/action_execution.go:297`). The retry first reads the key's answer and holds it to the store:
the answer's action receipt must resolve where it was written (`readActionResponse`,
`go/action_execution.go:450–453`). Once retention has removed that receipt's session, the store
holds no series of that name (`citedReceipt`, `go/act_pg.go:291–293`). Every retry is then
refused `action-journal-invalid` ("retained action evidence does not verify"). Nothing is sent,
and no receipt is written. Where the request cites receipts of the removed session, it is refused
earlier, at its citations (`go/act.go:252–255`). The key never settles.

Two consequences follow, on both kinds:

- **The caller** cannot learn through the gateway whether its write took effect.
- **Scope removal and rotation** stay refused for good. `gateway store remove-scope`, `gateway
  remove-scope` and `gateway store rotate` count an uncertain key as settled only where the store
  holds both its action receipt and a read-back that resolves it (`readBackHeld`,
  `go/act_scope.go:530`; `pgScopeReadBacks`, `go/store_remove_scope_actions.go:62`). With the
  action receipt gone, each refuses, naming the key, every time. The scope cannot be removed, and
  the store cannot be rotated. This is also true of a key that was settled, where one run removed
  the action's session and its read-back's session together, as the closure over citations does
  when both are due.

**What earlier text says.** ADR-0094 §2.3 and the guide (`docs/postgresql-store.md`, "Schema
version 19") say that a retry after the removal runs the read-back, fails its write on the
citation's key, and answers `action-reconciliation-unavailable`. They say that before schema 19
the retry wrote a read-back that `gateway verify` reported `action-reconciliation-unresolved`.
Both are true only of a retry whose read-back is already running when the removal commits; the
comment at `go/serve.go:2481–2486` says "while it ran". A retry that starts after the removal is
refused at its evidence. That check dates from #351, before schema 19, on both kinds. ADR-0086
(slice 5) states it correctly. So the gap is not new with schema 19, and it is not the PostgreSQL
kind's alone.

**Why it is ordinary.** From engine version 68 the least window is one day (ADR-0048, amendment,
§2). A deployment may remove a session from the database a day or two after its seal is
acknowledged, and keep exported copies elsewhere for far longer. A caller that retries an
uncertain answer the next day, or after its own restart, finds the session gone. An uncertain
action that outlives its session's due date is a normal case. A tool whose binding declares no
read-back (`actionRecovery` `null`, or no `readBack`) never settles an uncertain key at all
(`go/action_execution.go:298`).

The direction is decided: retention holds back a session that holds an action key still
uncertain, and says so in its summary. This record settles which keys and sessions, what a run
reads and at what cost, how a held session shows, the filesystem kind, how the three commands
stay consistent, sessions removed before this change, and what an operator does about a key that
never settles.

## Decision drivers

- A run never removes what a retry needs to settle its key: the action receipt, and the receipts
  the retry cites.
- One rule for "pending" in `retain`, `remove-scope` and `rotate`, in the same words.
- A run costs what it removes, plus the action journal of the scopes it removes from, and never a
  read of the whole store (ADR-0094).
- Short windows: a hold is ordinary and reported, not an alert. A hold that lasts is an alert.
- Every hold has an end a person can reach, and no end is silent.
- Fail closed: a journal that does not read keeps every session it could concern.
- No receipt, seal, registry line or configuration member changes for the hold itself.

## Considered options

- **A. Retention holds back the session** of an action key still uncertain, as `remove-scope`
  refuses one, and says so in its summary.
- **B. The read-back's write records no citation** where no series holds the action's session, as
  `gateway store record-references` passes over a name no series holds.
- **C. Both.**
- **D. A foreign key from the action journal to the session**, as ADR-0072 holds a citation.

## Decision outcome

Chosen option: "A", because it is the only one that keeps a key settleable. B changes only a retry
whose read-back runs while the removal commits. Every later retry is refused at its evidence
before any read-back runs, so B settles nothing, and the receipt it lets through is one a verifier
reports `action-reconciliation-unresolved`. C carries B's cost for no gain. D does not fit the
tables: no action row names a session in a column (the answer's session is inside its bytes), the
run-time role is insert-only and could not lift a hold once its key settled, and a foreign key
would fail the whole run where it must hold back one session.

### 1. Which keys hold a session, and which sessions

- **The keys.** A key whose answer is uncertain and that no read-back in the store resolves,
  judged as `remove-scope` judges it (`pendingAs`, `go/action_space_pg.go:283`;
  `pendingScopedKeys`, `go/act_scope.go:406`). The answer's action receipt and a read-back that
  names it must each pass the verifier's ladder, and `reconciliationMatches` must hold. A
  read-back that names the action and does not resolve it settles nothing.
- **An answer that does not read** concerns sessions the run cannot name. It is an uncertain
  answer with no readable action receipt: its bytes do not parse, or hold no `receipt`, `action`
  or `delivery` object (`savedActionOf`, `go/act_scope.go:495–521`, reads such an answer as
  uncertain with no place). It is also one whose place has no `sessionId` or no `callIndex`, or a
  `sessionId` that is not a session name. `pgScopeReadBacks` passes over such a place
  (`go/store_remove_scope_actions.go:101–103`), which leaves the key pending for scope removal.
  Retention may not pass over it, since it cannot tell which session to keep. Every due session
  of the answer's scope is held back, the entry is named, and the run exits 4 (§4). An
  abandonment of the entry ends it (§9).
- **A key dispatched without an answer holds back no session.** No receipt of it exists yet, and
  the journal names no session: its reservation holds a fingerprint, and its marker an instance
  and a time. Its retry writes the uncertain receipt and then the read-back, both in an open
  session. The run names each such key in a note and holds nothing for it (see "Not
  established").
- **The sessions held back.** The session that holds the action receipt (S here), and each due
  session that S's receipts cite, directly or through another. A retry cites what the first
  request cited, since the key's fingerprint covers the citations
  (`actionFingerprintWith`, `go/action_execution.go:211`). The action receipt's write recorded
  them as citation rows (ADR-0094 §1, row 2). The read-back itself cites only the action receipt,
  in S.
- **Not held back:** a session recorded as removed already whose rows a cut-off run left
  (`finish`). Its record stands, and its rows go as today.

### 2. What the check reads on the PostgreSQL kind, and what it costs

Each phase reads as the migration login acting as the owner, under forced row security, with
`gateway.scope` set to each row scope in turn, as it reads everything else. Phase one reads in its
read-only snapshot. Phase two reads in its `READ COMMITTED` transaction under the migration's
lock. The owner owns the four action tables, and `remove-scope` reads them as the owner today. No
grant changes, and the run-time role is not used.

For each scope that holds a due session, in each phase:

1. **A probe.** Whether the scope's journal holds any entry. Most scopes hold none, and the check
   ends there.
2. **The journal**, as `pgReadJournal` reads it (`go/action_space_pg.go:185`): the first-scope
   index, the entries and whether each is answered, the attempts, the not-dispatched answers, and
   the answers. Each answer is read alone, as there. Of each uncertain answer only its action
   receipt's place (session, index, signature) is kept, and the answer is let go before the next
   is read. `pgReadJournal` keeps every answer of the scope at once; the run does not, so it holds
   one answer, at most 16 MiB, at a time.
3. **The candidates.** For each uncertain answer whose session is due: the action receipt, by its
   key, and the receipts that could resolve it, each judged by the ladder in the transaction, as
   `pgScopeReadBacks` judges them. Under `read=bounded` the candidates are the receipts of other
   sessions whose citation rows cite S, from the citation read the run makes today with each
   row's `name` added, and S's own receipts that carry a reconciliation (a read-back made in the
   action's own session, after a dispatch in the same request). Under `read=whole` they are the
   receipts the run's walk finds naming S. The scan of every receipt of the scope that
   `pgScopeReadBacks` makes (`go/store_remove_scope_actions.go:121`) is not run.

**Cost.** Take a store of 700,000 receipts and a few thousand action keys. Under `read=bounded`,
no receipt is read beyond the due sessions' own and their citers. The journal read is the one part
that grows with something other than what the run removes: every entry of each scope that holds a
due session, read in each phase, most answers a few kilobytes. The journal on this kind is not
compacted (ADR-0086, decision 8), so this read grows with every key ever answered in the scope.

The entries, the records and the first-scope index are read by primary keys that lead with the
scope. `gateway.action_attempts` has none: its primary key is `(namespace, attempt)` (migration
0016). Without an index, each scope with a due session scans the attempts of every scope, in each
phase. The read then grows with the number of such scopes times the whole table, twice a run.
Retention is one call over every scope, in one transaction (`go/store_retain.go:5–6`), and
`--timeout` bounds the whole call. A run past it removes nothing, of any scope. So one scope of
many keys, or many scopes with due sessions, can stop retention for every scope.

**Decided: the index comes with this change.** Migration 0020 adds an index on
`gateway.action_attempts (scope)`, and migration 0021 the abandonment table (§9), as migration 0018 added the
receipts' index by scope. The schema step is taken for that table in any case, and the index on a
table of a few thousand rows builds at once. Without it, a scope's read costs what the other scopes
hold. With it, each scope's read is that scope's journal. A deployment with one scope of very many
keys runs that scope apart (`--scope <identifier>`), so that its time does not stop the others.

**Races.** Retention runs beside serving instances (ADR-0072). A read-back that commits during a
run settles a key, and no receipt is written into a sealed session. Where a key's read-back
commits after phase one has read, its session stays held for this run and goes in the next.

An answer moves a key the other way. Its insert checks its session with a plain `EXISTS` on
`gateway.series` (`recordAnswer`, `go/action_space_pg.go:1086–1095`). That takes no lock, so phase
two's `FOR UPDATE` on the series row does not block it. An answer can commit after phase two read
the journal, naming a session the run then removes.

**Decided: a stated limit, not a lock.**

- A row lock in that `EXISTS` (`FOR KEY SHARE`) needs `UPDATE` on `gateway.series`: PostgreSQL
  requires it for every row-locking clause. The run-time login holds `SELECT` and `INSERT` there
  alone, and the grant would widen what an instance can change in the table of sessions.
- The race needs one request to stall between its action receipt's write and its answer's insert
  for longer than its session's seal, acknowledgment and window together: at least a day. The
  sealer reads no action row (ADR-0086, decision 9), so the seal does not wait for the answer.
- Where it happens, the answer names a session the store no longer holds. Its retry is refused at
  its evidence, as today, and §7 names the key as retired. See "Not established".

### 3. The order of a run: the holds, then the limit

After `chooseRetained` and before `limitTo` (`go/store_retain.go:1051` and `:1079`):

1. The journal of each scope that holds a due session is read, and the held sessions found (§1).
2. The citations of every due session are read, as phase one reads them today
   (`pgRetainCitations` names every session of the order).
3. The held sessions, and each due session they cite, directly or through another, leave the
   order, `take` and `finish`.
4. `limitTo`, the closure over citations (`closeOverCitations`) and the refusals then run on what
   is left, unchanged.

A held session is in no cut, and in no cut that the search for `group` tries. So `group` names a
`--limit` that takes a session, or is 0. Without this, the oldest sessions, held back, would fill
every cut, and each run would remove nothing. A held session is still past retention under an
acknowledgment, so a citation from it to a due session holds that session back with it. It never
refuses the run, as a citation from a session that is not due does.

Phase two takes its cut from the order less the sessions phase one held back. It holds the cut's
series rows `FOR UPDATE`, in name order, as today, and only then reads the journal and the
citations. A session of the cut it finds held means the store changed between the phases. Nothing
is written (`errRetainChanged`), and the run is run again. A session phase one held back and phase
two finds settled stays for the next run.

### 4. The summary line, the notes and the exit

The line keeps every member, in its place and with its meaning, and gains two at its end:

```
store retain: summary removed=<n> receipts=<n> payloads=<n> kept=<n> unacknowledged=<n> window=<n> scope=<n> empty=<n> operator=<n> limit=<n> due=<n> deferred=<n> group=<n> read=<bounded|whole> unsettled=<n> overdue=<n>
```

- `unsettled` is the number of sessions held back: those holding the receipt of an unsettled key,
  and the due sessions such a session cites. It counts sessions, not keys.
- `unsettled` is not in `kept`, as `due` and `deferred` are not: each counts sessions past
  retention under an acknowledgment that the run left.
- `deferred` keeps its meaning: sessions the limit took and left again for a citer the limit left.
  A held session is counted in `unsettled` alone, never also in `due` or `deferred`.
- `overdue` is the number of held sessions that make the run exit 4: those held more than 7 days
  past their due date, and those held because an answer does not read. It is never more than
  `unsettled`.
- For a parser: the line is byte for byte today's up to the end of `read=`, and gains
  ` unsettled=<n> overdue=<n>` after it. A job that reads `name=value` pairs gains two members. A
  job that matches the whole line, or anchors after `read=`, must accept them. The filesystem
  kind's `gateway retain` prints the same line.

**Notes.** Each held session is named with its key, in the words the pending refusal of
`remove-scope` and `rotate` already uses (`pendingWords`, `go/action_space_pg.go:275`), with the
session in place of what the key is to be settled before:

```
store retain: action key <key> is pending in the action journal of scope identifier <scope>: it is uncertain, and no read-back in the store resolves it; settle it before session <session> is removed
store retain: session <session> is held back with session <session>, which cites it
```

A key dispatched without an answer is named in the same form, with the reason those commands
give, and the run says that no session is held back for it. Notes are capped at 20 for each
reason, then one note counts the rest, as for the other reasons (`retainNoteCap`).

**The exit.** 0 while every held session is within 7 days of its due date: the later of its
seal's time and its acknowledgment's, plus the window. 4 once a session has been held back more
than 7 days past its due date, or an answer does not read; each is named, with what a person can
do (§9). 7 days was the least window before engine version 68, and a caller that retries does so
well inside it. A journal read that fails fails the run: exit 1, nothing removed, and never read
as "no keys".

Exit 4 then has three causes, each with its member: `operator>0`, a session kept for a person
(ADR-0048, amendment, §3.3); `group>0`, a `--limit` smaller than every citation group; and
`overdue>0`, a key that needs a person (§9). A job tells them apart by those members, not by the
notes, which are capped.

### 5. The filesystem kind

The same gap is there, and the same rule applies, built in the same change: the two kinds do the
same (ADR-0086). `gateway retain` runs with the gateway stopped and reads every receipt
(`read=whole`). It reads the action journal of each scope identifier that holds a due session,
in the store, as `pendingScopedKeys` reads it. The candidates are the receipts it has read
already. The held sessions, the order, the line, the notes and the exit are those of §3 and §4.

### 6. Receipts of no scope

An action of no scope is admitted only into a session of no scope (ADR-0054 §1, step 19).
Retention never removes a session of no scope, and refuses or keeps one of several
(`go/retain.go:804–817`). So the journal of no scope holds no key whose answer is in a session a
run would remove, and no run reads it. A store whose receipts are all of no scope removes nothing,
reads no journal, and prints `unsettled=0`.

### 7. One rule for the three commands

- **The same rule and words.** Retention holds back by the rule `remove-scope` and `rotate`
  refuse by (`pgScopeActionsPending`, `pendingScopedKeys`), and reuses their wording (§4).
- **Decided: a key whose evidence was removed under a record is retired.** It stops counting as
  pending for `remove-scope` and `rotate` where both of these hold:
  - the session of the key's action receipt is recorded as removed, by one of the two kinds of
    record a verifier reads (SPEC.md §1.3a, "A removed session", and §3i):
    - where no record under a removal key names the session, a session-removal record that loads
      under the walk's keys, as these commands read the records (`scanRecords`). It is read by
      step 4's rule (`removalOf`): the signature and final count of the seal the registry holds,
      under the seal's key or one the walk reached after it, and the record's scope digested to
      the seal's where the seal names one;
    - where records under a removal key (ADR-0092) name the session, those alone, and only where
      every one of them holds. They are held to the judgment by which retention and
      `remove-scope` already accept them for a session (`keyedReading.judgeSession`, through
      `removedUnder` and `removedInScope`; `go/remove_scope.go:311`), not to a second one. With
      the operator journal, a record holds only within the removal range of a run under its key,
      and only under the statement that run lies in (`runOf`, `go/removal_key.go:841`). A record
      under a stated removal key that is not the one in force for it, or one that no entry of the
      journal holds, retires nothing, and beside records that hold it keeps them from retiring
      the key too ("Several records naming one session"). A line whose signature verifies under
      no stated removal key is not such a record, and retires nothing either;
  - and no row of `gateway.series` holds that session (on the filesystem kind, no session
    directory).

  Three points are stricter than a verifier's reading, so that no record of another scope
  identifier retires a key (`recordedRemoved`, `go/action_key_retired.go:105`):
  - the scope identifier the record names is the journal's own, byte for byte, beside its digest
    to the seal's. A seal of a form that names no scope would otherwise let a record of another
    scope identifier retire the key;
  - a session whose seals conflict is never recorded as removed;
  - a key of the journal of no scope identifier is never retired. No session of no scope is
    removed under a record (§6), so `rotate` still refuses for such a key.

  On the filesystem kind this rule concerns `gateway remove-scope` alone. That kind's
  `gateway store rotate` reads no action journal and carries the takes alone, so it holds back for
  no key and has nothing to lift.

  A session recorded as removed whose rows a cut-off run left (`finish`) still holds its receipts.
  Its keys are judged as before until the next run removes its rows. Each retired key is named in
  a note: `action key <key> ... can no longer be read back: its action's session <session> was
  removed under a removal record; it does not hold back this command`.
- **What it protects, and what it does not.** The identical request is refused for good: at its
  evidence, or at its citations where they named receipts now gone. While the key's journal entry
  stays, a request under the key with other citations has another fingerprint. It is refused
  `action-key-conflict` (`reserveEntry`, `go/action_space_pg.go:461–491`). So retention, which
  leaves the journal, opens no second dispatch. A scope's removal and a rotation do. A request
  resolves its citations before it reads its key (`go/act.go:252–255`, then `:522`). Where the
  entry is gone, a request under the same key, citing receipts the store holds, meets no entry. It
  is a first reservation, and it may dispatch.
  - After `remove-scope`, which deletes the scope's journal with its sessions
    (`go/store_remove_scope.go:548–556`), that is the scope's design: a scope re-created under the
    same identifier starts with no keys (ADR-0054, "Removal"). Re-creating it is an operator's
    decision.
  - After `gateway store rotate`, the new database holds the old one's takes and first-scope index,
    and no key's entry, attempt or answer (`go/store_rotate_actions_pg.go:151`; ADR-0086, decision
    8). A retired or abandoned key may dispatch again there under new citations, as a settled key
    may today. The filesystem kind's rotation reads no journal and carries the takes alone, so
    this is already true there of every key.
- **Decided: that second dispatch is stated, not prevented.** A scope's removal already starts all
  its keys again by design, and a removed scope begins again only by an explicit decision. What
  changes is that a key of unknown outcome no longer blocks the removal or the rotation. The note
  that names each retired or abandoned key is the operator's warning. The guide must tell the
  operator: before the scope identifier is used again, or the new database serves, check the
  target of each named key, through the write source itself, for whether its write took effect. A
  caller that sends the key again may write twice.
- **Not taken: carry retired and abandoned keys forward as closed keys.** The new database would
  hold each such key's entry with a closing mark, and `/act` would answer a request under it with a
  refusal of its own, sending nothing. The cost:
  - a new state of an entry, and its carry, on this kind;
  - a new refusal on `/act`, a change to the codes callers read;
  - the same on the filesystem kind, whose rotation carries the takes alone, to keep the two kinds
    equal;
  - an answer that differs from a settled key's, which a rotation does not carry either (ADR-0086,
    decision 8).

  For `remove-scope`, keeping keys past the scope would undo ADR-0054's "starts with no keys".
- **Still pending:** a key whose session is gone with no removal record that verifies, or with a
  record under a removal key that the judgment refuses (damage, or a hand edit): fail closed, as
  today. A key dispatched without an answer is not changed by this.
- From this change on, retention removes S only once its key is settled or abandoned, but for
  §2's stated limit. So this rule concerns keys settled before both their sessions went, an answer
  that raced a removal, and sessions removed before this change (§8).

### 8. Sessions removed before this change

No remedy restores such a key. Its retry stays refused at its evidence, and the caller learns the
outcome from the target itself. §7 lifts the refusals of `remove-scope` and `rotate`
and names each key. Retention names no such
key, since it holds nothing back for it.

### 9. A key that never settles

**Today, nothing settles or abandons a key** except the original caller's retry by key. It needs
the same issuer and subject (`go/action_execution.go:446`), the request's citations still in the
store, and the binding's read-back still configured. `gateway journal compact`, on the filesystem
kind, keeps every uncertain entry. The PostgreSQL kind has no compaction.

**Scenario.** A deployment keeps sessions one day past acknowledgment. A caller's write times out
and is answered uncertain in session S. The caller is then retired, or the write source never
answers again, or the tool declares no read-back. Under this record S is held back from its due
date on. Each run names the key. From day 8 each run exits 4.

| Option | What ends a hold | Longest hold | Who acts | Cost | Risk |
|---|---|---|---|---|---|
| **A. Hold forever, report by name** | the key settling | none | nobody can | none beyond §1–§4 | a session never removed, held past its window for as long as the key lasts; `remove-scope` and `rotate` stay refused by the same key |
| **B. An explicit abandonment** | the key settling, or an operator's command | until a person acts | an operator, with the migration login | a migration, a command on each kind, an operator-journal entry kind (SPEC.md §3f, ADR-0056 §4, both verifiers and their vectors) | a person abandons a key whose read-back would have shown the write took effect; the caller never learns it |
| **C. A bound, then removal** | the key settling, or a configured age past the due date | the bound | nobody | an engine version for the member; §7 becomes required; the run's entry names no key without a new member | evidence removed without a person's decision; a caller that retries after the bound learns nothing |

**Sketch of B.** `gateway store abandon-action-key --scope <identifier> --key <key> --by <label>`
(and `gateway abandon-action-key --config` on the filesystem kind, the gateway stopped), as the
migration login acting as the owner, under the migration's lock tried. Refused where the key is
not pending, where its marker is held by a live instance within its bound (`actionHeldBound`,
`go/act_pg.go:473`), and where the scope holds no such key.

- **What it matches.** An abandonment names the key's entry and the state it abandons, never the
  key alone.
  - A key answered uncertain is named by its entry and the SHA-256 digest of its answer's bytes.
    An answer that does not read can be abandoned the same way.
  - A key dispatched without an answer has no answer to digest. It is named by its entry and its
    last begun attempt: the attempt's number, and on the PostgreSQL kind the holder and the time
    written of its `gateway.action_attempts` row. On the filesystem kind a marker under no delegation
    holds the number alone (`go/action_journal.go:563–565`), so the number is all there is to name.
  - A key counts as abandoned only while its state is the one named. An answer written later, or
    another attempt, matches no abandonment, and the key is judged as before. So an abandonment
    never carries over to a later state of the key.
  - Nor does it carry over to a scope re-created under the same identifier, where the same key
    from the same caller has the same entry name (`actionNamespaceIn`, `go/act_scope.go:315`). On
    the PostgreSQL kind the rows go with the scope (below). On the filesystem kind an abandonment
    followed in the operator journal by a removal of its scope counts for nothing, since a first
    attempt there can match the old one byte for byte.
- **On the PostgreSQL kind** it writes, in one transaction, a row of a new table (migration 0021; this record first said 0020, which the index took)
  and an operator-journal entry of a new kind naming the same: the scope, the entry, and the answer
  digest or the attempt. The table has forced row security by scope, as the action tables do. A
  check constraint allows exactly one of the two forms. It has no write grant to the run-time role;
  the run-time role holds `SELECT` alone, under the table's row security by scope, as on
  `gateway.removal_records`, because `store rotate` reads the old database as the run-time login
  and must read the scope's abandonments there (decided by the maintainer after this record was
  first written). The row is the authority (§10). `remove-scope` deletes the scope's rows of it in its
  transaction, with the scope's journal (`go/store_remove_scope.go:548–556`), and counts them with
  the other rows it holds (`:693–696`). A rotation reads them, names each key abandoned in its note, and does not carry them, as it
  carries no entry.
- **On the filesystem kind** nothing in the store is beyond the serving process. It holds the
  signing key and can write the store, the operator journal included. The abandonment is the
  operator-journal entry alone, matched as above. It counts where the journal's chain and its
  signature hold, and no removal of its scope follows it there. A serving process could write one: that is a limit of this kind, stated. It is
  the trust this kind already places in the serving process for every record it signs. The
  removal key, which no serving instance opens (ADR-0092), would be beyond it. But ADR-0092 keeps
  that key to session-removal records and their run's entry, and widening it needs its own
  record.
- **The entry** is signed by the signing key in force, as `remove-scope`'s entry is. ADR-0092 keeps
  the removal key to retention's records and entry. From then the three commands read the key as
  abandoned, and name it in a note. `/act` does not change: a retry while the evidence is still
  there reads back as before.
- **Sub-choices:** whether an approval record is required (an `--approval` file whose digest the
  entry names, as ADR-0085 lets a policy require one); and whether the table alone, with no
  journal entry, is enough on the PostgreSQL kind (no format change, a weaker trail).

**Decided: A's reporting with B, and C not now.** The maintainer chose it among the three.

- B is the operator's explicit resolution that ends a hold.
- B also clears what no hold can help: a key dispatched without an answer that blocks
  `remove-scope` and `rotate`. C cannot, since such a key holds no session.
- B keeps the decision with a person and leaves a signed trail of it.
- C can follow if a deployment must remove within a fixed time with no person: as a member, or as
  a scheduled run of B over keys held past an age.
- First build without a required approval record. On the PostgreSQL kind the table is the
  authority, so that an instance cannot abandon a key (§10).

**What comparable practice does.** A records-management legal hold suspends disposal with no end
date, until a person with the authority releases it, and the release is logged: A with B. A
PostgreSQL prepared transaction holds its locks until an operator runs `COMMIT PREPARED` or
`ROLLBACK PREPARED`, and operators watch the age of `pg_prepared_xacts`: B, with an age warning
as in §4. A PostgreSQL replication slot keeps write-ahead log for an absent consumer with no
bound by default, and `max_slot_wal_keep_size` was added as an opt-in bound past which the slot is
given up: C, opt-in, added after unbounded holds filled disks. In-doubt distributed transactions
are resolved by an administrator's recorded heuristic decision: B.

### 10. Threats and failure cases

The change needs a security review before release, because it changes what retention removes.

1. **A key kept uncertain on purpose, to keep data past its window.** A caller can do it by never
   retrying, and a write source by never answering a write. Its session stays, and so does every
   due session its action cited, and what they cite in turn. The hold stays inside one scope: an
   action cites only receipts of its own scope (ADR-0054, step 15). It can still hold back
   sessions holding other callers' receipts in that scope. Under the decision the hold has
   no time bound. It is named every run, the run exits 4 from day 8, and an abandonment ends it.
   Under C it is bounded.
2. **A session never removed**, where nobody settles or abandons its key. Its payloads stay with
   it. `remove-scope` and `rotate` stay refused by the same key.
3. **A forged settlement.** A settlement is a read-back that passes the ladder under the walk's
   keys. A serving instance holds the signing key and can sign one, as it can sign any receipt:
   that is today's trust in the instances, unchanged.
4. **A forged abandonment.** The run-time login holds `INSERT` on the action tables and on the
   operator journal, and instances hold the signing key. So on the PostgreSQL kind an abandonment
   counts only from the owner-written table, which the run-time login can read, under row security
   by scope, and cannot write (no `INSERT`, `UPDATE` or `DELETE`). The journal entry
   is the trail, not the authority. On the filesystem kind a serving process can write an
   abandonment (§9): a limit of that kind.
5. **A removal record as a settlement (§7).** The run-time login holds `SELECT` alone on
   `gateway.removal_records`, and a record counts only where it verifies under the walk's keys.
6. **Fail closed.** A journal read that fails fails the run with nothing removed. An answer that
   does not read (§1) holds back every due session of its scope, and the run exits 4. That
   includes an answer with no readable action receipt, and a place with no `sessionId` or
   `callIndex`, or a `sessionId` that is not a session name. An action receipt that does not verify
   leaves its key pending, so its session is held back.
7. **The bounded read's cost.** The journal of each scope with a due session, read twice a run.
   It grows with every key ever answered there. Without the index of §2, each such read also scans
   the attempts of every scope. The run is one call over every scope under one `--timeout`, so one
   scope of many keys can make the run remove nothing, of any scope; the index comes with this
   change, and `--scope` runs a large scope apart. One answer, at most 16 MiB, is held at a time.
8. **Starvation.** Held sessions leave the order before the cut (§3), so they never fill a run.
9. **A read-back racing a removal.** A held session is not removed. The failure on the citation's
   key (ADR-0094 §2.3) arises only where a key is abandoned, or bounded under C, while its retry's
   read-back runs. That retry is answered `action-reconciliation-unavailable` and writes no
   receipt, as today. An answer racing a removal is §2's stated limit.
10. **A hold written by the run-time login.** The run-time login can insert an entry and an
    uncertain answer whose place names any session of its scope: the insert checks only that the
    series is there (`recordAnswer`). Failing closed, retention then holds that session past its
    window, with the due sessions it cites. An answer that does not read holds every due session
    of the scope. This is a cost to retention, not only a question of trust: an instance, or
    whoever holds its login, can keep a scope's receipts past their window. It stays inside the
    scope, is named by entry every run, counts in `overdue` from day 8, and ends with an
    abandonment, which that login cannot write on the PostgreSQL kind. The same login can already
    stop a run today, by a receipt of a session not due that cites a due one (ADR-0048, amendment,
    §3.6).
11. **Exit 4 from any caller.** A caller with write access reaches exit 4 in 7 days with no fault
    in the store. One uncertain answer through a tool whose binding declares no read-back is
    enough, since such a key never settles. Exit 4 is shared with a session kept for a person
    (`operator>0`) and with a `--limit` too small (`group>0`). A job tells them apart by the
    members of the summary line (§4). A job that reads every exit 4 as one cause lets one
    caller's key hide a session kept for a person. Each such key needs an abandonment, and until
    then each run exits 4.

### 11. Test obligations

Each on the PostgreSQL kind; those marked (fs) on the filesystem kind too.

1. (fs) An uncertain key in a due session, with no read-back: the session is held back and named
   in the pending form; `unsettled=1`; the other due sessions go; exit 0; the held session's rows,
   citation rows, payloads and journal rows are unchanged.
2. (fs) A read-back in another session that resolves it, both due: both go; then, with §7,
   `remove-scope` and `rotate` are not refused by the key, and name it.
3. A read-back that names the action but does not resolve it (another key, contract or scope, or
   one that fails the ladder): the session is held back.
4. (fs) A held session that cites a due session: both held back, counted in `unsettled` and not in
   `deferred`; a `--limit` cut skips them and takes the next sessions; where every due session is
   held back, `removed=0` and `group=0`.
5. A read-back committed between phase one and phase two: nothing is written for its session in
   that run, and the next run removes it.
6. A session of phase two's cut found held under the lock (a test hook writes the answer):
   `errRetainChanged`, nothing written, the run run again.
7. (fs) An answer that does not read, in each form: bytes that do not parse; no `receipt`,
   `action` or `delivery` object; a place with no `sessionId`, with no `callIndex`, or with a
   `sessionId` that is not a session name. Each time every due session of its scope is held back,
   the entry is named, `overdue` counts them, and the run exits 4.
8. A key dispatched without an answer: named; no session held back for it.
9. `read=whole`, on a store whose marker is not set, with a read-back written before schema 19:
   the outcomes of 1 to 4.
10. A scope whose journal holds no entry: no journal statement beyond the probe, read from the
    server's own counts, as `go/entries_scope_index_pg_test.go` reads them.
11. (fs) A store whose receipts are all of no scope: no journal read; `unsettled=0`.
12. (fs) The summary line: every existing member unchanged, `unsettled=<n> overdue=<n>` last; the
    guide's fixed line and every test that matches it changed with it.
13. (fs) Exit 4 and `overdue=1` once a held session is more than 7 days past its due date, and
    exit 0 and `overdue=0` a second before it, on an injected clock. A run that exits 4 for
    `operator>0` alone prints `overdue=0`.
14. With §7: a key whose session is gone with no removal record that verifies stays pending for
    `remove-scope` and `rotate`. A key whose session a verifying record names while its series row
    is still there (a cut-off run) stays pending until the rows go, and is then retired and named.
15. With B: the run-time login cannot write an abandonment; an abandonment of a settled or unknown
    key is refused; after one, retention removes the session and `remove-scope` proceeds; a key
    whose marker a live instance holds is refused. An abandonment by answer digest stops matching
    once the answer differs. One by attempt stops matching once an answer is written or another
    attempt begins. After `remove-scope` and the scope's re-creation, the same key from the same
    caller matches no earlier abandonment: on the PostgreSQL kind because `remove-scope` deletes
    the scope's abandonment rows in its transaction, and on the filesystem kind, for a key
    dispatched without an answer at attempt 1, because the removal's journal entry follows the
    abandonment's.
16. An answer committed after phase two read the journal, by a test hook before the delete: the
    session is removed, and `remove-scope` then names the key as retired (§2's stated limit).
17. With migration 0020, one scope's journal read touches that scope's attempts alone, read from
    the server's own counts, as test 10.
18. With §7: after `remove-scope` and after `rotate`, each retired or abandoned key is named in
    the command's notes.
19. (fs) With §7, under a removal key: a key whose session a run under the removal key removed is
    retired and named by `remove-scope`, and on the PostgreSQL kind by `rotate`. Beside the run's
    record, a record naming the session under a removal key stated after the run, which no run
    wrote, or a copy of the run's record past the journal's entry that holds it, keeps the key
    pending for each.

### 12. Mutants worth running

One each, in a scratch copy:

1. Every key read as settled: test 1 fails.
2. A read-back matched by name alone, the ladder and `reconciliationMatches` skipped: test 3 fails.
3. The held sessions left in the order for the limit's cut: test 4 fails.
4. A held session's citations not followed: test 4 fails.
5. An answer whose place has no `sessionId` or `callIndex` passed over, as `pgScopeReadBacks`
   passes over it, instead of holding its scope: test 7 fails.
6. Phase two not finding the holds again under the lock: test 6 fails.
7. With §7, a session gone with no record taken as removed: test 14 fails.
8. With B, an abandonment counted from the operator journal alone: test 15 fails.
9. With §7, a key retired while a series row still holds its session: test 14 fails.
10. With B, an abandonment matched on the entry alone, its answer's digest or attempt not
    compared: test 15 fails.
11. With §7, a record under a removal key taken as removed by its scope alone, the judgment
    (`judgeSession`) skipped: test 19 fails.

### Consequences

- Good, because a key answered uncertain stays settleable for as long as it is unsettled, on a
  window of one day as on one of thirty.
- Good, because the hold is visible by key in every run, and the run exits 4 when it lasts.
- Good, because a run still reads no receipt beyond what it removes and its citers.
- Good, with §7, because a scope can be removed, and a store rotated, after retention took a
  settled key's sessions.
- Bad, because a session can stay past its window with no time bound, until a key settles or an
  operator acts.
- Bad, because each run reads the journal of each scope it removes from, which grows with every
  key ever answered there.
- Bad, because the summary line gains two members, which every parser must accept.
- Bad, because a retired or abandoned key may dispatch again once its scope is re-created or the
  store rotated. The notes name each such key, and the guide tells the operator to check its
  target first.
- Bad, because on the filesystem kind an abandonment has no authority beyond the serving process.
- Revisit when the action journal on this kind is compacted, or when a deployment needs removal
  within a fixed time with no person (C).

### Not established

- **A key dispatched without an answer is not protected.** Its retry must cite the receipts the
  first request cited, and the journal does not say which. Once one of them is removed, the retry
  is refused at its citations, and the key stays pending for `remove-scope` and `rotate`. Holding
  every due session of its scope was weighed and not taken: one stuck key would stop its whole
  scope's retention. Recording the cited sessions with the reservation would cover it, and needs
  its own record.
- **An answer written more than a window after its receipt** is not covered: a run could remove
  the session first. The write path does not allow such a delay in practice.
- **An answer that commits after phase two read the journal** can name a session the run
  removes (§2, "Races"). Not prevented: a row lock there needs an `UPDATE` grant on
  `gateway.series` for the run-time login. §7 names such a key once its session is gone.
- **A key whose binding declares no read-back** can never settle, so its hold protects nothing.
  Telling such a key apart needs the recovery it was answered under, and the journal holds that
  only inside its fingerprint (`actionFingerprintWith`, `go/action_execution.go:211`).
- The journal read's time on a scope of many keys is not measured.

## More information

- Issue #839 (this record); #829 and ADR-0094 (the bounded read, corrected here at §2.3); #351
  (the retry's evidence check).
- ADR-0048 (retention; amendment §2 the least window, §3.3 kept for a person, §3.6 the closure
  over citations); ADR-0054 (`/act` takes a scope; "Removal"); ADR-0056 §4 (operator-journal
  kinds); ADR-0072 (retain beside live instances); ADR-0085 (approval records); ADR-0086 (the
  action journal on this kind; decisions 8 and 9, slice 5); ADR-0092 (the removal key).
- `docs/postgresql-store.md`: "Schema version 19", "A scheduled run" and "Rotating the store", to
  change with the build; `docs/design/action-reconciliation.md`.
