---
status: proposed
date: 2026-12-26
deciders: maintainer
---

# `gateway store retain` and `gateway retain` hold back a session whose uncertain action key is not settled

> **Summary.** A retention run no longer removes a session that holds the receipt of an action
> answered uncertain, while no read-back in the store resolves its key. It holds that session
> back, with each due session it cites, until the key settles or an operator abandons it. Held
> sessions leave the run's order before the `--limit` cut, so they never use up a run. The
> summary line gains one member at its end, `unsettled=<n>`; every other member keeps its place
> and meaning. Each hold is named by its key, and a run exits 4 once a session has been held more
> than 7 days past its due date. The rule is the one `gateway store remove-scope` and `gateway
> store rotate` refuse by, in the same words. On the PostgreSQL kind it reads the action journal
> of each scope that holds a due session, and no receipt beyond what the run reads today. The
> filesystem kind's `gateway retain` takes the same rule. Two parts are proposed for the
> maintainer's word: a key whose action receipt's session a removal record names stops counting
> as pending for scope removal and rotation (§7), and a command that abandons a key that will
> never settle (§9). Corrects ADR-0094 §2.3 on what a retry does after the removal. Amends
> ADR-0048 (amendment, §3.6), ADR-0086 (slice 5) and ADR-0094 §7.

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
- **An answer that does not read** concerns sessions the run cannot name. Every due session of
  its scope is held back, the entry is named, and the run exits 4.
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
due session, read in each phase. At a few thousand keys that is a few thousand rows of entries,
attempts and answers, most answers a few kilobytes, twice a run. The journal on this kind is not
compacted (ADR-0086, decision 8), so this read grows with every key ever answered in the scope.
`gateway.action_attempts` has no index that leads with the scope, so its read scans the table, of
every scope. At a few thousand rows that costs nothing. No schema change or index is needed at
this size. An index on `action_attempts (scope)` is the change once the table reaches hundreds of
thousands of rows. `--timeout` bounds the whole call, as before.

**Races.** Retention runs beside serving instances (ADR-0072). What an instance can change moves a
key one way only: a read-back that commits during a run settles a key, and no receipt is written
into a sealed session. So a run holds back at least what it must. Where a key's read-back commits
after phase one has read, its session stays held for this run and goes in the next.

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

The line keeps every member, in its place and with its meaning, and gains one at its end:

```
store retain: summary removed=<n> receipts=<n> payloads=<n> kept=<n> unacknowledged=<n> window=<n> scope=<n> empty=<n> operator=<n> limit=<n> due=<n> deferred=<n> group=<n> read=<bounded|whole> unsettled=<n>
```

- `unsettled` is the number of sessions held back: those holding the receipt of an unsettled key,
  and the due sessions such a session cites. It counts sessions, not keys.
- `unsettled` is not in `kept`, as `due` and `deferred` are not: each counts sessions past
  retention under an acknowledgment that the run left.
- `deferred` keeps its meaning: sessions the limit took and left again for a citer the limit left.
  A held session is counted in `unsettled` alone, never also in `due` or `deferred`.
- For a parser: the line is byte for byte today's up to the end of `read=`, and gains
  ` unsettled=<n>` after it. A job that reads `name=value` pairs gains one member. A job that
  matches the whole line, or anchors after `read=`, must accept it. The filesystem kind's
  `gateway retain` prints the same line.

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

### 5. The filesystem kind

The same gap is there, and the same rule applies, built in the same change: the two kinds do the
same (ADR-0086). `gateway retain` runs with the gateway stopped and reads every receipt
(`read=whole`). It reads the action journal of each scope identifier that holds a due session, in the store, as
`pendingScopedKeys` reads it. The candidates are
the receipts it has read already. The held sessions, the order, the line, the notes and the exit
are those of §3 and §4.

### 6. Receipts of no scope

An action of no scope is admitted only into a session of no scope (ADR-0054 §1, step 19).
Retention never removes a session of no scope, and refuses or keeps one of several
(`go/retain.go:804–817`). So the journal of no scope holds no key whose answer is in a session a
run would remove, and no run reads it. A store whose receipts are all of no scope removes nothing,
reads no journal, and prints `unsettled=0`.

### 7. One rule for the three commands (proposed, for the maintainer's word)

- **The same rule and words.** Retention holds back by the rule `remove-scope` and `rotate`
  refuse by (`pgScopeActionsPending`, `pendingScopedKeys`), and reuses their wording (§4).
- **Proposed: a key whose evidence was removed under a record stops counting as pending** for
  `remove-scope` and `rotate`. The key's uncertain answer names an action receipt in a session
  that the store's removal records name as removed, a record that verifies under the walk's keys
  as these commands read the records today (`scanRecords`). Each such key is named in a note:
  `action key <key> ... can no longer be read back: its action's session <session> was removed
  under a removal record; it does not hold back this command`.
- **Why it is safe.** Its retry is refused at its evidence, so the refusal can never be lifted, and
  it protects nothing. No second dispatch follows. After a scope's removal the scope's keys start
  again, and a retry cites receipts that are gone, so it is refused at its citations. After a
  rotation the new database holds none of the old receipts, and a retry is refused there in the
  same way (ADR-0086, decision 8).
- **Still pending:** a key whose session is gone with no removal record that verifies (damage, or a
  hand edit): fail closed, as today. A key dispatched without an answer is not changed by this.
- From this change on, retention removes S only once its key is settled or abandoned. So this rule
  concerns keys settled before both their sessions went, and sessions removed before this change
  (§8).

### 8. Sessions removed before this change

No remedy restores such a key. Its retry stays refused at its evidence, and the caller learns the
outcome from the target itself. §7, if taken, lifts the refusals of `remove-scope` and `rotate`
and names each key. Without §7, only an abandonment (§9) would lift them. Retention names no such
key, since it holds nothing back for it.

### 9. A key that never settles (open: the maintainer's choice)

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
(and `gateway abandon-action-key --config` on the filesystem kind), as the migration login acting
as the owner, under the migration's lock tried. Refused where the key is not pending, where its
marker is held by a live instance within its bound (`actionHeldBound`, `go/act_pg.go:473`), and
where the scope holds no such key. It writes, in one transaction, a row of a new owner-only table
(migration 0020; no grant to the run-time role) and an operator-journal entry of a new kind,
naming the scope, the key's entry and the digest of its answer. The entry is signed by the key in
force, or by the removal key where `retention.removalKey` is set. From then the three commands read
the key as abandoned, and name it in a note. `/act` does not change: a retry while the evidence is
still there reads back as before. Sub-choices: whether an approval record is required (an
`--approval` file whose digest the entry names, as ADR-0085 lets a policy require one); and
whether the table alone, with no journal entry, is enough (no format change, a weaker trail).

**Recommendation: A's reporting with B, and C not now.**

- B is the operator's explicit resolution that ends a hold.
- B also clears what no hold can help: a key dispatched without an answer that blocks
  `remove-scope` and `rotate`. C cannot, since such a key holds no session.
- B keeps the decision with a person and leaves a signed trail of it.
- C can follow if a deployment must remove within a fixed time with no person: as a member, or as
  a scheduled run of B over keys held past an age.
- First build without a required approval record. The table is the authority, so that an instance
  cannot abandon a key (§10).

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
   sessions holding other callers' receipts in that scope. Under the recommendation the hold has
   no time bound. It is named every run, the run exits 4 from day 8, and an abandonment ends it.
   Under C it is bounded.
2. **A session never removed**, where nobody settles or abandons its key. Its payloads stay with
   it. `remove-scope` and `rotate` stay refused by the same key.
3. **A forged settlement.** A settlement is a read-back that passes the ladder under the walk's
   keys. A serving instance holds the signing key and can sign one, as it can sign any receipt:
   that is today's trust in the instances, unchanged.
4. **A forged abandonment.** The run-time login holds `INSERT` on the action tables and on the
   operator journal, and instances hold the signing key. So an abandonment must count only from
   the owner-only table, which the run-time login cannot write. The journal entry is the trail, not
   the authority.
5. **A removal record as a settlement (§7).** The run-time login holds `SELECT` alone on
   `gateway.removal_records`, and a record counts only where it verifies under the walk's keys.
6. **Fail closed.** A journal read that fails fails the run with nothing removed. An answer that
   does not read holds back its scope's due sessions. An action receipt that does not verify
   leaves its key pending, so its session is held back.
7. **The bounded read's cost.** The journal of each scope with a due session, read twice a run.
   It grows with every key ever answered there. A caller with many keyed actions in one scope makes
   the read longer, within `--timeout`. Memory is bounded by a page of answers.
8. **Starvation.** Held sessions leave the order before the cut (§3), so they never fill a run.
9. **A read-back racing a removal.** A held session is not removed. The failure on the citation's
   key (ADR-0094 §2.3) arises only where a key is abandoned, or bounded under C, while its retry's
   read-back runs. That retry is answered `action-reconciliation-unavailable` and writes no
   receipt, as today.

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
7. An answer that does not read: every due session of its scope held back, the entry named,
   exit 4.
8. A key dispatched without an answer: named; no session held back for it.
9. `read=whole`, on a store whose marker is not set, with a read-back written before schema 19:
   the outcomes of 1 to 4.
10. A scope whose journal holds no entry: no journal statement beyond the probe, read from the
    server's own counts, as `go/entries_scope_index_pg_test.go` reads them.
11. (fs) A store whose receipts are all of no scope: no journal read; `unsettled=0`.
12. (fs) The summary line: every existing member unchanged, `unsettled=<n>` last; the guide's
    fixed line and every test that matches it changed with it.
13. (fs) Exit 4 once a held session is more than 7 days past its due date, and 0 a second before
    it, on an injected clock.
14. With §7: a key whose session is gone with no removal record that verifies stays pending for
    `remove-scope` and `rotate`.
15. With B: the run-time login cannot write an abandonment; an abandonment of a settled or unknown
    key is refused; after one, retention removes the session and `remove-scope` proceeds; a key
    whose marker a live instance holds is refused.

### 12. Mutants worth running

One each, in a scratch copy:

1. Every key read as settled: test 1 fails.
2. A read-back matched by name alone, the ladder and `reconciliationMatches` skipped: test 3 fails.
3. The held sessions left in the order for the limit's cut: test 4 fails.
4. A held session's citations not followed: test 4 fails.
5. An answer that does not read taken as settled: test 7 fails.
6. Phase two not finding the holds again under the lock: test 6 fails.
7. With §7, a session gone with no record taken as removed: test 14 fails.
8. With B, an abandonment counted from the operator journal alone: test 15 fails.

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
- Bad, because the summary line gains a member, which every parser must accept.
- Revisit when the action journal on this kind is compacted, when its tables reach hundreds of
  thousands of rows, or when a deployment needs removal within a fixed time with no person (C).

### Not established

- **A key dispatched without an answer is not protected.** Its retry must cite the receipts the
  first request cited, and the journal does not say which. Once one of them is removed, the retry
  is refused at its citations, and the key stays pending for `remove-scope` and `rotate`. Holding
  every due session of its scope was weighed and not taken: one stuck key would stop its whole
  scope's retention. Recording the cited sessions with the reservation would cover it, and needs
  its own record.
- **An answer written more than a window after its receipt** is not covered: a run could remove
  the session first. The write path does not allow such a delay in practice.
- The journal read's time on a scope of many keys is not measured.

## More information

- Issue #839 (this record); #829 and ADR-0094 (the bounded read, corrected here at §2.3); #351
  (the retry's evidence check).
- ADR-0048 (retention; amendment §2 the least window, §3.6 the closure over citations); ADR-0054
  (`/act` takes a scope; "Removal"); ADR-0056 §4 (operator-journal kinds); ADR-0072 (retain beside
  live instances); ADR-0085 (approval records); ADR-0086 (the action journal on this kind; decision
  8, slice 5).
- `docs/postgresql-store.md`: "Schema version 19", "A scheduled run" and "Rotating the store", to
  change with the build; `docs/design/action-reconciliation.md`.
