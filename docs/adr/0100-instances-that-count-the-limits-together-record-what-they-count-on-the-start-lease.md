---
status: accepted; part 2 in force by its amendment of 2026-12-28
date: 2026-12-27
deciders: maintainer
---

# PostgreSQL instances that count the request limits together record what they count on the start lease, and an instance counting alone is accounted for by the others

> **Summary.**
>
> - **Part 1 (gateway #630), built.** Each row of the start lease records how its instance counts
>   the request limits: `off`, or, under `limits.shared`, one entry for each scope its
>   configuration's platforms serve, the scope's identifier and the limit values counted for it,
>   each by a digest (schema version 24, migration `0024_lease_shared_limits.sql`). A start in the
>   several-instances mode is refused, `instance-mismatch`, beside a live row of the other
>   `limits.shared`, beside a live row that counts a scope this instance serves by other values,
>   and beside a live row that records nothing. A re-read under `limits.shared` that adds a scope
>   writes its row first, and is refused where a live instance counts that scope by other values.
> - **Part 2 (gateway #629), in force from schema version 26 (migration
>   `0026_lease_limits_alone.sql`; amendment of 2026-12-28).** An instance that counts alone marks
>   its row, and the instances still sharing lease each scope's rate less the alone instances'
>   shares, never less than a floor of one instance's share, held lower beside a stale mark. The
>   mark covers an instance that can still write its row; one that cannot is held by the start lease's own rule, which stops it serving within
>   25 seconds. The bound and what the mark does not cover are in section 9; the amendment corrects
>   the schema version, the time a move takes to be accounted where a renewal is in flight, and the
>   room a sharing instance leases with, and replaces a strict rest, which could leave a scope
>   unleased and every instance alone, with a floor of one share, held so that beside a stale mark
>   the row adds no more than N shares (point 9).
> - **No engine version.** The rule holds from schema version 24 at every engine version.
> - **Amends** ADR-0061 (Consequences, "a stop-all change"; section 3, "Some instances alone"),
>   ADR-0064 §5 (an add's setup under `limits.shared`) and §11 (what a start compares), and
>   ADR-0091 §3 (the comparisons of a start).

## Context and problem statement

`admitBeside` (`go/store_pg_lease.go`) compares, beside live instances, the mode, the key id, the
authority, the reading of sessions, the key history and the engine version. It does not compare
`limits.shared` or the limit values. So an instance with `limits.shared: true` serves beside
instances without it, and instances under `limits.shared` with other values for a scope lease one
row of `gateway.limit_rates` under other intervals and bursts. The admitted rate is then bounded by
neither configuration's statement. ADR-0061 calls enabling the member, or changing a value, a
stop-all change, and held it by nothing (#630).

Separately, an instance counting alone (ADR-0061 §4) admits from its own bucket while the others,
which do not know it, keep leasing the whole shared bucket: up to k/N of the rate above the shared
bound for as long as it lasts (#629).

## Decision drivers

- No two live instances count one scope by two sets of values, and no live instance counts together
  beside one that does not.
- Fail closed: a live row whose counting is not known refuses a start.
- The comparison runs under the serialization the start lease already has (its transaction
  advisory lock), so two starts at once are not both admitted.
- A rolling re-read that adds a platform under `limits.shared` keeps working
  (`TestTwoPostgresInstancesDisagreeingServeAScopeWhereItIsNamed`): ADR-0064 lets a re-read add a
  scope with its own `limits.scopes` entry.
- A refusal names the instance and the scope, and never a limit value.
- A wrongly set mark admits less, never more.

## Considered options (part 1)

- **A1, one digest of the whole member, compared for equality.** Simple, the key history's shape.
  But a re-read that adds a scope changes it, so the row goes stale unless every such re-read
  rewrites it, and a third instance started from the new file during a rolling re-read is refused
  beside the instances on the old one. Worse, equal members are not equal counting where the
  instances serve different platforms: one serves scope X by the default, the other adds X at a
  re-read with an entry of its own, and the two count X two ways with no change of any start's
  comparison.
- **A2, the digest of the member's parts a re-read cannot change.** Leaves out `limits.scopes`,
  the values #630 names.
- **A3, one entry per served scope, compared on the scopes both instances serve.** Chosen.

## Decision outcome

Chosen option: "A3".

### 1. What a row records

`gateway.start_lease` gains `shared_limits text COLLATE "C"`, NULL-able, with no default, checked to
be `off` or the form below. Every take writes it, the takeover of an expired row and a new row's
take alike, in either mode, as it writes the engine version (ADR-0091 §2). A take that names none
is refused before it reads a row.

- **`off`**: the configuration has no `limits` member, or has it without `limits.shared: true`.
  Each such instance counts its own limits (ADR-0057), so its values are not recorded.
- **Under `limits.shared`**: `1` followed, for each scope key the configuration's platforms serve
  (each identifier, and `unscoped` where a platform is of none), in the order of the key digests,
  by a space and `<key digest>:<values digest>`:
  - the key digest is the first 16 bytes, in lowercase hex, of SHA-256 over
    `gateway limits scope 1`, a zero byte, and the key's bytes;
  - the values digest is the first 16 bytes, in lowercase hex, of SHA-256 over the canonical bytes
    (`canon`) of the object `{"form":"1","limited":L,…}`: `L` is whether the scope has an effective
    entry (its own `limits.scopes` entry, or `default`); where it has, the object carries the
    entry's `requestsPerMinute`, `burst` and `inFlight` that are given, and `perCaller` with the
    same three of its own where it is given, as `/posture`'s `limits` member spells them.

The members are what the shared count reads of a scope (`newSharedCount`, `newScope`,
`splitValues` in `go/limits_shared.go`): the rate and burst (the bucket, its batch and its
interval), the in-flight cap and the per-caller values (each split by N). `beforeScope` and
`total` are each instance's own (ADR-0061 §3, ADR-0057's amendment of 2026-12-22) and a re-read
changes them, so they are left out. A scope served unlimited is recorded too, so an instance that
serves it unlimited is never beside one that counts it.

**Canonical and versioned.** Each digest is of canonical bytes, so the file's member order and
spelling do not change it, and a scope's entry, its default, and the platforms that name it give
one value where their effective entry is one. The leading `1`, and `"form":"1"` inside each values
digest, name the form. A later release that adds a member the shared count reads adds it to the
object only where a configuration gives it: a configuration that does not keeps its digest, so
equal configurations stay equal; one that does gets another, so different ones are never equal
(short of a collision of 128 bits). A release that changes how the count reads a member already
covered writes form `2`, which no row of form `1` equals.

### 2. The comparison at a start

`admitBeside` compares, after the engine version (ADR-0091) and in the several-instances mode, the
start's record with each live row's:

- a row recording none (NULL), or a record that does not read as `off` or form `1`: refused,
  whatever this instance records, since how that instance counts is not known;
- `off` beside form `1`, either way round: refused, naming `limits.shared`;
- form `1` beside form `1`: refused where a key both list has two values digests, naming the scope
  (this instance's own identifier for the key) and the instance; a scope only one of them serves
  is not compared;
- `off` beside `off`: admitted.

The refusal reads, for the member:

> gateway instance `<holder>` serves the database counting the request limits together
> (limits.shared), and this instance counts each limit alone; every instance serving one database
> at once counts the limits one way: limits.shared is not set one instance at a time; stop every
> instance, and start them all with one limits member (ADR-0100)

(or the two reversed), and for a scope:

> gateway instance `<holder>` serves the database counting the requests of scope `"<scope>"`
> together by other limit values than this instance's (limits.shared); every instance serving one
> database at once counts a scope by one set of values: a limit value is not changed one instance
> at a time; stop every instance, and start them all with one limits member (ADR-0100)

It names no value and no digest. It is an operator's start refusal: the start's error on stderr,
and `gateway seal-open`'s, as every refusal beside live instances is; no caller reads it. It is
made under the lease's advisory lock, after the rows are read and before a row is taken, so of two
starts at once the second reads the first's committed row.

Rows that ran out are not compared (ADR-0035, decision 8). `gateway seal-open` records its
configuration's record, as it records its engine version, so it is admitted beside the instances
of its file. `gateway store rotate` takes the lease in the one-instance mode, refused beside any
live row first.

**A row recording none.** A row from before schema version 24 reads NULL. The migration runs with
every instance stopped and is refused while a row is live, and every take of this binary writes a
record, so no such row is live after it; only a row written outside the gateway can be. It is
refused whatever this instance records, with `limits.shared` or without: an instance without the
member beside one that counts together is the mismatch itself, and ADR-0091 refuses a row of
unknown version alike. (The alternative, admitting a start without `limits.shared` beside it, is
not taken: it would admit exactly the mixed state this record refuses whenever the unknown row
counts together.)

### 3. A re-read under `limits.shared`

Under `limits.shared` a re-read never changes a value of a scope that stays, nor `default` nor
`shared` (ADR-0057's amendment, `limitsInFlightBlind`): those are refused today, and stay so. It
may add a scope, with its own `limits.scopes` entry or by the default, and remove one (ADR-0064 §4).
Without a write, the row would then list what the instance served at its start, and a start or a
re-read elsewhere would compare against it.

- **An added scope.** Before its journal entry (so a refusal leaves nothing applied), the re-read
  takes the lease's advisory lock in a transaction on the kind's pool, fenced as every write of the
  instance is, reads the live rows, and refuses where another live row lists an added scope by
  other values; otherwise it writes its row as the union of what it serves and what it adds. The
  refusal is `an added scope could not be set up` (an existing reason; no journal or posture
  sentence changes), and stderr names the scope and the instance. A write that fails refuses the
  re-read the same way.
- **A removed scope** stays listed on the row until the instance stops: a listed scope the instance
  no longer serves can only refuse more, a start or an add elsewhere that counts it by other values,
  naming this instance. So a scope's values are not changed by removing it from every instance and
  adding it back with others: that stays a stop-all change. An instance that adds back a scope it
  served is refused where the values are other than the ones it listed.
- **A re-read refused after its write** leaves the added scope listed, the same way, until the
  instance stops.
- **Without `limits.shared`** a re-read writes nothing: the record is `off` for the instance's life.

So the documented stop-all change becomes a refused one: setting `limits.shared`, or changing a
limit value of a scope two instances serve, is refused at the start that would make it, and is
refused at a re-read as before. Adding a platform under `limits.shared` stays a rolling change, and
a third instance started from the new file is admitted beside instances on either file, since they
count every scope they share one way.

### 4. The schema

Migration 0024 is one `ALTER TABLE … ADD COLUMN` with its check. The definitions the start holds the
schema to gain the column and the check. The grants are unchanged: the run-time role holds UPDATE
on `gateway.start_lease` already, and a write of the record names the instance's own row
(`WHERE holder = $1`) and ends with the fence, so it commits only while that row is the instance's
and live. The table holds every instance's row under one login, so no grant can keep a write to one
row; that is unchanged (SECURITY.md).

### 5. Upgrade

A schema step, as every one: stop every instance, back up, `gateway store migrate`, start them all.
A gateway whose migrations end at 23 refuses a database at 24, at its start and at its migrate; this
gateway refuses a database at 23. There is no rolling upgrade across it, and none is needed: the
binary's rule applies at the first start after the migration.

## Part 2 (gateway #629): an instance counting alone, marked on its row

### 6. Is the proposal sound?

Partly. An instance counts alone when a refill fails other than by its row's lock, or a spent
scope's refill waited longer than 4 seconds (ADR-0061 §4). Two states are real:

- **R, it cannot lease in time but can write its lease row.** The refill runs on its own
  connection with a 2-second bound; the renewal on the lease's own connection with a 5-second
  bound. A database answering in 3 seconds, a refill connection refused for want of server
  connections, an error on `gateway.limit_rates` alone, or many scopes' leases queued past 4
  seconds, each leave the renewals succeeding. R can last indefinitely, and it is what the
  documented alert is about. The mark covers it.
- **U, it cannot reach the database at all.** It cannot write a mark. But it cannot renew either:
  the lease's rule (`keep`, `loss`) stops it serving once less than one renewal interval of its
  lease is certainly left, at most 25 seconds after its last renewal that took effect, and its row
  runs out 5 seconds or more after that. So U lasts at most 25 seconds per outage, and the mark
  cannot shorten it: the others would see a stale row only after 15 seconds and count it at their
  next recount, up to 10 seconds later.

An instance whose lease has run out is in neither: it has stopped serving (it stops with 5 seconds
of the lease left at least), its row is not live, and it is in neither N nor k.

### 7. The mark

- **The column** (schema version 26, a migration of its own; the amendment of 2026-12-28 corrects
  the version): `limits_alone integer`, NULL-able,
  1 or more: NULL while the instance counts together or is not under `limits.shared`; n while it
  counts alone at ⌈limit/n⌉.
- **Written** by the instance on its own row: at each move, to alone and back, by a statement on the
  lease's connection within the lease's bound, off the request path (a move made by a request hands
  it to the lease's goroutine, which never waits); and by every renewal, which carries the state as
  it stands, so a mark whose own write failed is written by the next renewal. A take writes it
  NULL: a row taken over never carries its last holder's mark.
- **N while alone never falls**: a count while counting alone may raise N, never lower it, so the
  share an alone instance admits is never above the share its mark states. Back to counting
  together, the next count sets N as before.
- **Read** at each count of the instances (every 10 seconds, on the refill's connection): the live
  rows other than the instance's own, their marks with their n. A count that fails keeps the last
  marks with the last N.
- **The effect**: each instance still sharing leases each scope from the one row with
  rpm′ = rpm − Σᵢ ⌈rpm/nᵢ⌉ and B′ = B − Σᵢ ⌈B/nᵢ⌉ over the alone rows i, each taken at no less
  than a floor, one instance's share, ⌈rpm/N⌉ and ⌈B/N⌉, held lower beside a stale mark
  (amendment, point 9), its interval and room computed from them as today. In flight and per caller are unchanged. *(Amended 2026-12-28: the move's write is a
  renewal sent at once; the room is held to B·T, or to one share's burst where that is more; and
  the floor of one share replaces a strict rest that could leave a scope unleased, held so that it
  and the alone shares come to at most N shares and never below 1; and the room is held to
  T′ + (B − 1)·T as well; see the amendment, points 3 and 9.)*

### 8. A wrong mark admits less

- A mark on an instance that in fact shares: the others lease less, and it leases from the same
  row; every request leased still costs at least T of the bucket's time, so the sum stays within
  the shared bound, and below it by that share, never below the floor (amendment, point 9).
- A mark left by an instance that ended without a stop: counted until its row runs out (at most
  35 seconds), then not live. A clean stop expires the row at once.
- Instances whose counts read different marks, or a different N, lease one row under different
  terms; every interval I is at least T and every room R less its interval at most (B − 1)·T, so
  together they admit from the row at most B + W/T, and in all no more than the shared bound
  B + ⌈W/T⌉ + N·b. The last lease of a window W, c requests at I within R, found the row's time
  at most W + R − c·I past the window's start; the requests leased in the window before it moved
  that time at least T each, so they number at most (W + R − c·I)/T, and with c·I ≥ I + (c − 1)·T
  all of them, its own included, come to at most 1 + (W + (B − 1)·T)/T = B + W/T. *(Amended
  2026-12-28: this read "every room at most B·T", which the floor's room can exceed, at a burst of
  1 by one share's interval; see the amendment, points 3 and 9.)*
- *(Amended 2026-12-28.)* Both premises hold for any terms a sharing instance leases at. The rate
  it leases, max(rpm − Σᵢ⌈rpm/nᵢ⌉, its floor), is never above rpm, since the floor is at most
  ⌈rpm/N⌉; so I ≥ T. Its room is max(min(B′·I, B·T), f_B·I), f_B the burst's floor, held to
  I + (B − 1)·T; so R − I ≤ (B − 1)·T, and R ≥ I, since each term is at least I: every lease holds
  one request. With every mark at least N, the hold never binds: the floors are then one share
  each (point 9), an interval of at least ⌈rpm/N⌉ is at most N·T, and
  f_B·I − I = (⌈B/N⌉ − 1)·I ≤ (⌈B/N⌉ − 1)·N·T ≤ (B − 1)·T, so the room holds one share's burst,
  ⌈B/N⌉ requests. Beside a stale mark (nᵢ < N) the rate's floor may be below ⌈rpm/N⌉ and I above
  N·T, and the room may then hold fewer than f_B requests, down to one: at 6 a minute (T = 10 s),
  a burst of 4, N = 3 and one mark of 1, the floors are 1 of the rate and 2 of the burst, I = 60 s,
  and the room of 2·60 = 120 s is held to 60 + 3·10 = 90 s. Without the hold R − I would be 60 s
  against (B − 1)·T = 30 s, and the derivation above would not bound the row. Of a burst or rate L
  the floor leases, the row and the alone shares, S = Σᵢ⌈L/nᵢ⌉, then admit at most
  max(N·⌈L/N⌉, S + 1): L where the rest is above the floor; S + ⌈L/N⌉ ≤ N·⌈L/N⌉ where the floor
  is one share; exactly N·⌈L/N⌉ where it is N·⌈L/N⌉ − S; and S + 1 where it is 1, above N·⌈L/N⌉
  only where the alone shares by themselves hold N shares (point 9 gives each case).

### 9. The bound

Over any window W, with k instances alone (the i-th dividing by nᵢ), once every instance still
sharing has read their marks, the instances admit at most

  B + ⌈W/T⌉ + N·b + k

(the shared row at rpm′ and B′, plus each alone bucket's ⌈B/nᵢ⌉ + ⌈W/T_{nᵢ}⌉, sum to the shared
bound, and each ceiling adds at most one), where rpm′ and B′ are each at least one instance's
share, ⌈rpm/N⌉ and ⌈B/N⌉. *(Amended 2026-12-28:)* where one is less, the row is leased at the
floor instead (amendment, point 9), and of that burst or rate L the instances admit at most
L* = max(N·⌈L/N⌉, S_L + 1), S_L = Σᵢ ⌈L/nᵢ⌉ the alone shares (derived in point 9). With every
nᵢ ≥ N and k ≤ N − 1, L* = N·⌈L/N⌉ ≤ L + N − 1; S_L + 1 is the larger only beside a stale mark
(nᵢ < N) whose shares by themselves reach N shares. So in all, once counted, at most

  B* + ⌈W·rpm*/60 s⌉ + N·b + k,

with B* and rpm* the L* of the burst and of the rate: with every nᵢ ≥ N, N·⌈B/N⌉ and
N·⌈rpm/N⌉, the burst and the rate N instances counting alone admit. Before then, each move to alone is not
accounted for a time D: the mark's write (within 5 seconds, or by the next renewal, within 15),
then one count interval (10 seconds) and the count's bound (2 seconds): D ≤ 17 seconds where the
move's own write succeeds, and 27 at most. *(Amended 2026-12-28: 17 holds with no renewal in
flight at the move; with one in flight, D ≤ 22 where the move's own write succeeds, and 27 at most
still.)* An instance in U is unaccounted for its whole spell, at most 25 seconds.
So over any window the excess above the shared bound is at most

  Σᵢ (⌈B/nᵢ⌉ + ⌈Uᵢ/T_{nᵢ}⌉) + k,

Uᵢ the time within the window that instance i counted alone and was not yet accounted, at most
D per move to alone (or 25 seconds in U). With the example of ADR-0061 (6000 a minute, B 50,
b 10, N 3, one alone with n = 3, T_N 30 ms) a lasting spell admits at most 1081 in 10 seconds, the
shared 1080 plus one, once every instance has read the mark; its first 17 seconds stay at the bound
of ADR-0061 §3.

**Not covered:** a spell shorter than D (an instance that moves back and forth faster than the
others count) is never accounted, and the bound of ADR-0061 §3 stands for it, since its own bucket
carries over and admits at most ⌈B/n⌉ + ⌈W/T_n⌉ over the window however often it moves; a sharing
instance whose counts fail keeps its last marks and misses a new one; and the assumption of
ADR-0061 that each instance's clock runs at the database clock's rate.

### 10. Part 2's tests and posture

- A PostgreSQL test of two instances on one database, one marked alone: the other's lease from a
  fresh row takes B′ exactly and moves the bucket's time by T′ a request, read from the database's
  answer (no sleep); the mark written at the move and by a renewal, cleared at the return, written
  NULL by a take; a sharing instance marked alone, and an ended instance's mark, each lowering
  admission and nothing else.
- The `request-limits` posture line's mixed-state clause becomes: while k of the N instances count
  alone, each marks its row and the others lease the rest of the rate, so a window W admits the
  shared bound plus at most k, once each instance has counted them (within 27 s of the move); a
  spell shorter than that, or an instance that cannot reach the database, is not accounted and
  admits up to k·(ceil(B/N) + ceil(W/T_N)) more. *(Amended 2026-12-28: that is each such
  instance's own share at the n it counts by, its mark, ceil(B/n) + ceil(W/T_n), T_n the interval
  of ceil(rate/n), which is above one of N where n < N; and where the alone shares leave less than
  one share of a scope's burst or rate, the instances still sharing lease the floor, one share held
  so that it and the alone shares, S, come to at most N shares and never below 1, and the
  instances admit up to max(N·ceil(limit/N), S + 1) of it: within N shares, except beside a stale
  mark whose shares by themselves reach N shares, those shares plus one; the clause says when a
  mark is stale and that it lasts until that instance's count succeeds or its row expires.)*

## Amendment of 2026-12-28: part 2 in force (gateway #629)

Part 2 is built as sections 6 to 10 state, from schema version 26, with these corrections and the
choices the sections left open:

1. **Schema version 26**, migration `0026_lease_limits_alone.sql`, not 25: version 25 is the
   citations' index by scope (`0025_entry_citations_scope_index.sql`). The column is section 7's,
   `limits_alone integer CHECK (limits_alone >= 1)`, with no default and no index; it adds no
   foreign key and no grant, since an instance writes it on its own row under the table's grant.
2. **The move's write is a renewal sent at once.** A move, to alone or back, signals the lease's
   goroutine (`keep`) without waiting, and it sends one more renewal; the renewal statement carries
   the mark as the instance counts when it is sent, so no other statement writes it, and a move
   after that read signals again. The renewal is judged as every renewal is (`loss`), and it moves
   the renewals of the interval only where it took effect: they are sent 10 and 20 seconds after
   the last renewal that took effect, a move's or not, and one sent for a move that failed
   postpones neither (`keep`). So the stop at 25 seconds after the last renewal that took effect is
   unchanged. Where a renewal is in flight
   at the move, the move's renewal follows it: the mark is written within two of the lease's bounds
   (10 seconds) of the move, and D ≤ 22 seconds where the move's own write succeeds (section 9's 17
   holds with none in flight); where it fails, the next renewal of the interval, sent within 10
   seconds of the move, writes it within 15 seconds, and D ≤ 27 at most, as section 9 states.
3. **The room is held to B·T.** Section 7's terms give a room of B′·T′, which is above B·T where a
   scope's rate is rounded off more than its burst: at 4 a minute with a burst of 6 on three
   instances, one alone, B′·T′ = 4·30 s = 120 s against B·T = 90 s, and section 8's "every room at
   most B·T" fails for instances that read different marks. A sharing instance leases at T′ with a
   room of min(B′·T′, B·T), or of the floor's burst, f_B·T′, where that is more: at a burst of 1
   the floor's T′ is above T, and B·T would hold no request (point 9); and in any case of no more
   than T′ + (B − 1)·T. So the interval is at least T and the room less the interval at most
   (B − 1)·T, and the room holds one request: section 8, as amended, needs no more. With every mark
   at least N the last hold never binds, since the floors are then one share each, an interval of
   at least ⌈rpm/N⌉ is at most N·T and (⌈B/N⌉ − 1)·N ≤ B − 1; beside a stale mark it may (section
   8). The cap only lowers what a row leases; at a low rate it may lease fewer than B′, never fewer
   than one share's burst with every mark at least N, and never fewer than one request.
4. **The first count reads the marks.** The start reads the live rows' marks with its first N, on
   the kind's pool, and a first count that fails fails the start, as it did.
5. **A row with no mark counts together; a mark that cannot be read fails the count.** NULL is
   together (section 7). A mark that is not a whole number of 1 or more, which the column's check
   refuses, fails the count whole: a recount keeps the last N and the last marks, and a start
   fails. A row of an earlier release carries no mark, and none is live beside this one: the
   migration is a stop-all step (a gateway whose migrations end at 25 refuses schema version 26,
   and this one refuses 25), a row left from before reads NULL, and a take writes NULL.
6. **The counts go on, and a failed one is said.** Each probe counts the instances before it
   leases, and every instance counts them every 10 seconds, on the refill's connection; a count
   that fails keeps the last N and the last marks, by which every lease goes on, and `/posture`
   says that the last count failed, naming no scope. Every limited scope is leased (point 9), so a
   start or a probe that finds the database answering is counting together, and a probe returns
   an instance whatever the marks it counted.
7. **N while alone never falls** is ordered against the moves by a lock held in memory alone, so a
   count that reads a lower N as the instance moves to alone cannot lower the N its mark states.
8. **A mark lowers the scopes its row lists.** Section 3 lets instances serve different scope sets,
   and each row lists the scopes it serves by key digest (section 1): every scope it can count
   alone, since a re-read writes an added scope before serving it and a removed one stays listed.
   So the count reads a marked row's record with its mark (the one statement, which returns the
   record of marked rows alone), and a mark takes its share only of the scopes its row lists. A
   marked row whose record lists none this gateway can match (NULL, `off`, an unread form, or form
   `1` listing nothing) lowers every scope: the start refuses beside a live row of the first three
   (section 2), and an instance counting a scope alone lists it, so only a row written outside the
   gateway carries one, and lowering every scope admits less.
9. **A floor of one share.** rpm′ and B′ are each taken at no less than one instance's share,
   ⌈rpm/N⌉ and ⌈B/N⌉, held lower beside a stale mark: L′ = max(L − S, f) for each apart, with
   S = Σᵢ ⌈L/nᵢ⌉ and f = min(⌈L/N⌉, max(1, N·⌈L/N⌉ − S)) (*the floor beside a stale mark*,
   below), so no mark leaves a scope unleased. N is the live count the sharing instance splits its own values by and would count
   alone by (its last count of the live rows): one share is the share it would admit alone, so the
   instances still sharing lease together at least what one of them alone would. Instances count
   the same live rows by the same statement every 10 seconds, so they hold the same N except within
   a count of a start, a stop or a row running out, or while one's counts fail; another N changes
   only the size of the floor, and section 8, as amended, bounds the row under any mix of terms.

   *The strict rule it replaces.* The rest was first built strict: where Σᵢ ⌈L/nᵢ⌉ ≥ L over the
   marks that lower a scope, every instance still sharing leased none of it, since the alone
   instances still serve it and a floor admits above the shared bound. A review found two faults.
   At a burst of 1 on three instances, one alone at n = 3 left B′ = 1 − 1 = 0, and the two sharing
   instances refused that scope `scope-rate` for the whole spell while the alone one admitted it.
   And where (N − 1)·⌈L/N⌉ ≥ L, instances that all went alone in one outage never returned: at a
   burst of 51 on ten instances, all ten alone at ⌈51/10⌉ = 6, each probe read the other nine
   marks, 54 ≥ 51, leased none, so did not return or clear its own mark, and all ten stayed alone
   until a restart. With the floor, the first probe leases one share, 6 at 600 a minute (100 ms,
   600 ms of room), returns and clears its mark, and each next probe reads one mark fewer.

   *The floor beside a stale mark.* As first built the floor was one whole share, ⌈L/N⌉, whatever
   the marks, and a review found it adding past N shares. A mark is stale where an alone instance's
   own count last succeeded while fewer instances were live: its nᵢ is below the N the others now
   count, and its share, ⌈L/nᵢ⌉, above one of N. Instance a is the only one (N = 1), goes alone at
   n = 1 and admits the whole L; b starts, counts N = 2, reads the mark and leased
   max(L − L, ⌈L/2⌉): at a burst of 50, 50 from a and 25 from b, 75 against N·⌈L/N⌉ = 50, for as
   long as a's own count keeps failing while its row stays live. The floor is now
   f = min(⌈L/N⌉, max(1, N·⌈L/N⌉ − S)), S = Σᵢ ⌈L/nᵢ⌉ over the marks that lower the scope: one
   share, held so that it and the alone shares come to at most N shares, and never below 1, so no
   scope leases none and no tenant is refused on a healthy instance for another's stale mark.
   With every nᵢ ≥ N it is one share, unchanged: at most N − 1 instances are alone beside this
   one, so S ≤ k·⌈L/N⌉ with k ≤ N − 1, and N·⌈L/N⌉ − S ≥ (N − k)·⌈L/N⌉ ≥ ⌈L/N⌉; the lock case
   above (ten alone at a burst of 51, three at a burst of 4) returns as before. In the example, b
   now leases 1 of the burst and 1 a minute of the rate (60 s, 60 s of room), and the two admit 51
   at once. A stale mark lasts until that instance's count succeeds (N while alone may rise, point
   7, and its next renewal writes the higher n) or its row expires (at most 35 seconds after its
   last renewal, section 8).

   *The bound.* Of a burst or rate L, once every sharing instance has counted the marks, the
   instances admit S + L′, L′ = max(L − S, f):
   - where L − S ≥ f, L, at most N·⌈L/N⌉;
   - where f = ⌈L/N⌉ > L − S (so N·⌈L/N⌉ − S ≥ ⌈L/N⌉), S + ⌈L/N⌉ ≤ N·⌈L/N⌉;
   - where f = N·⌈L/N⌉ − S, between 1 and ⌈L/N⌉, exactly N·⌈L/N⌉;
   - where f = 1 (N·⌈L/N⌉ − S ≤ 1), S + 1, which is above N·⌈L/N⌉ only where S ≥ N·⌈L/N⌉, the
     alone shares by themselves holding N shares or more.

   So the instances admit at most max(N·⌈L/N⌉, S + 1). With every nᵢ ≥ N and k ≤ N − 1, S ≤
   (N − 1)·⌈L/N⌉ and that is N·⌈L/N⌉ ≤ L + N − 1, what N instances counting alone admit; beside a
   stale mark whose shares reach N shares, the instances still sharing add exactly one. Over a
   window W, at most B* + ⌈W·rpm*/60 s⌉ + N·b + k (section 9, B* and rpm* each this bound of the
   burst and of the rate), and the shared bound plus k where neither floor applies, as in ADR-0061's example with one
   alone (B′ = 33 ≥ 17, rpm′ = 4000 ≥ 2000): 1081 in 10 seconds still. With every mark honest
   (nᵢ = N), the floor applies with k alone where (k + 1)·⌈L/N⌉ > L, so with N − 1 alone exactly
   where N does not divide L: in that example with two of three alone, B′ = 16 is below 17 and the
   row is leased at 17 (30 ms, 510 ms of room), 51 of the burst in all, one above B. An instance
   that moved alone before a start raised N has nᵢ < N and admits its own larger share, as ADR-0061
   §3 counts it; the floor never leases the row above rpm and B, so the instances stay within §3's
   bound. The room is held to B·T or the floor's burst, and to T′ + (B − 1)·T (point 3), so section
   8's bound on the row holds with the floor. A false mark still only lowers what the row leases,
   never below one request of the burst and one a minute of the rate: a mark of 1 on every other
   row reads as stale marks whose shares reach N shares, and leaves the sharing instances that
   least (Threats).

**Locks.** The renewal is the statement it was with one more column set: it updates the
instance's own row (a FOR NO KEY UPDATE row lock, which the start's fence, FOR KEY SHARE, does not
wait on), takes no advisory lock, and runs on the lease's own connection within its 5-second bound;
a move adds one such renewal. The count's read of the marks is the live count's read with two more
columns, the mark and a marked row's record (point 8), a plain read that locks no row, on the refill's connection within its 2-second bound, or on
the kind's pool at the start. A take writes NULL in its own statement, under the lease's lock as
before. On the request path, a move takes the in-memory lock of point 7 (no statement and no I/O
under it) and signals without waiting. No new statement takes the lease's or the log's lock, so
their order and `remove-scope`'s 2-second wait on the lease's lock are unchanged.

**Measured.** ADR-0061's example (6000 a minute, B 50, b 10, N 3, one instance alone at n = 3),
the time driven through the shared row and the alone instance's clock rather than waited for, the
real time the run took read from the database's clock and added to the window: over the 10
seconds before the sharing instance counted the mark, 1484 to 1553 admitted across runs, above the
shared bound and within ADR-0061 §3's (1500 to 1569 with the run's real time); over the 10 seconds
after, 1040 to 1051, within the shared bound plus one (1112 to 1129 with the run's real time).
A floor case (6000 a minute, B 4, N 3, two alone at n = 3, the sharing instance leasing one share,
30 ms with 60 ms of room), driven the same way in steps of 30 ms: 6 admitted at once, 3·⌈4/3⌉;
over 6 seconds, 618 to 627 across runs, within the ceiling N·⌈B/N⌉ + ⌈(W + the real time)/T_3⌉ +
2·⌈W/T_3⌉ (620 to 629). Ten instances alone at a burst of 51 return one by one (in memory), and
three at a burst of 4 on the database.

## Threats

The run-time login writes the record and (part 2) the mark of its own row, and holds UPDATE on
every row of the table (SECURITY.md, ADR-0091).

- **A lying record.** Whoever holds the login can write any row's record: to refuse every start
  beside it until it runs out, or to admit a start of other values beside it. That is the reach it
  has over the engine version and the key history today; the record adds no new kind of harm. It
  cannot make an instance count by another's values: each counts by its own configuration.
- **A lying mark (part 2).** A mark lowers what the others lease, never raises it: a mark of n = 1
  on every row reads as stale marks whose shares take each scope whole, and leaves the sharing
  instances the floor's least of each scope together, one request of the burst and one a minute of
  the rate (amendment, point 9), and the same login can already lower it to none by moving a
  scope's `tat` of `gateway.limit_rates` ahead. It cannot raise the admitted rate above
  the shared bound, since no mark adds to what the row leases. It reaches every shared scope of
  every sharing instance of the database, and nothing else: not the in-flight or per-caller
  limits, not an instance's own bucket while it counts alone, not an instance outside
  `limits.shared`. A mark cleared on a row whose instance counts alone leaves that instance
  unaccounted until its next renewal writes it again (within 10 seconds) and a count reads it,
  however often the login clears it never above the mixed-state bound of ADR-0061 §3 that held
  before part 2.
- **What a refusal says.** It names the instance, the member or the scope, on the operator's
  stderr. It never names a value or a digest, and no caller reads it.

## Consequences

- Good: setting `limits.shared` one instance at a time, or giving instances other values for a
  scope they both serve, is refused at the start that would make it, by name.
- Good: a rolling re-read that adds a platform under `limits.shared` still works, and a third
  instance started from either file is admitted where its scopes agree.
- Bad: a re-read under `limits.shared` that adds a scope takes the lease's lock and writes the
  database before its journal entry; while a removal or a migration holds the lock it waits up to
  its bound and is refused.
- Bad: one more column of the lease, read by every start; a row of a configuration serving many
  scopes holds 66 bytes a scope.
- Bad: the migration is one-way.
- Good (part 2): every scope stays served on the instances still sharing, at one share at least,
  and instances that all went alone return one by one once the database answers, whatever their
  marks (amendment, point 9).
- Bad (part 2): where the alone shares leave less than one share of a scope's burst or rate, the
  floor admits above the shared bound: up to max(N·⌈L/N⌉, S + 1) of it, S the alone shares. With
  every mark at least N that is N·⌈L/N⌉, at most N − 1 above L, what N instances counting alone
  admit; beside a stale mark (an alone instance whose own count last succeeded while fewer
  instances were live) whose shares by themselves reach N shares, those shares plus one, until
  that instance's count succeeds or its row expires (amendment, point 9).
- Bad (part 2): beside such a stale mark the instances still sharing lease as little as one
  request of a scope's burst and one a minute of its rate, and their room may hold fewer than the
  floor's burst (section 8), until the mark is no longer stale.

## Test obligations

- The record: each member of an entry changes its values digest; `beforeScope`, `total`, the member
  order and a scope's entry spelled as the default it equals do not; a scope served unlimited is
  listed; without `limits.shared`, `off`.
- `admitBeside`: each refusal and its sentence, naming no value; same records admitted; a scope
  served by one alone not compared; NULL and an unreadable record refused either way.
- PostgreSQL: starts refused beside another `limits.shared` and another value, both ways, and
  `gateway seal-open` with them; same values admitted; a take over a row of another record writes
  the taker's; a live NULL row refused; two starts of two records at once admit one; the migration
  from 23, a gateway at 23 refusing 24 and this one refusing 23; the re-read rules: an add whose
  scope another instance counts otherwise refused with nothing applied, an add agreeing admitted and
  its row written, a removed scope still listed.

## Mutants

The comparison dropped; one member left out of the values digest; the NULL rule inverted; the
re-read's write dropped; the re-read's comparison dropped; and, for part 2, the mark ignored by the
others; the mark never cleared; the mark never written by a renewal; a move not written at once; a
take over keeping its last holder's mark; a row with no mark read as alone at 1; an unreadable mark
read; N lowered while alone; the room not held to B·T; and, for the floor, the floor removed,
the floor on the burst and not the rate, a floor of the whole limit, the room held to B·T without
one share's burst, a probe's return not handed to the renewal that clears the mark, the floor's
hold to N shares removed, that hold without its least of 1, and the room without the hold of
T′ + (B − 1)·T.

## What is not established

- Two instances under `limits.shared` that serve different platform sets are admitted where they
  share no scope or count every shared scope one way; their in-flight and per-caller splits still
  use the live lease count, which ADR-0061 states.
- A record is compared at a start and at a re-read's add; nothing compares it while instances serve.
  A row rewritten by hand while instances serve is not noticed until a start or an add reads it.
- Part 2's bound rests on the lease's timing: the renewal's 5-second bound and 10-second interval,
  the count's 10 seconds, and the stop at 25 seconds after the last renewal.
- Part 2 does not account an instance that cannot reach the database (U, at most 25 seconds per
  outage), a spell alone shorter than D, or a new mark a sharing instance whose counts fail has not
  read; each stays within ADR-0061 §3's bound. Part 2's tests drive the rows' time and an
  instance's clock; that the two run at one rate is ADR-0061's assumption, not tested here.
- The return of ten instances all alone is tested in memory, with the database's statements
  emulated; on PostgreSQL it is tested at three. The floor's bound is derived (amendment, point 9)
  and measured in one case, a burst of 4 on three instances with two alone. The floor beside a
  stale mark is tested in memory (a mark of 1 beside N = 2 and N = 3, and the terms over a grid of
  mixed marks to N = 64), not measured on PostgreSQL.
