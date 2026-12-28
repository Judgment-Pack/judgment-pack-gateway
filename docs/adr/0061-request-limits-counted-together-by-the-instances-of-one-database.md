---
status: accepted, 2026-11-24 (E1 to E4 decided by the maintainer on gateway #593; the batch rule, the window bound and the fallback start accepted at review on gateway #621)
date: 2026-11-24
deciders: maintainer
---

# The instances of one PostgreSQL database may count the request limits together: the rate leased from the database in batches, in flight and per caller split by the live instances

> **Summary.**
>
> - **Chosen (ADR-0057's option I2, as the maintainer decided it on gateway #593):** an opt-in
>   `limits.shared: true`, a member of engine configuration version `51` (`sharedLimitsVersion`),
>   valid only on the PostgreSQL kind with `storage.instances: "several"`. Schema version 11 adds
>   `gateway.limit_rates`, one row per limited scope.
> - **Rate:** each scope's bucket is one row of the database, on the database's clock. Each instance
>   leases a batch of up to b requests from it with one statement and admits from what it holds.
>   The refill runs in the background once a batch is down to half. No request sends a statement or
>   takes a row lock, and one scope's refill never waits for another scope's row.
> - **In flight and per caller:** each instance counts alone at ceil(limit/N), where N is the number
>   of live rows of the start lease. The start reads N beside its lease, or fails; N is read again
>   every 10 seconds and never on a request.
> - **Database unreachable or too slow:** each instance counts the rate alone too, at ceil(limit/N),
>   from its own bucket, which carries over from one spell alone to the next. `/posture` says the shared count is unavailable and why.
>   A probe that leases every scope's batch in time returns the instance to the shared count.
> - **Without the member, and at engine version 50 and below,** nothing changes, byte for byte, and
>   the `/posture` line is included in that. The gateway-wide cap (`beforeScope`) stays each
>   instance's own.

## Context

ADR-0057 counts each scope's limits per instance (its option I1). N instances on one database
(ADR-0035) therefore admit up to N times each limit, and an operator divides each limit by N.
ADR-0057 turned down counting in the database (I2) for that release because it would put a round
trip and a row lock on every counted request of every scope (decision 4). Gateway #593 asked for a
shared count that adds neither. The maintainer decided its four open questions (E1 to E4) and the
rate's design before the build.

## Decision

### 1. The member (E4)

- `limits.shared` is `true` or `false`. It is a version-51 member. Below 51 it is refused by name,
  true or false: `limits.shared is a version-51 member; engineVersion <m> has no limits.shared`.
- Set `true`, it is refused by name on the filesystem kind and on PostgreSQL with one instance
  (`storage.instances` `"one"` or left out). Those configurations have no count to share.
- `false`, or the member left out, keeps ADR-0057's per-instance count, byte for byte. That covers
  the start line and the `/posture` line.

### 2. The rate

- **The row.** `gateway.limit_rates(scope, tat)`: the scope as the store's scoped tables hold it
  (`none` or `scope:<id>`), and the bucket's theoretical arrival time, in whole microseconds of the
  database's clock since the epoch. The instances share no other clock. Row security is enabled
  and forced, under the store's one scope policy, so a transaction reads and writes only its own
  scope's row. The run-time role holds SELECT, INSERT and UPDATE on the table, and no DELETE.
- **The lease.** One statement holds the scope's row `FOR NO KEY UPDATE NOWAIT`, then reads
  `clock_timestamp()` once the row is held, as the start lease's renewal does. It takes
  k = min(wanted, ⌊(B·T − (max(tat, now) − now)) / T⌋) requests and sets
  `tat = max(tat, now) + k·T`. T is the configured interval, rounded up to the microsecond. B is the
  configured burst. A lease of k is k requests at once against the one bucket ADR-0057 describes,
  and it is taken only where they conform. The statement returns k and how far the bucket's time
  stood ahead of the clock. The refusal's `Retry-After` comes from that answer.
- **The batch rule.** b = ⌈requestsPerMinute / 600⌉, the requests of 100 ms of the rate, kept
  between 1 and 64 and never above the burst. A refill tops the instance's batch up to b, so an
  instance never holds more than b of a scope. The rule is a parameter of this design, not part of
  the configuration: a later release may change it without an engine version only where every
  bound stated below still holds as written.
- **The request path** (`scopeLimiter.take` in `go/limits.go`, `sharedScope.take` in
  `go/limits_shared.go`) decrements an atomic counter of leased requests. When the batch reaches
  half, it hands the scope to the refill with a flag and a send on a buffered channel that never
  waits. With nothing left, it refuses `scope-rate`, as one bucket does. It sends no statement and
  takes no row lock.
- **The refill** runs on one goroutine and a connection of its own, never one of the kind's pool,
  one statement at a time. A row that another transaction holds fails its lease at once with
  55P03. That scope is tried again after 50 ms, and the next scope's refill goes on. A bucket with
  less room than wanted is tried again once it has room. Refill writes are fenced on the instance's
  row of the start lease, as every write of the kind is.

### 3. The bounds

Write N for the live instances, B for the burst, T for the interval, and b for the batch.

- **The rate is never exceeded over time.** Every admitted request spends a request leased from
  the row, and the row admits what one bucket of the configured rate and burst admits. So since any
  moment at which the instances held nothing, they have admitted no more than that bucket would.
- **Over any window of length W,** the instances admit at most B + ceil(W/T) + N·b. The first two terms
  are what the bucket leases over the window. N·b is what the instances held when the window began.
  For example, a scope of 6000 requests a minute (T = 10 ms, so b = 10) with a burst B of 50, on
  N = 3 instances, admits at most 50 + 100 + 3·10 = 180 requests in any one second; one instance
  counting alone admits at most 50 + 100 = 150.
- **Some instances alone.** An instance counting alone (section 4) admits from its own bucket, and
  the others, which do not know it, keep leasing the whole shared bucket. So while k of the N
  instances count alone, a window W admits at most
  B + ⌈W/T⌉ + N·b + k·(⌈B/N⌉ + ⌈W/T_N⌉), T_N the interval of ⌈rpm/N⌉: above the shared bound by
  about k/N of the rate, for as long as it lasts. In the example above, with one of the three
  alone (T_N = 30 ms), at most 180 + 17 + 34 = 231 in any one second; over 10 seconds, 1080
  shared and 1431 with one alone, where the pre-release review's probe measured 1397. A lasting
  fallback is therefore an alert condition: `/posture` on each instance says whether it counts
  alone. Marking it on the start lease, so that the others account for it, is gateway #629.
  *(Amended by ADR-0100, part 2, in force from schema version 26: an instance counting alone marks
  its row of the start lease, and the instances still sharing lease each scope at
  rpm − Σ⌈rpm/nᵢ⌉ and B − Σ⌈B/nᵢ⌉, each never below a floor, one instance's share, ⌈rpm/N⌉ and
  ⌈B/N⌉, held so that it and the alone shares come to at most N shares and never below 1, its
  room held to B·T or to the floor's burst, and to T′ + (B − 1)·T. Once every sharing instance has counted the marks,
  within 22 seconds of a move whose own write succeeds and 27 at most, a window W admits at most
  B + ⌈W/T⌉ + N·b + k; in the example, 1081 over 10 seconds against 1080 shared. Where the shares
  leave less than one share of the burst or the rate, the instances admit up to
  max(N·⌈limit/N⌉, S + 1) of it, S the alone shares: what N instances alone admit with every mark
  at least N, and the alone shares plus one beside a stale mark, n below N. A spell alone shorter than that, an instance that cannot reach the
  database (at most 25 seconds, the start lease's stop), and a sharing instance whose counts fail
  stay at the bound above.)*
- **Burst.** The shared bucket's burst is the configured B, unchanged, and a batch is part of it.
  At one instant the instances together admit at most B + N·b: the bucket's room plus the batches
  they hold.
- **Under-admission.** One scope's rate may go unadmitted by up to (N−1)·b: the requests the other
  instances leased and have not spent.
- **In flight (E2).** Each instance caps a scope's in-flight requests at ⌈cap/N⌉, so at most
  cap + N − 1 are in flight in all.
- **Per caller (E3).** Each instance counts each caller's rate, burst and in-flight cap at
  ⌈limit/N⌉, so in all at most limit + N − 1 of each member.
- **N is read every 10 seconds** (`sharedInstancesInterval`, the start lease's renewal interval).
  The start reads the first N from the live rows of the start lease on the kind's pool, once it
  holds its own row and before it serves; a read that fails, or counts no live row, fails the
  start, so N is never taken to be 1. A later count that fails keeps the last N. A starting
  instance counts itself. The others see a new instance, or one whose row expired, at
  their next count. Until then the in-flight and per-caller sums may stand at the earlier N's
  shares for up to 10 seconds.
- **The gateway-wide cap** (`beforeScope`) stays each instance's own. It bounds requests that no
  scope is known for yet, which no shared row could hold.

### 4. The database unreachable (E1)

- **Unreachable** means that a refill failed other than by its row's lock. A count of the
  instances that fails after the start keeps the last N and moves nothing, so a count failing
  beside leases that succeed never makes a bucket full again. That covers no connection, an error from the database, and no answer within 2 seconds
  (`sharedRefillBound`). The 2 seconds bound the connection, the statements and the commit; the
  statement and lock timeouts are 2 seconds as well. A refill after the instance lost its start
  lease fails its fence, and is unreachable too.
- **Too slow.** One refill serves every scope, one lease at a time. A database that answers each
  lease within the 2 seconds, but slowly, leaves a scope waiting for the others' leases. Where a
  scope's batch is spent and its refill has waited longer than twice the bound (4 seconds) since
  it was handed over, the request that finds it so moves the instance to counting alone, as an
  unreachable database does. A wait for the bucket's room is not counted.
- **While unreachable,** each instance counts the scope's rate alone, from its own bucket at
  ⌈requestsPerMinute/N⌉ and ⌈burst/N⌉. In flight and per caller stay at ⌈limit/N⌉, with N the last
  count. A batch the instance still holds is kept for the shared count's return and is not spent
  meanwhile.
- **The bucket carries over.** No move makes a scope's own bucket full. It is not touched while the
  count is shared, so it starts the first spell alone full (it was never spent), starts a spell
  after a long shared one full (it refilled at its own rate meanwhile), and starts a spell soon
  after the last with what that spell left. So, counted alone, an instance admits at most
  ⌈B/N⌉ + ⌈W/T_N⌉ over any window W, however often it moves (T_N the interval of ⌈rpm/N⌉): this
  is the accepted fallback start burst, once, not once per move. A failed probe, a count that
  fails and a count of no live instance move nothing.
- **`/posture`** says the shared count is unavailable, and whether the database failed or did not
  answer, or a refill waited too long (section 5).
- **Recovery.** A probe every second (`sharedProbeInterval`) counts the instances and leases each
  limited scope's batch, up to b. The shared count is available again only once a lease succeeds:
  the probe returns the instance where every lease succeeds, all within twice the bound. The leases
  run one scope after another, so the bound holds their sum: with many limited scopes, a database
  that answers each lease in time can still keep an instance counting alone (at 25 ms a lease,
  about 160 scopes), and the reason says how many leases took how long. A probe that fails, or is
  slow, leaves the instance counting alone. At the start the shared count is
  likewise available only once the first batches are leased.

### 5. Start lines and `/posture`

- The configuration's start line reads `request limits: <n> of <m> scopes are limited, counted
  together by the instances of this database (limits.shared)`.
- Once the start lease is held and the first batches are leased, a second line reads
  `request limits: counted together by the <N> live instances of this database (limits.shared): …`.
  Where the database did not answer, that line instead says that the shared count is unavailable.
- The `request-limits` posture line keeps its state and its counts. Where ADR-0057 ends it with
  `counted by this instance alone; under several instances each one counts its own`, it ends with
  the bounds of section 3 instead, starting `counted together by the instances of this database
  (limits.shared)`. The serving instance adds `N=<n> live instances`. While the database does not
  answer, the line opens that part with `the shared count is unavailable: the database failed or
  did not answer a refill within 2s, so this instance counts alone at ceil(limit/N) of N=<n>, …`;
  where a refill waited too long, with `the shared count is unavailable: a scope's refill waited
  longer than 4s with its batch spent, …`.
  `gateway posture` has no live state and gives the bounds alone.

### 6. The schema and the store's commands

- **Migration.** Schema version 11 (`0011_limit_rates.sql`) makes the table, its check, its key,
  row security and the scope policy, and grants.sql gives the run-time role SELECT, INSERT and
  UPDATE. Like every migration, it is applied by `gateway store migrate` while no instance serves.
  A v0.41.0 instance refuses a database at schema 10, as it refuses one behind any of its
  migrations.
- **Rows.** A row is made, if missing, when an instance shares its count, and is moved only by
  leases. `gateway store remove-scope` removes a scope's row with the scope's other rows. The row
  holds a bucket's time and nothing a record names. On PostgreSQL, `remove-scope` is refused while
  any row of the start lease is held, so the instances are stopped whenever a scope's row is
  removed.
- **The database's clock.** The lease is the one statement besides the start lease's that reads
  the database's clock (`TestThePostgresKindReadsNoDatabaseClock` holds both). Receipt and seal
  times stay the gateway's (ADR-0031, decision 9).

## Consequences

- An operator running several instances sets each limit once, for all of them.
- A refill costs one statement per scope for every b/2 requests admitted on an instance. That is
  at most about 20 statements a second per scope at the highest rate, all off the request path.
- A held or slow row delays only its own scope's refill. That scope refuses `scope-rate` from its
  own batch and never waits.
- **Enabling `limits.shared`, or changing a limit value, is a stop-all change,** as changing the
  key-history version is (ADR-0062). The start lease does not compare `limits.shared` or the limit
  values between instances, so an instance started with others beside it serves under its own:
  instances without the member each count the whole limit, and instances of other values lease
  one row under other intervals and bursts. Stop every instance, change the configuration, then
  start them. A start refusal is gateway #630. *(Amended by ADR-0100: from schema version 24 each
  row of the start lease records `limits.shared` and the values of each scope its instance serves,
  and a start beside a live instance of the other `limits.shared`, or of other values for a scope
  both serve, is refused, `instance-mismatch`.)*

## What is not established

- The bounds assume that each instance's monotonic clock runs at the database clock's rate.
  Neither drift nor a database clock that steps is modelled.
- A fallback does not divide what is left of the shared bucket. From schema version 26 the
  instances still sharing account for one counting alone that can write its row (ADR-0100, part 2);
  one that cannot reach the database, and a spell alone shorter than the time the others take to
  count its mark, are not accounted, and section 3's mixed-state bound stands for them.

## Tests

`TestThePostgresInstancesUnderLimitsSharedHoldOneLimitTogether` starts two gateway services on
one database and drives them together over 1.5 s. With the member they stay within
B + ceil(W/T) + N·b; without it they admit about twice that. The other tests are:

- `TestASharedScopeAdmitsFromItsBatchWithNoRoundTrip`: no request-path round trip.
- `TestAPostgresScopesHeldRowAddsNoWaitToAnotherScope`: a held row.
- `TestAPostgresInFlightCapIsSplitByTheLiveInstances`: 3 each of two, then 5.
- `TestAPostgresSharedCountFallsBackToLimitOverNAndReturns`: the database cut by a proxy, the
  fallback, the posture line and the return.
- `TestLimitsSharedIsRefusedByNameBelow51OnTheFilesystemAndWithOneInstance` and
  `TestLimitsWithoutSharedSayWhatTheySaidAt50`: the configuration and engine version 50.
- `TestAPostgresStoreAtSchemaTenMigratesToTheSharedRates`: the migration.
