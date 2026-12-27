---
status: accepted
date: 2026-12-24
deciders: maintainer
---

# PostgreSQL instances of one database run one engine configuration version

## Context and problem statement

In the several-instances mode of the PostgreSQL kind a start compares, beside live instances, the
mode, the key id, the authority, the reading of sessions
([ADR-0051](0051-a-session-name-is-a-label-in-its-scope-mapped-to-a-minted-session-id.md)) and
the key history's version
([ADR-0062](0062-postgresql-instances-of-one-database-answer-one-key-history-version.md)), and
nothing else (`admitBeside`, `go/store_pg_lease.go`). Instances at two engine versions therefore
served one database together. ADR-0086 and ADR-0088 left this open and gave the guide an order of
upgrade instead: an instance at 68 beside one at 69 answers `/act` `501` while the other serves it,
which leaves an uncertain action key unread back, and reads a take-up line as one that loads
nothing and fences no turn. Nothing held that order: a rolling replacement that changes
`engineVersion` one instance at a time reached the skew without a refusal (#803).

## Decision drivers

- Instances serving one database at once read one configuration version, so an answer does not
  depend on the instance a router picks.
- Fail closed: a live row whose version is not known refuses a start, as a row of another version
  does.
- The comparison runs under the serialization the start lease already has, so two starts at two
  versions at once are not both admitted.
- No new refusal code, and no new engine version: the rule protects every version from the
  release that carries it.
- Replacing the binary one instance at a time, at one engine version, keeps working.

## Considered options

- A: each row of the start lease records its instance's `engineVersion`, and a start is refused
  beside a live row of another version, or of none (schema version 17).
- B: the documented order alone: stop every instance before changing `engineVersion`, as ADR-0086
  and ADR-0088 left it.
- C: option A, and each row records the instance's write platforms too, compared as the version
  is.

## Decision outcome

Chosen option: "A", decided, because it holds at the start what the guide asked of the operator,
for every behaviour a version changes and not for `/act` alone, and because the start lease is
where instances already meet under one lock.

1. **The column.** Migration 0017 (schema version 17) adds `engine_version text COLLATE "C"` to
   `gateway.start_lease`, NULL-able with no default, checked to be a decimal number with no
   leading zero of at most nine digits (`^[1-9][0-9]{0,8}$`). The grants are unchanged.
2. **The write.** Every take writes the taker's `engineVersion` as its configuration spells it,
   the takeover of an expired row and a new row's take alike, in both modes (`storage.instances`
   `"one"` too); `gateway seal-open` and `gateway store rotate` write their configuration's. A
   renewal, a release and the stopping mark leave it as it is. A take that names no version is
   refused before it reads a row.
3. **The comparison.** In the several-instances mode a start is refused, `instance-mismatch`,
   beside a live row whose version is not its own, compared as strings, and beside a live row that
   records none. The refusal names the instance it found and both versions, or that the row
   records none, and says to stop every instance, change `engineVersion`, and start them all at
   the one version. It is made in `admitBeside`, after the rows are read under the start lease's
   transaction advisory lock and before a row is taken, so of two starts at once the second reads
   the first's committed row. It follows the comparisons of the mode, the key id, the authority,
   the reading of sessions and the key history, which keep their sentences. In the one-instance
   mode nothing changes: a live row already refuses a start there, by the mode. *(ADR-0100 adds,
   after it, the comparison of how the instances count the request limits.)*
4. **A row from before.** A row written before schema version 17 reads NULL. The migration runs
   with every instance stopped (it holds every row of the lease and is refused while one is live),
   so no such row is live after it; the next take over it writes the taker's version.
5. **Of the binary and the schema.** The rule holds from schema version 17 at every engine
   version, not from an engine version: an instance at 68 is refused beside a live one at 69, and
   the other way round. A re-read never changes `engineVersion`, a member outside `platforms`, so
   a row records the version its instance serves at for the instance's life.
6. **No new code.** The refusal is `instance-mismatch`, a start refusal that exists, with the same
   form, exit status and log line as the others beside live instances. A start does not wait for
   it (`startWaitSeconds` waits on `start-lease-held` alone), as it does not wait for a key id or
   an authority that differs.

### Options not taken

- **B, the documented order alone.** The order is held by nothing: a rolling deploy that changes
  the file one instance at a time reaches the skew with no refusal, and its harm (a key left
  uncertain, a take-up line read as nothing) is found after the fact, by a caller.
- **C, the write platforms compared as well.** The platforms change at a re-read while an instance
  serves, so a row's record of them would go stale unless every re-read took the lease's lock and
  rewrote it; and two instances at one version with different platforms answer `/act` differently
  without a version skew in the configuration's reading. The platforms stay the operator's to
  keep alike, as the sources are.

### Consequences

- Good, because instances at two engine versions never serve one database together: the `501`
  skew between 68 and 69, and a take-up line read by an instance at 68, cannot happen.
- Good, because replacing the binary one instance at a time at one engine version is still
  admitted.
- Bad, because there is no rolling upgrade across engine versions: changing `engineVersion` stops
  every instance first, and no instance serves the database between the last stop and the first
  start.
- Bad, because the migration is one-way: a gateway whose migrations end at schema version 16
  (v0.55.0 and earlier) refuses a database at 17, and going back means restoring a backup.
- Bad, because the run-time login holds UPDATE on `gateway.start_lease`: whoever holds its password
  can rewrite a live row's version, to refuse starts beside it until it expires, or to admit one
  at another version beside it (SECURITY.md).
- Revisit when a version step must be made without stopping every instance: that needs instances
  at two versions to agree on every answer, version by version.

## More information

- Amends ADR-0051 (instances at 57 and 58 on one database), ADR-0086 (its "Not built" note) and
  ADR-0088 §8 ("Instances of versions 68 and 69 on one
  database").
- `go/store_pg_lease.go` (`admitBeside`, `takeStartLease`),
  `go/store_pg/migrations/0017_lease_engine_version.sql`, `go/store_pg_definitions.go`.
- `docs/postgresql-store.md`, "Schema version 17", "Several instances on one database" and
  "Actions on this kind"; `docs/design/engine-config.md`, "Several instances on one database
  (engine version 26)".
- Tests: `go/lease_engine_version_pg_test.go`.
