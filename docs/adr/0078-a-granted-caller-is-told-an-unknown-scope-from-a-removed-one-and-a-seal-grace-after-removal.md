---
status: proposed
date: 2026-12-11
deciders: maintainer
---

# A granted caller is told an unknown scope from a removed one, and a seal grace after removal

## Context and problem statement

A caller cannot tell a scope identifier its source never served from one removed from it: both
are answered `scope_refused` on `/acquire` (ADR-0037, ADR-0064 §6). That sameness is deliberate
across scopes, so a caller learns nothing of scopes it is not granted (ADR-0041). It also leaves
an operator no bounded way to let a run in flight at a removal seal its session (gateway #717).

Checked on main before this record: `sealUnderLock` (`go/serve.go`) sealed a session this
process holds whenever the caller reached its scope, and read nothing of the sources in force.
So a caller whose grant was kept at the re-read, and every caller that reaches every source,
sealed a held session of a removed scope with no limit in time, while ADR-0064 §6 says a further
call into such a session is answered as for a source never configured. A caller whose grant was
removed with the scope is refused `401` when it is authenticated (ADR-0037, decision 4) and
reaches no route. The owner's decisions are taken in the issue; this record states the form.

## Decision drivers

- A distinct answer is given only to a caller granted the scope identifier it asks for; every
  other caller's answer is unchanged byte for byte.
- Nothing runs for a removed scope: no `/acquire`, no upstream call, no new session.
- A seal after removal is bounded in time, recorded, and never of a session opened after it.
- No seal, receipt or registry line changes form; every store verifies as before.
- A configuration below version 60 behaves as before, byte for byte.

## Decision

### 1. Version and the setting

Engine configuration version 60 (`scopeAnswersVersion`) adds the top-level member
`removedScopeSealGraceSeconds`: an integer from 0 to 3600 (one hour), 0 where absent; 0 is no
grace. Below version 60 the member is refused by name. A re-read that changes it is refused as
any member outside `platforms` is (ADR-0064 §4); it changes with a restart.

### 2. The answers to a granted caller

A caller is *granted* a scope identifier when its token's `scope_ids` names it and its
subject's `identity.callerScopes` entry grants it (an `"installation"` entry grants every one),
or when it is a delegated request whose chain is bound to that identifier (spec RFC 0030 §2) and
the entry grants it. A caller that reaches every source (no
identity, `"unchecked"`, a claimless `"installation"` token) is not granted any identifier by
name, and neither is a reach narrowed to the identifier a `/seal` request names.

From version 60, where `/acquire` would answer the scope refusal (`scope: the request's scope
does not match the source's`), or, for a source the configuration does not hold, `unknown
source`, to a caller granted the scope the request names, it answers `400` with:

| Code | Sentence | When |
|---|---|---|
| `unknown_scope` | `scope: the source does not serve the request's scope` | the source does not serve the scope, and this instance has not removed it from that source |
| `scope_revoked` | `scope: the request's scope was removed from the source` | this instance's re-read removed the scope from that source and has not added it back |

`unknown_scope` is the refusal log's code of the same name (ADR-0074 §4), now also answered, and
to a granted caller alone. Neither sentence quotes a scope identifier or a source. A delegated
request refused by its chain's binding (spec RFC 0030 §2) is answered as before. Every other
caller is answered as before, byte for byte: status, body, code and log line. Nothing in either
answer concerns a scope the caller is not granted: a granted caller learns only whether the
source it named served its own scope.

### 3. What "removed" is, after a restart and across instances

A removal is known from this instance's own re-reads alone, in memory (`scopeRemovals`): at the
swap that removes a source, the pair (the source name a request gives, its scope) is recorded
with the swap's time, and a scope that no source in force serves any longer is recorded with the
same time. A source or scope served again at a later swap is dropped. `gateway remove-scope`
runs with the gateway stopped (ADR-0034) and is never seen.

After a restart nothing is recorded, so every scope is answered `unknown_scope`, and the gateway
holds no session opened before the restart: a session another process left open is answered as
before (`open_sessions.go`), never sealed within a grace. Reading the store's records
(`gateway.scope_identifiers`, the removal records) was considered and not taken: neither says
which source served a scope, and neither gives a removal's time.

Several instances on one database (ADR-0035, ADR-0061) each time the grace from their own swap.
Nothing is shared, and none needs to be: an instance seals within the grace only a session it
holds, which it admitted while it still served the scope, and never later than its own removal
plus the grace. While instances disagree (ADR-0064 §11) a scope stays served by the instances
that name it; the last instance to remove it bounds the last seal at its removal plus the grace.

### 4. The seal grace

From version 60 a `/seal` of a session this process holds, whose scope identifier no source in
force serves, is sealed only where all of these hold:

- this instance recorded the scope's removal (§3);
- the grace is more than 0 and has not passed since that removal;
- the session was opened (its first acquisition admitted by this process) before that removal.

Otherwise it is refused before anything of the seal is written: `400` `scope_revoked`, `scope:
the session's scope was removed from the configuration, and no seal grace after the removal holds
for this session`, to a caller granted the scope; to every other caller `no such session:
<session>`, the answer for a session the gateway does not hold. With grace 0 every such seal is
refused. A session of a scope some source still serves, and one of no scope, is sealed as before.
`/acquire` is refused as in §2 throughout the grace: no source runs and no session is opened.

A seal within the grace is recorded first by a signed operator-journal entry (ADR-0056), through
the configured signer, as a re-read's entry is:

```json
{"kind": "removed-scope-seal", "session": "<session id>", "scope": "<scope identifier>",
 "removedAt": "<UTC second of this instance's removal>", "graceSeconds": <1..3600>}
```

An entry that cannot be appended refuses the seal (`500`), and nothing is sealed. The seal
itself is the seal it would have been (ADR-0036, ADR-0042): no seal, receipt or registry line
changes form, and every earlier seal version verifies as before.

The entry records a seal *attempted* within the grace: it is appended before the seal is
written, and a seal that fails after it (the registry's append, for one) leaves the entry with no
seal behind it. A reader tells a seal made after its scope's removal by matching the entry naming
its session to the registry's seal of that session; an entry no seal matches is a seal attempted
and not made.

A process appends to the operator journal one entry at a time, a re-read's and a seal's alike,
so each entry names its own ordinal and the entry before it. The seal holds the service's lock
while its entry is appended: on the filesystem kind that is one append, and on PostgreSQL a
write transaction, tried at most three times, during which every request of the instance that
takes the lock waits. A seal within the grace is rare, and the append is not moved out of the
lock here.

## Consequences

- Good, because a run in flight at a removal can be given a bounded time to seal, and the seal
  is recorded as one made after the removal.
- Good, because a caller granted a scope can tell a mistake in its request from a revocation,
  while no other caller learns more than before.
- Bad, because from version 60 a caller that reaches every source, or one whose grant of a
  removed scope was kept, no longer seals a held session of that scope outside the grace, as it
  did before; the release notes say so.
- Bad, because on PostgreSQL a seal within the grace holds the service's lock for the journal's
  write transaction, so the instance's other requests that take it wait for that transaction.
- Bad, because "removed" is forgotten at a restart: a granted caller is then told
  `unknown_scope` for a scope it was told `scope_revoked` for before.
- Not established: the MCP front's answers are unchanged (it answers by JSON-RPC from its own
  table, and a platform with scopes has no front); a seal within the grace on an instance whose
  limits hold the removed scope's limiter scope after its teardown is not tested.

## More information

- Gateway #717; ADR-0037 (amended by this record), ADR-0064 §6 (amended by this record),
  ADR-0074 §4, ADR-0034, ADR-0035, ADR-0056.
- `go/scope_answers.go`, `go/scope_answers_test.go`.
