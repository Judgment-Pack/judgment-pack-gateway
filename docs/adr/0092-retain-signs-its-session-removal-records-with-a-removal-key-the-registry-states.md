---
status: accepted
date: 2026-12-24
deciders: maintainer
---

# Retain signs its session-removal records with a removal key the registry states, and that key signs nothing else

> **Summary.**
>
> - **Decided before this record (gateway #808):** session-removal records get a key of their own,
>   the removal key, at engine configuration version 70. A reader learns it from a statement in the
>   registry signed by the signing key, as it learns a rotation (SPEC.md §3b); a store and an export
>   stay complete in themselves, and no reader needs the configuration. The removal key signs the
>   session-removal records of `retain` and `store retain` and the operator-journal entry of that
>   run, and nothing else; `remove-scope`, `remove-artifact`, scope-removal records and every other
>   journal entry stay under the signing key. #809 (records signed before the store's lock) is not
>   prevented.
> - **Decided on 2026-12-24 (#808):** a record under the removal key carries the acknowledgment it
>   was removed on (required); the retention window is held by a reader, built in this release, by a
>   permit the acknowledging party signs once the window has passed and the record carries; an
>   export by scope reads such a record by reach, acknowledgment and permit, the exporter having
>   held each record to the journal before writing it; its reader names that reading with
>   `--scope-export`, and the verdict says the operator journal was not checked.
> - **Chosen here:** a registry line of kind `removal-key`, numbered, signed by the signing key in
>   force, named by an operator-journal entry of its own, stating the removal key, the acknowledging
>   keys and the window; written only by the one-off commands `gateway removal-key` and `gateway
>   store removal-key`, never by a serving instance, with no co-signature; one key in force at a
>   place, replaced by the next statement and withdrawn by one naming none; a rotation does not end
>   it, but the key removes nothing sealed under a signing key that did not state it. A record under
>   the removal key carries the acknowledgment line and a `retention-permit` line, both signed by
>   the acknowledging party (a receipt sink or a keeper) under keys the statement lists, and loads
>   only where the permit's time is at least the stated window after the later of the seal's time
>   and the acknowledgment's, inside a `retain` entry under the same key that the journal's chain
>   places within the statement's force. `retain` reads permits from a file (`--permits <file>`),
>   and refuses to sign with the signing key while a removal key is in force. Serving instances
>   need no member and no new version. No point is left open.

## Context and problem statement

`gateway retain` and `gateway store retain` (ADR-0048) remove a sealed session once the session's
seal has been acknowledged and the retention window has passed. Each removal is ADR-0034's
`session-removal` record, made by `signedSessionRemoval` (`go/remove_scope.go`), whose `keyId` is
the last key of the registry's walk: the key that signs receipts, seals and rotation statements.
The run's `retain` entry in the operator journal (ADR-0056, `signedJournalEntry` in
`go/operator_journal.go`) is signed by the same key. `retain` is meant to run from a scheduler,
unattended. Whoever takes the job over holds the seed, or the permission to ask the key service to
sign with the key version, and so can sign receipts, seals and rotations, not only removals.

**The acknowledging party** is whoever holds a key `retention.acknowledgedBy` lists and signs
`retention-ack` lines under it: a receipt sink that answers a seal's delivery with its line
(ADR-0048, amendment §1; ADR-0049, amendment of 2026-12-22), or a keeper, a scheduled job of the
operator's that exports sealed sessions, keeps them, and signs the lines into the file `retain` is
given (`--acknowledgments <file>`). This record says "the acknowledging party", or "the party",
for either. Nothing here needs a service that is always on.

Gateway #808 asked that a takeover of the job give at most the removal of sessions acknowledged
and past their window. A reader can hold the acknowledgment from the line alone. It cannot hold
the window from a record's `removedAt`, which is its signer's claim: holding it needs a time the
removal key's holder did not sign, from after the window.

The decisions above fix the direction. This record says what the registry statement is, from where
to where a removal key's records are good and how a reader checks it, what the permit is and how a
reader holds the window with it, what a holder of the removal key can and cannot make a reader
accept, how the key is kept apart from the others, what configuration `retain` reads, what readers
of each release do, and in which order it is built.

## Decision drivers

- The scheduled job holds no key that signs receipts, seals, rotations, statements, hand-over or
  take-up lines, other records, or journal entries other than its own `retain` entry.
- A reader learns everything from the store or the export it reads; nothing from a configuration
  or a key-history answer.
- What a holder of the removal key can make a reader accept is bounded, and the bound is stated: no
  session the acknowledging party did not acknowledge and permit, and none before the window the
  signing key stated has passed by the times the party signed.
- Fail closed: a statement, a record or an entry that does not hold is a finding or loads nothing,
  and a verifier of an earlier release fails such a store; never a pass.
- Records made before the statement, and every record and entry the signing key signs, verify as
  today.
- Serving instances, and everything below engine version 70, behave as today.
- The acknowledging party may be a scheduled job: the job reads files, and asks no service.
- Nothing here stops #809 from signing records before the store's lock is taken.

## Considered options

- **A. A removal key named by a registry statement the signing key signs** (decided, chosen).
- **B. Each reader pins the removal key in its own configuration.** Refused by the decision: a
  store and an export are complete in themselves.
- **C. The removal key as a key of the key history (SPEC.md §3e).** Every key of the walk verifies
  receipts and seals (§4 step 2), so its holder could sign them.
- **D. One key, and a narrower permission at the key service.** A key service signs the bytes it is
  given and does not see the prefix they begin with, and a seed signs anything: the job would
  still hold a key that signs receipts.
- **E. A removal key for every removal command.** Refused by the decision for `remove-scope` and
  `remove-artifact`, and not taken for `seal-open`: each is an operator command run by hand by
  the holder of the signing key; `seal-open` signs seals, which load only under the signing key;
  only the scheduled run needs a key of its own.

How the window is held, and how `retain` obtains what holds it, are weighed in point 3a.

## Decision outcome

Chosen option: "A", decided, because it gives the scheduled job a key that verifies only what the
job makes, and gives every reader that key from the registry, under the signing key's signature.

### 1. The statement

One canonical registry line (SPEC.md §3i, new):

| Member | Value |
|---|---|
| `kind` | `"removal-key"` |
| `removalKeyVersion` | `"1"` |
| `statement` | an integer from 1 to 2⁵³−1: the line's ordinal among the registry's statements, 1 for the first |
| `statedAt` | the signer's clock, `YYYY-MM-DDThh:mm:ssZ` |
| `removalKey` | the removal key: 64 lowercase hexadecimal characters (Ed25519), or 66 (a P-256 compressed point) where `removalAlg` is present; absent in a withdrawal |
| `removalAlg` | optional: `"ES256"`, only beside `removalKey` |
| `acknowledgedBy` | the acknowledging keys under which a record under the removal key carries its acknowledgment and its permit (points 3 and 3a): 1 to 4 distinct keys, each of the form `retention.acknowledgedBy` takes (ADR-0053 §9), in the file's order; absent in a withdrawal |
| `window` | the retention window a reader holds (point 3a): a whole number of days from 1 to 36500, as `retention.window` takes it from engine version 68; absent in a withdrawal |
| `keyId`, `alg` | the signing key in force at the line's place, `alg` only for a P-256 key |
| `signature` | over the prefix `judgment-pack-gateway/removal-key/1:` and `canon` of the line without `signature` |

The prefix is its own: a statement is never read as a seal, a rotation, a hand-over or take-up
line, a record or a journal entry, nor any of them as a statement. The line holds no `sessionId`,
`sealedAt` or `finalCount`, so a walk of an earlier release, which reads a line of a kind it does
not know as a seal (`loadSeal`, `go/rotation.go`), loads nothing from it. It names the removal key
in `removalKey` and never in `keyId`, so `heldUnderAnotherKey` (`go/key_service_signer.go`), which
refuses a registry line whose `keyId` no rotation reached, passes it at every release.

**Loading.** A statement loads where it stands, as a line of §3h does: exactly its members, each of
its form; its `keyId` and `alg` those of the key in force at its place, and its signature verifying
under that key; its `statement` one more than the last statement that loaded; its `removalKey` not a
key the walk has reached and not among its own `acknowledgedBy`; no key of its `acknowledgedBy` a
key the walk has reached; and no key it names, as `removalKey` or in `acknowledgedBy`, a key an
admission admits (point 4, "No admitted key"). The first line of kind `removal-key` that fails any
of these is the finding (point 6). It ends the force of the statement before it, and no line of its
kind after it loads: a withdrawal that did not load must not leave the key it ends in force, and no
key is in force from it to the registry's end.

**Who writes it, and the command.** A statement is written only by its two commands, each run once
by the operator: never by a serving instance, at its start or at any other time, and never by
`retain`. The signing key in force signs the statement and its journal entry, once each. The
commands:

- `gateway removal-key --config <engine.json> (--public-key <hex> [--algorithm ES256] | --none)
  --by <label>`, on the filesystem kind, the gateway stopped, holding the registry's lock as
  `retain` holds it (`holdEngineRegistryKey`);
- `gateway store removal-key (--connection-file <path> | --connection-env <NAME>) --owner <role>
  --runtime <role> --config <engine.json> (--public-key <hex> [--algorithm ES256] | --none) --by
  <label> [--timeout <seconds>]`, on the PostgreSQL kind, run as `gateway store retain` is: the
  migration login acting as the owner role, under the migration's lock, beside the serving
  instances (ADR-0072), the journal read first, the statement appended by the log's append
  statement and the entry inserted in one transaction.

Its configuration is at engine version 70 and names the signing key in force (`seed`, or
`signingKeyVersion` with `signingPublicKey`) and `retention`, whose `acknowledgedBy` and `window`
the statement copies. It needs the removal key's public half and nothing else of it. It walks the
registry to its own key (`engineWalk`) and refuses where the walk or a statement finds anything, and
where point 4 refuses the key. On the filesystem kind it stages the entry, appends the line and
commits the entry (ADR-0056 §5); a rerun after an uncertain end finds the line and its entry and
changes nothing. A statement that would name the key in force, with the same acknowledging keys and
the same window, under the key in force, is refused as stating nothing.

**No proof of possession.** The removal key does not co-sign the statement. A rotation's
continuation is signed by the next key because a rotation to a key no one holds leaves the gateway
unable to sign; a statement naming a key no one holds leaves `retain` refused and nothing else, and
the next statement undoes it. A co-signature would bring the removal key, or a permission to sign
with it, to the host that holds the signing key: the mixing this record removes. That the job
holds the key in force is checked at each run, where it matters (point 4).

**Rotations.** A rotation of the signing key does not end a statement's force, and the rotation
commands write no statement. A removal key's reach is bounded by the key that stated it (point 2):
it removes nothing sealed under a signing key the walk reached after that one. So after a rotation
the removal key removes nothing the new key seals until the new key states it again, which is one
run of the statement command with the new key's file, and `retain` refuses until then (point 4).
Carrying the key forward with no bound is refused: a key the old signing key stated would remove
what the new key sealed, more than a record of the old key itself may (§1.3a: a record's key is the
seal's or one the walk reached after it). Ending the force at the rotation is not needed: the
bound gives the same, with no change to the three rotation commands. A store rotation (§3d) starts
a registry of its own; no statement is carried into it, and the removal key is stated there again.

**Replacing, withdrawing, and a change of window.** A statement naming another key replaces the key
in force; a statement naming none (`--none`: no `removalKey`, `removalAlg`, `acknowledgedBy` or
`window`) withdraws it. A statement's force runs from its line to the next line of kind
`removal-key`, loaded or not, or to the registry's end. One removal key at most is in force at a
place: one job signs, the statement command and `retain` take the same lock on each kind so a run
never straddles a statement, and a second key would double what a takeover gives. A key replaced
may be stated again later; it is in force only within the force of a statement naming it. A change
of the acknowledging keys (the party's key rotated) or of the window is a new statement, naming the
same removal key. A record is judged under the statement in force at its run (point 2), so a
changed window applies to every run after it: lengthened, it holds back the sessions not yet
removed; shortened, it lets them go sooner. Records made before it stay valid.

### 2. Where a removal key's records are good

A `session-removal` record whose `keyId` is the key id of a key a loaded statement names is a
**record under a removal key**. Let σ be the statement whose force holds the record's run (item 4):
in a store and its whole export, the journal's chain fixes it. It loads where all of these hold,
and nowhere else:

1. **Reach.** σ names the record's key, and the session's seal (the first that loaded for it, as
   today) is under a key at or before σ's signer in the walk, and the seal's line comes before the
   end of σ's force. This is §1.3a's rule, "its key is the key the seal loaded under or a key the
   walk reached after it", with σ's signer standing for the record's key, and with the end of σ's
   force in place of the end of the walk: a removal key removes nothing sealed after it was
   replaced or withdrawn, nor anything sealed under a signing key that did not state it.
2. **The acknowledgment** it carries holds under σ (point 3).
3. **The permit** it carries holds under σ, and meets σ's window (point 3a).
4. **The run.** Where the store holds the operator journal (a store, and its whole export), the
   record lies within the removal range (`removalFrom`, `removalBytes`) of a `retain` entry signed
   by the same removal key. That entry comes, in the journal's chain, after the `removal-key` entry
   naming σ and before the entry naming the next line of kind `removal-key`; its `registryFrom` is
   past σ's line and at or before the place where σ's force ends; and the seal's line ends at or
   before its `registryFrom`. The entry itself is held to its run (point 6, §4 step 9): its
   `acknowledgedBy` names the key ids of σ's `acknowledgedBy`, in its order; its range holds
   session-removal records signed by its key and nothing else; and its `sessions` is at least the
   number of those records.
5. **The scope.** The session's seal names its scope: a seal of version 2 or 3, of §3's form or
   §3c's, holding `scopeDigest`; and the record's `scope` (with its `scopeSalt` for version 3)
   digests to it, as §1.3a holds today. A seal that names no scope (§3's form, or §3c's eight
   members) seals a session of no scope identifier at every release, and also a session of one
   that a release before ADR-0036 sealed; a reader cannot tell the two apart, so a record under a
   removal key loads for neither.

**Several records naming one session.** An honest store holds at most one record under a removal
key for a seal: `retain` passes a session a record already names (`go/retain.go`, "recorded as
removed already") and a rerun after an uncertain end finds its own lines. Where a sealed session is
absent from the store, every record under a removal key whose `sessionId` is the session's and
whose signature verifies under its key is read, and the session is excused only where at least one
record names it (under the signing key by §1.3a, or under a removal key by items 1 to 5 and points
3 and 3a) and every such record under a removal key holds. A line whose signature does not verify
is no record, as today, and changes nothing. Where one fails, the session's finding is that record's, the first in the removal
file's order, though another record holds: `sealed-session-missing`, `retention-seal-time-malformed`
or a permit finding (point 6). The refusing reading is chosen. A record under a removal key that
fails is that key signing what a reader refuses; a holding record of the signing key or of the same
removal key must not hide it. The rule costs an honest store nothing, and gives no one a failure
they could not cause already: a record under a removal key must verify under it, and its holder can
make the session fail by removing it with no record at all. Records under the signing key are read
as today: any one that names the session excuses it, and one that names none is nothing.

**The evidence of order.** The registry and the removal file are separate, and neither names a
place in the other. The operator journal names both: each entry's `registryFrom` and `removalFrom`
(ADR-0056 §4), its place in one chain, and its `previous`, the digest of the line before it. The
statement's own entry, of body `removal-key` and signed by the signing key, names the statement by
its line's digest at its `registryFrom` (point 6), and every line of kind `removal-key` must be
named so. The chain therefore orders every statement against every `retain` run, and each run's
removal range against both, and fixes σ for each run.

**What a reader can prove** from a store or its whole export: that each record under a removal key
lies in a run that the chain places after the entry of a statement naming the key and before the
entry of the next statement; that the seal it names was in the registry the run says it read; that
the acknowledging party acknowledged the seal and, by its own clock, permitted the removal at least
the window that statement states after the later of the seal's time and its acknowledgment; that
the statement and each entry the signing key signed are that key's. Since each entry's `previous`
names the line before it, a run appended after a withdrawal's entry is outside the force
(`journal-entry-forged`), and one written in before that entry breaks the chain at the entry after
it (`journal-order`); either way its sessions are `sealed-session-missing`.

**What a reader cannot prove:** when the removal itself happened, since `statedAt`, `removedAt` and
an entry's `at` are each the signer's clock; only that it came with a permit the party signed at
`permittedAt`. Nor that a run read the registry it names, since its `registryFrom` is the removal
key holder's own claim, bounded only by the entries on either side and by the registry's length;
nor that the store's tail was not cut back. One who can rewrite the store can remove a withdrawal
and everything after it, as they can roll back any change, and only a copy kept elsewhere (an
export, the party's copies of the sessions) shows it.

**An export by scope** carries no journal (§5a; `go/export.go` writes it for a whole export only).
It reads a record under a removal key by items 1, 2, 3 and 5 alone, with σ any loaded statement
naming the record's key for which they hold. The exporter holds each such record to the journal
before it writes it into the cut (`go/scope_cut.go`): a record whose run is not within its key's
force, or whose permit does not meet the window of the statement in force at its run, is left out,
and its session is `sealed-session-missing` in the cut, but `session-removed` where a record under a
key the walk reached also names it, which the cut keeps alone. The exporter judges the statements
under the store's admissions (point 4) before it writes; the cut carries only the admissions of keys
its receipts name, so its own reading can load a statement the store refuses for naming an admitted
key that no receipt of the cut names. SPEC.md §5a says what such an export does
not show: that the run lay within the force of the statement naming its key, and so that the window
the permit met was the one in force at the run, rather than that of another statement naming the
same key whose reach holds the seal; and a tail cut back. A cut assembled by hand by one who holds
the removal key, not written by an exporter, can carry a record whose run lay outside its key's
force where the reach, the acknowledgment and the permit hold. The whole export is not affected.

**The reader's choice** (decided on 2026-12-24, #808). A verifier is not told that a store is an
export by scope: the manifest naming the scope is unsigned and read by `gateway export --check`
alone. So the reading above is a choice the reader names, `--scope-export`, on every check a
keeper of exports runs: `gateway verify`, `gateway export --check`, and verify-ts's `verify` and
`verifyStore` (`scopeExport: true`). The name is the code's own: SPEC.md §5a and `gateway export
--scope` call the thing "an export by scope"; "cut" is already the verdict member of a verdict by
scope, which works on a whole store too, and would read as that.

- It is separate from `--scope`. `--scope` alone never stops a statement asking for the operator
  journal; `--scope-export` neither requires nor implies `--scope`, since an export holds one
  scope's sessions and its verdict whole is of them. It is given after `--scope` where both are
  and before every other option, and refused (a usage error; no verdict from `verifyStore`) with
  `--require-journal operator` and with a decision-record directory: an export by scope holds
  neither an operator journal nor an action receipt.
- With it, a statement that loaded does not ask for an operator journal the store does not hold
  and stages no entry of: no `journal-missing`, and records under a removal key are read by items
  1, 2, 3 and 5 (and the acknowledgment and permit they carry), as above. Everything else is
  unchanged.
- Where the store does hold the operator journal, or stages an entry, the journal is judged as in
  any store and the records held to the run too (fail closed: the option never passes over a
  journal that is there).
- The verdict says so: the member `scopeExport`, `{"operatorJournal": "checked" | "not-checked"}`,
  present exactly when the option is given and written after `cut`, in both verifiers alike, and
  on standard error `scope export: operator journal not checked; a run's place in the force of the
  statement naming its key is not checked (SPEC.md §5a)`. It does not change `ok`.
- `gateway export --check --scope-export` finds `not-a-scope-export` at `manifest.json` where the
  manifest names no scope, and otherwise gives its answer `scopeExport`, `{"scope"}`; it checks the
  files alone.

What the option gives up is what SPEC.md §5a already discloses for a cut assembled by hand: the
run's place within its key's force, so which statement's window applied, and a tail cut back.
Without it, the export is `journal-missing`, as any store holding a statement and no journal.

### 3. What the removal key signs, and what a reader refuses under it

The removal key signs, and a reader accepts under it, exactly two things:

- **A session-removal record of `retain` or `store retain`.** The record of §1.3a, of the same
  kind and prefix, with two members more:
  - `acknowledgment`: the acknowledgment line the run removed the session on (ADR-0048), as one
    JSON object of exactly its members (`kind` `"retention-ack"`, `sessionId`, `sealSignature`,
    `finalCount`, `acknowledgedAt`, `keyId`, `alg` for a P-256 key, `signature`), from the file or
    from the lines the gateway kept alike. It holds where the line's `sessionId`, `sealSignature`
    and `finalCount` are the record's, its `keyId` is the key id of a key σ's `acknowledgedBy`
    lists, its signature verifies under that key over `judgment-pack-gateway/retention-ack/1:`
    and `canon` of the line without `signature`, and its `acknowledgedAt`, read by point 3a's
    grammar, is no earlier than the seal's `sealedAt`; a seal's `sealedAt` outside that grammar is
    found first, `retention-seal-time-malformed` (point 6), in place of that comparison. The last
    is the job's rule today (the
    gateway takes no acknowledgment stamped before its seal, at delivery or from a file), held by
    every reader so that the holder cannot use a line the job would refuse.
  - `permit`: the permit line the run removed the session under (point 3a), as one JSON object of
    exactly its members, holding as point 3a says.

  A record under a signing key holds neither `acknowledgment` nor `permit`, as before, and one that
  holds either loads nothing.
- **The `retain` entry of that run**, of the body §3f gives `retain`, unchanged, within the force
  (point 2). For `journal-order` its key takes the place of σ's signer.

Every other thing a removal key signs is refused by the rule that refuses a key no rotation
reached, which a removal key never is:

| Signed by a removal key | A reader finds |
|---|---|
| a receipt | `key-mismatch` (§1.4 order 3) |
| a seal of any form | it loads nothing; the session's seal is what it was |
| a `key-rotation` statement | `rotation-forged` (§3b check 2) |
| a `removal-key` statement | `removal-key-forged` |
| a hand-over record or a take-up line | it loads nothing (§3h) |
| an artifact-removal record | it loads nothing; the receipt is `artifact-missing` where its bytes are gone |
| a scope-removal record | it loads nothing; no step reads one (§1.3a) |
| a session-removal record without `acknowledgment`, with one stamped before the seal, outside its reach, of a seal that names no scope, or in no `retain` range under its key (a `remove-scope` range among them) | it loads nothing; the session is `sealed-session-missing` where it is gone |
| a session-removal record that holds in every respect but its seal's time, outside point 3a's grammar | it loads nothing; the session is `retention-seal-time-malformed` where it is gone (point 6) |
| a session-removal record that holds in every respect but its permit | it loads nothing; the session is `retention-permit-missing`, `retention-permit-forged` or `retention-permit-early` where it is gone (point 6) |
| a journal entry of any other body, or a `retain` entry outside its key's force | `journal-entry-forged` |

**What the holder of the removal key can do:** append records that make a sealed session read as
retained where the acknowledging party acknowledged that session's seal, no earlier than the seal's
time, and permitted its removal under keys σ lists, the permit at least σ's window after the later
of the seal's time and the acknowledgment's; the seal within the key's reach and naming the
session's scope, the record of that scope; and, in a store and its whole export, the run within
the key's force. With write access to the store, which the job has (point 7), that is: remove such
sessions with records a reader accepts. A session the party did not acknowledge or did not permit,
one whose permit is early, one sealed under a later signing key, one sealed after the key was
replaced or withdrawn, or one whose seal names no scope, removed by the holder, is a failure:
`sealed-session-missing`, `retention-seal-time-malformed`, or the permit finding.

The window is a reader's: the holder signs none of the three times the rule reads (point 3a), so it
cannot make a permit meet a window it does not. The gateway bounds the honest job further, by
`--scope`, `--limit`, the citations a run checks, and its own clock (point 3a); none of these binds
a holder who writes records by hand.

Against the sessions an honest run given the same lines would remove, the holder differs in these
cases, and in no other:

- **Sessions of no scope identifier.** `retain` never removes one: it goes only with its whole
  store (`go/retain.go`, `chooseRetained`). A reader could not check a record's `scope` against a
  seal that names none, so without item 5 of point 2 a permit for such a session would let the
  holder remove it under a scope identifier it chose. Item 5 refuses every record under a removal
  key whose seal names no scope, so no reader accepts the removal of a session of no scope, under
  any scope identifier. Where the seal names a scope, the reader refuses a record of another, as
  §1.3a does today. The party signs no permit for a session of no scope identifier (point 3a), so
  this holds twice.
- **A permit dated ahead.** A reader holds no clock, so a permit whose `permittedAt` is later than
  the time it was signed holds for every reader from the moment it exists: a party whose clock ran
  ahead, or that dated a permit ahead, lets the holder remove the session that much before the
  window has passed. Only the job's bound refuses such a permit, more than 300 seconds past its
  own clock (point 3a), and that binds no holder writing records by hand.
- **The job's own bounds:** `--scope`, `--limit`, the citations a run checks and the sessions it
  defers.

**Why the acknowledgment and the permit are in the record.** Today the `retain` entry carries only
the digest of the acknowledgments read and the acknowledging keys' ids (§3f), so a reader cannot
tell an acknowledged session from any other, and a holder of the removal key could make any sealed
session read as removed. Both lines are signed by the acknowledging party with a key no host of the
gateway holds (`acknowledgedByOwnKey`, `go/sink_retention_ack.go`), so carrying them bounds the
removal key to sessions the party said it holds, and to after the window by the party's own clock,
and a reader checks that from the record alone, in any copy.

### 3a. The permit, and the window a reader holds

**Where the window comes from.** From the statement in force at the run: its `window` (point 1),
signed by the signing key beside the removal key and the acknowledging keys. Not from a
configuration, which a reader does not have. The statement command copies it from its file's
`retention.window`; a change of window is a new statement.

`retain` and `store retain` refuse to run where their configuration's `retention.window` differs
from the window of the statement in force, naming both (point 4). Equal, and not merely no shorter:
one window is stated once and read by every reader, and the job's file says the same number, as it
already says the same acknowledging keys. A shorter window in the file would remove nothing sooner,
since the job holds the reader's rule before it signs (below), and would only claim sessions due
that no reader accepts. A longer one would be a second, unstated policy of the job's that no reader
can see; where the operator wants a longer window, it states it.

**The permit line.** One canonical JSON object (SPEC.md §1.1), at most 4095 bytes (a removal
line's bound, `removalLineBound`), of exactly these members:

| Member | Value |
|---|---|
| `kind` | `"retention-permit"` |
| `sessionId` | the session's id, as its receipts and its seal carry it |
| `sealSignature` | the seal's `signature`, 128 lowercase hexadecimal characters, as the seal record carries it |
| `finalCount` | the seal's `finalCount`, as the seal record carries it |
| `permittedAt` | the acknowledging party's clock when it signed: UTC, to the second, `YYYY-MM-DDThh:mm:ssZ` |
| `keyId` | the id of the key the line is signed under, one `retention.acknowledgedBy` lists, derived as an acknowledgment's is |
| `alg` | `"ES256"` under a P-256 key, inside what it signs; absent under an Ed25519 key |
| `signature` | over the bytes `judgment-pack-gateway/retention-permit/1:` followed by `canon` of the object without `signature`: Ed25519, or ECDSA P-256 SHA-256 as `r‖s` with s ≤ (n − 1)/2; 128 lowercase hexadecimal characters |

The line's form rules are the acknowledgment's (`docs/design/engine-config.md`, "An acknowledgment
line"): a line whose `alg` is not the listed key's algorithm, or a high-S signature, does not
verify; a DER signature and any other `alg` value are not of the line's form. With a 32-character
session id an Ed25519 permit is 461 bytes, a P-256 one 475. What it states: at `permittedAt`, by
the party's clock, the party held this seal and every receipt it counts, and it permits the
gateway's copy of the session to go.

**One key, two prefixes.** A key `acknowledgedBy` lists signs acknowledgments and permits alike;
there is no second list. This is sound because the two signing inputs begin with different
prefixes, `judgment-pack-gateway/retention-ack/1:` and `judgment-pack-gateway/retention-permit/1:`,
neither a prefix of the other, each followed by canonical JSON whose `kind` differs. An
acknowledgment offered as a permit is not of a permit's form (it holds `acknowledgedAt` and not
`permittedAt`, and its `kind`), and its signature, made over the acknowledgment's prefix, does not
verify over the permit's; the reverse alike. What a reader checks of a permit: exactly its members,
each of its form; `kind` `"retention-permit"`; its `keyId` the id of a key σ's `acknowledgedBy`
lists, which need not be the acknowledgment's; its `alg` that key's algorithm; its signature over
the permit's prefix; its `sessionId`, `sealSignature` and `finalCount` the record's. A second list
was weighed: it separates nothing a reader can hold, since the party signs both from the same
holdings, often in the same job, and a key service signs the bytes it is given without seeing their
prefix (option D); and it doubles the pinning and the rotation of the party's keys. No key the
gateway signs with, and no removal key, may be listed (point 4), so a permit is never the
gateway's own line.

**The reader's rule.** For a record under a removal key, with σ as in point 2:

`permittedAt` ≥ max(`sealedAt`, `acknowledgedAt`) + 86400 × σ's `window` seconds

where `sealedAt` is the seal's, the first that loaded for the session, signed by the signing key;
`acknowledgedAt` is the carried acknowledgment's and `permittedAt` the carried permit's, both
signed by the acknowledging party. Equality holds. No other time is read: not the record's
`removedAt`, not an entry's `at`, not any clock of the reader's or of the host that ran `retain`.
Today the job judges the window from the later of the seal's time and the acknowledgment's, to its
own clock (`chooseRetained`, `go/retain.go`); the reader's rule keeps that start and puts the
party's signed time in place of the job's clock.

**The times, and one grammar for them.** The rule reads `sealedAt`, `acknowledgedAt` and
`permittedAt` by one grammar and no other:

- exactly `YYYY-MM-DDThh:mm:ssZ`: twenty characters, four digits to the year and two to every other
  field, `T` and `Z` in capitals, no offset but `Z`, no fraction;
- naming an instant the calendar holds: a month from 01 to 12, a day the month has in that year,
  an hour from 00 to 23, a minute and a second from 00 to 59 (no `:60`);
- each time taken as its Unix seconds, the seconds since `1970-01-01T00:00:00Z` with no leap
  second counted, and the window as 86400 × `window` seconds: the rule is
  `permittedAt` ≥ max(`sealedAt`, `acknowledgedAt`) + 86400 × `window`, in integers.

Both verifiers and `retain` read the three times by this grammar, never by a general date parser.
Today `chooseRetained` reads a seal's time with Go's RFC 3339 parser (`go/retain.go:657`), which
takes an offset and a fraction, and the TypeScript verifier's parser differs from it; two readers
of one record must not disagree on its window. A time outside the grammar is never passed over:
- an `acknowledgedAt` outside it makes the acknowledgment not of its form, so the record loads
  nothing (`sealed-session-missing`), as an acknowledgment line not of its form is refused today;
- a `permittedAt` outside it makes the permit not of its form (`retention-permit-forged`);
- a `sealedAt` outside it makes the record fail closed with a finding of its own,
  `retention-seal-time-malformed` (point 6). A seal of §3's form holds `sealedAt` as a bare string
  (SPEC.md §3), which `loadSeal` loads without reading it, and the versioned seals check its shape
  and not the calendar, so a seal can load with a time no reader can hold the window to. The term
  is never dropped from the maximum, which would let the acknowledgment's time alone decide where
  the seal's could not be read. A finding of its own, and not `retention-permit-early`, because the
  fault is the seal's, which the signing key signed, and not the party's.

`retain` under a removal key reads the three times by the grammar as well. A session whose seal's
time is outside it is handled as a seal that states no time the command reads is today
(`go/retain.go:657`): a line of the acknowledgment file naming it refuses the call (exit 1), and a
kept line keeps it, named, exit 4 (counted `operator`).

Why it cannot be shortened by those it must not trust:
- **The removal key's holder** signs none of the three times. Among genuine lines it can choose
  only an earlier acknowledgment of the same seal, which is the party's own earlier word that it
  held it, or a later permit, which lengthens.
- **A wrong clock on the retain host** is read by no reader.
- **The seal's time**, the signing key's, can only lengthen the window, being one term of a
  maximum. A serving host whose clock was behind gives an early `sealedAt`, and then the
  acknowledgment's time, which the party signed, decides; the gateway takes no acknowledgment
  stamped earlier than its seal, at delivery (ADR-0048, amendment §1.4) or from a file, and no
  reader takes one in a record (point 3).
- **The two times that decide in practice**, `acknowledgedAt` and `permittedAt`, are both the
  party's. Where one key's holder signed both lines, they are on one clock, and a constant error of
  that clock cancels. Where they are not, it does not: σ may list up to four keys, and a permit's
  key need not be the acknowledgment's (a sink acknowledging and a keeper permitting, or a key
  rotated between the two), so the two lines may be on two clocks, and the window is shortened by
  as much as the permit's clock runs ahead of the acknowledgment's. Each listed key's holder is
  trusted for its clock alike (point 3a, what the party builds, item 2). A rule that the permit be
  signed by the acknowledgment's key was weighed and not taken: it binds nothing against the holder
  of a listed key, who can sign both lines, and it would stop a party from rotating its key within
  a window.

**An acknowledging party with a wrong clock** is the trusted second party, as for acknowledgments
today (ADR-0048). A clock that moved forward between an acknowledgment and a permit by some amount
shortens the window by that amount; one that moved back lengthens it. A party that lies, signing a
permit with a time it chose or for a seal it does not hold, has sessions removed early, or with no
copy left; no reader can tell, and reading back from the party can. A party whose clock is ahead of
the job's by more than 300 seconds at a permit is caught by the job (below), not by a reader.

**No expiry.** A permit states a fact about the past: at `permittedAt` the party held the session
whole and the window had passed. It does not expire. A reader could not hold an expiry, since the
time of removal is `removedAt`, the holder's own claim; an expiry would bind the honest job alone,
at the cost of a permit signed again each period for each session still waiting. So a permit may be
signed at any time once the window has passed, and a job run once a day uses permits signed earlier
that day or on any earlier day. What this leaves is data the party loses after it signed a permit
and before the job removes the session: the party's own retention, as for an acknowledgment
(ADR-0048, amendment §1, "A sink that loses data after acknowledging").

**How `retain` obtains permits: a file.** `--permits <file>`, beside `--acknowledgments <file>`,
`--acknowledgments-kept`, or both. It is read as the acknowledgment file is: whole, before the
registry, ending in a line feed, each line under 4096 bytes, at most 10000 lines. It is required
where the configuration carries `retention.removalKey`, and refused without it (a record under the
signing key carries no permit); either refusal is exit 1, nothing done. A file of its own, and not
permit lines among the acknowledgments: it serves both acknowledgment modes, kept lines having no
file; the acknowledgment file's form, and the digest the journal entry names, stay as they are; and
the two lines are signed at different times, an acknowledgment at or soon after the seal and a
permit a window later, so a keeper writes them at different times in any case.

What the run does with it:
- A file that does not end in a line feed, a line over the bound, more than 10000 lines, or a line
  that is not one canonical JSON object of a permit's form refuses the call, nothing removed (exit
  1), naming the line by its number: the file is wrong, as with an acknowledgment file.
- For each session the run would otherwise remove (acknowledged, held, of the scope, past the
  window by its clock, not deferred), the permit naming it must hold: its key one the statement in
  force lists, its signature verifying, its `sealSignature` and `finalCount` the seal's, its
  `permittedAt` no later than the job's clock and 300 seconds, and the reader's rule under the
  statement in force. Where it holds, the session is due. Where anything but the reader's rule
  fails, or two lines name the session, the session is kept, named, and the run exits 4 (counted
  `operator`), as an unusable kept acknowledgment does today.
- A session of a scope identifier whose seal names no scope, one a release before ADR-0036 sealed,
  is not removed under a removal key, since no reader would accept its record (point 2, item 5). It
  is kept, counted with the scope's (`scope=`) and named in a note, as a kept line naming a session
  of no scope is; it is a standing reason, not a fault, so the call is not refused for it. It goes
  with its scope identifier (`remove-scope`) or its store, or by a run under the signing key before
  the statement (point 5, step 3). A session of no scope identifier is handled as today.
- A sealed session that holds no receipt (`finalCount` 0) is of this kind at every release: a
  session that holds no receipt is sealed in §3's form whatever its scope (SPEC.md §3), there
  being no receipt for a scope digest to be held to. The PostgreSQL kind knows its scope
  identifier from its row, and today's `retain` removes it where an acknowledgment names it; under
  a removal key it is kept, as the bullet above says, and nothing more is asked for it: no permit,
  and the party signs none (an export by scope does not hold such a session, so a party that
  reads by scope does not see it). It is counted apart, `empty=`, in the summary, beside `scope=`,
  so an operator counts them from the run's output; it is never counted `operator` and never
  makes the run exit 4, with an acknowledgment naming it or without, within the permit grace or
  past it. It holds no receipt and no payload; what the store keeps of it is its row and its seal.
  `remove-scope` removes it with its scope identifier, by its row, under the signing key, as it
  removes every session of the scope; what then remains is its seal (the session's id, `sealedAt`,
  `finalCount` 0, the key id and the signature, and no scope) and the records `remove-scope`
  writes, which name the scope identifier as they do for every session it removes. Removal under
  a removal key with no permit, a reader accepting it by the seal's signed count of 0, was
  weighed and not taken: a second rule in both verifiers for a session that holds nothing.
- A session whose permit fails the reader's rule alone, or that no permit names, is kept within the
  window (counted `window`) until one day past the window by the job's clock, the permit grace: a
  party that writes permits once a day has written one by then, whichever of the two runs first.
  Past the grace it is kept, named (an early permit, or none), and the run exits 4 (counted
  `operator`), so a party that holds a shorter window, or signs nothing, is seen.
- A permit naming a session the run does not take (none acknowledged, not held, recorded as removed
  already, of another scope or another store) is passed over, and one note counts them: the file
  may be cumulative, and may serve several stores.
- The summary keeps its one form. The `retain` entry is unchanged: it names the acknowledgments'
  SHA-256 and not the permits'; each record carries its own permit, which says more.

The 300 seconds are the tolerance an acknowledgment's time has at seal delivery
(`retentionAckClockTolerance`, `go/sink_retention_ack.go`): two clocks. A permit dated further ahead
of the job's clock comes from a party whose clock is ahead, and taking it would remove early by as
much. A reader holds no such bound, having no clock to hold it to.

Weighed and refused:
- **`retain` asks the party for permits**, in bulk, over the receipt sink's endpoint. The party
  would serve a new request whenever the job runs, an always-on service a keeper does not have; the
  job's file would name the party's address and any credentials it requires; and a host that holds
  the removal key would gain an outbound path. Left as later work: a request may be added beside the
  file where a party serves one, carrying the same line.
- **Both, a file and a request:** two paths to build, test and secure for one line.
- **Permits carried on later seal deliveries and kept by the serving gateway:** the serving
  instances would need a new member and version, a store that seals nothing more would get no
  permit, the sink would have to know the window, and a keeper has no delivery to answer.
- **One line for the acknowledgment and the permit:** the two times must be signed at different
  moments, the acknowledgment when the party first holds the seal and the permit a window later. A
  line signed once, after the window, would leave a sink nothing to answer a seal with, and would
  sign the start of the window at its end.

**What the acknowledging party builds.** A receipt sink and a keeper alike:
1. The permit line above, signed under a key `retention.acknowledgedBy` lists; the key that signs
   its acknowledgments may sign it, a key service's key version among them.
2. Before it signs a permit for a seal, each of: it acknowledged that seal, having signed a
   `retention-ack` naming its session, signature and count; it holds, read back at the time of
   signing, the seal and every receipt the seal counts, `callIndex` 0 to `finalCount − 1`, each
   verifying under the gateway's key history (ADR-0052) and naming the one before by
   `prevSignature`, which it checked before acknowledging (ADR-0048, amendment §1.7) and checks
   again; every receipt of the session carries one scope identifier, and the seal names it (a seal
   of version 2 or 3, holding `scopeDigest`); its clock is synchronized to a time source it
   trusts, as is every clock under which a key σ lists signs, and reads no earlier than the latest
   time it has signed; and by that clock at least the window has passed since the later of the
   seal's `sealedAt` and its first acknowledgment of the seal. Where any fails it signs nothing for
   the seal: in particular no permit for a session of no scope identifier, nor for one whose seal
   names no scope, which no reader would accept (point 2, item 5). A seal or a receipt it no longer
   holds is a loss it reports.
3. `permittedAt` is its clock at signing, never a later time: a reader cannot refuse a permit
   dated ahead (point 3, "A permit dated ahead").
4. The file: one permit a line, canonical, each followed by a line feed, at most 10000 lines,
   written beside and renamed into the place the job reads, so the job never reads half of it; at
   least once a day; it may keep a permit for a session already removed, and drops it once the
   session's removal record is in the job's output or after a horizon of its own.
5. The window, from the operator: the statement's, the number in `retention.window`. A party that
   holds a shorter one signs permits the job keeps as early; a longer one delays removal.

A party that signs no permits means that `retain` under a removal key removes nothing: every
acknowledged session is kept, and after its window and the grace is named, with exit 4, at each run.

**With #809.** The permits file is read whole before the registry, and each permit is judged in the
phase that chooses the sessions and signs their records, before the store's lock is taken. Under
the lock the statement in force, its key, acknowledging keys and window, is read again; where it
changed, the run refuses, writing nothing and discarding what it signed (point 4). A missing or
refused permit keeps its session, named, exit 4, decided before the lock. No permit is read or
judged under the lock.

**Which records need a permit.** Only records under a removal key, which are made from engine
version 70. A record under the signing key carries none and is read as today, at every version; one
carrying `permit` loads nothing. A verifier of this release holds every record under a removal key
to the permit, whatever the engine version of any configuration: a reader reads the store.

**Size.** Each removed session leaves its seal (about 390 bytes, ADR-0048 amendment §4) and its
record. Canonical lines, a 32-character session id, a short label and scope identifier, salted:

| | Record today | Acknowledgment line | Permit line | Record under a removal key |
|---|---|---|---|---|
| Ed25519 | 587 bytes | 461 | 461 | 1537 bytes |
| P-256 throughout | 601 bytes | 475 | 475 | 1579 bytes |

So about 950 bytes more a session (978 with P-256): about 1.9 KB a session with its seal, about 1.9
GB a million sessions, against about 1 GB today. The longest record the forms admit (a session id,
scope identifier and label of 128 bytes each, P-256) is 2138 bytes, within the removal line's bound
of 4095 (`removalLineBound`; the PostgreSQL kind's `gateway.removal_records` check). Carrying only
the members of each line that the record does not already hold (its time, `keyId`, `alg` and
`signature`), and rebuilding the signed bytes from the record's `sessionId`, `sealSignature` and
`finalCount`, would save about 470 bytes a session (1066 against 1537). It is not taken: each
verifier would rebuild two signing inputs, two implementations that could differ; the whole lines
are what the party hands over, copied byte for byte and read by the one parser that reads a file's.

### 4. Separation

- **No key of the signing history.** A statement naming a key the walk has reached is
  `removal-key-refused`. A rotation to a key a loaded statement named, as its `removalKey` or among
  its `acknowledgedBy`, is `rotation-key-refused` (§3b check 4, extended to both; the check reads
  every statement that loaded before the rotation's place, before the admission refusal below drops
  any, so a rotation to a key named only by a statement later refused is refused too), and the rotation
  commands refuse to make one: a rotation of the signing key to an acknowledging key would let the
  party's key sign seals and the gateway's lines, and one to a removal key would let the job's. A
  key verifies receipts and seals, or `retain`'s records and entries, or acknowledgments and
  permits, never two of these.
- **No admitted key** (SPEC.md §3g). An admitted key is not a key the walk reached, so the two
  rules above do not reach it, and it is refused both ways:
  - a statement naming, as `removalKey` or in `acknowledgedBy`, the `admittedKey` of an admission
    that holds §3g's conditions 1 to 6 is `removal-key-refused`;
  - an admission whose `admittedKey` a line of kind `removal-key` names, as `removalKey` or in
    `acknowledgedBy`, where that line's signature verifies under a key the walk reached, loaded or
    not, admits nothing, so a receipt under that key is `key-mismatch`.

  Each side reads only what does not depend on the other: §3g's conditions 1 to 6 depend on the
  walk's rotations alone, and a statement's signature on the key that signed it, so neither
  reading waits on the other's result. Refusing one side alone would leave the key verifying in
  the other role: a removal key admitted would let the job sign receipts that verify, and an
  admitted key stated would let the serving host that holds it in memory sign records. Both sides
  need the signing key's signature, so no one without it can make either happen; the run-time
  login cannot sign a line of kind `removal-key` that verifies. The statement command refuses a
  key an admission in the store admits; a serving instance makes each admitted key afresh, in
  memory, and never names one a statement names.
- **No acknowledging key.** A statement naming a key among its own `acknowledgedBy`, or listing a
  reached key there, is `removal-key-refused`. The statement command refuses the same against its
  file, and also a removal key or an acknowledging key that is one `keysSignedWith` counts (the key
  in force, the seed's, the walk's).
- **At load.** `retention.removalKey` is a version-70 member, refused by name below it. Its public
  key may not be its own pin of the signing key (point 5), the top-level `signingPublicKey`, or a
  key `retention.acknowledgedBy` lists.
- **At a run of `retain` or `store retain`** of a binary of this release, at every engine version:

  | Statement in force | The file names `retention.removalKey` | The run |
  |---|---|---|
  | none: no statement, or the last names none | no | signs with the signing key, as today |
  | none | yes | refused: the registry states no removal key |
  | names a key | no | refused: a removal key is in force, and the signing key signs no record of `retain` while one is |
  | names the file's key, signed by the key in force, listing the file's `acknowledgedBy`, stating the file's `retention.window` | yes | signs with the removal key, under `--permits` (point 3a) |
  | names a key, otherwise | yes | refused, naming what differs: another key; signed by an earlier signing key (state it again); another acknowledging list; another window |
  | a statement finding | either | refused |

  The run reads the statement in force again where it writes, under the lock, and refuses, writing
  nothing, where it changed; a run that signs its records before the lock (#809) discards them then.
  Refusing rather than falling back to the signing key is chosen because a fallback keeps a job
  that still holds the signing key working, unseen. A reader does not hold this rule: the signing
  key's holder can sign any record, and a `retain` record under it verifies as before.
- **At a start.** A serving instance never opens the removal key and never writes a statement. It
  starts beside a statement and beside a statement finding, which `gateway verify` reports: the
  removal key signs nothing a serving instance reads (point 5). A file that carries
  `retention.removalKey` is refused at a start where its public key is a key the instance signs
  with, as an acknowledging key is.
- **A statement finding: serving continues, retention stops.** `ownReading`
  (`go/rotation.go`) keeps statement findings out of the finding the serving walk returns, as
  decided here: a start refuses only for a rotation or a store continuation that does not hold.
  `retain`, `store retain` and the statement commands refuse while a statement finding stands, and
  `gateway verify` fails the store. Since no line of kind `removal-key` loads after one that fails
  (point 1), the finding stands until a store rotation (§3d) starts a registry without it. On the
  PostgreSQL kind the run-time login can insert a registry line, so it can cause this: append a
  line of kind `removal-key` that does not load, and stop retention until a store rotation, and
  fail verification. It cannot stop serving by it, and it cannot make a statement, a record or an
  entry load. Stopping serving for a statement finding was weighed and not taken: a statement
  finding endangers no line a serving instance signs or reads, so serving has nothing to refuse;
  and it would add a second line by which the run-time login stops every start, beside the
  rotation that does not load, which stops one today (`engineWalk`, `ownReading`).
- **Everything else** signs as before, under the signing key, at every version: `remove-scope`,
  `store remove-scope`, `remove-artifact`, `seal-open`, `store rotate`, the rotation commands and
  every write of a serving instance.

### 5. Configuration, and the order of an upgrade

Engine version 70 (`removalKeyVersion`, `"70"`; further behaviour of the version declared as
aliases of it, as version 69's are, and `engineVersion` moved to it) adds one member,
`retention.removalKey`, read by `retain` and `store retain` alone. It holds exactly one of:

- `seed`: a seed file of the removal key's own, Ed25519, read as the top-level `seed` is; or
- `keyVersion` and `publicKey`, with `algorithm` `"ES256"` optional: a key service's key version,
  held to its public key before anything is signed, as `signingKeyVersion` is held to
  `signingPublicKey` (ADR-0050, ADR-0053);

and always `signingPublicKey`, with `signingKeyAlgorithm` `"ES256"` optional: the signing key in
force, pinned and not held, to which the run walks the registry and under which it holds the
statement. Where the file also gives the top-level `signingPublicKey`, the two are equal, or the
file is refused. With the member a run opens neither the top-level `seed` nor `signingKeyVersion`;
`seed` stays a member of every file and the run reads nothing at its path.

**In whose file.** In the file `retain` or `store retain` reads. The intended form is a file of the
job's own, at 70, on a host that holds the removal key and not the signing key. A retain file at a
later engine version beside serving instances at an earlier one runs today, and stays so: `retain`
takes no start lease (ADR-0072) and writes no engine version into one (ADR-0091). The statement
command's file is the operator's, naming the signing key, at 70.

**The serving instances need nothing**: no member and no new version, and their files stay as they
are. What reads a statement is the binary, not the configuration: a verifier, `retain` and the
statement command of this release read statements and records under a removal key at every engine
version, as they read rotations. Engine version 70 gates the member and the statement commands
alone. ADR-0091's one engine version among the instances of one database concerns the serving
instances alone, and is unchanged.

Traced for a serving instance at engine version 64 on the binary of this release, the job's file at
70:
- Its start walks the registry (`engineWalk`). This release's walk reads a line of kind
  `removal-key` as a statement and as nothing else, at every engine version, never as a seal. A
  statement finding is kept apart from a rotation finding: `ownReading` refuses a start only for a
  rotation or a store continuation that does not hold, so neither a statement nor a statement
  finding stops a start.
- It reads the removal records for two things only: the ids of the nonce form that a line names,
  loaded or not (`go/session_labels_index.go`), and artifact-removal records (`/act`, `seal-open`,
  by `loadRemovals`). Neither reads a session-removal record's key, so records under a removal key
  change nothing it does.
- It signs nothing under the removal key, writes no statement, and appends its own journal entries
  after the statement's entry as after any other.

So the operator's serving files stay unchanged at 64; only the job's file moves to 70. A binary of
this release is still needed on every host (step 1), since the reading is the binary's.

**The order of an upgrade:**

1. The binary of this release on every host that serves, retains, exports or verifies the store; on
   the PostgreSQL kind one instance at a time at the version it serves at, which ADR-0091 admits.
2. The removal key made on the job's host: a seed file there, or a key version whose permission to
   sign the job's identity alone holds. The job's file at 70 with `retention.removalKey`.
3. The acknowledging party signing permits and writing the file the job reads (point 3a), with the
   window it is given. The job's last run under the signing key, before step 4, removes what is
   due by today's rules, sessions whose seal names no scope among them; after step 4 those are
   kept (point 3a).
4. The statement command, once, with the operator's file. **This is the step with no way back for
   readers of an earlier release** (below). From it on, no command of an earlier release writes the
   store (below, "An availability edge").
5. The job's next run signs with the removal key, with `--permits`. The signing key, and any
   permission to sign with it, are then taken from the job's host.

Between steps 4 and 5 the job's host still holds the signing key. A `retain` of an earlier release
run there then would sign records with it, which every reader accepts, beside a statement in force:
the order alone keeps it out, since step 1 put this release's binary on that host, and nothing in
the store refuses the earlier binary.

Going back within this release: a statement naming none, then the job's file without the member
and the signing key on its host again. Records made under the removal key stay valid.

**A binary of an earlier release** (v0.56.0 or earlier) beside a statement is not fenced off. The
line numbers below are of the code this record was written against.

- **It starts and serves.** Its walk finds no rotation kind in the statement
  (`go/rotation.go:77-91`), so it reads the line as a would-be seal (`go/rotation.go:296-322`),
  which loads nothing from a line with no `sessionId`, `sealedAt` or `finalCount`
  (`go/rotation.go:398-405`). The line's `keyId` is the key in force, which `heldUnderAnotherKey`
  passes (`go/key_service_signer.go:495-509`). Its start reads no session-removal record's key.
- **A removed session is not reborn there.** A request naming it is refused by its seal, which
  `retain` leaves in the registry (`go/act.go:1090-1093`, `go/serve.go:3164-3173`). A nonce label
  is refused by any id a removal line names, loaded or not (`go/session_labels_index.go:22-27`,
  `go/session_labels_index.go:91-112`), so a record that does not load there still keeps its
  session's id from being taken again.
- **Its verifiers fail the store.** Its `gateway verify` and `gateway export --check` fail it from
  the statement's entry on (`journal-entry-forged`, a body kind it does not know) and at each
  session retained under a removal key (`sealed-session-missing`); its `gateway export --scope`
  leaves the statement out, and the cut fails alike.
- **An availability edge.** There the statement's journal entry is `journal-entry-forged`, and
  `judgeOperatorJournal` returns at the first such entry, before it finds which command seals the
  journal leaves unnamed (`go/operator_journal.go:610-614`). An earlier release's command that
  begins the journal (`go/operator_journal.go:935`) therefore takes the unnamed command seals for
  none, and one that names command seals in its entry, `seal-open` among them, drops from it a
  command seal an interrupted run left unnamed (`go/operator_journal.go:1161`); this release's
  verifier then reports that seal's line `journal-entry-missing`. An earlier release's rotation
  commands, which lack check 4's extension (point 4), could rotate to a stated key. Operators run
  no command of an earlier release that writes the store once the statement is written:
  `seal-open`, the `store` commands, `retain`, `remove-scope`, `remove-artifact` and the rotation
  commands. The guide says so at step 4.
- **Its `retain`** signs with the signing key where its host holds the key, which a reader accepts
  and this record's separation does not; after step 5 that host holds no signing key.

A fence of the schema on the PostgreSQL kind is not built: the last two harms are the only ones;
the order prevents the last, and the order with the guide's instruction the one before, since a
host of step 1 holds no earlier binary.

**No way back, from the statement's write.** Installing this release's binary (step 1) and the
job's file (step 2) write nothing into the store, and going back from them is putting the earlier
binary back. The statement's write (step 4) is the step after which no verifier of v0.56.0 or
earlier passes the store again. The registry and the journal are append-only, so the line and its
entry stay; a withdrawal is one more line and one more entry of the same kinds, which such a
verifier fails as well, so withdrawing the key does not restore it. A store that such a verifier
passes is a new store, by a store rotation (§3d), whose registry holds no statement while the old
one keeps failing it; or a store restored from before the statement, without what came after.

### 6. Verifiers, findings and the corpus

Both verifiers, Go (`go/rotation.go`, `go/retention.go`, `go/operator_journal.go`) and TypeScript
(`verify-ts/src/rotation.ts`, `verify-ts/src/verify.ts`), read alike:

- **§4 step 2** walks statements beside rotations and seals: each line of kind `removal-key` loads
  or is a finding. The report carries the observation `removal-key` for each statement that loaded:
  `observation`, `statement`, `keyId`, the removal key's id, and `window`, the last two absent for a
  withdrawal.
- **§4 step 4** reads a record under a removal key by points 2, 3 and 3a, with the operator
  journal's entries loaded first, and where several records name one session, by point 2's rule
  for them. A sealed session absent from the store that such a record names is no finding, and
  carries the observation `session-retained` in place of `session-removed`. A session absent whose
  record under a removal key holds in every respect but its seal's time or its permit is one of:
  - `retention-seal-time-malformed`: the seal's `sealedAt` is outside point 3a's grammar;
  - `retention-permit-missing`: the record holds no `permit`;
  - `retention-permit-forged`: the permit is not of its form (a `permittedAt` outside the grammar
    among them), its `keyId` is not of a key σ lists, its signature does not verify over the
    permit's prefix, or it names another session, seal or count;
  - `retention-permit-early`: it holds but for the rule, `permittedAt` earlier than the later of
    the seal's time and the acknowledgment's by less than σ's window;

  each `{status, sessionId}`, in place of `sealed-session-missing`, the first of the four in this
  order. A record that fails anything else loads nothing, and the session is
  `sealed-session-missing`, or the journal finding. No finding refuses a permit dated after the
  reader's own time, since a reader holds no clock: a permit dated ahead holds (point 3, "A permit
  dated ahead"), and only `retain`'s 300-second bound refuses one.
- **§4 step 9** reads the body `removal-key`, written by the statement commands: `by`, `statement`,
  and `statementDigest`, the SHA-256 of the statement's line without its `0x0A`; its `registryFrom`
  the place where the line begins, its `removalFrom` the removal file's length. And:
  - `journal-entry-forged` also where an entry under a removal key is of another body, or a
    `retain` entry lies outside its key's force;
  - `journal-order`: an entry under a removal key takes the place of the key that stated it;
  - `journal-entry-mismatch` also where a `removal-key` entry's `registryFrom` is not where a line
    of its digest begins, or its `statement` is not that line's; and where a `retain` entry under a
    removal key names in `acknowledgedBy` other than the key ids of σ's `acknowledgedBy`, in its
    order, holds in its range a line that is not a session-removal record signed by its key, or
    counts in `sessions` fewer than the records in its range. `sessions` is held to at least the
    records and not to equal them, because a run also counts each session a record of an earlier
    run already names whose files it removes now (`go/retain.go`, `go/store_retain.go`), and such
    a session gets no new record;
  - `journal-entry-missing` also where a line of kind `removal-key`, loaded or not, anywhere in the
    registry, is named by no entry;
  - `journal-missing` where a statement loaded and the store holds no operator journal, as
    `--require-journal operator` makes it, but not in a store read with `--scope-export` (point 2,
    "The reader's choice"), whose verdict carries `scopeExport`,
    `{"operatorJournal": "checked" | "not-checked"}`, instead.

Three new findings of the registry, each `{status, statement}`, `statement` being the ordinal the
line would take, with neither `sessionId` nor `rotation` (§5a's list of findings that name no
session grows by them):

- `removal-key-forged`: a line of kind `removal-key` not of its form (a `window` missing, or outside
  1 to 36500, among them), or not signed by the key in force at its place;
- `removal-key-order`: its `statement` is not one more than the last that loaded;
- `removal-key-refused`: it names a key the walk has reached or one of its own acknowledging keys,
  lists a reached key as acknowledging, or names, either way, a key an admission admits (point 4).

An admission (§3g) whose `admittedKey` a line of kind `removal-key` that verifies names admits
nothing (point 4), so a receipt under it is `key-mismatch`, a finding §3g already has.

The three permit findings and `retention-seal-time-malformed` name a session, and join §5a.1's list
of findings that withhold one under a session-scoped verdict, beside `sealed-session-missing`.

**A verifier of v0.56.0 or earlier**, in Go and in TypeScript alike: the statement loads nothing;
its entry is `journal-entry-forged`; a record under a removal key loads nothing (its key is not
reached, and `acknowledgment` and `permit` are members it does not take), so the session is
`sealed-session-missing`; the report's `ok` is false. It passes nothing this release fails.

**SPEC.md:** §1.3a ("A removed session": the record's signer, the line that still says "under the
gateway's signing seed" corrected; `acknowledgment` and `permit`; `session-retained`; a verifier
written before removal keys); §1.5's table of where `alg` sits (the statement; the permit; records
under a removal key); §3b check 4, extended to the acknowledging keys; §3g (an admitted key and a
stated key refused both ways); a new §3i, "The removal key" (the statement and its `window`, its
loading, its force and reach, the record and the scope its seal must name, several records naming
one session, the permit line, the reader's rule and the grammar of its three times, the findings,
what it establishes, what its holder can do beyond an honest run, an earlier verifier); §3e (the key
history holds no removal key); §3f (the body `removal-key`; entries under a removal key; the four
journal findings); §4 steps 2, 4 and 9; §5 (what the holder of a removal key can do; what an
acknowledging key gives); §5a (the findings that name no session; the permit findings in §5a.1's
list; an export by scope keeps every statement, as `registryOfCut` keeps rotations, reads records
under a removal key by reach, acknowledgment and permit, and does not show the force or which
statement's window applied); §6 (the statement commands; `retain` under a removal key, `--permits`);
§7 (the vectors).
`docs/design/engine-config.md`, "Retention by acknowledgment", gains the permit line and the
permits file, with a worked example under the synthetic key of its acknowledgment example.

**Corpus vectors** in `corpus/v3/stores`, each run by both verifiers:

- Statements: `v3-removal-key-stated` (holds; `removal-key`, `session-retained`),
  `v3-removal-key-replaced` (a run under each key within its force; holds),
  `v3-removal-key-withdrawn` (holds), `v3-removal-key-restated-after-a-rotation` (a session sealed
  under the new key retained; holds), `v3-removal-key-window-changed` (a statement naming the same
  key with another window, a run under each, each permit meeting its own window; holds),
  `v3-removal-key-statement-forged`, `v3-removal-key-statement-changed-after-signing`,
  `v3-removal-key-statement-extra-member`, `v3-removal-key-statement-without-a-window` and
  `v3-removal-key-statement-window-zero` (`removal-key-forged`),
  `v3-removal-key-statement-out-of-order` and `v3-removal-key-statement-replayed`
  (`removal-key-order`), `v3-removal-key-names-the-signing-key`,
  `v3-removal-key-names-an-earlier-signing-key` and `v3-removal-key-names-an-acknowledging-key`
  (`removal-key-refused`), `v3-removal-key-rotation-to-a-stated-key` and
  `v3-removal-key-rotation-to-an-acknowledging-key` (`rotation-key-refused`),
  `v3-removal-key-names-an-admitted-key` and `v3-removal-key-lists-an-admitted-key`
  (`removal-key-refused`), `v3-removal-key-admission-of-a-stated-key` (the receipts under it
  `key-mismatch`), `v3-removal-key-run-time-line-stops-retention` (an unsigned line of kind
  `removal-key` after a statement: `removal-key-forged`, and a later statement loads nothing),
  `v3-removal-key-line-with-a-float-member` (a line of kind `removal-key` whose `statement` is
  `1.5`, which §1.1's parser does not read: no statement, no finding, and the statement before it
  stays in force; a run after it holds),
  `v3-removal-key-statement-named-by-no-entry` (`journal-entry-missing`),
  `v3-removal-key-statement-without-a-journal` (`journal-missing`),
  `v3-removal-key-entry-names-another-line` (`journal-entry-mismatch`).
- Records under a removal key, each `sealed-session-missing` with the journal finding named:
  `v3-session-retained-record-changed-after-signing`,
  `v3-session-retained-record-without-an-acknowledgment`,
  `v3-session-retained-acknowledgment-of-another-seal`,
  `v3-session-retained-acknowledgment-under-an-unlisted-key`,
  `v3-session-retained-acknowledgment-changed-after-signing`,
  `v3-session-retained-record-under-another-prefix`,
  `v3-session-retained-record-under-an-unstated-key` (`journal-entry-forged`),
  `v3-session-retained-run-before-the-statement` (`journal-entry-forged`),
  `v3-session-retained-run-after-the-withdrawal` (`journal-entry-forged`),
  `v3-session-retained-run-written-in-before-the-withdrawal` (`journal-order`),
  `v3-session-retained-run-under-a-replaced-key` (`journal-entry-forged`),
  `v3-session-retained-seal-after-the-run`,
  `v3-session-retained-seal-under-a-later-signing-key`,
  `v3-session-retained-record-in-no-retain-range` (`journal-entry-missing`),
  `v3-session-retained-acknowledgment-before-the-seal`,
  `v3-session-retained-seal-names-no-scope` (a session of no scope identifier, its record naming a
  scope), `v3-session-retained-seal-of-section-3-form` (a session of a scope an early release
  sealed), `v3-session-retained-record-of-another-scope`,
  `v3-session-removed-record-with-an-acknowledgment` and
  `v3-session-removed-record-with-a-permit` (under the signing key).
- Several records naming one session: `v3-session-retained-two-records-one-early` (one holding and
  one whose permit is early, under the same removal key: `retention-permit-early`),
  `v3-session-retained-beside-a-signing-key-record` (a record under the signing key that names the
  session and one under the removal key without an acknowledgment: `sealed-session-missing`),
  `v3-session-retained-two-records-both-holding` (holds).
- The `retain` entry under a removal key, each `journal-entry-mismatch`:
  `v3-session-retained-entry-names-other-acknowledging-keys`,
  `v3-session-retained-entry-counts-fewer-sessions`,
  `v3-session-retained-entry-range-holds-a-signing-key-record`; and
  `v3-session-retained-entry-counts-a-finished-session` (more sessions than records; holds).
- The seal's time, on seals of version 3: `v3-session-retained-seal-time-leap-second` and
  `v3-session-retained-seal-time-not-a-date` (`2026-02-30`; `retention-seal-time-malformed`); a
  seal of §3's form with an offset or a fraction in `sealedAt` is
  `v3-session-retained-seal-time-with-offset` (`sealed-session-missing`: its seal names no scope,
  point 2 item 5, before its time is read).
- Permits in records: `v3-session-retained-permit-at-the-window` (exactly the window; holds),
  `v3-session-retained-permit-p256` (one P-256 key signs the acknowledgment and the permit; holds),
  `v3-session-retained-permit-under-another-listed-key` (holds),
  `v3-session-retained-permit-missing` (`retention-permit-missing`),
  `v3-session-retained-permit-changed-after-signing`,
  `v3-session-retained-permit-under-an-unlisted-key`,
  `v3-session-retained-permit-of-another-seal`,
  `v3-session-retained-permit-under-the-acknowledgment-prefix` and
  `v3-session-retained-acknowledgment-as-permit` (`retention-permit-forged`),
  `v3-session-retained-permit-time-with-offset` (`retention-permit-forged`),
  `v3-session-retained-permit-early` and `v3-session-retained-window-of-an-earlier-statement` (a
  run under a 30-day statement whose permit meets the 1 day an earlier statement of the same key
  stated) (`retention-permit-early`), `v3-session-retained-permit-future-dated` (a permit dated a
  year after it was signed; holds: what point 3 says a reader cannot refuse).
- What the removal key may not sign: `v3-removal-key-signs-a-receipt` (`key-mismatch`),
  `v3-removal-key-signs-a-seal` (loads nothing), `v3-removal-key-signs-a-rotation`
  (`rotation-forged`), `v3-removal-key-signs-a-statement` (`removal-key-forged`),
  `v3-removal-key-signs-a-takeup-line` (loads nothing), `v3-removal-key-signs-an-artifact-removal`
  (`artifact-missing`), `v3-removal-key-signs-a-scope-removal` (loads nothing, no finding),
  `v3-removal-key-signs-records-in-a-remove-scope-range` (`sealed-session-missing`),
  `v3-removal-key-signs-a-remove-scope-entry` and `v3-removal-key-signs-a-platform-reread-entry`
  (`journal-entry-forged`).
- An export by scope: `v3-cut-session-retained` (holds), `v3-cut-session-retained-permit-early`
  (`retention-permit-early`), and `v3-cut-session-retained-run-after-the-withdrawal` (holds in the
  cut, assembled by hand and read with `--scope-export`, `not-checked`; `journal-entry-forged` in
  the whole export it was cut from: what §5a says a cut does not show).
- The reader's choice, each vector's `"scopeExport": true` passing the option and its `expected`
  stating `scopeExport`: `v3-scope-export-session-retained` (holds, `not-checked`) and
  `v3-scope-export-session-retained-without-the-option`, the same store read without it
  (`journal-missing`); `v3-session-retained-journal-deleted`, a whole store of two scopes holding
  their records and no journal (`journal-missing`); `v3-scope-export-permit-early`,
  `v3-scope-export-permit-missing` and `v3-scope-export-permit-forged`, each failing with the
  option; and `v3-scope-export-holding-its-journal`, the store of the run after a withdrawal with
  its journal, read with the option (`sealed-session-missing` and `journal-entry-forged`,
  `checked`).

**Line vectors** in `corpus/retention-permit/*.json`, as `corpus/retention-ack/` publishes the
acknowledgment line, run by `go/retain_test.go` and, since both verifiers now read the line inside
a record, by the TypeScript verifier's tests as well. Each holds
`acknowledgedBy`, `window`, the seal (`sessionId`, `signature`, `finalCount`, `sealedAt`), the
acknowledgment line, the permit `line`, `now` (the job's clock), and `expected`: `accepted`, or
`refused` with the sentence, and apart for the reader and for `retain` where they differ. Ed25519
and P-256 keys are the corpus's test keys (`corpus/TEST-SEED`, `corpus/TEST-P256-SCALAR`):

- accepted: `ed25519-permit` and `p256-permit` (each under the key that signed the
  acknowledgment), `p256-permit-beside-an-ed25519-acknowledgment`, `permit-at-the-window`;
- refused as early: `permit-early`, `permit-one-second-early` (one second short of 86400 ×
  `window`);
- refused for a time outside the grammar of point 3a, each for the reader and for `retain`:
  `seal-time-with-offset` (`+00:00`), `seal-time-with-fraction` (`.5`), `seal-time-leap-second`
  (`:60`), `seal-time-not-a-date` (`2026-02-30`), `seal-time-unparseable` (not a time),
  `acknowledgment-time-with-fraction`, `permit-time-with-offset`, `permit-time-leap-second`;
- refused for its acknowledgment: `acknowledgment-before-the-seal`;
- refused as another line: `permit-under-the-acknowledgment-prefix` (does not verify),
  `acknowledgment-offered-as-permit` (not of a permit's form), `permit-extra-member`,
  `permit-changed-after-signing`;
- refused for its key: `permit-under-an-unlisted-key`, `p256-permit-no-alg`,
  `p256-permit-alg-on-ed25519-key`, `p256-permit-high-s`, `p256-permit-der`;
- refused for its seal: `permit-of-another-session`, `permit-of-another-seal`,
  `permit-of-another-count`;
- `permit-future-dated`: accepted by a reader; kept by `retain`, more than 300 seconds past its
  clock (point 3, "A permit dated ahead").

The vectors with an offset or a fraction in a time expect a refusal, so a verifier or a `retain`
that reads the time with a general parser, which takes both, fails them.

### 7. SECURITY.md

A section beside "A signer in a key service (ADR-0050)", in substance:

> **A removal key for retention (ADR-0092).** From engine version 70, `retain` and `store retain`
> sign their session-removal records and their journal entry with a removal key that a statement in
> the registry, signed by the signing key, names, beside the acknowledging keys and the retention
> window. The job holds that key and not the signing key. Each record carries the acknowledging
> party's acknowledgment of the session's seal and its permit, signed at least the stated window
> later by the party's own clock. The acknowledging party is a receipt sink or a keeper of the
> operator's.
>
> A compromise of the removal key gives: records that make a sealed session read as retained where
> the acknowledging party acknowledged its seal, no earlier than the seal's time, and permitted its
> removal, under keys the statement lists, the permit at least the stated window after the later
> of the seal's time and the acknowledgment's; the seal naming the session's scope, under the
> signing key that stated the removal key or an earlier one, and before the key was replaced or
> withdrawn; and, in a store and its whole export, the run within the key's force in the operator
> journal. With write access to the store, which the job has, that is removing such sessions so
> that a reader sees a retention. These are the sessions an honest run given the same lines would
> remove, with two differences: the holder is not bound by the run's `--scope`, `--limit` and
> citation checks; and a permit the party dated ahead of the time it signed it holds for a reader at
> once, so the holder can use it before its date, where the run refuses a permit dated more than
> 300 seconds past its own clock. A reader holds no clock and cannot refuse such a permit. A session
> of no scope identifier, which no run removes, is not among them: a reader refuses every record
> under a removal key whose seal names no scope, and the party signs no permit for such a session.
>
> It does not give: a receipt, a seal, a rotation, a statement, a hand-over or take-up line, an
> artifact-removal or scope-removal record, or a journal entry other than a `retain` entry; each
> fails or loads nothing under it. Nor a session read as removed that the party did not acknowledge
> and permit, before the party's permit, before the stated window by the party's signed times,
> whose seal names no scope, sealed under a later signing key, or sealed after the key was replaced
> or withdrawn: removing one leaves `sealed-session-missing`, `retention-seal-time-malformed` or a
> permit finding, though another record naming the session holds. Nor, in a store and its whole
> export, a run appended after the key's withdrawal.
>
> A compromise of an acknowledging key gives: acknowledgments and permits, with times its holder
> chooses, for any seal it knows. Alone it signs no record. With the job running, it has the job
> remove sessions past the window by the job's clock that the party does not hold, as a party that
> lies could before this record (ADR-0048); the job still holds the window on its own clock and
> refuses a time more than 300 seconds past it. With the removal key as well, it gives any sealed
> session within that key's reach and force, at once.
>
> A wrong clock: no reader reads the clock of the host that runs `retain`, and the seal's time,
> signed by the signing key, can only lengthen the window. The three times are read by one grammar,
> `YYYY-MM-DDThh:mm:ssZ` naming a calendar instant, in Unix seconds; a seal whose time is outside
> it is `retention-seal-time-malformed`, never read without its time. Where one key's holder signed
> both the acknowledgment and the permit, a constant error of its clock cancels. Where two listed
> keys signed them, it does not: the window is shortened by as much as the permit's clock runs
> ahead of the acknowledgment's. A clock that moved forward between the two lines shortens the
> window by as much, and a permit dated ahead holds for every reader at once. The party is trusted
> for its clocks as for its holdings.
>
> What binds only the job, and no holder of the removal key writing records by hand: `--scope`,
> `--limit`, the citations a run checks, the 300-second bound on an acknowledgment's and a permit's
> time against its clock, the permit grace, and the refusal to sign with the signing key while a
> removal key is in force.
>
> A withdrawal is as durable as the store's tail: one who can rewrite the store can cut it back to
> before the withdrawal, as to before any change, and only a copy kept elsewhere shows it. On the
> filesystem kind the job writes the store's directory. On the PostgreSQL kind `store retain` runs
> as the migration login acting as the owner role, which can change and remove every row: the
> removal key bounds what that login can make a reader accept, not what it can change. The
> run-time login can insert registry lines and journal entries and read the removal records; it
> cannot sign a statement, a record or an entry, change or remove one, or insert a record. A line
> it appends that claims to be a statement is `removal-key-forged`, and a statement it appends again
> is `removal-key-order`: a failure it can cause, as it can append a rotation that does not load
> today, never a statement or a record that loads. No statement after such a line loads, so it
> stops retention under a removal key until a store rotation, and verification fails until then.
> Serving continues: a statement finding stops no start.
>
> A key is not both an admitted receipt key and a stated key: a statement naming a key an
> admission admits is `removal-key-refused`, and an admission of a key a signed statement names
> admits nothing.
>
> A verifier of v0.56.0 or earlier fails a store holding a statement, and withdrawing the key does
> not change that. Once a statement is written, no command of an earlier release writes the store.

### 8. Slices

Each merges on its own, in this order:

1. **The format.** SPEC.md (point 6), both verifiers, the corpus vectors (`corpus/v3/stores` and
   `corpus/retention-permit/`), and the permit line's parser beside `retentionAckOf`. An export by
   scope keeps every statement (`registryOfCut`) and reads records under a removal key by reach,
   acknowledgment and permit; the exporter holds each to the journal before writing it into the cut
   (`go/scope_cut.go`). The reader's choice, `--scope-export`, on `gateway verify`, `gateway export
   --check` and verify-ts (point 2). `retain`'s reading of records already made (`removedUnder`) and
   `remove-scope`'s (`removedInScope`) read records under a removal key. The readers hold the
   scope the seal must name, the rule for several records naming one session, the grammar of the
   three times with `retention-seal-time-malformed`, the `retain` entry held to its run, and an
   admitted key and a stated key refused both ways (§3g). This release's walk reads a
   `removal-key` line as a statement, never as a seal, and a statement finding never stops a
   start. No writer: the readers come first, so every verifier of the release reads what a later
   slice writes.
2. **The statement.** Engine version 70; `gateway removal-key` and `gateway store removal-key` with
   the body `removal-key`, copying `acknowledgedBy` and `window`, and refusing a key an admission
   admits; the rotation commands' refusal of a stated removal or acknowledging key; `retain`'s
   refusal while a key is in force or a statement finding stands (point 4),
   so no binary on `main` signs a `retain` record with the signing key beside a statement;
   `docs/postgresql-store.md` and `docs/design/engine-config.md`.
3. **`retain` under the removal key.** `retention.removalKey` and its checks at load and start; the
   signer (a seed of its own, or a key version held to its public key); the window held equal to
   the statement's; `--permits <file>`, read before the registry and judged per session, with the
   300-second bound and the permit grace; the three times read by the grammar; a session whose
   seal names no scope kept; the record with its acknowledgment and its permit and the
   entry under the removal key, on both kinds; the statement read again under the lock, as #809
   needs; SECURITY.md (point 7); the guide: the order of an upgrade, the job with `--permits`, and
   what the acknowledging party builds (point 3a), with the permit line's worked example, and that
   no command of an earlier release writes the store once the statement is written.

Outside this repository, the acknowledging party builds the permit (point 3a): until it signs
permits, `retain` under a removal key removes nothing.

**Not built:** more than one removal key in force; a removal key for `remove-scope`,
`remove-artifact`, scope-removal records, `seal-open` or any other journal entry; a co-signature by
the removal key; a request from `retain` to the acknowledging party for permits; a permit that
expires; a permit carried on a seal's delivery; one line for the acknowledgment and the permit; a
removal key in the key history (§3e) or in `/publickey/history`; a statement carried across a store
rotation; a fence against binaries of an earlier release; a narrower database role for `store
retain`; a reader's bound on a permit dated ahead, which needs a clock no reader has; a rule that
a permit be signed by its acknowledgment's key; a record under a removal key for a session whose
seal names no scope.

### Decided on 2026-12-24

The three points this record left open were decided (#808):

1. **The acknowledgment in the record:** required, as point 3 has it.
2. **The retention window:** held by a reader, built in this release: the statement states it, the
   acknowledging party signs a permit once it has passed, and the record carries the permit (point
   3a).
3. **An export by scope:** reads a record under a removal key by reach, acknowledgment and permit,
   the exporter having held each record to the journal before writing it; §5a says what such an
   export does not show (point 2). Its reader names that reading: `--scope-export`, separate from
   `--scope`, the verdict's `scopeExport` member saying whether the operator journal was checked,
   and a journal the store holds judged as usual (point 2, "The reader's choice").

An independent security read of this record, the same day, found no high finding; its changes are
folded in, each taking the refusing option where a choice was needed:

4. **One grammar for the three times**, in Unix seconds; a seal's time outside it is
   `retention-seal-time-malformed`, never dropped from the maximum (point 3a).
5. **What the holder can do beyond an honest run**, listed (point 3). A record under a removal key
   loads only where the seal names the session's scope, so no reader accepts the removal of a
   session of no scope identifier (point 2, item 5); a permit dated ahead holds for a reader, and
   only the job refuses it.
6. **An acknowledgment stamped before its seal** makes the record load nothing, as the job refuses
   such a line today (point 3).
7. **Several records naming one session:** a failing record under a removal key names the
   session's finding though another holds (point 2).
8. **The `retain` entry under a removal key** names σ's acknowledging keys, holds only records of
   its key, and counts at least its records (point 6).
9. **Separation:** a rotation to an acknowledging key is refused; an admitted key and a stated key
   are refused both ways (point 4).
10. **A statement finding** lets serving continue and stops retention until a store rotation
    (point 4).
11. **An earlier release:** what it does beside a statement, with the code it rests on, and that
    none of its commands writes the store once the statement is written (point 5).

### Open points

None.

### Consequences

- Good, because the scheduled job holds no key that signs receipts, seals, rotations or other
  records, and a takeover of it yields at most sessions the acknowledging party acknowledged and
  permitted, read as retained, no sooner than the stated window by the party's signed times.
- Good, because a reader needs only the store; every record made before, and every record of the
  signing key, verifies as today.
- Good, because each retained session carries the party's acknowledgment and permit in the record a
  reader reads, and the window is held by every reader, not by the job alone.
- Good, because the acknowledging party may be a scheduled keeper: the job reads files, and no
  service must be always on.
- Good, because the serving instances' files stay as they are, at their engine version.
- Bad, because a verifier of v0.56.0 or earlier fails every store from its first statement on, and
  a withdrawal does not undo it.
- Bad, because the acknowledging party must build the permit, and until it does `retain` under a
  removal key removes nothing.
- Bad, because after each rotation of the signing key the removal key is stated again before
  `retain` runs.
- Bad, because the evidence that a record precedes the end of its key's force is the operator
  journal: a rolled-back tail shows only against copies kept elsewhere, and an export by scope
  holds none; it shows neither the force nor which statement's window applied.
- Bad, because each record under a removal key carries two lines, about 950 bytes a session more,
  about 1.9 KB a session with its seal.
- Bad, because a session waits for its permit: up to a day past its window where the party writes
  permits daily.
- Bad, because a session of a scope identifier whose seal names no scope, one a release before
  ADR-0036 sealed, is not removed under a removal key: it goes with its scope identifier or its
  store, or by a run under the signing key before the statement.
- Bad, because a line of kind `removal-key` that does not load, which the run-time login can
  append on the PostgreSQL kind, stops retention under a removal key until a store rotation.
- Bad, because a reader cannot refuse a permit dated ahead: the party's clock bounds the window, and
  only the job's 300 seconds bound that clock.
- Revisit when an acknowledging party serves permits on request, when a second job needs a removal
  key, when `store retain` gets a role narrower than the owner's, or when another removal command is
  scheduled.

## More information

- Gateway #808 (this record), #809 (records signed before the store's lock).
- ADR-0034 (the records), ADR-0048 (retention by acknowledgment, and its amendment of 2026-12-22),
  ADR-0049 (the receipt sink, and its amendment of 2026-12-22), ADR-0050 and ADR-0053 (the key
  service and P-256), ADR-0052 (the key history), ADR-0056 (the operator journal), ADR-0072
  (`store retain` beside the instances), ADR-0084 (§3h's loading of a registry line), ADR-0091 (one
  engine version per database).
- SPEC.md §1.3a, §1.5, §3b, §3e, §3f, §3h, §4, §5, §5a, §6.
- Code: `go/remove_scope.go` (`signedSessionRemoval`, `removedInScope`), `go/retention.go`
  (`sessionRemovalOf`, `signedByReachedKey`, `removalOf`, `removalLineBound`), `go/rotation.go`
  (`walkLines`, `loadSeal`, `engineWalk`, `ownReading`), `go/operator_journal.go`
  (`signedJournalEntry`, `loadJournalEntry`, `judgeOperatorJournal`), `go/retain.go`
  (`retentionAckOf`, `chooseRetained`, `parseRetentionConfig`), `go/store_retain.go`,
  `go/sink_retention_ack.go` (`retentionAckClockTolerance`, `acknowledgedByOwnKey`),
  `go/session_labels_index.go`, `go/key_service_signer.go` (`commandSigner`,
  `heldUnderAnotherKey`), `go/export_scope.go` (`registryOfCut`), `go/scope_cut.go`,
  `go/store_pg/migrations/0005_removal_records.sql`, `verify-ts/src/verify.ts`,
  `verify-ts/src/rotation.ts`.
