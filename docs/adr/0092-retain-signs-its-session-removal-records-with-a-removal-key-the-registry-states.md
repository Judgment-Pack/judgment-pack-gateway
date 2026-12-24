---
status: proposed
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
> - **Chosen here:** a registry line of kind `removal-key`, numbered, signed by the signing key in
>   force, named by an operator-journal entry of its own; written by `gateway removal-key` and
>   `gateway store removal-key` from the signing key's file and the removal key's public half, with
>   no co-signature; one key in force at a place, replaced by the next statement and withdrawn by
>   one naming none; a rotation does not end it, but the key removes nothing sealed under a signing
>   key that did not state it. A record under the removal key carries the acknowledgment line it was
>   removed on, under an acknowledging key the statement lists, and loads only inside a `retain`
>   entry under the same key that the journal's chain places within the statement's force.
>   `retain` refuses to sign with the signing key while a removal key is in force. Serving
>   instances need no member and no new version. Open: the acknowledgment (default: required), the
>   retention window (not a reader's), an export by scope (default: reads no such record).

## Context and problem statement

`gateway retain` and `gateway store retain` (ADR-0048) remove a sealed session once the receipt
sink has acknowledged its seal and the retention window has passed. Each removal is ADR-0034's
`session-removal` record, made by `signedSessionRemoval` (`go/remove_scope.go`), whose `keyId` is
the last key of the registry's walk: the key that signs receipts, seals and rotation statements.
The run's `retain` entry in the operator journal (ADR-0056, `signedJournalEntry` in
`go/operator_journal.go`) is signed by the same key. `retain` is meant to run from a scheduler,
unattended. Whoever takes the job over holds the seed, or the permission to ask the key service to
sign with the key version, and so can sign receipts, seals and rotations, not only removals.

The decisions above fix the direction. This record says what the registry statement is, from where
to where a removal key's records are good and how a reader checks it, what a holder of the removal
key can and cannot make a reader accept, how the key is kept apart from the others, what
configuration `retain` reads, what readers of each release do, and in which order it is built.

## Decision drivers

- The scheduled job holds no key that signs receipts, seals, rotations, statements, hand-over or
  take-up lines, other records, or journal entries other than its own `retain` entry.
- A reader learns everything from the store or the export it reads; nothing from a configuration
  or a key-history answer.
- What a holder of the removal key can make a reader accept is bounded, and the bound is stated.
- Fail closed: a statement, a record or an entry that does not hold is a finding or loads nothing,
  and a verifier of an earlier release fails such a store; never a pass.
- Records made before the statement, and every record and entry the signing key signs, verify as
  today.
- Serving instances, and everything below engine version 70, behave as today.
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
| `acknowledgedBy` | the acknowledging keys whose lines a record under the removal key carries (point 3): 1 to 4 distinct keys, each of the form `retention.acknowledgedBy` takes (ADR-0053 §9), in the file's order; absent in a withdrawal |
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
under that key; its `statement` one more than the last statement that loaded; its `removalKey` not
a key the walk has reached and not among its own `acknowledgedBy`; no key of its `acknowledgedBy` a
key the walk has reached. The first line of kind `removal-key` that fails any of these is the
finding (point 6). It ends the force of the statement before it, and no line of its kind after it
loads: a withdrawal that did not load must not leave the key it ends in force, and no key is in
force from it to the registry's end.

**Who signs it, and the command.** The signing key in force signs the statement and its journal
entry, once each. The command:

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
`signingKeyVersion` with `signingPublicKey`) and `retention`, whose `acknowledgedBy` the statement
copies. It needs the removal key's public half and nothing else of it. It walks the registry to its
own key (`engineWalk`) and refuses where the walk or a statement finds anything, and where point 4
refuses the key. On the filesystem kind it stages the entry, appends the line and commits the entry
(ADR-0056 §5); a rerun after an uncertain end finds the line and its entry and changes nothing. A
statement that would name the key in force, with the same acknowledging keys, under the key in
force, is refused as stating nothing.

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

**Replacing and withdrawing.** A statement naming another key replaces the key in force; a
statement naming none (`--none`: no `removalKey`, `removalAlg` or `acknowledgedBy`) withdraws it.
A statement's force runs from its line to the next line of kind `removal-key`, loaded or not, or to
the registry's end. One removal key at most is in force at a place: one job signs, the statement
command and `retain` take the same lock on each kind so a run never straddles a statement, and a
second key would double what a takeover gives. A key replaced may be stated again later; it is in
force only within the force of a statement naming it. A change of the acknowledging keys (the
sink's key rotated) is a new statement.

### 2. Where a removal key's records are good

A `session-removal` record whose `keyId` is the key id of a key a loaded statement names is a
**record under a removal key**. It loads where all of these hold, and nowhere else:

1. **Reach.** For a loaded statement σ naming its key, the session's seal (the first that loaded
   for it, as today) is under a key at or before σ's signer in the walk, and the seal's line comes
   before the end of σ's force. This is §1.3a's rule, "its key is the key the seal loaded under or
   a key the walk reached after it", with σ's signer standing for the record's key, and with the
   end of σ's force in place of the end of the walk: a removal key removes nothing sealed after it
   was replaced or withdrawn, nor anything sealed under a signing key that did not state it.
2. **The acknowledgment** it carries holds (point 3).
3. **The run.** Where the store holds the operator journal (a store, and its whole export), the
   record lies within the removal range (`removalFrom`, `removalBytes`) of a `retain` entry signed
   by the same removal key. That entry comes, in the journal's chain, after the `removal-key` entry
   naming σ and before the entry naming the next line of kind `removal-key`; its `registryFrom` is
   past σ's line and at or before the place where σ's force ends; and the seal's line ends at or
   before its `registryFrom`.

**The evidence of order.** The registry and the removal file are separate, and neither names a
place in the other. The operator journal names both: each entry's `registryFrom` and `removalFrom`
(ADR-0056 §4), its place in one chain, and its `previous`, the digest of the line before it. The
statement's own entry, of body `removal-key` and signed by the signing key, names the statement by
its line's digest at its `registryFrom` (point 6), and every line of kind `removal-key` must be
named so. The chain therefore orders every statement against every `retain` run, and each run's
removal range against both.

**What a reader can prove** from a store or its whole export: that each record under a removal key
lies in a run that the chain places after the entry of a statement naming the key and before the
entry of the next statement; that the seal it names was in the registry the run says it read; that
the statement and each entry the signing key signed are that key's. Since each entry's `previous`
names the line before it, a run appended after a withdrawal's entry is outside the force
(`journal-entry-forged`), and one written in before that entry breaks the chain at the entry after
it (`journal-order`); either way its sessions are `sealed-session-missing`.

**What a reader cannot prove:** when anything happened, since `statedAt`, `removedAt` and an
entry's `at` are each the signer's clock; that a run read the registry it names, since its
`registryFrom` is the removal key holder's own claim, bounded only by the entries on either side
and by the registry's length; and that the store's tail was not cut back. One who can rewrite the
store can remove a withdrawal and everything after it, as they can roll back any change, and only a
copy kept elsewhere (an export, the sink's copies of the receipts) shows it.

**An export by scope** carries no journal (§5a; `go/export.go` writes it for a whole export only).
Until open point 3 is decided it reads no record under a removal key: a session retained under one
is `sealed-session-missing` in such an export, and the whole export is not affected.

### 3. What the removal key signs, and what a reader refuses under it

The removal key signs, and a reader accepts under it, exactly two things:

- **A session-removal record of `retain` or `store retain`.** The record of §1.3a, of the same
  kind and prefix, with one member more, `acknowledgment`: the acknowledgment line the run removed
  the session on (ADR-0048), as one JSON object of exactly its members (`kind` `"retention-ack"`,
  `sessionId`, `sealSignature`, `finalCount`, `acknowledgedAt`, `keyId`, `alg` for a P-256 key,
  `signature`), from the file or from the lines the gateway kept alike. The record loads only where
  the line's `sessionId`, `sealSignature` and `finalCount` are the record's, its `keyId` is the key
  id of a key σ's `acknowledgedBy` lists, and its signature verifies under that key over
  `judgment-pack-gateway/retention-ack/1:` and `canon` of the line without `signature`. A record
  under a signing key holds no `acknowledgment`, as before, and one that holds it loads nothing.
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
| a session-removal record without `acknowledgment`, outside its reach, or in no `retain` range under its key (a `remove-scope` range among them) | it loads nothing; the session is `sealed-session-missing` where it is gone |
| a journal entry of any other body, or a `retain` entry outside its key's force | `journal-entry-forged` |

**What the holder of the removal key can do** (under the default of open point 1): append records
that make a sealed session read as retained where the receipt sink acknowledged that session's seal
under a key the statement lists, the seal is within the key's reach, and, in a store and its whole
export, the run lies within the key's force. With write access to the store, which the job has
(point 7), that is: remove such sessions with records a reader accepts. A session the sink did not
acknowledge, one sealed under a later signing key, or one sealed after the key was replaced or
withdrawn, removed by the holder, is `sealed-session-missing`, a failure.

The window is not a reader's (open point 2): a record's `removedAt` is its signer's claim, so the
holder can remove an acknowledged session before its window ends. The gateway bounds the honest
job further, by the window, `--scope`, `--limit` and the citations a run checks; none of these
binds a holder who writes records by hand.

**Why the acknowledgment is in the record.** Today the `retain` entry carries only the digest of
the acknowledgments read and the acknowledging keys' ids (§3f), so a reader cannot tell an
acknowledged session from any other, and a holder of the removal key could make any sealed session
read as removed. The line is signed by the sink with a key no host of the gateway holds
(`acknowledgedByOwnKey`, `go/sink_retention_ack.go`), so carrying it bounds the removal key to
sessions the sink said it holds, and a reader checks that from the record alone, in any copy.

### 4. Separation

- **No key of the signing history.** A statement naming a key the walk has reached is
  `removal-key-refused`. A rotation naming a key a loaded statement named is `rotation-key-refused`
  (§3b check 4, extended), and the rotation commands refuse to make one. A key verifies receipts
  and seals, or `retain`'s records and entries, never both.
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
  | names the file's key, signed by the key in force, listing the file's `acknowledgedBy` | yes | signs with the removal key |
  | names a key, otherwise | yes | refused, naming what differs: another key; signed by an earlier signing key (state it again); another acknowledging list |
  | a statement finding | either | refused |

  The run reads the statement in force again where it writes, under the lock, and refuses, writing
  nothing, where it changed; a run that signs its records before the lock (#809) discards them then.
  Refusing rather than falling back to the signing key is chosen because a fallback keeps a job
  that still holds the signing key working, unseen. A reader does not hold this rule: the signing
  key's holder can sign any record, and a `retain` record under it verifies as before.
- **At a start.** A serving instance never opens the removal key. It starts beside a statement and
  beside a statement finding, which `gateway verify` reports: the removal key signs nothing a
  serving instance reads. A file that carries `retention.removalKey` is refused at a start where
  its public key is a key the instance signs with, as an acknowledging key is.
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

**The serving instances need nothing**: no member and no new version. They read no session-removal
record and sign none. What reads a statement is the binary, not the configuration: a verifier,
`retain` and the statement command of this release read statements and records under a removal key
at every engine version, as they read rotations. Engine version 70 gates the member and the
statement commands alone. Serving instances at 69 of this release beside a job at 70 is the
intended form; ADR-0091's one engine version among the instances of one database is unchanged.

**The order of an upgrade:**

1. The binary of this release on every host that serves, retains, exports or verifies the store; on
   the PostgreSQL kind one instance at a time at the version it serves at, which ADR-0091 admits.
2. The removal key made on the job's host: a seed file there, or a key version whose permission to
   sign the job's identity alone holds. The job's file at 70 with `retention.removalKey`.
3. The statement command, once, with the operator's file.
4. The job's next run signs with the removal key. The signing key, and any permission to sign with
   it, are then taken from the job's host.

Going back: a statement naming none, then the job's file without the member and the signing key on
its host again. Records made under the removal key stay valid.

**A binary of an earlier release** (v0.56.0 or earlier) beside a statement is not fenced off, and
nothing it does passes what this release refuses. It serves unharmed. Its `gateway verify` and
`gateway export --check` fail the store from the statement's entry on (`journal-entry-forged`, a
body kind it does not know) and each session retained under a removal key
(`sealed-session-missing`); its `gateway export --scope` leaves the statement out, and the cut
fails alike. Its `retain` signs with the signing key where its host holds the key, which a reader
accepts and this record's separation does not; after step 4 that host holds no signing key. A
fence of the schema on the PostgreSQL kind is not built: this last harm is the only one, and the
order prevents it.

### 6. Verifiers, findings and the corpus

Both verifiers, Go (`go/rotation.go`, `go/retention.go`, `go/operator_journal.go`) and TypeScript
(`verify-ts/src/rotation.ts`, `verify-ts/src/verify.ts`), read alike:

- **§4 step 2** walks statements beside rotations and seals: each line of kind `removal-key` loads
  or is a finding. The report carries the observation `removal-key` for each statement that loaded:
  `observation`, `statement`, and `keyId`, the removal key's id, absent for a withdrawal.
- **§4 step 4** reads a record under a removal key by points 2 and 3, with the operator journal's
  entries loaded first. A sealed session absent from the store that such a record names is no
  finding, and carries the observation `session-retained` in place of `session-removed`.
- **§4 step 9** reads the body `removal-key`, written by the statement commands: `by`, `statement`,
  and `statementDigest`, the SHA-256 of the statement's line without its `0x0A`; its `registryFrom`
  the place where the line begins, its `removalFrom` the removal file's length. And:
  - `journal-entry-forged` also where an entry under a removal key is of another body, or a
    `retain` entry lies outside its key's force;
  - `journal-order`: an entry under a removal key takes the place of the key that stated it;
  - `journal-entry-mismatch` also where a `removal-key` entry's `registryFrom` is not where a line
    of its digest begins, or its `statement` is not that line's;
  - `journal-entry-missing` also where a line of kind `removal-key`, loaded or not, anywhere in the
    registry, is named by no entry;
  - `journal-missing` where a statement loaded and the store holds no operator journal, as
    `--require-journal operator` makes it.

Three new findings of the registry, each `{status, statement}`, `statement` being the ordinal the
line would take, with neither `sessionId` nor `rotation` (§5a's list of findings that name no
session grows by them):

- `removal-key-forged`: a line of kind `removal-key` not of its form, or not signed by the key in
  force at its place;
- `removal-key-order`: its `statement` is not one more than the last that loaded;
- `removal-key-refused`: it names a key the walk has reached or one of its own acknowledging keys,
  or lists a reached key as acknowledging.

**A verifier of v0.56.0 or earlier**, in Go and in TypeScript alike: the statement loads nothing;
its entry is `journal-entry-forged`; a record under a removal key loads nothing (its key is not
reached, and `acknowledgment` is a member it does not take), so the session is
`sealed-session-missing`; the report's `ok` is false. It passes nothing this release fails.

**SPEC.md:** §1.3a ("A removed session": the record's signer, the line that still says "under the
gateway's signing seed" corrected; `acknowledgment`; `session-retained`; a verifier written before
removal keys); §1.5's table of where `alg` sits (the statement; records under a removal key); §3b
check 4; a new §3i, "The removal key" (the statement, its loading, its force and reach, the record,
the findings, what it establishes, an earlier verifier); §3e (the key history holds no removal
key); §3f (the body `removal-key`; entries under a removal key; the four findings); §4 steps 2, 4
and 9; §5 (what the holder of a removal key can do); §5a (the findings that name no session; an
export by scope keeps every statement, as `registryOfCut` keeps rotations; open point 3); §6 (the
statement commands; `retain` under a removal key); §7 (the vectors).

**Corpus vectors** in `corpus/v3/stores`, each run by both verifiers:

- Statements: `v3-removal-key-stated` (holds; `removal-key`, `session-retained`),
  `v3-removal-key-replaced` (a run under each key within its force; holds),
  `v3-removal-key-withdrawn` (holds), `v3-removal-key-restated-after-a-rotation` (a session sealed
  under the new key retained; holds), `v3-removal-key-statement-forged`,
  `v3-removal-key-statement-changed-after-signing` and `v3-removal-key-statement-extra-member`
  (`removal-key-forged`), `v3-removal-key-statement-out-of-order` and
  `v3-removal-key-statement-replayed` (`removal-key-order`), `v3-removal-key-names-the-signing-key`,
  `v3-removal-key-names-an-earlier-signing-key` and `v3-removal-key-names-an-acknowledging-key`
  (`removal-key-refused`), `v3-removal-key-rotation-to-a-stated-key` (`rotation-key-refused`),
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
  `v3-session-retained-record-in-no-retain-range` (`journal-entry-missing`), and
  `v3-session-removed-record-with-an-acknowledgment` (under the signing key).
- What the removal key may not sign: `v3-removal-key-signs-a-receipt` (`key-mismatch`),
  `v3-removal-key-signs-a-seal` (loads nothing), `v3-removal-key-signs-a-rotation`
  (`rotation-forged`), `v3-removal-key-signs-a-statement` (`removal-key-forged`),
  `v3-removal-key-signs-a-takeup-line` (loads nothing), `v3-removal-key-signs-an-artifact-removal`
  (`artifact-missing`), `v3-removal-key-signs-a-scope-removal` (loads nothing, no finding),
  `v3-removal-key-signs-records-in-a-remove-scope-range` (`sealed-session-missing`),
  `v3-removal-key-signs-a-remove-scope-entry` and `v3-removal-key-signs-a-platform-reread-entry`
  (`journal-entry-forged`).
- An export by scope: `v3-cut-session-retained` (`sealed-session-missing` under the default of
  open point 3; holds under its alternative).

### 7. SECURITY.md

A section beside "A signer in a key service (ADR-0050)", in substance:

> **A removal key for retention (ADR-0092).** From engine version 70, `retain` and `store retain`
> sign their session-removal records and their journal entry with a removal key that a statement in
> the registry, signed by the signing key, names. The job holds that key and not the signing key.
>
> A compromise of the removal key gives: records that make a sealed session read as retained,
> where the receipt sink acknowledged its seal under a key the statement lists, the seal is under
> the signing key that stated the removal key or an earlier one and before the key was replaced or
> withdrawn, and, in a store and its whole export, the run lies within the key's force in the
> operator journal. With write access to the store, which the job has, that is removing such
> sessions so that a reader sees a retention. It gives removal before the retention window ends:
> the window is the job's rule, and a record's time is its signer's claim.
>
> It does not give: a receipt, a seal, a rotation, a statement, a hand-over or take-up line, an
> artifact-removal or scope-removal record, or a journal entry other than a `retain` entry; each
> fails or loads nothing under it. Nor a session the sink did not acknowledge, one sealed under a
> later signing key, or one sealed after the key was replaced or withdrawn, read as removed:
> removing one leaves `sealed-session-missing`. Nor, in a store and its whole export, a run
> appended after the key's withdrawal.
>
> A withdrawal is as durable as the store's tail: one who can rewrite the store can cut it back to
> before the withdrawal, as to before any change, and only a copy kept elsewhere shows it. On the
> filesystem kind the job writes the store's directory. On the PostgreSQL kind `store retain` runs
> as the migration login acting as the owner role, which can change and remove every row: the
> removal key bounds what that login can make a reader accept, not what it can change. The
> run-time login can insert registry lines and journal entries and read the removal records; it
> cannot sign a statement, a record or an entry, change or remove one, or insert a record. A line
> it appends that claims to be a statement is `removal-key-forged`, and a statement it appends again
> is `removal-key-order`: a failure it can cause, and stop retention with, as it can append a
> rotation that does not load today; never a statement or a record that loads.
> A verifier of v0.56.0 or earlier fails a store holding a statement.

### 8. Slices

Each merges on its own, in this order:

1. **The format.** SPEC.md (point 6), both verifiers, the corpus vectors, and an export by scope
   keeping every statement (`registryOfCut`); the export's attribution (`go/scope_cut.go`) and
   `retain`'s reading of records already made (`removedUnder`) read records under a removal key.
   No writer: the readers come first, so every verifier of the release reads what a later slice
   writes.
2. **The statement.** Engine version 70; `gateway removal-key` and `gateway store removal-key`
   with the body `removal-key`; the rotation commands' refusal of a stated key; `retain`'s refusal
   while a key is in force or a statement finding stands (point 4), so no binary on `main` signs a
   `retain` record with the signing key beside a statement; `docs/postgresql-store.md` and
   `docs/design/engine-config.md`.
3. **`retain` under the removal key.** `retention.removalKey` and its checks at load and start;
   the signer (a seed of its own, or a key version held to its public key); the record with its
   acknowledgment and the entry under the removal key, on both kinds; the statement read again
   under the lock, as #809 needs; SECURITY.md (point 7) and the order of an upgrade in the guide.

**Not built:** more than one removal key in force; a removal key for `remove-scope`,
`remove-artifact`, scope-removal records, `seal-open` or any other journal entry; a co-signature by
the removal key; the window held by a reader; a removal key in the key history (§3e) or in
`/publickey/history`; a statement carried across a store rotation; a fence against binaries of an
earlier release; a narrower database role for `store retain`.

### Open points

1. **The acknowledgment in the record** (recommendation: required, as written above; the default).
   The alternative records nothing of it: smaller records and an unchanged record form, but the
   holder of the removal key could then make any sealed session within its reach read as removed,
   acknowledged or not, since a reader cannot see the acknowledgments a run read.
2. **The retention window** (recommendation: state it as not a reader's, as written above; the
   default). Gateway #808 hoped that a compromise of the removal key would give removal of sessions
   past the window and acknowledged. A reader can hold the acknowledgment and not the window: no
   time in a record is signed by anyone but its signer. Holding the window would need the sink to
   sign a permit once the window has passed, which a record would carry as it carries the
   acknowledgment; that is a change to the sink's protocol and a record of its own.
3. **An export by scope** (recommendation: read a record under a removal key there by reach and
   acknowledgment alone, the exporter having held each record to the journal before writing it, and
   §5a saying that such an export does not show a record to precede the end of its key's force; the
   default, until decided, is the refusing one: an export by scope reads no such record, and a
   session retained under a removal key is `sealed-session-missing` there).

### Consequences

- Good, because the scheduled job holds no key that signs receipts, seals, rotations or other
  records, and a takeover of it yields at most acknowledged sessions read as retained.
- Good, because a reader needs only the store; every record made before, and every record of the
  signing key, verifies as today.
- Good, because each retained session carries the sink's acknowledgment in the record a reader
  reads.
- Bad, because a verifier of v0.56.0 or earlier fails every store from its first statement on.
- Bad, because after each rotation of the signing key the removal key is stated again before
  `retain` runs.
- Bad, because the evidence that a record precedes the end of its key's force is the operator
  journal: a rolled-back tail shows only against copies kept elsewhere, and an export by scope
  holds none (open point 3).
- Bad, because the retention window binds the job and not the key's holder (open point 2).
- Bad, because each record under a removal key carries its acknowledgment line, some hundreds of
  bytes.
- Revisit when the sink signs a removal permit, when a second job needs a removal key, when
  `store retain` gets a role narrower than the owner's, or when another removal command is
  scheduled.

## More information

- Gateway #808 (this record), #809 (records signed before the store's lock).
- ADR-0034 (the records), ADR-0048 (retention by acknowledgment), ADR-0050 and ADR-0053 (the key
  service and P-256), ADR-0056 (the operator journal), ADR-0072 (`store retain` beside the
  instances), ADR-0084 (§3h's loading of a registry line), ADR-0091 (one engine version per
  database).
- SPEC.md §1.3a, §1.5, §3b, §3e, §3f, §3h, §4, §5, §5a, §6.
- Code: `go/remove_scope.go` (`signedSessionRemoval`), `go/retention.go` (`sessionRemovalOf`,
  `signedByReachedKey`, `removalOf`), `go/rotation.go` (`walkLines`, `engineWalk`),
  `go/operator_journal.go` (`signedJournalEntry`, `loadJournalEntry`, `judgeOperatorJournal`),
  `go/retain.go`, `go/store_retain.go`, `go/sink_retention_ack.go`, `go/key_service_signer.go`
  (`commandSigner`, `heldUnderAnotherKey`), `go/export_scope.go` (`registryOfCut`),
  `verify-ts/src/verify.ts`, `verify-ts/src/rotation.ts`.
