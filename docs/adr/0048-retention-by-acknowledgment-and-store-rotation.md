---
status: accepted, 2026-11-19
date: 2026-11-19
deciders: maintainer
---

# Retention and store rotation: a sealed session removed only after a pinned audit log acknowledges its seal and a window has passed, under ADR-0034's session-removal record; a store rotated by an operator's command, the new chain naming the old one's tail

## Context and problem statement

Issue #504 asks for a design note covering four things:
- a configurable retention window, so that a session is removed only once an external audit
  log has acknowledged its receipts and the window has passed;
- a scheduled store rotation;
- an export by scope before removal;
- what an operator runs to retire one scope identifier.

Its premise is that a retired scope's sessions cannot be removed without breaking verification
for the others. On main that is no longer so:
- `gateway remove-scope`, and `gateway store remove-scope` on the PostgreSQL kind, remove
  every session of one scope identifier (ADR-0034). Each sealed session gets a signed
  `session-removal` record, which §4 step 4 reads, so the session reads as `session-removed`
  and every other scope verifies as before (SPEC.md §1.3a, "A removed session").
- `gateway export --scope` writes one scope's sessions alone (ADR-0042, decisions 6 to 9).

What is missing is narrower:
1. Removing sessions by age within a scope that lives on. Today the only removal takes a scope
   whole.
2. A gate on that removal: an acknowledgment from outside the gateway that the session is
   kept elsewhere.
3. A way to let go of what a removal keeps. The seals of removed sessions, and the removal
   records with their session ids and scope identifier, stay in the store for as long as the
   store exists (ADR-0034, consequences).

This record sets out the options for each and the form chosen.

Implemented in #535: items 1 and 2 of the decision outcome (the `retention` member at engine
version 38, `gateway retain` and `gateway store retain`). Items 3 and 4 (store rotation, the
`store-continuation` line and `--previous`) are not built yet.

## Decision drivers

- After any removal or rotation, every receipt left verifies as before. A removal reads as a
  removal and never as damage, under a key the registry's walk reaches.
- A session is never removed unless an acknowledgment the operator chose to trust covers its
  seal. A session never acknowledged is never removed by retention, however old it is.
- No receipt, seal or existing record changes form. A store with none of the new statements
  verifies as today, byte for byte, and every corpus vector stands.
- The gateway does nothing on a timer that changes its store. Every removal and rotation is a
  command the operator runs, with the gateway stopped, as `remove-artifact` and `remove-scope`
  are. A schedule is the operator's scheduler running that command.
- The PostgreSQL kind's run-time login gains no DELETE (ADR-0031, decision 6).
- Retiring one scope identifier stays a short, stated sequence of commands that exist.

## Considered options

### What acknowledges a session

- **A1. A signed acknowledgment under a key the operator pins.** The external log, or the
  operator's shipper on its behalf, signs one line per session it holds: the `sessionId`, the
  seal's `sealSignature` and `finalCount`, and the time it acknowledged them. The signature is
  Ed25519 under a prefix of its own, `judgment-pack-gateway/retention-ack/1:`. The gateway's
  configuration pins the public key (`retention.acknowledgedBy`). The removal command reads a
  file of such lines, and acts only on sessions whose seal a valid line names exactly.
- **A2. A §8 witness statement.** A witness signs the runtime's audit checkpoints, which are a
  decision trail's, not a gateway session's seal (SPEC.md §8, §8.8). Reusing it would stretch
  what a statement means, and a gateway with no witness could not retain.
- **A3. An unsigned list from the operator.** This is simplest, but the gate is then the
  operator's word alone, and a mistaken list removes sessions no log holds.

### What a retention removal writes

- **R1. ADR-0034's `session-removal` record alone, one per session, and no record for the
  call.** The record names the session and its seal, and §4 step 4 already reads it. No SPEC
  change, no verifier change and no new vector is needed for the reading. The call's summary
  goes to its output: until an operator-command journal exists (#543), no operator command
  writes the action journal, so the summary is on stderr alone. The scope
  identifier is the session's own, which the record requires (SPEC.md §1.3a, `scope`).
- **R2. A new call record, `retention-removal`, beside the session records.** It would be
  readable by people, but a verifier that loads `artifact-removals.jsonl` holds each line to a
  known kind and form. An older verifier would then refuse the file, as one of v0.32.0
  refuses a ten-member `session-removal` record. That is a SPEC change for no reading gain.
- **R3. The acknowledgment's digest inside the session record.** It binds the gate to the
  record, but it changes the record's form, and so the verifiers and the corpus.

### How the store is let go of

- **S1. No rotation.** Retention removes sessions, and the store keeps the seals and the
  removal records forever. A seal line is a few hundred bytes, so size alone rarely forces
  more. But the session ids and scope identifiers they hold never go.
- **S2. Rotation by an operator's command; the new registry's first line names the old one's
  tail.** `gateway store rotate`, with the gateway stopped:
  1. It seals every open session in the old store, as after an interruption (§3c).
  2. It starts a new store and registry.
  3. It writes as the new registry's first line a `store-continuation` statement, signed by
     the key in force under a prefix of its own. The statement names the old registry's line
     count, the SHA-256 of its bytes, whole, and the key id in force.
  4. It marks the old store rotated away from, outside the old registry's bytes, and every
     later start, removal or key rotation on the old store refuses it by the mark's name
     (SPEC.md §3d).

  A verifier given the new store alone reports the observation `continues-from`, which is no
  finding: the old store may have been removed under retention. A verifier given both
  (`--previous <registry>`, the old store's registry, once per run) checks that the statement
  names the old registry's tail exactly, and fails the pair when it does not. A sequence of
  stores is verified pairwise: each store in its own run, each with the registry of the one
  before it. One run over the whole sequence is #544. Once every session of an old store is past
  retention and acknowledged, the operator deletes the old store whole: seals, records and
  all. This is a SPEC change: a new registry line kind, read where rotation statements are
  read (§3b).
- **S3. Rotation with no link between stores.** Each store verifies alone, and the operator
  keeps a list of them. Nothing shows that a store is the one that followed another, or that
  none was dropped between two.

### Sessions of no scope identifier

A `session-removal` record requires a `scope` (SPEC.md §1.3a). A session of no scope
identifier cannot be removed under R1 without a SPEC change. Under S2 it goes when its whole
store does.

## Decision outcome

Chosen by the maintainer on 2026-11-19: **A1, R1 and S2**, as recommended.
- **A1** makes the gate a signature the gateway checks, under a key the operator chose to trust.
- **R1** reuses a record §4 already reads, so retention needs no SPEC change.
- **S2** is the only option that lets go of what a removal keeps, and shows that no store was
  dropped from the sequence.

The narrowest form, to be built in a later milestone:

1. **Configuration.** A `retention` member: `window` (a duration) and `acknowledgedBy` (an
   Ed25519 public key, 64 hexadecimal characters). It needs an engine configuration version
   of its own when built. With no `retention` member, nothing is removed by age, as today.
   *Amended at the build (#535):* `acknowledgedBy` is a list of 1 to 4 distinct keys, so the
   acknowledging log's old and new keys overlap while it rotates; a line's `keyId` names the
   key it verifies under. The line's exact form, with a worked example, is in
   `docs/design/engine-config.md` ("Retention by acknowledgment").
2. **`gateway retain --acknowledgments <file> [--scope <identifier>] --by <label>`**, the gateway
   stopped. It removes each sealed session that meets all four conditions:
   - it is of a scope identifier, the one `--scope` names if given;
   - a valid acknowledgment line names its seal exactly;
   - `window` has passed since the later of the seal's time and the acknowledgment's time.
   - no receipt left in the store cites it.

   It writes ADR-0034's `session-removal` record for each, durably, before any file or row
   goes. It refuses by name:
   - a session an acknowledgment names that the store does not hold, or holds under another
     seal;
   - an acknowledgment that does not verify;
   - an acknowledgment whose time is earlier than the seal's time, or later than the command's
     clock;
   - a session of no scope identifier.

   It never removes an open session. On the PostgreSQL kind it is `gateway store retain`, as
   the migration login acting as the owner, under the start lease, as `store remove-scope` is.
   Its last stderr line, the call's summary, holds the SHA-256 of the acknowledgment file it
   read and the acknowledging key's id, so the call can be traced to the acknowledgments it
   acted on, though no record in the store names them (R1). The operator keeps that line; a
   durable operator-command journal entry is #543. Before it, the call names on stderr each
   sealed session it keeps and why (named by no acknowledgment, or within the window), and
   counts them, so a re-run with a cumulative acknowledgment file is the same call.
3. **`gateway store rotate`**, the gateway stopped, as S2 sets out. On the PostgreSQL kind a
   rotation starts **a new database**, or a new schema where the migration login can own one,
   and the old one is dropped whole once past retention. It cannot be a new instance on the
   same database (ADR-0035): from schema version 6 every instance on a database shares one
   registry chain (#471, option C), so a new instance starts no new registry and leaves no old
   store to delete whole.
4. **The verifiers, SPEC.md and the corpus**, in one change, for S2 alone:
   - the `store-continuation` line and `--previous`;
   - vectors for a pair that links, a pair that does not, and a new store read alone.

**Proposed defaults, with their reasons:**
- **No retention and no rotation unless configured.** Removal is irreversible, so it is never
  a default.
- **When retention is configured, a minimum window of 7 days, with 30 recommended.** That
  leaves time to find an acknowledgment that was wrong, and to restore from an export, before
  anything goes. A shorter window is refused at load.
- **Rotation monthly, by the operator's scheduler.** It runs stop, then `store rotate`, then
  start. With a 30-day window this keeps about two stores live.
- **An acknowledgment file is read whole, and bounded** (a line under 4096 bytes and a count
  the build states), as removal records are.

**How a verifier crosses a rotation.** It verifies each store on its own, as today. Given the
registry of the store before with `--previous`, one per run, it also checks that store's
`store-continuation` against it; a sequence is crossed one link at a time. A verdict over the sequence is `ok` only when every store is `ok` and every
link holds. A receipt is never read across stores: a session lives in one store, since the
rotation seals what was open.

**Retiring one scope identifier, with what exists today and what this adds:**
1. `gateway export --scope <id>`, kept where the operator keeps exports. Verify it with
   `gateway verify --scope <id>` on the restored copy.
2. `gateway remove-scope --scope <id> --by <label>` (or `gateway store remove-scope`), the
   gateway stopped.
3. With this record built, the removal records and seals that name the identifier go when
   their store is rotated out and past retention.

### Consequences

- Good, because a retained session reads as `session-removed` to every verifier of v0.29.0 or
  later, with no SPEC change for retention.
- Good, because the gate is a signature under a key the operator pins, and a session never
  acknowledged stays.
- Good, because rotation is the first way to let go of a removed session's seal and the
  identifiers its records keep.
- Bad, because rotation is a SPEC change. A verifier written before it reads a
  `store-continuation` line as an unknown registry line, and the build has to state what each
  older verifier does with it before it ships.
- Bad, because an acknowledgment is the external log's statement, not proof that the log keeps
  what it acknowledged. A log that acknowledges and then loses a session's receipts loses them.
- Bad, because a session of no scope identifier can be let go of only with its whole store.
- Bad, because a mixed-scope session on the filesystem kind is still refused whole (ADR-0034).
- Bad, because on the PostgreSQL kind a rotation needs a database, or a schema, per store, which
  the operator provisions. Dropping the old one does not remove its rows from the write-ahead
  log, backups or replicas, which the operator's own retention governs.
- Revisit when an external log can prove that it holds a session's receipts, not only state
  that it does, or when a seal and its removal can name no scope.

## More information

- Store rotation implemented in #535 (part B), on the filesystem kind: `gateway store rotate`, the
  `store-continuation` line and `gateway verify --previous` (SPEC.md §3d).
- PostgreSQL kind built in #535 (part C): `gateway store rotate --config` with the migration
  login's connection to a new database, taken as `gateway store migrate` takes it, the start
  lease of the old database taken first. The form is a new database, not a schema: every
  statement and the start's checks name the schema `gateway`, so a new database holds the schema,
  row security and grants of a fresh migration unchanged, where a schema of another name would be
  carried into every statement and into the configuration. The run-time role holds on the new
  database what `grants.sql` gives it on every migration, and nothing more; on the old one the
  command uses the run-time login alone, for the lease and the seals. The line is §3d's, byte for
  byte, and `gateway verify --previous` reads this kind through `gateway export --config`.

- Issue #504; ADR-0034 (removal of one scope identifier), ADR-0042 (export and verify by
  scope), ADR-0035 (several instances on one database) and #471 (one registry chain per
  database, schema version 6), ADR-0031, decision 6.
- SPEC.md §1.3a ("A removed session"), §3c (sealing after an interruption), §3b (rotation
  statements), §4 step 4, §8.8 (what a witness statement establishes).

## Amendment (2026-12-22, four questions decided, the rest proposed): retention an operator can leave running (#764)

Decided by the maintainer on 2026-12-22 (#764), each question at the end as this record
recommended: the sink signs; the least window is 1 day at the new engine configuration version, 7
below it, zero refused; unattended removal is allowed under the sink's pinned key; and a session
that cannot be removed is kept and named, the run removing the rest and exiting with a warning
code. Those four are what the maintainer decided. Part A as built below follows from them and
from the direction. Everything else in part B -- the `--acknowledgments-kept` flag, the 300-second
clock tolerance on a sink's line, how a line under a key no longer pinned or a seal in conflict is
handled for one session, and the like -- is **proposed, to be settled when part B is built**. It
is built in two parts, in the order of §5:
**part A** (rows 1 to 3: the window, the scheduler's exit codes and summary with a try-lock, and
`--limit`) is built; **part B** (rows 4 to 6: the sink's signed line, `retain` reading kept lines,
and the security text) is **not yet built**: its four decisions above stand, and its details are
proposed. The direction is the maintainer's (#764):
retention stays a command of the owning (migration) login, run beside live instances
(ADR-0072); the run-time login gains no DELETE; the gateway changes nothing in its store on a
timer. Within that, the ask is no second signing step per seal where a receipt sink already
acknowledges it, a short least window, and a scheduled run ready to use. The questions only the
maintainer settles are listed at the end, this record's recommendation first.

### 1. What a sink's acknowledgment proves today, and what counts without a second step

**Today.** A seal sent to the sink (ADR-0049, amendment) is acknowledged by a `200` whose body
is exactly `{"acknowledged":"<sealDigest>"}` (`go/receipt_sink.go:456-461`, `acknowledges`),
read to 512 bytes (`go/receipt_sink.go:433-454`, `attempt`). That answer:
- **is not signed.** It repeats a digest the gateway computed and sent. Anyone who saw the
  request can write it.
- **is authenticated by the path alone.** For `https`, by a certificate for the url's host
  under any system root, no key or certificate pinned (`go/receipt_sink.go:281-322`); for plain
  `http`, by whatever process is bound to the loopback port (SECURITY.md, "The receipt sink").
- **is bound to one seal**, by the digest, which covers the seal's `sessionId`, `finalCount`
  and the gateway's signature. A recorded answer replayed acknowledges only the seal it named.
  It names no gateway or session beyond what the digest covers.
- **says nothing of the receipts.** The seal is sent only once every receipt of its session
  was acknowledged (ADR-0049, amendment decision 4), each the same unsigned way. The answer to
  the seal does not state that the sink holds them.
- **is not kept.** On the acknowledgment the seal's forwarding marker is removed
  (`go/seal_sink.go:117-123`, `heldSealOf`), and nothing is written. A store with no marker
  looks the same for a seal acknowledged, a seal made with no sink, and a seal made before
  `seals` was on.

So today's answer is not a signature under a pinned key over the seal and its receipts, and
`retain` cannot check it after the fact. ADR-0049 chose so (K3: "HTTPS already authenticates the
sink, and a key adds a second trust root that the ask does not name. It can be added under a
later version if an operator needs it.").

Counting it as it is was weighed and not taken. The gateway would have to record that it
saw the answer, and the serving process writes that record as the run-time login. `retain`, the
owner's command, would then remove what the run-time login says was acknowledged: the run-time
login would decide what is deleted without holding DELETE, which the direction rules out.
Pinning the sink's TLS key was weighed too: it authenticates the channel at the moment of
delivery, not a statement anyone can check later.

**Decided (part B, not yet built): the sink answers a seal with a `retention-ack` line it signs,
and the gateway keeps the line.** It is the smallest addition that makes the answer a signature under a pinned key, and
it adds no signature form: the line is this record's, as `docs/design/engine-config.md`
("Retention by acknowledgment") and `corpus/retention-ack/` define it, under the prefix
`judgment-pack-gateway/retention-ack/1:` and the keys `retention.acknowledgedBy` already pins.

1. **The member.** `receiptSink.retentionAcks`, `true` or `false`, `false` when absent, from the
   next engine configuration version: 68, the version part A gives the 1-day window (§2), so
   both come at one version. It is refused by name without `seals`
   (or `deliveryVersion` `"3"`, which implies them), and without a `retention` member, whose
   `acknowledgedBy` the line is checked under. Without it nothing changes.
2. **The request.** Under the member, each seal delivery carries one more member,
   `"retentionAck": "requested"`, in the `"2"` form and in the `"3"` envelope. A sink not asked
   is never sent it, so a sink of today sees nothing new.
3. **The answer.** A `200` whose body is exactly the canonical
   `{"acknowledged":"<sealDigest>","retentionAck":<line>}`, optionally followed by one line
   feed, read to at most 4096 bytes (a removal line's bound; an Ed25519 answer is about 570).
   `<line>` is one `retention-ack` object, whole. Anything else is not an acknowledgment, and
   the seal is held as today, under ADR-0049's sentence: a sink asked to sign that does not has
   not acknowledged. Failing closed costs `/seal` its availability while the sink cannot sign.
   The other choice, a seal acknowledged but not retainable, would let a sink that stopped
   signing grow the store with no one told.
4. **The checks, at delivery.** The serving process holds the line to what `retain` will
   (`retentionAckOf`, `go/retain.go:219`): its form; its signature under the key
   `retention.acknowledgedBy` lists by its `keyId`; its `sessionId`, `sealSignature` and
   `finalCount` exactly the seal's delivered; `acknowledgedAt` not earlier than the seal's
   `sealedAt`, and not later than the gateway's clock by more than 300 seconds. A line that
   fails any of them is not an acknowledgment.
5. **Kept, then the marker cleared.** The line is written durably before the seal's forwarding
   marker is removed, so a crash between leaves the marker, and the next start delivers the seal
   again (ADR-0049, amendment decision 7). A second line for a session does not replace the
   first.
   - Filesystem kind: `retention-acks/<sessionId>` in the store's root, the line and a line
     feed, staged, synced and renamed as a marker is.
   - PostgreSQL kind: a document of the session's own scope named `retention-ack.` and the
     lowercase hexadecimal SHA-256 of the session id, inserted `ON CONFLICT DO NOTHING`. The
     run-time role's grants on `gateway.documents` already cover it: no table, migration or
     grant is added. Being of the session's scope, it goes with `store remove-scope`.

   No verifier reads it, and `gateway verify`'s verdict is the same with or without it.
6. **`retain` reads them.** `gateway retain` and `gateway store retain` take
   `--acknowledgments-kept`, in place of or beside `--acknowledgments <file>`. The kept lines
   are read **before** the registry, so each names a seal the registry read then holds (a line is
   kept only after its seal is appended). They are put together, in session-id order, each with
   a line feed, into the bytes of an acknowledgment file, and the call is the call on those
   bytes: its summary and the operator journal's entry name their SHA-256 as they name a file's.
   A session both a file and the store name is taken from the file. A kept line is removed in
   the transaction that removes its session, after the session-removal record (on the
   filesystem kind, with the session's files).
7. **What the sink implements.** Before it signs, it holds the seal and every receipt the seal
   counts: `callIndex` 0 to `finalCount − 1` of the session, each verifying under the gateway's
   key history (ADR-0052), each naming the one before by `prevSignature`. It signs with a key no
   host of the gateway holds. It may sign again for a seal delivered again, with a later
   `acknowledgedAt`; the gateway keeps the first.
8. **Pinning and rotating the sink's key.** As for a file's signer today: `acknowledgedBy` lists
   1 to 4 keys, and a line names its key by `keyId`. The sink rotates by adding its new key to
   the list, switching, and dropping the old key once no kept line names it. A kept line under
   a key dropped too early no longer verifies; its session is kept and named (decision 3), and
   nothing is removed under a key no longer pinned. A rotation of the gateway's key changes
   nothing here: the line names the seal's signature, which no key rotation changes.

**What can go wrong, and what it causes.**
- *A sink that lies*, signing without holding the receipts, has sessions removed that nothing
  holds once the window passes, as a lying signer of a file can today (consequences above). The
  gateway cannot tell; reading back from the sink within the window can.
- *A sink that loses data after acknowledging* loses the only copy once the window passes. The
  sink's own retention must be at least what the operator needs.
- *A replayed acknowledgment* restates what it stated. The line names the seal's own signature,
  which only this gateway's key made over this session's seal, and its count. Replayed to
  another store, or for another seal, it names a seal that store does not hold, and the session
  is kept (kept lines) or the call refused (a file), by name.
- *The run-time login* can write a document or file of the kept form. A line it forged does not
  verify under the pinned keys; a genuine line it copied names only its own seal. It can delete
  a kept line, and the session is then kept. It cannot sign a line, and it gains no DELETE.
  `retain` stays the owner's command, and removes exactly what a key the operator pinned
  acknowledged.
- *The line binds the seal and its count, not which chain.* A seal of version 2 or 3 names no
  last receipt, so a session forked by a failover that lost commits (ADR-0084, decision 9) is
  acknowledged by count. A line naming the last receipt's signature would bind the chain; it is
  not taken, since it changes the line, the corpus and every signer.

### 2. The least window

This record chose: "When retention is configured, a minimum window of 7 days, with 30
recommended. That leaves time to find an acknowledgment that was wrong, and to restore from an
export, before anything goes. A shorter window is refused at load." (`go/retain.go:46`,
`minRetentionWindowDays`.)

What a shorter window risks:
- *A receipt disputed, or needed for `/verify`, after removal.* The store then answers the
  session as `session-removed`. The receipt itself verifies under the key history wherever it
  is held (ADR-0052), and the sink is where it is held. The window decides only how long the
  store's own copy is there as well.
- *A sink failure found late.* A sink that acknowledged and lost data, or signed wrongly, is
  found by reading back from it. A window shorter than the time between those reads removes the
  store's copy before the loss is seen.
- *Clock trouble.* The window runs from the later of the seal's time and the acknowledgment's,
  on `retain`'s clock. A clock ahead by an hour removes an hour early; with no window, a clock
  ahead removes at once what the sink acknowledged a moment before.

Decided, and built (part A), from engine configuration version 68: the least window is **1 day**,
and 0, or less, is refused at every version (the sentence names the least of the file's version). A
configuration of an earlier version keeps 7 days, so nothing loaded today changes meaning. The
guide recommends 7 days where the acknowledgments come from a file, and 1 to 3 days with a sink
that signs and is read back daily.

Weighed: *keep 7*, no new risk and a week of rows on every store; *none where a sink's line
exists*, at most a day of rows saved, no time for a same-day sink failure or a clock fault, and a
dispute in the first hours answered by the sink alone. A day absorbs clock faults of hours and
leaves one daily read-back between a seal and its removal.

What stays verifiable after removal, unchanged: the seal in the registry (the session, its
count, its time, its scope digest); the session-removal record (that it was removed, when, by
which label, under which key); and the receipts, wherever they are held, under the key history,
with the seal's scope digest for a holder of the session's salt.

### 3. The scheduled run

Today (`go/store_retain.go:35-80`, `go/retain.go:299-405`):
- exit 0 for a call that removed sessions and for one that found nothing to remove; 1 for a
  refusal or a failure, nothing removed; 2 for a usage error;
- a stderr note for every sealed session kept, named by no acknowledgment or within the window
  (`go/retain.go:371-395`), so each run's output grows with every session ever sealed;
- on the PostgreSQL kind it waits for the migration's lock (`pg_advisory_xact_lock`,
  `go/store_retain.go:303`) until `--timeout`, then fails with exit 1; on the filesystem kind
  it needs the gateway stopped;
- one acknowledgment that refuses refuses the whole call.

For both commands; items 1, 2, 4, 5 (exit 3), 6 and 7 are built (part A). Item 3 and the kept
lines in 5 and 7 are part B: that a session kept lines cannot remove is kept and named with exit
4 is decided (decision 4); which faults count per session, and `--acknowledgments-kept`, are
proposed, to be settled when part B is built:
1. **Exit codes.** 0: committed, or nothing to remove. 1: refused, nothing removed; or failed. A
   failure before the removal began removed nothing; one after it began may have made part of
   it (on the filesystem kind, records appended and some files removed; on the PostgreSQL kind,
   a commit whose answer was lost, which may have committed), and a second run with the same
   acknowledgments finishes it (item 4). 2: usage (unchanged). 3: the lock is held by another command (the migration's
   lock, taken with `pg_try_advisory_xact_lock`; on the filesystem kind the registry's lock, a
   serving gateway among its holders); nothing done, nothing wrong, the next run tries again.
   4: committed, and at least one acknowledged session past its window was kept for a reason
   the operator must look at, each named on stderr. As built, on the filesystem kind the
   registry's lock was a try-lock already (`flock` with `LOCK_NB`): its sentence is unchanged and
   its status is now 3; a platform that locks no registry cannot see a serving gateway, and says
   so. With acknowledgments from a file, nothing reaches 4: every fault there refuses the whole
   call (1), as this record decides; 4 comes with item 3. As built, 4 is also the run of item 6
   that removed nothing because `--limit` is smaller than every citation group. These are
   `retain`'s own meanings: another command may answer 3 or 4 for something else (`publishers`
   answers 3).
2. **Output.** Stdout is unchanged: the records appended, one per line. Stderr names each
   refusal and each session kept for the operator. As built, the sessions kept for want of an
   acknowledgment, within the window, or of another scope than `--scope` are named up to 20 per
   reason, and one note counts the rest (no `--verbose`); the line naming the acknowledgments'
   SHA-256 and keys is kept as it was. A run that exits 0 or 4 says last, on stderr, one line of
   one fixed form, counts alone and no session named: `summary removed=<n> receipts=<n>
   payloads=<n> kept=<n> unacknowledged=<n> window=<n> scope=<n> operator=<n> limit=<n> due=<n>
   deferred=<n> group=<n>`.
   A summary on stdout was weighed: it would put a line that is not a record among the records,
   which a job keeps as the store's removals.
3. **Per session, with kept lines alone.** A kept line was checked against its seal when it was
   kept, so a line that refuses speaks for one session, not for a wrong file. With
   `--acknowledgments-kept` and no file, what refuses a whole call today refuses that session
   alone: a session of no scope identifier, a seal in conflict, a line under a key no longer
   pinned, a receipt left that cites it. The session is kept and named, and the run exits 4.
   With a file, the call is refused whole as today: the file is the operator's, and a wrong file
   is what the whole refusal is for.
4. **Idempotent.** A run that removes nothing changes nothing and writes no journal entry, as
   today. A run takes what the run before left, and a run cut off is finished by the next
   (`finish`, unchanged).
5. **Beside live instances.** As ADR-0072 on the PostgreSQL kind. A session being sealed has no
   kept line until its seal is appended and acknowledged, so a kept line never names an open
   session; a citing write and a payload write are held by the foreign keys (ADR-0072 §3). The
   filesystem kind is one process with its store: its job is stop, `retain`, start, or the run
   exits 3 while the gateway serves.
6. **Bounded work.** `--limit <n>` sessions per run, 1000 by default, 1 to 10000 (an
   acknowledgment file's line bound), or 0 for no limit (the escape for a one-off run), oldest first by the later of the seal's time and the
   acknowledgment's, then by session id, a session recorded as removed already whose files or
   rows are left before them; the rest are counted as due, and a run the limit stopped exits 0.
   A session a run removes must still not be cited by a receipt it leaves, so the cut is closed
   under citation, from the citations the check reads on each kind: a session it takes that a
   session due in the same call cites, where the cut leaves that citer (directly, or through
   another so left), is left too and counted as `deferred`, for the run that takes its citer. A
   receipt of a session not due in the call that cites one the cut takes refuses the run by
   name, as before. Where every session the cut takes is deferred, the run removes nothing and
   exits 4, naming in `group` the least `--limit` that takes a whole group; a run with it, or
   with `--limit 0`, removes the group. Extending the cut by the citers was weighed and not
   taken: on the PostgreSQL kind it holds rows past the limit and scans again. It bounds the rows
   held and removed. It does not bound two reads that grow with the store: the registry's walk,
   and on the PostgreSQL kind the byte scan of the receipts left in a removed session's scope,
   for citations from before schema version 13 (ADR-0072 §3). Both follow #762.
7. **The documented job.** In the PostgreSQL guide, with placeholders for paths. As built in part
   A the job names `--acknowledgments <file>`; part B adds `--acknowledgments-kept`:

   ```
   # daily at 03:17, as the migration login, never the run-time login
   17 3 * * *  gateway store retain --connection-file <migration-login file> \
     --owner gateway_owner --runtime gateway_runtime --config <engine.json> \
     --acknowledgments-kept --by retention-job --limit 1000 --timeout 600 \
     >>"<records log>" 2>>"<retain log>"
   ```

   A container scheduler runs the same command as a job: daily; one run at a time (none started
   while one runs, and exit 3 where one is); no restart on failure; the migration login's
   connection file mounted from a secret the serving instances do not mount; stdout kept as the
   records; 0 and 3 healthy, 4 a warning, 1 an alert.

### 4. What still grows

Each removed session leaves, for as long as its store is kept (canonical lines, a 32-character
session id, Ed25519):
- its seal in the registry, about 390 bytes (version 3);
- its session-removal record, about 590 bytes with a short label and scope identifier;

so about 1 KB a session, about 1 GB a million sessions. Beside them: one operator journal entry
per run that removes something, and one `gateway.scope_identifiers` row per identifier ever
used. Kept lines go with their sessions, and a seal's forwarding marker with its acknowledgment.

Nothing bounds these short of a store rotation (decision outcome 3, S2). The registry is one
signed chain, and §4 step 4 reads a removed session as removed only by its record, so neither
shortens without a SPEC change and the verifiers. Every start and every run of `retain` reads
them whole (#762). Taken as proposed, not one of the maintainer's four decisions: the guide states the size per session and recommends a store
rotation by size or yearly (built, part A). A rotation left in place is a later issue: on the PostgreSQL kind
each rotation is a database the operator provisions.

### 5. The changes, in build order

| # | Change | Files | Lines, code + tests | Version, SPEC |
|---|---|---|---|---|
| 1 | `retention.window` from 1 day at the new version, 7 below it | `go/retain.go`, `docs/design/engine-config.md` | 30 + 60 | engine configuration version |
| 2 | Exit 3 by a try-lock (both kinds), exit 4, the summary's fixed form, counted notes, `--verbose` | `go/store_retain.go`, `go/retain.go`, usage, `docs/postgresql-store.md` | 120 + 200, a PostgreSQL test with the lock held by another session | none, command line |
| 3 | `--limit`, oldest first | `go/retain.go`, `go/store_retain.go` | 60 + 100, both kinds | none |
| 4 | `receiptSink.retentionAcks`: the request member, the answer's form, the checks, the line kept on both kinds before the marker is cleared | a new `go/sink_retention_ack.go`, `go/seal_sink.go`, `go/sink_delivery_v3.go`, `go/receipt_sink.go` | 250 + 400: an answer under an unlisted key, for another seal, past the clock, without the line, each holding the seal; a crash between keeping and clearing; both kinds | the same engine version; SPEC.md §6a, the answer's form |
| 5 | `--acknowledgments-kept`: read before the registry, put together as a file, kept per session, removed with the session | `go/retain.go`, `go/store_retain.go` | 250 + 450: a forged line written as the run-time login removes nothing; a line copied for another seal removes nothing; a line committed between the reads; both kinds | none |
| 6 | SECURITY.md (the sink's key now gates removal; a lying or losing sink), the PostgreSQL guide's job, the size per session | docs | 150 | none |

Rows 1 to 3 are built (part A). Rows 4 and 5 are built (part B), with row 6's guide text;
SECURITY.md is not yet changed. Decided by the maintainer (below): that the sink signs a
`retention-ack` line under a key `retention.acknowledgedBy` pins, which the gateway checks and
keeps; that removal runs under that key with no second signature; and that a session whose kept
line cannot be used is kept and named while the run removes the rest and exits 4. Everything
else in part B is proposed, built as proposed, and open to review:

- The member is `receiptSink.retentionAcks`, `true` or `false`, at version 68, of a sink sent
  seals (`seals` or `deliveryVersion` `"3"`) beside a `retention` member.
- The line travels inside the answer: a seal's delivery, in either form, carries
  `"retentionAck":"requested"`, and the answer is exactly the canonical
  `{"acknowledged":"<digest>","retentionAck":<line>}`, at most 4096 bytes. The request member is
  added where both forms are built (`go/seal_sink.go`); `go/sink_delivery_v3.go` is unchanged.
- At delivery the line's `acknowledgedAt` is no earlier than the seal's `sealedAt` and no more
  than 300 seconds past the gateway's clock. At `retain --acknowledgments-kept` a kept line
  stamped up to 300 seconds past the command's clock is not due yet: its session is kept within
  the window (`window`), not counted as `operator`, and the run does not exit 4 for it; one
  stamped later is counted as `operator` as before. A line of a file is held to the command's
  clock as before.
- The line is kept, canonical with one line feed, before the marker is cleared: on the
  filesystem kind as `retention-acks/<session id>`, linked into place and never replaced; on
  PostgreSQL as a document of no scope, `retention-ack.<SHA-256 of the session id>`, inserted
  and never updated. No migration and no grant: the run-time login inserts and reads documents
  of no scope already, for the markers. Not of the session's scope, because a seal of version 3
  names its scope only by a salted digest, and a start's delivery of pending seals has no scope
  to set. One line a session: a second answer for the same seal is acknowledged and logged, the
  first kept; a line kept for another seal holds the seal.
- An answer without a usable line is not an acknowledgment: the seal is held, the reason logged
  (`serve: the seal of session <id> is held: <reason>`), and retried as any unacknowledged seal.
  It holds that seal alone: the seals after it are still delivered, as they are not after a sink
  that does not answer.
- `retain --acknowledgments-kept` and `store retain --acknowledgments-kept`, beside or in place
  of a file. A session the file names is taken from the file. The acknowledgments' SHA-256 is of
  the file's bytes, then the kept lines' in session-id order. Each kept line is checked again as
  a file's line is, under the keys pinned now, and against the name it is kept under; one that
  is not one line, does not verify (a key dropped from the pin among them), is kept under another
  session's name, or names another seal or count keeps that session, named, counted as
  `operator`. As built, a usable kept line for a session of no scope identifier is not one of
  these: retention never removes that session (above, "Sessions of no scope identifier"), and the
  sink signs a line for every seal, so counting it for a person would make every scheduled run
  exit 4. It is kept, noted, and counted as `scope`, as the session of another scope than `--scope`
  is; a line of a file naming it still refuses the whole call. A kept line goes with its session, by `retain` and by `remove-scope`; one left
  after its session is recorded as removed and gone -- on the filesystem kind by a cut-off run,
  on either kind kept after the removal -- is removed by the next run with kept lines.
- As built, under the member the start refuses an `acknowledgedBy` key that is one the gateway
  signs with (the seed's, the key service's, compared in the same encoding, or one its
  registry's signing-key history reached), and `retain --acknowledgments-kept` and `store retain
  --acknowledgments-kept` refuse the whole call where a listed key is any of those same keys: with
  removal unattended, the serving host's key must not sign its own removal. With a file alone nothing changes.
- Exports: a PostgreSQL export cut carries the kept lines as it carries the markers, documents
  of no scope; no verifier reads them, and a filesystem export does not carry them.

No receipt, seal, registry line, removal record or acknowledgment line changes form, and no
corpus vector changes: the line inside the answer is the corpus's. Mutation checks belong to 4
(the signature check, the seal binding, keeping before clearing) and 5 (reading before the
registry; a kept line that does not verify removes nothing).

### Consequences of the amendment

- Good, because a gateway whose sink signs retains with no step of the operator's per seal, and
  the gate is still a signature under a key the operator pins.
- Good, because the line is this record's: one form, one check, the corpus as it stands.
- Good, because nothing the run-time login writes widens what `retain` removes.
- Bad, because a sink must change to sign, and hold its key apart from the gateway's hosts. A
  sink of today gains nothing.
- Bad, because under the member a sink that cannot sign stops `/seal`, as an unavailable sink
  does.
- Bad, because a window of a day leaves a day to find a sink that lied or lost data. Past it the
  receipts are where the sink keeps them, or nowhere.
- Bad, because with kept lines a session that cannot be removed no longer refuses the run: it is
  named and the run exits 4, which an operator who reads no exit code does not see.
- Neutral, because the filesystem kind still needs the gateway stopped for `retain`.
- Neutral, because seals and removal records still grow by about 1 KB a session until a rotation.

### What this changes in earlier text

- This record's drivers say every removal runs "with the gateway stopped". ADR-0072 lifted that
  on the PostgreSQL kind; the filesystem kind keeps it.
- This record refuses the whole call on any one acknowledgment; decision 3.3 makes that per
  session for kept lines. A citation that refuses a run still refuses it whole, kept lines or
  not.
- ADR-0049, K3, declined a signed acknowledgment as a second trust root. The key here is
  retention's, already pinned, not a third.
- ADR-0049, decision 3, fixes the answer to one member; under the new member a seal's answer has
  two. ADR-0049's amendment, decision 6, says the gateway keeps no record of acknowledgments;
  under the new member it keeps the sink's signed line until its session is removed.

### The maintainer's decisions (2026-12-22)

Each question as it was put, the options weighed kept, and the answer:
1. What a sink's acknowledgment must be to count: a `retention-ack` line it signs, today's
   answer with the sink's TLS key pinned, or none counted. **Decided: the line the sink signs,**
   under a key in `retention.acknowledgedBy`, checked at delivery and kept; today's unsigned
   answer never counts (part B).
2. The least window: 1 day, 7 kept, or none where a sink's signed line exists. **Decided: 1 day
   at the new engine configuration version, 7 below it, zero refused** (built, part A).
3. Whether removal may run with no acknowledgment a person signed: yes, under a key pinned for
   the sink; only under a person's signed file; or a sink's lines countersigned by a person
   periodically. **Decided: yes, under the sink's pinned key** (part B).
4. With kept lines, whether a session that cannot be removed is kept and named with exit 4, or
   refuses the whole run as a file does. **Decided: kept and named, the run removing the rest
   and exiting 4** (part B; part A built the code, and with a file a fault still refuses the
   whole call).
