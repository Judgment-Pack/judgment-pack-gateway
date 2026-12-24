---
status: accepted
date: 2026-11-19
deciders: maintainer
---

# A session name is a label in its scope, mapped to a session id the gateway mints

## Context and problem statement

Session names share one namespace across every scope identifier. A session id is what the
caller sends as `session`. It names a directory of the filesystem store
(`receipts/<sessionId>`, SPEC.md §3a), and a row of `gateway.series` keyed by name alone on the
PostgreSQL kind (`go/store_pg/migrations/0001_contract_spaces.sql`).

So a name one scope identifier uses is refused to another (`refusalOtherScope`,
`go/open_sessions.go`), while an unused name is accepted, and a caller of scope B learns that a
name is in use by some other scope. The time `/seal` takes tells the two apart as well.
ADR-0041 (decision 4) recorded this and deferred it until per-scope seals and verification
landed. They have (#478, ADR-0042).

Two more things follow from the shared namespace:
- The open `/registry` serves every seal, and each seal carries `sessionId`. So the name a
  caller chose is readable by anyone who can reach the gateway.
- A scheduled job, or any caller that names its sessions by something meaningful, has to
  choose names unique across every scope it does not know about.

The maintainer decided the direction on 2026-11-19 (#550). This record settles how it is
built.

Chosen by the maintainer on 2026-11-19 (direction, #550; label lifetime, point 5).

## Decision drivers

- What a caller of B is answered, and how long the answer takes, depends on B's state alone.
  No refusal, answer or read depends on whether another scope uses a label.
- No signed format changes. Receipts, seals, the registry line and the verifiers keep
  `sessionId` as today, unique across the gateway.
- A session belongs to its scope, not to a user. A scheduled job calls as it does today, with
  a workload token or as the installation's caller. Nothing needs a user identity.
- Existing clients keep working. Every name valid today is a valid label.
- Both store kinds, several PostgreSQL instances on one database included, agree on the
  mapping without a new lock.
- Removal, retention, export and store rotation keep their guarantees, and the mapping goes
  with the session it names.

## Considered options

- **(a) A label in the scope's namespace, mapped to a session id the gateway mints.** The
  gateway keeps `(scope, label) → sessionId` in the store.
- **(b) A session id derived from the scope and the label**, for example a keyed digest of
  both. This needs no stored mapping. But the key becomes a secret every instance and every
  verifier-side tool must share. A label can't be reused after its session is removed without
  deriving the same id again. And a lost key orphans every label.
- **(c) Keep the shared namespace and require unguessable names** (ADR-0041's guidance). This
  leaves the refusal and the timing difference, and puts the whole burden on callers.

## Decision outcome

Chosen option: **(a)**. It is the only option that removes the disclosure without a shared
secret, and it keeps every signed form as it is.

### 1. The mapping

- **Labels.** A label has the form a session id has today: `^[A-Za-z0-9._-]{1,128}$`, with `.`
  and `..` refused. So every existing client's names stay valid. A label is never a path
  component (below), so the form is kept for interoperability, not for path safety.
- **Session ids.** On a label's first use in its scope, the gateway mints a session id: 32
  lowercase hexadecimal characters from 128 random bits (`crypto/rand`). It is of the session
  id form, so the store, the registry and the verifiers read it as any other. If a minted id
  is already a session of the store (probability 2⁻¹²⁸ per pair), it is minted again. On the
  PostgreSQL kind the table's unique `series` also refuses an id another label names. On the
  filesystem kind, an id only another label names, its session holding no receipt yet, is not
  read for: a scan of every label file per new label would cost the size of the store, and the
  case stands at 2⁻¹²⁸ per pair (amended 2026-11-20).
- **The namespace.** A label's namespace is the scope the session is of, as ADR-0036 fixes it:
  the scope identifier of the source, or the `scope` the request names where the source is of
  several, or **none**. A session of no scope identifier has a namespace of its own, `none`.
  So a source fixed to no scope, `"unchecked"`, and a gateway without `identity` label their
  sessions there.
- **Callers that reach several scopes.** The installation's caller, and a caller whose token
  reaches several scopes, label in the scope of each request. The same label in two scopes is
  two sessions. A caller is never answered from a namespace it does not reach.

### 2. Where the mapping is kept

- **Filesystem kind.** One file per label at `<root>/labels/<hex>.json`.
  - `<hex>` is SHA-256 over `"judgment-pack-gateway/session-label/1:" + canon({"label": L,
    "scope": S})`, where S is the scope identifier or `null`.
  - The file holds the canonical `{"label", "scope", "sessionId"}`.
  - It is created exclusively (`O_EXCL`), synced, and its directory synced where the platform
    syncs one (as `store rotate` does), **before** the session's first receipt is written. A
    crash after that leaves a mapping with no receipts. The next request with the label
    reuses its id, and nothing is lost.
  - The verifiers do not read `labels/`. SPEC.md §3a lists it as a store member a verifier
    passes over, as it lists `artifact-removals.jsonl`'s place.
- **PostgreSQL kind.** Migration 0009 (0007 is the rotation mark, #546, and 0008 the key
  history, #560) adds `gateway.session_labels`:
  - `scope` (as `series.scope`: `'none'` or `'scope:' || identifier`), `label`, and `series`;
  - primary key `(scope, label)`, `series` unique;
  - row-level security by `gateway.scope`, as every scoped table has.
  - The run-time role is granted `INSERT` and `SELECT`. `DELETE` is the migration login's,
    for removal and retention.
  - First use is `INSERT … ON CONFLICT (scope, label) DO NOTHING RETURNING series`, then a
    `SELECT` where the row exists. Two instances racing on one label agree on one id, without
    the start lease or a lock of their own.
- **What is never exposed.** `/registry` serves seals, and seals carry the minted id. No
  label and no scope identifier reaches it. The receipt still carries `scope` in plain text
  and the seal its salted `scopeDigest`, as today.

### 3. The surface

- **`/acquire`** takes `session` as a label. It answers as today: the receipt it returns
  carries the minted `sessionId`, and that is how a caller learns it for verification, export
  and citation. Nothing new is added to the answer. A label whose session is sealed is
  refused with the answer a sealed session gets today. A label names one session for its
  life (below).
- **`/seal`** takes `session` as a label and `scope` as ADR-0041 reads it. It looks the label
  up in the namespace of the scope named, or in `none` where no scope is named.
  - A label not in that namespace is answered `no such session: <label>`, with no read of the
    registry or of another scope's state. That removes the one cross-scope answer ADR-0041
    kept (`session is sealed in the registry`) and its timing.
  - A label mapped to a sealed session is answered as today.
  - The seal record answered carries the minted `sessionId`.
- **`/act`** takes `session` as a label, in the namespace of the action's scope (today, none:
  `/act` writes are of no scope). `cites[].sessionId` stays a session id: it names signed
  receipts, which carry ids.
- **The MCP front** keeps `randomSessionName()` per transport session and sends it as the
  label. In the caller form a transport session that calls tools of two scopes now opens two
  sessions under one label, one in each namespace, where today it is refused. The caller-form
  seal tool gains an optional `scope` argument, checked against the caller's reach and
  forwarded as `/seal`'s `scope`. The fixed front names its own scope, as today.
- **Operator commands** take session ids, as today: `seal-open --session`, `remove-artifact
  --receipt`, `export`, `verify`. One new command maps the other way:
  `gateway sessions --config <c> --scope <s|none> [--label <l>]` prints `label sessionId` lines
  for the scope (amended 2026-11-20, below: `--no-scope` names none). It reads the store with the gateway running or stopped, and writes nothing.

### 4. The upgrade

- The behaviour is engine configuration version 39 (`labelsVersion`), a version of its own:
  35 to 38 are taken (the receipt sink 35, the key service 36, receipt-sink seals 37,
  retention 38).
- At an older version nothing changes, and the name a caller sends is the session id.
- At the new version, the start refuses while any session is open, and names
  `gateway seal-open --all` (amended 2026-11-20, below: a session open that no label names). Sealed sessions keep their ids and need no mapping, since nothing
  is acquired into them again. So no existing session is ever addressed by both a name and a
  label.
- On the PostgreSQL kind, every instance moves together: stop all, seal-open, start all on the
  new version. An instance at the older version is refused beside one at the new version, by
  name, as an instance on another key version is (ADR-0050). The instances on one database
  are admitted beside one another by the rows of `gateway.start_lease`: each start records
  its instance in its row, and `admitBeside` (`go/store_pg_lease.go`) compares each live
  row's `key_id` and `authority` with its own and refuses with `errInstanceMismatch`.
  Migration 0009 adds the column `labels boolean NOT NULL DEFAULT false` to that table. An
  instance whose configuration is at version 39 or later records `true` in its row, and
  one at an older version `false`. `admitBeside` compares `labels` as it compares `key_id`,
  so an instance with labels on beside one with labels off is refused by name
  (`errInstanceMismatch`), by the same path, whichever of the two starts second. A binary
  that ships no migration 0009 does not serve a database migrated to it: it refuses a
  schema newer than itself, as it does today.
- Going back to an older version needs the same: every session sealed first. The older
  engine then reads the store as before and passes over `labels/` and `session_labels`.

### 5. Removal, retention, export and rotation

- **`remove-scope`** and **`gateway store remove-scope`** remove the scope's label entries
  with its sessions, after the session-removal records are durable and the receipts gone
  (amended 2026-11-20, below: before the receipts).
  A crash between the two leaves labels naming removed sessions. A label naming a session
  recorded as removed is refused as a sealed one is, and the rerun the removal already asks
  for removes the labels.
- **`gateway retain`** and **`gateway store retain`** (ADR-0048) remove a session's label
  entry with the session, in the same order.
- After removal a label is free again. Its next use mints a new id, so it starts a new
  session and can't reach the removed one.
- **`export`** does not carry labels. They are not signed, verification does not need them,
  and they are the caller's own words. An export cut by `--scope` lists session ids, as
  today. An operator who needs a label's session reads it with `gateway sessions`.
- **`store rotate`** (ADR-0048, S2) seals what is open. The new store starts with no labels,
  so a label used before the rotation starts a new session after it. The old store's labels
  stay with the old store and go when it is deleted whole.
- **The receipt sink** (ADR-0049) is unchanged. It is sent receipts, and later seals, which
  carry ids.

### 6. What stays the same

- The receipt, the seal, the registry line, `scopeDigest`, the verifiers and the corpus's
  signed vectors.
- The ADR-0036 rule that a session's receipts are of one scope. With the new version it holds
  by construction: a label in one scope's namespace can't name a session of another, so
  `refusalOtherScope` is no longer reached from `/acquire`.

### Consequences

- Good, because a caller of B gets the same answers, in the same reads, whether or not another
  scope uses a label. That closes ADR-0041's last disclosure, by refusal and by time.
- Good, because the names callers choose no longer reach the open `/registry`.
- Good, because a scheduled job can name its sessions by job and run without knowing other
  scopes' names, under the same token it calls with today.
- Bad, because the store holds one more thing that must be kept, removed and rotated with
  sessions: a `labels/` directory, or a table and a migration.
- Bad, because a caller that wants to verify or cite must read the minted id from the receipt.
  It can no longer assume the id is the name it sent.
- Bad, because the upgrade needs every session sealed first, which is a stop on the
  PostgreSQL kind's several instances.
- Bad, because a label names one session for its life: a job reusing one label after a seal
  is refused, and must label each run.
- Callers of one scope, for example a user and a scheduled job, share one label namespace.
  So one of them can learn, by a refusal, that a label is in use within its own scope. This
  is by design: the namespace is the scope, and a scope's callers reach the same sessions.
- Revisit when a caller needs a label to name "the current session" across seals. That would
  be a pointer moved by `/seal`, with its own rules for which session a label then means.

## Amended 2026-11-20

Settled by the maintainer at the build of the filesystem kind (#550).

1. **The start refuses a session open that no label names** (point 4). A session the gateway
   minted for a label is named by that label in the store from before its first receipt, so
   the start refuses only a session left open from before version 39, named by its caller.
   On the first start at version 39 there is no label yet, so that is every open session. After
   it, a session a labelled gateway left open at a crash does not refuse the start: it is
   refused at use as any session another process left open is, and `gateway seal-open` seals
   it. Refusing every open session would refuse every start after a crash, and on the
   PostgreSQL kind a second instance beside a first that holds sessions. An operator seals
   each session left open from before version 39 before the upgrade: stop the gateway, run
   `gateway seal-open --all`, raise `engineVersion` to `"39"`, and start. The start's refusal
   says so.
2. **A removal takes the labels before the receipts** (point 5). `remove-scope`, `gateway store
   remove-scope`, `gateway retain` and `gateway store retain` remove the labels once the
   removal's records are durable, and before the payloads and the receipts. `remove-scope`
   removes open sessions too, which get no session-removal record of their own, so a label
   left naming a removed open session could not be told from a mapping whose session has no
   receipt yet, and its next use would start a chain under the removed id. With the labels
   first, a removal cut off at any step leaves no label naming a session it removed: the
   label is free, and its next use mints a new id. The rerun the removal asks for completes
   it. Both commands run with the gateway stopped, so no request uses a label in between.
3. **`gateway sessions` names none by `--no-scope`** (point 3):
   `gateway sessions --config <c> (--scope <identifier> | --no-scope) [--label <l>]`.
   `--scope none` names the scope identifier `none`, which is a valid identifier and may be in
   a store already.

### Implementation note

The filesystem kind was built in the first pull request of #550, and the PostgreSQL kind in the
second: migration 0009, `gateway.session_labels`, the `labels` column of `gateway.start_lease`
and its comparison, and the label removal of `gateway store remove-scope` and `gateway store
retain`, each in its one transaction. On both kinds an acquisition records a label it minted
only once the acquisition is admitted, immediately before its source starts, so a call refused
before then leaves no label; and a removal of a scope that holds labels and no session takes
those labels too.

## Amended 2026-12-06: a nonce label is its session's id (engine version 58)

Settled by the maintainer for v0.48.0.

A caller can prove a receipt fresh with a random session value. The agent library is one: it
sends `agent-` and 64 lowercase hexadecimal digits as `session`, and it requires the receipt's
`sessionId` to be that value at `callIndex` 0. A minted id defeats that proof, because the
caller can no longer tell a receipt of its own call from a receipt of another call under the
same label. So:

1. **The form, automatic at version 58.** From engine configuration version 58
   (`nonceLabelVersion`), a label of the form `^agent-[0-9a-f]{64}$` is a **nonce label**.
   On its first use in its namespace the gateway mints no id. The label is the session id, and
   the receipt's `sessionId` is the label, signed as before. The rule is automatic at 58, not a
   configuration member, for two reasons:
   - the value carries 256 bits the caller drew, so making it the id discloses nothing beyond
     what the receipt already carries;
   - a caller cannot see the configuration it reaches, and a member left off would answer it a
     minted id, which such a caller refuses.

   **The prefix is reserved.** It is `agent-` alone, the prefix of the agent library's random
   value for each call, not any word. Callers already build labels deterministically from a word
   and a digest, for example `doc-` and the SHA-256 of a file. Under a wider form those labels
   would silently become public ids in receipts and the registry. Another scope that can compute
   the same digest could then probe the value's presence (point 5) or take it first, refusing the
   scope that built it. Such labels are minted an id as before.

   A label of the reserved form that is not random gets that exposure: it is the session id, it
   reaches the registry, and another scope that can compute it can probe or take it. A
   deployment whose callers send `agent-` and 64 hexadecimal digits that are not drawn at random
   changes them before setting version 58.

   Every other label is minted an id as before. No minted id (32 hexadecimal digits, no prefix)
   and none of the MCP front's own labels (`mcp-` and 32 hexadecimal digits) is of the form.
   Below 58 a nonce label is minted an id as well.
2. **One across every namespace.** A session id is unique across the store (point 1). A nonce
   label's first use in a namespace is therefore refused when its value is already a session id
   of the store in any way:
   - a session this process holds;
   - a session of any scope, sealed or not (a `receipts/<id>` directory, or a `gateway.series`
     row);
   - a label entry naming it in any namespace, its session holding nothing yet;
   - a seal in the registry naming it;
   - a removal record naming it (a session removal, or an artifact removal of its receipts).

   The same value in a second namespace is never a second session. A second use in the label's
   own namespace continues the session (`callIndex` 1, and so on). Once the session is sealed,
   the label is refused as any sealed label is.

   Two limits apply. First, `remove-scope` records each sealed session it removes, but an open
   session it removes is counted in its scope-removal record, not named. So that value is free
   again afterwards, and a holder of it that sends it again starts a new session under it at
   `callIndex` 0. A caller proving freshness never sends a value twice, and sealing first
   (`gateway seal-open --all`) leaves a seal naming each id. Second, the uniqueness is of one
   store. After `store rotate` the new store and registry hold nothing of the old, as for every
   label (point 5).
3. **Where it is kept.**
   - **The filesystem kind.** A nonce label's entry is named for its id alone:
     `labels/<hex>.json`, where `<hex>` is the SHA-256 over
     `"judgment-pack-gateway/session-id/1:" + id`. It holds the same
     `canon({"label", "scope", "sessionId"})`, with `sessionId` equal to the label. Because the
     file is created exclusively, two namespaces' first uses of one value cannot both record it;
     the later one is refused. A lookup reads the label's own file first, so a nonce-form label
     recorded at versions 39 to 57 keeps its minted id. It then reads the id's file, and answers
     it only when the entry's scope is the namespace's.
   - **The PostgreSQL kind.** Migration 0014 (schema version 14) widens
     `session_labels_series_check` to `series ~ '^[0-9a-f]{32}$' OR (series = label AND series ~
     '^agent-[0-9a-f]{64}$')`. `UNIQUE (series)` keeps the value one across namespaces.
     At the record, a violation of it is the refusal below unless the label's own row now names
     the value (point 6). The grants are unchanged. The check admits exactly the reserved
     form, so the database itself refuses a self-naming row of any other form.
   - **Readers.** Both kinds read, at any version, an entry whose session id is its own label
     of the nonce form.
4. **One answer.** Every case of point 2 is answered `400` with code `session_refused`.
   ADR-0074's table already holds that code for a refused session name, so no code is added.
   The sentence is:

   `session <label>: a label of this form is its session's id, and this value is already a
   session id of the store, so it cannot name a new session; nothing was run: send the call
   again with a new random value`

   The bytes are the same whatever holds the value. The answer never says sealed, removed or
   open, and never names a scope. Nothing is run and no label is recorded.
5. **What the answer discloses.** The decision drivers hold that no answer depends on another
   scope's state. This amendment makes one bounded exception: a nonce label's first use answers
   whether its value is already a session id of the store.
   - The caller learns one bit, about a value it already holds, and nothing of which scope, of a
     seal or of a removal.
   - A value drawn at random is taken with negligible probability, so the bit says something
     only about a value the caller learned elsewhere. It may have come from a receipt it was
     shown, from the open `/registry`, which serves every sealed id to anyone (point 2, "What is
     never exposed"), or from a name of the form chosen before version 39.
   - A minted id is never of the nonce form, so no minted id can be probed this way. A label of
     the reserved form that a caller built deterministically can be probed by a scope that
     builds the same value (point 1).
   - The time of the refusal may differ by which read finds the value. The reads are point 2's
     list, in its order, each made only when the reads before it missed. So the time says at
     most which part of the store holds a value the caller already has.
6. **Racing first uses.**
   - **One namespace, one process.** Two first uses of one value at once: the later one is
     refused while the earlier holds the session in this process. This fails closed, and a
     caller proving freshness never reuses a value.
   - **One namespace, two PostgreSQL instances.** They agree on the row, as for any label.
     Where the later insert meets `UNIQUE (series)` rather than the primary key, the label's
     own row is read again. If it names the value, the use continues the session. The series
     claim answers the second instance `409`.
   - **Two namespaces.** `UNIQUE (series)`, or the exclusive file, refuses the later record.
     Where the earlier use's session is made, or sealed, between the later use's read and its
     admission, the admission's refusal of the session's state is answered as the read answers
     a taken value: the same bytes, never the other-scope, left-open or sealed sentence.
7. **The surface.**
   - `/act` reads its label in the namespace of none, and `cites[].sessionId` stays an id.
   - `/seal` finds the label as before, and its seal carries the label as the id.
   - Through the MCP front, a session named in `_meta` that is a nonce label is answered with
     the envelope's `session` and the receipt's `sessionId` both equal to the value.
   - The `Gateway-Session` header may name the value on a nonce label's first call, since that
     is the id the call will have, and the header is held to it.
   - `gateway sessions` prints `<label> <label>`.
   - `seal-open`, `remove-scope`, `retain`, `export` and `verify` take ids as before. A nonce
     id (70 characters) is of SPEC.md §3a's flat-token form, so every verifier reads it.
8. **Upgrading and going back.**
   - **The filesystem kind** needs no migration.
     - A v0.47.0 or older binary at version 39 or later refuses to start on a store holding a
       nonce entry. Its start reads every label and refuses an entry whose id is not minted, or
       whose name is not its label's: the labels "could not be read; the gateway does not
       start". Its `gateway sessions`, `remove-scope` and `retain` refuse the same way.
     - Below version 39 such a binary does not read `labels/`, as point 4 states: seal
       everything first.
   - **The PostgreSQL kind** needs `gateway store migrate` to schema version 14, which is
     one-way. A v0.47.0 binary refuses a database at schema version 14, by its start and by its
     `gateway store migrate` alike. Going back means restoring a backup.
   - **A v0.48.0 binary at version 57 or earlier** still reads nonce entries and continues their
     sessions, and mints an id for a new nonce label.
   - **Instances at 57 and 58 on one database** are not refused beside one another. They agree:
     each reads every row, the reads of every scope and `UNIQUE (series)` keep ids unique either
     way, and an instance at 57 answers a new nonce label with a minted id. A caller proving
     freshness refuses that answer, as it would against v0.47.0. So the start lease gains no
     column.
     *Amended (schema version 17, ADR-0091):* the start lease's row now carries the engine
     version, and a start beside a live instance at another version is refused.

Consequences of the amendment:

- Good, because a caller proves a receipt fresh by its own value, with no extra request.
- Bad, because a nonce label's first use reads more than another label's: every namespace's
  labels, and the ids that the registry's seals and the removal records name. Those two logs
  are read whole once, and each first use after reads only what was appended since. The last
  line read is found again at its place before the rest is read, or the log is read whole
  again, so no answer is stale.
  - What is kept is every string of the nonce form in a line that parses, a superset of what
    the seals and records that load name. So it refuses whatever the walk would.
  - A registry that does not walk is refused by the acquisition's own read of the seals.
- Bad, because of point 5's one bit.
- Bad, because migration 0014 is one-way.

## More information

- Issue #550. ADR-0036 (a session is of one scope), ADR-0037 (caller scope identifiers),
  ADR-0041 (decision 4, deferred here), ADR-0042 (per-scope seals and verification), ADR-0048
  (retention and store rotation), ADR-0049 (the receipt sink), ADR-0050 (key versions across
  instances).
- Amended 2026-12-06: gateway v0.48.0, engine version 58, migration 0014
  (`go/store_pg/migrations/0014_nonce_label_ids.sql`), `go/session_labels.go`
  (`nonceLabelPattern`, `nonceTaken`), `go/session_labels_pg.go`.
- SPEC.md §3a (the store layout: `labels/` named as passed over), §6 (`/acquire`, `/seal`,
  `/act`: `session` read as a label from the new engine version). No signed form changes.
  Vectors: a store holding `labels/` verifies as the same store without it.
- Code to touch at the build: `go/store.go` (`sessionPattern`, the label form),
  `go/open_sessions.go` (the lookup before the claim), `go/serve.go` (`acquireWithScope`,
  `sealFor`), `go/act.go`, `go/mcp.go` (the seal tool), `go/remove_scope.go`,
  `go/store_remove_scope.go`, `go/retain.go`, `go/store_retain.go`,
  `go/store_pg/migrations/0009_session_labels.sql` (with the `labels` column of
  `gateway.start_lease`), `go/store_pg_lease.go` (`admitBeside`), `go/engine.go`.
