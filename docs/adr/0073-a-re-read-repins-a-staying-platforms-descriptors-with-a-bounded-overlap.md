---
status: accepted
date: 2026-12-06
deciders: maintainer
---

# A re-read repins a staying platform's live descriptors, and the earlier pin is served for a bounded overlap to the calls that name it

## Context and problem statement

A platform's MCP tools are served under a reviewed capture: the snapshot `gateway connect` took,
pinned in the platform's entry (`operationDescriptors`, or `descriptors`), and the statement the
gateway signed for it (`descriptorStatements`; SPEC.md §9, ADR-0071). The binding the entry pins
lists the tools the operation allows. `gateway mcp` lists the tools from the snapshot, and
`gateway serve` checks the pair before every acquisition and names it in the receipt
(`descriptorProvenance`).

A re-read (ADR-0064) adds and removes scoped platform entries. An entry that stays and differs
refuses the whole re-read. So a new capture for a platform that stays goes live only by a restart
of both processes (#697). At the restart:

- a call in flight is cut off, and
- a caller that listed the tools before the restart goes on calling under descriptions and input
  schemas it never listed, or calls a tool that is gone.

The second is the worse one. A model shapes a call from the listing it was given. A change of the
listing under a running conversation has to be either invisible to it or said to it.

A receipt session cannot carry "the listing a conversation started with": a caller may open a
session for each call, and the front's transport session may carry many conversations. The caller
knows which listing it holds. The gateway knows which captures it has approved.

## Decision drivers

- No restart, and no refused call, for a change of descriptors that was reviewed as today.
- A call never runs under a snapshot other than the one its caller listed, without the caller
  being told.
- A removed tool is refused at once, to every caller.
- The review and the signed statement unchanged; the receipt format unchanged.
- No state per session, nothing that several instances would have to share, and nothing a
  restart has to recover.
- The time an earlier capture stays callable is stated and bounded.

## Considered options

1. **A hard swap.** Every call after the re-read runs under the new pair. Simple, and wrong for a
   running conversation: its next call is shaped by a schema that is no longer the one served.
2. **The receipt session keeps the pair it was admitted under, until it is sealed.** It needs
   state per session, shared by several instances and recovered at a restart, with no bound on
   how long a removed tool stays callable. It does nothing for a caller that opens a session for
   each call.
3. **The call names the snapshot it was listed under, and the gateway serves the pin in force and,
   for a stated time after a repin, the one before it.** No session state. The bound is a
   configured time. Chosen.

## Decision

### 1. The gate

Engine configuration version `55` (`descriptorRepinVersion`). Below 55 an entry that stays and
differs refuses the re-read, as before, and no request names a snapshot.

### 2. A third change kind: a repin

A platform that stays is **repinned** where its entry differs from the one in force in nothing but
these members, and section 3 holds:

- `operationDescriptors.live` (or `descriptors`, where the entry pins by it), and
  `descriptorStatements.live`;
- the digest of `binding`, its name the same.

Any other difference is a changed entry, refused as before. A repin holds for a platform of no
scope as for one fixed to a scope identifier. The `write` operation's pins are not repinned: a
change of them is a changed entry.

The retiring pair keeps a tool only under the effect it had. A tool whose declared effect the
repin changed is dropped from the retiring pair as a removed one is, so a delegation is never
held to the effect the earlier binding declared: the tool is refused under the earlier snapshot
at once.

The refusal's code, `descriptor-snapshot-not-served`, is relayed by the front in its
`tools/call` result, and the front's own refusal of a snapshot it no longer keeps carries it too.
A transport session's listing moves with any `tools/list` on it; a caller that needs an exact
hold names the snapshot in the call's `_meta`.

A platform whose other operations carry the binding's digest (a write operation that names it in
its approval or its arguments) cannot have its binding digest repinned: section 3 holds every
other operation equal, and such an operation changes with the digest. The re-read is refused,
naming the platform and `binding`, and that platform's tool list changes by a restart. Its
snapshot and statement are still repinned where the binding's digest stays (as built).

One change kind per re-read (ADR-0064 §3 and B) stands: a re-read adds platforms, or removes
them, or repins them, or re-reads the identity key file. A re-read that repins and also adds or
removes is refused `one change per re-read`. Nothing outside `platforms` may differ in a repin.

### 3. What a repin is held to

Before anything is swapped, the re-read makes the start's checks on each repinned entry:

- **The binding.** Where its digest changed, the binding loaded at the new pin, resolved with the
  entry's parameters, equals the one in force but for the live operation's `tools` and the members
  that are per tool of that list (`taxonomies`, `toolVersions`, an owner's declarations of those
  tools). The endpoint, the shape, the image and arguments, the headers and passthrough headers,
  the credentials' members, the probe, and every other operation are equal. Otherwise the re-read
  is refused, naming the platform and `binding`.
- **The capture.** The new pair is read and verified as the start reads it
  (`holdRetainedCaptures`, `checkDescriptorProvenanceIn`): the snapshot and the statement are in
  the store (the scope's rows on the PostgreSQL kind), their bytes are their digests', and the
  statement is one this gateway signed for the source, the new binding reference and the
  endpoint, under a key the registry's walk reached. The start's refusals and reasons are the
  re-read's (`descriptor-provenance-missing`, `descriptor-provenance-mismatch`).
- **The entry after it** carries descriptor provenance for the live source. A repin to an entry
  with no statement is refused.
- **The front** (`gateway mcp`) makes its start's checks on the snapshot beside the configuration
  (`<config>.descriptors/`, `readServedPlatform`): the file, its owner and mode, its digest, the
  display policy, the grammar and the limits, and that it holds no tool the new binding does not
  allow.

A refused repin changes nothing: the set in force, the pins served and their overlaps are the
ones before it.

### 4. The overlap

A new top-level member, `descriptorOverlapSeconds`: an integer from 0 to 86400, default 300,
read from version 55. It may not differ at a re-read (`outside`, as any other member).

At a repin's swap, for each repinned live source:

- the new pair is **in force**;
- the pair that was in force is **retiring** until the swap's time plus the overlap, by the
  process's monotonic clock;
- a pair that was already retiring for that source is dropped at once. A source has at most one
  retiring pair. Where the new pair is the retiring one (a repin back), it is in force again and
  the one that was in force retires.

With an overlap of 0 nothing retires: the swap is hard.

A retiring pair is served with the binding it was captured under, **less every tool the binding
in force does not allow**: a tool removed by a repin is refused at once, under either pair. A tool
the new binding adds is served under the pair in force alone.

A removal of the platform (ADR-0064 §6) drops its retiring pair at the swap: a removed platform is
answered as for a source never configured, as before.

The retiring pair is held in memory. A restart serves the pair its file pins and no other; the
overlap does not span a restart, and each of several instances counts it from its own swap.

### 5. The request names its snapshot

From version 55, `/acquire` takes an optional member `descriptorSnapshot`, a digest (`sha256:`
and 64 lowercase hexadecimal characters). `/act` takes none: the `write` operation's pins are
not repinned, and its read-back runs under the pair in force. The member is read after every check of the caller
and its reach, so its answers say nothing to a caller that does not reach the source.

- **Absent:** the pair in force, as before.
- **The snapshot in force:** the pair in force.
- **The retiring snapshot, before its end:** the call is admitted under the retiring pair. Its
  receipt names that pair in `descriptorProvenance`, and the pair is read and verified before the
  source runs, as every acquisition's is. The tool is held to the retiring binding's list less
  what the binding in force does not allow.
- **Any other digest**, one whose overlap ended among them, or any digest for a source with no
  descriptor provenance: refused `409`, reason `descriptor-snapshot-not-served`, with the fixed
  sentence *the source is not served under the descriptor snapshot the request names: list the
  tools again*. The answer names no digest. Nothing runs and no receipt is written; the refusal
  is journaled as any refusal is.

A call admitted under a pair completes under it, as a call admitted before a re-read completes
under the set it was admitted under (ADR-0064 §6).

A session may hold receipts under both pairs. Each receipt names its own, and a verifier holds
each receipt to the pair its run was started under (the agent library's pin does so).

### 6. The front

- **The listing names its snapshot.** In `tools/list`, each tool of a platform with a pinned
  snapshot carries, in its `_meta`, `io.judgment-pack/descriptorSnapshot` (the snapshot's digest)
  and `io.judgment-pack/descriptorStatement` (the statement's, where the entry has one), beside
  the `descriptorDigest` it carries today. They are the digests the signed statement names and
  the receipt will name. A client matches its pin against them and computes nothing.
- **What a call is held to.** A `tools/call` may name the snapshot it was listed under in
  `_meta["io.judgment-pack/descriptorSnapshot"]`. Without it, the call is held to the snapshot
  the transport session last listed for the tool's source; a session that has listed nothing is
  held to the one in force. A `tools/list` always answers the listing in force and moves the
  session to it.
- **The forward** names that snapshot in `descriptorSnapshot`, from version 55, for a tool whose
  live source carries descriptor provenance (a statement). For any other tool it names none, as
  serve refuses a named snapshot for a source with no provenance (section 5).
- **The front's overlap** is its own: at its re-read it keeps, for each repinned source, the
  earlier snapshot's tools until its swap's time plus the overlap, less the tools the new binding
  does not allow. A call held to that snapshot is checked against those tools and forwarded.
  A call to a tool neither holds is `unknown tool`, as today.
- **Refusals.** A call held to a snapshot the front no longer keeps, and a forward serve refuses
  `descriptor-snapshot-not-served`, are tool errors with the status and the sentence *list the
  tools again*. Where serve refuses the snapshot the front has in force, the two have not both
  taken the file yet: the tool error says *the engine has not taken this configuration yet; send
  the call again*. Nothing ran in either case.
- **stderr.** An applied repin says `mcp: reread: applied: <n> platforms repinned (<names>); ...`.
  The front still declares no `listChanged`: a client lists again to see a change, and until it
  does it is served the listing it has, for the overlap.

### 7. The swap in serve

- The set in force is swapped whole, as for an add or a removal. The new set's live source of a
  repinned platform carries the new pair, binding reference and tools. Its user, scope, limits,
  credentials, cached tokens and limiter scope are the ones before: nothing is torn down.
- The retiring pairs hang off the set: a source's retiring spec (its pair, its binding reference,
  its tools, its end). A call reads the set once at admission and resolves its spec from it once,
  by section 5.
- The watcher, SIGHUP, the serialization and the refused-digest rule are ADR-0064 §9's.

### 8. The operator journal

A body of its own, `descriptor-repin`, beside `platform-reread` and `identity-keys-reread`. It
has `kind`, `registryFrom` and `removalFrom`, as every operator body, and:

- `outcome`: `"applied"` or `"refused"`;
- `repinned`: an array, in platform-name byte order, each name once, of
  `{"platform", "scope", "from": {"snapshot", "statement", "binding"}, "to": {"snapshot",
  "statement", "binding"}}`, each of the form `descriptorProvenance` has in a receipt;
- `overlapSeconds`: the overlap in force;
- `config`: the SHA-256 of the file read;
- `reason`: present exactly where `outcome` is `"refused"`, one of a fixed set of sentences.

The entry of an applied repin is appended durably before the swap, by ADR-0064 §8's path on
either kind. An append that fails refuses the repin. A refused repin's entry is appended best
effort with `repinned` empty. The entry is bounded at 4096 bytes: about six platforms; a larger
one is refused `the entry would pass 4096 bytes: repin fewer platforms per re-read`.

`gateway verify` and verify-ts read the body: its members, each of its form, and its order, and
`repinned` empty exactly where `outcome` is `"refused"` (gateway #702). It
names no record range, so it adds no finding. A corpus vector carries it. A verifier from before
this version reads the kind as one it does not know, as it would have read `platform-reread`
before version 53.

### 9. `/posture` and stderr

- `/posture`, to a caller that reaches every source, names for each repinned source the snapshot
  in force and, while one retires, the retiring snapshot and the seconds left.
- stderr: `reread: applied: <n> platforms repinned (<names>); the earlier descriptors are served
  to calls that name them for <s> seconds`, and the refusals with their reasons.

### 10. `gateway connect` beside serving instances

- A capture is content-addressed and additive: connect puts the snapshot and the statement
  (`putPinned`, `ON CONFLICT DO NOTHING`, or the store directory's files) and never changes or
  removes a blob. It takes no start lease and holds no instance. A capture beside serving
  instances, in either `instances` mode, changes nothing that is pinned. This is established by a
  test on each kind, and documented.
- `gateway connect --replace` writes the configuration file it is given. From version 55, a
  gateway serving that same file takes the new pins at its watcher's next read: the capture goes
  live in one step, with no review between. To review first, run connect on a copy of the
  configuration that names the same store, then put the reviewed entry and its snapshot file in
  place of the served ones. The documentation says both.

## Consequences

- A reviewed change of a platform's live tools goes live with no restart. A caller that listed
  before it is served what it listed for the overlap, then told to list again.
- A removed tool is refused at once. An emergency that cannot wait for a capture is still the
  platform's removal, which is also at once.
- For the overlap, a description or schema the operator has replaced is still served to callers
  that name it. The operator sets the time, and 0 turns it off.
- For up to one watcher interval, serve and the front may hold different pins. Where serve took
  the file first, the front's calls name the retiring snapshot and are served. Where the front
  took it first, its calls are refused and safe to send again. Signalling serve first avoids it.
- A client that never lists again is refused after the overlap. That is intended: it is the only
  way it learns its listing is gone.
- An operator's `connect --replace` on a served file is now a live change (section 10).

## What is not established

- The overlap does not span a restart, and several instances do not share it: a call that names
  the earlier snapshot and reaches an instance started on the new file is refused.
- The `write` operation's descriptors, and any other member of a staying entry, still change by a
  restart alone.
- The front and serve may part as in ADR-0064 K: serve reads the statement and the journal, the
  front the snapshot file. The digests show it.
- No `notifications/tools/list_changed` is sent.
- A session that outlives its holding instance is another question (#694).

## Tests

- A repin with calls under the earlier listing: answered, their receipts naming the earlier pair;
  calls under a new listing name the new one; a session holding both verifies.
- A refused repin (a statement that does not verify, a snapshot missing, a binding that differs
  past its tools, another member changed, a repin beside an add) leaves the set, the pins and an
  overlap already running unchanged.
- A removed tool is refused at once under either snapshot; an added tool is served under the new
  one alone.
- After the overlap, and after a second repin, a call naming the dropped snapshot is refused
  `descriptor-snapshot-not-served`; a repin back puts the earlier pair in force.
- The refusal is the same bytes for a digest never served and one whose overlap ended, and a
  caller that does not reach the source is answered as before, whatever it names.
- An overlap of 0 is a hard swap. Below version 55 the member is refused and the entry is changed.
- The front: the listing's `_meta` digests equal the receipt's; a session that listed before the
  repin is forwarded under the earlier snapshot, and after a `tools/list` under the new one; the
  two refusal sentences; the front and serve name the same digest after the swap.
- The journal body: gateway verify, verify-ts and a corpus vector.
- A capture beside a serving instance, on each kind and in each `instances` mode, changes nothing
  that is pinned; each safeguard above is mutation-checked.
