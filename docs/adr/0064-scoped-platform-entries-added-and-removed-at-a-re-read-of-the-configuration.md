---
status: accepted
date: 2026-11-29
deciders: maintainer
---

# Scoped platform entries are added and removed at a re-read of the configuration file, on SIGHUP or when the file's digest changes, and each re-read is an operator-journal entry

> **Amended by ADR-0078 (engine version 60):** a held session of a removed scope is sealed only
> within `removedScopeSealGraceSeconds` of this instance's removal and only if it was opened
> before it, recorded by a `removed-scope-seal` operator-journal entry; otherwise refused.

> **Summary.**
>
> - **The gate:** engine configuration version `53` (`platformRereadVersion`). Below 53, SIGHUP is
>   the key rotation of ADR-0050, byte for byte, and nothing watches the file.
> - **Triggers:** SIGHUP, and a watcher that reads the configuration file's SHA-256 every 5 seconds.
>   Both run one serialized re-read of the path given at start, under the start's own checks.
> - **What may change:** a platform entry is added (a new name) or removed (a name gone). An entry
>   that stays and differs in any way refuses the whole re-read, naming the entry and the member.
>   Outside `platforms`, only `limits.scopes[<scope>]`, `identity.callerScopes` grants of a scope
>   and a delegation host's `scopeIds` may differ, and only for an added or a removed scope; a
>   removed scope's may be kept or taken away, never added, host by host.
> - **An add** is built whole off to the side, journaled, recorded, and swapped in under one lock.
>   A failure before the swap leaves the running set exactly as it was.
> - **A removal** answers a call to the platform's tools exactly as for a source never configured.
>   Calls in flight complete; the scope's limiter, shared refill, refusal journal and every cached
>   token of its sources are torn down once they have. No record is removed.
> - **The operator journal** gains the body `platform-reread`, appended durably before the swap.
>   An append that fails refuses the re-read. `gateway verify` and verify-ts read the new body.
> - **`/posture`** adds a `configuration` line. `/healthz` is unchanged byte for byte.
> - **Several PostgreSQL instances** each re-read their own file. Nothing coordinates them, and
>   while they disagree the shared limits under-admit by the disagreeing share. That is accepted.
> - **The caller identity key file** (the amendment below, D14): each re-read reads the file
>   `identity.keys` names beside the configuration file. A key file changed alone replaces the key
>   set in force in one step, after its `identity-keys-reread` entry is durable; changed beside
>   anything else, the re-read is refused.
> - **`gateway mcp`** (the amendment of 2026-12-04, gateway #636): from 53 the MCP front re-reads
>   its file on the same triggers, under serve's diff and its own start's checks, swaps in the
>   table a start on the file builds, says the digest it serves on stderr, and refuses a key
>   change.

## Amendment (2026-11-29): the caller identity key file

The maintainer decided D14 on gateway #633 on 2026-11-29: the key file that `identity.keys` names
(engine-config.md, `identity`) is read again under the same triggers, SIGHUP and the watcher, as a
change of its own. A changed key set replaces the old one in one step, and a file that does not
load refuses the re-read. The gateway still fetches no key over the network: an operator job
fetches the issuer's key set and writes the file.

### A. What is read

- From 53, where the gateway loaded its identity's keys from a file at start, each re-read reads
  two files: the configuration file (section 2), then the key file at the path the start read.
  Both are read whatever the trigger.
- The configuration's `identity` member stays as section 4 holds it: only the `callerScopes`
  grants of an added or removed scope may differ. `identity.keys` names the same path at every
  re-read; the file at that path is what changes.
- The key file passes the start's own reading of it (`loadIdentity`), no more and no less: opened
  as a regular file (`openRegular`), at most 1 MiB (`maxKeySetBytes`), and read by `parseKeySet`,
  the parser of everything the gateway signs, with every key's form (a key id; RSA of 2048 bits
  or more, P-256 or Ed25519; a `use`, `key_ops` and `alg` that allow verifying), each key id once,
  and a set of no key refused. Its path was held to an absolute, clean path when the configuration
  was read. From 53 the start and each re-read also hold it to the trusted-file rule (F).
- A key file that cannot be read, or does not load, refuses the re-read whatever else changed,
  since the re-read cannot tell whether it changed. The keys in force stay. A file read half
  written is one that does not load.

### B. One change kind per re-read (amending section 3)

- **Key file changed:** its SHA-256 differs from that of the key file in force.
- The key file changed beside the signing key, or beside any other member of the configuration
  file (the platforms, or a member section 4 lets a platform re-read change): the re-read is
  refused, `one change per re-read`, and nothing of either is applied. Change one, re-read, then
  the other.
- The key file alone changed: the re-read is an identity key re-read (C to E). It runs on the
  filesystem kind, on PostgreSQL and beside a witness.
- The key file unchanged: section 3, as before.

### C. The swap

- The key set read is held to the key set in force by key id: an id the file has and the set in
  force does not is added, an id gone is removed, and an id in both whose key or algorithm differs
  is both removed and added.
- The new set replaces the old one in one step, one pointer swapped. A verification reads the key
  set once and verifies against that set whole: `engineToken`'s two verifications of one token,
  under the engine's audience and then the witness's, read the same set. A call is verified against
  the old set or the new one, never a mix.
- A call verified before the swap keeps the caller it proved, and completes. A token signed by a
  removed key is refused from the swap on; nothing a call under it did before is undone. Nothing is
  torn down, as a key set holds nothing of a scope.
- The caller scopes, the platforms and every other part of the configuration in force stay as
  they are.

### D. The operator journal

- The body is one of its own, `identity-keys-reread`, beside `platform-reread`. Its `added` and
  `removed` are key ids where the platform body's are `{platform, scope}` objects; a body of its
  own keeps one shape per body for a verifier, and leaves the platform body as it is. It has
  `kind`, `registryFrom` and `removalFrom`, as every operator body, and:
  - `outcome`: `"applied"` or `"refused"`;
  - `added` and `removed`: arrays of key ids, each a string of one byte or more, in byte order and
    each once in its array; an id may be in both, where its key was replaced;
  - `keyFile`: the SHA-256 of the key file read, 64 lowercase hexadecimal characters;
  - `reason`: present exactly where `outcome` is `"refused"`, and one of
    `the caller identity key file could not be read or does not load`,
    `the caller identity key file, or the way to it, could be written by a user other than root and
    the signer`, `one change per re-read`, `the operator journal entry could not be appended` and
    `the entry would pass 4096 bytes: add or remove fewer keys per re-read`.
- It holds no key: no modulus, exponent, coordinate or public key.
- The entry of an applied re-read is appended durably before the swap, by section 8's path on
  either kind. An append that fails refuses the re-read and changes nothing. A refused re-read's
  entry is appended best effort, with both arrays empty. A key file that could not be read has no
  digest: its refusal is on stderr and `/posture` alone, as a configuration file's that cannot be
  read.
- The entry is bounded at 4096 bytes, as every entry (ADR-0056). `added` and `removed` share about
  3600 bytes of it: about 79 key ids in all at 43 bytes each (an RFC 7638 thumbprint in base64url),
  and about 190 at 16 bytes. A re-read whose entry would be larger is refused with the fourth
  reason, and nothing changes. A start writes no such entry and has no such bound.
- `gateway verify` and verify-ts read the body: its members, each of its form, the order of each
  array, and its reason. It names no record range, so it adds no finding. Two corpus vectors carry
  it.

### E. The watcher, `/posture` and stderr (amending sections 9 and 10)

- The watcher reads the key file's SHA-256 beside the configuration file's, every
  `rereadWatchInterval` (5 seconds), and runs the re-read where either differs from the digest the
  last re-read read of that file. A digest whose re-read was refused is not tried again until its
  file changes again, and a file that cannot be read is no change. SIGHUP reads both files whatever
  their digests.
- `/posture`'s `configuration` line adds the SHA-256 of the key file in force and its count of
  keys. A caller that does not reach every source reads the line withheld, as before.
- stderr says `reread: applied: caller identity keys: <a> added, <r> removed; the key file in force
  has SHA-256 <digest> and holds <n> keys`, or `reread: refused: <reason>: <why>; nothing was
  changed`, where a file that does not load is said with the reason the start gives for it.

### F. As before

- No key is fetched over the network.
- `gateway mcp` reads the key file at its start alone (section 2, D11; its re-read of the
  configuration, amendment G to J, reads no key file): a running `gateway mcp` verifies against the
  keys its start read until it is restarted.
- From 53 the start and each re-read hold the key file to the trusted-file rule the seed's way is
  held to (`holdKeyFile`, by `trustedFile`): every directory on its way root's or the signer's and
  written by its owner alone or sticky, every link on it root's or the signer's, and the file it
  arrives at owned by root or the signer, with no group or other write. The start refuses a file
  that fails it, and a re-read is refused with the second reason of D, journaled where the file
  can be read for its digest, the keys in force unchanged. The start reads the path its way
  resolved to; each re-read walks the path named again. Below 53 the file is held to no owner and
  no mode, as before.
- `gateway mcp` holds the key file it reads at its start to the same rule from 53
  (`mcpHoldKeyFile`), as its own user: the file root's or the MCP front's own user's. It holds no
  seed, so nothing else is held there. A key file serve and `gateway mcp` both read, each as its
  own user, passes both only as root's.
- The rule is held by a walk of the path (`trustedFile` and an lstat of the file), and the read
  then opens the path the walk resolved to, and holds the file it opened to the same owner and
  mode by an `fstat(2)` of its descriptor (`readKeyFileHeld`), at start, in `gateway mcp` and at
  each re-read (as built after the v0.42.0 clean room). A file the walk found nothing at, put
  there before the open, is judged so too: a sticky directory on the way lets another user make
  one. What the descriptor's check refuses is refused as the walk's refusal is, with the same
  sentence. The way itself is held by the walk alone: every directory on it is root's or the
  signer's, or sticky, so only they could swap a directory between the two.
- The gate is engine version 53, `platformRereadVersion`; no version is added. Below 53 the key
  file is read once, at start, as before.

## Amendment (2026-12-04): `gateway mcp` re-reads the configuration (gateway #636)

Section 2 and D11 had a running `gateway mcp` read the configuration at its start alone, so it kept
listing a removed platform's tools and listed no added one until restarted. Gateway #636 has it
follow serve's re-read. This amends sections 2 and 9 and the Consequences, and changes neither the
gate nor serve.

### G. The triggers and the gate

- From engine version 53 (`platformRereadVersion`), `gateway mcp` runs one serialized re-read of
  the path given to `--config` at each SIGHUP and when the watcher sees a new SHA-256 of the file,
  every `rereadWatchInterval` (5 seconds), as serve does (section 9). A digest whose re-read was
  refused is not tried again until the file changes again. Below 53 nothing changes: the front
  installs no SIGHUP handler and no watcher, as before. No version is added.

### H. The classification and the checks

- The file is loaded as the front's start loads it (`loadEngineConfigBytes`) and held to the
  front's configuration in force by serve's own diff (`diffConfigurations`, section 4): a platform
  added or removed; an entry that stays and differs refuses the whole re-read, naming it; outside
  `platforms`, only an added or removed scope's `limits.scopes`, `identity.callerScopes` grants and
  `delegation` `scopeIds` may differ, under section 4's rules. The signing key and the platforms
  changed together refuse it, `one change per re-read`.
- A signing key changed alone is the signer's rotation (ADR-0050), which changes no tool. The front
  holds no seed and cannot read whether the signer made it (a rotation while serving may be
  refused), so it refuses the re-read and keeps the key members it started with: every later
  re-read while the file names another key is refused the same way, until the front is restarted.
  Restart the front after a rotation, before the next platform change.
- The re-read then makes the start's checks again on the whole file: `mcpReachCheck` (the front
  can open neither the seed, nor the store, nor any platform's credentials, the added ones' among
  them) and `buildMCPTable`, the function the start builds its table by: the served platforms,
  `scopedLiveReads`, the listing's bound, `currentBindingOwners`, `operationPinsMatch`, tool-name
  collisions, each passthrough header (ADR-0070), and every pinned snapshot read and verified
  (descriptor provenance). The table a re-read swaps in is the one a start on the same file builds.
  A failure refuses the re-read with `the added platforms did not pass the start's checks` and the
  start's own sentence.
- The key file is not read again by the front (amendment F): its key set is the one its start read.

### I. The swap and calls

- One swap, under the table's lock: the tools, their order, the passthrough header names, the
  listing, and the caller scopes, which the table carries (`mcpTable.callers`). Each message reads
  one table for its passthrough headers, its tool and what its caller reaches, so a scope
  identifier a re-read removes and a later one grants again to another caller never reaches that
  caller in the earlier table's tools. Over stdio the token is verified once, at start, and what
  its caller reaches is read for each message from the table in force, as the signer reads each
  forward's token.
- A call admitted before the swap keeps the tool it was admitted to; its forward is the signer's to
  answer, under section 6. A call after the swap to a removed platform's tool is answered `unknown
  tool`, as for a tool the table never held, and nothing is forwarded.
- A refused re-read changes nothing: the table, the caller scopes and the configuration in force
  are the ones before it.

### J. What it says

- The front journals nothing and holds no records. Its stderr says, at start and after each
  re-read, `the configuration in force has SHA-256 <digest>; its platforms member has SHA-256
  <digest> and names <n> platforms`, the words of serve's `/posture` line, so the front's
  configuration and serve's can be compared; for the same file the digests are equal. An applied
  re-read says `mcp: reread: applied: <n> platforms added (<names>), <m> removed (<names>); ...`
  and a refused one `mcp: reread: refused: <reason>: <why>; nothing was changed; ...`. The digest
  is not given to MCP clients, as `/posture`'s line is not given to a caller that does not reach
  every source.
- The front declares no `listChanged` in its `tools` capability, so it sends no
  `notifications/tools/list_changed`; a client lists again to see a change.

### K. Where the front and serve may part

- The front makes serve's diff and its own start's checks, not every check of serve's re-read,
  which reads state the front does not hold: the caller identity key file changed beside the
  configuration (D14), an added platform's user or scope held by a removal's teardown not yet
  done, a user the store's socket admits, an added asset source's read-only check, an added
  platform's descriptor capture in the PostgreSQL kind's rows (ADR-0071), and the operator
  journal's append before the swap. A re-read serve refuses for one of them can be
  applied by the front, and the front then lists tools serve does not serve. Nothing is admitted
  by it: a call of such a tool is forwarded and refused by serve, as for a source serve was never
  configured with.
- The drift is seen in the digests. After each re-read, compare the front's stderr line `the
  configuration in force has SHA-256 <digest>` with serve's `/posture` `configuration` line: where
  they differ, serve refused what the front applied (or the reverse), and the file is put back, or
  the refusal's cause is cleared and both read it again (SIGHUP to each).
- The front does not track the identity key file's digest to refuse as serve does: it reads the
  key file at its start alone (F) and cannot read whether serve has since applied a changed one,
  so holding the file to its start's digest would refuse every later platform change after a key
  file change serve applied alone, until the front is restarted.

## Context

Gateway #633 asks for platform entries to be added when a scope is connected and removed when it is
retired, with no restart and with no effect on the sessions, limits, journals or keys of other
scopes. A scope is one or more platform entries: each names its `scope` (ADR-0026) and its
`credentials.live.tokenStep` (ADR-0043, ADR-0045). The engine configuration is read once at
start. SIGHUP reads it again only for `signingKeyVersion` (`go/rotate_serving.go`), and that
rotation is refused on PostgreSQL and beside a witness.

The maintainer decided the issue's questions on 2026-11-29 (D1 to D13 of the build brief): extend
the re-read, and add a second trigger, a watcher of the file's digest, which needs no new network
surface and works with a mount that updates a file in place.

## Decision

### 1. The gate (D1)

- `platformRereadVersion = "53"` is a new engine configuration version. It follows
  `approvalRecordsVersion` (52) and adds no member.
- Below 53, SIGHUP runs `rotateOnHangup` as it did, byte for byte, and no watcher runs. That covers
  every stderr line and every answer.
- From 53, SIGHUP and the watcher each call the one re-read (section 9).

### 2. The file read again

- The re-read reads the path given to `serve --config` at start, and no other. It passes the
  start's reading of the file (`loadEngineConfig`: the bound, the parse, every member's own checks,
  each platform's user looked up and its binding loaded at its pin), then `engineStart` and the
  start's other checks named in section 5.
- A file that does not parse, a half-written one among them, refuses the re-read. Nothing is
  applied in part.
- `gateway mcp` is its own process and reads the configuration only at its start (D11; amended
  2026-12-04, G to J: from 53 it re-reads the file on the same triggers). A running
  `gateway mcp` sees no re-read. Its `tools/list` keeps a removed platform's tools until it is
  restarted, and a call to one reaches the signer, which answers it as for a source never
  configured (section 6). A platform added is not listed by a running `gateway mcp` until its
  restart.

### 3. One change kind per re-read (D10)

The re-read compares the file with the configuration in force:

- **Key changed:** `signingKeyVersion`, `signingPublicKey` or `signingKeyAlgorithm` differs.
- **Platforms changed:** the `platforms` member differs.

Then:

- Both changed: the re-read is refused, `one change per re-read`.
- The key alone: the re-read is the rotation of ADR-0050, which keeps its refusals on the
  PostgreSQL kind (`errRotationOnKind`) and beside a witness (`errRotationBesideWitness`), its
  `rotate:` lines and its stop on an append that may be written. A rotation applied moves the
  configuration in force's three key members to the file's; nothing else of the file is taken.
- Otherwise the re-read is a platform re-read (sections 4 to 8). It runs on the filesystem kind,
  on PostgreSQL and beside a witness.

### 4. The diff (D2, D3)

The configuration in force is the file as parsed at start, with each platform re-read applied to
it. The re-read is held to it platform by platform, by name.

- **Added:** a name the file has and the configuration in force does not.
- **Removed:** a name the configuration in force has and the file does not.
- **Unchanged:** a name in both whose entry has equal canonical bytes, the same binding pin, and
  the same resolved user id.
- **Changed:** anything else. The whole re-read is refused. stderr names the first changed entry
  in name order, and its first differing member in name order (or `user id` where the user's name
  resolved to another id). It repeats no value.

Outside `platforms`, a member may differ only as follows, and only for an added scope (one an
added platform names and no platform in force names) or a removed scope (one only removed
platforms name):

- `limits.scopes[<scope>]`: present, absent or different, for an added scope. A removed scope's
  entry is only taken away: a key of `limits.scopes` is a scope some platform of the file names, as
  the start reads it (`errLimitsUnknown`), so a file that adds, changes or keeps a removed scope's
  entry does not load, and the re-read is refused with the reason `the configuration file could not
  be read or does not load`. The removed scope's limiter scope stays until its teardown ends (§6),
  and no entry of the file stands beside it meanwhile. (As checked for v0.43.0, gateway #660: the
  start's rule holds it, and a test holds the rule, so the re-read adds no check and no reason.)
- `identity.callerScopes`: a subject's grant of that scope added or taken away. A subject added
  or removed, or an entry changed in any other way, is another difference. callerScopes stays
  strict: a re-read may add or take away an existing subject's grant of an added or removed scope,
  but it never adds or removes a subject; a new subject is identity material and belongs with the
  re-read of the caller identity key file (D14). For example, a collector caller already listed
  may be given the new scope's grant in the re-read that adds the scope's platform; a caller not
  yet listed may not. A removed scope's grant may only be taken away (as built after the v0.42.0
  clean room): a call admitted before the swap reaches the removed scope's sources until its
  teardown, held to the callers in force, so a grant of it added in the same re-read would let a
  subject never granted the scope reach it there. A re-read that adds one is refused as another
  difference (`identity.callerScopes`).
- `delegation.hosts[i].scopeIds`: that scope added or taken away. A host whose list differs in any
  other way, or is added or removed, is another difference. A removed scope's id may only be taken
  away from a host, as a grant of it in `callerScopes` (as built for v0.43.0, gateway #660): a call
  admitted before the swap reaches the removed scope's sources until its teardown, held to the
  hosts' `scopeIds` in force, so an id of it added in the same re-read would bind a host's
  delegations to a scope the host was never given there. A re-read that adds one to a host, the
  host held by its place in `hosts`, is refused as another difference (`delegation`). The rule
  holds wherever a re-read runs, from version 53; no version is added, as the re-read is 53's own.

Any other difference refuses the re-read, naming the member (for example `limits.default`,
`identity.callerScopes`, or `delegation`). Platform names, scope identifiers and the scope keys of
`limits` are compared as the start reads them. A platform of no scope is the scope key `unscoped`,
as in `limits` (ADR-0057).

### 5. An add (D4)

The whole new set is built off to the side, in this order:

1. The file read and resolved (section 2): each user's id and home, each binding.
2. `engineStart` over the file: `scopedLiveReads`, `currentBindingOwners`, `engineRefusals`
   (descriptor statements and the decision-record and approval-record directories among them),
   `deriveSources`, `callReferenceRefusal`, `holdToolVersions`, `holdAdapterSources` and the
   preflight of the paths.
3. `requireUserSwitching` and the sandbox measured as each new source's user
   (`measureSandboxAtStart`, engine version 23), for the added sources alone; and, as built, each
   added gcp-asset source's read-only check, as the start runs it (`gcpAssetStart`), its token
   dropped again where the re-read is refused after it.
4. In-memory setup for each added scope: its limiter scope; under `limits.shared` its row of
   `gateway.limit_rates` made and its first batch leased, where a lease that fails counts the scope
   alone, as at start, and is no refusal; and its refusal journal's scope, its key read or made
   (as built: on the filesystem kind, a `remove-scope` run cut off for that scope is completed
   first, as the start completes it for each scope it journals).
5. The operator journal's entry (section 8), appended durably.
6. The scope-id record of each added scope (the rows of `gateway.scope_identifiers`, on
   PostgreSQL), the store write that a start makes for a scope. Each added scope's view is opened
   and held to the key before the record, so nothing that can fail runs after it.
7. One swap under the service's lock: the sources, the store's scope views, the limiter's scopes,
   the refusal journals' scopes, the caller scopes and the delegation hosts' scope ids, and the
   configuration in force.

On a store reached through the socket form (ADR-0031, amended for #646), before step 2 the
socket and its directory are judged as a connect judges them, holding them apart from the added
platforms' users and `grant.user`s: an added user that owns either, or that is a member of the
group the socket gives write to, refuses the re-read with the reason `the store's socket is not
held apart from an added platform's users`, and nothing changes (as built after the v0.42.0
clean room: the start's platforms are judged at its first connect, and a re-read's would
otherwise be judged by no connect before their adapters run). At the swap, the policy every
later connect judges the socket by holds apart the platforms in force and those whose teardown
has not ended, in place of the start's; a removed platform's users drop out once its teardown
has ended.

The sources of unchanged platforms are the ones in force: they are not rebuilt. A failure at any
step before the swap leaves the running set exactly as it was; the candidate's limiter scopes,
shared scopes and refusal scopes are dropped and never served.

### 6. A removal (D5)

- From the swap, a call to a removed platform's tools is answered exactly as for a source never
  configured: the same status and the same bytes as a gateway started without the entry. That
  covers a caller that does not reach every source, which is answered as for a scope it does not
  reach (ADR-0037), and nothing in the answer says the source was served.
- A call admitted before the swap completes within its own deadline, under the set it was admitted
  under. That holds for `/act` as for `/acquire`: its reach step before the body, every step of its
  ladder and its read-back read the set its request was admitted under (as built after the v0.42.0
  clean room; `/act` read the set in force before).
- Once every request admitted before the swap has ended, the removed scopes are torn down: the
  limiter scope, the shared count's refill of it, the refusal journal's scope (its queue written,
  its tally written, then closed), and every cached token of the removed sources. A platform added
  again later starts with no token. Until then the limiter scope stays in the limiter, so a call
  admitted before the swap and charged after it is counted against it, as are the calls still
  holding it (as built after the v0.42.0 clean room; it was dropped at the swap before). A caller
  of that scope alone is charged to it at step 3a meanwhile, as before the removal: while the
  calls in flight fill its `inFlight`, such a caller is answered `429` where a gateway never
  configured with the scope would answer as for a source never configured.
- The teardown, and with it the hold on the removed scopes and their platforms' users (section
  5), ends only once each removed scope's refusal journal has retired, however long its writer
  takes; a gateway that stops ends it. (As built after the v0.42.0 clean room: the wait was bounded
  by the journal's drain, `refusalDrainWithin` and a second, and released the hold after it, so a
  scope could be added again while its old journal still wrote.) A writer that has not retired them
  `refusalDrainWithin` (5 seconds) after the calls admitted before the swap ended is said once on
  stderr, while the hold stays: `reread: teardown: the refusal journal <name> of a removed scope has
  not retired 5s after the calls admitted before the swap ended; the removed platforms (<names>) and
  their scopes stay held until it retires or the gateway stops`. It names the journal as the
  refusal journal's own lines do, and no path. (As built for v0.43.0, gateway #660: such a hold
  lasted until a restart and said nothing.)
- "Every request admitted before the swap" is every one, under whichever earlier set it was
  admitted: each set's flights are chained to the set it replaced, and a set's flights end only
  once its own requests and every earlier set's have ended, so a call admitted two or more swaps
  earlier is waited for too.
- A scope that another platform still names is not torn down.
- Until the teardown has ended, a removed platform's user and its `grant.user` are held as the
  start holds a platform's: a re-read that adds a platform whose user is one of them, or whose
  `grant.user` is a removed platform's user, is refused with the reason `an added platform's user
  is one a removed platform's calls may still run as`, and nothing changes. That holds for a
  platform removed by the same re-read as for one removed earlier whose teardown has not ended.
  Once it has, or at a restart, the user may be another platform's.
- Until the teardown has ended, the scopes it tears down are held too: a re-read that adds a
  platform of one of them is refused with the reason `an added scope's teardown has not ended`,
  and nothing changes, so a scope never has a second limiter scope, shared count or refusal
  journal beside the ones its teardown has not yet closed. Once it has, the scope may be added
  again.
- Sessions of a removed scope stay in the store. A further call into one is answered as for a
  source never configured. No record is removed, and the scope-id records stay. Removing a
  scope's records stays `gateway remove-scope` with the gateway stopped (ADR-0034).

### 7. A refused re-read (D6)

A refused re-read changes nothing in force, in memory or in the store's records. What a candidate's
setup may leave behind is only what a start naming the added scope makes before it serves: the
scope's row of `gateway.limit_rates`, with its first batch leased, and its refusal journal's key
with no entry. Neither is a record, and a later add of the scope reads both. On the filesystem kind
a refused re-read may also have completed a `remove-scope` run cut off for an added scope (section
5, step 4): the start completes the same run for each scope it journals, and the completion is the
one `gateway remove-scope` would have made, so what it leaves is what a start naming the scope
leaves, whether or not the re-read is applied. A scope-id record can be left with no swap only by
a crash between the record and the swap: the record names a scope identifier, as any start's
does, and holds no session.

A re-read refused at the scope-id record (section 5, step 6) has already appended its `applied`
entry durably (step 5). It is followed by a `refused` entry with the same `config` digest, the
same `added` and `removed`, and the reason `the added scope identifiers could not be recorded`,
appended best effort as every refused re-read's entry is (section 8).

### 8. The operator journal (D8)

- The body `platform-reread` (ADR-0056 §4) has `kind`, `registryFrom` and `removalFrom`, as every
  operator body, and:
  - `outcome`: `"applied"` or `"refused"`;
  - `added` and `removed`: arrays of `{"platform": <name>, "scope": <scope key>}`, in platform-name
    byte order, each name once; from engine version 59 a platform is named once per scope
    (ADR-0077 §6), so the order is that of the pair, platform name and then scope key, each pair
    once (gateway #722), which an entry of one item per platform also holds;
  - `config`: the SHA-256 of the file read, 64 lowercase hexadecimal characters;
  - `reason`: one of a fixed set of sentences, present exactly where `outcome` is `"refused"`.
- The entry of an applied re-read is appended and made durable before the swap, through the
  configured signer. An append that fails refuses the re-read, changes nothing, and is said on
  stderr. A refused re-read's entry is appended best effort. A re-read that adds and removes
  nothing is recorded as applied with both arrays empty.
- An `applied` entry is followed by a `refused` entry for the same `config` digest only where the
  scope-id record failed after the entry was appended (section 7). The pair reads as one re-read
  refused: what is in force is what the entries before the pair put in force, and the `applied`
  entry put nothing in force. An operator reading the journal takes the later entry of the same
  digest as the re-read's outcome, and the next entry of another digest as the next re-read.
  `gateway verify` and verify-ts read each entry as an entry on its own, its members and its form,
  and judge no pairing, so the pair adds no finding. Where the `refused` entry's best-effort
  append failed too, stderr says so, and the `applied` entry stands alone with nothing swapped;
  `/posture` then names the configuration in force and the re-read as refused.
- **The filesystem kind:** the existing append (`beginOperatorJournal`, `appendEntry`).
- **PostgreSQL:** the seal-open path. The run-time login inserts the entry in a write transaction
  of its own, fenced on the start lease, through `pgOperatorJournalCall.insert`, reading the
  registry, the removal records and the journal's end in that transaction. A transaction that
  loses the journal's next ordinal to another instance is tried again, at most twice more.
- An entry is bounded at 4096 bytes (ADR-0056). A re-read whose entry would be larger is refused
  with the reason `the entry would pass 4096 bytes: add or remove fewer platforms per re-read`, and
  nothing changes. That is about 8 added platforms at a 256-byte name and a 128-byte scope key, and
  about 50 at about 20 bytes each. A start writes no such entry and has no such bound.
- From version 53 a platform name is at most 256 bytes when the file is read, at start as at a
  re-read, so no configuration in force holds a name a re-read entry cannot (gateway verify and
  verify-ts admit 1 to 256 bytes).
- `engineVersion` 53 is past `operatorJournalVersion` (45), so every platform re-read writes an
  entry.
- `gateway verify` and verify-ts read the body: its members, each of its form, and its order. It
  names no record range, so it adds no finding. A corpus vector carries it.

### 9. The watcher and serialization (D13)

- From 53, the gateway reads the configuration file's SHA-256 every 5 seconds. When it differs
  from the digest last seen, the re-read runs, under sections 3 to 8 exactly.
- A digest whose re-read was refused is not tried again until the file's digest changes again.
  A digest that cannot be read (the file is gone a moment, or cannot be opened) is no change.
- SIGHUP and the watcher run one re-read at a time: a second trigger waits for the first to end.
  A SIGHUP re-reads whatever the digest.
- The interval is a variable a test sets.

### 10. `/posture`, `/healthz` and stderr (D9)

- From 53, `/posture` adds the line `configuration`. Its state is `not-applicable`, as it judges
  no protection. Its reason gives the SHA-256 of the configuration in force, a digest of the
  platform set (the SHA-256 of the canonical `platforms` member in force), the count of platforms,
  and the last re-read's outcome, time and reason, or that none ran. A caller that does not reach
  every source (ADR-0037, ADR-0041) reads a line that says it is not given to such a caller, since
  the count and the digests are of other scopes too.
- `/healthz` is unchanged, byte for byte.
- stderr names each re-read's outcome: `reread: applied: added <n>, removed <m> platforms` or
  `reread: refused: <why>; nothing was changed`.

### 11. Several PostgreSQL instances (D7)

- Each instance re-reads its own file. Nothing coordinates them, and `admitBeside` does not
  compare the platform sets, as before. *(Amended by ADR-0100: under `limits.shared`, a start,
  and a re-read that adds a scope, is compared on the limit values of each scope it shares with a
  live instance, and the add writes the instance's row of the start lease before its entry.)*
- While the instances disagree, a scope is served only by the instances that name it.
- Under `limits.shared`, N stays the live lease count. An instance that does not serve a scope
  still counts toward N, so the in-flight and per-caller caps of that scope, ceil(limit/N) on each
  instance serving it, admit less in all than the limit, by the share of the instances that do not
  serve it. The rate is unaffected: it is leased from the scope's row by the instances that serve
  it. This under-admission is accepted.
- Roll every change to every instance (signal each, or let each one's watcher see its file).

## Consequences

- A scope can be connected and retired without a restart, and the other scopes' sessions, limits,
  journals and keys are not touched.
- A change to an entry that stays is still a restart: the re-read refuses it by name.
- The operator journal holds one entry for each re-read.
- `gateway mcp` must be restarted to list added tools, or to stop listing removed ones (section 2).
  As amended on 2026-12-04 (G to J), it re-reads the file itself from 53, and is restarted after a
  signing key rotation alone.

## What is not established

- The watcher reads a digest. It does not see a change that leaves the digest equal, and a file
  rewritten in place between two reads is re-read as it then is.
- A refused re-read's journal entry is best effort; a refusal whose entry could not be appended is
  on stderr alone.
- The key file is held at a re-read to what the start holds it to (the amendment, A and F): the
  trusted-file rule says who could have written it, not that what they wrote is right. An operator
  job that writes it should write the whole file and rename it into place; a file read half written
  is refused, and read again once it changes.

## Tests

`go/mcp_reread_test.go` holds the amendment of 2026-12-04: a running front given a re-read that adds
a platform lists its tools to a caller granted its scope in the same re-read and serves a call, and
says serve's digest; a call admitted before a removal completes, and one after it is `unknown
tool`; a changed entry, a member outside platforms, the key with the platforms, the key alone, a
file cut short and an added platform whose credentials the front can open each refuse with nothing
changed; a table swapped in equal to a start's on the same file, its passthrough header read and
refused where absent, and a missing snapshot refused with the start's sentence; no re-read below
53; and SIGHUP and the watcher each applying one. `go/mcp_reread_reach_test.go` holds I's reach: a
table read before a re-read that removes a scope identifier and one that grants it again to
another caller is read under its own caller scopes, and a stdio token naming a scope identifier a
re-read removed and took from its subject is listed no tool of the server's scope.

`go/platform_reread_test.go` and `go/platform_reread_pg_test.go` hold: an add served, said on
`/posture` and journaled; a removal answering as a source never configured, a call in flight
completing, the token cache dropped and the records kept; a changed entry refused with nothing
changed and the refusal journaled; the members of section 4 allowed and another member refused;
a rotation and a platform change in one re-read refused; version 52's SIGHUP as before and no
watcher; an add under `limits.shared` and two instances disagreeing; an append that fails
refusing with nothing changed; and the watcher applying a change, not retrying a refused digest
until it changes, and refusing a partial write. They hold too a removed scope's `scopeIds` place
added refused, and its `limits.scopes` entry added, changed or kept refused at load, each with
nothing changed; and a refusal journal whose writer does not retire it said once on stderr, the
hold kept (gateway #660).

`go/platform_reread_socket_linux_test.go` holds section 5's socket hold on Linux: an added
platform's user that is a member of the socket's group refused, and its user held apart once
added; a connect during a removal's teardown refused for the removed platform's user, at the swap
before the teardown is pending (the swap's own policy, `holdSocketApart(cfg.platforms,
d.removed)`) and while a call admitted before the swap still runs, and admitted once the teardown
has ended; and the re-read's installation (`installReread`) on a store of the PostgreSQL kind reached
through the socket form (the re-read itself then runs on the filesystem kind), whose re-read judges by the pool's connection string and whose swap
gives the policy the pool's connects judge by (gateway #660).

`scripts/checks/image-platform-reread.sh` holds an add and a refused add in the engine image.

`go/identity_reread_test.go` and `go/identity_reread_pg_test.go` hold the amendment: a token of a
key new in the file refused before the re-read and admitted after; a removed key's tokens refused
after; a replaced key both removed and added; a half-written file, an empty key set and a key the
start refuses each refused with the keys in force unchanged; a key file changed beside the
platforms, the signing key or another member refused; an append that fails and an entry past the
bound refused with nothing changed; the watcher applying a key file change and not retrying a
refused digest; a call in flight across a removal completing, verifications across swaps (run
under `-race`) and `engineToken`'s two verifications held to one set; version 52 reading the file
at start alone; the body as gateway verify reads it; and on PostgreSQL the entry inserted, and an
insert that loses its ordinal thrice refusing with the keys unchanged.
`go/identity_keys_trusted_test.go` holds F's trusted-file rule: a key file its group or every user
may write, another user's, and one under a directory its group may write refused at start at 53
and started at 52; and a group-writable, a world-writable and another user's key file refused at a
re-read, journaled, with the keys in force unchanged, the same bytes applying once held.
