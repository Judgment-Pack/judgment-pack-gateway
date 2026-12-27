# The store contract, its kinds, and the audit export

Status: implemented (#315). This note describes how the gateway keeps its durable state; it is not
normative and changes nothing in `SPEC.md`. Every receipt, seal, registry line, witness statement
and verification is the same bytes it was before the contract: the frozen corpus and `gateway
conform` pass unchanged, and every corpus store exports, restores and verifies byte for byte.

## Why

The gateway keeps five durable stores, and each grew its own atomicity, locks and recovery: the
receipts and artifacts with the seal registry (`go/store.go`), the connection custody's state and
the operation journal of a file change (`adapters/connections/store.go`, `storage.go`), the
descriptor snapshots `connect` pins (`go/connect.go`), the witness's log, marks and registrations
(`go/witness_log.go`), and the recurring bindings' operation records, the observation journal
(`adapters/connections/source_observations.go`). Each was filesystem code all the way down, so
nothing but the filesystem could keep them, and a backup or an external verifier had no single
consistent cut of them. The other repositories of the line are moving their state behind a store
contract with storage kinds; this is the gateway's.

## The contract

`go/store_contract.go` states seven primitives. None names a path: where a kind keeps its bytes,
and how it judges what it finds there, is the kind's.

| Primitive | Operations | What the gateway keeps in it today |
|---|---|---|
| Immutable content-addressed blobs (`blobSpace`) | `putBlob`, `getBlob`, `listBlobs` | the retained artifacts; the descriptor snapshots |
| Exclusive indexed creation (`indexedSpace`) | `makeSeries`, `createIndexed`, `listSeries`, `listEntries`, `getEntry` | the receipts, a session a series and a receipt an entry at its `callIndex` |
| Durable append-only logs (`appendLog`) | `appendRecord`, `readLog` from a cursor, `createLog` | the seal registry; the witness's log, marks and registrations |
| Versioned documents (`documentSpace`) | `getDocument`, `putDocument` and `deleteDocument` by compare-and-set against a revision, `listDocuments` | the connection custody's documents (below) |
| Secret values (`secretSpace`) | `putSecret` once, `getSecret` | the signing seed |
| Leases with fencing tokens (`leaseSpace`) | `acquireLease`, `renewLease`, `releaseLease`, `checkFence` | nothing yet (below) |
| An atomic snapshot of a consistent cut (`storeKind.snapshot`) | one read-only `storeCut` of the blobs, the entries, the documents and the log | the audit export |

What each asks of a kind:

- **A blob** is named by `sha256:` and the hex of its bytes. Putting bytes the space holds already
  succeeds. A kind returns a blob's bytes as it holds them and does not re-digest them: a reader
  that relies on them re-digests, as verification does an artifact (SPEC.md §1.4, order 8).
- **An entry** is made once at its index: a second create at the index is refused (`faultTaken`)
  and the entry is never replaced. `makeSeries` says whether this call made the series; one that
  another call made, at any moment before, is never this call's (`sessionState.created` rests on
  it).
- **A log** is bytes, appended whole and made durable, read in order from a cursor; the next cursor
  is the last one plus what was read. A record's framing is its writer's: SPEC.md §3 frames a seal
  as a line, and the registry writer ends an unterminated last line before it appends, as it
  always has. An append that fails says how many of its bytes may be in the log (`written`) and
  whether they were written whole and making them durable failed (`committing`); the registry
  writer takes a seal written in part, or whole and not synced, as one that may be there
  (`sealMayBeWritten`), exactly as before.
- **A document** is replaced only at the revision its writer read: `noRevision` for one that is not
  there; any other revision is a conflict (`faultConflict`). A deleted document is absent, and one
  made again takes a revision of its own. A document named `lease-...` is a lease's (below): the
  kind's document space reads and lists it as any other, and refuses a put or a delete of it
  (`faultRefused`). The prefix is compared without regard to case, since on a filesystem that
  folds case (the macOS and Windows defaults) `LEASE-job` is the lease's own document.
- **A secret** is made once and never replaced; it never leaves through a cut.
- **A lease** grants a name to a holder until it expires. Its fencing token grows with every grant
  of the name, so a holder whose lease expired and was granted to another carries a token
  `checkFence` refuses (`faultStaleFence`), and its renewal and release are refused alike. Any
  kind with documents gives leases through them (`go/store_leases.go`): a grant is a
  compare-and-set of the lease's document, so two granters cannot both take a name. A token never
  starts again: the next grant counts from the token the lease's document holds, and that document
  is the leases' own -- a kind's `documents()` is wrapped in `leaseDocumentsReserved`, which
  refuses a put or a delete of a `lease-` document, and only the lease space writes through the
  unwrapped one. Were the document deleted, the next grant would count from nothing and give a
  token the name gave before, which a holder from before the delete would still carry. The token
  is not derived from the document's revision instead: a revision is a kind's opaque string (the
  custody's is a digest of the bytes, which comes back when the bytes do), and a document that is
  not there has no revision to count from. What the reservation cannot stop is an older copy of the
  store's documents directory put back by hand, outside the gateway, which would rewind a lease's
  record; a restore of an export cannot, since an export carries no documents.
- **A fault** is typed (`storeFault`): absent, taken, conflict, lease held, stale fence, durability,
  unreadable, refused. A write that was not made durable is a `faultDurability` error the caller
  sees, never a success and never a verdict. The error's text is its cause's own, so every message
  the gateway gave before the contract reads as it did.

## The consistent cut

A writer makes its writes durable in one order: a blob before an entry that names it, an entry
before a document or a log record that counts it. The gateway's writes are in that order: an
artifact is retained before the receipt that names it is stamped, and a session's receipts are
stamped before its seal is appended. A cut holds, for everything in it, everything its writer
wrote before. The in-memory kind's cut copies every space under one lock: it is a state the kind
was in. The filesystem kind cannot take such a lock without stopping the writer, so its cut reads
the spaces in the reverse of the writer's order -- the log first, then the documents, then the
series and their entries, the blobs last -- and relies on an entry and a blob never being rewritten
once made and a log never being cut by a writer: a seal in the cut counts only receipts stamped
before it was appended, and those are listed when the receipts are read after it; a receipt listed
names an artifact retained before it, which is listed when the artifacts are read after it. Names
are listed at the cut; an entry's and a blob's bytes are read when asked.

So the export of a live store holds no seal whose receipts it lacks and no receipt whose artifact it
lacks: a session minted after the registry was read is in the export unregistered, as it was in the
store at that read, and one minted after its receipts were listed is not in the export at all
(`TestTheExportOfALiveStoreIsAConsistentCut`).

## The filesystem kind

`go/store_fs.go` is the code that kept the files before the contract, moved and not changed. Path,
link and owner checks stay inside it, and in the holders that open what a space is given.

| Space | Kept as |
|---|---|
| artifacts (`fsBlobs`) | `<store>/artifacts/<hex>`, a synced staging file renamed into place |
| receipts (`fsIndexed`) | `<store>/receipts/<session>/<callIndex>.json`, a synced staging file linked into place, which never replaces a name; the session directory made by an exclusive `mkdir`, never outside the receipts root |
| registry (`fsLog`) | the registry file, read through verification's own classifier (SPEC.md §4.1), its spelling judged before a directory is made for it, made empty only where nothing is, appended to at its end and synced |
| witness log, marks, registrations (`fsHeldLog`) | each file held open, locked and judged by the witness, written and synced through the witness's I/O seam, so the order its recovery vectors hold is the order kept |
| descriptor snapshots (`fsHeldPins`) | `<config>.descriptors/<hex>.json` in the held directory, staged, given the snapshot's mode and the configuration's owner, synced and linked; a name taken is reused only when it is that snapshot |
| documents (`fsDocuments`) | under a directory named for them: a document a directory of its revisions, each made once by a link, so two writers that expect one revision cannot both make the next; a revision a newer one stands over is emptied and never removed, so no revision is made twice. No configuration names one today. |
| secrets (`fsSecrets`) | the seed at the path its configuration names, opened once and judged by what was opened before a byte is read (`openSeed`), made by an exclusive create (`writeNewSeed`) |

What stays filesystem-specific, and is no part of the contract: the receipts' and artifacts'
directory sync is as far as the platform can (`syncDir`: Windows cannot sync a directory, and a
failure there is not reported, as it never was); the witness's start-up checks, its repair's cut
of a torn tail and its set-aside file; the held directories and the owners of the descriptor
snapshots; the seed's owner and mode.

## The connection custody's side

The adapters module never imports the core (ADR-0001), so the primitives the custody uses are
stated again in `adapters/internal/storecontract`: versioned documents with the same faults, held to the
document cases (below). Its filesystem kind (`Files`) keeps each document as the custody always
has -- a private file in the principal's held directory, read through one descriptor that
follows no link and blocks on nothing, replaced by renaming a synced staging file over it -- with a
document's policy where it was kept otherwise: the operation journal of a file change
(`storage-intent.json`) is bounded by its line, taken as absent only when its entry is not there,
and synced with its directory; every other document is bounded by 64 KiB and its directory is not
synced, as before. A revision is the digest of a document's bytes, so a document written again
with bytes it held before is at that earlier revision again, unlike a core kind's, where one made
again takes a revision of its own; nothing compares a custody revision today, since every custody
write replaces under the lock. A compare-and-set compares and then renames, so it is atomic among
writers that hold the custody lock, as every custody writer does; the custody's own writes replace
a document under that lock (`AnyRevision`), as they did. The custody's reads and writes, its
grants' listing and removal, the operation journal, and the consent record's removal at a
disconnect go through it.

The observation journal leaves the custody through `gateway-connections --state-dir <dir>
--principal <name> --export-observations`: the journal as the custody holds it, read under the
custody lock once it reads as a journal, or the empty journal where none is kept yet. It holds the
recurring bindings' operation records -- operation, binding, connection and epoch identifiers, the
account and the resource -- and no credential. A custody that is not there is refused and nothing
is made for it. The signer never reads the custody (ADR-0020): the export takes the journal as a
file the custody's owner gives it.

`--timeout <seconds>`, 1 to 3600, bounds each of the export's store operations on the PostgreSQL
kind, the cut's transaction and each page of receipts read after it, in place of
`storage.operationSeconds`, which bounds them without it; the requests of a gateway serving the
same database keep `storage.operationSeconds` (docs/postgresql-store.md, "An export's own bound").
The filesystem kind reads files and runs no store operation the flag would bound: it refuses the
flag, exit 2, before it reads or writes anything, as `gateway store rotate` refuses a flag of the
other kind.

## The audit export

`gateway export --config <engine.json> --out <dir> [--observations <file>]... [--timeout <seconds>]`
(`go/export.go`) writes one cut of an engine's durable state in the store layout SPEC.md §1.3 states, beside the
inputs `gateway verify` takes:

```
manifest.json                       the authority, the key by its id, every file by digest and size
registry                            the registry at the cut, when there was one
store/receipts/<session>/<n>.json   every session at the cut, an empty one too, and its receipts
store/artifacts/<hex>               every artifact at the cut, as held
store/artifact-removals.jsonl       the store's removal records (SPEC.md §1.3a), read after the artifacts, when the file was there
decision-records/...                every regular file verification would read (links never followed), when the directory was there
descriptors/<hex>.json              each snapshot a platform pins, for itself or for one of its operations, digested to its pin
observations/<i>.json               each journal given
```

The manifest's `descriptors` name each pinned snapshot by its pin and its platform and, for an
operation's (`operationDescriptors`), the operation; `sessions` name every session, an empty one
too, since a directory is no file.

The decision records are the runtime's files, in no space of a kind; they are read after the cut,
so a record written before an action receipt the cut holds is in the export. The removal records are
read after the artifacts too: `gateway remove-artifact` appends a record before it removes the
bytes, so an export that holds no bytes for a receipt holds the record that names it, when one was
made. The file is read following no link: one that is there and is not a regular file, a link
whatever it leads to included, refuses the export before anything is written, and so does one
that cannot be read. The export copies
what is there, damage included: a receipt that is misfiled, an artifact that does not digest, a
session with no receipt are exported as they are, so verification of the export says what it says
of the store. A receipt or an artifact that is a link refuses the export: no file of the store is
read through a link, wherever it leads, as no decision record is; a link that leads nowhere is the
absence verification finds there, and the export holds none for it. A name an export could not
write as one clean, slash-separated path -- a backslash
in a name on Linux -- refuses the export, as a store that cannot be read does; nothing is skipped
silently. `--out` must not be there yet, nor be inside the store or the decision records, where it
would add a session or a record. The manifest is written last: an export without one is an export
that stopped.

The seed is in no file of the export, and neither is the public key: the manifest names the key by
its id, and a verifier pins the key out of band (SECURITY.md), as it does for a live store. After a
key rotation (SPEC.md §3b) `keyId` is the key the gateway signs with now, which is not the key a
verifier pins: the manifest then names, as `firstKeyId`, the key the registry's first rotation rotated
from, the one to pin, and a verifier follows the rotations from it. A registry with no rotation gives
no `firstKeyId`, and the manifest is the one it was before the member existed. The
manifest is not signed; receipts and seals carry their own signatures, and the manifest is the
transport's check.

`gateway export --config <engine.json> --out <dir> --scope <identifier> [--sealed-only] [--timeout <seconds>]`
(`go/export_scope.go`) writes the cut by one scope identifier in the same layout (SPEC.md §4, "A verdict by scope", and
§5a, "An export by scope"; ADR-0042, decisions 6 to 9). Before it writes a file, it attributes
every session of the cut, and every sealed session the cut does not hold, by the rule of SPEC.md
§4. It reads the receipts' bytes through the ladder's first six orders, the registry by the walk
the gateway reads its own by, and the removal records as they are then. It refuses a walk that
finds anything. It refuses a session it cannot attribute, and a session of the scope holding a
receipt file that fails those orders or a signed receipt of another scope or none, in one line on
standard error: the count of each reason first, then at most ten session ids under each (SPEC.md
§5a gives the reasons and the form). The line names the session where an earlier release's
sentence named a receipt file of it; `gateway verify --scope` of a whole export names the file.
`--out` is then left as it was. On the
PostgreSQL kind its cut is of the scope's rows and the rows of no scope alone (`exportCutOf`;
ADR-0093): it reads the series, entries and blobs of those two row scopes, the material of no
scope whole, and of each other recorded scope one statement, the names alone of the series the
registry seals that those rows do not hold. A sealed session whose series another scope's rows
hold is attributed to another scope by them, and none of its receipts is read; the export refuses
it by name where its seal names the scope by a digest of version 2. A blob of another scope's rows
is neither read nor compared. A session that
holds nothing -- listed in the cut with no receipt file, and named by no registry line and no
removal record of the same cut -- is of no scope's export: it passes it over, writes nothing of
it, and says so in the summary it prints (ADR-0042, decision 10): it names the session in
`passedOver` where the store shows it of the scope (a kind that keeps each series in one scope's
rows, as the PostgreSQL kind does), and counts every other it reads in `passedOverUnnamed`, so no
other scope's session id is printed; on the PostgreSQL kind that is a session of the rows of no
scope, since another scope's rows are not read. The filesystem kind's empty session directory
shows no scope: each such session is counted, none named. A
call refused after its admission leaves one on the PostgreSQL kind with several instances, and
`gateway verify --scope` of the store passes it over by the same rule and counts it in
`cut.passedOverUnnamed`. What it writes:

- `registry`: the rotation statements, and the lines naming a session of the scope, in order and
  byte for byte;
- `store/receipts/`: the scope's sessions, as held, damage included;
- `store/artifacts/`: the artifacts those receipts name;
- `store/artifact-removals.jsonl`: the records naming those sessions, and the scope's
  scope-removal records;
- the manifest: the member `scope`, and in `sessions` the scope's sessions alone.

With `--sealed-only` (ADR-0098) it does not refuse an open session of the scope that could be
sealed as it stands: every receipt file of it passes the six orders and carries the scope, its call
indexes run from 0 without a hole, its chain holds, no seal line, loaded or not, and no removal
record names it, and any hand-over record or take-up line naming it loads and holds against its
receipts. It leaves such a session out whole, receipts, artifacts, registry lines and removal
records, and the manifest names it in `leftOpen`: its id, its count, the signature of its last
receipt and the `servedAt` of its first and last. An open session whose receipt files all pass and
carry the scope, but that fails another of these, is refused, `open-not-whole`, until `/seal`,
`gateway seal-open` or `sealOpenAtStart` seals it; it is then carried, or refused, as a sealed
session is. A session with a receipt file that fails, or of another scope, is refused as without
the option. A whole open session the store shows of no scope is left out too and counted in
`leftOpenOfNoScope`, never named. A sealed session is carried, or refused, as without the option.
Neither member is signed, and no verifier reads them: the export verifies by its scope as any
export does, and it is `ok` because it does not hold the sessions left out. Without the option the
export is byte for byte what an earlier release writes.

`gateway export --config <engine.json> --scope <identifier> [--sealed-only] --dry-run` writes
nothing and takes no `--out`. It reads and attributes the cut with the export's own code, so it
refuses a session, under the same reason, exactly where the export would refuse it on attribution,
and prints one JSON object: the sessions the export would write, counted, the list `leftOpen` it
would carry, and under `refused` every session id of each reason, with no bound. It does not read
the descriptor snapshots the configuration pins, nor judge where the export directory would be
made, nor judge the operator journal or sign its projection, and it reads no file's bytes a
second time as the export does when it writes them, so an export may still be refused where its
dry run was not.

It takes no `--observations` (a journal is of the custody, of no scope), writes no decision
records (an action receipt carries no scope), and no descriptor snapshots (a platform's pins are
of the configuration). It carries nothing of another scope beyond the key's rotations. A reader
verifies it, whole or by its scope, against its own registry, with `gateway verify
--scope-export`, which reads it as the export it is: it holds no operator journal, so a statement
of a removal key does not ask for one, and the verdict says the journal was not checked (SPEC.md
§4, "An export by scope read as one").

Where the store's operator journal holds an entry, the export carries
`store/journals/operator.projection.jsonl` in its place (SPEC.md §3f; ADR-0096): one line for each
entry whose body names the scope (`retain --scope`, `remove-scope`, `removed-scope-seal`,
`abandon-action-key`, `release-scope`), its offsets and ranges restated in the export's own registry and removal
file; one salted digest for each run of other entries, whatever its length; and a statement signed
by the key in force, binding the export's registry and removal file. The salt is drawn afresh for
each export. On the filesystem kind the journal is read before the cut, on the PostgreSQL kind in
the cut's own snapshot, and the whole journal is judged as `gateway verify` judges it, against the
store's registry and removal file, before anything is written: a journal with a finding, a signer
that is not the key in force, a signer that cannot sign and a random source that fails each refuse
the export, naming the cause. The export then judges its own projection against the files it wrote.
With `--sealed-only` the projection is written the same way, over the lines the export keeps. Read
with `--scope-export`, the projection meets `--require-journal operator`, and its findings are
`journal-projection-forged`, `-scope`, `-stale` and `-mismatch`; one that holds is observed as
`journal-projected`. A store holding the file, as a restore of an export by scope does, is refused
by every export, by the file's name. Without the option, a cut holding such a statement is
`journal-missing`: the manifest naming the scope is not signed, so no verifier takes it for the
choice. Its completeness is the exporter's attribution (SPEC.md §5a).

`gateway export --check <dir>` holds an export, or a restore of one, to its manifest: every file it
names there, of its size and digesting to its digest; nothing there it does not name; every
session it names a directory, and no other; the decision-record directory there exactly when it
says one was. It prints `{"findings":[{"path","status"}],"ok"}`, a status one of `missing`,
`unlisted`, `size-mismatch`, `digest-mismatch` and `not-a-file`, and exits 0 when it reaches a
verdict, as `verify` does. `gateway export --check --scope-export <dir>` holds it to being an
export by scope as well: a manifest that names no scope is the finding `not-a-scope-export` at
`manifest.json`, and one that names a scope gives the answer the member `scopeExport`,
`{"scope"}`, and says on standard error that it checked the files alone, the verdict being
`gateway verify --scope-export`'s. The option without `--check`, or given twice, is a usage
error. Of an export made with `--sealed-only`, `--check` holds `leftOpen` and `leftOpenOfNoScope` to
their form (SPEC.md §5a), finds `left-open-held` at `store/receipts/<id>` for a session the list
names that the export holds, and `left-open-named` at `registry` or at
`store/artifact-removals.jsonl` where a line of that file names one, once for each file; with
`--scope-export` its `scopeExport` carries `leftOpen`, the number of items, and
`leftOpenOfNoScope`. Nothing in the export shows an entry deleted from the list or a count, head
or time changed: the list is unsigned. A `--check` of an earlier release refuses a manifest
holding either member, as one naming a member it does not know, and gives no answer. A manifest it cannot read -- missing, empty, past its bound, not in the
canonical form it is written in, of another `exportVersion`, naming a path no export writes, a file
twice, a file in a session it does not name -- is no verdict. A restore is a copy of the export's
files back into place; `--check` and `gateway verify` read the restore as they read the export
(`TestEveryCorpusStoreExportsAndARestoreVerifiesByteForByte` runs every corpus store through an
export and a restore).

An export carries no refusal journal's key (ADR-0059 §8). A gateway started on a restore of a full
export says `refusal journal: journal <name> holds entries and no key; its records are not written
(write-failed)` for each scope whose journal holds entries, and journals none of that scope's
refusals; the journal still verifies. Before the start, put the key back from the store the export
was made from: `journals/<name>.key`, `0600`, on the filesystem kind, or the journal's
`gateway.secrets` row on the PostgreSQL kind (`gateway journal name --scope <key>` prints the
name). Where that key is gone, no one can open those entries again: `gateway journal open`, with
or without `--reveal-salt`, can no longer match one to a request body or print its salt. They stay
verifiable as signed records, each entry's signature and chain still checked. Keep the export,
which holds and verifies them. For a scope identifier, the way out on both kinds is
`gateway remove-scope --scope <id>` (`gateway store remove-scope` on the PostgreSQL kind): it writes
an operator entry naming the removed journal, then removes the journal, its key where one is there,
and its forwarding cursor, and the next start draws a new key. Where the scope still holds records,
that command removes them too, so take it only for a scope whose records may go; otherwise the
scope's refusals stay unjournaled. For the sources of no scope (`unscoped`), which remove-scope
refuses, the way out on both kinds is `gateway journal reset --config <file> --unscoped --by <label>`
(`gateway store journal-reset --unscoped` on the PostgreSQL kind), with the gateway stopped: it
writes a `refusal-journal-reset` operator entry naming the journal's bytes, then removes that
journal, its key and its forwarding cursor, and nothing else; the next start draws a new key and
journals their refusals again (gateway #611).

## What a kind must pass

`go/store_conformance_test.go` runs every case on every kind in `storeKindsUnderTest`: the
filesystem kind, the in-memory kind (`go/store_memory_test.go`), and the PostgreSQL kind as no
scope sees it and as one scope identifier does (`go/store_pg_harness_test.go`; the kind is
[docs/postgresql-store.md](../postgresql-store.md) and
[ADR-0031](../adr/0031-a-second-storage-kind-on-postgresql.md), and its cases skip without a
server). A kind is added by adding it there and passing:

- a blob is named by its digest, kept once, and a name it never held is absent;
- an entry is created once, a second create at its index is refused and leaves it as it was, a
  series made already is never this call's, and a create into a series never made is absent and
  makes none;
- a document is replaced only at the revision read, a create of one that is there and a write or a
  delete at a stale revision are conflicts, and concurrent compare-and-set loops lose no write;
- a log is absent until made, an append to it before is absent with nothing written, appends read
  back in order from any cursor, and a cursor past the end is refused;
- a secret is made once;
- a lease is held until it expires, its expired holder's token is refused for the check, the
  renewal and the release once the name is granted again -- and so are they for a lease that
  expired and was not granted again -- every grant's token exceeds the last, a released lease's
  token is refused, and another holder presenting the current token renews and releases nothing
  (the fence is the token's alone);
- a lease's document cannot be deleted or rewritten through the kind's documents, whatever the case
  of its name, so a grant after the attempt still gives a token above the last and the token from
  before is refused;
- a snapshot taken while a writer writes in the contract's order is a consistent cut;
- a write the kind does not keep is a durability fault, never a success, and nothing is listed for
  it.

The filesystem kind's own safeguards, which no case can see from outside a kind, have tests of
their own: the staging file of a receipt or an artifact is synced, holding every byte, before its
name is put in place, through the `stagedSync` seam (`go/store_fs_test.go`); a series that would
not be a directory directly under the receipts root is refused by every operation before anything
is made; a pinned snapshot is read only at the snapshot's mode and an owner the MCP server accepts
(`go/store_fs_unix_test.go`); and the custody's storage intent has its directory synced after its
rename, through the `Files` directory-sync seam, while no other custody document does.

The PostgreSQL kind's own conditions -- its roles, its migrations and their digests, row security
by scope, append-only tables by privilege, the settings each transaction makes, the order of the
registry's appends, and its client's login and connection string -- have tests of their own
(`go/store_pg_test.go`, `go/pgwire_test.go`), and so does the byte identity of its exports with the
filesystem kind's, for one scenario run on both and for every corpus store.

The custody's documents answer to the document cases in `adapters/internal/storecontract`. The
in-memory kind, whose compare-and-set is atomic on its own, is held to the core's concurrent case:
writers that share no lock, each retrying a refused write, lose no write. The custody's filesystem
kind, whose compare-and-set is atomic only under the custody lock, is held to a lock-discipline
case instead: under the lock each holder sees the last holder's revision, and a put at the
revision it read before its own put is refused.

## Not changed

- **Verification reads the §1.3 layout directly** (`verify.go`, the engine's `/verify`, the
  citation lookup of `/act`). It is SPEC.md's procedure over files, and its outcomes for absent
  and unreadable inputs are normative (§4.1); a store of another kind is verified through its
  export, which writes that layout.
- **An action's session is taken by its own `mkdir`** (`admitAction`, and the look of
  `sessionMintedHere`). Routing it through `makeSeries`, which remakes a receipts directory that
  went away as a stamp always has, would change what an action does when the directory is gone.
- **The custody's locks and the witness's file locks stay locks**, not leases -- the custody
  lock (`state.lock`), the lock around a token refresh (`refresh.lock`), and the lock each witness
  file is held under: a lock has no expiry, and a lease that can expire under a slow holder is
  another behaviour. Leases are for a kind with no shared lock.
- **Directory durability stays as shipped**: the receipts' and artifacts' directory sync is best
  effort, and the custody's documents other than the operation journal are renamed into place
  without a directory sync. The contract asks a kind to make a write durable; these are the
  filesystem kind's stated bounds, not something a new kind may copy.
- **The witness's reads, start-up checks and repair**, which judge and cut the held files, and the
  set-aside file, whose records are appended in parts and synced once; the MCP server's own read of
  a pinned snapshot, which judges the directory and the file before and after each open as another
  user; the engine configuration's replacement by `connect`; and `keygen`'s read-back of the seed it
  wrote, which reads the file as written and does not judge its owner.
