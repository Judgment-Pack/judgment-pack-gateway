---
status: accepted
date: 2026-12-25
deciders: maintainer
---

# An export by scope carries a signed projection of its scope's operator journal entries

> **Summary.** `gateway export --scope S` writes one new optional file,
> `store/journals/operator.projection.jsonl`. It holds S's own operator journal entries, the
> entries whose body names `scope` S, in journal order, each with its offsets restated in the
> export's own files. Every maximal run of other entries between them is one salted digest,
> which shows that the run is there and nothing of how many entries it holds or what they say.
> The file ends in one statement, signed by the gateway's current key under a new context. The
> statement binds the scope, the export's registry and removal file, a salted digest of the
> journal's last line, and the digest of every line before it. `gateway verify` and verify-ts
> check the file against the export alone. They report one of four new findings, which name no
> session, or a new observation. `--require-journal operator` is admitted with `--scope-export`
> and asks for the projection. An export without the file reads exactly as today. No stored
> byte, schema, engine configuration, export version, existing status or existing signed format
> changes. Amends ADR-0056 acceptance 5 and SPEC.md §1.3, §3f, §4 and §5a.

## Context and problem statement

The operator journal (ADR-0056) is one signed, chained file per store, of every journaled
command. An export of the whole store carries it. An export by scope carries none
(ADR-0056 acceptance 5, `docs/adr/0056-an-operator-journal-of-signed-chained-entries-in-the-store.md:44-45`):
`writeExport` writes the operator journal and the refusal journals only where `in.scope == ""`
(`go/export.go:647-707`, the test at `:672`). It still refuses a store that stages an entry, or
holds a journal it does not know, whatever the scope (`:654-671`, Amendment C). A scope's
export therefore loses the signed record of its own `retain` and `remove-scope` runs (#588).

S's entries cannot travel as they are written:

- **Their envelope counts the others.** Each line holds `ordinal` and `previous`, the SHA-256 of
  the line before (`go/operator_journal.go:86-110`), and its signature covers both under
  `judgment-pack-gateway/journal-entry/1:` (`:29`). Two of S's lines show, by their ordinals, how
  many entries of other scopes lie between them. With an ordinal or `previous` removed, the
  signature no longer verifies.
- **Their offsets measure the whole store.** Every body holds `registryFrom` and `removalFrom`,
  the registry's and the removal file's byte lengths when the call began (`entry`,
  `go/operator_journal.go:1258-1262`). `retain` and `remove-scope` add `removalBytes` and
  `removalDigest` over the records they appended. These are lengths of files that hold every
  scope's seals and records, so they show other scopes' volume.
- **Their offsets do not hold against the export.** The export's registry keeps only the
  rotations, the removal-key lines and the lines naming a session of the cut
  (`registryOfCut`, `go/export_scope.go:253-269`). Its removal file keeps only the records of
  those sessions and of S (`removalsOfCut`, `:279-316`). ADR-0056 §6's range checks
  (`judgeOperatorJournal`, `go/operator_journal.go:652-774`) would fail on every line.

What a verifier does today with an export by scope:

- **`--scope-export`** (SPEC.md:2994-3016; `go/main.go:198-202`; verify-ts `src/main.ts:228`).
  It reads the store as an export by scope. A removal-key statement then does not ask for the
  operator journal (`go/operator_journal.go:841-846`; verify-ts `src/verify.ts:3291`).
- **`--require-journal operator` with it** is a usage error (`go/main.go:322-326`,
  `go/conform.go:469-470`, verify-ts `src/main.ts:262-263` and `:336`, `src/verify.ts:1114-1115`).
- **The verdict** carries `scopeExport: {"operatorJournal": "checked" | "not-checked"}`
  (`go/verify.go:1266-1271`, verify-ts `src/verify.ts:1863`).
- **Any other file in `journals/`** is `journal-unknown` and fails the verdict
  (`isKnownJournalFile`, `go/operator_journal.go:776-795`; verify-ts `src/verify.ts:3205-3227`).
- **`gateway export --check`** admits only the operator journal's path and the refusal
  journals' paths under `store/journals/` (`exportPathWritten`, `go/export.go:1050-1083`).

An export by scope already reads the whole journal, to read the records under a removal key
(`exportOperatorJournal`, `go/export_scope.go:63`, `go/removal_key.go:996-1012`). On the
PostgreSQL kind it reads the rows in the cut's own snapshot (`go/store_pg_scopes.go:419-424`).
ADR-0093 keeps the journals among the material of no scope that is read whole
(`docs/adr/0093-an-export-by-scope-on-postgresql-reads-the-rows-of-its-scope-and-of-no-scope.md:73-79`).
ADR-0042 decision 8 (`docs/adr/0042-a-seal-names-its-scope-over-a-salt-the-registry-does-not-hold.md:144-166`) holds that an export by scope discloses
nothing of another scope: no session id, count, seal time, digest, receipt or identifier. It
shows only the key's rotations. ADR-0059 §8 and §10 leave S's refusal journal out of the
export, because its writer's lag and its `queue-full` counts move with other scopes' load
(`docs/adr/0059-a-refusal-journal-per-scope-and-a-third-sink-delivery-version.md:562-563`, `:739`). A projection was left to this issue with that in view.

The maintainer decided the shape on the issue (option B with D): at export, a separately
signed projection of the scope's own entries; other scopes' entries replaced by segment
digests, so that their count is not revealed; no stored bytes changed. This record makes that
decision exact.

## Decision drivers

1. **Nothing of another scope beyond ADR-0042 decision 8.** No count, kind, time, size or
   content of another scope's entry, and no length of a file that holds other scopes' records.
   What is still shown is named (§7).
2. **Checkable from the export alone**, against the gateway's key and the export's own files,
   by both verifiers.
3. **No stored byte changes.** No existing signed format, status, verdict member or member
   value changes either: a new optional file, a new context, and new findings only.
4. **Fail closed for older readers.** An older verifier reports the new file `journal-unknown`.
   An older `export --check` refuses its path. An export without the file, from an older gateway
   or with the file deleted, reads exactly as today's.
5. **Tied to the whole journal**, so that a holder of the whole journal can check the
   projection against it.

## Considered options

1. **Carry S's lines as written, with their neighbours' digests.** The ordinals and offsets
   disclose other scopes' counts and volume (drivers 1, 2). Rejected.
2. **A separately signed projection, made at export.** Chosen, with option 4.
3. **A journal per scope, written beside the store's.** It changes stored bytes and every
   journaled command (driver 3). Entries of no scope would still need a projection. Rejected.
4. **Each run of other entries replaced by a digest.** Chosen with option 2. Without it, the
   projection cannot be tied to the journal it was cut from (driver 5).
5. **Carry nothing (today).** Rejected: the ask of #588.

## Decision outcome

Chosen option: **2 with 4**, because it carries S's own signed account of what was done to S
and hides the count of everything else. The export's files hold it, and no stored byte changes.

### 1. The scope's own entries

An entry is **S's own** exactly where its body holds a top-level `scope` member equal to S.
Every other entry is **hidden**. The kinds are the bodies `bodyLoads` admits
(`operatorBodies`, `go/operator_journal.go:150-184`):

| Kind | Own where | Why every other entry of the kind is hidden |
|---|---|---|
| `retain` | its `scope` is S | An unscoped run's `sessions` and `acknowledgments` count every scope's sessions, and its records interleave scopes |
| `retain` under a removal key (ADR-0092) | its `scope` is S | Its body is `retain`'s (`keyedEntryBody`, `go/retain_removal_key.go:424-434`) |
| `remove-scope` | its `scope` is S | It is another scope's removal |
| `removed-scope-seal` (`go/scope_answers.go:26`) | its `scope` is S | It is another scope's seal |
| `abandon-action-key` (ADR-0097 §9, `go/action_abandon.go:99`) | its `scope` is S | It is another scope's abandonment |
| `remove-artifact` | never | No `scope`. Its range may hold records of several scopes' sessions |
| `seal-open`, `store-rotate` | never | `seals` counts and digests every scope's open sessions |
| `store-continued` | never | `previousJournalBytes` measures the whole earlier journal |
| `refusal-journal-reset` (`go/journal_reset.go:32`) | never | No scope |
| `platform-reread`, `descriptor-repin` | never | Gateway-wide configuration, naming several scopes' platforms. A list cut down to S would not be the statement the entry signed |
| `identity-keys-reread`, `front-keys-reread` | never | Gateway-wide keys, no scope |
| `removal-key` (`go/removal_key.go:28`) | never | No scope. Its statement line is already in the export's registry |

An export by S always projects an entry the same way, however many scopes the store holds.
The whole store's export carries the journal itself, so it needs no projection. A kind added
later is hidden unless its record says otherwise. Widening the rule is Open item 1.

### 2. The file and its lines

**Place.** `store/journals/operator.projection.jsonl`, beside no `operator.jsonl` and no
`operator.pending`. Its stem is neither the operator journal's name nor a refusal journal's form
(ADR-0059 §1), so it cannot collide with a journal. Every line ends in `0x0A` and is at most
4096 bytes (ADR-0056 §2), canonical JSON (SPEC.md §1.1). There are three kinds of line, in
this order:

1. **Item lines**, in journal order, one per own entry and one per maximal run of hidden
   entries. No two hidden items are adjacent. A projection whose cut holds entries and no own
   entry is one hidden item.
2. **No other line** between the items and the statement.
3. **The statement**, once, last.

**An own item** is `{"alg"?, "at", "body", "entry", "keyId"}`:

- `at`, `keyId` and `alg` are the entry's own. `keyId` may name a removal key (ADR-0092).
- `entry` is the SHA-256, lowercase hex, of the entry's line, taken as `previous` takes it
  (ADR-0056 §2).
- `body` is the entry's body with four members restated in the export's files (below). Every
  other member is carried byte for byte: `by`, `scope`, `acknowledgments`, `acknowledgedBy`,
  `sessions`, `refusalJournalBytes`, `refusalJournalDigest`, `session`, `removedAt`,
  `graceSeconds`, and an abandonment's `entry`, `answerDigest`, `attempt`, `holder` and `written`.
  Each is S's own. On the PostgreSQL kind an abandonment of a begun attempt names its row's
  `holder`, the name of the gateway instance whose dispatch claim held S's action key, and
  `written`, the microseconds since the Unix epoch at which that attempt was written: the export's
  holder learns which instance dispatched S's action, and when, and nothing of another scope.
- `refusalJournalBytes` and `refusalJournalDigest` are the length and SHA-256 of S's refusal journal
  as a `remove-scope` call removed it (ADR-0059 §8). That section keeps that journal out of an
  export by scope because its writer's lag and `queue-full` counts move with other scopes' load,
  and left the projection to this record. The length moves with that load too, since a record the
  shared queue drops is not written; it is carried all the same, because it is the one trace of
  S's journal's removal, and without it S's holder would not see that one was removed. This
  decides what ADR-0059 §8 left open and does not amend it: the journal itself is still not
  carried.

No `ordinal`, `previous` or entry signature is carried.

**Restating.** Let F be a store file (the registry or the removal file) and F′ the export's file
cut from it: the lines of F the cut keeps, in order, byte for byte.

- **An offset** o of F becomes o′, the total length of the kept lines that end at or before o.
  `registryFrom` and `removalFrom` are restated so.
- **A range** `[removalFrom, removalFrom + removalBytes)` becomes the kept lines lying wholly
  inside it. Those lines are consecutive in F′. `removalBytes` becomes their total length, and
  `removalDigest` becomes the SHA-256 of their bytes. An unfinished line the range named
  (ADR-0056 Amendment B) is dropped, as `removalsOfCut` drops it.

An own item is no longer than the entry's line. It drops `ordinal`, `previous` and the
signature, which hold more than the 64 hex digits it adds, and a restated number is never
larger than the one it replaces.

**A hidden item** is `{"hidden": <64 hex>}`, where the digest is

```
SHA-256("judgment-pack-gateway/journal-projection-run/1:" || salt || L1 || 0x0A || … || Ln || 0x0A)
```

over the run's lines `L1 … Ln` as the journal holds them, and `salt` is the statement's 32
bytes (below). The digest is the same whether the run holds one entry or a thousand. It hides
their content, because each line holds an entry signature. With the salt fresh for each
projection, two projections give the same run different digests, so a holder of two exports
cannot tell whether a run grew between them.

**The statement** is a canonical object of these members:

| Member | Value |
|---|---|
| `projection` | `"operator"` |
| `projectionVersion` | `"1"` |
| `scope` | S |
| `salt` | 64 lowercase hex: 32 bytes from the system's random source, new for each export |
| `head` | `SHA-256("judgment-pack-gateway/journal-projection-head/1:" ‖ salt ‖ last ‖ 0x0A)`, where `last` is the journal's last line in the cut |
| `items` | SHA-256 of the item lines' bytes, each with its `0x0A` |
| `journalFrom` | `{"registryFrom": o′, "removalFrom": o′}`: the journal's first entry's offsets, restated |
| `registry` | `{"bytes", "digest"}`: the export's `registry` file's length and SHA-256 (0 and the empty input's digest where none) |
| `removals` | `{"bytes", "digest"}`: the same of `store/artifact-removals.jsonl` |
| `at` | the time of the export, as `at` is spelled in an entry |
| `keyId`, `alg`? | the signer's key (ADR-0053: `alg` on P-256 alone) |
| `signature` | §3 |

**The chain across hidden runs.** The journal's own chain cannot be shown without counting the
entries. The projection's integrity rests on its one signature over `items`, and its tie to the
journal on `head` and the run digests. The bytes follow from the journal up to `last`, S, the
salt and the cut's two files, so a holder of those can rebuild every item line and compare.

### 3. The signature

- **What is signed.** `judgment-pack-gateway/journal-projection/1:` followed by the canonical
  statement without `signature`, as every record of the gateway is signed (`recordSigningInput`,
  `go/retention.go:233`). It is a new context, a new row in ADR-0053 decision 2's table. The two
  digest domains of §2 join that decision's list of domains that are not signatures.
- **The key.** The gateway's signing key in force at the export: the key the export's registry
  walk reaches last. It is signed through the signer export already opens (`commandSigner`,
  `go/export.go:216`). A removal key never signs a projection.
- **What it cannot be replayed as.** Not as a journal entry, since the context differs and the
  statement has no `journal` or `ordinal` to load as one. Not as another scope's projection,
  since `scope` is signed. Not as the projection of an export whose registry or removal file
  differs, since both files are signed by length and digest.
- **What it is not bound to.** Nothing else of the export: not its receipts, its manifest, which is
  unsigned, or its time. A projection is `stale` only where the cut's registry or removal file
  differs. Two exports of S whose two files are byte for byte the same, as where only entries that
  write neither file (an `abandon-action-key` or a `removed-scope-seal`) were made between them,
  accept each other's projection: the earlier export's projection placed in the later one holds,
  `journal-projected`, and the entries made between the two are not seen. That is no more than
  presenting the earlier export whole, which nothing prevents. A reader who needs the journal as of
  a time asks for an export made after it and reads the statement's `at`, which is signed: an
  earlier projection carries the earlier `at`. The verdict does not compare `at` with anything.
  `TestProjectionOfAnEarlierExportOfTheSameCutHolds` pins this.
- **The tie to the journal.** It is `head`: the salted digest of the last line. A count would
  disclose; the salt keeps two projections of one journal from showing that they share a head.
  So two exports' heads cannot be compared: each export draws its own salt, one journal gives a
  head for each, and a reader of an export holds no journal line to compute one. A holder of the
  whole journal checks a head against it; a reader of two exports compares their statements' `at`.

### 4. What `gateway export --scope S` does

- **When.** Where the cut's operator journal holds at least one complete line. A store with no
  journal, or an empty one, gets no file, as today.
- **What it reads.** The whole journal, the store's registry and its removal file, all of which
  it already reads (§Context). It reads no row or file of another scope beyond what ADR-0093
  and ADR-0042 decision 8 already have it read.
- **A consistent cut.**
  - On the PostgreSQL kind, the journal's rows come from the cut's snapshot, as now. No
    entry is staged there: an entry is a row of its command's own transaction (ADR-0056 W3).
  - On the filesystem kind, the journal is read before the snapshot of the registry and the
    removal file. Every entry it projects committed after its change (ADR-0056 §5), so the
    files read afterwards hold that change.
- **Judged before it is signed.** The export judges the whole journal as `gateway verify`
  would: ADR-0056 §6, over the store's registry, removal file and the keys its walk reached.
  It then judges its own projection against the files it wrote (§5). Any finding refuses the
  export. The refusal names the finding, and the directory is left with no manifest, as any
  export that stops. A signed projection of a journal that does not hold would pass over a
  finding. On the filesystem kind, a command that lands between the two reads is caught here,
  and the export is run again.
- **Refused** where its signer's key is not the last key the walk reaches, where it cannot sign
  (on a key service the run needs the sign permission, not only the key's read), and where the
  random source fails. It is never written unsigned and never left out without a refusal.
- **Staged entries.** Refused as today, whatever the scope (Amendment C), so no projection ever
  covers a staged entry.
- **A rotated store.** The projection is of the journal the cut holds, which begins with the
  `store-continued` entry (hidden). No earlier store's journal is reached.
- **A store holding a projection file.** For example, a restore of an export by scope.
  `gateway export` refuses it by name (`errUnknownJournal`, as for any file it does not
  export). A whole export would present S's projection as the store's, and a second export by
  scope would hold two projections.
- **The manifest** lists the file with its digest, as every file. It gains no member, and
  `exportVersion` is unchanged: the new path is the signal (§6).

### 5. What a verifier does

Both verifiers judge the projection wherever `journals/operator.projection.jsonl` is a regular
file and `journals/` holds neither `operator.jsonl` nor `operator.pending`. Beside either of
those, the file is `journal-unknown`, as today. The checks, in order:

1. **Form.** Every line complete, canonical and within 4096 bytes. Items before one last
   statement. No hidden item next to another. Every own item's kind one of §1's own kinds, and
   its body what `bodyLoads` admits with the restated members. `items` is the digest of the
   item lines. The signature verifies under a gateway key the registry walk reached, never
   under a removal key. A failure is `journal-projection-forged`.
2. **Scope.** The statement's `scope` equals `--scope S` where that option is given. Every own
   item's `scope` equals the statement's. No scope-removal record in the removal file names
   another scope. A failure is `journal-projection-scope`.
3. **This export, at this key.** `registry` is the length and digest of the registry the
   verifier was given, and `removals` of the store's removal file. `keyId` is the last key the
   walk reaches, not a key since rotated from. A failure is `journal-projection-stale`.
4. **What it says holds.**
   - Each own item's restated `registryFrom` is at most the registry's length, and they are
     non-decreasing.
   - Each range lies within the removal file. The ranges ascend and do not overlap, and each
     digest matches.
   - `journalFrom` is at or before the first own item's offsets.
   - Every scope-removal record at or after `journalFrom.removalFrom` lies inside an own
     `remove-scope` item's range.

   A failure is `journal-projection-mismatch`.

There is no coverage check beyond the last item: hidden entries write S's records too (an
unscoped `retain`, a `remove-artifact`).

**Findings.** At most one, the first that applies: `{status, journal: "operator"}`. Each names
no session, so it stands in a verdict by scope, as every journal finding does
(`docs/adr/0056-an-operator-journal-of-signed-chained-entries-in-the-store.md:546-547`, SPEC.md:2982-2984). SPEC.md §5a.1's list of findings that name
no session gains the four, as that section asks of any such finding (SPEC.md:3329-3330).
ADR-0042 decision 11 passes over only sessions, so it does not reach them.

**Observation.** A projection that holds gives `{observation: "journal-projected", journal:
"operator", scope, registryFrom, removalFrom}`, the last two from `journalFrom`, in the place
`journal-from` takes. Nothing is given of the hidden runs.

**Absent.** With no file and no `--require-journal operator`, the verdict is exactly today's:
an older gateway's export, or one whose file was deleted together with its manifest line.
`--require-journal operator` is admitted with `--scope-export` from this release, in
`gateway verify`, `gateway conform` and verify-ts. There a projection meets it, and its absence
is `journal-missing`, `{status, journal}`, where the store holds a removal record or a command
seal, the evidence rule of today (`go/operator_journal.go:836`, verify-ts `src/verify.ts:3239`).
Without `--scope-export` a projection is still judged, but it meets neither `--require-journal
operator` nor a removal-key statement's ask: the store is then read as a whole store, which a
projection is not.

**`scopeExport`.** The member and its two values are unchanged. A projection is not the journal,
and it holds no `removal-key` entry, so a run's place in its statement's force is still not
checked: `"not-checked"`, with the same standard-error sentence. Making it checkable is Open
item 2.

**Older verifiers.**

- One that knows `journal-unknown` reports the file and fails the verdict.
- One older still passes `journals/` over (ADR-0056 §7) and gives today's verdict.
- Each refuses `--require-journal operator` with `--scope-export` as a usage error: no verdict,
  never a silent pass.
- An older `gateway export --check` refuses the export:
  `manifest: a file is not one an export writes: "store/journals/operator.projection.jsonl"`.

### 6. Versions and the specification

- **No version changes.** No engine version, configuration member, schema version, migration,
  export version, receipt, seal, registry line or journal entry changes. A store is not
  touched.
- **`exportPathWritten`** admits the one new path.
- **`isKnownJournalFile`** and verify-ts's twin know it, in the one place of §5.
- **SPEC.md changes** (the gateway's own specification, in this repository):
  - §1.3, the layout line;
  - §3f, the projection's form, digests, signature and the own rule;
  - §4 step 9, its judging, and the place of `journal-unknown`;
  - §4, "An export by scope read as one": `--require-journal operator` admitted;
  - §5a, "An export by scope": the export writes it;
  - §5a.1, the list;
  - §7, the vectors.
- **The specification repository is not reached.** The journals are the gateway's own
  (SPEC.md §3f), and no Core receipt or verdict form changes.

### Cases

| Case | Before | After | What holds it |
|---|---|---|---|
| Export by S of a store with a journal | no journal; S's own entries lost | S's own entries, hidden runs, signed statement | §2, §4 |
| A projection that holds, read with `--scope-export` | — | `journal-projected`; `scopeExport` `not-checked` | §5 |
| No projection, no option (older gateway, or file deleted) | today's verdict | today's verdict | driver 4 |
| No projection, `--scope-export --require-journal operator`, a removal record held | usage error | `journal-missing` | §5, absent |
| Truncated: no statement, or an unfinished last line | — | `journal-projection-forged` | §5 check 1 |
| Items reordered, one dropped, or one edited | — | `journal-projection-forged` (`items`) | §3 |
| Two hidden items adjacent, or an own item's kind not an own kind | — | `journal-projection-forged` | §2, §1 |
| Signed by a key the walk never reached | — | `journal-projection-forged` | §5 check 1 |
| B's projection in A's export, read with `--scope A` | — | `journal-projection-scope` | §5 check 2 |
| B's projection in A's export, read without `--scope` | — | `journal-projection-stale` (binding) | §5 check 3 |
| A's projection from an older export, in a newer one | — | `journal-projection-stale` | §5 check 3 |
| Signed by the key since rotated from | — | `journal-projection-stale` | §5 check 3 |
| Read against the gateway's whole registry (SPEC.md §5a.3) | — | `journal-projection-stale` | §5 check 3; see Consequences |
| Signed, bound, but a restated range does not hold | — | `journal-projection-mismatch` | §5 check 4 |
| A scope-removal record after the journal begins that no own item holds | — | `journal-projection-mismatch` | §5 check 4 |
| Projection beside `operator.jsonl` or `operator.pending` | — | `journal-unknown` | §5 |
| Read by an older verifier | — | `journal-unknown`, or passed over | §5 |
| Older `export --check` | — | refused by path | §5 |
| Store with a staged entry | refused | refused | Amendment C |
| Journal with a finding | exported without it | export by scope refused, naming the finding | §4 |
| Store holding a projection file | refused (`journal-unknown`) | refused | §4 |
| PostgreSQL kind | no journal | projection from the cut's snapshot | §4 |

### 7. Threats

| Who | Today | After | What holds it |
|---|---|---|---|
| Holder of A's export, about B | nothing of the journal | That at least one entry not A's lies before A's first item, between two of A's items, or after the last: one bit per gap. That the journal is not empty. Where S was removed with its refusal journal, that journal's length, which moves a little with B's load (§1) | One hidden item per maximal run; the salt |
| … what they do not learn | — | How many hidden entries; their kinds, scopes, times, sizes; any file length of the store; whether a run grew between two of A's exports | §1, restating, the salt |
| Holder of A's export, about A | nothing: A's runs are not carried | A's own entries, their times, `by`, counts and acknowledging keys, checked against the export's files | §2, §5 check 4 |
| Without the key: make, edit, reorder, truncate or re-scope a projection | — | Fails: `forged` or `scope` | §3 |
| Without the key: replay B's, or an older one of A's into an export whose registry or removal file differs, or a journal line | — | Fails: `stale`, `scope` or `forged` | §3 |
| Without the key: place an older projection of A's in a later export of A whose registry and removal file are byte for byte the older's | — | Undetected by the verdict: `journal-projected`, and A's entries made between the two are not seen. It is presenting the older export. The statement's signed `at` is the older one's; the heads cannot be compared | §3 |
| Without the key: delete the file and its manifest line | — | Undetected without `--require-journal operator`; `journal-missing` with it and `--scope-export` | §5, absent |
| The operator, who holds the key: omit or add an own entry, or fold one into a hidden run | — | Undetected by A's holder, except a scope-removal record of S with no own item (`mismatch`). Detected by a holder of the whole journal rebuilding the items with the salt, `head` and the runs. This is the limit ADR-0056 states for the whole journal: it is the operator's account under the operator's key | §2, §5 check 4 |
| The operator: export with an older gateway, so no projection | — | Detected only under `--require-journal operator` | §5 |
| Holder of the whole journal and A's export | — | Ties every item and run to the journal; learns nothing new | §2 |

### 8. Vectors and tests the build adds

**Corpus store vectors** (`corpus/v3/stores`, run by both verifiers; the runner passes
`requireJournal` beside `scopeExport`, which it now admits):

1. `v3-scope-export-projection-holds`: one own `retain` item between two hidden runs.
2. `v3-scope-export-projection-remove-scope-holds`: an own `remove-scope` item holding the
   scope-removal record.
3. `v3-scope-export-projection-removed-scope-seal`: an own `removed-scope-seal` item.
4. `v3-scope-export-projection-truncated`: forged.
5. `v3-scope-export-projection-reordered`: forged.
6. `v3-scope-export-projection-adjacent-hidden`: forged.
7. `v3-scope-export-projection-unreached-key`: forged.
8. `v3-scope-export-projection-other-scope`: with `scope`; scope.
9. `v3-scope-export-projection-older-cut`: stale.
10. `v3-scope-export-projection-rotated-key`: stale.
11. `v3-scope-export-projection-range-mismatch`: mismatch.
12. `v3-scope-export-projection-scope-removal-unheld`: mismatch.
13. `v3-scope-export-projection-required-absent`: `journal-missing`.
14. `v3-scope-export-projection-beside-journal`: `journal-unknown`.

As built, `TestProjectionVectorsAreWritten` writes them from three journals on
`v3-cut-two-scopes`, each made by the gateway's own code and exported by `gateway export --scope`'s
writer under a fixed salt and time: three `abandon-action-key` entries, of another scope, S and
another (vectors 1 and 4 to 9, 14 and five below); a `removed-scope-seal` entry of S between two
of another scope (3); and an `abandon-action-key` entry of another scope followed by the entry
`gateway store remove-scope` makes, its range a session-removal record and S's scope-removal
record (2, 11, 12, 13). Where the vectors depart from the list above:

- Vector 1's own item is an `abandon-action-key` entry, not a `retain` one. Each kind of §1 is
  restated alike; `TestProjectionKeepsEveryOwnEntry` keeps a `retain` entry.
- Vector 10 stays a Go test, `TestVerifyProjectionKeyIsTheLast`. The base's registry reaches one
  key, and a projection signed by the key rotated from needs a registry that reaches two, which
  no store vector of two scopes holds. The second verifier is not held to that check by the
  corpus.
- Vector 11's own `remove-scope` item has a `removalDigest` that is not its range's. Beside it,
  `v3-scope-export-projection-mismatch` has an own item whose `registryFrom` lies past the
  registry, and `v3-scope-export-projection-offset-decreases` one whose `registryFrom` lies before
  the statement's `journalFrom`, so both verifiers are held to the offsets' order.
- Vector 12's own `remove-scope` item is taken away, so S's scope-removal record lies in no own
  range.
- Vector 13 is the removal journal's export without the file: `journal-missing` is reported only
  where the store shows a journaled command's writes (ADR-0056 §6), and its removal file's records
  are such writes. The same file taken from the first journal's export, whose store shows none, is
  `v3-scope-export-projection-absent`: no finding.
- Further vectors: `statement-of-another-scope` (a statement naming another scope beside an own
  item of S, `scope`) and `read-whole` (the export read as a whole store, `journal-projected`,
  which does not meet `--require-journal operator`).

The existing `v3-scope-export-*` vectors stay unchanged, as older gateways' exports.

**Tests that must fail without their safeguard.** Each safeguard below is on a signing,
verification or scope boundary, and one mutant is checked for each:

| Test | Mutant it must catch |
|---|---|
| `TestProjectionHidesTheCountOfOtherEntries`: two stores differing only in how many B entries a run holds give projections of equal length and shape (salt fixed) | one hidden item per entry |
| `TestProjectionRestatesOffsets`: the export of a store with B records before A's passes `verify` | carry `registryFrom` or `removalFrom` unchanged |
| `TestProjectionKeepsEveryOwnEntry`: each own entry of the journal is an own item | fold an own entry into a hidden run |
| `TestProjectionRunsAreSalted`: two exports of one store give different run digests and heads | no salt |
| `TestVerifyProjectionSignature` (the corpus "forged" vectors) | skip the signature check |
| `TestVerifyProjectionKeyIsTheLast` (vector 10, a Go test) | accept any reached key |
| `TestVerifyProjectionScope` (other-scope vector) | drop the scope check |
| `TestVerifyProjectionBinding` (older-cut vector) | drop the registry or removal binding |
| `TestVerifyProjectionAdjacentHidden` | admit adjacent hidden items |

Further tests:

- `TestExportByScopeRefusesWhereItCannotSign`, and a journal with a finding refused (§4).
- `TestExportRefusesAStoreHoldingAProjection`.
- `TestProjectionContextIsNotTheJournals`: an entry's signature does not verify as a
  statement's, nor a statement's as an entry's.
- `TestProjectionOlderReaderRefuses`, as `TestOperatorJournalExportOlderReaderRefuses`.
- `TestEveryCorpusStoreExportsAndARestoreVerifiesByteForByte`, extended to the PostgreSQL kind's
  export by scope of a journaled store.
- verify-ts parity through the corpus, and its usage test for the newly admitted pair.

### Consequences

- Good, because a scope's export carries the signed record of what was done to that scope, and
  checks it against the scope's own files.
- Good, because nothing stored changes, and an export without the file, or a store without a
  journal, reads exactly as before.
- Good, because a holder of the whole journal can tie a projection to it exactly.
- Bad, because a gap between two of S's entries shows whether other entries lie in it. That is
  one bit per gap, and with S's own entries' times it says something of the gateway's activity.
- Bad, because an export by scope becomes a signing command. On a key service it needs the sign
  permission, and it now refuses where the journal does not hold.
- Bad, because a verdict against the gateway's whole registry (SPEC.md §5a.3) reports
  `journal-projection-stale`. The projection binds the export's own registry, so its reader
  reads the projection in the run against that registry, which is what `--scope-export` reads.
- Bad, because the operator can still omit an own entry undetected by S's holder alone (§7).
- Revisit when a journal kind gains a `scope` member, or a kind of no scope comes to hold only
  one scope's records: the own rule (§1) must name it.

### Open for the maintainer

1. **Widen "own"** to entries of no scope whose every record or seal is of S's sessions:
   `remove-artifact` (which #588 names), `seal-open`, `store-rotate`. Recommendation: not now.
   Their counts show S's share of a gateway-wide command, and the export would have to
   attribute each record. A later amendment, with its own vectors.
2. **Project `removal-key` entries**, so that a run's place in its statement's force is
   checked and `scopeExport` can say `"checked"`. They are of no scope, and the registry the
   export carries already holds their statements. Recommendation: a later amendment. It changes
   what that member means.
3. **A journal with a finding.** Decided here: the export by scope refuses. The alternative is
   an option to export it without a projection. Recommendation: no option, since the refusal
   names the finding.
4. **Hide whether a gap is empty**, with a hidden item in every gap. It needs a salt the
   operator keeps, so a holder of the whole journal could no longer check alone.
   Recommendation: no.

### Not in this record

- S's refusal journal: it stays out, for ADR-0059 §10's reason.
- A command that checks a projection against the store's journal. Any holder can do it from §2.
- A projection of any other journal, and a projection in an export of the whole store.

### Not established

- That the one bit per gap is acceptable to every deployment. It is stated, not measured.
- How often, on the filesystem kind, an export beside a serving gateway is refused by §4's
  judging and must be run again.
- The cost of judging the whole journal at each export by scope on a large store.
- That a projection is of the latest export of its scope. The statement binds the cut's registry
  and removal file only (§3). Binding the other files the manifest lists, or a time the verdict
  checks the statement's `at` against, would find an earlier projection placed in a later export
  of the same two files. It is a possible later change, under a new `projectionVersion`.

## More information

- Issue #588 (this record); ADR-0056 (acceptance 5, §1, §2, §5, §6, §7, Amendments B and C),
  ADR-0059 §8 and §10, ADR-0042 decisions 8 to 11, ADR-0053 decision 2, ADR-0092, ADR-0093.
- `docs/design/store-contract.md`, "Audit export" and "Export by scope", to change with the
  build.
