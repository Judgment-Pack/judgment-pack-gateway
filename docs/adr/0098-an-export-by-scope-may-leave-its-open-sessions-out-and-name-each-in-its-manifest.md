---
status: proposed
date: 2026-12-26
deciders: maintainer
---

# An export by scope may leave its open sessions out and name each in its manifest

> **Summary.** `gateway export --scope S --sealed-only` writes the sessions of S that a seal
> closes and leaves out the sessions of S that no seal closes. It names each one it leaves out in
> a new manifest member, `leftOpen`, with its receipt count, its head signature, and when its
> first and last receipts were served. A session is left out only where it could be sealed as it
> stands: every receipt of S, past the signed orders, in sequence and chained, and no line naming
> it but a hand-over record or a take-up line that loads. Any other session of S that no seal
> closes refuses the export, and so does every session the export cannot attribute, as today.
> `gateway export --check` holds the export's files to the list. `gateway verify` and verify-ts
> do not change: their verdict covers the sessions the export holds, and `ok` is true where those
> are whole. The refusal counts its sessions by reason before it names any, and names at most ten
> for each reason. A dry run, `--dry-run`, writes nothing and lists them all. Without the option
> nothing changes. No receipt, seal, registry line, schema, engine version or export version
> changes. Three choices are left to the maintainer: whether an open session of no scope is left
> out too (recommended, counted and not named), whether the list is signed (recommended, not now),
> and whether a verifier reads it (recommended, not now). Amends ADR-0042 decisions 7 and 8,
> ADR-0093 §5, and SPEC.md §3g and §5a.

## Context and problem statement

A store that serves keeps sessions open. `gateway export --scope S` attributes every session of
its cut (`exportSelection`, `go/export_scope.go:45`; `attribute`, `go/scope_cut.go:163`). A
session that no seal closes and whose receipts carry S is of S, and the export writes it.
`gateway verify --scope S --scope-export` then finds it `unregistered-session`, and observes
`session-open` where its receipts are whole (`go/verify.go:1002-1010`). The verdict is not `ok`.
A job that exports S on a schedule, verifies the copy and acts only on `ok: true` rarely passes
while the store serves, although nothing is wrong.

The finding cannot simply become an observation. A whole session that no seal closes reads the
same whether it is still being written, was left open by an interruption, or was made by a holder
of a copied key. SPEC.md §3g relies on the finding for the last.

A second case comes from the same kind of deployment. On the PostgreSQL kind an export of S reads
S's rows and the rows of no scope (ADR-0093). A session in the rows of no scope whose receipts
carry no scope, and which no seal closes, is unattributed (`go/scope_cut.go:218`), and the export
refuses, naming every such session (`go/export_scope.go:133`). A store that serves a source of no
scope beside scoped sources holds such sessions at almost any moment, so a scheduled export of S
never passes. The refusal's one line names every id, gives no reason for any, and grows with each
round. Finding the reason takes a whole export and `gateway verify --scope`.

The maintainer decided the shape on the issue. An option on the export by scope leaves the open
sessions out and names each in the manifest, and the export is held to that list. A verdict by
scope that reports open sessions apart from its findings was not chosen. The meaning of
`unregistered-session` in a verdict does not change. This record makes the option exact. It is
built in the same release, and reviewed for security before that release, since it changes what
a command reads to reach a verdict.

### Premises checked on `main`

- **The manifest is not signed.** It names each file by its digest and the key by its id
  (`go/export.go:768-789`). SPEC.md §5a says so: "the manifest naming S is not signed". A member
  added to it is not signed either.
- **No verifier reads the manifest.** `gateway verify` and verify-ts read a store root and a
  registry. Only `gateway export --check` reads the manifest (`readExportManifest`,
  `go/export.go:904`).
- **`gateway verify --previous` does not link two exports.** It reads the registry of the store
  before a store rotation (SPEC.md §3d). Two exports of one store are not linked by it, so it
  needs no rule for a session left out of one and carried by the next. §5 gives that rule.
- **On the PostgreSQL kind a session's receipts are of one scope, or of none, in every release of
  the kind.** ADR-0033 decision 4 ships in v0.28.0, the kind's first release. An export of S reads
  every receipt in the rows of no scope, so a receipt of S there makes its session of S
  (`attribute`, its first loop), and the export refuses it as mixed. A session there whose every
  receipt carries no scope could be of S only through a receipt the store lost, or through a row
  written by hand.
- **No time bound closes a session a live instance holds.** `gateway seal-open` passes over a
  session whose holder's start lease is live (`refusalSealHeldElsewhere`,
  `go/seal_open_pg.go:201`).
- **The export refuses rather than leave a session out because no verifier could see it.**
  ADR-0042 decision 7 ends: "The export refuses instead (decision 8): no file a verifier reads
  could say that a session was left out." That holds of this record too: the list is in the
  manifest, which no verifier reads. This record therefore amends decision 7 for the option. A
  session of S may be left out where the manifest names it and `export --check` holds the
  export to that name. ADR-0042 decision 10 already lets an export's verdict be `ok` while the
  store's verdict by S is not, for the sessions it passes over.

## Decision drivers

- A scheduled export of a serving store can pass, and `ok` keeps its meaning: every session the
  export holds is whole and anchored.
- No session of S is left out unsaid. What is left out is named in a file the export carries.
- Nothing that refuses today because it is damaged passes because it is open.
- Without the option, every byte, refusal and verdict is as today.
- Nothing is disclosed beyond ADR-0042 decision 8.
- Both verifiers and the corpus stay as they are, so verifiers of two versions agree on `ok`.

## Considered options

- **A. An option that leaves the open sessions out and names each in the manifest.** Decided.
- **B. A verdict by scope that reports open sessions apart from its findings.** Not chosen. `ok`
  would cover sessions nothing anchors, and verifiers of two versions would disagree on `ok` for
  one export.
- **C. Seal every session before an export.** Not available. A live instance holds its sessions,
  and `gateway seal-open` passes over them.

Within A this record makes three choices. Each item of the list carries the session's id, count,
head and times, not the id alone (§3). `gateway export --check` reads the list, and the verifiers
do not (§4). The list is not signed (§3). The last two are open for the maintainer (Open items 2
and 3).

## Decision outcome

Chosen option: "A", because the export then says what it does not carry, and the verdict keeps
its meaning.

### 1. The option

```text
gateway export --config <engine.json> --out <dir> --scope <identifier> --sealed-only [--timeout <seconds>]
```

- It is given with `--scope` alone. Without `--scope` it is a usage error, exit 2. The export of
  the whole store keeps carrying every session, since that export is what finds what an export by
  scope cannot (ADR-0093).
- Given twice, it is a usage error, as every option of the command is.
- It is no engine configuration member. The caller chooses it at each run.

### 2. What "open" means

A session of the cut is **open** where the cut holds at least one receipt file of it and no seal
that the export's walk of the registry loaded closes it. That walk is the one the export already
makes (`engineWalk`). A session the cut lists with no receipt file, which nothing names, holds
nothing and is passed over, as today (ADR-0042 decision 10).

With the option, an open session is **left open**, that is left out and named, where all four of
these hold:

1. **It is of S.** A receipt file of it passes SPEC.md §1.4's orders 1 to 6 and carries `scope`
   S, as the attribution reads today.
2. **All of it is of S.** Every receipt file passes orders 1 to 6, and every one carries S
   (`carriesOtherThan`, `go/scope_cut.go:85`, is false).
3. **It is whole.** The `callIndex` values are exactly 0 to count − 1, and the chain holds as
   SPEC.md §4 reads it: each `prevSignature`, the head's version, and no key going back
   (`go/verify.go:1565-1605`).
4. **Nothing else names it.** No line of the registry names it, whether it loads or not, except a
   hand-over record or a take-up line of either kind that loads (SPEC.md §3h). No line of the
   removal records names it. A line names a session as `holdingNothing` reads it
   (`sessionIDOfLine`, `go/export_scope.go:344`).

The artifact orders, 7 and 8, are not read. The export carries nothing of the session, and its
payloads are checked when it is sealed and carried.

How the export tells a left-open session from the ones that keep refusing:

- **A session with a seal.** Any seal line naming it keeps it from being left open. A seal that
  loaded makes it sealed: it is attributed, then carried or refused as today, whole or not. A seal
  line that did not load (forged, torn, or of a version this release does not read) fails item 4,
  and the export refuses (`open-not-whole`). Damaging a seal therefore does not hide a session.
- **A session none of whose receipts passes the signed orders.** It fails item 1. Nothing shows its
  scope, so it is unattributed and refuses as today (`open-unsigned`).
- **A session of S with a receipt that fails them, or with receipts of another scope.** It fails
  item 2, and refuses as today (`of-scope-unsigned`, `of-scope-mixed`).
- **A session of S with a hole or a broken chain, or named by a line item 4 does not admit.** With
  the option it refuses (`open-not-whole`). Without the option it is carried, and its verdict
  fails. With the option the export holds no session that no seal closes, so it refuses rather
  than carry one.

| A session of the cut | Without the option (today) | With the option |
|---|---|---|
| A seal loaded; of S | carried | carried |
| No receipt file; nothing names it | passed over | passed over |
| Open; meets items 1 to 4 | carried; `unregistered-session`, not `ok` | left out; named in `leftOpen` |
| Open; of S; fails item 3 or 4 | carried; not `ok` | refused, `open-not-whole` |
| Open; of S; fails item 2 | refused | refused, as today |
| Open; no receipt passes orders 1 to 6 | refused | refused, as today |
| Open; every receipt of another scope, with a salt | of another scope, left out | the same |
| Open; every receipt of no scope | refused | Open item 1 |

A left-open session is left out whole. No receipt, artifact, key admission, registry line or
removal record of it is written. `registryOfCut` and `removalsOfCut` keep only the lines of the
sessions written (`go/export_scope.go:277`, `:303`), so its hand-over records and take-up lines are
left out with it. If they were kept, the export's verdict would find `handover-session-missing`.
ADR-0096's projection restates offsets over the lines the export keeps, so it is not changed by
lines the export does not keep.

### 3. The manifest member

`leftOpen` is present exactly where the option was given, beside `scope`.

- **Form.** An array of one object for each session left open:
  `{"count", "firstServedAt", "headSignature", "lastServedAt", "sessionId"}`, its members in
  canonical order (SPEC.md §1.1).
  - `sessionId`: the session's id (SPEC.md §3a).
  - `count`: the receipt files the cut holds of it, an integer of at least 1.
  - `headSignature`: the `signature` of the receipt at `count − 1`. `POST /head` names it the same
    way (ADR-0090).
  - `firstServedAt`, `lastServedAt`: the `servedAt` of the receipts at 0 and at `count − 1`, byte
    for byte.
- **Empty or absent.** `[]` says the option was given and no session was left out. An absent
  member says the option was not given.
- **Order.** By `sessionId`, in its UTF-8 bytes, each session once, and none of them in
  `sessions`.
- **Bound.** An item is at most about 400 bytes: an id of at most 128 bytes, a signature of 128
  hexadecimal digits, two times and a count. There is at most one item for each session the cut
  holds. The list has no count bound of its own, as `sessions` has none: the export cannot leave
  a name unsaid, so a bound could only refuse. `export --check` reads a manifest of at most 1 GiB,
  as today.
- **Not signed,** as no member of the manifest is (Open item 2). The values are the exporter's
  reading of signed receipts that the export does not carry. No reader of the export alone can
  check them.
- **No version change.** `exportVersion` stays `"1"`. ADR-0042 decision 9 added `scope` the same
  way. A `gateway export --check` of an earlier release refuses a manifest holding a member it does
  not know (`manifest: unknown member "leftOpen"`) and gives no answer, so it fails closed. An
  export made without the option is byte for byte as today and is read as today.

The command's summary gains `leftOpen`, the number of sessions left open, present exactly where
the option was given.

### 4. What reads the list

**`gateway export --check`.** Wherever the member is present, with or without `--scope-export`:

- It holds the member to §3's form. A manifest whose `leftOpen` is out of order, names a session
  twice, names one that `sessions` names, holds an item of another form, or stands without `scope`
  is refused as a manifest that cannot be read: no answer, exit 1, as for the manifest's other
  forms.
- For each session the list names, it reads the export's files by their bytes, and checks no
  signature. It finds:
  - `left-open-held` at `store/receipts/<id>`, where that directory is there;
  - `left-open-named` at `registry`, where a line of that file names the session;
  - `left-open-named` at `store/artifact-removals.jsonl`, where a line of that file names it.
  Each is a finding of the answer, and `ok` is then false. A correct export finds none.
- With `--scope-export`, the answer's `scopeExport` gains `leftOpen`, the number of items. The
  sentence on standard error adds `; <n> sessions of the scope left open, named in the manifest,
  not verified`.

**`gateway verify --scope-export` and verify-ts.** They do not change, and read no manifest. Their
verdict over an export made with the option is the verdict of the sessions it holds. An unsealed
session the export holds anyway is `unregistered-session`, as today. The list relaxes nothing:
`ok` is true because the export does not hold the open sessions, not because the list names them.
So no verifier needs the list for `ok` to be right, and a verifier of an earlier release gives the
same verdict as a current one (Open item 3).

**Older readers.** An older `export --check` refuses the manifest, as §3 says. An older `gateway
verify`, and verify-ts, give the same verdict as current ones. A reader that ignores the manifest
learns nothing of the open sessions, as for an export made before they began.

### 5. What a consumer reads, and successive exports

`ok: true` over an export made with the option says that every session the export holds is whole
and anchored. It says nothing of the sessions `leftOpen` names. Their receipts exist, and no
verifier saw them. A consumer that acts on `ok` acts on the sealed sessions. The open ones wait for
a later export.

Say one export names `s-0001` in `leftOpen` with count c and head h. In the next export of S, that
session is one of these:

1. **named again**, with a count of at least c, and with the head h where the count is c;
2. **carried and sealed**, among `sessions`, and its receipt at c − 1 has the signature h;
3. **sealed and removed**: its seal and its `session-removal` record are in the export, and the
   verdict observes `session-removed`;
4. **none of these.**

What this record provides: in each export, the list with each session's count, head and times,
and the four cases above. What it leaves to the consumer: keeping the earlier list, comparing it
with the next, and deciding what to do with case 4, with a lower count, or with a head that does
not match. The gateway cannot tell case 4 from a session that never existed: the store lost the
session, its rows were removed by hand, or one of the two manifests was edited (§11). The
consumer also decides how long a session may stay named, since no time bound closes it (§10). From
one export alone, `firstServedAt` shows how long a session has been open, and `lastServedAt` how
long it has been idle. No command reads two exports.

### 6. Sessions of no scope

Open item 1 decides this case. The rule recommended there, given with the option, is:

- An open session is left out and counted, not named, where the store shows it of no scope (on
  the PostgreSQL kind, its series is in the rows of no scope: `storeCut.scopeOf` gives it none,
  `go/store_pg_scopes.go:661`), every receipt file passes orders 1 to 6 and carries no scope, and
  it meets items 3 and 4 of §2.
- The manifest carries `leftOpenOfNoScope`, the number of such sessions, an integer of at least 1,
  only beside `leftOpen`, and absent where it would be 0. The summary carries the same member.
- One that fails item 3 or 4 refuses (`open-not-whole`). One with a receipt that fails orders 1 to
  6 refuses (`open-unsigned`). On the PostgreSQL kind, one whose series is in S's rows while its
  receipts carry no scope refuses (`open-of-no-scope`): the gateway cannot write such a series.
- Without the option, every such session refuses, as today.

**Why the refusal exists today.** The attribution reads signed bytes alone, the same on both kinds
(ADR-0042 decision 6). Every release mints receipts that carry no scope, so such a receipt does not
show that its session is held to none. A release before ADR-0036 could put receipts of S in the same
session, and a session that no seal counts may have lost its last receipts (SPEC.md §4, "A verdict
by scope", item 3). Such a session is unattributed, and ADR-0042 decision 7 has the export refuse an
unattributed session rather than leave it out, since no file a verifier reads could say so.

**What the rule changes.** It reverses decision 7 for these sessions alone: the export leaves out a
session it cannot attribute, and says so by a count in the manifest, which no verifier reads. This is
a larger step than §2's, where every session left out is shown of S and named. It is why the case is
left to the maintainer.

**What would be lost.** An export of S would no longer refuse over a whole open session of no scope:
one an interruption left, or one a copied key made in the rows of no scope. The whole store's
verdict still finds it `unregistered-session`. Leaving it out hides no receipt of S the export reads,
since one receipt of S in it makes it of S, and mixed, and it refuses. A session of S that has lost
every receipt of S would be counted. On the PostgreSQL kind such a session could not be one the
gateway wrote (the premise above), but a row written by hand could. On the filesystem kind, a store
an earlier release wrote, before ADR-0036, could hold one. Removing those receipts hides them with
or without the option. What the option adds is that the export passes over what is left.

### 7. The refusal

The export's four refusals of sessions (`go/export_scope.go:133`, `:141`, `:154` and `:169`) become
one. It is reached in exactly the cases it is reached today and, with the option, for
`open-not-whole`. Each session is counted once, under the first reason in this order that applies:

| Reason | The session |
|---|---|
| `open-of-no-scope` | no seal loaded; every receipt file passes orders 1 to 6 and carries no scope |
| `open-unsigned` | no seal loaded; a receipt file fails orders 1 to 6, and none that passes carries S |
| `open-several` | no seal loaded; its receipts carry a scope with no salt, or several scopes, or a scope and none, and none carries S |
| `open-not-whole` | with the option only: open and of S (or, under Open item 1, of no scope), and fails item 3 or 4 of §2 |
| `sealed-not-held` | a seal loaded; the store holds no receipt of it, and no removal record matches its seal |
| `sealed-unsigned` | a seal loaded; no receipt file of it passes orders 1 to 6 |
| `sealed-not-whole` | a seal loaded; receipts pass but do not match its seal: its count, its head, a file that fails, or no receipt carrying the scope a salted seal names |
| `of-scope-unsigned` | of S; a receipt file fails orders 1 to 6 |
| `of-scope-mixed` | of S; a receipt carries another scope or none |
| `of-scope-in-other-rows` | on the PostgreSQL kind, its seal names S by a digest of version 2, and another scope's rows hold its series |

The `open-*` reasons other than `open-not-whole`, and the `sealed-*` reasons, split today's one
unattributed refusal by the place in `attribute` that gives it: `go/scope_cut.go:191` is
`sealed-not-held`; `:210` and `:215` are `sealed-unsigned` or `sealed-not-whole`; `:218` is
`open-of-no-scope`, `open-unsigned` or `open-several`; `:222` is `open-several`. `open-several` is
minted only by a release before ADR-0036 or ADR-0042.

The line, on standard error, for a store with 412 sessions under one reason and one under another:

```text
export: the export by scope is refused, and nothing was written: open-of-no-scope 412, sealed-not-whole 1; open-of-no-scope: s-0001, s-0002, s-0003, s-0004, s-0005, s-0006, s-0007, s-0008, s-0009, s-0010 and 402 more; sealed-not-whole: s-0900; gateway export --dry-run lists every one, and gateway verify --scope over a whole export says what it finds of each
```

- The counts come first: every reason with at least one session, in the table's order.
- Then, for each such reason, its ids sorted by their UTF-8 bytes, at most ten, then
  `and <n> more` where there are more.
- The line is at most about 14 KiB: ten reasons, and ten ids of at most 128 bytes for each.
- The exit status is 1 and standard output is empty, as today. The directory the export made is
  removed, as today.

A job that reads today's line must change three things:

1. Match the one fixed opening, `export: the export by scope is refused, and nothing was written: `,
   in place of the four sentences of today.
2. Read the counts, each `<reason> <n>`, separated by `, `, up to the first `; `.
3. Never take the ids as complete. The full list is the dry run's (§8).

A job that only tests the exit status changes nothing.

### 8. A dry run

```text
gateway export --config <engine.json> --scope <identifier> [--sealed-only] --dry-run [--timeout <seconds>]
```

- It takes no `--out`. Given with `--out`, it is a usage error. It makes no directory and writes
  no file.
- It reads the cut, the registry and the removal records as the export does, and attributes them
  with the same code. On the PostgreSQL kind that is one snapshot, under `--timeout`: S's rows, the
  rows of no scope, and ADR-0093's probe of other scopes by name. It reads no other scope's
  receipts and no artifact.
- It prints one canonical JSON object on standard output: `dryRun` (`true`), `scope`, `sessions`
  (the number the export would write), `leftOpen` (with the option, the list the manifest would
  carry), `leftOpenOfNoScope`, `passedOver` and `passedOverUnnamed` (each as the export gives it,
  and absent where the export would omit it), and `refused`. `refused` maps each reason of §7 to
  every id under it, sorted, with no bound. It is `{}` where the export would be written.
- It exits 0 where it read and attributed the cut, whether or not the export would be refused. It
  exits 1, with a line on standard error, where it could not: a store failure, or a walk of the
  registry that does not hold, as for the export.
- It prints the ids today's refusal prints, to the operator who could run the export.
- Its name has nothing to do with the dry-run receipt of SPEC.md §1.2c. It signs nothing, and no
  receipt or registry line records it.

It is the smallest way to list the unattributed sessions of the PostgreSQL kind without a whole
export, and it gives back the names that §7's bound takes off the line. It is built with the option.

### 9. The filesystem kind

The option, the member, the refusal, the dry run and the checks are the same. The differences:

- The store has no rows. "Of S" and "of no scope" are read from the receipts alone, and
  `passedOver` names no session, as today.
- The cut reads the registry first and then the session directories (`fsKind.snapshot`,
  `go/store_fs.go:1030`), while a gateway may be writing. A seal appended after the registry was
  read leaves its session open in that cut, so the session is named, and the next export carries
  it. A receipt written after its session was listed is not in the cut, and `count` and
  `headSignature` name the receipts that were.
- A listing made while a holder writes may list a receipt without the one before it (Not
  established). That session then has a hole and refuses (`open-not-whole`). The next run passes.
- Under Open item 1, a session is of no scope by its receipts alone. A store an earlier release
  wrote, before ADR-0036, could hold a session of S and of none. If such a session lost a receipt
  of S from its tail, it would read as of no scope and be counted.
- `--timeout` is refused on this kind, as today, with or without `--dry-run`.

### 10. What the option does not close

- **No time bound.** A session whose caller never seals it stays open while its holder lives.
  `gateway seal-open` passes over it while the holder's start lease is live. With the option, it
  is named in every export of S and never carried. Today it is closed by the caller's `/seal`, or
  by stopping its holder and then a hand-over (ADR-0084) or `gateway seal-open` once the lease has
  ended. An instance that seals its own idle session after a configured time would close the gap.
  That remedy needs its own record. This record designs none. Until then, `lastServedAt` lets a
  consumer see an idle session.
- **SPEC.md §3g.** A key copied from a gateway's memory can sign receipts dated inside its window.
  The store's verdict finds the sessions they make: `unregistered-session`. An export of S made with
  the option names such a session in `leftOpen` instead, and its verdict does not find it. Its
  `lastServedAt` lies inside the copied key's window, however late the receipts were made. A
  consumer that needs §3g's finding reads the verdict of the whole store, or of an export made
  without the option. SPEC.md §3g says so.
- **Completeness.** The completeness of an export by scope still rests on the exporter (SPEC.md
  §5a; ADR-0042 decision 8). The list adds what the exporter left out. It is the exporter's word,
  as `sessions` is.

### 11. Threat cases for the security review

| Case | What happens, and what holds it |
|---|---|
| A session hidden from an export by being kept open | A caller that never seals, or a holder of a copied key, keeps a session of S open. With the option, the export never carries it, and `ok` is true over the rest. It is named in every export, with its count, head and times. What holds: the name; the whole store's verdict (`unregistered-session`); `gateway seal-open` once its holder has ended. What does not: a time bound (§10), and `ok` itself. Today the session is carried and the verdict is not `ok`, so a job acts on nothing. With the option the job acts on the sealed sessions, and the open one is named, not judged. |
| A list in the manifest that is edited | The manifest is not signed. Removing an item makes the export read as one made before the session began. Nothing in the export shows it, just as nothing shows today the removal of an open session's directory and its manifest lines. A consumer that kept the earlier export sees the session vanish (§5, case 4). Removing the member makes the export read as one made without the option that held no open session, so a consumer that relies on the option checks that `leftOpen` is present. Adding the name of a session the export holds, or one a line of its files names, is found by `export --check`. Adding a name that matches nothing, or changing a count, a head or a time, is found by no reader of the export alone; the next export, or the store's verdict, contradicts it (§5). No edit of the list makes a verdict `ok` that was not, since the list relaxes nothing (§4). |
| A session left out of two successive exports and never exported | It is named in each and carried by none. The consumer sees the same id, count and `lastServedAt` in each. §5 says what the consumer can tell; §10 says why nothing closes the session. |
| An export whose verifier passes while receipts exist that it never saw | This holds by design for the sessions `leftOpen` names, and under Open item 1 for the sessions of no scope it counts. Otherwise it holds as for any export: receipts written after the cut, another scope's receipts (ADR-0042 decision 8), and on the PostgreSQL kind a receipt of S placed by hand in another scope's rows (ADR-0093, §3). `ok` covers the sessions the export holds, and it never said more (SPEC.md §5a). |
| A seal damaged so that its session reads as open | Any line naming the session, other than a hand-over record or take-up line that loads, keeps it from being left open (§2, item 4). The export refuses (`open-not-whole`). |
| A damaged open session presented as open | A hole, a broken chain, a receipt that fails the signed orders, or a receipt of another scope keeps it from being left open (§2, items 2 and 3). The export refuses. |
| A left-open session's lines carried in the export | `registryOfCut` and `removalsOfCut` keep only the lines of the sessions written. `export --check` finds `left-open-named` where a line is there. |

### 12. The specification, the records, the guides and the corpus

- **SPEC.md §5a, "An export by scope":** the option; §2's rule; the member; what `export --check`
  holds and finds; the one refusal and its reasons; the dry run; and §6 as decided. The sentence
  "It does not show that the store held no other session of S" gains: "nor, with
  `--sealed-only`, what the sessions `leftOpen` names hold".
- **SPEC.md §3g:** an export by scope made with `--sealed-only` names, and does not find, a session
  a copied key made.
- **SPEC.md §4:** unchanged. No verifier reads the list.
- **ADR-0042:** decision 7, as this record's premises say. Decision 8 gains, after the list of
  what is written: "With `--sealed-only`, a session of S that no seal closes is not written; the
  manifest names it in `leftOpen` (ADR-0098)". Its sentence "Against its own registry the export
  verifies by S as the store does by S" holds but for those sessions, as decision 10 says of the
  sessions passed over. Decision 10 changes only if Open item 1 is decided for (d) or (e).
- **ADR-0093 §5:** "No manifest member is added" holds of an export made without the option.
- **Guides:** `docs/design/store-contract.md`, "The audit export"; `docs/postgresql-store.md`, its
  passage on the export by scope, and how an open session is closed; the command's usage; and the
  release notes, for the refusal line.
- **The corpus:** no vector. Neither verifier's reading changes, and `export --check` is the
  gateway's own command, tested in its own tests (§13). Open item 3 lists the vectors that a
  verifier reading the list would need.

### 13. Test obligations

Each holds on both kinds unless it names one.

1. **Left open.** A store holds a sealed session of S and a whole open one. With `--sealed-only`
   the export writes the sealed one alone. `leftOpen` names the open one with its count, head and
   both times as its receipts give them. `gateway verify --scope S --scope-export` over the export
   is `ok`. `export --check --scope-export` passes, with `leftOpen: 1`.
2. **Unchanged without the option.** The same store's export carries the open session, its manifest
   holds no `leftOpen`, and its verdict finds `unregistered-session` and observes `session-open`,
   not `ok`. The manifest is byte for byte what the release before writes.
3. **Empty.** With the option and no open session, `leftOpen` is `[]`. Without the option, it is
   absent.
4. **Sealed in the cut.** A session whose seal loaded is never named, whole or not. One that is not
   whole is carried or refused as today.
5. **A seal that does not load.** A seal line whose signature is changed keeps its session from
   being left open, and the export refuses, `open-not-whole`.
6. **Hand-over.** A session named by a hand-over record and a take-up line of either kind that
   load, with no seal, is left open. The export's registry holds neither line, and its verdict has
   no `handover-session-missing`. A hand-over record that does not load makes the export refuse,
   `open-not-whole`.
7. **A removal line.** A removal record naming an open session makes the export refuse,
   `open-not-whole`.
8. **Whole.** A hole in the indexes, and each of the three chain breaks (`prevSignature`, version, a
   key going back), make the export refuse, `open-not-whole`, with the option. Without it the
   session is carried.
9. **Of S, damaged or mixed.** An open session of S with a receipt file that fails orders 1 to 6
   refuses, `of-scope-unsigned`, with and without the option. One with a receipt of another scope,
   or of none, refuses, `of-scope-mixed`.
10. **Nothing passes.** An open session none of whose receipts passes orders 1 to 6 refuses,
    `open-unsigned`, with and without the option.
11. **The line.** One store reaches every reason of §7. Each count comes before any id, at most ten
    ids are given for a reason, in order, and then `and <n> more`. A store of 25 sessions under one
    reason prints ten. The exit status is 1, standard output is empty, and no directory is left.
12. **The dry run.** It makes no directory and no file, and `--out` beside it is refused. Its
    `refused` and `leftOpen` equal the export's refusal and manifest for the same cut. It gives every
    id, unbounded. It exits 0 where the export would refuse.
13. **`export --check`.** It refuses a `leftOpen` out of order, with a session twice, overlapping
    `sessions`, holding an item of another form, or without `scope`. It finds `left-open-held` for a
    directory that is there, and `left-open-named` for a registry line and for a removal line naming
    a listed session.
14. **An older reader.** The member set of the release before refuses a manifest holding
    `leftOpen`. A test holds a copy of that set, and the earlier release's binary is checked once
    by hand before the release.
15. **Successive exports.** A session left open at one cut and sealed before the next is carried by
    the next, and its receipt at `count − 1` has the earlier `headSignature`.
16. **PostgreSQL, one snapshot.** A seal committed after the snapshot leaves its session named. A
    receipt committed after the snapshot is not counted.
17. **PostgreSQL, sessions of no scope,** as Open item 1 is decided. Under the recommendation, a
    whole open session in the rows of no scope is left out and counted in `leftOpenOfNoScope`, and
    its id is in no file of the export. Without the option it refuses, `open-of-no-scope`. One in
    S's rows whose receipts carry no scope keeps refusing.
18. **PostgreSQL, what is read.** With the option, the export reads no payload of a left-open
    session and no receipt of another scope, counted through a relay as ADR-0093's test counts.
19. **Filesystem.** A seal appended after the registry was read leaves its session named.
20. **Usage.** `--sealed-only` without `--scope`, `--sealed-only` given twice, and `--dry-run` beside
    `--out` are each a usage error, exit 2.

### 14. Mutants

One each, in a copy, on the safeguards:

1. Leave open a session a loaded seal closes. Test 4 fails.
2. Leave open a session named by a seal line that does not load. Test 5 fails.
3. Leave open a session with a receipt file that fails orders 1 to 6. Test 9 fails.
4. Leave open a session whose chain breaks. Test 8 fails.
5. Leave open a session with a receipt of another scope or of none. Test 9 fails.
6. Keep a left-open session's hand-over line in the export's registry. Tests 6 and 13 fail.
7. Make `export --check` skip the directory check. Test 13 fails.
8. Leave a session out without naming it. Test 1 fails.
9. On the PostgreSQL kind, leave out a session of S's rows whose receipts carry no scope. Test 17
   fails.
10. Leave open sessions out without `--sealed-only`. Test 2 fails.

### Consequences

- Good, because a scheduled export of a serving store passes where every sealed session of S is
  whole, and `ok` keeps its meaning.
- Good, because each open session is named with what a consumer needs to follow it, and a damaged
  one still refuses.
- Good, because no verifier, corpus vector, receipt, seal, registry line or schema changes, and
  verifiers of two versions agree on `ok`.
- Good, because the refusal says why, in counts a job can read, and stays bounded.
- Bad, because `ok` over such an export is silent on the receipts the list names, and §3g's
  copied-key finding moves from the verdict to a name in the manifest.
- Bad, because the list is not signed. An edit that removes a name is not found from the export
  alone.
- Bad, because the refusal's line changes, and a job that parses it must change (§7).
- Bad, because a session no one seals is named in every export, for as long as its holder lives.
- Revisit when an export carries a signed statement over its manifest, when an instance can seal an
  idle session of its own, or when a verifier reads the manifest.

### Open items

1. **Open sessions of no scope.** A store on the PostgreSQL kind serves a source of no scope beside
   scoped sources. At every cut, a session `s-0042` of no scope holds three receipts and no seal.
   The options are:
   (a) keep refusing, as today, so no scheduled export of S passes while that source serves;
   (b) leave it out and name it in `leftOpen` with S's own sessions;
   (c) leave it out and name it in a second list;
   (d) leave it out and count it in the manifest, naming none (§6);
   (e) leave it out and count it in the summary alone.
   Options (b) to (e) each reverse ADR-0042 decision 7 for such a session, since it is unattributed
   (§6). Recommended: (d). ADR-0042 decision 10 has an export of S name a session only where the
   store shows it of S ("callers choose session ids"), and its summary already counts, and never
   names, a session of the rows of no scope (`passedOverUnnamed`). Options (b) and (c) would put
   ids of a source of no scope in S's export.
   Once sealed, a session of no scope is of none, and never of S's export, so a consumer of S has
   nothing to follow its name by. In S's own list it would break §5's cases, since it is never
   carried. The count still says, in a file the export carries, that the cut left out sessions that
   signed bytes alone do not show to be not of S. Its cost: the count moves with the load of the
   source of no scope, and decision 8 shows no such count today. If that is not acceptable, (e).
2. **A signed list.** The options are: (a) unsigned, as this record has it; (b) a statement of its
   own, under a new context, signed by the key in force, binding the scope, the list and the digest
   of the export's registry; (c) the list bound into ADR-0096's projection statement. Recommended:
   (a) in this release. The list relaxes nothing, and today's manifest, `sessions` and `scope`
   included, is not signed either. Option (b) would need the export to sign (on a key service, the
   sign permission), a new context, and a verifier that holds a statement it is told to require,
   since a removed statement reads as an export made without the option. Option (c) ties two records
   together: ADR-0096 writes its statement only where the operator journal holds a line.
3. **A verifier reading the list.** The options are: (a) `export --check` alone reads it, as this
   record has it; (b) `gateway verify --scope-export` and verify-ts also read it, through a new
   input naming the manifest, and report each named session as an observation and each
   contradiction as a finding. Recommended: (a). Each check against the list is a check of the
   export's files by their bytes, which `export --check` makes, and (b) changes both verifiers, adds
   an input that is not signed, and makes verifiers of two versions report differently. If (b) is
   chosen, the corpus needs four vectors: a named session that is absent (`ok`, an observation); a
   named session the store holds (a finding); a named session a registry line names (a finding);
   and the same store without the input (today's verdict).

### Not established

- Whether a filesystem listing made beside a writing gateway can list a receipt without the one
  before it. It is not measured.
- How many sessions of one scope a deployment holds open at a cut, and so how large the list grows.
- Whether an export by scope can hold a scoped action receipt (ADR-0054). SPEC.md says it holds
  none. If it could, one that cites a receipt of a session left open would find
  `citation-unresolved`, which fails closed.
- Whether any job parses today's four refusal sentences.

## More information

- Issue #841.
- ADR-0042 decisions 6 to 11 (attribution, the export by scope, sessions that hold nothing);
  ADR-0093 (what an export by scope reads on the PostgreSQL kind); ADR-0033 decision 4 (a session
  of one scope on the PostgreSQL kind); ADR-0036 (a session of one scope on every kind); ADR-0068
  and SPEC.md §3g (key admissions); ADR-0084 and ADR-0088 (hand-over records and take-up lines);
  ADR-0090 (`count` and `headSignature`); ADR-0096 (the projection of the operator journal).
- SPEC.md §3g, §4 ("A verdict by scope"), §5a ("An export by scope").
- Code: `go/export.go` (`cmdExport`, `writeExport`, `readExportManifest`, `checkExportAs`);
  `go/export_scope.go` (`exportSelection`, `holdingNothing`, `registryOfCut`, `removalsOfCut`,
  `sessionIDOfLine`); `go/scope_cut.go` (`attribute`, `cutOf`, `carriesOtherThan`);
  `go/verify.go` (`unregistered-session`, `session-open`, the chain); `go/store_pg_scopes.go`
  (`exportCutOf`, `scopeOf`); `go/store_fs.go` (`fsKind.snapshot`); `go/seal_open_pg.go`
  (`refusalSealHeldElsewhere`).
