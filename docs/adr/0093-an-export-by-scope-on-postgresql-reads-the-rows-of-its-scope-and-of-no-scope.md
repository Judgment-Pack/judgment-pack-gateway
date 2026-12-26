---
status: proposed
date: 2026-12-25
deciders: maintainer
---

# An export by scope on the PostgreSQL kind reads the rows of its scope and of no scope

> **Summary.** On the PostgreSQL kind, `gateway export --scope S` reads the series, entries and
> blobs of S's rows and of the rows of no scope, and no other scope's. The material of no scope
> (the registry, the removal records, the journals, the key history, the documents of no scope)
> is read whole, as before. One thing of other scopes is still read: for each sealed session the
> registry names that S's rows and the rows of no scope do not hold, the export asks, by name
> alone, whether another scope's rows hold its series, and attributes it to another scope where
> one does. So it reads S's rows in full and, of other scopes, series names alone; what still
> grows with the whole store is that read, with the sessions other scopes hold sealed (not their
> receipts), and the material of no scope. The manifest and the files are unchanged for a store
> whose rows are as the gateway writes them. `passedOverUnnamed` counts only the rows of no scope. The filesystem kind is
> unchanged. Amends ADR-0042 decision 10, ADR-0033 decision 6 (for an export by scope), SPEC.md
> §5a, `exportSelection` (`go/export_scope.go`) and `exportCut` (`go/store_pg_scopes.go`).

## Context and problem statement

`exportCut` (`go/store_pg_scopes.go:399`) reads, in one snapshot, every recorded scope's rows:
for each row scope `SELECT name FROM gateway.series` (line 442), `SELECT series, name FROM
gateway.entries` (line 458) and `SELECT name FROM gateway.blobs` (line 465). `exportSelection`
(`go/export_scope.go:45`) then reads the bytes of every receipt of every series of the store
(lines 97–118), attributes each session by what is signed (`cutOf`, `go/scope_cut.go:228`;
ADR-0042 decision 6), and refuses on any session it cannot attribute (line 124). So an export of
one small scope costs a read of every receipt of every scope, and grows with the whole store
(#828). An export by scope of a large store is the case that matters: one adopter's scope is
exported while the others go on growing.

The direction is decided: an export by scope reads only the rows of the scope it exports and the
rows of no scope. This record settles which reads narrow, what today's whole-store attribution
catches that the narrowed read does not, what still keeps or finds each of those, what the
summary and the manifest say, and where the source does not support the direction as stated.

## Decision drivers

- An export by S costs what S holds, plus the material of no scope, not what the whole store
  holds.
- No session of S is silently left out of S's export where the store, as the gateway writes it,
  holds it.
- No refusal that protects S's export is dropped without saying what keeps the case from
  happening, or what still finds it.
- The manifest, the files and both verifiers stay as they are.

## Considered options

- **A. Read S's rows and the rows of no scope; for the sealed sessions neither holds, probe the
  other scopes' series by name.**
- **B. Read S's rows and the rows of no scope alone; take every sealed session neither holds to
  be of another scope.**
- **C. Keep the whole-store read, paged** (#826 alone).

## Decision outcome

Chosen option: "A", because it reads no receipt, payload or entry of another scope, and still
refuses an export of S where the registry seals a session that no row of the store holds and no
removal record explains, which B would pass silently. C keeps the cost proportional to the whole
store.

The export of S reads S's rows in full and the rows of no scope in full. Of every other scope it
reads the names of series alone, and only the names the registry's seals give: no entry, receipt,
payload or blob of another scope.

### 1. What is read

In one snapshot (`pgReadSnapshot`, as today), with each read under the row security of the row
scope it reads:

| Read | Before | After |
|---|---|---|
| `gateway.series` | every row scope | S's row and the row of no scope |
| `gateway.entries` (names, then bytes through `cut.entry`) | every row scope | S's row and the row of no scope |
| `gateway.blobs` (names, then bytes through `cut.blob`) | every row scope | S's row and the row of no scope |
| the registry, the removal records, the operator journal and the other journals, the key history, the documents of no scope | whole | whole, unchanged |
| other scopes' series | every row, with its entries | names only, for the sealed sessions of §2, one statement per recorded scope |

A session's series is in one row scope (`gateway.series` has its primary key on `name`), and an
entry's row scope is its series' (the key from `(scope, series)` to `gateway.series (scope,
name)`), so reading S's series reads all of S's entries. The refusal "two scopes hold one
series' name" (`store_pg_scopes.go:449`) stays among the rows read; the primary key already makes
it unreachable.

What an export of S still reads that grows with the whole store, and not with S:

- the names of other scopes' series, which grow with the sessions other scopes hold sealed, one
  name a session, and not with their receipts;
- the material of no scope: the registry, the removal records and the journals are read whole by
  every export, by scope or not. Paging those reads is #826's.

### 2. Attribution of what is not read

`cutOf` iterates the holdings it was given and the registry's seals the holdings do not cover.
Given S's and none's holdings alone, every sealed session of another scope would reach
`attribute` with no holding (`scope_cut.go:139`). A seal that names its scope by an unsalted
digest is attributed from the seal, as today. A salted seal (ADR-0042) and a seal in §3's form
(no scope) are not, and would read as unattributed and refuse every export by scope. So:

1. The export collects the sessions the registry seals that S's rows and the rows of no scope do
   not hold, and, for each other recorded scope, asks `SELECT name FROM gateway.series WHERE
   scope = $1 AND name = ANY ($2)` in the same snapshot. It reads no entry and no blob there.
2. A sealed session whose series another scope's rows hold is **held in another scope's rows**,
   a new state of `attribute`, and is of another scope, except where its seal names S by an
   unsalted digest. That case refuses the export, naming the session, as a session of S the
   export cannot read from its own rows.
3. A sealed session no row of the store holds is attributed as today: by its removal record, by
   a keyed removal record's scope (SPEC.md §3i), by an unsalted digest, and otherwise
   unattributed, which refuses the export.

This is the one read of another scope's rows: series names, for the sealed sessions of other
scopes, whose ids the registry already gives the export. It reads nothing those sessions hold. It
grows with the number of sessions other scopes hold sealed, and not with their receipts. Option B
reads none of it, at the cost named above.

### 3. What the whole-store attribution caught, and what keeps or finds it now

| Case | Before | After | What keeps it from happening, or still finds it |
|---|---|---|---|
| A receipt of S held in another scope's rows: a series of T whose receipts carry S | read, attributed to S by its signed scope, exported with S (or refused as mixed) | not read; the session is of another scope by §2, or unseen where it is open; S's export leaves it out and says nothing | Keeps: row security is enabled and forced on every scoped table, so a run-time transaction writes only rows of the scope it set; the scope a receipt carries and the store view it is written through both come from the source's spec (ADR-0033 decision 4: `scope: spec.scope`, `go/serve.go:2438`, and the view of `spec.scope`); an entry is inserted only into a series of its own row scope (`go/store_pg.go:1079`, `errPgSeriesNotOfScope`); no command of the migration login writes an entry (a rotation starts the new database empty). Only SQL the owner writes by hand places one there. Finds: `gateway export` of the whole store, then `gateway verify --scope S` over that export, which attributes by signed bytes (ADR-0042 decision 6); its sessions of S and those of S's export differ by the misplaced session. |
| A session of another scope's rows that is unattributed | refuses S's export | does not refuse S's export | Nothing of it is in S's export. Finds: `gateway export --scope T` refuses it, and `gateway verify --scope T` names it, as today. |
| A session of another scope's rows that holds nothing | counted in S's `passedOverUnnamed` | not counted in S's export | Finds: T's export names it in `passedOver`, as today. |
| One blob name in S's rows and T's rows with different bytes | refused (`store_pg_scopes.go:514`) | not compared; S's export reads S's row | Keeps: a blob is named by the digest of its bytes. Finds: `gateway verify` over each export holds each payload to the digest its receipt names (`artifact-mismatch`, `go/verify.go:1603`). |
| A sealed session of S that no row holds and no removal record explains | refused, unattributed | refused, unattributed (§2.3) | unchanged |

### 4. The filesystem kind

Unchanged. A filesystem store has no rows: the export reads every session directory and
attributes by signed bytes, as before.

### 5. What the summary and the manifest say

- The manifest and every file are the same for a store whose rows are as the gateway writes them:
  the same sessions are of S, the same artifacts, the same registry lines. No manifest member is
  added.

  *Amended by ADR-0098 (#841):* this holds of an export made without `--sealed-only`. With it,
  the manifest carries `leftOpen`, and `leftOpenOfNoScope` where it is not 0; neither is signed,
  and no verifier reads them.
- `passedOver` is unchanged: it names a session that holds nothing in S's row.
- `passedOverUnnamed` counts the sessions that hold nothing in the rows of no scope alone. Another
  scope's empty series is not read, so it is not counted. SPEC.md §5a ("a series of another
  scope's row, or of no scope, is counted") and ADR-0042 decision 10 change to say so. The
  member stays absent where it would be 0.
- `sessions`, `files` and `keyId` are unchanged.

The summary is printed on stdout and read by no verifier; the change is to the command's
behaviour, not to a format either verifier reads.

### 6. A payload shared by name across scopes

`gateway.blobs` holds a payload once per scope, under its digest. S's export reads it from S's row,
and from the row of no scope where only that row holds it, as `cut.blob` reads today but over
those rows alone. A row of the same name in another scope is not read or compared (§3). From
schema version 13 a receipt's payload is in its own row scope by a foreign key (`(scope,
payload)` to `gateway.blobs (scope, name)`), so a payload a receipt of S names is in S's row;
before it, the payload was put through the same view as the receipt.

### Consequences

- Good, because an export by S reads no receipt or payload of another scope, and its cost is S's
  rows, the rows of no scope, and one names-only probe per recorded scope.
- Good, because the files and the manifest do not change, and no verifier, corpus vector, receipt,
  seal, registry line or schema changes.
- Bad, because the export now takes the row a series is held in as evidence that a session is not
  of S. The gateway's writes cannot place a series in another scope's rows, but the database's
  owner can, and S's export would then leave that session out without saying so. Only a whole
  export verified by scope finds it.
- Bad, because an export of S no longer refuses over another scope's damage, and no longer counts
  another scope's empty series. A caller that read S's export as a check of the whole store loses
  that check.
- Bad, because an export of S still grows with the whole store in two reads: the names of other
  scopes' series, with the sessions they hold sealed (one name each, no receipt), and the
  registry, the removal records and the journals, read whole.
- Revisit when a command of the migration login writes entries, or when a store's rows can be
  written other than through the view of a receipt's scope.

### Not established

- The probe's cost on a store with many scopes: it is one statement per recorded scope, each an
  index probe of the names the registry gives. It is not measured.
- Whether a seal in §3's form (no scope) over a series another scope's rows hold occurs in a store
  any release wrote. Before, it was attributed from the receipts (`attribute`, the `sealed` case);
  after, it is of another scope by its row alone.
- Whether any caller reads `passedOverUnnamed` as a count of the whole store's empty series.

## More information

- Issues #828 (this record), #826 (paged export reads and the schema 18 index on `entries`), #816
  (sessions that hold nothing).
- ADR-0033 decisions 4 and 6, ADR-0042 decisions 6, 8 and 10 (amended), ADR-0094 (retain's
  bounded read).
- SPEC.md §5a, "An export by scope" (amended); `docs/postgresql-store.md`, the table of what a
  refused request leaves (amended with the summary).
- Code: `go/export_scope.go` `exportSelection`, `holdingNothing`; `go/scope_cut.go` `attribute`,
  `cutOf`; `go/store_pg_scopes.go` `exportCut`.
