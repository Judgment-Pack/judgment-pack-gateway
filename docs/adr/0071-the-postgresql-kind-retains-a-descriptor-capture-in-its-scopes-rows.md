---
status: proposed
date: 2026-12-04
deciders: maintainer
---

# The PostgreSQL kind retains a descriptor capture in its scope's rows

## Context and problem statement

A bindingVersion 2 or 3 MCP binding pins the tool descriptors it was connected with:
`gateway connect` captures the server's `tools/list`, retains the snapshot and a statement the
gateway signs over it (context `judgment-pack-gateway/descriptor-statement/1:`), and writes
`operationDescriptors` and `descriptorStatements` (engine version 12) naming both by digest. Each
acquisition reads them again, checks them, and names them in the receipt's `descriptorProvenance`
(SPEC.md §9; docs/design/tool-descriptors.md).

The filesystem kind keeps the pair under `<store>/artifacts/`. The PostgreSQL kind (ADR-0031)
refused all of it by name, `storage-kind-unsupported`: `descriptorStatements` at the load, a
capture by `gateway connect`, and descriptor provenance at the start. A deployment with no
persistent disk, which needs the PostgreSQL kind, could therefore connect a bindingVersion 2 MCP
binding only with `gateway connect --no-descriptors`, and so serve no pinned snapshot (#681).

## Decision drivers

- Every check the filesystem kind makes of a capture is made on this kind too; a refusal is never
  turned into a pass.
- A capture belongs to its platform's scope (ADR-0033), as the receipts that name it do, held
  apart by the database's forced row security.
- No public contract moves: no engine version, no record form, no export manifest form; the
  filesystem kind's behaviour and on-disk form unchanged.

## Considered options

1. Keep the capture in the kind's blobs (`gateway.blobs`), in the rows of the platform's scope.
2. Keep it as documents under a key of its own, as ADR-0068 keeps key admissions.
3. Keep it beside the configuration on disk.

## Decision outcome

Chosen option: 1.

1. **Where the capture lives.** `gateway connect` (and `gateway connect --replace`, for one
   operation or for each operation a binding with taxonomies enables) retains the snapshot and the signed statement in the kind's blob
   space, by the same digest names the filesystem kind gives its artifact files (`sha256:<hex>`),
   in the rows of the platform's scope: the scope row `scope:<id>` for a platform with `scope`,
   `none` for one without. The scope identifier is recorded before the rows are written, as for
   every scope. The run-time role cannot change or delete a blob row, so a capture, once retained,
   is changed only by the database owner. The bytes are those the filesystem kind writes; no
   document key is added. Option 2 was the brief's model; blobs were taken instead because a
   capture is content-addressed bytes like a payload, the run-time role holds blobs immutable, and
   an export carries blobs as `store/artifacts/` already, so the export manifest is unchanged.
   Option 3 would need a persistent disk.

2. **The start.** A gateway over a kind other than the filesystem one at a path reads each
   source's retained capture from its scope's rows before it serves, under the keys the registry's
   walk reached, and refuses the start, naming the source, where a snapshot or statement is
   missing (`descriptor-provenance-missing`) or does not verify (`descriptor-provenance-mismatch`:
   bytes not their digest's, or a statement this gateway did not sign for the source, its binding
   and its endpoint), each with the recapture: `gateway connect --replace` of the platform. A
   capture in another scope's rows is not read: it is missing. A re-read that adds a platform holds
   it to the same check. The filesystem kind keeps its existing behaviour: it refuses such a source
   at its first acquisition.

3. **Each acquisition** reads the capture again from the scope's rows (bounded as on disk: the
   statement and snapshot bounds hold) and refuses before the source runs, as on the filesystem
   kind. `gateway seal-open` judges a receipt's provenance against the session's scope's rows.

4. **Lifecycle.** An export of the whole store carries every blob the kind holds, the capture
   among them, as artifacts. An export by scope carries only the artifacts its scope's receipts
   name, so it carries the capture once an acquisition's receipt names it as its provenance, and
   not a capture no acquisition has used yet. `gateway export --check` verifies the provenance from
   the artifacts carried. `gateway store retain` removes the result payloads of acknowledged
   sessions: a payload blob nothing else in the scope's rows names is deleted, and where its digest
   is that of a capture's snapshot or statement (a result whose bytes are the capture's), the
   capture goes with it. The outcome fails closed: the source then refuses, at the start or at the
   next acquisition, until `gateway connect --replace` captures it again. `gateway store remove-scope`
   removes the capture with the scope's other rows; a platform of that scope left in the
   configuration then refuses the start until it is captured again. `gateway store rotate` begins an empty store on either kind and carries no
   capture: a source with provenance refuses until `gateway connect --replace` captures it again
   (on this kind at the start, on the filesystem kind at the first acquisition). `gateway store
   rotate-key` leaves the rows; the statement's key stays reached by the walk. `gateway journal
   reset` touches only refusal journals.

5. **A historical state stays historical.** A platform whose `operationDescriptors` is set and
   whose `descriptorStatements` is not serves its snapshot and its receipts carry no descriptor
   provenance, on both kinds, as before. No engine version is added for this decision.

### Consequences

- Good: a deployment with no persistent disk connects and serves a bindingVersion 2 or 3 MCP
  binding with its pinned snapshot and descriptor provenance, a passthrough binding (ADR-0070)
  included.
- Good: one scope's capture is not readable from another's rows, and a scoped export carries its
  own scope's capture only, once a receipt of the scope names it.
- Neutral: the capture is in the database's own files until the server's vacuum after a removal,
  as every removed row is (postgresql-store.md, "Removing one scope identifier's rows").
- Bad: a store rotation still leaves the platform to be captured again, as it does on the
  filesystem kind.

## More information

- Issue #681; ADR-0031 (the kind), ADR-0033 (scope identifiers), ADR-0050 (the walk's keys),
  ADR-0070 (passthrough headers); docs/postgresql-store.md, "Descriptor captures";
  docs/design/engine-config.md, `descriptorStatements`.
