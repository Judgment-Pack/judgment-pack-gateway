---
status: proposed
date: 2026-12-21
deciders: maintainer
---

# A signed record is acted on by one action key within its age, and a policy may require a resolved approval

> **Summary.**
>
> - **Decided by the maintainer before the build (gateway #379, #622):** three members of a tool's
>   decision policy, each off unless set, read from engine configuration version `67`
>   (`recordUseVersion`) and refused by name below it, as `requireSignedRecord` was at version 5:
>   `singleUse`, under which the first action key that acts on a signed decision record under the
>   tool takes it and every other key is refused before the write; `maxRecordAgeSeconds`, under which
>   a write is refused once the time the signed record states is older than that against the
>   gateway's clock; and `requireApproval`, under which a write needs at least one resolved approval
>   citation of a kind the policy names. A retry under the key that took a record is answered from its
>   first result exactly as before. Each refusal is one fixed sentence, before anything is sent.
> - **Chosen here:** the take is named by the platform, the tool and the record's digest; it is a file
>   of the store's action journal, `actions/used/<id>`, of no scope, written exclusively just before
>   the key's dispatch marker, after a mark in the key's own entry; nothing in the gateway removes
>   it, and a store rotation carries it. No receipt member: the members are in the policy's digest,
>   which `action.policy` already carries. On the PostgreSQL kind a write platform is refused at the
>   configuration's load, so none of the three is reachable there; no schema change.

## Context and problem statement

A decision policy (ADR-0011) holds a write to a runtime evaluation record, and `requireSignedRecord`
(ADR-0012) holds it to a record a trusted runtime key signed. Nothing holds how often, or how late,
one record may be relied on: a record that approved one refund admits the same refund under any
number of action keys, a year later as much as at once. And ADR-0063 resolves cited approvals but
leaves it to the requester whether to cite one: a tool cannot require one.

## Decision drivers

- The maintainer's decisions on #379 and #622 (above), not reopened here.
- No state in memory: a restart, and several instances on one store, see one take.
- A crash at any point sends the write at most once across every key, and never refuses the key
  that took the record its own answer.
- With none of the members set, and below version 67, behaviour, receipts and the store's
  contents are byte-identical to the engine before.
- A refusal names no directory, no record and no other key.

## Considered options

1. **Identity of a take.**
   - (a) **chosen**: `actionHash("record-use", {platform, tool, record})`, the record by
     `decision.recordDigest`: the exact bytes a trusted key signed (`requireSignedRecord` finds the
     record by its exact bytes), and the tool where the operator's policy names it.
   - (b) the binding's digest in place of the platform: rejected, since a binding repinned after a
     take (ADR-0073) would open every record again.
   - (c) the policy's digest beside it: rejected, since an edit of the policy would open every
     record again.
   - (d) the record's `trail` and `sequence`: rejected; they are the runtime's to number, and two
     trails can be signed under one key.
   - (e) the record alone, across tools: rejected; the maintainer decided per record and binding,
     and one decision may name two writes on two tools.
   - `singleUse` and `maxRecordAgeSeconds` are refused at the configuration's load without
     `requireSignedRecord`: an unsigned record is whatever a writer of the directory put there, who
     can write a fresh record, with a fresh digest and a fresh time, for each write.

2. **Storage and atomicity.**
   - (a) **chosen**, on the filesystem kind: the take is a file published as the journal publishes
     its records (staged, then linked exclusively, `errActionRecordExists` on a second), in
     `actions/used/`, one directory for the whole store. The link is the single point two instances
     or two keys contend on; the file system admits one.
   - (b) a lock file per record: rejected, a crashed holder's lock needs recovery that the exclusive
     link does not.
   - (c) the take inside the key's own entry, found by a scan: rejected, as no single name
     arbitrates between keys.
   - (d) in memory or per instance: excluded by the maintainer.
   - On the PostgreSQL kind a platform's `write: true` is refused at the configuration's load and
     `/act` answers 501 (`docs/postgresql-store.md`, "Not available with this kind yet"). The members
     are therefore unreachable there, and no table is added: a take there is designed with `/act` on
     the kind (a unique key on the take's id, its rows under forced row security, and the run-time
     role's grants).

3. **Ownership: what makes a take the key's own.** A key may be retried after a crash, and its
   entry may be retired by `gateway journal compact` and made again under the same name.
   - (a) **chosen**: a mark in the key's entry, `record-use.json`, holding the take's id and 16
     random bytes, written before the take; the take names the entry and the mark's nonce. A take is
     the key's own when its entry holds a mark with that nonce. An entry made again has no mark, or
     another nonce, and is refused: the record stays taken.
   - (b) the entry's name alone: rejected; a key whose entry was retired would act on the record a
     second time. A mutant of this kind is killed by `TestATakeIsTheKeysByItsMark`.

4. **Order.** The read-only checks, the age and whether another key took the record, run after the
   publisher policy and the named-grant check and before session admission, so a refused write
   admits no session and counts no delegation. They run only for a write that would be sent: a
   key's retained answer and its record of an uncertain dispatch are read before them, whatever the
   record's age. The take is written after admission, immediately before the dispatch marker: no
   marker is ever written without the take before it.

   | Crash after | What the store holds | The same key's retry | Another key |
   |---|---|---|---|
   | the mark | the key's reservation and mark, no take | takes the record with the mark's nonce, sends once | takes it first if it comes first, and the retry is then refused `policy-record-used` |
   | the take | reservation, mark, take | its own take: sends once | refused `policy-record-used` |
   | the dispatch marker | reservation, mark, take, marker | the uncertain dispatch, read back, nothing sent | refused |
   | the answer | the answered entry | answered from the first result | refused |

5. **What consumes.** A refusal before the take consumes nothing (the record's age, an admission
   refusal, a closed key). From the take on, the record is the key's: a write the executor never
   started, an uncertain answer and a failure leave it taken, and the key may retry; a reconciling
   request that closes the key after its take leaves it taken, so the record is burnt. A write that
   loses the race at the take may already have had a delegation counted (§11.5): that is a refusal
   after admission, as a lost dispatch-marker race already is.

6. **The dry-run.** It takes nothing, and reports what the write would be refused for: a record
   taken by any key, its own key's included, since a dry-run reads no key; a record too old or from
   later than now.

7. **Age.** From the record's `at`, RFC 3339 in UTC with `Z` (the runtime's form), against the
   engine's own clock, never the database's. A record that states no `at` in that form is refused
   `policy-record-age`. A record from later than the clock by more than the allowance the gateway
   gives tokens (30 seconds) is refused: a record is not made in the future. `maxRecordAgeSeconds`
   is an integer from 60 to 31622400 (366 days); below a minute clocks dominate, above a year a
   policy should not set the member.

8. **Scope.** A take is the store's, of no scope, so a scope's removal and a journal compaction
   leave it in place, and the take names the scope it was made under for the operator. A record
   cannot pass the ladder in two scopes, since its citations are one scope's receipts, and the
   refusal follows the consistency check, so a caller of another scope learns nothing from it.

9. **The receipt.** No new member. `action.policy` is the digest of the policy as configured, the
   three members included, so a receipt commits to them as it does to `bind` or `closed`, and
   receipts are byte-identical where the members are not set. Rejected: a member stating that the
   record was taken, since a verifier holding no configuration cannot check it, and both verifiers
   and the corpus would change for a claim that adds nothing to the digest.

10. **Retention, export, verification, rotation.** `gateway journal compact` skips `actions/used`
    as it skips the index and the scopes' journals. `gateway retain` and `/verify` do not read the
    action journal, and an export does not carry it (an export is verified, never served). `gateway
    store rotate` carries every take into the new store, holding a take already there to the same
    bytes, and refuses the rotation otherwise. A store restored from a backup taken before a take
    has lost it, as it has lost the key's entry (SECURITY.md, "Durable action identity").

11. **`requireApproval`.** A non-empty array of `"single"` and `"standing"`, none twice. The write
    needs at least one citation of a kind named, and every citation resolved (ADR-0063, step 16a):
    an unresolved citation never satisfies it, and citations are resolved only where the whole set
    resolves. A write of no approval-record directory, the gateway's for a write of none and the
    platform's own for a scoped one, is refused at the configuration's load: nothing could satisfy
    the policy. The refusal is checked after the policy's other checks, at `policy-approvals`; a
    dry-run reports it.

## Decision outcome

Chosen options 1(a), 2(a), 3(a) and the rest as above, because they keep one decision per record
and tool in a name both instances and a restart contend on, refuse every key but one before anything
is sent, and change nothing a receipt or a verifier reads.

### Refusals

| Step (`refusedAt`) | Code (ADR-0074) | Sentence |
|---|---|---|
| `policy-record-used` | `policy_refused` | the decision record was relied on already by another action key under this tool, and the tool's decision policy lets one action key alone act on a record |
| `policy-record-age` | `policy_refused` | the decision record is older than the tool's decision policy lets a write rely on |
| `policy-record-age` | `policy_refused` | the decision record states a time later than the gateway's clock, and a write does not rely on a record from later than now |
| `policy-record-age` | `policy_refused` | the decision record states no time it was made in the runtime's form, "at" in RFC 3339 in UTC, and the tool's decision policy bounds a record's age |
| `policy-approvals` | `policy_refused` | the tool's decision policy requires a resolved approval of a kind it names, and the request cites none |

Each is `400` as the policy's other refusals are, and enters the refusal journal's `/act` reasons
(ADR-0059) in both verifiers. A take or a mark that does not read refuses at `action-key`
(`action-journal-invalid`), and nothing is sent.

### Consequences

- Good, because a record is acted on once per tool even across instances and restarts, and a retry
  of the key that took it is answered as before.
- Good, because the members are off unless set and in the policy's digest.
- Bad, because whoever can write the store (its owner, root, the gateway's user) can delete a take
  and open a record again, and a store restored from an older backup has forgotten the takes since.
- Bad, because single use counts from when the policy sets it: a record acted on before is not
  known to have been.
- Bad, because a reload that removes `singleUse` and sets it again, or a platform renamed, opens a
  record again: a take is of the record, the platform and the tool, and the policy's own members are
  not what it is kept under.
- Bad, because the takes are never removed: neither `gateway journal compact` nor a scope's removal
  takes one, so `actions/used/` grows by one file for each record a key acts on, and an operator
  counts that growth with the store's other files.
- Bad, because a gateway below engine version 67 does not know the takes: a store it rotates does
  not carry them, and the records then open again in the new store.
- Bad, because the members do nothing on the PostgreSQL kind until `/act` is served there.
- Revisit when `/act` is served on the PostgreSQL kind.

## More information

SPEC.md, "§1.2a `policy`" and "`/act`: a scope, a dry-run and approvals";
`docs/design/engine-config.md`, `decisionPolicy`; `go/record_use.go`, `go/record_use_carry.go`;
tests in `go/record_use_test.go` and `go/record_use_carry_test.go`.
