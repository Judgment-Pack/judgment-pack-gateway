---
status: accepted
date: 2026-11-29
deciders: maintainer
---

# Receipts signed by a short-lived key that the key-service key admits

## Context and problem statement

Every receipt is signed through the configured signer (`go/store.go`, `stampInto`). With a key
service (ADR-0050, ADR-0053) that is one call to the service per receipt
(`go/key_service_signer.go`). At a few hundred scopes collected every few minutes, that is tens of
millions of HSM signatures a month (issue #647). The maintainer chose one of the options the issue
named: a short-lived signing key, held in memory, which the key-service key admits by a signed
statement. This record states that statement, how both verifiers read it, and what it gives up.

## Decision drivers

- SPEC.md §1.2 and §2: a receipt is checked offline. Its format does not change.
- ADR-0049: the sink acknowledges each receipt before `/acquire` answers it.
- ADR-0050 and ADR-0053: the key-service key is never held by the gateway.
- `sealOpenAtStart` (SPEC.md §3c), and several instances on one PostgreSQL database (ADR-0035).
- Fail closed: no admission means no signature.

## Considered options

- A Merkle or transparency-log seal over many receipts, signed once.
- A short-lived signing key admitted by the key-service key.
- Batch signing at the key service.

## Decision outcome

Chosen option: "a short-lived signing key admitted by the key-service key". It keeps every receipt
a single signed record in the format verifiers already read, and it costs one key-service signature
per instance per window.

### 1. Opt-in

`receiptKeyWindow`, an integer number of seconds from 60 to 3600, is a member of engine
configuration version 53 (`receiptKeyWindowVersion`, `go/receipt_keys.go`). An earlier version
refuses it by name. Without it, at any version, every receipt is signed by the configured signer as
before, byte for byte, and no admission is written.

- It is a whole-gateway setting, not one per source.
- It needs `signingKeyVersion`: the admitting key is a key-service key. With the seed alone it is
  refused at load.
- Where `receiptSink` is named, it needs `deliveryVersion` `"3"`, whose envelope names a kind
  (section 4).
- 3600 is the fixed bound. The member can lower it and never raise it.

### 2. The admission statement

At start, and before each window ends, the instance generates a key in memory, in the algorithm of
the key-service key: Ed25519, or P-256 (ADR-0053). The key-service key signs one canonical line:

```
{ "admissionVersion": "1", "kind": "key-admission", "keyId": <admitting key id>,
  "alg"?: "ES256", "admittedKey": <hex>, "admittedKeyId": <hex>, "instance": <hex>,
  "notBefore": <stamp>, "notAfter": <stamp>, "windowBound": <integer>, "signature": <hex> }
```

`signature` is made by the key-service key over `"judgment-pack-gateway/key-admission/1:"` followed
by `canon` of the record without `signature`, every other member kept. The context string is new,
so an admission is never read as a receipt, a seal or a rotation statement, and none of those is
ever read as an admission.

| Member | Form |
|---|---|
| `keyId` | the key id of the key-service key that signed the statement |
| `alg` | `"ES256"` exactly when the admitting key is a P-256 key. The admitted key is of the same algorithm |
| `admittedKey` | the short-lived public key: 64 lowercase hexadecimal characters, or 66 for a compressed P-256 point |
| `admittedKeyId` | its key id (SPEC.md §1.2, §1.5) |
| `instance` | 32 lowercase hexadecimal characters drawn when the process starts, the same for every admission that process makes |
| `notBefore`, `notAfter` | `YYYY-MM-DDThh:mm:ssZ`, with `notBefore` before `notAfter` |
| `windowBound` | the configured `receiptKeyWindow`, from 1 to 3600 |

### 3. Verification (SPEC.md §3g)

A receipt whose `keyId` names no key the walk reached (§1.4 order 3) is looked up among the
store's admissions. An admission loads only when all of these hold:

- it holds its form;
- its `keyId` names a key the walk reached (the pin, or a key a followed rotation reached);
- its `alg` is that key's algorithm;
- its signature verifies under that key;
- `admittedKeyId` is the key id of `admittedKey`;
- `notAfter − notBefore ≤ windowBound ≤ 3600`.

The receipt passes order 3 only through an admission that loads, names its `keyId`, and covers its
`servedAt`: `notBefore ≤ servedAt < notAfter`. Order 4 then verifies the receipt under
`admittedKey`.

- **Refusals.** A receipt that no admission covers is `key-mismatch`. So is a forged admission
  (another signer), and so is a key id that two admissions name with different keys. The set of
  statuses does not change.
- **Where the admitted key sits.** For the chain rule of §1.4, and for every rule that orders keys
  by the walk (a removal record's key, a seal's key), the admitted key stands at the place of the
  key that signed its admission. A session that renews its key, or that several instances mint
  into, keeps one place in the walk.
- **What the admitted key cannot sign.** It verifies receipts and nothing else. Seals of every
  form, rotation and continuation statements, store continuations, removal records, descriptor
  statements and journal entries are read only under keys the walk reached, as before.
- **Both verifiers.** `gateway verify` (`go/receipt_admission.go`) and verify-ts
  (`verify-ts/src/admission.ts`) both read `<root>/key-admissions.jsonl`. The corpus cases
  `corpus/v3/stores/v3-admission-*` hold both to the same verdicts.
- **At start, and in the commands that hold a store to its key (ADR-0050).** The check that
  refuses a store whose series begins with a receipt under a key the walk did not reach reads that
  first receipt through the store's admissions, by the same rule: it is the store's own only where
  an admission loads under the keys the walk reached, names the receipt's `keyId` as
  `admittedKeyId`, and covers the receipt's `servedAt`. No clock is read, so a gateway that scales
  to zero starts again over receipts whose windows have ended. Each kind is read by its own loader:
  the filesystem kind's `key-admissions.jsonl`, the PostgreSQL kind's documents of no scope, which
  every scope's view shares (`gateway store rotate-key` reads them in its own transaction). Any
  other `keyId` the walk did not reach refuses with the same message as before, and a registry
  record is never read through an admission (#676).

### 4. Where an admission is stored and sent

- **Store.** The filesystem kind appends the line to `<root>/key-admissions.jsonl`, and syncs the
  file and the directory, before the first receipt the key signs. The PostgreSQL kind keeps it as
  the document `key-admission.<admittedKeyId>` of no scope, made once.
- **Key ids.** An admitted key id already in the store is never admitted again. On the PostgreSQL
  kind the document is made only where none is there, so two instances cannot take one key id.
  On a collision the instance draws a new key.
- **Sink.** Where `receiptSink` is named, the admission is delivered as a deliveryVersion `"3"`
  envelope of kind `"key-admission"` carrying `admission`. The sink must acknowledge it before the
  first receipt it admits is signed. An admission the sink does not acknowledge admits nothing: its
  key signs nothing, and the call that needed it is refused where no other key covers it. The key is
  kept aside, and the next try delivers the same admission again rather than draw, sign for and
  write another. It is dropped once its window ends, and at a failed start.
- **`GET /publickey/admission/{keyId}`** answers the admission line that admits `keyId`, with no
  token. The filesystem kind answers from an index of the file, read once at the start and kept as
  the instance writes, never from the file per request. The PostgreSQL kind reads the one document.
  The route is exempt from the request limits, as `/publickey` is, only where the mode is on. A consumer that checks one receipt at a time (ADR-0052) fetches it beside the key history.
  `404` means the store holds no admission for that key id.

### 5. Renewal, fail closed, retirement

- **Renewal.** A key is used for receipts whose `servedAt` its window covers. Its `notBefore` is 30
  seconds before the admission, so that a receipt whose `servedAt` was stamped as its call began is
  still covered. The window still counts from `notBefore`, so only the window less those 30 seconds
  lies ahead of the admission: the usable window. Once a quarter of the usable window or less
  remains, the next key is admitted. The old key keeps signing receipts whose `servedAt` it covers
  until its `notAfter`. Its window and the next one overlap, so no receipt falls between two
  windows.
- **How fast admissions grow.** One admission is made every three quarters of the usable window:
  about one per instance per window. At 3600 seconds that is one every 2678 seconds or so, 1.3 a
  window. At the 60-second minimum, where the leeway takes half the window, it is one every 22.5
  seconds, 2.7 a window. Every
  admission stays in the store (`key-admissions.jsonl`, or one document each on the PostgreSQL
  kind), so the store holds one more line per instance per window, for as long as the store is
  kept. Nothing compacts them yet: dropping the admissions that no kept receipt names is follow-up
  work. Readers bound what they keep: `gateway verify` and seal-open read and check them once per
  run and keys, and verify-ts charges the file to its budget, as it does every file it reads.
- **Fail closed.** Where no admitted key covers a receipt's `servedAt`, the store tries one new
  admission. If that fails (the key service, the store write or the sink), nothing is signed and
  `/acquire` is refused with the signer's fixed sentence. An instance whose window ends without a
  new admission stops signing. After a failure the next try waits: one second, doubled with each
  failure, up to 30 seconds and a sixteenth of the window. Meanwhile a receipt the current key
  covers is still signed by it, and one it does not cover is refused. While the current key covers
  receipts, the next is admitted by one call without holding the ring's lock, so the other receipts
  are not held up by the key service, the store or the sink.
- **Retirement.** The private key never touches disk. It is dropped when it is retired: once its
  `notAfter` passes, when its admission cannot be written, when a third key is admitted, and when
  the gateway stops. A key is dropped only once the signatures already under way with it are made;
  a signature asked of it after that is refused, as for no admitted key. Dropping overwrites the bytes the gateway holds where Go lets it: the Ed25519
  key, and the words of the P-256 scalar. Go gives no guarantee that no other copy remains in
  memory: the standard library's own form of a P-256 key, or a copy the runtime made. So what this
  record claims is that a retired key is dropped and not kept, not that every copy of it is erased.

### 6. Seals, `sealOpenAtStart` and the other statements

Seals of every form, rotation and continuation statements, key-history entries, store
continuations, removal records, descriptor statements and the operator journal are still signed by
the key-service key. `gateway seal-open` and a start with `sealOpenAtStart` read an earlier
process's receipts through that process's admissions in the store. They seal the session with the
key-service key, as every seal is sealed. A dry-run receipt (§1.2c) is still signed by the
key-service key. `/publickey` still answers the key-service key, never a short-lived one. An export
(`gateway export`) carries the admissions as `store/key-admissions.jsonl`, so an exported store
verifies as the store does. An export by scope (`--scope`) also attributes receipts through them,
and carries only the admissions whose `admittedKeyId` a receipt of its sessions names: an
admission of a key that signed only another scope's receipts is left out.

### 7. ADR-0050 and ADR-0053: what is held

ADR-0050 says "the gateway never holds the private key". That stays true of the key-service key: it
never leaves the service. It is no longer true of every key that signs a receipt. With
`receiptKeyWindow`, the gateway holds a receipt key in memory, for at most its window and, in the
overlap, at most two such keys.

### 8. Several instances on one PostgreSQL database (ADR-0035)

ADR-0035 decision 8 says that every instance on one database signs with one key under one
authority. With `receiptKeyWindow` that key is the key-service key. The start still compares that
key's id with the live instances' rows. Each instance admits short-lived keys of its own, each
named by its `instance` and its `admittedKeyId`. One instance has one ring: the store of no scope
and every scope's view sign through it, as they sign through the one key-service key. Receipts that several instances mint into one
session are under several admitted keys, and the chain rule (section 3) places all of them at the
key-service key's place.

### 9. What this gives up

- **A process that is taken over can sign receipts while it holds a key.** Anything that controls
  the gateway's memory can sign receipts with the key it finds there.
- **The window bounds `servedAt`, not when a receipt was signed.** A verifier admits a receipt whose
  `servedAt` falls inside an admission's window. A key copied out of memory can still sign receipts
  dated inside that past window long after the window closed. Zeroing the key does not undo the
  copy. Only the seal registry catches such receipts (§4: an unregistered session, a count beyond
  its seal, a rolled-back tail). A consumer that checks receipts one at a time cannot.
- **The key-service key itself is never exposed.** A copied short-lived key cannot sign seals,
  rotations or admissions.

### 10. The witness, and receipts carried into the dialect

- **The witness.** Not affected. A witness statement is signed by the seed and stays Ed25519
  (SPEC.md §1.5, §8.3). A receipt's `witness.keyId` names the witness's key, never the receipt's.
- **The dialect: a known limit.** The specification's dialect checks a receipt carried into a
  preparation under the one `publicKey` of its input profile (judgment-pack-spec `spec/dialect.md`
  §5, check 2; its §2.3 says "A profile names one key"). A receipt signed by an admitted key is
  therefore `acquisition-invalid` there. That is a refusal, never an acceptance. A gateway whose
  sources a preparation reads keeps per-receipt key-service signing: it leaves `receiptKeyWindow`
  out. A specification change that carries admissions into a preparation is filed apart. This
  record changes nothing in the specification.

### 11. Posture

With the member, `/posture` gains the line `receipt-keys`, after the key service's line:
"receipts are signed by short-lived keys the key-service key admits, each for at most N seconds",
followed by the current window, `notBefore` to `notAfter`. Without the member there is no such
line, so the report is the one it was. `gateway posture --config` reads no signer, as before, and
reports neither line.

### Consequences

- Good, because a key-service signature is made once per instance per window instead of once per
  receipt.
- Good, because the receipt format, the seal forms and the verdict statuses are unchanged. A store
  written without the member verifies byte for byte as before.
- Bad, because a receipt is no longer checkable with the pinned key alone. It needs its admission.
- Bad, because receipts under the mode cannot be carried into a dialect preparation until the
  specification carries admissions.
- Revisit when the specification's dialect carries admissions, or when a key service offers batch
  signing at the same protection level.

## More information

SPEC.md §1.3, §1.4, §3g, §6, §6a. ADR-0035, ADR-0049, ADR-0050, ADR-0052, ADR-0053, ADR-0055.
Issue #647.
