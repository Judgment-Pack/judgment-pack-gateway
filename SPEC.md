# Gateway specification

The gateway is the **open-source implementation** of the trustworthy-input-acquisition
line ([judgment-pack-evaluator-experiments](https://github.com/Judgment-Pack/judgment-pack-evaluator-experiments),
ADR-0002). It reuses the inline attestation format unchanged and adds exactly one
mechanism on top: a **sealed session registry** that closes the two residuals the
inline verify cannot catch on its own.

**This document is normative for receipt versions 2 and 3.** Version 3 (§1.2a)
adds to version 2 and changes nothing version 2 states: a receipt signed under
version 2 means afterwards exactly what it meant before, a version 3 verifier
verifies a version 2 store unchanged (§1.4), and the seal (§3) is the same record
under both. It began by deferring the
format to the acquisition-proxy
([`acquisition-proxy/SPEC.md`](https://github.com/Judgment-Pack/judgment-pack-evaluator-experiments/blob/main/acquisition-proxy/SPEC.md)),
which specifies version 1. Version 2 **diverges** from it: receipts and seals are
Ed25519 signatures rather than HMACs, the chain link is `prevSignature` rather than
`prevHmac`, and a receipt carries a `keyId`. A version 1 receipt does not verify
here, and is not accepted — the research artifact keeps its format, this gateway
owns the one that gets deployed and independently implemented.

The reason for the divergence is the property version 1 could not have: verifying an
HMAC requires the key that mints it, so "an independent party can check this" was
never true of version 1. See §5.

**It is normative too for the witness statement (§8), version 1:** a record of another
kind, which a gateway run by a party other than a decision trail's operator signs over the
runtime's audit checkpoints. It is not a receipt, nothing in §1 to §7 changes for it, and
no receipt verifier reads one.

**It states too the connection grant record (§10), version 1:** what the connection custody
keeps of the standing provider authorization behind each connection. It is not a receipt, it is
not signed, nothing in §1 to §9 changes for it, and no verifier reads one.

**It is normative too for delegated authority (§11):** the gateway as the enforcing host of
spec RFC 0030 (a Draft), the credential it binds to a delegation, the admission of each call made
under one, and the `delegation` and `reconciler` members a receipt then carries. A gateway
configured without it, and every call made under no delegation, are as before, receipts byte for
byte.

**It is normative too for the continuity statement (§3b), version 1:** the pair of
registry lines by which a gateway rotates its signing key, which a verifier follows from
the key it pinned. A registry that holds none is read exactly as before.

**It is normative too for the key admission (§3g), version 1,** from engine configuration version 53:
the statement by which the gateway's key admits a short-lived key that signs receipts. A store that
holds none is read exactly as before, and the receipt's form does not change.

**It is normative too for a second signature algorithm (§1.5), ECDSA P-256 (`ES256`),** from
engine configuration version 40: the member `alg` by which a record names it, and its key, key id
and signature. A record an Ed25519 key signs is unchanged by it, byte for byte.

## 1. The format

Everything a signature depends on is stated here. An earlier revision of this
document declared itself normative for version 2 while still deferring the base
format to the acquisition-proxy specification — which specifies version 1. A
clean-room second implementation had to reconstruct the canonical form, the
receipt schema, `keyId` derivation, the store layout and the registry file form
from `corpus/` by inspection, because none of it was written down. That is the
defect this section exists to close.

### 1.1 Canonical form (`canon`)

`canon` maps a value to the exact bytes that get signed. Two implementations that
canonicalize differently disagree about *every* receipt, so this is stated
exhaustively.

**Domain.** Objects, arrays, strings, integers, `true`, `false`, `null`. Anything
else is **refused**.

- **Numbers are integers only**, within ±(2⁵³−1). A float *literal* is refused
  even when integer-valued: `1.5`, `1.0` and `1e2` are all outside the domain.
  `-0` is accepted and emitted as `0`.
- **Strings** must be encodable UTF-8. A lone surrogate is refused.
- **Duplicate member names are refused.** A document two conforming parsers read
  as two different values has no place in a format whose purpose is that two
  parties agree on which bytes were signed; last-wins and first-wins are both
  defensible, they disagree, and the disagreement is silent.

**Output.**

- Object member names are ordered by **Unicode code point** — *not* by UTF-16
  code unit. The two disagree on any name outside the BMP, and RFC 8785 (and the
  judgment-pack runtime's own `internal/jcs`) specify the UTF-16 ordering, so an
  implementer reaching for an existing JCS package gets this wrong.
- Array order is preserved, never sorted.
- Compact: no whitespace anywhere.
- Raw UTF-8. Non-ASCII is **not** `\u`-escaped, and `<`, `>`, `&` are **not**
  escaped (Go's `encoding/json` escapes them by default). The solidus is not
  escaped.
- Escapes are `\"`, `\\`, and the short forms `\b`, `\f`, `\n`, `\r`, `\t`.
  Other C0 controls take `\u00xx` with **lowercase** hex. `U+007F`, `U+2028` and
  `U+2029` are emitted raw.

### 1.2 The receipt (version 2)

A receipt is a canonical JSON object. Every member is required.

| Member | Type |
|---|---|
| `receiptVersion` | the **string** `"2"` (not the integer) |
| `sessionId` | a flat token (§3a) |
| `callIndex` | integer, `0`-based, contiguous within a session |
| `prevSignature` | the previous receipt's `signature`; `null` at `callIndex` 0 |
| `source` | operator-configured source name |
| `argumentsDigest` | `"hmac-sha256:" + hex`, keyed and therefore **opaque to a public verifier** — but deterministic per arguments under one key, so argument *equality* across receipts is observable to any party able to invoke `/acquire` (§5) |
| `resultDigest` | `"sha256:" + 64 lowercase hex` over the retained artifact bytes |
| `servedAt` | timestamp string |
| `authority` | operator-configured authority label |
| `keyId` | `sha256(public key, 32 raw bytes)` in hex, **first 32 characters**; a P-256 key's is taken over its 33-byte compressed point (§1.5) |
| `signature` | Ed25519 signature, hex. A version 2 receipt is Ed25519 alone and carries no `alg` (§1.5): a version 2 receipt holding an `alg` member, of any value, is `malformed` (§1.4 order 1) |

**What the signature covers** — `"judgment-pack-gateway/receipt/2:"` followed by
`canon` of the receipt object with **the `signature` member removed and every
other member retained**.

This is security-relevant and is stated because no vector can distinguish it: an
implementation that instead signed a *fixed list* of the eleven known members
would let an attacker append arbitrary **unsigned** members to a validly signed
receipt, and it would still verify. Covering "everything except `signature`" means
appending anything invalidates the signature.

The context prefix domain-separates a receipt signature from a seal signature
(§3), so neither can be replayed as the other.

### 1.2a The receipt (version 3)

A version 2 receipt binds the bytes, the position in a session, the chain, and
two labels the operator chose. It does not say which system was asked, which
statement ran, which snapshot was read, through what, or for whom; its arguments
commitment is an equality oracle to every caller (§5); and it has no form for an
action a person asked for. Version 3 is version 2 with those members added. It
is the same canonical JSON object under the same rules (§1.1): the new members
are strings, integers, `null`, objects and arrays of strings, so nothing new
enters the canon domain.

Every member is required unless marked optional. A nullable member is present
as `null`, never absent: an absent member would let a receipt made with a
capability switched off read the same as one made before the member existed.
Every **structural** constraint this section states — a member's presence, its
type, an enumeration, the shape of an object, the form of a string — is a
condition of §1.4 order 1: a receipt that violates any of them is `malformed`,
before its version, key or signature is looked at. A **relational**
requirement — that `prevSignature` names the previous receipt's signature, that
a cited receipt exists, that a digest matches some bytes — is not an order-1
condition; each is checked at the stage §1.4 or §4 assigns it, and nowhere
else. `pageItems` is a producer's assertion about the page it attests: the
verifier checks its form and nothing about its correspondence to the artifact,
which a consumer checks for the item it uses by re-digesting that item (§5a).
Two forms recur and are named once:

- a **digest** is the string `"sha256:"` followed by exactly 64 lowercase
  hexadecimal characters; uppercase, another length, or another prefix is not a
  digest. `resultDigest`, `argumentsCommitment`, `tokenDigest`, `adapter.digest`,
  `statement`, `schema`, `recordDigest`, `packDigest`, `request`, `policy`, and
  each element of `pageItems` are digests;
- a version 3 **signature** — the receipt's own and each `cites[*].signature` —
  is exactly 128 lowercase hexadecimal characters, the 64 bytes of an Ed25519
  signature, or, in a receipt holding `alg`, of an ES256 signature (§1.5); uppercase or another length is `malformed` here, where version 2
  left the case open and classed a wrong length as `signature-mismatch`.

| Member | Type |
|---|---|
| `receiptVersion` | the **string** `"3"` |
| `sessionId`, `callIndex`, `prevSignature`, `source`, `resultDigest`, `servedAt`, `authority`, `keyId`, `signature` | as in §1.2 |
| `alg` | optional, from engine configuration version 40: the string `"ES256"`, present exactly when the key that signs the receipt is a P-256 key (§1.5); any other value is `malformed` |
| `kind` | the string `"acquisition"` or `"action"` |
| `argumentsCommitment` | a digest: a salted commitment (below) to the canonical arguments |
| `caller` | `{ "issuer": string, "subject": string, "tokenDigest": "sha256:" + hex }`, or `null` |
| `acquisition` | object (below); present exactly when `kind` is `"acquisition"` |
| `action` | object (below); present exactly when `kind` is `"action"` |
| `witness` | object (below) — **optional**, on either kind |
| `delegation` | object (§11.7) — **optional**, on either kind: present exactly when the call was dispatched under a delegation |
| `reconciler` | object (§11.7) — **optional**: present only on a read-back (§1.2b) of an action reserved under a delegation |
| `scope` | string (below) — **optional**, on either kind: present exactly when the operator's configuration fixes the source to a scope identifier |
| `artifact` | the string `"not-retained"` (below) — **optional**, on an acquisition alone: present exactly when the operator's configuration has the source keep no payload (§1.3a) |

`argumentsDigest` does not exist in version 3.

**Commitments and their salts.** For each commitment a receipt carries, the
gateway draws 32 random bytes, that commitment's *salt*, and returns it to the
caller in the response of the operation that produced the receipt — for
`/acquire`, the acquire response (§6). A salt is never retained, never signed,
and never part of the store. A commitment to a value is `"sha256:"` + hex of
SHA-256 over `salt || label || canon(value)`, where `label` is `"args:"` for
`argumentsCommitment`, `"statement:"` for `acquisition.statement` and
`"request:"` for `action.request`. The salts of one receipt are independent: a
caller can reveal one committed value by handing over that value and its salt,
and the receipt's other commitments stay as closed as they were. A verifier
checks nothing about a commitment.

The disclosure boundary this fixes, stated as narrowly as it holds: a party
holding the store learns nothing about a committed value **from its
commitment**, since without the salt every candidate hashes to something equally
unrelated — what the retained artifact itself discloses is the source's affair,
and a source that echoes its arguments has disclosed them; a party able to call
`/acquire` cannot compare its own commitment with another receipt's, since the
salts differ, which is the oracle version 2 has (§5); the caller, who holds the
salts, can reveal a value to an auditor of its choosing, and only the caller
can. A caller that loses a salt has lost the ability to reveal that value.

**`caller`.** The identity that made the request, from a token the gateway
verified against an issuer it was configured to trust: the token's issuer and
subject, and the digest of the token bytes as presented. The token itself is
never stored and never signed into a receipt. A gateway configured with no
issuer records `null`. What a verified token proves is who asked, at the
gateway's boundary. It does not prove that they approved what was asked for.
On a receipt that carries `delegation` (§11.7) `caller` and an action's
`requester` mean something else: `issuer` and `subject` name the delegation's
subject, on whose behalf the agent asked, and `tokenDigest` is the digest of
the delegation credential the gateway issued, so the triple no longer
describes one token.

**`acquisition`** — present when `kind` is `"acquisition"`:

| Member | Type | Meaning |
|---|---|---|
| `adapter` | `{ "name": string, "version": string, "digest": "sha256:" + hex }` | the program that fetched; for a connector image, the image digest |
| `shape` | `"airbyte"`, `"mcp"`, `"http"`, or `"command"` | which adapter shape served the call; `"command"` is a bare operator-configured command with no adapter — the version 2 posture, kept available and visible |
| `endpoint` | string or `null` | the host or URL the adapter connected to, as it would name it to an operator |
| `statement` | `"sha256:" + hex` or `null` | a commitment (above) to the query, resource path, or tool call |
| `snapshot` | string or `null` | what the source said about currency — a state bookmark, a transaction id, an object version, an ETag; `null` when the source offers nothing |
| `peerIdentity` | string or `null` | the identity the transport established, such as `"tls:sha256:" + hex` of the peer's certificate; `null` for a local process |
| `schema` | `"sha256:" + hex` or `null` | the discovered stream or resource schema, canonicalized and digested |
| `upstreamToken` | string or `null` | an integrity token the upstream itself produced, carried verbatim when one exists; `null` when the upstream vouches for nothing |
| `pageItems` | array of `"sha256:" + hex` — **optional** | for a page, the digest of each item's canonical bytes in order; absent for a single result |
| `observedAt` | string | when the adapter received the bytes, as the adapter recorded it; `servedAt` remains the gateway's own stamp. For the `"command"` shape, which records nothing, it is the gateway's own stamp of the moment it had read the source's output in full, never later than `servedAt` |
| `transport` | the string `"http"` — **optional** | present exactly when an `"mcp"` adapter reached a remote server over Streamable HTTP (below; §6); absent for a server reached over stdio and for every other shape |
| `server` | `{ "name": string, "version": string }` — **optional** | the name and version the remote server gave itself in its `initialize` answer; present exactly when `transport` is |

`upstreamToken` and `shape` are the honest-bounds members: a receipt never lets
a source that vouches for itself and a source that vouches for nothing read the
same, and never lets bytes attested through a bare command read as bytes whose
acquisition was recorded.

**A remote MCP server** (`docs/adr/0015-a-remote-mcp-server-as-a-source-and-executor.md`).
`transport` and `server` are present together or not at all, and only on shape
`"mcp"`; with them, `endpoint` and `peerIdentity` are held to the forms that follow.
`endpoint` is a string of at most 2048 characters, each from U+0021 to U+007E:
`"https://"` or `"http://"`; then an authority, which is a host, followed by `":"` and
a port or by nothing; then nothing, or `"/"` and a path. The host is a name — one or
more characters from `A` to `Z`, `a` to `z`, `0` to `9`, `-`, `.` and `_`, an IPv4
address in dotted decimal among them — or `"["`, an IPv6 address, and `"]"`. The IPv6
address is of the form RFC 3986 names `IPv6address`: eight groups of one to four
hexadecimal digits separated by `:`, where `::` may stand once for one or more groups
of zeros, and the last two groups may be written as an IPv4 address in dotted decimal,
each part from 0 to 255 with no leading zero; it has no zone. No host holds `@`, so no
user is named before it. The port is a decimal from 1 to 65535 with no leading zero;
`":"` with nothing after it is not one. The path holds no `?` and no `#`, and every
`%` in it is followed by exactly two hexadecimal digits; an `@` in the path names no
user, and is one of its characters. After `"http://"`, the host is a loopback address
written as one: an IPv4 address of `127.0.0.0/8` in dotted decimal, each part from 0
to 255 with no leading zero, or `[::1]`; a name is not one, `localhost` included,
since what a name resolves to is not in the text. This is the one form of a remote
server's URL: the adapter holds its `--url` to it before anything is sent, the gateway
an envelope's `endpoint` before anything is signed and a binding's URL before the
engine starts, and a verifier a receipt's.
`peerIdentity` is `"tls:sha256:"` followed by exactly 64 lowercase
hexadecimal characters after `"https://"`, and `null` after `"http://"`, where no
transport identity is established. A `transport` of another value, a `server` that is
not an object of a string `name` and a string `version`, one of the two without the
other, the two on another shape, or an `endpoint` or a `peerIdentity` out of these
forms, is `malformed`. A member of `server` beside those two is tolerated, as any
signed member a verifier does not know is. A verifier written before the members
tolerates them and holds them to nothing.

**What a remote acquisition establishes.** As every adapter record, it is the
adapter's testimony under the gateway's signature (below): that an endpoint at that
URL, presenting that TLS identity, answered that tool call — committed in
`statement` — with the bytes `resultDigest` names, at `observedAt`, under the
operator's credential, where one is configured; the record itself does not say whether
one was sent. It does not establish that the bytes are
true; that the tool read rather than wrote, which nothing at the client can tell;
that the server is honest, or the vendor's, or that the name and version it gave
itself are its own; or anything the session carried beyond the one call. The
credential is in no member, and neither is the session the server issued.

**Where the members come from.** For the `"command"` shape the gateway records
what it alone can: the command as its adapter, `null` for every member a
command cannot report, and its own `observedAt`. For every other shape the
gateway records what the adapter reported in the envelope it wrote on stdout
(§6, "Adapter sources"), with three exceptions: `shape` is what the operator
declared for the source, never what the adapter says; `statement` is the
gateway's own commitment (above) to the statement text the adapter reported,
whose salt the acquire response returns; and `pageItems` is computed by the
gateway over the items of the result it attests. An acquisition record of any
adapter shape is therefore the adapter's testimony under the gateway's
signature: what a compromised adapter can do is misreport its acquisition, as
it can misreport its bytes, and the receipt names the source it was configured
as. What it cannot do is sign — provided it cannot read the seed, which is the
separation SECURITY.md describes and the operator establishes: an adapter run
as the signer's own identity can read what the signer can, as any source can.
Only `statement` is committed; what an adapter writes into `endpoint`,
`snapshot`, `peerIdentity`, `upstreamToken` or the result itself is in the
receipt or the artifact in the clear.

**`action`** — present when `kind` is `"action"`. An action receipt records that
an executor was asked to perform something, by which authenticated identity,
citing which decision, and what the target answered. `resultDigest` is over the
target's response bytes, retained like any artifact. An action receipt whose
`action.delivery.outcome` is `"uncertain"` (§1.2b) is the exception: it records
no target answer, and its `resultDigest`, `adapter` and `observedAt` are the
gateway's uncertainty record's, as §1.2b says; the request it commits to may never
have been sent. A reader that does not read `delivery` takes such a receipt for a
write the target answered, which it is not: a verifier written before §1.2b
returns `ok` for it, and reports nothing of its delivery (§4, **Observations**).

| Member | Type | Meaning |
|---|---|---|
| `requester` | `{ "issuer": string, "subject": string, "tokenDigest": "sha256:" + hex }` | the authenticated identity that submitted the request; **never `null`** — a request with no authenticated requester is refused before any executor runs |
| `decision` | `{ "recordDigest": "sha256:" + hex, "packDigest": "sha256:" + hex, "recordBytes": "exact" }`, `recordBytes` **optional** | the decision record the requester says the action relies on, and the pack it says the decision was made under, by digest; `recordBytes`, how the gateway found the record (below) |
| `cites` | array of `{ "sessionId": flat token (§3a), "callIndex": non-negative integer, "signature": signature }` | the acquisition receipts the requester says the decision record relied on |
| `policy` | `"sha256:" + hex` — **optional** | the decision policy the gateway held the action to before it was sent, by digest (below); absent when its operator held the tool to none |
| `approvals` | array of 1 to 8 `{ "kind": "single" or "standing", "id": string, "digest": "sha256:" + hex }` — **optional** | the approval records the requester cites, in the order given (below); absent when it cites none |
| `approvalsResolved` | `true` — **optional** | every citation of `approvals` was resolved in the gateway's approval-record directory before the write (below); absent otherwise, and never without `approvals` |
| `tool` | `{ "shape": string, "endpoint": string or `null`, "name": string, "transport": "http" }`, `transport` **optional** | what was called, named as `acquisition` names its adapter; for a write to a remote MCP server, `endpoint` is the server's URL and `transport` is `"http"` (below) |
| `request` | `"sha256:" + hex` | a commitment (above) to the request the executor sent |
| `adapter` | as in `acquisition` | the executor that performed it; for an uncertain delivery (§1.2b), the gateway's uncertainty recorder |
| `observedAt` | string | when the target answered; for an uncertain delivery, when the gateway recorded uncertainty |

**`decision.recordBytes`.** Present, it is the string `"exact"`: the gateway found
the record named by its **exact bytes** — a line of a `.jsonl` file taken as all
its bytes before its `0x0A`, a `0x0D` among them — and §4 finds it the same way
(step 6). The gateway sets it on an action through a tool whose decision policy
requires a signed record, since the digest a signature binds is of the bytes the
runtime wrote, and a line converted to CRLF is other bytes
(`docs/adr/0012-hold-a-write-to-a-signed-record.md`). Absent, the record is found
by step 6's reading, one trailing `0x0D` removed from a line, as before. It is
signed with every other member, so a reader cannot choose the reading after the
fact. A verifier written before the member tolerates it, as it tolerates any
signed member it does not know, and finds the record by step 6's reading: it can
answer `ok` for a record converted to CRLF that a verifier reading the member
reports `decision-record-mismatch` for.

**`tool.transport`** (`docs/adr/0015-a-remote-mcp-server-as-a-source-and-executor.md`,
amended for #268). Present, it is the string `"http"`: the executor reached a remote MCP
server over Streamable HTTP, as an acquisition's `transport` says of an adapter, and
`endpoint` is then a string held to the form "A remote MCP server" states above. Absent,
the write went over stdio, and `endpoint` is the platform's, a string or `null` held to
nothing more: the engine configuration takes a platform's endpoint as any non-empty
string, which can begin with `"https://"`, so the transport is read from this member and
never from the endpoint's spelling. A `transport` of another value, `transport` on a
`tool` whose `shape` is not `"mcp"`, or, with it, an `endpoint` that is `null` or out of
that form, is `malformed`. The member is signed with every other member; a write over
stdio carries none, so its receipt is the one it was before the member existed. A
verifier written before the member tolerates it, as it tolerates any signed member it
does not know, and holds the endpoint to nothing: it can answer `ok` for a receipt naming
a remote endpoint out of the form that a verifier reading the member reports `malformed`
for. The TLS identity the write's answer came under is in no member of the action
(ADR-0015, question 2).

`decision.packDigest` and `cites` are claims the requester supplied, recorded as
given. §4 checks that the cited receipts exist and that a decision record with
the stated digest exists (steps 5 and 6); when that record is a runtime
evaluation record, it compares the record's pack digest and citations with these
two (step 8), and reads nothing else of it. A decision record that itself
carries a `cites` member of this same shape — a record the runtime wrote with
the citations its caller gave it — has those resolved by §4 step 7 on the
record's own behalf. An action receipt does not say the action was right, and it
does not say the identity approved it, nor does an approval record it cites
(`approvals`, below): it is lineage of a request and a response.

**`approvals`** (ADR-0054 decision 3). Present, it is an array of 1 to 8 entries, each exactly
`{kind, id, digest}`, and no two with the same `id`. `kind` is `"single"`, a record that approves
this one action, or `"standing"`, a standing promotion record that authorizes an automation to make
writes of a class over time. `id` is the record's identifier as its own system names it, in the form
of `scope` (below: 1 to 128 bytes of UTF-8, no code point display policy 1 refuses, no tab or line
feed), compared byte for byte. `digest` is `"sha256:"` and 64 lowercase hexadecimal characters of the
record's exact bytes as its issuer keeps them; nothing is canonicalized, since the record's format is
not this document's. Any other form is `malformed` (§1.4 order 1). The member is signed with every
other member, and a receipt that cites no record carries none. **A citation is the requester's
claim.** The gateway checks its form and nothing else: it reads, fetches and compares no record. A
verifier of a receipt that verifies may conclude that the requester the receipt names claimed, before
the write was sent, that these records of these kinds and digests authorized it; never that a record
exists, says what it is claimed to say, was made by anyone in particular, was in force at `servedAt`,
covered this scope or this write, or was not withdrawn. A party that holds a record re-digests its
bytes and judges it by its own format. `id` is in the clear, so a system should mint opaque ones;
`digest` is unsalted, so a record of little entropy can be guessed from it, and a record format should
carry a random nonce. A verifier written before this member tolerates it and reports nothing of it.

**`approvalsResolved`** (ADR-0063). Present, it is the JSON value `true`, beside `approvals`; any
other value, or the member on an action with no `approvals`, is `malformed` (§1.4 order 1). It is
signed with every other member. A gateway that names an approval-record directory for the action's
scope (§6, "`/act`: a scope, a dry-run and approvals") signs it on every action whose citations all
resolved there, and refuses the others; a gateway that names none never signs it, and its citations
are claims as above. A verifier holds no such directory and resolves nothing again. A receipt that
verifies and carries the member establishes this much more than a claim: the signing gateway found,
before the write was sent, under its directory for the action's scope, a regular file at
`<kind>/<id>` whose bytes hash to each `digest`. It does not establish what a record says, who made
it, or that it is there now. A verifier written before this member tolerates it.

**What `decision` establishes.** Without `policy`, an action receipt
establishes no more than this: the gateway that minted it found a decision
record with the digest `decision.recordDigest` under its decision-record
directory, and the cited receipts in its store under its key, or a key its
registry says it rotated from (§3b), before the action was sent (§6); §4 establishes both again against the store and the records it
is given, and step 8 that a runtime evaluation record states the pack and the
citations the receipt claims. It does not establish that the record permitted
the action, that the record's outcome is the one the action assumes, that the
record's inputs describe the object the action wrote, or that the target was
unchanged since the record was made. With `policy`, it establishes
in addition exactly the checks that policy names (below), as the gateway made
them before the action was sent, and no more. Those are checks of a record
found under the decision-record directory, and a record is found there by its
shape: unless the policy sets `requireSignedRecord`, they hold the action to
whatever record a writer of that directory put there, written by hand or not.
A gateway started from a configuration refuses to start while anyone but root,
its signer and the directory's owner could write a file into or beneath that
directory, or replace a directory on the way to it, as the owners and the
permission bits show then (`docs/design/engine-config.md`); that narrows who
such a writer can be when it starts, and holds nothing after.
With `requireSignedRecord`, the record was also signed, in its exact bytes, by
whoever holds one of the runtime keys the policy names, so a writer who cannot
use one of those keys cannot write a record the policy admits; it establishes
nothing against the holder of a named key, the operator among them, who can
sign any record. Nothing in a receipt closes the
interval between those checks and the target's commit: a precondition on the
target — a revision or an ETag compared on write — is the only thing that does,
and it is the target's, or its adapter's, to supply. A policy's `bind` stops an
action on another object than the one decided; it does not stop a concurrent
edit of that object. A policy that sets `closed` establishes that the request's
arguments were exactly those the policy names, each bound to the record or fixed
by the policy, and the idempotency argument the gateway set to the action key
(§1.2b), at the moment of the check; not that the target interpreted them
as intended, and a policy that does not set it establishes nothing of an
argument it does not name. A policy's `shape` establishes that each value it
names was a container of the type it states, an array no longer than its bound;
it holds no container it does not name.

**`policy`.** The gateway's operator may hold a write tool to a **decision
policy** in the gateway's configuration (`docs/design/engine-config.md`,
`docs/adr/0011-hold-a-write-to-its-decision.md`): an object whose members are
`outcomes`, the outcome ids a record may have decided, and optionally `packs`,
the pack digests it may have been decided under, `reviewed`, whether it must
carry `"reviewed": true`, `bind`, pairs of JSON pointers (RFC 6901), one
into the request's arguments and one into the record's `inputs.facts`, whose
values must be equal, `fix`, pairs of a JSON pointer into the request's
arguments and a value the argument there must equal, `closed`, whether every
argument must be reached by a pointer of `bind` or `fix`
(`docs/adr/0016-a-policy-fixes-a-value-and-closes-the-argument-set.md`),
`shape`, entries of a JSON pointer into the request's arguments and the
container the value there must be, `{"pointer", "type": "object"}` or
`{"pointer", "type": "array", "maxLength"}`, `maxLength` an integer from 0 to
524288 (`docs/adr/0018-a-policy-holds-a-containers-shape.md`), and
`requireSignedRecord`, the Ed25519 public keys of the
runtimes whose signature of the record it requires
(`docs/adr/0012-hold-a-write-to-a-signed-record.md`), and, from engine
configuration version 67, `singleUse`, whether one action key alone may act on
a record under the tool, `maxRecordAgeSeconds`, an integer from 60 to 31622400,
how long after the time the record states a write may rely on it, the two only
beside `requireSignedRecord`, and `requireApproval`, the approval kinds of
which a resolved citation is required (§6, "`/act`: one key per signed record,
a record's age, a required approval";
`docs/adr/0085-a-signed-record-is-acted-on-once-within-its-age-and-a-policy-may-require-an-approval.md`). Before an action through
such a tool is sent, the gateway requires the decision record to be a runtime
evaluation record (§4 step 8); when `requireSignedRecord` is given, and before
any other check of the record, a readable line of the runtime's signature
sidecar — `signatures.jsonl` in the directory of a file the record was found in
— signing the record's `trail`, its `sequence` and `decision.recordDigest`
under one of those keys, by the runtime's record-signature rule, with no
key-rotation line followed, the record then found by its exact bytes and the
receipt saying so in `decision.recordBytes` (above); its `pack.digest` to be
`decision.packDigest`, and
its citations to be `cites` as a
set; its `disposition` to be of kind `"outcome"`, its `outcomeId` among
`outcomes`, and its `handoff.state` `"none"`; its `pack.digest` to be among
`packs` when they are given; its `reviewed` to be `true` when `reviewed` is
`true`; for each pair of `bind`, both pointers to resolve and the two
values to have the same canonical form (§1.1) — a value outside the canonical
domain equals none; for each entry of `fix`, the argument at its pointer to be
present and to have the canonical form of the entry's value, the gateway
filling nothing in; for each entry of `shape`, the value at its pointer to be
present and to be an object, or an array of at most `maxLength` elements, as
the entry states; and, when `closed` is `true`, every member and element of
the arguments to be reached: covered by a pointer of `bind` or `fix`, which
covers the value it names and everything under it, or an object or array on the
way to a pointer of `bind`, `fix` or `shape`, or named by a pointer of `shape`,
each of whose members or elements is reached in turn — a pointer of `shape`
reaches its container and covers nothing under it — an array's element reached
by its index pointer or by a pointer covering the array; and, for a request
with an `actionKey` to a tool whose `actionRecovery` names an
`idempotencyArgument` (§1.2b), the top-level member of that name reached while
it holds the key, which the gateway set, and nothing else reached by it; and,
under the members of version 67, what §6 states of them. It
refuses the request otherwise, with nothing sent and nothing minted. `reviewed`
holds the record to whatever reviewed-set lock was current when it was written,
not to particular bytes: a pack that is edited and locked again yields records
with `"reviewed": true` and a new pack digest, which a policy without `packs`
admits. `packs` is what holds a write to particular
reviewed packs. `policy` is then `"sha256:"` + hex of SHA-256 over `canon` of
the policy object as configured (§1.1), every member of it included, `fix`,
`shape`, `closed`, `singleUse`, `maxRecordAgeSeconds` and `requireApproval` as
much as the others. For a policy without `fix` that is
its RFC 8785 form too, since its member names are then the fixed ASCII names
above and its only numbers are a shape's `maxLength`, integers from 0 to 524288,
and `maxRecordAgeSeconds`, an integer from 60 to 31622400, which RFC 8785 writes
as `canon` does; a fixed value may hold integers and
member names of any script, and the digest is `canon`'s, whose order of names
outside the Basic Multilingual Plane is not RFC 8785's.
The receipt carries the policy's digest and never the policy. A verifier checks
the member's form and nothing else: it holds no configuration to recompute the
digest against.

**`witness`** — optional: the witness the gateway's operator named for a trail
(`docs/adr/0014-a-receipt-names-the-witness.md`), so that a verifier holding a
decision record and its receipts can find the checkpoint witness of §8 its trail
is registered with. A top-level object:

| Member | Form | Meaning |
|---|---|---|
| `origin` | `"https://"` or `"http://"`, a host in lowercase, `":"` and a port in decimal from 1 to 65535 with no leading zero, and nothing after it; at most 2048 characters | where the witness serves §6's paths, at its root |
| `keyId` | 32 lowercase hexadecimal characters, derived as §1.2 derives one | the witness's key: the `keyId` its statements carry (§8.2) |
| `trail` | 32 lowercase hexadecimal characters | the trail the gateway named the witness for |

A host is a name — labels of lowercase letters, digits and hyphens joined by single
dots, an IPv4 address among them — or an IPv6 address of lowercase hexadecimal and
colons in brackets. `"http://"` is the form only with a loopback address written as
one: an IPv4 address of `127.0.0.0/8` in dotted decimal, each part from 0 to 255 with
no leading zero, or `[::1]`. The member is signed with every other member, and the
time it names the witness at is the receipt's `servedAt`. The gateway sets it from its
operator's configuration (`docs/design/engine-config.md`, `witnessedBy`) and from
nothing a request carries: on an action receipt, when the record the action was found
on (§6, `/act`) is a runtime evaluation record (§4 step 8) whose `trail` is 32
lowercase hexadecimal characters and the configuration names a witness for that
trail, its `trail` being the record's; on an acquisition receipt, when the request
names a `trail` (§6) the configuration names a witness for. A seal (§3) never carries
it. It records no token, no digest of one, and no registration's issuer or subject: a
registration is served nowhere (§6), a receipt included. A receipt of a trail the
configuration names no witness for is the receipt it was before the member existed. A
verifier written before the member tolerates it, as it tolerates any signed member it
does not know, and reports no witness.

**What `witness` establishes.** On a receipt that verifies under the operator's
gateway key: that the holder of that key, minting the receipt at its `servedAt`, named
this origin and this key identifier for this trail. It does not establish that the
witness holds anything for the trail or registered it, that a checkpoint was
submitted, that the chain is countersigned, that the origin serves the key named, that
the witness is independent of the operator, who chose it, or anything about the
operator's honesty. On an action receipt whose record is compared (§4 step 8), it
establishes too that the action was minted on a record of that trail, and not where in
the trail the record is: the trail copy shows that. A receipt without the member
establishes nothing, and not that the trail has no witness. What a chain then read
establishes is §8.8's, under the key the reader used; with a key the origin served
rather than one the reader pinned, no independence beyond the operator's choice of
witness.

**`scope`** — optional: the scope identifier the gateway's operator fixed on the
platform whose source the receipt was minted for
(`docs/adr/0026-a-scope-identifier-fixed-on-a-platform.md`; `docs/design/engine-config.md`,
`scope`), so that receipts of one operator's sources can be told apart by the party
each source serves without reading anything but the receipt. A top-level string of
1 to 128 bytes of UTF-8 that holds no code point display policy 1 refuses
(`docs/design/tool-descriptors.md`: `General_Category=Cc`, `Bidi_Control`,
`Default_Ignorable_Code_Point`, `Co`, `Cn` and `Noncharacter_Code_Point`, as
Unicode 15.0.0 assigns them) and neither tab (U+0009) nor line feed (U+000A), which
policy 1 admits in a description and an identifier, one line, does not. The member
is opaque: the gateway and a verifier compare it as written, byte for byte, and
never case-fold, trim or normalize it, so two scope identifiers a person would read
alike — a confusable letter, or a composed and a decomposed character — are two
scope identifiers. A verifier checks its form and nothing else. It is signed with
every other member. The gateway sets it from its operator's configuration: a request
to a source the configuration fixes to a scope identifier names that identifier, and
is refused before the source runs where it names none or another (§6, `/acquire`), so
the identifier the receipt carries is the configuration's and the request's alike. A
receipt of a source the configuration fixes to no scope identifier is the receipt it
was before the member existed. The format admits the member on either kind; this
gateway mints it on an acquisition, and, from the engine configuration version of ADR-0054, on an
action of a write source fixed to a scope identifier (§6, "`/act`: a scope, a dry-run and approvals"). A seal never carries the identifier, and a registry line names none: the
seal of a session of a scope identifier, a seal of version 3 (§3, "A seal of version 3"; §3c,
"Naming the scope"), carries its digest over the session's scope salt (`scopeSalt`, below),
`scopeDigest`, under the signature — a seal of version 2, which an earlier release wrote, its
digest in the session — and a verifier holds the session's accepted receipts to it (§4 step 3,
`seal-scope-mismatch`).

**What `scope` establishes.** On a receipt that verifies under the operator's gateway
key: that the holder of that key, minting the receipt, held the source it names fixed
to this scope identifier, and that the request it served named the same one. It does
not establish who or what the identifier stands for; that the caller was entitled to
it — a scope identifier is a label the operator fixes and a request repeats, not a
credential, and any caller the gateway admits that names a source's identifier is
served by that source; that no other source, platform or gateway is fixed to the same
identifier; that the receipts of one session share one scope identifier, which only a seal
of version 2 or 3 holds them to, and a seal of an earlier form, or none, does not; or anything
about the operator's honesty. A receipt without the member
establishes nothing about a scope, and not that its source was fixed to none. The
member is unrelated to a delegation's scope (§11.5) and to an action key's first scope
(§1.2b).

**A verifier written before the member** tolerates it, as it tolerates any signed
member it does not know: on a receipt carrying a scope identifier it reaches the
verdict it reached before and holds the member to no form, so it answers `ok` for a
receipt, signed under the key it trusts, whose `scope` a verifier of this version
reports `malformed`. A scope identifier added to a receipt, removed from it or changed
after signing is `signature-mismatch` under either. Neither reports the member in its
findings. In a version 2 receipt `scope` is not defined: a verifier holds it to no form
and does not interpret it, and the signature covers it as it covers every member
(§1.2); this gateway never mints it there.

**`scopeSalt`** — optional, on a receipt carrying `scope` alone: 64 lowercase hexadecimal
characters, the 32 bytes the gateway drew at random for the session when it minted the
session's first receipt of a scope identifier, the same in every receipt of the session and
another in each session
(`docs/adr/0042-a-seal-names-its-scope-over-a-salt-the-registry-does-not-hold.md`). It is
what a seal of version 3 takes the scope's digest over (§3, "A seal of version 3"), so that a
reader of the registry alone, which holds no salt, cannot test a guessed scope identifier
against a seal; a reader holding a receipt of the session holds the salt and the identifier
both, and digests them as the verifier does. A `scopeSalt` not of that form, or on a receipt
carrying no `scope`, is `malformed` at order 1. Nothing else of it is checked: no receipt's
salt is compared with another's, and the seal's digest is what the session's receipts are held
to (§4 step 3). A receipt of a release before the member carries `scope` and no `scopeSalt`,
and is the receipt it was. The salt says nothing of the scope identifier, and establishes
nothing beyond what `scope` does; a verifier written before the member tolerates it as it
tolerates `scope`, and it is under the signature, so one added, removed or changed after
signing is `signature-mismatch` under either.

`callRef` (ADR-0060), optional, on either kind: the call reference the gateway sent the binding
in the `tools/call` request's `params._meta` as `judgment-pack/callRef`, beside the receipt's
`sessionId` as `judgment-pack/sessionId`, for a platform whose operator set `callReference`. It is
64 lowercase hexadecimal characters; any other form is `malformed`. It is drawn once per call and
names nothing else; `_meta` is unsigned, and the receipt is the evidence. A verifier written
before the member tolerates it, as it tolerates any signed member it does not know.

**`artifact`** — optional: the top-level string `"not-retained"`, and no other value, on a
receipt whose `kind` is `"acquisition"`. It says that the gateway kept no payload for the
call: it returned the result to the caller with the receipt and kept only its digest,
`resultDigest` (§1.3a). Any other value, a value of another type, or the member on an action
is `malformed`. It is signed with every other member, so the member added to a receipt,
removed from it or changed after signing is `signature-mismatch`. The gateway sets it from
its operator's configuration (`docs/design/engine-config.md`, `artifact`); a receipt of a
source that keeps its payloads is the receipt it was before the member existed. In a version
2 receipt `artifact` is not defined: a verifier holds it to no form and does not interpret
it, and this gateway never mints it there. A seal (§3) never carries it.

**`admission`** — optional, on an acquisition alone, from file-based engine
configuration version 63. This object has exactly two required members:
`admissionVersion`, the string `"1"`, and `configCommitment`, a digest of the
form `"sha256:"` followed by 64 lowercase hexadecimal characters. A different
shape, version or kind is `malformed` at order 1. A legacy receipt carrying
none remains valid. A version 2 verifier does not interpret this member.

The gateway fixes the installed configuration's admission when it admits the
call, before execution. Completion after another configuration is installed
still names that original admission. The commitment binds the exact file's
SHA-256 digest, including whitespace, and a fresh 32-byte random generation
for that installation. Installing the same bytes again draws a new generation.
Neither digest nor generation appears in the receipt in the clear.

The operator's private **opening** is exactly
`{"admissionVersion":"1","configDigest":"sha256:<64 lowercase hex>","generation":"<64 lowercase hex>"}`.
The generation is the 32 random bytes in hex. Let `I` be the object containing
exactly the receipt's `authority`, `sessionId` and `callIndex` members, and `O`
that opening object. The receipt's salt is
`HMAC-SHA256(unhex(O.generation), "judgment-pack-gateway/config-admission-salt/1:" || canon(I))`.
Its `configCommitment` is `"sha256:"` plus lowercase hex of
`SHA-256(salt || "judgment-pack-gateway/config-admission/1:" || canon(O))`.
Thus distinct receipt identities have distinct pseudorandom salts; the public
member supplies no stable identifier by which to group a generation's calls.
The gateway exposes the opening only through its operator posture and never
returns it with a receipt, retains it in the receipt store, or forwards it to
a receipt sink. Operators archive openings needed to check earlier receipts.
Disclosure of an opening permits its holder to recognize receipts of that
generation; keeping the opening private is the privacy boundary.

A normal receipt verifier checks the member's structure and its covering
signature. It cannot check which configuration was installed, and does not
compare commitments across calls. A holder of the opening can recompute the
commitment, and a holder of the exact configuration bytes can also compare
their SHA-256 digest to `configDigest`. This is the signing gateway's claim
about admission, not independent evidence of its process or file contents.

`gateway verify-config-admission --receipt FILE --opening FILE --public-key HEX
[--public-key-alg ES256] [--config FILE]` checks a version 3 receipt's structure,
signature under the directly pinned **receipt signing key**, and opening; the
optional config file is compared byte for byte by its digest. Each input is
limited to 16 MiB. It prints `{"ok":true,"status":"ok"}` on success (exit 0),
or `ok:false` with `malformed`, `key-mismatch`, `signature-mismatch`,
`opening-mismatch` or `config-mismatch` (exit 1). Usage or unreadable,
out-of-domain or oversized inputs exit 2 without a verdict. This command
does not check registry reachability, a short-lived key's admission, session
chains or artifacts; use `gateway verify` for those. The TypeScript export
`checkConfigAdmissionOpening(receipt, opening)` checks only the opening after
the caller verifies the receipt's signature and any required store evidence.

**What the signature covers** — `"judgment-pack-gateway/receipt/3:"` followed by
`canon` of the receipt object with **the receipt's own top-level `signature`
member removed and every other member retained** — every nested member
included, `action.cites[*].signature` among them, which is a cited value and not
this receipt's signature. Appending anything anywhere, inside `acquisition` or
`action` included, invalidates the signature. The prefix carries the version, so
a version 3 signature cannot be presented as a version 2 one or the reverse; the
seal's prefix is unchanged (§3).

### 1.2b Action delivery and reconciliation

This extension is specified before its implementation (#316). A version 3 action
receipt may carry `action.delivery`, exactly `{key, outcome, contract}`. `key` is
64 lowercase hexadecimal characters; `outcome` is `response` or `uncertain`;
`contract` is a digest (§1.2a). All three members are required together. A
`response` means the executor returned a valid envelope, not that the target
committed. An `uncertain` receipt retains a gateway uncertainty record, not a
target response; its adapter identifies the gateway uncertainty recorder and its
observation time is the time that recorder recorded uncertainty. It asserts
neither that a request was sent nor that the target did not commit.

A version 3 acquisition may carry `acquisition.reconciliation`, exactly
`{action, key, contract, outcome}`. `action` is a citation of exactly
`{sessionId, callIndex, signature}` in the forms of §1.2a; `key` and `contract`
have the forms above; `outcome` is `committed` or `unknown`. Verification must
resolve the cited action under the same authority and authenticated issuer and
subject, require its delivery key and contract to match, and require that action
to have an uncertain outcome. The read-back must be the declared live operation of
the action's platform: the action's `source` is `<platform>/write`, the read-back's
`source` is `<platform>/live`, and the read-back's acquisition `shape` is `mcp`.
The read-back and its action carry the same `scope`, or neither carries one (ADR-0054); a verifier
written before this rule does not make the comparison. Missing or mismatched evidence fails
verification with `action-reconciliation-unresolved`.

A verifier reports each action receipt that passed the ladder and whose delivery
outcome is `uncertain` as an observation (§4), once: `action-mismatch` when some
read-back citing its session and index fails the checks above,
`action-committed` otherwise when a read-back resolving it reports `committed`, and
`action-uncertain` otherwise — no read-back, or only `unknown` ones. An action
with outcome `response` and an action without `delivery` are not observed. The
observation never changes `ok`; it is how a reader learns that an action receipt
records no target answer.
`committed` reports a matching key and committed value observed by the declared
read tool; `unknown` never establishes absence of a commit. Neither permits
another dispatch of the mutation. These optional members do not change the
canonical form or meaning of receipts without them.

For engine version 14 and later, `/act` requires `actionKey` in the key form above. Older
configurations may opt in by supplying it. The key is scoped to gateway
authority, authenticated issuer and subject, independent of session and token
renewal; under a delegation it is scoped to the gateway authority, the
delegation's subject, its root actor and the issuing host instead, and every request on it
authenticates its sender against that scope (§11.8). A durable private reservation under `actions/` in the store precedes
any dispatch, and a durable dispatch marker, created exclusively, immediately
precedes starting the write program; only the marker's creator may send the
mutation. A marker answered durably as not dispatched — the program was never
started — frees the key's next attempt for the same approved content, and only
for it. Every subsequent request under that key either returns retained evidence,
dispatches a freed attempt, performs the declared read-back or refuses. Partial or
unreadable reservations, markers and answers never grant dispatch.
A key reused for different approved content is refused as `action-key-conflict`.
The approved content is the platform, tool, effective arguments, decision, cites,
binding pin, recovery contract and decision policy, and for the write and
read-back sources their binding, endpoint, transport, tools, descriptor
provenance and sandbox policy digest, and the fields the configuration approves
each to run: the pinned image, remote URL and fixed headers, or customer command,
with the server's own arguments; the platform endpoint; the descriptor and
owner-declaration approval pins with the operation, platform and binding they
approve; and the sandbox selector. The adapter command line a release derives
from those fields is not part of it, and neither are where the programs are
installed, the platform environment and the operating-system user: a release
that adds, renames or reorders a derived flag leaves the content of every key
reserved under identity version 2 as it was. A reservation records the version
of this identity it was made under (`identityVersion` `"2"`). A request that names
`approvals` (§6, "`/act`: a scope, a dry-run and approvals") is of identity version
`"3"`: version 2's content plus `approvals`, in the order given. A request that
names none is of version 2, byte for byte as before. A reservation of another
identity version than the request's is other approved content, refused as
`action-key-conflict`, so a key reserved with no approvals and replayed with some,
or the reverse, conflicts, and the receipt of a dispatch names exactly the
approvals of the request that dispatched it. A reservation that
records none was made under version 1 (v0.23.0), which bound the derived command
line without install paths instead of the named fields; it is held to the
request's version 1 identity, a request that names approvals has none, and an
identity version the gateway does not read refuses as `action-journal-invalid`,
as an earlier release refuses version 3. A version 1 reservation stays version 1, as
no journal file is rewritten: under a release whose derived command line
differs from v0.23.0's, such a key answers `action-key-conflict`, whether it is
pending or settled, and nothing is sent. Before an action record cites a receipt, the receipt,
its session and its retained result are durable in the store. A client
never sends a conflicting key's write again under a new key: the conflict means
the key already names a write that may have been sent. Every attempt still
passes the existing action authorization and admission checks. No automatic
mutation retry is introduced. A platform without the required directory and file
durability refuses the keyed path. Store export omits private action journals;
operator backups must preserve them to preserve dispatch history.

**Authority-scoped keys.** A request may hold its key across a change of the
worker behind it, without presenting any owner, subject or lease, by sending
`keyScope` on `/act`. `keyScope` is the string `"authority"`; any other value is
refused at the `action-key` step, as is either member of this paragraph without
`actionKey`. Before reserving, such a request exclusively creates a durable record
of the key's **first scope** under `actions/` in the store: the gateway's authority,
the key, and the authenticated issuer and subject (under a delegation, its scope,
§11.8). The record is published whole or not at all. The gateway never rewrites or
removes it, and an operator's compaction keeps it. A delegated run's actor creates
one with its first reservation, sending no member (§11.8).

From then on, a request on that key under any other scope, sending `keyScope` or not,
is refused as `action-key-scope-conflict` before anything new is reserved or sent. A
first scope takes nothing a scope already holds: a scope that reserved the key before
the record was made is answered from that reservation, with its retained evidence or
its read-back, whatever members it sends, and any such request that would dispatch or
close is refused as `action-key-scope-conflict` instead. A request in the first scope
reaches the same reservation it would without the member.

So an undelegated request that sends neither member, on a key no record names, keeps
the rules above unchanged and creates no record. It differs in exactly two ways on a
key whose first scope is another's: with no reservation of its own it is refused
rather than given one, and with its own reservation it is answered as above but no
longer dispatches a freed attempt or one never begun.

A first scope proves the same subject, not the same owner: the gateway holds no lease,
so two workers authenticated as one subject are one scope, and a takeover by another
subject finds the key taken, and its outcome stays unknown to that subject. The key is
no secret, and a first scope is no authorization: any requester who passes the action
ladder and holds a key no record names can take it. It is held from the first request
that sends `keyScope` and passes the ladder, reconciling or not, or from a delegated
actor's first request whose leaf names the write. A reservation another subject made
before that is not in the record's scope and is not found: its holder keeps it as above,
and a first request of the record's scope, finding nothing of its own, proceeds under
it. `action-key-scope-conflict` tells its sender a key exists, and nothing of whose.
In the concrete: every key a gateway before v0.24.0 reserved, and every key whose first
request sent no `keyScope`, has no first-scope record, so another subject sending
`keyScope` on it takes it and dispatches, as it could before. That is a pending agent
job across the upgrade. Settle pending keys before upgrading, and before a client starts
sending `keyScope`.

The journal's retention period and its growth limits are defined in
`docs/design/action-reconciliation.md` and are not enforced: the gateway counts neither,
and compaction is an operator's offline procedure.

The record is one store's. A second store under the same authority, a standby or a move
to a fresh store, does not see the first's keys: a reconciling request there finds a key
never seen and can answer `action-key-not-dispatched` over a key dispatched at the first.
A client reconciles at the store that took its first send.

**Reconciling.** `reconcile` is the JSON value `true`; any other value is refused at
the `action-key` step. It is accepted with `keyScope`, or under a delegation (§11.8),
whose scope is its own and which sends no `keyScope`; `keyScope` under a delegation,
and `reconcile` from an undelegated request without `keyScope`, are refused at the
`action-key` step. A reconciling request passes every check of the action ladder and
it never dispatches, a freed attempt included. It is answered, in order:

1. `action-key-scope-conflict` (`403`) if the first scope is another's and this scope
   holds no reservation.
2. `action-key-outcome-unknown` (`409`) if a first scope is recorded and this scope
   holds no reservation: that record alone cannot say whether anything was sent. It never
   closes there: the reservation may have been removed or lost. That answer stands until
   an operator acts on it. A sender other than the actor is told `action-key-actor-only`
   instead (§11.8).
3. `action-key-conflict` if the scope's reservation is for other approved content.
4. If the first scope is another's: anything below that would close or answer
   `action-key-not-dispatched` is `action-key-scope-conflict` instead.
5. `action-key-not-dispatched` (`409`) again if the key is closed. A close is read before
   any retained record, because every attempt before it was answered as not dispatched.
6. If the request may hold the first scope, it does so now, durably, before it is answered
   from anything. If another scope took it first, item 4 applies.
7. If the scope holds a retained `action.json`, its evidence or read-back, as any
   request on the key.
8. If a dispatch marker has no answer, the uncertain record and the read-back, as
   any request on the key. A marker above an attempt with none is damage, and counts: it
   does not close. Under a delegation there is then no marker to mint a receipt from, so
   the actor is told `action-journal-invalid` and another sender `action-key-actor-only`.
9. `action-journal-exhausted` if every attempt the key may record was answered as not
   dispatched, there being none left to close.
10. Otherwise nothing was dispatched, and it **closes the key before it answers**: a
    marker of the key's next attempt, recording `closed`, created exclusively and
    made durable, with the first-scope record, likewise durable, naming this scope, or
    `action-key-scope-conflict` if another scope took it first. For a key not seen
    before, the reservation is created with that marker in place. Only then does it
    answer `action-key-not-dispatched` (`409`).

A closed key never dispatches: a later request in its scope is refused as
`action-key-closed` (`409`), once the close is durable, and in any other scope as
`action-key-scope-conflict`. `action-key-not-dispatched` speaks for this store's journal
and the scope that asked: a reservation another subject made before any first scope is
not one it can see, and it is not told so.

Where gateway instances serve one store beside one another (the reference gateway's
PostgreSQL storage kind), a dispatch marker names the instance that holds it. A request,
reconciling or not, that finds the marker of the key's attempt with no answer, held by
another instance that still serves, written less than that dispatch's bound ago (the
write's timeout and the gateway's own bounds, with a margin for the instances' clocks), is
answered `409` with `code` `action_held_elsewhere`, `refusedAt` `action-key` and
`Retry-After` the lease's renewal interval in whole seconds, at least 1, and the fixed
sentence "this action key is being acted on by another instance of this gateway; nothing
was sent under this request, and the same request may be sent again later". It names no
instance; nothing is sent and no receipt is minted. A request that read no marker and then
loses the key's attempt to such an instance is answered the same. Once that instance has
stopped, or the marker is older than the bound, the marker is answered as item 8 says. A
marker the answering instance holds is answered as item 8 says at once. Such a request,
and any request refused after its session was admitted, leaves that session held, holding
no receipt, by the instance that answered it: the same request in the same session sent to
another instance is answered as an acquisition into a session another live instance holds
is (`409` `session_held_elsewhere`, §6), until it reaches the instance that holds the
session or that instance has stopped, after which any instance takes the session up and
answers it. A session holding a receipt is never taken up by an action. The reference
gateway answers `action_held_elsewhere` only from the engine configuration version that
admits a write platform on that kind; until then `/act` is not served there.
Because the close and a dispatch create the same name exclusively, exactly one
succeeds across processes: a close never follows a marker that may have begun, and
no dispatch follows a close. `action-key-not-dispatched` is thereby a stable fact, in
the absence of a restored store: a store restored without `actions/`, like a
journal entry removed by hand, holds no record of what was sent, and no gateway can
tell. `action-key-scope-conflict`, `action-key-outcome-unknown`, `action-key-not-dispatched`
and `action-key-closed` have the body `{"error", "refusal", "refusedAt": "action-key"}`;
`action-key-conflict` and `action-journal-exhausted` are `400` at the `action-key` step,
`{"error", "refusedAt"}`. Nothing is minted for any of them: a close opens no session and
leaves no receipt.
An older gateway refuses a body with either member before reading it, and sends
nothing under a closed marker: it reads one as a dispatch that may have begun, or
refuses the newer intent beside it.

Binding version 3 retains version 2 owner declarations and adds required
`actionRecovery` when it names a write operation. It maps exactly every write
tool to null (unsupported) or an object with optional `idempotencyArgument` and
`readBack`, at least one present. The former is a nonempty top-level argument
name populated with the key before policy checks; a conflicting caller value
is refused. A closed decision policy reaches the member so populated as the
gateway's (§1.2a); a policy of the tool whose `bind`, `fix` or `shape` names
that member, or a value under it, is refused when the configuration is read:
the member holds the action key, which no policy decides. The empty pointer,
which covers the whole arguments, is not refused: a policy that binds or fixes
it holds the gateway's member with the rest. A closed policy so establishes
nothing about that member beyond its holding the request's action key, so a
binding names as `idempotencyArgument` only an argument the target treats as
an idempotency token. `readBack` is
exactly `{tool, arguments, keyPointer, outcomePointer, committedValue}`. The
tool must be an allowed live tool whose owner declares operation `read` and
effect `read` or `read-external`. Each argument maps to
exactly one of `{actionKey: true}`, `{argument: <JSON pointer>}` or
`{literal: <canonical JSON value>}`. Result pointers follow JSON Pointer; the
observed key must equal the action key and the observed outcome must equal
`committedValue`, a nonempty string, to report committed. Any other observation
is unknown. Read-back runs with the live source's credentials and sandbox and
retains its approved descriptor provenance. The binding digest pins this
owner-supplied contract; a provider name alone establishes no guarantee.

### 1.2c The dry-run receipt

A **dry-run receipt** (ADR-0054 decision 2) is the gateway's signed word that a write would have
passed the write's own checks, at the time it was asked, with nothing sent. It is not a receipt of a
session: it is in no session, is not chained, is not retained, and nothing resolves to it. It is a
canonical JSON object signed over the prefix `"judgment-pack-gateway/dry-run/1:"` followed by `canon`
of the object without `signature`, Ed25519, or ES256 exactly as a receipt is (`alg`, §1.2a).

| Member | Form |
|---|---|
| `dryRunVersion` | the string `"1"`, inside the signing input |
| `authority`, `keyId`, `servedAt`, `signature`, `alg` (optional) | as in §1.2a |
| `source` | `<platform>/write` |
| `scope` | optional, §1.2a's form; present exactly when the write source is fixed to a scope identifier |
| `delegation` | optional, §11.7's form, the action's `requester` standing for `caller`; present exactly under a delegation, `admittedAt` being the time of the non-counting admission read |
| `action` | exactly `{requester, decision, cites, tool, request, policy, approvals, approvalsResolved}`, `policy`, `approvals` and `approvalsResolved` optional, each of §1.2a's forms; no `adapter`, `observedAt` or `delivery`, since no target answered |

It has no other member: no `receiptVersion`, `kind`, `sessionId`, `callIndex`, `prevSignature`,
`resultDigest`, `argumentsCommitment`, `witness`, `scopeSalt` or `artifact`. `action.request` is a
fresh salted commitment (`"request:"`, §1.2a) to `{tool, arguments}`; nothing links it to a later
action, whose commitment has another salt.

**As a receipt, anywhere.** A dry-run receipt has no `receiptVersion`, so it is `malformed` at §1.4
order 1 under every receipt verifier, one written before this section included: a file of a store, a
receipt handed to a verifier's receipt interface, or a cited action. A verifier of this release says
why: *a dry-run receipt is not a receipt of a session*. Its signature is under another prefix, so the
members of a receipt signed under it are `signature-mismatch` as a receipt.

**As itself.** `gateway verify-dry-run --public-key <key> [--public-key-alg ES256] <file>`, `<key>`
the key's lowercase hexadecimal characters (64 for Ed25519, the 66 of a compressed point for ES256),
and verify-ts's `verifyDryRun(bytes, key)` answer `{ok, findings, dryRun: true}`, each finding a
`{status}`: `malformed` for a form error (a member missing or out of its form, or a member the table
does not name, `adapter`, `observedAt` and `delivery` among them), `key-mismatch` for a `keyId` or an
`alg` that is not the pinned key's, or `signature-mismatch`. `dryRun` is `true` in every report, so
no report of a dry-run receipt reads as an action's. Neither reads a store. A dry-run receipt
establishes nothing about the action key, and nothing about a later write: the session, the key, the
decision record, the policy and any delegation's budget can all change in between.

### 1.3 Store layout

```
<root>/receipts/<sessionId>/<callIndex>.json   one canonical receipt, newline-terminated
<root>/artifacts/<hex>                          the retained bytes; <hex> is resultDigest's hex
<root>/artifact-removals.jsonl                  optional: one removal record per line (§1.3a),
                                                of a payload or of a session
<root>/labels/<hex>.json                        optional: the reference gateway's session labels
                                                (§3a); a verifier passes the directory over
<root>/journals/<journal>.jsonl                 optional: one journal entry per line (§3f)
<root>/journals/operator.projection.jsonl       optional, in an export by scope (§5a): the operator
                                                journal's projection onto its scope (§3f)
<root>/key-admissions.jsonl                     optional: one key admission per line (§3g)
```

The registry is a separate file: one canonical seal object per line, newline
separated.

A version 3 store has the same layout. Salts are not in it (§1.2a). Decision
records are not in it either: they are the runtime's own files, and a verifier
is handed their directory separately (§4). A store may hold receipts of both
versions across sessions; within one session every receipt is of one version,
and a session that mixes them is `chain-broken` (§1.4).

### 1.3a Payload retention

A gateway keeps the bytes of every result it attests at `<root>/artifacts/<hex>`, and order
7 (§1.4) fails a receipt whose bytes are not there. Two departures from that are defined
(`docs/adr/0028-payloads-a-gateway-does-not-keep.md`): a source that keeps no payload, and a
recorded removal. Neither changes a receipt, a store or a verdict where neither is used. A
removed session (below) is recorded in the same file, and changes §4 step 4 alone.

**A source that keeps no payload.** The operator's configuration may have an acquisition
source keep no payload (`docs/design/engine-config.md`, `artifact`). The gateway then
returns the result to the caller as it always does, digests it into `resultDigest`, writes
nothing at `<root>/artifacts/<hex>`, and mints the receipt with `artifact: "not-retained"`
(§1.2a). The receipt is checked as every receipt is: its form, its key, its signature, its
place, its authority, its session's sequence, chain and seal. Its bytes are checked where a
verifier has them: in the store, where another receipt's call returned the same bytes and
kept them, or in a directory of supplied bytes (§4.1, `--artifacts`). Where it has none, the
receipt is `ok` and the report says so with the observation `artifact-not-retained`.

**A recorded removal.** `gateway remove-artifact` (§6, below) removes the bytes a receipt's
call kept and records the removal first in `<root>/artifact-removals.jsonl`, one record per
line, each line terminated by a line feed:

```
{ "callIndex": <integer>, "keyId": <hex>, "kind": "artifact-removal",
  "receiptSignature": <hex>, "removedAt": <string>, "removedBy": <string>,
  "resultDigest": <digest>, "sessionId": <string>, "signature": <hex> }
```

`signature` = Ed25519, under the gateway's signing seed, over
`"judgment-pack-gateway/artifact-removal/1:" + canon(the record without signature)`,
every other member retained. A record a P-256 key signs holds `alg` besides, signed with the rest,
and is ES256 (§1.5). Its members:

- `sessionId` and `callIndex` — the receipt's, a §3a identifier and an integer from 0 to
  2^53−1;
- `receiptSignature` — the receipt's `signature` member, 128 lowercase hexadecimal
  characters;
- `resultDigest` — the receipt's `resultDigest`, `"sha256:"` and 64 lowercase hexadecimal
  characters;
- `removedAt` — when, `YYYY-MM-DDThh:mm:ssZ` in UTC, naming an instant: a date the
  calendar holds, an hour from 00 to 23, a minute and a second from 00 to 59 (no leap
  second);
- `removedBy` — the label the operator gave the command, a string of the form of a scope
  identifier (§1.2a, `scope`); a label, not a credential: the key signed the record, and
  nothing establishes who ran the command;
- `keyId` — the key id of the key that signed the record, 32 lowercase hexadecimal
  characters.

**Loading.** The file is read only where it is a regular file: nothing at its path, and
anything there that is not a regular file — a directory, a FIFO, a link, whatever the link
leads to — is not read, and no record loads (§4.1); a link is not followed, so the records a
verifier reads are the store's own bytes. A line is the bytes before a line feed. A record
loads when its line is of at most 4096 bytes, its line feed not counted, and is one JSON
object holding exactly the members of its `kind` — the nine above for `artifact-removal`,
those of "A removed session" (below) for `session-removal` and `scope-removal` — no name
twice, each of the form given; its `keyId` names a key the walk of §3b reached; and its
signature verifies under that key, over its kind's prefix. A line that is not so loads
nothing and is no finding: a torn last line, left by an interrupted append, is such a line,
and so is a longer line, which a verifier need read no further than its bound — a record a
command writes is under 1200 bytes, so the bound is one no record it writes reaches, and a
reader holds one line at a time. A record that repeats one loaded,
or names the same receipt as one, adds nothing a verifier need keep. A record **names** a receipt when its `sessionId` is the receipt's session
directory, its `callIndex`, `receiptSignature` and `resultDigest` are the receipt's own, and
its key is the receipt's key or a key the walk reached after it. A record that names no
receipt in the store is nothing the verifier reports. The file is no part of the registry:
it is in the store, where one who can write to the store can delete it or a line of it —
which makes a removed receipt `artifact-missing`, a failure, never a pass — but cannot write
a record that loads without the key, nor make one record name another receipt, since the
receipt's signature is in it.

**The artifact step.** Orders 7 and 8 of §1.4 read, for a receipt that reaches them:

1. Where the verifier reads bytes at `<root>/artifacts/<hex>`, as it always has, they are
   re-digested, whatever else holds: another digest is `artifact-mismatch`. So a payload
   changed after its removal was recorded, or put back other than it was, fails as a
   changed payload always has; and a record for a receipt whose bytes are there changes
   nothing.
2. Where nothing is there — the path names no file, no directory and no link, a link that
   leads nowhere being something — the receipt passes order 7 when it carries
   `artifact: "not-retained"` or a record that loads names it; otherwise it is
   `artifact-missing`, as before either was defined. Something at the path the verifier
   reads no bytes from — a directory, a link that leads nowhere — is read as it was before
   this section, `artifact-missing`, whatever the receipt carries.
3. Where a receipt passed order 7 without bytes in the store and the verifier was given a
   directory of supplied bytes holding a file named `<hex>`, that file is re-digested:
   another digest is `artifact-mismatch`.
4. A receipt that passes with no bytes re-digested at all carries the observation
   `artifact-not-retained` when it carries the member, and `artifact-removed` when a record
   names it and it does not. Bytes re-digested and matching, in the store or supplied, are
   an `ok` with no observation: the bytes were checked, as for any kept receipt.

Supplied bytes are never read for a receipt without the member and without a record: a
kept receipt whose bytes are gone is `artifact-missing` whatever is supplied.

**What it establishes.** `artifact-not-retained` on a receipt that verifies: that the
holder of the gateway key, minting the receipt, kept no payload for it, and that the digest
it signed is the digest of what it returned. `artifact-removed`: that a holder of a gateway
key the walk reached signed a record that this receipt's payload was removed, when and under
which label it says. Neither establishes what the payload was, that a copy of it exists
anywhere, or that a holder of the bytes has the bytes the digest names; a reader that holds
bytes it says are the payload checks them by digest, as `--artifacts` does. A removal record
does not establish that the bytes were the receipt's when they were removed: the command
refuses to remove bytes that are not (§6), and a verifier cannot see what was removed.

**A removed session.** `gateway remove-scope`, and on the PostgreSQL kind `gateway store
remove-scope` (§6, "Removing one scope identifier's records";
`docs/adr/0034-removing-one-scope-identifiers-records.md`), remove every session of one
scope identifier and record the removal first, in the same file, under the same bound and the
same loading: one record for each sealed session removed, and one for the call.

```
{ "finalCount": <integer>, "keyId": <hex>, "kind": "session-removal",
  "removedAt": <string>, "removedBy": <string>, "scope": <string>,
  "scopeSalt": <hex>, "sealSignature": <hex>, "sessionId": <string>, "signature": <hex> }

{ "keyId": <hex>, "kind": "scope-removal", "openSessions": <integer>,
  "payloads": <integer>, "receipts": <integer>, "removedAt": <string>,
  "removedBy": <string>, "scope": <string>, "sealedSessions": <integer>,
  "signature": <hex> }
```

`signature` = Ed25519, or ES256 (§1.5), under a key the walk of §4 step 2 reached, or, for a
`session-removal` record of `retain` alone, under a removal key a statement names (§3i), over
`"judgment-pack-gateway/session-removal/1:"`, or `"judgment-pack-gateway/scope-removal/1:"`,
`+ canon(the record without signature)`, every other member retained: each kind's prefix is
its own, so no record is read as another kind's, as a seal or as a receipt. A record a P-256 key
signs holds `alg` besides, signed with the rest, and is ES256 (§1.5). Their members:

- `sessionId` — the removed session's, a §3a identifier;
- `sealSignature` — the signature of the session's seal, the first that loaded for it in the
  walk of §4 step 2 (§3, §3c), as the 128 lowercase hexadecimal characters of its bytes;
- `finalCount` — that seal's `finalCount`, an integer;
- `scope` — the scope identifier removed, of its form (§1.2a, `scope`);
- `scopeSalt` — on a `session-removal` record of a session sealed by a seal of version 3 (§3,
  "A seal of version 3") alone: the scope salt the session's receipts carried, of its form
  (§1.2a, `scopeSalt`); a record of any other session holds the other nine members, as before;
- `sealedSessions`, `openSessions`, `receipts` and `payloads` — what the call removed: the
  sessions a seal closed and those none closed, their receipts, and the payloads, each an
  integer from 0 to 2^53−1;
- `removedAt`, `removedBy` and `keyId` — as in an `artifact-removal` record.

A `session-removal` record **names** a sealed session when its `sessionId` is the session's,
its `sealSignature` is the signature of the session's first loaded seal and its `finalCount`
that seal's, and its key is the key the seal loaded under or a key the walk reached after it;
where that seal is of version 2 (§3, "A seal of version 2"; §3c, "Naming the scope"), its
`scope` digested in the session is also the seal's `scopeDigest`, and where it is of version 3,
its `scope` digested over its `scopeSalt` (§3, "A seal of version 3") is, so a record of
another scope identifier, or of none of the salt, names no such session. §4 step 4 reads it: a sealed session absent from the store that a record names is no finding,
and the report carries the observation `session-removed`, of the session; one that no record
names is `sealed-session-missing`, as before. A session a record names that the store still
holds — a removal cut off before its files went — is verified as it is, and the record changes
nothing for it. A record that names no sealed session is nothing the verifier reports. Records
naming one seal by the same members, `scope` among them, add nothing a verifier need keep
beyond the one whose key the walk reached last. No step of §4 reads a `scope-removal` record: it is what the call says
of itself, for a reader of the file. One who can write to the store can take a record away,
which makes the session `sealed-session-missing`, a failure, never a pass; cannot write one
that loads without the key; and cannot make one name another session's seal, since the seal's
signature is in it.

`session-removed` establishes that a holder of a gateway key the walk reached signed a record
that the session this seal closed was removed, when, under which label and of which scope
identifier it says. It does not establish what the session held, that every receipt of it
carried that scope identifier, or that no copy of it exists anywhere: the commands refuse a
session holding a receipt of another scope identifier or of none (§6), and a verifier cannot
see what was removed. It is the key holder's statement, as a seal is: the holder of the key
can remove any session and record it so, and the record does not tell a removal the operator
meant from one the key holder made.

**A record under a removal key.** A `session-removal` record whose `keyId` is the key id of a
removal key a statement that loads names (§3i) is a record under a removal key. It holds two
members more, `acknowledgment` and `permit`, each one JSON object (§3i), and names a sealed session
by §3i's rule alone: its reach, its run, the scope its seal names, the acknowledgment and the
permit, every one. A sealed session absent from the store that such records name is no finding
where every one of them holds, and the report carries the observation `session-retained`, of the
session, in place of `session-removed`; otherwise it is the first failing record's finding (§3i,
"Several records naming one session"). A record under a key the walk reached holds neither member,
as before, and one that holds either names no session. A verifier written before §3i (the gateway
of v0.56.0 and earlier, in Go and in TypeScript) reaches no removal key, so a record under one
names nothing for it, and the session is `sealed-session-missing`: it fails where this release
passes, and passes nothing this release fails.

**A verifier written before this section** — one of `v0.26.0` or earlier, in Go and in
TypeScript alike — tolerates the member, as it tolerates any signed member it does not know,
and does not read `artifact-removals.jsonl`. Its artifact step is order 7 and 8 as they were:
for a receipt carrying `artifact: "not-retained"` with no bytes in the store, and for a
receipt whose bytes were removed under a record, it reports `artifact-missing`, and the
report's `ok` is false; where bytes are there it re-digests them as this version does. It
takes no `--artifacts` and refuses the option as a usage error, giving no verdict. It holds
the member to no form, so it answers `ok` for a receipt, its bytes in the store, whose
`artifact` this version reports `malformed`: of another value or type, or on an action. Beyond that one kind it passes no receipt this
version fails, and it fails the receipts this version passes with an observation.

**A verifier written before removed sessions** — one of `v0.28.0` or earlier, in Go and in
TypeScript alike — loads no `session-removal` or `scope-removal` record, since neither holds an
`artifact-removal` record's members, and a line that loads nothing is no finding. It reports a
removed sealed session `sealed-session-missing`, and the report's `ok` is false; it answers
every other store as this version does.

### 1.4 Verification statuses

Per receipt, the ladder below yields **at most one status**, taken at the first
failure in this order. (§4 steps 5, 6 and 8 add findings of their own to a
version 3 action receipt that passed the ladder, beside its `ok`; those are not
statuses of the ladder and do not replace it.)

| Order | Status | Condition |
|---|---|---|
| 1 | `malformed` | unparseable, duplicate member names, missing `signature`, `callIndex` not an integer, `resultDigest` not of the stated form, or `signature` not hex; for version 3, **any** violation of a structural constraint §1.2a states — a member required absent, a member of another type than stated, a nullable member neither `null` nor of its stated shape, `kind` or `shape` outside its enumeration, the object for the kind missing or its sibling present, a digest or a signature not of its stated form, `pageItems` present and not an array of digests, `requester` `null`, `cites` not an array of objects of the stated shape, `policy` present and not a digest, `action.approvals` present and not of its stated form, `action.approvalsResolved` present and not `true` or present without `action.approvals`, `decision.recordBytes` present and not `"exact"`, `witness` present and not an object whose `origin`, `keyId` and `trail` are each of their stated forms, `delegation` or `reconciler` present and not of its stated form (§11.7), `scope` present and not a string of its stated form, `artifact` present and not the string `"not-retained"` or on a receipt that is not an acquisition — and never a relational one but the comparisons within one receipt that §11.7 states: `caller` `null` or naming another issuer or subject than `delegation.subject`, an action's `requester` likewise, and `reconciler` on a receipt that is not an acquisition carrying `reconciliation` |
| 2 | `unsupported-version` | `receiptVersion` is neither `"2"` nor `"3"` |
| 3 | `key-mismatch` | `keyId` is not the key id of a key the verifier reached (§3b): the key it pinned, or a key a rotation it followed rotated to; nor of a key an admission that loads admits at the receipt's `servedAt` (§3g) |
| 4 | `signature-mismatch` | the signature does not verify, under the key `keyId` names, over the input §1.2 or §1.2a defines for the receipt's version |
| 5 | `misfiled` | the filename stem is not `callIndex`, **or** `sessionId` is not the directory name |
| 6 | `authority-mismatch` | `authority` is not the expected authority |
| 7 | `artifact-missing` | no artifact at `resultDigest`'s path, and the receipt neither carries `artifact: "not-retained"` nor is named by a removal record that loads (§1.3a) |
| 8 | `artifact-mismatch` | the artifact re-digests to something else; or, for a receipt that passed order 7 with no artifact in the store, bytes supplied for it do (§1.3a) |
| — | `ok` | none of the above |

Both halves of `misfiled` are load-bearing: without the `sessionId`↔directory
binding, a genuine session could be copied into a store under a different
directory name whose seal happens to record the same count.

A finding carries `sessionId`, `status`, and the receipt's `callIndex` — except a
`malformed` finding, which carries `file`, the receipt's filename, in place of
`callIndex`: a receipt refused at order 1 has not established what its index is,
whatever the text claims, and this holds for a version 3 receipt refused for a
§1.2a violation as it does for one that never parsed. In every per-receipt
finding, `sessionId` is the name of the session directory the receipt was found
in, never the value the receipt claims: a `misfiled` receipt claiming another
session is reported under the directory that holds it, so a session-scoped
reading (§5a.1) sees every failure in the session it scopes to. Version 2 has
always reported both so; version 3 changes nothing here.

Per session, over the receipts that passed:

- if their `callIndex` values are not exactly `0..n-1`, the session reports
  **`sequence-broken`** and **the chain is not checked** — a chain cannot be
  reconstructed over a sequence with a hole;
- otherwise each `prevSignature` must name the previous receipt's `signature`,
  each receipt's `receiptVersion` must equal the session head's
  (`callIndex` 0), and each receipt's key must be the key of the receipt before
  it or a key the walk of §3b reached after that one (a key an admission admits stands, for this, at
  the place of the key that signed its admission, §3g), and the **first** break of
  any of these kinds, walking the passing
  receipts in index order, reports one **`chain-broken`** for the session — the
  session-level finding, with `callIndex` `null`, exactly as a `prevSignature`
  break does. In a store whose registry holds no rotation statement every
  receipt that passed is under the one key pinned, and the third kind cannot
  arise. A receipt that failed the ladder takes no part in this walk, and
  a session whose sequence is broken is not walked at all.

A receipt that fails is excluded from that reconstruction, so a failure at
`callIndex` 0 in a session where any other receipt passed also produces
`sequence-broken`. That second finding is a consequence of position, not
additional evidence. A session in which **no** receipt passed has an empty
passing set, which is `0..n-1` with `n` = 0: it is not broken, and the
session reports its failures and nothing about its sequence or chain.

The version of a receipt decides which structural checks order 1 applies and
which signing input order 4 uses; the two versions are otherwise verified by
the same steps, and a version 2 receipt verifies under a version 3 verifier
exactly as it did before. A verifier that knows version 2 alone does not verify
a version 3 receipt: it reports `malformed`, because the receipt lacks
`argumentsDigest`, or `unsupported-version`, according to which of its order-1
checks it reaches first — a refusal either way, never an acceptance. Version 2
receipts are relabelled `"3"` at their peril: they lack every member §1.2a
requires and fail at order 1, not at the signature.

### 1.5 The signature algorithm: Ed25519, and ECDSA P-256 from engine configuration version 40

Every signature this document defines is Ed25519, by §8.4's equation and key rule, unless the record
names another algorithm. From engine configuration version 40, a gateway may sign with an ECDSA P-256
key that a key service holds at its hardware protection level
(`docs/adr/0053-an-ecdsa-p256-signer-at-a-key-services-hsm-protection-level.md`). This section states
that algorithm once, and every record kind it names takes it as stated here.

Nothing here changes what an Ed25519 record is. A record that an Ed25519 key signs carries no member
this section adds, and is byte for byte what it was.

**The algorithm.** `ES256` is ECDSA over the curve P-256 with SHA-256 (FIPS 186-5; SEC 2's
secp256r1), with these parameters:

- the prime `p` = 2²⁵⁶ − 2²²⁴ + 2¹⁹² + 2⁹⁶ − 1;
- the curve `y² = x³ − 3x + b` over it, with `b` as the curve defines it;
- `n`, the order of the base point. It is odd, and the cofactor is 1.

**The member `alg`.**

- A record that a P-256 key signs holds the top-level member `alg`, the string `"ES256"`. A record that
  an Ed25519 key signs holds none, and no record names Ed25519 by a member.
- A record whose `alg` is any other value, or is not a string, does not hold its form, with the
  consequence its kind gives below.
- `alg` is inside every kind's signing input, so it is never removed or changed without the signature
  failing.

A rotation statement names a second key, and beside that key it holds `nextAlg` or `previousAlg`, on
the same rule (§3b).

**The key.** A P-256 public key is its compressed point (SEC 1 §2.3.3): the byte `02` where y is even
or `03` where it is odd, then the 32 bytes of x, big-endian. That is 33 bytes, written as 66 lowercase
hexadecimal characters.

The key rule for P-256 accepts a key when:

- its first byte is `02` or `03`;
- x < p;
- x³ − 3x + b is a square modulo p, so that the point exists.

The uncompressed form (`04` and 64 bytes) is refused, and so is any other length. The cofactor is 1,
so a point that exists has order n, and no point needs refusing for its order.

**The key id** of a P-256 key is the first 32 lowercase hexadecimal characters of SHA-256 over its 33
bytes. An Ed25519 key's key id is unchanged (§1.2).

For illustration only, take the synthetic scalar of 32 bytes `01` repeated. It is a key no gateway
holds, and the corpus builds its vectors from it. Its compressed point is
`026ff03b949241ce1dadd43519e6960e0a85b41a69a05c328103aa2bce1594ca16`, and its key id is
`dbdb99c64b3d511f72c88fb6c054da73`.

**The signature.** It is `r||s`, each a 32-byte unsigned big-endian integer: 64 bytes, written as 128
lowercase hexadecimal characters wherever a kind's `signature` member is written. It verifies under a
P-256 key when:

- 1 ≤ r ≤ n − 1;
- 1 ≤ s ≤ (n − 1)/2, the low-S rule;
- ECDSA verification (FIPS 186-5 §6.4.2) holds, with the message digest being SHA-256 over the kind's
  signing input, which this section leaves unchanged but for `alg`.

The low-S rule leaves one encoding for each signature. A signature's bytes are what `prevSignature`,
`receiptSignature`, `sealSignature` and `cites[*].signature` name it by.

- A high-S signature, one with s > (n − 1)/2, does not verify.
- A DER-encoded signature does not verify.
- A signature of another length is what each kind already says of one: for example, `malformed` in a
  version 3 receipt (§1.2a), and `rotation-break` in a rotation statement (§3b).

A gateway signing with a P-256 key writes only signatures that verify so.

ES256 signatures are not reproducible: two signings of one input differ. Nothing in this document
makes a signature again in order to compare it with one made before.

**Choosing the algorithm.** A verifier verifies a record's signature by the algorithm its `alg` names,
Ed25519 where it holds none. A receipt of version 2 is the one kind that may not hold `alg`: holding it,
of any value, it is `malformed` (§1.2), and it is never verified as ES256. A verifier does so under the key the record's `keyId` names among the keys it
holds, and only where that key is of that algorithm.

A key carries the algorithm it was given with, and its length or form is only held to that algorithm,
never read as one. A key is given with its algorithm by:

- the verifier's pin. A verifier that pins a P-256 key pins it with its algorithm: `gateway verify
  --public-key-alg ES256` reads the key's 66 lowercase hexadecimal characters on standard input, exactly;
  verify-ts takes `{alg: "ES256", key: <66 lowercase hexadecimal characters>}`. With no option the pin is
  Ed25519, its 32 raw bytes on standard input, unchanged. A store signed by a P-256 key from its first
  receipt is verifiable by such a pin, with no rotation;
- a rotation's `nextAlg` or `previousAlg` (§3b);
- a key-history entry's `alg` (§3e).

A key of the other algorithm with the key id named is not the key the record names, and the result is
the kind's key failure:

- a receipt is `key-mismatch` (§1.4 order 3);
- a seal or a record loads nothing;
- a rotation statement fails §3b's checks 2 or 5.

**Where `alg` sits.** Every kind signed by the gateway's key:

| Kind | Section | Signing input with `alg` |
|---|---|---|
| Receipt of version 3, an acquisition's or an action's | §1.2a | everything but `signature`, unchanged: `alg` is among the members it retains |
| Seal of §3's form | §3 | the prefix and `canon` of exactly the five members `alg`, `finalCount`, `keyId`, `sealedAt` and `sessionId` |
| Seal of version 2 or 3, and seal made after an interruption | §3, §3c | everything but `signature`: one member more than the form lists |
| `key-rotation` and `key-continuation` statements | §3b | everything but `signature`: `alg` for the statement's signer, and `nextAlg` or `previousAlg` for the key the statement names |
| Store continuation | §3d | everything but `signature` |
| Artifact-removal, session-removal and scope-removal records | §1.3a | everything but `signature` |
| Statement of a removal key | §3i | everything but `signature`: `alg` for the signing key in force, and `removalAlg` for the removal key it names |
| Session-removal record under a removal key | §1.3a, §3i | everything but `signature`: `alg` for the removal key; the `acknowledgment` and `permit` it carries keep their own `alg` |
| Permit line | §3i | everything but `signature`, as an acknowledgment line: `alg` for the acknowledging key |
| Descriptor statement | §9 | everything but `signature` |

**Kinds this section does not change:**

- A receipt of version 2 is Ed25519 alone (§1.2).
- The witness statement (§8) is signed by the seed and stays Ed25519.
- The key-history answer (§3e) is not signed itself. Its entries hold `alg` for a P-256 key.

**A verifier written before this section** reads a P-256 record as one that fails, and never as valid:

- A `key-rotation` naming a P-256 key is not of its form to that verifier, and is `rotation-break`, so
  the keys it reaches end at the last Ed25519 key.
- A version 3 receipt, and a seal of §3's form, carrying `alg` are tolerated as members, but their
  `keyId` names no key that verifier reached. The receipt is then `key-mismatch`, and the seal loads
  nothing.
- Every other kind holds exactly its members, so carrying `alg` refuses it.

## 2. What per-receipt verification catches, and what it cannot

`attest.verify_store` checks every receipt against the public key: signature, key
id, location binding, result re-digest, per-session `callIndex` sequence, and the
`prevSignature` chain. That
makes a store *internally* consistent-or-not. Two attacks leave a store internally
consistent yet not faithful:

- **Whole-session replay.** A genuine session — every receipt validly chained and
  signed under the real key — copied verbatim into another store passes
  `verify_store` there too. Nothing inside a session says *which store it belongs
  to* or *that it is current*.
- **Final-tail rollback.** Deleting the last *k* receipts of a session leaves a
  shorter prefix `0..n-k-1` that is still a valid chain. `verify_store` cannot know
  the session once had more, because the evidence that it did was in the deleted
  receipts.

Both require an anchor **outside** the store: a record of which sessions exist and
how many receipts each finally held, kept by the party that did the attesting and
not forgeable by whoever holds the store.

## 3. The seal

When a session closes, the gateway seals it. A seal is one append-only record:

```
{ "sessionId": <string>, "finalCount": <integer>, "sealedAt": <string>,
  "keyId": <hex>, "signature": <hex> }
```

`signature` = Ed25519, under the gateway's signing seed, over
`"judgment-pack-gateway/seal/2:" + canon({sessionId, finalCount, sealedAt, keyId})`.
The context prefix domain-separates a seal signature from a receipt signature
(`"judgment-pack-gateway/receipt/2:"`) so neither can be replayed as the other.

Checking a seal needs only the **public** key — see §5.

**A seal under a P-256 key** (§1.5, from engine configuration version 40) holds `alg` in each of its
forms. A seal of the form above then signs five members, not four:
`"judgment-pack-gateway/seal/2:" + canon({alg, finalCount, keyId, sealedAt, sessionId})`, so its
`alg` is signed with its count, and it is ES256. It loads (§4 step 2) only where its `keyId` is the
current key's, that key is a P-256 key, and the signature verifies over those five members. A seal of
the form above holding no `alg` is signed over the four members and verified as Ed25519, as before,
and loads only under an Ed25519 key; a seal of either signing input under a key of the other algorithm
loads nothing. A seal of version 2 or 3 (below), and a seal made after an interruption (§3c), holds
`alg` beside the members its form lists, signed with every other member, and loads only where its
`alg` names the current key's algorithm: such a line of version 2 or 3 holds eight members where its
form lists seven.

**A seal of version 2.** A session is of one scope (§6, `/acquire`): its receipts all carry
one scope identifier (§1.2a, `scope`), or all carry none. A session of a scope identifier was
sealed, by the release that brought it, by a record that names it by its digest, never by the
identifier (`docs/adr/0036-a-session-is-of-one-scope-identifier-and-its-seal-names-it.md`);
this gateway seals one with a seal of version 3 (below), and with this form only after an
interruption, a session whose receipts an earlier release minted with no salt (§3c, "Naming the
scope"):

```
{ "finalCount": <integer>, "keyId": <hex>, "scopeDigest": <string>, "sealVersion": "2",
  "sealedAt": <string>, "sessionId": <string>, "signature": <hex> }
```

`signature` = Ed25519, under the gateway's signing seed, over
`"judgment-pack-gateway/seal-version/2:" + canon(the record without signature)`, every other
member retained, so the scope is signed with the count. `scopeDigest` is the scope identifier
every receipt of the session carries, of the form §1.2a gives it, digested in the session:
`"sha256:"` and the 64 lowercase hexadecimal characters of SHA-256 over
`"judgment-pack-gateway/seal-scope/1:" + canon({"scope": <identifier>, "sessionId": <the
seal's sessionId>})`. A registry line therefore carries no scope identifier: a reader of the
registry learns of a sealed session that it is of some scope, and can tell which only by
digesting an identifier it already holds or guesses; the session's id is in the digest, so two
sessions of one scope carry different digests. The digest is not keyed, and `/registry` is open
(§6), so a reader who guesses a scope identifier can test it against each sealed session of
this form and learn which sessions are of it, with their `finalCount` and `sealedAt`: a scope
identifier hides which of its sessions an earlier release sealed only where it cannot be
guessed (§6, "Caller scope identifiers"). A seal of version 3 (below) closes this for every
session sealed since. `finalCount` is an integer from
0 to 2^53−1; `keyId` 32 lowercase hexadecimal characters; `sealedAt` `YYYY-MM-DDThh:mm:ssZ` in
UTC. A session of no scope is sealed in the form above, the bytes it was sealed with before.
The member `sealVersion` is what selects the form: a registry line that is one JSON object
holding `sealVersion` and no `kind` is read as a seal of that version and as nothing else,
never as a seal of the form above, whose signature covers four members under another prefix.
A line of `sealVersion` `"2"` loads (§4 step 2) when it holds exactly the seven members above,
no name twice, each of the form given (`scopeDigest` of the digest form of §1.2a, which a
verifier checks without knowing the identifier), its `keyId` is the key current at its line in
§3b's walk, and its signature verifies under that key; a line of any other `sealVersion`, or not
so, a line holding a member `scope` among them, loads nothing, a line of `sealVersion` `"3"`
being read under its own rule (below). A seal of version 2 anchors its
session as a seal of the form above does, and a verifier holds the session's receipts to the
scope it names (§4 step 3, `seal-scope-mismatch`). A seal of version 2 over receipts that carry
`scopeSalt` is held to the scope alone, and the salt is not checked: this gateway writes none, and
only the holder of the signing key could. A verifier written before version 2 reads such a line as a seal of the
form above whose signature does not verify, so it loads nothing and the session is
`unregistered-session` to it: it fails closed, and a reader of a store with scoped sessions
needs a verifier of this version.

**A seal of version 3.** A session of a scope identifier is sealed by a record of version 2's
members whose digest is taken over a salt the registry does not hold
(`docs/adr/0042-a-seal-names-its-scope-over-a-salt-the-registry-does-not-hold.md`):

```
{ "finalCount": <integer>, "keyId": <hex>, "scopeDigest": <string>, "sealVersion": "3",
  "sealedAt": <string>, "sessionId": <string>, "signature": <hex> }
```

`signature` = Ed25519, under the gateway's signing seed, over
`"judgment-pack-gateway/seal-version/3:" + canon(the record without signature)`, every other
member retained. `scopeDigest` is `"sha256:"` and the 64 lowercase hexadecimal characters of
SHA-256 over `"judgment-pack-gateway/seal-scope/2:" + canon({"salt": <the session's scope salt>,
"scope": <identifier>, "sessionId": <the seal's sessionId>})`, the salt being the session's
`scopeSalt` as its receipts carry it (§1.2a). The salt is 32 random bytes and is in no registry
line, so a reader of the registry alone learns of a sealed session that it is of some scope and
cannot test a guessed identifier against it, and the digests of two sessions of one scope are
unrelated to each other and to the identifier; a reader holding a receipt of the session holds
the salt and the identifier, and tests the seal as the verifier does. A seal's `finalCount`
and `sealedAt` remain open to every reader of the registry, as for every seal. A line of
`sealVersion` `"3"` loads (§4 step 2) when it holds exactly the seven members above, no name
twice, each of the form given in version 2, its `keyId` is the key current at its line in §3b's
walk, and its signature verifies under that key and the prefix above; otherwise it loads
nothing, and in particular a seal of version 3's members signed under version 2's prefix, or of
version 2's under version 3's, loads nothing. A seal of version 3 anchors its session as a seal
of version 2 does, and a verifier holds the session's receipts to the scope and the salt it
names (§4 step 3, `seal-scope-mismatch`): a receipt carrying no `scopeSalt` is of no salt the
seal names. A session that holds no receipt is sealed in §3's form whatever its scope: no
receipt carries a salt for the digest to be taken over, and none is there for the digest to be
held to. A verifier written before version 3 loads no such line, as it loads no line of a
version it does not know, and the session is `unregistered-session` to it.

The registry is an append-only file, one seal per line. A seal is appended on a line of its
own: a gateway that finds the registry's last line unterminated — an earlier seal written in
part, or whole but for its newline — ends that line before it writes the record, since a
record joined to it would make one line that is no seal (§4 drops it) and lose both. Sealing a session that is already sealed is **refused** — a session's
`finalCount` can never be re-sealed to a smaller value, so a seal cannot be walked
backward to excuse a rollback. A session is already sealed when the registry holds a seal for
it that §4 step 2 loads, of this form, of version 2 or 3 or the form of a seal made after an interruption (§3c) — a JSON object whose `keyId` is the gateway's own and whose signature
verifies under its public key, or, in a registry holding rotation statements, the key current at
its line in the gateway's own reading (§3b) — and a line that names the session and is no such seal (a
signature that does not verify, a foreign `keyId`, a member missing) establishes no seal for
`/seal` either, as it establishes none for `/acquire` (§6): the gateway appends the new seal
beside that line, which stays where it is, and answers `200` with the seal record, and §4
step 2 loads the new seal, since it is the session's first seal that loads.

A gateway makes its registry, empty, when it starts without one — only where nothing is, never
through a link, and only for a store with no history — so that from then on the registry's
absence is never an empty registry to it. No lookup can prove an absence (§4.1): a device or a
network share that has gone away can answer as a missing file does. So once the gateway has
started, a registry that is not there is one it cannot read: an acquisition into a session it
does not hold (§6), a seal, `/registry` and `/verify` refuse it. A store that holds a session
has run before, and its registry may hold that session's seal, so a gateway whose store holds a
session and whose registry is not there refuses to start: the registry is to be restored, or,
by an operator who knows no session was ever sealed, made empty by hand. What remains cannot be
told apart: a registry and a session history lost or hidden together — a mount that is not
there yet, holding both — look like a fresh installation, and the gateway makes a fresh registry
for it.

## 3a. Session identifiers

A session id names a directory under the store, and a verifier discovers sessions by
**enumerating** that directory. The id is caller-supplied and the caller sits outside
the trust boundary, so it is constrained to a flat token:

```
[A-Za-z0-9._-]{1,128}          (and never "." or "..")
```

Anything else — an absolute path, a `..` segment, a nested path — is refused
(`400` over HTTP) before any source runs. This is load-bearing, not hygiene: an id
that escaped the receipts root would produce **genuinely attested, gateway-signed
receipts that verification could never enumerate**, so `/verify` would answer `ok`
for a store missing sessions the gateway had itself signed — silently voiding §4's
coverage guarantee. The store enforces the same rule on write, so the guarantee does
not rest on the HTTP layer alone.

**Labels.** From the reference gateway's engine configuration version 39 (ADR-0051), the
`session` a caller sends to `/acquire`, `/seal` and `/act` (§6) is a **label** of the same
form, in the namespace of the session's scope (its scope identifier, or none), and the gateway
mints the session id: 32 lowercase hexadecimal characters from 128 random bits, on the label's
first use there. Receipts, seals and the registry carry the session id as before, and a
verifier reads them as before. The filesystem kind keeps each label at
`<root>/labels/<hex>.json`, where `<hex>` is the lowercase hexadecimal SHA-256 over
`"judgment-pack-gateway/session-label/1:" + canon({"label": <label>, "scope": <identifier or
null>})`, holding `canon({"label", "scope", "sessionId"})` and a line feed. A verifier does
not read `labels/`: it passes the directory over, and a store holding it verifies exactly as
the same store without it.

**Nonce labels.** From engine configuration version 58 (ADR-0051, amended 2026-12-06), a label of
the form `^agent-[0-9a-f]{64}$` is its own session's id. No id is minted on its first use, and the
receipt's `sessionId` is the label.
- **The prefix is reserved** for a value drawn at random for one call. A label of the form that is
  not random is still the session id: it reaches the registry, and a scope that can compute it can
  learn whether it is in use, or use it first.
- **Every other label** is minted an id as above, among them a word and a digest a caller builds
  (`doc-` and a SHA-256, say). No minted id, and no label of the MCP front's own (`mcp-` and 32
  hexadecimal characters), is of the form.

The id is of the flat-token form above, so a verifier reads it as any other. Session ids stay
unique across the store. So a nonce label's first use in a namespace is refused, `400` with code
`session_refused`, when its value is already a session id of the store: a session of any scope, a
label of any namespace, a seal in the registry, or a removal record. The answer is the same bytes
whichever of these holds it, and also when another request takes the value between that read and
the call's admission. The filesystem kind
keeps such a label at `<root>/labels/<hex>.json`, where `<hex>` is the lowercase hexadecimal
SHA-256 over `"judgment-pack-gateway/session-id/1:" + <id>`, the name of the id alone, holding the
same `canon({"label", "scope", "sessionId"})` and a line feed, with `sessionId` equal to `label`.
Every other label is kept and minted as above, and so is a label of the nonce form below that
version.

## 3b. Key rotation: the continuity statement

A gateway's signing key can be replaced without leaving what it signed before
unverifiable. A **rotation** is two registry lines, appended together: a
`key-rotation` statement, signed by the key rotated **from**, naming the key rotated
**to**; and a `key-continuation` statement, signed by the key rotated to, naming the key
it continues. Together they are the **continuity statement**. They take the shape of
the runtime's `key-rotation` line in its record-signature sidecar — a `kind`, the
signing key's `keyId`, the next key's 32 bytes as `next` — under a prefix of this
gateway's own; the runtime's line is still followed nowhere here (§1.2a, `policy`).
A verifier given the key it pinned (§5) follows the rotations from that key, each
under the key before it, and takes every later key from them (§4 step 2). A store
whose registry holds no rotation statement verifies exactly as it did before this
section existed.

| Member | Form | Statement |
|---|---|---|
| `kind` | `"key-rotation"` or `"key-continuation"` | both |
| `rotationVersion` | the string `"1"` | both |
| `rotation` | an integer from 1 to 2⁵³−2 | both: this rotation's ordinal in the registry, 1 for the first |
| `rotatedAt` | `YYYY-MM-DDThh:mm:ssZ`, the form of `witnessedAt` (§8.2) | both: the gateway's clock when it rotated, the same in the two |
| `keyId` | 32 lowercase hexadecimal characters | both: the key id (§1.2) of the key that signs the statement |
| `alg` | optional: the string `"ES256"` | both: present exactly when the key that signs the statement is a P-256 key (§1.5) |
| `next` | 64 lowercase hexadecimal characters; 66 where `nextAlg` is present | `key-rotation`: the 32 bytes of the key rotated to, or its 33-byte compressed point (§1.5) |
| `nextAlg` | optional: the string `"ES256"` | `key-rotation`: present exactly when the key rotated to is a P-256 key |
| `nextKeyId` | 32 lowercase hexadecimal characters | `key-rotation`: the key id of `next` |
| `previous` | 64 lowercase hexadecimal characters; 66 where `previousAlg` is present | `key-continuation`: the 32 bytes of the key rotated from, or its 33-byte compressed point |
| `previousAlg` | optional: the string `"ES256"` | `key-continuation`: present exactly when the key rotated from is a P-256 key |
| `previousKeyId` | 32 lowercase hexadecimal characters | `key-continuation`: the key id of `previous` |
| `signature` | 128 lowercase hexadecimal characters, the 64 bytes of an Ed25519 signature, or, where `alg` is present, of an ES256 signature (§1.5) | both |

`alg`, `nextAlg` and `previousAlg` are members from engine configuration version 40 (§1.5). A statement
holding none of them is the statement it was, byte for byte.

A registry line is a **rotation statement** when §1.1's parser reads it as one JSON
object whose `kind` member is the string `"key-rotation"` or `"key-continuation"`. A
rotation statement is never a seal, and every other line is read as a seal is (§4 step
2), as before. A rotation statement **holds its form** when it has exactly the members
the table lists for its `kind`, the optional ones only as the table says, each once and of its form — a member it does not list
is a new `rotationVersion`, as a new member of a witness statement is (§8.2) — and its
`nextKeyId` or `previousKeyId` is the key id of its `next` or `previous`, taken by the algorithm
its `nextAlg` or `previousAlg` names (§1.5).

**What the signature covers** — `"judgment-pack-gateway/rotation/1:"` followed by
`canon` of the statement with its top-level `signature` member removed and every other
member retained. Every value is an ASCII string or an integer below 2⁵³, so the signed
bytes are exactly

```
judgment-pack-gateway/rotation/1:{"keyId":"<keyId>","kind":"key-rotation","next":"<next>","nextKeyId":"<nextKeyId>","rotatedAt":"<rotatedAt>","rotation":<rotation>,"rotationVersion":"1"}
judgment-pack-gateway/rotation/1:{"keyId":"<keyId>","kind":"key-continuation","previous":"<previous>","previousKeyId":"<previousKeyId>","rotatedAt":"<rotatedAt>","rotation":<rotation>,"rotationVersion":"1"}
```

with `rotation` in decimal digits. A statement holding `alg`, `nextAlg` or `previousAlg` is signed by
the same rule, each member in its code-point place among the others. The prefix is none of the receipt's, the seal's or
the witness statement's, so no rotation signature can be replayed as one of theirs, or
the reverse; `kind` is signed, so neither statement of a pair can be presented as the
other.

**Following the rotations.** The registry's **lines** are its bytes split at each
`0x0A`, the piece after the last one included. A verifier walks them in order, holding
a **current key** — the key it pinned, at the first line — and the number of
rotations **followed**, 0 at the first line. The keys **reached** are the pinned key
and every key a followed rotation rotated to. At each line:

- A line that is not a rotation statement is read as a seal, under the current key
  (§4 step 2).
- A `key-continuation` statement is **`rotation-forged`**: a continuation the current
  key did not name.
- A `key-rotation` statement is held to these, in order, and takes the first it fails:
  1. it holds its form — otherwise **`rotation-break`**;
  2. its `keyId` is the current key's, its `alg` names the current key's algorithm (none for
     an Ed25519 key), and its signature verifies under the current key by that algorithm,
     §8.4's equation for Ed25519 and §1.5's for ES256 — otherwise **`rotation-forged`**: a hop signed by a key
     the walk had not reached, or had moved on from;
  3. its `rotation` is one more than the rotations followed — otherwise
     **`rotation-order`**: an ordinal skipped or given again;
  4. `next` is a key the key rule of the algorithm its `nextAlg` names accepts, §8.4's
     for Ed25519 and §1.5's for P-256, and its key id is none of a key reached, of either
     algorithm, nor of a key a statement of a removal key that loaded before it named, as
     its `removalKey` or among its `acknowledgedBy` (§3i). The statements consulted are every
     one the walk loaded before the rotation's place, before §3i's admission condition is
     applied: a statement later refused because a key it names is one an admission admits
     still refuses a rotation to that key here
     — otherwise **`rotation-key-refused`**: a key not canonical, of small order or no
     point, a key the walk has held already, the current one included, or a key that
     signs `retain`'s records or a party's acknowledgments and permits;
  5. the line after it is a `key-continuation` statement that holds its form, whose
     `rotation` and `rotatedAt` are the `key-rotation`'s, whose `previous` and
     `previousAlg` are the current key and its algorithm, whose `keyId` is the
     `key-rotation`'s `nextKeyId`, whose `alg` is the `key-rotation`'s `nextAlg` (both
     absent, or both `"ES256"`), and whose signature verifies under `next` by that
     algorithm — otherwise
     **`rotation-break`**: the reverse statement missing, or not the one the
     rotation names.

  When it fails none, the rotation is followed: `next`, of the algorithm `nextAlg` names, is the current key, the
  rotations followed are one more, and the walk goes on at the line after the
  `key-continuation`.

The first of these findings stops the walk: no later line is read as a rotation
statement or followed, and every later line that is not a rotation statement is read as
a seal under the current key, the last key reached. A registry reports at most one,
`{status, rotation}`, where `rotation` is one more than the rotations followed — the
ordinal of the rotation the walk could not take — and it names no session (§5a.1).

A seal therefore loads only under the key current at its line: a seal the key rotated
from signs after the rotation, and one a later key signs before it, loads nothing. A
receipt is not ordered against the registry: it is taken under any key reached (§1.4
order 3), and within a session a receipt's key is never one the walk reached before the
key of the receipt before it (§1.4, `chain-broken`), so a session runs forward through
a rotation and never back.

**Rotating.** `gateway rotate-key --seed <file> --registry <file>` rotates a gateway's
key, the gateway stopped. On Unix a gateway holds an exclusive lock on its registry
file (`flock`) for as long as it runs, taken once its registry is there; under the lock
it looks again for a rotation under way beside its seed (below) and makes its own reading
again, and it refuses to start, the lock let go, when either finds what it refuses, so a
rotation begun or finished while the gateway started is refused as one found before.
`rotate-key` takes the same lock for as long as it writes, so it refuses while a gateway
runs, and a gateway refuses to start while a rotation is under way. Elsewhere no lock
is held, and that the gateway is stopped is its
operator's to see to. `rotate-key` reads the seed, refusing a seed that is not there or
not a seed, since a key that cannot sign cannot name its successor; it refuses a rotation
already under way beside the seed — a next seed (`<seed>.next`) or a kept record
(`<seed>.rotation`) there — which only `--resume` (below) finishes; it reads the
registry, refusing one that is not there, and walks it as the gateway does (below),
refusing a walk that finds anything or ends at another key than the seed's; and it
refuses a seed already kept at the name the seed rotated from would take. Each refusal
writes nothing. It then makes the next seed, `<seed>.next`, made once and never
replaced; builds the record it will append — the two statements, the `key-rotation`
first, each on a line of its own, after a newline ending an unterminated last line as a
seal's writer ends it (§3) — and keeps it, durably, in `<seed>.rotation`, with the
registry's length and SHA-256 at the place the record goes; appends the record to the
registry in one append made durable, refusing, everything it made removed, when the
registry is no longer the bytes it walked; and only then switches the signer: the seed
is moved to `<seed>.rotated-<rotation>`, kept for its operator to destroy, the next seed
is moved to the seed's name, which the gateway signs with when it starts, and the kept
record is removed.

**A rotation that stops.** An append can stop part way, and a write can be torn: the
registry may then end in a part of the record from its first byte — a `key-rotation`
cut short, a `key-rotation` whole with no `key-continuation` after it, or a
`key-continuation` cut short. Until the kept record is removed the rotation is
**pending**: a gateway refuses to start while a next seed or a kept record lies beside
its seed, under either key, and `gateway rotate-key --resume --seed <file> --registry
<file>` finishes it, and nothing else does. `--resume` finds the two keys among the
seed, the next seed and the seed kept aside by the key ids the kept record names;
rebuilds the record from them and holds the kept one to it byte for byte; holds the
registry up to the kept length to the kept digest, and its walk to the key rotated
from; and then takes the registry from there as it finds it: the record whole is left
as it is; a part of the record from its first byte, and nothing more, is cut — the one
cut of a registry this reference makes, and only of bytes the record names — and the
record appended whole, durably; anything else is refused, nothing changed. It then makes
whatever of the switch is not made. Stopped before the record was kept, a rotation left
at most a next seed, which `--resume` removes when the registry's walk ends at the
seed's key: nothing of the rotation was appended. A `key-rotation` torn before its end
leaves no rotation statement in the registry, which then reads to a gateway under
either key as a registry with no rotation: only the next seed and the kept record
beside the seed refuse that start. A seed switched by hand, with them removed, starts a
gateway under a key no verifier pinning the first key reaches; the switch is never made
by hand.

A rotation to a key service's key version (`docs/adr/0050-an-external-signer-in-a-key-service.md`,
"A rotation whose append failed") writes no next seed and no kept record, so `--resume` does not
settle it. Its append failing, in part or whole, switches nothing and stops the gateway; its operator
reads the registry's end and settles it by the same three cases. The two statements whole, the walk
ending at the next key: the gateway starts under the configuration naming the next key version.
Nothing of the record appended, or a `key-rotation` torn before its end: the registry reads, under
either key, as one with no rotation, and the gateway starts under the key rotated from and is rotated
again. Any other part of the record: the walk refuses a start under either key until that part is cut,
from its first byte and nothing more, by its operator, as `--resume` cuts it; the gateway then starts
under the key rotated from and is rotated again. No other byte of the registry is cut.

On the PostgreSQL storage kind (`docs/postgresql-store.md`, "Rotating the signing key") a rotation is
`gateway store rotate-key`, every instance stopped, and its record is appended in one transaction:
the registry ends with the record whole or without any part of it, and the second and third cases
never arise. A COMMIT whose answer did not arrive is settled by running the command again with the
same keys: where the registry's walk ends at the next key by a rotation from the key rotated from,
the record is whole and nothing is changed; where it ends at the key rotated from, nothing of the
record was kept, and the command rotates. Either way every instance then starts under the
configuration naming the next key version.

**The gateway's own reading.** A gateway pins no key out of band for itself. It walks
its registry from the key its first rotation rotated from — the `previous` of the
registry's first `key-continuation` statement, of the algorithm its `previousAlg` names — or from its own key when the registry
holds no `key-continuation` statement, a `key-rotation` alone included, so that such a
registry is refused under the key rotated from (`rotation-break`) and under the key
rotated to (`rotation-forged`) alike. It refuses to start, and refuses to seal, to
acquire into a session it does not hold and to answer `/verify`, when that walk finds
anything or ends at another key than its own, and names `--resume` as what finishes a
rotation that stopped. What it loads so is what a verifier pinning that first key loads, so a
session sealed under a key it rotated from stays sealed (§3), and the receipts an action
cites are resolved under every key the walk reached (§6, `/act`).

**What a rotation establishes.** That the holder of the key rotated from named the key
rotated to, and the holder of that key accepted the succession, at the place in the
registry where the pair stands. It does not withdraw what the key rotated from signed
before: its receipts and its seals before the rotation verify as they did. It does not
establish when a receipt was made: a holder of a key rotated from — the key stolen, which
is a reason to rotate — can still sign receipts that read as signed before the rotation,
into any session, and only the seal's count bounds them (§2, §5). It stops that holder
from sealing, and from rotating, after the rotation. `rotatedAt` is the gateway's clock,
as `sealedAt` is.

## 3c. The seal made after an interruption

A gateway keeps a session's count and chain in memory and seals from them (§3). A gateway
process that stops by a signal or a crash leaves a session it minted into open: receipts in
the store and no seal. No other process continues it or seals it by `/seal` (§6), since a
count read from the store is not the count the minting process kept — its last receipts may
have been taken away in between (§2) — and a seal of §3's form would say the same of either.
A session its holder handed over by a signed record before it stopped is the one exception: another
instance may take it up and continue it from the count the record carries, never from the store
(§3h). The record that closes a session no instance takes up is of a kind of its own:

```
{ "finalCount": <integer>, "headSignature": <hex>, "keyId": <hex>,
  "kind": "seal-after-interruption", "sealedAt": <string>,
  "sealedVia": "command" | "start", "sessionId": <string>, "signature": <hex> }
```

`signature` = Ed25519, under the gateway's signing seed, over
`"judgment-pack-gateway/seal-after-interruption/1:" + canon(the record without signature)`,
every other member retained. A seal a P-256 key signs holds `alg` besides, signed with the rest, and is
ES256 (§1.5, §3). Its members:

- `sessionId` — the session, a §3a identifier;
- `finalCount` — the number of receipts the store held in the session when it was sealed,
  an integer from 1 to 2^53−1;
- `headSignature` — the `signature` member of the session's last receipt, the one at
  `finalCount − 1`, as 128 lowercase hexadecimal characters;
- `keyId` — the key id of the key that signed the seal, 32 lowercase hexadecimal
  characters;
- `sealedAt` — when, `YYYY-MM-DDThh:mm:ssZ` in UTC;
- `sealedVia` — `"command"` when `gateway seal-open` made it, `"start"` when a gateway's
  start made it with the switch on (below).

It names no operator: the key signed it, and `sealedVia` says by which path.

**Naming the scope.** A session every receipt of which carries one scope identifier
(§1.2a, `scope`) and one scope salt (§1.2a, `scopeSalt`) is sealed with the eight members
above and two more, `"scopeDigest": <string>`, that identifier's digest over the salt (§3, "A
seal of version 3"), and `"sealVersion": "3"`, its signature over
`"judgment-pack-gateway/seal-after-interruption/3:" + canon(the record without signature)`
(`docs/adr/0042-a-seal-names-its-scope-over-a-salt-the-registry-does-not-hold.md`). One every
receipt of which carries one scope identifier and no salt — receipts an earlier release minted
— is sealed with the eight members and `"scopeDigest": <string>`, that identifier's digest in
the session (§3, "A seal of version 2"), and `"sealVersion": "2"`, its signature over
`"judgment-pack-gateway/seal-after-interruption/2:" + canon(the record without signature)`
(`docs/adr/0036-a-session-is-of-one-scope-identifier-and-its-seal-names-it.md`, decision 3).
A session of no scope is sealed with the eight members under the prefix above, as before, and
so is a session an earlier release left open holding receipts of several scope identifiers, or
of one and of none, or of one under several salts or under a salt and none, which a gateway of
this version does not make (§6, `/acquire`).

**Loading.** A registry line that is one JSON object whose `kind` is
`"seal-after-interruption"` is read as such a seal and as nothing else — never as a seal of
§3's form or of version 2 or 3, whose signatures cover other members under other prefixes, so none
can be replayed as another. It loads (§4 step 2) when it holds exactly the eight members above,
or exactly those and `scopeDigest` and `sealVersion` `"2"` or `"3"`, no name twice, each of the form given,
its `keyId` is the key current at its line in §3b's walk, and its signature verifies under that
key and the prefix of its form, `/2:` for `"2"` and `/3:` for `"3"`. A line that is not so loads
nothing: one holding a `sealVersion` other than `"2"` or `"3"`, or one of the two members without
the other, among them. A
verifier written before the second form holds such a line to the eight members, and it loads
nothing to it.

**What it anchors.** The first loadable seal of either kind anchors its session (§4 step
2). A seal made after an interruption anchors it as a seal does — fewer receipts than its
count is `tail-rollback`, more is `count-exceeds-seal` — and the receipt at `finalCount − 1`
must carry `headSignature`, or the session is `seal-head-mismatch`: the seal names the
receipt it was made over, so a last receipt put in that one's place after the seal is found.
Where the count and the head hold, the report carries the observation
`sealed-after-interruption` on that receipt, and the seal is no finding: a store whose only
departure is such a session verifies `ok`. What the seal cannot say is whether receipts
after its count were minted and lost before the interruption: the minting process's count
went with it, and a session whose last receipts were taken away before the seal was made
reads the same as one that never had them. Nor can `gateway seal-open` or the start switch
(below) tell a session that was never sealed from one whose seal line was taken out of the
registry: either is a session no seal closes. So one who can write to the store and the
registry, without the key, can shorten a sealed session, take its seal line away, and have
the shortened session sealed by a key holder who runs the command; with `sealOpenAtStart`
on, the next start seals it, with no operator looking. A verifier run with
`--ordinary-seals-only` (§4) reports such a session as the finding
`sealed-after-interruption`, for a consumer that acts only on counts a minting process
sealed and needs to rule this out.

A session so sealed is sealed in the registry (§3): `/acquire`, `/seal` and an action into
it are refused as for any sealed session (§6), and it is never continued. A gateway writes
no seal of either kind for a session the registry holds a loadable seal of either kind for.
Where a registry holds more than one loadable seal for a session anyway and either is a seal
made after an interruption, the first still anchors and the verdict finds `seal-conflict`
(§4 step 4); two seals of §3's form are read as they always were, the first anchoring and
nothing found.

**Who makes it.** `gateway seal-open --session <id>`, or `--all`, with the gateway stopped,
or, where gateway instances serve one store beside one another, beside the instances still
serving (below).
On Unix the registry is held as a running gateway holds it, so a gateway serving it refuses
the command; elsewhere no lock is held, so a gateway still serving it is not looked for: the
command seals as it otherwise would and says so on stderr, and that the gateway is stopped is
its operator's to see to. A rotation under way beside the seed (§3b), or a registry whose walk
ends at another key than the seed's, is refused, under the lock where there is one. A store
belongs to one registry: the command reads seals only from the registry it is given, so a
session sealed in another is to it a session no seal closes. The seal is signed by the key in
force; receipts signed by keys the walk reached before it verify through the walk. The
command prints each seal it appends as its registry line. A gateway's start makes it too
when the switch is on — `--seal-open-at-start` on `gateway serve`, or `sealOpenAtStart:
true` in an engine configuration of version 17 — once it holds its registry and before it
serves, each seal written on stderr as its line; the switch is off unless given. Where
gateway instances serve one store beside one another (§6, `/acquire`), the command and the
start run beside the instances still serving: they seal only a session whose holding
instance no longer serves, and pass over, or refuse where it is named, one an instance still
serving holds.

What may be sealed is what §4 step 3 observes `session-open`: a session no seal closes,
holding receipts each of which has ladder status `ok`, in sequence and chained (§1.4). A
session that is not so is refused, named with what verification finds of it, and left as it
is; so is a directory no session id names; a session holding no receipt is nothing to seal.
A receipt is staged to a file of its own and linked into place whole, so an interrupted
write leaves a staging file whose name does not end in `.json`, never a torn receipt: it is
no receipt, is not counted, and is left where it is. Nothing is changed or deleted. A
session that cannot be read stops the command, and the start, with nothing sealed; at the
start, a session that is not whole is named and stays open, and the gateway serves.

## 3d. Store rotation: the store continuation

A store can be let go of whole by starting another (`docs/adr/0048-retention-by-acknowledgment-and-store-rotation.md`, S2).
`gateway store rotate`, the gateway stopped and its registry held as `rotate-key` holds it (§3b), seals
every session left open in the old store as after an interruption (§3c), refusing the rotation, nothing
new made, when one cannot be sealed; then makes a new store directory and a new registry, neither there
before, whose first line is a **store continuation**; then, still under the hold, marks the old store
**rotated away from** (below). The old store is otherwise left as it is, for its operator to archive or
delete whole. On the PostgreSQL kind a rotation is to a new database, or a new schema the
migration login owns, never a new instance on the same database (ADR-0035), whose instances share one
registry chain; that kind rotates to a new database (`docs/postgresql-store.md`, "Rotating the
store"), its continuation this one, byte for byte, read through `gateway export`.

| Member | Form | Statement |
|---|---|---|
| `kind` | `"store-continuation"` | |
| `continuationVersion` | the string `"1"` | |
| `continuedAt` | `YYYY-MM-DDThh:mm:ssZ`, the form of `rotatedAt` | the gateway's clock when it rotated |
| `keyId` | 32 lowercase hexadecimal characters | the key id of the key in force, which signs it |
| `alg` | optional: the string `"ES256"` | present exactly when the key in force is a P-256 key (§1.5), from engine configuration version 40 |
| `previousLines` | an integer from 0 to 2⁵³−1 | the old registry's line count |
| `previousDigest` | 64 lowercase hexadecimal characters | the SHA-256 of the old registry's bytes, whole |
| `keyHistoryDigest` | 64 lowercase hexadecimal characters | the SHA-256 of the key history the rotation carries beside the new registry (§3e), its exact bytes, of either version |
| `signature` | 128 lowercase hexadecimal characters | Ed25519, or ES256 where `alg` is present (§1.5), over `"judgment-pack-gateway/store-continuation/1:"` and `canon` of the statement without `signature` |

A registry's **line count** is the number of pieces its bytes split into at each `0x0A`, a last piece
that is empty not counted; its **digest** is the SHA-256 of all its bytes, blank lines and a torn last
line among them, of no bytes for a registry of none: the continuation names the registry exactly as it
ends, and a line blanked or changed anywhere in it is another registry.

**The mark.** A store rotated away from carries the mark `store-rotated:` followed by the lowercase
hexadecimal SHA-256 of the new registry's first line, the continuation, without its `0x0A`. On the
filesystem kind it is a file beside the registry, the registry's path with `.rotated` appended, holding
the mark and a `0x0A`, synced before its directory; on the PostgreSQL kind it is the one row of
`gateway.rotated`, holding the hexadecimal digest (`docs/postgresql-store.md`, "Rotating the store").
The mark is outside the registry's bytes, so it is not in the digest, and a verifier never reads it. Every later
hold of the old registry -- a gateway's start, `seal-open`, `remove-artifact`, `remove-scope`,
`rotate-key` and its `--resume`, a second `store rotate` --
refuses the store by the mark's name: *the store was rotated away from (store-rotated:...)*. A rotation
stopped by a crash is finished by running it again: a new store directory that is empty, or holds only
what the rotation left, does not refuse it, the new registry is written whole beside its place and
renamed into it, and a new registry already there whose only line is the old registry's continuation, by
its count and digest under the key in force, is kept, its key history held to the `keyHistoryDigest` it
names (§3e), and only then the mark is written.

**Reading it.** A registry line is a store continuation when §1.1's parser reads it as one JSON object
whose `kind` is `"store-continuation"`. It is never a seal or a rotation statement. At the registry's
first line (the first piece of §3b's split) it **loads** when it has exactly the members above, each once
and of its form, its `keyId` is the current key's (§3b: the key pinned) and its signature verifies under
that key; otherwise the registry is **`continuation-forged`**. At any other line it loads nothing and the
registry is **`continuation-misplaced`**. A registry reports at most one of the two, `{status}`, naming
no session; a gateway's own reading (§3b) refuses either. A continuation that loads is no finding: the
report carries the **observation** `continues-from`, `{observation, previousLines, previousDigest}`,
since the store before it may have been deleted under retention.

**Crossing a rotation.** `gateway verify --previous <registry>` (after `--artifacts`, before the store
root) also reads the registry of the store before, absent or unreadable no verdict, and holds the link:
no continuation loads and neither finding above stands → **`continuation-missing`**; `previousLines` is
not its line count → **`continuation-count-mismatch`**; otherwise `previousDigest` is not its digest →
**`continuation-digest-mismatch`**; otherwise the continuation's `keyId` is not the key that registry's
rotations end at → **`continuation-key-mismatch`**. That registry is walked as a gateway walks its own
(§3b): from the key its first `key-continuation` names as `previous`, where it holds one, and from the
key pinned otherwise; a walk that finds one of §3b's findings ends at no key, and is that finding too.
The keyId that registry's last keyed line states -- its last line that is one JSON object holding a
string `sessionId` and a string `keyId`, and no rotation statement or store continuation: its last
seal, or a hand-over record or take-up line after it (§3h), which names the key in force at its line
as a seal does -- must also be the key in force at that line, or the link is
**`continuation-key-mismatch`**: a registry that never rotated is so held to the key its seals and
§3h's lines name, and one holding none of them to its walk's last key alone. Each link
is checked pairwise: the store before is verified under its own pin, in its own run, and this run
reads its registry for the link alone. Each is `{status}`, and the verdict then fails. `--previous`
is given at most once, naming one registry: a second is a usage error. Each store is verified on its own,
with its own run, so a sequence is verified pairwise, each store with the registry of the one before it;
a verdict over a sequence is `ok` only when every store's is and every link holds. A receipt is never read across stores.

**Older verifiers.** A verifier written before this section reads a store continuation as a line that
is not a rotation statement, and so as a seal (§4 step 2), which loads nothing: it reports no finding and
no observation of it, verifies the rest of the store as before, so a continued store is `ok` to it where
it is `ok` here and a misplaced or forged continuation goes unreported; and it refuses `--previous` as a
usage error, giving no verdict.

## 3e. The key history

A consumer that checks receipts one at a time holds no registry to follow rotations in. A gateway
answers its **key history** at `GET /publickey/history` (§6), with no token: every key its registry
proves it signed under, in order, each with what proves it, so that a consumer that pinned the first key
(§5) checks every entry from the answer alone (`docs/adr/0052-the-key-history-beside-the-public-key.md`).
It adds no trust: an entry the consumer cannot check is no entry. A removal key (§3i) is never one of
its keys: no rotation reaches one, and it signs no receipt and no seal.

**The answer.** `canon` (§1.1) of `{keyHistoryVersion, keys}`: `keyHistoryVersion` the string `"1"`, and
`keys` an array of one entry or more, each an object of these members and no other:

| Member | Form | Entry |
|---|---|---|
| `keyId` | 32 lowercase hexadecimal characters | every: the key id (§1.2) of `publicKey` |
| `alg` | optional: the string `"ES256"` | every whose key is a P-256 key, and no other (§1.5) |
| `publicKey` | 64 lowercase hexadecimal characters; 66 in an entry holding `alg` | every: the key's 32 bytes, or its 33-byte compressed point |
| `validFrom` | `YYYY-MM-DDThh:mm:ssZ` | every but the first: the `rotatedAt` of the rotation to the key |
| `validTo` | `YYYY-MM-DDThh:mm:ssZ` | every but the last, the key in force: the `rotatedAt` of the rotation from the key |
| `keyRotation` | a string | every but the first: the rotation's `key-rotation` statement (§3b), its registry line without its `0x0A` |
| `keyContinuation` | a string | every but the first: the rotation's `key-continuation` statement, likewise |

The first key has no `validFrom`: no statement says when it came into force. This is the history of version
`"1"`. A gateway answers the history of version `"2"` (below) in its place where its engine configuration
asks for it or its store carries one.

**What a gateway answers.** Its registry, as it stands at the request, walked as its own reading walks it
(§3b) -- from the key its first `key-continuation` names as `previous`, and from its own key where it has
none -- every line that is not a rotation statement or a store continuation passed over; the first entry
is the key the walk starts at, and each key a followed rotation reaches is the next. A walk that finds one
of §3b's or §3d's findings, or that ends at a key other than the gateway's own, is answered `500`, `{"error":
"the key history could not be read; the gateway says why on its stderr"}`, never as the keys reached before
it; so is a registry that cannot be read.

**Across a store rotation.** `gateway store rotate` (§3d) writes the old store's key history, the exact
bytes its gateway answers under the configuration the rotation is given (below), beside the new registry -- on the filesystem kind the registry's path with
`.key-history` appended, outside its bytes -- durably and before the new registry is made, and the new
registry's store continuation names those bytes by its `keyHistoryDigest` (§3d); a history that does not
hold refuses the rotation, nothing new made. A rerun that finds the new registry made holds the history
beside it to that digest: one whose bytes are other ones refuses the rerun, nothing changed, and one
missing is written again, from the same bytes, only where it is the history named. A registry whose first
line is a store continuation that loads answers, as version `"1"`, the history carried beside it, whose bytes must be the
ones its `keyHistoryDigest` names, and which must hold by the check below from its own first key and end
at the key that signed the continuation, then the keys the registry's own rotations reach; that key's entry
is the carried one's, its `validTo` the rotation from it, if any. The continuation's `continuedAt` falls
while that key is in force: at or after its `validFrom`, if it has one, and not after its `validTo`, if it
has one; one outside is answered `500` as above. A continued registry with no history
carried beside it, or one whose bytes are not the ones named -- changed, or cut to a later stretch that
holds on its own -- or that does not so hold, and a history carried beside a registry that continues no
store, are each answered `500` as above, never as a shorter history. On the PostgreSQL kind, every instance
answers the walk of the one registry they share, with the history carried into their database: the one
row of `gateway.key_history`, which the store rotation (§3d) writes, as the owner, in the transaction
that makes the new database's registry holding the continuation, so that the two commit together or not
at all. The history it carries is the old database's answer, its registry's with what was carried into
it in its turn; a rerun holds a row there to the bytes named, and writes a missing one only where it is
the history named. The run-time role reads the row and cannot change it. A continued database whose row
is missing or not the bytes named is answered `500` as above.

**Checking it.** A consumer that pinned a key holds an answer of version `"1"`, read by §1.1's parser, to: exactly the
members above, each of its form; the first entry's `publicKey` the key pinned, with no `validFrom`,
`keyRotation` or `keyContinuation`, and the algorithm the key was pinned with as its `alg`; each entry's `keyId`
the key id of its `publicKey` by its algorithm, a key the key rule of that algorithm accepts (§8.4's, or §1.5's
for an entry holding `alg`), the key of no earlier entry of either algorithm; for each later entry, `keyRotation` a `key-rotation` statement
holding its form (§3b) whose `keyId` is the entry before's and whose signature verifies under its key,
naming this entry's key as `next` with this entry's `alg` as its `nextAlg`, and `keyContinuation` a
`key-continuation` statement holding its form, of the same `rotation` and `rotatedAt`, whose `keyId` is this
entry's and whose signature verifies under its key, naming the entry before's key as `previous` with the entry
before's `alg` as its `previousAlg`; each statement's own `alg` the algorithm of the entry whose key signs it
(§1.5); that `rotatedAt` this entry's `validFrom` and the entry
before's `validTo`, and not earlier than the entry before's `validFrom`, if it has one, so that each
rotation's `rotatedAt` is not before the one before it (the form is fixed-width, so its order is its
bytes'; two rotations of one second hold); and every
entry but the last with a `validTo`, the last without one. In a history of version `"1"` the
`rotation` ordinal is held to its form alone: it counts within one registry, and starts again at 1 after a
store continuation, which version `"1"` does not mark, so its consumer cannot tell a rotation given twice,
which §3b's walk finds as `rotation-order`, from the first rotation after a store rotation. Version `"2"`
marks each store continuation, and its consumer can. A receipt then verifies under the entry whose `keyId` it names, by that entry's algorithm, and only
where the receipt's `alg` names it (§1.5). An entry holding `alg` is from engine configuration version 40; a
history of Ed25519 keys alone is the bytes it was, its `keyHistoryVersion` still `"1"`, and so are the bytes a
store rotation carries and the `keyHistoryDigest` that names them. What a key's `validFrom` and
`validTo` bound is the gateway's clock at each rotation, as `rotatedAt` is (§3b), and nothing more: an
answer that holds is the history the gateway's registry proves, and, as `/publickey` is (§5), consistency
with the gateway that answers it, unless the key pinned came from elsewhere.

**Version 2.** `canon` (§1.1) of `{keyHistoryVersion, stores}`, or of `{base, keyHistoryVersion, stores}`:
`keyHistoryVersion` the string `"2"`; `stores` an array of one **store** or more, one for each registry the
history crosses, in order, the gateway's own last; and `base`, where present, a history of version `"1"`
that a store rotation carried into the first store, as the JSON value its bytes are. A store is an object
of these members and no other:

| Member | Form | Store |
|---|---|---|
| `keys` | an array of one entry or more, each of the members of version `"1"`'s table and no other | every: the keys its registry's walk reached (§3b), listed as version `"1"` lists the keys of a registry that continues no store |
| `continuation` | a string | every but the first, and the first where `base` is present: its registry's first line, the store continuation (§3d), without its `0x0A` |

A store's first entry is the key its registry's walk starts at, with no `validFrom`, `keyRotation` or
`keyContinuation`, and its last entry is the key in force when its history was made, with no `validTo`:
for the last store, the key in force when the gateway answers; for every other, the key that signed the
next store's `continuation`. A gateway answering version `"2"` answers the stores carried into its store,
and `base` where one is carried, as they were carried, byte for byte, and its own store after them;
answering it over a carried history of version `"1"`, it answers that history as `base`, where `canon` of
its value is its bytes, and `500` as above otherwise.

**Checking version 2.** A consumer that pinned a key holds an answer of version `"2"`, read by §1.1's
parser, to: exactly the members above, each of its form; `base`, where present, to the check of version
`"1"` from the key pinned; and each store's `keys` to the check of version `"1"`, entry by entry, with these
differences. A store's first entry is the key pinned, with the algorithm it was pinned with, where it is
the first store and there is no `base`; otherwise it is the key of the last entry before it, of the same
`keyId`, `alg` and `publicKey` -- the last of `base`, for the first store, and of the store before, for every
other. No other entry is the key of an earlier entry, of either algorithm, in its store, an earlier one or
`base`. The `keyRotation` and `keyContinuation` of the entry at place *i* of a store, the first at place 0,
have `rotation` *i*: within a store the ordinals run from 1, one more at each entry, as §3b's walk of its
registry follows them, and start again at 1 only after a `continuation`. A store's `continuation` holds
§3d's form; its `keyId` and its `alg` are those of the store's first entry, and its signature verifies
under that key by that algorithm; its `keyHistoryDigest` is the SHA-256 of `canon` of the history before
it -- of `base`, for the first store, and otherwise of `{keyHistoryVersion, stores}`, `keyHistoryVersion`
`"2"` and `stores` the stores before it, with `base` where present; and its `continuedAt` is not before any
`rotatedAt` or `continuedAt` before it, and not after the `validTo` of its store's first entry, if it has
one. Its `previousLines` and `previousDigest` are held to their form alone: a consumer holds no registry.
A consumer may ask for version `"2"`, and then refuses an answer of version `"1"`.

**What version 2 establishes.** What version `"1"` does, and, from the answer alone, that each store's
rotations are its registry's in order, none given twice and none passed over, and that each store rotation
the history crosses was signed by the key then in force over the exact history before it, so that no
store, rotation or entry before a `continuation` is added, taken away or changed without that key. It does
not establish that a `continuation` names the registry that was before it (§3d's `--previous` holds that),
that no other history leads from the key pinned, or that the answer holds the gateway's latest rotation;
and within `base` the ordinal is held to its form alone.

**Which version is answered.** Version `"1"`, unless the gateway's engine configuration, of version 42 or
later, holds `keyHistoryVersion: "2"`, or the history carried into its store is of version `"2"`; then
version `"2"`. A history a store rotation has carried as version `"2"` is so answered by every store after
it. `gateway store rotate` carries the history the old store's gateway answers under the configuration it
is given, and, given by its flags, under none. A consumer learns the version from the answer's
`keyHistoryVersion`; one written before version `"2"` refuses the answer whole.

**As a command.** `gateway verify-key-history [--public-key <key> [--public-key-alg ES256]] [--require-version 2]
<file|->` and verify-ts's `main.ts verify-key-history`, with the same arguments, hold a fetched answer, read
from the file or from standard input for `-`, to the check above (ADR-0055, amendment of 2026-11-24). `<key>`
is the key pinned, in lowercase hexadecimal as `verify-dry-run`'s is (§1.2c): 64 characters for Ed25519, the
66 of a compressed point with `--public-key-alg ES256`. Without it the first entry's key is taken, and the
check then proves only that each entry follows from the first. `--require-version` takes `2` and nothing
else. The input is at most 16,777,216 bytes (16 MiB); one over is refused as a usage error before it is
parsed. The command writes one line on standard output: `{"accepted":true,"version":"1","keys":N,
"inForce":"<keyId>"}`, `version` `"1"` or `"2"`, `keys` the entries, the key at a store rotation one, and
`inForce` the last's `keyId`; or `{"accepted":false,"refused":"<class>"}`, `<class>` one of `version`, `form`,
`key`, `rotation`, `ordinal`, `time`, `continuation` and `carried`, as `corpus/key-history` names them. The
two commands write the same line, byte for byte. `gateway` exits 0 for a history that holds, 1 for a
refusal and 2 for a usage error or an input it cannot read; verify-ts, 0, 1 and 64.

## 3f. The journals

A store may hold journals: append-only files of entries, each signed by the key in force, one chain
per journal, in `<root>/journals/<journal>.jsonl` (on the PostgreSQL kind the rows of
`gateway.journal_records`, one per entry, from schema version 10, written by `gateway export` as
that path). An entry is one canonical JSON object
of exactly the members of the table of ADR-0056, section 2, on one line of at most 4096 bytes, its
`0x0A` not counted, signed over `"judgment-pack-gateway/journal-entry/1:"` and `canon` of the entry
without `signature`. It loads when its `keyId` names a key the walk of §3b reached, its signature
verifies under that key, and its key is the entry before's or one the walk reached after it. The
operator journal, `operator`, holds one entry for each call of `retain`, `store retain`,
`remove-scope`, `store remove-scope`, `remove-artifact`, `seal-open` and `store rotate` that changed
the store, of the kinds of ADR-0056, section 4, and one for each action key an operator abandoned
(`abandon-action-key`, `store abandon-action-key`; ADR-0097, section 9), and one for each scope
identifier an operator released (`release-scope`, `store release-scope`; ADR-0095, section 8). It also holds an entry for each re-read of the
engine configuration's platforms (ADR-0064, section 8), and one for each seal of a held session
within the grace after its scope's removal (ADR-0078, section 4), of the kinds below.

A refusal journal (ADR-0059) is one scope's: its name is `refusal-` and 24 letters, the first 12
bytes of SHA-256 over `"judgment-pack-gateway/refusal-journal-name/1:"` and the scope's key (its
identifier, or `unscoped`), each half-byte a letter from `a` (0) to `p` (15). Its entries are of the
envelope above, of two bodies alone, `refusal` and `tally`, of ADR-0059, section 3; the `scope` of
each gives the journal's name. A refusal entry commits to the request's body by
`request`, SHA-256 over a salt the operator's per-scope key gives, the route and the body bytes
read; no export holds that key. A refusal journal binds nothing else in the store. An operator body
in a refusal journal, or a refusal body in `operator`, does not load.

| Member | Form | Statement |
|---|---|---|
| `journal` | a journal's name | the journal the entry is in; it must be the name of the file or log that holds it |
| `journalVersion` | the string `"1"` | the envelope's form |
| `ordinal` | an integer from 0 to 2⁵³−1 | the entry's place: the first entry is 0, and each later entry is one more than the entry before it |
| `previous` | 64 lowercase hexadecimal characters; absent at ordinal 0 | the SHA-256 of the line of the entry before, without its `0x0A` |
| `at` | `YYYY-MM-DDThh:mm:ssZ`, the form of `rotatedAt` | the writer's clock when it signed |
| `keyId` | 32 lowercase hexadecimal characters | the key in force, which signs the entry |
| `alg` | optional: the string `"ES256"` | present exactly when the key in force is a P-256 key (SPEC.md §1.5) |
| `body` | one JSON object holding a string `kind` | the journal's own; each kind holds exactly its own members |
| `signature` | 128 lowercase hexadecimal characters | Ed25519, or ES256 where `alg` is present, over `"judgment-pack-gateway/journal-entry/1:"` and `canon` of the entry without `signature` |

| `kind` | Written by | Its other members, and no others |
|---|---|---|
| `retain` | `retain`, `store retain` | `by`; `scope`, present exactly when `--scope` was given; `acknowledgments`, the SHA-256 of the acknowledgment file read (64 hex); `acknowledgedBy`, the key ids `retention.acknowledgedBy` lists, in its order (1 to 4); `sessions`, the sessions removed; `removalBytes`; `removalDigest` |
| `remove-scope` | `remove-scope`, `store remove-scope` | `by`; `scope`; `removalBytes`; `removalDigest` |
| `remove-artifact` | `remove-artifact` | `by`; `removalBytes`; `removalDigest` |
| `seal-open` | `seal-open` | `seals`; `sealDigest`; `delivered`, `true` where each session's receipts went to the configured sink first, `false` under `--no-sink` |
| `store-rotate` | `store rotate`, in the store rotated **from** | `seals`; `sealDigest`; `delivered` |
| `store-continued` | `store rotate`, in the store rotated **to**, as ordinal 0 | `continuation`, the SHA-256 of the new registry's first line without its `0x0A` (the mark's digest, §3d); `previousJournalBytes`; `previousJournalDigest`, the SHA-256 of the old journal's bytes, whole (of no bytes where the old store holds none) |
| `platform-reread` | a re-read of the engine configuration, applied or refused (ADR-0064, section 8) | `outcome`, `"applied"` or `"refused"`; `added` and `removed`, each an array of objects of exactly `platform`, a name of 1 to 256 bytes with no `/`, `=` or character below U+0020 or U+007F and no leading or trailing space, and `scope`, a scope identifier (`unscoped` for a platform of none): one item for each scope of a platform added or removed, and one for each scope added to or removed from a platform entry that stays (ADR-0077, section 6), in byte order of `platform` and, for one `platform`, of `scope`, no pair twice; `config`, the SHA-256 of the file read (64 hex); `reason`, present exactly where `outcome` is `"refused"`, one of the re-read's fixed sentences; and, from engine configuration version 69 (gateway #783) in every entry, applied or refused, `inFlightChanged`, an array of the in-flight limits the re-read changed, each of `"beforeScope"`, `"default"`, `"scopes"` (an entry of `limits.scopes` of a scope that stays) and `"total"`, in byte order, none twice, empty where none changed. An entry written under version 68 or earlier has no `inFlightChanged`, and a reader accepts it with or without the member, since an entry carries no engine configuration version of its own; no other kind has it |
| `removed-scope-seal` | `/seal`, before it seals a session this instance holds whose scope no source serves any longer, within the grace after the scope's removal (ADR-0078, section 4) | `session`, the session's id (1 to 128 of `A`–`Z`, `a`–`z`, `0`–`9`, `.`, `_` and `-`, and neither `.` nor `..`); `scope`, the session's scope identifier; `removedAt`, `YYYY-MM-DDThh:mm:ssZ`, a date the calendar holds, when the instance removed the scope; `graceSeconds`, an integer from 1 to 3600, the grace in force |
| `removal-key` | a statement of a removal key (§3i), written beside it by its command, signed by the signing key in force | `by`; `statement`, the statement's ordinal, an integer from 1 to 2^53−1; `statementDigest`, the SHA-256 of the statement's line without its `0x0A`, 64 hex. Its `registryFrom` is where that line begins, its `removalFrom` the removal file's length |
| `refusal-journal-reset` | `journal reset --unscoped`, `store journal-reset --unscoped` | `by`, `refusalJournalBytes` (the positive byte count of the removed journal) and `refusalJournalDigest` (its SHA-256, 64 hex) |
| `identity-keys-reread` | a re-read of the identity keys (ADR-0064 amendment) | `outcome` (either `"applied"` or `"refused"`), `added` and `removed` (each an array of nonempty key ids in byte order without duplicates, a replaced key's id in both), `keyFile` (the SHA-256 of the file read, 64 hex) and `reason` (one of the identity re-read's fixed sentences, present exactly on refusal) |
| `front-keys-reread` | a re-read of the MCP front's keys (ADR-0075 section 6) | The same members as `identity-keys-reread`, with the front's key ids, key file digest and fixed refusal sentences |
| `abandon-action-key` | `abandon-action-key`, `store abandon-action-key` (ADR-0097, section 9), signed by the signing key in force | `by`; `scope`, the scope identifier whose action journal holds the key; `entry`, the key's entry name, 64 lowercase hex; and exactly one state of the key: `answerDigest`, the SHA-256 of its answer's bytes (64 lowercase hex), for a key answered uncertain or whose answer does not read; or `attempt`, an integer from 1 to 16, its last begun attempt, for a key dispatched without an answer, beside which, on the PostgreSQL kind, `holder`, the claim's instance (`instance-` and 32 lowercase hex), and `written`, the claim's time written in whole microseconds since 1970-01-01T00:00:00Z (an integer from 0 to 2⁵³−1), both present or neither. An entry with both states, neither, or a `holder` or `written` without the other or beside `answerDigest`, does not load |
| `release-scope` | `store release-scope` (ADR-0095, section 8), signed by the signing key in force | `by`; and `scope`, the scope identifier released, which `store remove-scope` marked removed on the PostgreSQL kind. No other member |
| `descriptor-repin` | a descriptor repin (ADR-0073 section 8) | `outcome` (either `"applied"` or `"refused"`), `repinned` (an array, empty exactly on refusal, in platform byte order with no platform repeated, each entry of exactly `platform`, `scope`, `from` and `to`, the latter two each a descriptor provenance pair), `overlapSeconds` (0 to 86400), `config` (the SHA-256 of the file read, 64 hex) and `reason` (one of the repin's fixed sentences, present exactly on refusal) |

**An earlier verifier, and an abandonment.** The gateway of v0.58.0 and earlier, in Go and in
TypeScript, holds `abandon-action-key` to no kind it knows: it finds the entry `journal-entry-forged`,
and fails the store, and passes nothing this release fails. A verifier reads the entry as the trail of
an abandonment and no more: on the PostgreSQL kind the abandonment counts only from the owner's row
of `gateway.action_abandonments` (ADR-0097, section 9), and on the filesystem
kind the gateway counts the entry where the journal's chain and signatures hold and no later entry
of kind `remove-scope` names its scope.

**An earlier verifier, and a release.** The gateway of v0.58.0 and earlier, in Go and in
TypeScript, holds `release-scope` to no kind it knows: it finds the entry `journal-entry-forged`,
and fails the store, and passes nothing this release fails. A verifier reads the entry as the trail
of a release and no more: on the PostgreSQL kind the release is the deletion of the identifier's
marked row of `gateway.scope_identifiers` (ADR-0095, section 8), in the transaction that inserts
the entry.

1. **`journal-entry-forged`.** A complete line, one that ends in `0x0A`, does not load. That is, one of
   these is true:
   - the line is over the bound;
   - it is not one JSON object with exactly the envelope's members, each once and of its form;
   - its `body` is not of a kind with exactly that kind's members;
   - its `journal` is not the name of the file or log that holds it;
   - its key is not one the walk reached;
   - its signature does not verify.

   An entry signed by a removal key a statement that loaded names (§3i) loads only as a `retain`
   entry under the removal key of the statement the chain stands in (the statement the last
   `removal-key` entry before it names by its place), with its `registryFrom` past that
   statement's line and at or before the place where its force ends; any other is
   `journal-entry-forged`.

   A torn last piece, with no `0x0A` after it, is not an entry and is no finding.
2. **`journal-order`.** One of these is true:
   - an entry's `ordinal` is not its place;
   - its `previous` is not the SHA-256 of the line before it;
   - it holds `previous` at ordinal 0;
   - its key is earlier in the walk than the key of the entry before it, an entry under a removal
     key standing at the place of the key that stated it (§3i).

   This finding is what makes removing the first entry, removing one in the middle, or reordering entries
   show.
3. **`journal-entry-mismatch`.** An entry names something the store does not hold:
   - a removal range whose bytes are not of its digest, or that runs past the file;
   - a `removalFrom` short of the end of the ranges before it;
   - a `registryFrom` past the registry's length, or less than the entry before's;
   - seals beyond the command seals that remain, or seals not of its digest;
   - a `store-continued` entry that is not ordinal 0, or not the digest of a continuation at the
     registry's first line;
   - a `removal-key` entry whose `registryFrom` is not where a line of kind `removal-key` begins,
     whose `statementDigest` is not that line's, or whose `statement` is not that line's;
   - a `retain` entry under a removal key (§3i) whose `acknowledgedBy` is not the key ids of the
     statement's `acknowledgedBy`, in its order, whose range holds a line that is not a
     session-removal record signed by its key, or whose `sessions` is fewer than the records in
     its range.
4. **`journal-entry-missing`.** The store holds a change that no entry names:
   - bytes of the removal file, past the first entry's `removalFrom`, that no range covers, but for
     a torn last piece (below);
   - a command seal at or after the first entry's `registryFrom` that no entry takes;
   - a line of kind `removal-key` (§3i), loaded or not, anywhere in the registry, that no
     `removal-key` entry names by its place.

   - a staged entry, `<journal>.pending` on the filesystem kind, that has not been committed, whether or
     not the journal's file is there.

   This finding is what makes removing the last entries show. The ordinal reported is the one the next
   entry would take. A command seal is a registry line that §1.1's parser reads as one JSON object of
   `kind` `"seal-after-interruption"` and `sealedVia` `"command"`, whether or not it loads.

   A torn last piece of the removal file is the bytes after its last `0x0A`. It is no finding when
   it is the only bytes no range covers, no entry is staged, every command seal is taken, and it
   loads as no removal record of any kind (§1.3a) under the keys the walk reached: it is a write
   that stopped before its line was ended, and the next removal call's range starts at it. The
   verdict then carries the observation `journal-torn-tail`, with `journal`, `removalFrom` (where
   the piece starts) and `bytes` (its length). A piece that loads as a record is
   `journal-entry-missing`: once ended it would be a record no entry names, and a removal call
   refuses to run while it is there.

The call's entry in the operator journal is written as ADR-0056, section 5, sets out, by `retain`,
`seal-open` and `store rotate` as by the commands of §6.

**The operator journal's projection (ADR-0096).** An export by scope (§5a) holds no operator
journal. Where the store's journal holds a complete line, it holds instead
`<root>/journals/operator.projection.jsonl`: the journal's projection onto the export's scope,
signed by the key in force. Its lines are canonical (§1.1), each of at most 4096 bytes without its
`0x0A`: the items, one for each entry of the scope's own and one for each run of others between
them, in the journal's order, and then one statement.

An entry is **the scope's own** where its body's top-level `scope` member is the scope. The kinds
whose body can carry one are `retain` (where `--scope` was given), `remove-scope`,
`removed-scope-seal`, `abandon-action-key` and `release-scope`. No other kind is ever the scope's own: `platform-reread`
names scopes only inside its `added` and `removed` items, and the rest name none. A kind added
later is never the scope's own unless its record says so.

- An **own item** is exactly `at`, `keyId` and `alg` (where present) of the entry; `entry`, the
  SHA-256 of the entry's line without its `0x0A` (64 lowercase hex); and `body`, the entry's body
  **restated** in the export's files. An offset (`registryFrom`, `removalFrom`) becomes the total
  length of the lines the export keeps that end at or before it. A range (`removalBytes`,
  `removalDigest`) becomes the length and SHA-256 of the kept lines wholly inside it. Every other
  member is carried byte for byte.
- A **hidden item** is exactly `hidden`: SHA-256 over
  `"judgment-pack-gateway/journal-projection-run/1:"`, the salt's 32 bytes and the run's lines,
  each with its `0x0A`. There is one for each maximal run of entries that are not the scope's own,
  so no two hidden items are side by side, and the item shows nothing of the run's length.

| Member | Form | Statement |
|---|---|---|
| `projection` | the string `"operator"` | the journal projected |
| `projectionVersion` | the string `"1"` | the projection's form |
| `scope` | a scope identifier | the export's scope |
| `salt` | 64 lowercase hex | 32 bytes drawn at random for this export, never reused |
| `head` | 64 lowercase hex | SHA-256 over `"judgment-pack-gateway/journal-projection-head/1:"`, the salt's 32 bytes and the journal's last line with its `0x0A` |
| `items` | 64 lowercase hex | SHA-256 over the item lines, each with its `0x0A` |
| `journalFrom` | exactly `registryFrom` and `removalFrom` | the journal's first entry's, restated |
| `registry` | exactly `bytes` and `digest` (64 lowercase hex) | the length and SHA-256 of the export's registry |
| `removals` | exactly `bytes` and `digest` | the length and SHA-256 of the export's removal file, of no bytes where it holds none |
| `at` | `YYYY-MM-DDThh:mm:ssZ` | the exporter's clock |
| `keyId` | 32 lowercase hex | the key in force, the last key the walk of §3b reaches |
| `alg` | optional: the string `"ES256"` | present exactly when that key is a P-256 key |
| `signature` | 128 lowercase hex | Ed25519, or ES256 where `alg` is present, over `"judgment-pack-gateway/journal-projection/1:"` and `canon` of the statement without `signature` |

A verifier reads the projection only where `journals/` holds neither `operator.jsonl` nor
`operator.pending`; beside either it is `journal-unknown` (§4 step 9). It judges the projection
against the export alone, in four checks, in order. The first that fails is the finding,
`{status, journal}`, with `journal` `"operator"`:

1. **`journal-projection-forged`.** The file is not complete lines of items and then one
   statement, each of its form and within the bound; or two hidden items are side by side; or an
   own item is of no kind above, or its body does not load as an operator entry's body would; or
   `items` is not the digest of the item lines; or the signature does not verify under a key the
   walk reached.
2. **`journal-projection-scope`.** The statement's `scope` is not the `--scope` given; or an own
   item's body names another scope, or none; or a scope-removal record of the export's removal file
   names another scope.
3. **`journal-projection-stale`.** `registry` or `removals` is not the export's file, or `keyId` is
   not the last key the walk reaches.
4. **`journal-projection-mismatch`.** An own item's offsets run past the export's files, or fall
   before `journalFrom` or before the item before's; a range's bytes are not of its digest; or a
   scope-removal record at or after `journalFrom`'s `removalFrom` lies inside no own `remove-scope`
   item's range.

A projection that holds gives the observation `journal-projected`, `{observation, journal, scope,
registryFrom, removalFrom}`, the last two `journalFrom`'s. Read with `--scope-export`, a
projection meets `--require-journal operator`; read without, it does not. `scopeExport` stays
`{"operatorJournal": "not-checked"}`: a projection is not the journal.

**What a projection establishes, and what it does not.** That the holder of the key in force at the
export listed the scope's own entries, in the journal's order, with the runs of others between
them, as the export's files restate them; and that no entry was dropped, reordered or cut away
after it signed. It shows one bit for each gap: a run of other entries is one salted digest
whatever its length, and the salt is fresh for each export, so two exports' runs cannot be told
apart or matched. It does not carry the entries' signatures or their chain: a reader holding the
whole journal checks each `entry` and the `head` against it, and a reader of the export alone does
not. A store holding the file is refused by `gateway export`, by the file's name, as a store
holding any journal the exporter cannot read.

**What a projection is bound to.** The statement binds the export's registry and removal file, by
length and digest, and nothing else of the export: not its receipts, its manifest or its time. A
projection is `journal-projection-stale` only where one of those two files differs. Two exports
of one scope whose registry and removal files are byte for byte the same, as where only entries
that write neither file (an `abandon-action-key`, a `removed-scope-seal`) were made between them,
accept each other's projection: the earlier export's projection placed in the later export holds,
`journal-projected`, and the entries made between the two are not seen. Two statements' `head`s
cannot be compared: each export draws its own salt, so one journal gives a different `head` in
each, and a reader of an export holds no journal line to compute one. A reader who needs the
journal as of a time asks for an export made after it and reads the statement's `at`, which is
signed: an earlier projection carries the earlier `at`. The verdict compares `at` with nothing.

**An earlier verifier, and a projection.** The gateway of v0.58.0 and earlier, in Go and in
TypeScript, does not know the file: it finds it `journal-unknown` and fails the export, passing
nothing this release fails, and it refuses `--scope-export` with `--require-journal operator` as
a usage error, giving no verdict. A verifier written before `journal-unknown` passes `journals/`
over (ADR-0056 §7) and gives the verdict it gave without the file. `gateway export --check` of that release refuses the export's manifest for naming a
path no export writes.

## 3g. The key admission

From engine configuration version 53, a gateway configured with `receiptKeyWindow` signs its receipts
with a short-lived key it holds in memory. Its own key, the key-service key (§1.5, ADR-0050), admits
each such key by a signed statement, the **key admission**
(`docs/adr/0068-receipts-signed-by-a-short-lived-key-the-key-service-key-admits.md`). A receipt's form
is unchanged. Its `keyId` names the admitted key, and its `alg` is the admitted key's.

**The statement.** One canonical line (§1.1) of exactly these members:

| Member | Form |
|---|---|
| `admissionVersion` | the string `"1"` |
| `kind` | the string `"key-admission"` |
| `keyId` | 32 lowercase hexadecimal characters: the key id of the key that signed the statement |
| `alg` | optional: the string `"ES256"`, present exactly when the signing key is a P-256 key (§1.5); the admitted key is then a P-256 key too |
| `admittedKey` | the admitted key: 64 lowercase hexadecimal characters, its 32 bytes; 66 in a statement holding `alg`, its compressed point; held to its algorithm's key rule |
| `admittedKeyId` | 32 lowercase hexadecimal characters: the key id of `admittedKey` |
| `instance` | 32 lowercase hexadecimal characters: the process that holds the admitted key |
| `notBefore`, `notAfter` | `YYYY-MM-DDThh:mm:ssZ` in UTC, each an instant the calendar holds, `notBefore` before `notAfter` |
| `windowBound` | an integer from 1 to 3600: the configured window, in seconds |
| `signature` | 128 lowercase hexadecimal characters: Ed25519, or ES256 where the statement holds `alg` |

`signature` is made over `"judgment-pack-gateway/key-admission/1:"` followed by `canon` of the record
without `signature`, every other member kept. The prefix is the statement's own: no other kind's
signature verifies as an admission's, and no admission's verifies as another kind's.

**Where it is kept.** The filesystem kind writes it to `<root>/key-admissions.jsonl`, one statement per
line, durably and before the first receipt the admitted key signs. The PostgreSQL kind writes it as
the document `key-admission.<admittedKeyId>` of no scope. It is made once, so no two instances admit
one key id. A gateway whose `receiptSink` is named delivers it, under `deliveryVersion` `"3"`, as the
envelope of kind `"key-admission"` whose member `admission` is the statement. The sink acknowledges it
before the first receipt it admits is signed. `GET /publickey/admission/{keyId}` answers the line
(§6).

**When it loads.** A verifier reads the store's admissions after the walk of §3b, and loads one when
all of these hold:

1. it parses as one object holding exactly its members, each of its form;
2. its `keyId` names a key the walk reached: the key pinned, or a key a followed rotation reached;
3. its `alg` names that key's algorithm, Ed25519 where it holds none;
4. its signature verifies under that key over its input above;
5. `admittedKeyId` is the key id of `admittedKey` (§1.2, §1.5);
6. `notAfter` − `notBefore` is at most `windowBound` seconds.

A line that does not load is passed over: it admits nothing and is no finding. Where two lines that
load name one `admittedKeyId` with different keys, neither admits anything.

**What it admits.** A receipt whose `keyId` is the key id of no key the walk reached passes §1.4
order 3 when an admission that loads names that `keyId` and covers the receipt's `servedAt`:
`notBefore` ≤ `servedAt` < `notAfter`. A `servedAt` that is not of the form `YYYY-MM-DDThh:mm:ssZ` is
covered by no admission. Order 4 then verifies the receipt under `admittedKey`, by the receipt's
`alg`, which must be the admitted key's. A receipt no admission covers is `key-mismatch`.

- An admitted key stands, wherever keys are ordered by the walk (§1.4's chain rule, §1.3a's removal
  records, §3's seals), at the place of the key that signed its admission.
- An admitted key verifies receipts alone. A seal of every form, a rotation or continuation
  statement, a store continuation, a removal record, a descriptor statement and a journal entry
  load only under a key the walk reached, as before.
- An admission whose `admittedKeyId` is the key id of a key a line of kind `removal-key` names, as
  its `removalKey` or in its `acknowledgedBy`, where that line's signature verifies under a key the
  walk reached, loaded or not, admits nothing; a statement naming a key an admission that loads
  admits is `removal-key-refused` (§3i, "Loading"). A key admitted verifies receipts, and a key
  stated verifies `retain`'s records or a party's lines, never both.

**What it establishes, and what it does not.** An admission establishes that the gateway's key
admitted the key for the window. The window bounds the `servedAt` a receipt claims, not the time it
was signed. A key copied out of a gateway's memory signs receipts dated inside its window after the
window has ended. The registry (§4) finds the sessions such receipts make or lengthen
(`unregistered-session`, `count-exceeds-seal`), and a verifier of single receipts (§5a) cannot. An
export by scope made with `--sealed-only` (§5a) names, and does not find, a session such receipts
make: it is open and whole, so it is left out and named in `leftOpen`, its `lastServedAt` inside
the copied key's window however late its receipts were made. A consumer that needs the finding
reads the verdict of the whole store, or of an export made without the option. A
receipt carried into the specification's dialect is checked there under one profile key and is
refused when an admitted key signed it (ADR-0068, section 10).


## 3h. The hand-over record and the take-up line

A session is held by the instance that admitted its first call, which keeps its count and chain in
memory (§3c). Where gateway instances serve one store beside one another (§6, `/acquire`), a holder
that stops may hand a session it holds over by a signed registry line, once nothing is in flight in
the session and the holder makes no receipt in it or seal of it again
(`docs/adr/0089-a-stopping-instance-hands-over-its-idle-sessions-first-and-each-busy-one-once-idle.md`), and another instance
may take the session up by a signed line of its own and continue it from the count the first line
carries, never from the store (`docs/adr/0084-a-stopping-instance-drains-and-hands-its-sessions-over-by-a-signed-registry-record.md`,
decision 2). The reference gateway writes these lines only on the PostgreSQL kind in the
several-instances mode (`storage.instances` `"several"`), from the engine configuration version that
admits `storage.handOver`, and only where that member is `true`; it is `false` by default. Below that
version, without the member, or with it `false`, a gateway writes neither line, and a session its
holder left open is sealed after the interruption (§3c), as before. A verifier reads both lines in
any registry.

From engine configuration version 69, with `storage.handOver` `true`, an instance also takes up a
session that a holder whose row of the start lease has ended left open with no line naming it, by a
third line, **the take-up line of a session left open**, below
(`docs/adr/0088-a-session-left-open-by-an-ended-instance-is-taken-up-from-its-whole-chain-by-a-signed-line-of-its-own.md`).
No record names such a session: the taking instance reads the session's every receipt from the store
and continues it only where the verifier's ladder finds the whole chain `ok`. A verifier reads that
line in any registry too.

**The hand-over record.** One canonical line (§1.1) of exactly these members:

| Member | Form and meaning |
|---|---|
| `kind` | the string `"session-handover"` |
| `handoverVersion` | the string `"1"` |
| `sessionId` | the session, a §3a identifier |
| `count` | an integer from 1 to 2⁵³−1: the receipts the releasing instance minted in the session, by its count in memory |
| `headSignature` | 128 lowercase hexadecimal characters: the `signature` member of the session's receipt at `count − 1` |
| `holderDigest` | `"sha256:"` and the 64 lowercase hexadecimal characters of SHA-256 over `"judgment-pack-gateway/handover-holder/1:"` followed by `canon({"holder": <the releasing instance's name>, "sessionId": <the session>})` |
| `releasedAt` | `YYYY-MM-DDThh:mm:ssZ` in UTC: the releasing instance's clock |
| `keyId` | 32 lowercase hexadecimal characters: the key id of the key that signs it |
| `alg` | optional: the string `"ES256"`, present exactly when that key is a P-256 key (§1.5) |
| `scopeDigest` | optional: present exactly when the session is of a scope identifier: the digest a seal of version 3 names it by, over the session's scope salt (§3, "A seal of version 3") |
| `signature` | 128 lowercase hexadecimal characters: Ed25519, or ES256 where `alg` is present, over `"judgment-pack-gateway/session-handover/1:"` followed by `canon` of the record without `signature`, every other member kept |

The instance name is `instance-` and 32 random hexadecimal characters (ADR-0066), told only to
callers that reach the session's scope; `/registry` is open, so the line carries a digest of it, and
a verifier checks the digest's form and compares digests, never a name.

**The take-up line.** One canonical line of exactly these members:

| Member | Form and meaning |
|---|---|
| `kind` | the string `"session-takeup"` |
| `takeupVersion` | the string `"1"` |
| `sessionId` | the session |
| `handoverDigest` | `"sha256:"` and the 64 lowercase hexadecimal characters of SHA-256 over the hand-over record's registry line, its bytes before its `0x0A`: the record it takes up |
| `count`, `headSignature` | the record's: where the taking instance's chain goes on from |
| `holderDigest` | the taking instance's name, digested as the record digests the releasing instance's |
| `takenUpAt` | `YYYY-MM-DDThh:mm:ssZ` in UTC: the taking instance's clock |
| `keyId`, `alg` | as for the record |
| `signature` | 128 lowercase hexadecimal characters: Ed25519, or ES256 where `alg` is present, over `"judgment-pack-gateway/session-takeup/1:"` followed by `canon` of the line without `signature`, every other member kept |

**The take-up line of a session left open.** One canonical line of exactly these members:

| Member | Form and meaning |
|---|---|
| `kind` | the string `"session-takeup-left-open"` |
| `takeupVersion` | the string `"1"` |
| `sessionId` | the session |
| `count` | an integer from 1 to 2⁵³−1: the receipts the store held in the session when the taking instance read them, every one of them verified |
| `headSignature` | 128 lowercase hexadecimal characters: the `signature` member of the receipt at `count − 1`, where the taking instance's chain goes on from |
| `holderDigest` | the taking instance's name, digested as for the take-up line |
| `takenUpAt` | `YYYY-MM-DDThh:mm:ssZ` in UTC: the taking instance's clock |
| `keyId`, `alg` | as for the record |
| `scopeDigest` | optional: present exactly when the session is of a scope identifier, as for the record. The reference gateway writes this line only for such a session |
| `signature` | 128 lowercase hexadecimal characters: Ed25519, or ES256 where `alg` is present, over `"judgment-pack-gateway/session-takeup-left-open/1:"` followed by `canon` of the line without `signature`, every other member kept |

It names no record, and no holder before the taking instance: its kind states that no hand-over
record of the session was there to take up. Before it appends the line, the taking instance has read
the session's every receipt in one snapshot of the store and found each one `ok` by the ladder of §4
step 3, its names running from `0` to `count − 1`, each chained to the one before, all of one scope
and salt; it reads the count and head again once the line is appended, before it holds the session.
Where any of these does not hold, the session is refused as left open, and the line is not written.

Each prefix is the line's own, so no line of any of the three kinds verifies as another, as a seal of
any form, a rotation statement or a receipt, and none of those verifies as any of them. All are
signed by the key
that signs seals: the key in force at the registry's end in §3b's walk, never a key a key admission
admits (§3g). A taken-up session's receipts are one chain: the first receipt the taking instance
signs holds the record's, or the take-up line of a session left open's, `headSignature` as its
`prevSignature`. Under a key admission they may carry
the releasing instance's admitted key and then the taking instance's; each is verified alone, by its
`keyId` and `servedAt` (§3g).

**The order of a session's lines.** A session's hand-over records and take-up lines that load (§4
step 2), and its seals that load, read in registry order: a record, then the take-up line that names
it, any number of times; then at most one record no take-up line names; then the seal, if any. A
take-up line names the record just before it and carries its `count` and `headSignature`. A record
after a take-up line carries that line's `holderDigest`, since the taking instance is the next to
release. No record's `count` is below an earlier line's. A seal after a record no take-up line names
is a seal made after an interruption (§3c). A take-up line of a session left open is the session's
first line, if it has one, and no other line of that kind follows it; a record after it carries its
`holderDigest`. No line of any of the kinds follows the session's first loaded seal.

**Loading.** A registry line that is one JSON object whose `kind` is `"session-handover"`,
`"session-takeup"` or `"session-takeup-left-open"` is read as that line and as nothing else: never as a seal of any form, a rotation
statement or a store continuation. It loads (§4 step 2) when it holds exactly its members above, the
optional ones only as the tables say, no name twice, each of the form given, its `keyId` is the key
current at its line in §3b's walk, its `alg` names that key's algorithm (none for an Ed25519 key),
its signature verifies under that key over its prefix, and the line, its bytes before its `0x0A` less
one `0x0D` just before it, is exactly `canon` of its object, the signature among its members. No other
spelling of the same members loads, so every copy of a record that loads has the digest its take-up
line names: the take-up relies on it (§6, `/acquire`). A line that is not so loads nothing and is no
finding, as a seal that does not load is none: a forged line, one with a member more or less, one of
another kind's members, one signed under another kind's prefix, and one spelled otherwise among
them. So a record or take-up line that is damaged, or does not verify, is no finding: under
`--ordinary-seals-only` a store whose record and take-up line the database's owner both damaged
verifies as a session never handed over, as one whose owner deleted both lines does (ADR-0084, §9).

**What a verifier finds.** For each session, its **lines** are the records and take-up lines of both
kinds that load and name it, in registry order. A take-up line of a session left open is no take-up
line that has a record: of the findings below that name a take-up line, only `handover-order` reads
it, and the others read only the take-up line. Its lines **before the seal** are those before its first loaded seal,
all of them where no seal loads for it. A record's **digest** is `"sha256:"` and the lowercase
hexadecimal SHA-256 of its registry line, its bytes before its `0x0A` less one `0x0D` just before it:
`canon` of the record (Loading). Of a take-up line before the
seal, its **record** is the first record before it, among the lines before the seal, whose digest is
its `handoverDigest`. The **line after** a line before the seal is the next line before the seal, or,
for the last of them, the session's first loaded seal, where one loads. Each of these is found of the
session, `{sessionId, status}`, at most once each, and any of them may stand beside another:

| Finding | When |
|---|---|
| `handover-session-missing` | the store does not hold the session, and step 4 of §4 does not find it removed by a `session-removal` record that loads (§1.3a). Nothing below that reads the store is then found of it |
| `handover-rollback` | the store's count of the session (§4 step 3) is below a line's `count` |
| `handover-head-mismatch` | for a line whose `count` is not above the store's count, the `signature` member, as written, of the file whose stem is `count − 1` (as §4 step 3 reads it for a seal) is not its `headSignature` |
| `handover-scope-mismatch` | a record, or a take-up line of a session left open, holds `scopeDigest`, and a receipt of the session whose ladder status is `ok` carries no top-level `scope`, or no `scopeSalt` of its form, or a pair that does not digest to it (§3, "A seal of version 3"); or such a line holds none, and such a receipt carries a top-level `scope` |
| `takeup-without-handover` | a take-up line before the seal has no record |
| `handover-taken-twice` | a take-up line before the seal has the record an earlier take-up line before the seal has |
| `takeup-mismatch` | a take-up line before the seal, the first of them to have its record, carries a `count` or a `headSignature` that is not its record's |
| `handover-not-taken-up` | the line after a record before the seal is neither a take-up line whose `handoverDigest` is the record's digest nor a seal made after an interruption; or the store's count is above the `count` of a record before the seal whose digest no take-up line before the seal carries |
| `handover-order` | a line of any of the kinds follows the session's first loaded seal; a take-up line before the seal, the first of them to have its record, follows a line that is not a record of that digest; a take-up line of a session left open before the seal is not the first of the lines before the seal; a record before the seal follows a take-up line of either kind whose `holderDigest` is not its own; a record before the seal carries a `count` below that of a line before it |

A take-up line's `count` is held to its record's (`takeup-mismatch`) and each record's to every line
before it, so no line before the seal carries a `count` below an earlier one's where none of these
holds. Where the store holds the session and none holds, the report carries the **observation**
`handed-over`, `{sessionId, callIndex, observation}`, on the receipt at each record's `count − 1`,
once for each record, and the observation `taken-up-left-open` on the receipt at each take-up line
of a session left open's `count − 1`. Under `--ordinary-seals-only` (§4) the session is instead the
finding `handed-over`, `{sessionId, status}`, once, where a record loads for it, and the finding
`taken-up-left-open`, once, where a take-up line of a session left open does, and neither observation
is carried: a relying party that acts only on counts one minting process kept from first receipt to
last refuses a handed-over session, and one taken up after it was left open.
These findings stand beside the session's own (§4 step 3): a session handed over, taken up and sealed
is anchored by its seal, and one taken up and not yet sealed is `unregistered-session`.

**What the lines establish, and what they do not.** That the key's holder released the session at
the `count` and head the record names, and that the key's holder took that record up. They have the
registry's protection, as a seal line has (§2, §3c), and no more: a line loads only under the key
current at its line, and the run-time login of the PostgreSQL kind may append to the registry and
delete nothing from it. The database's owner may delete or rewrite any line, the newest included. One
who deletes a take-up line with the taking instance's receipts, its seal and its turn in the store can
have the session taken up a second time from the same record, and the gateway then signs two
receipts at one index; so can a failover of the database that loses commits it acknowledged
(ADR-0084, decision 9). A verifier given only the store cannot see that, since the store holds one
entry per index: two receipts of one session at one index, both signed under the gateway's keys,
held by callers or by the receipt sink (§6a), prove it. This is why `storage.handOver` is off by
default, and why every handed-over session is marked to a verifier.

A take-up line of a session left open establishes less: that the key's holder found the store's
receipts of the session whole, to `count` and its head, when it took the session up. Receipts the
database lost, or its owner removed, from the end of the chain before the take-up are not in the
count, and the chain the line continues forks from them; only receipts held outside the database
prove that. Every chained receipt write of an instance at version 69 reads the series' latest turn
first, so the instance that left the session open writes no receipt in it after another took the
turn, even where its row of the start lease is live again; it stops the session instead.

**Older verifiers.** A verifier written before this section reads either line as a line that is not a
rotation statement, and so as a seal (§4 step 2); one written before engine configuration version 69
reads a take-up line of a session left open so. A record or a take-up line of either kind holds no
`finalCount` and no `sealedAt`, so as a seal it loads nothing: such a verifier reports nothing of either, and verifies
the session as before, so a session handed over, taken up and sealed is `ok` to it
where it is `ok` here, and a hand-over that does not hold goes unreported. That is the path the store
continuation took (§3d, "Older verifiers"). A line of either kind that also holds a seal's members is
no line a gateway writes: such a verifier may load it as a seal of §3's form, whose signature does not
cover `kind`, where a verifier of this section loads nothing of it.

## 3i. The removal key

A **removal key** is a key that signs `retain`'s session-removal records and the `retain` entries
of the runs that write them, and nothing else
(`docs/adr/0092-retain-signs-its-session-removal-records-with-a-removal-key-the-registry-states.md`).
The registry states it, under the signing key in force, in a line of its own; every reader reads it
from there.

**The statement.** One canonical registry line (§1.1):

| Member | Value |
|---|---|
| `kind` | `"removal-key"` |
| `removalKeyVersion` | `"1"` |
| `statement` | an integer from 1 to 2^53−1: the line's ordinal among the registry's statements, 1 for the first |
| `statedAt` | the signer's clock, `YYYY-MM-DDThh:mm:ssZ`, by the grammar below |
| `removalKey` | the removal key: 64 lowercase hexadecimal characters (Ed25519), or 66 (a P-256 compressed point, held to §1.5's key rule) where `removalAlg` is present; absent in a withdrawal |
| `removalAlg` | optional: `"ES256"`, only beside `removalKey` |
| `acknowledgedBy` | the acknowledging keys: 1 to 4 distinct keys, each 64 lowercase hexadecimal characters of an Ed25519 key, or exactly `{"alg": "ES256", "key": <66 lowercase hexadecimal characters>}`, each held to its key rule; absent in a withdrawal |
| `window` | the retention window a reader holds: an integer number of days from 1 to 36500; absent in a withdrawal |
| `keyId`, `alg` | the signing key in force at the line's place, `alg` only for a P-256 key |
| `signature` | over `"judgment-pack-gateway/removal-key/1:"` and `canon` of the line without `signature` |

A line that §1.1's parser reads as one JSON object of `kind` `"removal-key"` is read as a statement
and as nothing else: never as a seal, a rotation, a hand-over or take-up line. A line of this kind
that follows a `key-rotation` statement is no continuation of it, and the rotation is
`rotation-break` (§3b check 5).

**Loading.** A statement loads where it stands, in the walk of §4 step 2, where all of these hold:
the line is `canon` of its object, with exactly its members, each of its form, the four of a
removal key present together or all absent; its `keyId` and `alg` are those of the key in force at
its place, and its signature verifies under that key; its `statement` is one more than that of the
last statement that loaded; its `removalKey` is no key the walk has reached and none of its own
`acknowledgedBy`; no key of its `acknowledgedBy` is a key the walk has reached; and no key it names
is a key an admission that loads admits (§3g). The last condition is applied once the walk has
read the whole registry: §3b check 4, at a rotation's place, reads the statements that loaded before
it by the other conditions, so a rotation to a key named only by a statement this condition later
refuses is `rotation-key-refused`. The first line of kind `removal-key` that fails is
the registry's finding, `{status, statement}`, `statement` the ordinal the line would take:

- **`removal-key-forged`**: not of its form (a `window` missing or outside 1 to 36500 among them),
  or not signed by the key in force at its place;
- **`removal-key-order`**: its `statement` is not one more than the last that loaded;
- **`removal-key-refused`**: it names a key the walk has reached or one of its own acknowledging
  keys, lists a reached key as acknowledging, or names a key an admission admits.

No line of the kind after the first that fails loads. A rotation finding (§3b) does not stop this
reading: after it, a line of this kind is still read as a statement, and the key in force at its
place is the last key the walk reached. A statement that loads is observed,
`{observation: "removal-key", statement, keyId, window}`, `keyId` the removal key's id (§1.2,
§1.5) and `window` its window, both absent for a withdrawal.

**Force and reach.** A statement's **force** runs from its line to the next line of kind
`removal-key`, loaded or not, or to the registry's end. A statement naming another key replaces the
key in force; one naming none withdraws it; a change of the acknowledging keys or of the window is a
new statement naming the same key. A rotation does not end a statement's force, but a removal key's
**reach** is bounded by the key that stated it: a record under it names a seal only where the seal
loaded under that key or one the walk reached before it, and the seal's line comes before the end of
the statement's force.

**The record.** A `session-removal` record (§1.3a) whose `keyId` is the key id of a removal key a
statement that loaded names, and whose signature verifies under that key by its `alg`, is a
**record under a removal key**. Beside §1.3a's members (and `scopeSalt` and `alg` where they hold)
it holds `acknowledgment`, required, and `permit`, each one JSON object: the acknowledgment line and
the permit line the run removed the session on, as the lines themselves are. Let σ be the statement
whose force holds the record's run. The record names the sealed session where all of these hold:

1. **Its form.** §1.3a's members, each of its form, beside the two objects, and no other member.
2. **The seal.** Its `sessionId`, `sealSignature` and `finalCount` are those of the session's
   first loaded seal, and its `keyId` is σ's removal key.
3. **Reach.** The seal is under σ's signer or a key the walk reached before it, and its line is
   before the end of σ's force.
4. **The run.** Where the store holds the operator journal (§3f), the record lies within the
   removal range of a `retain` entry under σ's removal key that loads (§3f), which the journal's
   chain places within σ's force, and that places a run by its journal's finding (§3f): with
   `journal-entry-forged` or `journal-order` no entry places a run; with `journal-entry-mismatch`
   at entry i only the entries before i do; with `journal-entry-missing`, a gap, every entry still
   places its run; and the seal's line ends at or before that entry's `registryFrom`. Where the
   store holds no operator journal, σ is any statement that loaded naming the record's key for
   which the other items hold; where none does, the record fails as it fails under the first such
   statement in the registry's order.
5. **The scope.** The seal names a scope (it holds `scopeDigest`), and the record's `scope`, with
   its `scopeSalt` for a seal of version 3, digests to it as §1.3a reads it. A seal that names no
   scope — of §3's form, a session that held no receipt among them, or of §3c's eight members —
   excuses no record under a removal key.
6. **The acknowledgment** holds: exactly an acknowledgment line's members (`kind`
   `"retention-ack"`, `sessionId`, `sealSignature`, `finalCount`, `acknowledgedAt`, `keyId`, `alg`
   under a P-256 key, `signature`), each of its form; its `keyId` the key id of a key σ's
   `acknowledgedBy` lists, and its signature verifying under that key, by its `alg`, over
   `"judgment-pack-gateway/retention-ack/1:"` and `canon` of the line without `signature`; its
   `sessionId`, `sealSignature` and `finalCount` the seal's; and its `acknowledgedAt` no earlier than
   the seal's `sealedAt`. The seal's `sealedAt` is read before that comparison: one outside the
   grammar below is `retention-seal-time-malformed` (below), found before, and in place of, the
   check that the acknowledgment is not earlier than the seal.
7. **The permit** holds and meets σ's window (below).

**The permit line.** One canonical JSON object, at most 4095 bytes, of exactly these members:
`kind` `"retention-permit"`; `sessionId`, `sealSignature` and `finalCount`, the seal's;
`permittedAt`, the acknowledging party's clock when it signed; `keyId`, the id of a key σ's
`acknowledgedBy` lists, which need not be the acknowledgment's; `alg` `"ES256"` under a P-256 key
and absent under an Ed25519 key; and `signature`, over `"judgment-pack-gateway/retention-permit/1:"`
and `canon` of the object without `signature`: Ed25519, or ES256 as `r‖s` with s ≤ (n − 1)/2, 128
lowercase hexadecimal characters. Its form rules are the acknowledgment's: a line whose `alg` is not
the listed key's algorithm, or a high-S signature, does not verify, and a DER signature is not of its
form. One key signs acknowledgments and permits alike: the two prefixes differ, so neither line
verifies as the other.

**The reader's rule.** `permittedAt` ≥ max(`sealedAt`, `acknowledgedAt`) + 86400 × σ's `window`,
in integer seconds, equality holding, where `sealedAt` is the seal's and the other two the carried
lines'. No other time is read: not `removedAt`, not an entry's `at`, and no clock of the reader's.
The three times are read by one grammar and no other: exactly `YYYY-MM-DDThh:mm:ssZ`, twenty
characters, no offset but `Z` and no fraction, naming an instant the calendar holds (a day the month
has in that year, an hour from 00 to 23, a minute and a second from 00 to 59), as its seconds since
`1970-01-01T00:00:00Z` with no leap second counted. An `acknowledgedAt` outside it makes the
acknowledgment not of its form, a `permittedAt` outside it the permit.

**Several records naming one session.** Where a sealed session is absent from the store and a record
under a removal key names it by its `sessionId`, every such record is read, in the removal file's
order, and the session is excused only where every one holds; a record under a key the walk reached
does not excuse it beside one that fails.

**The findings.** A sealed session absent from the store that a record under a removal key names is,
in place of `sealed-session-missing`, `{sessionId, status}`, where the record holds items 1 to 5 and
its acknowledgment but fails, the first in this order:

- **`retention-seal-time-malformed`**: the seal's `sealedAt` is outside the grammar;
- **`retention-permit-missing`**: the record holds no `permit`;
- **`retention-permit-forged`**: the permit is not of its form, its `keyId` is not of a key σ lists,
  its signature does not verify, or it names another session, seal or count;
- **`retention-permit-early`**: it holds but for the reader's rule.

A record that fails anything else names nothing, and the session is `sealed-session-missing`. Where
every record holds, the session is no finding and carries the observation `session-retained`,
`{sessionId, observation}`. A statement that loaded asks for the operator journal: a store that
holds none, and stages no entry, is `journal-missing`, `{status, journal}`, for `operator`, once,
as `--require-journal operator` makes it; but not a store read with `--scope-export`, as an export
by scope, which holds no journal, at most its projection (§3f) (§4, "An export by scope read as one"; §5a). Read so, the store's
records under a removal key are held to every item above but the run, by item 4's reading of a
store that holds no operator journal. A store read so that does hold the operator journal, or
stages an entry, has it judged as any store's, and its records to every item. No finding refuses a permit dated after the reader's own
time: a reader holds no clock.

**What else a removal key signs.** Nothing a reader accepts. A receipt under it is `key-mismatch`;
a seal, a hand-over or take-up line, an artifact-removal or scope-removal record under it loads
nothing; a rotation statement under it is `rotation-forged`, and a statement `removal-key-forged`; a
journal entry under it of any body but `retain`, or outside its key's force, is
`journal-entry-forged`.

**What it establishes, and what it does not.** `session-retained` establishes that the holder of a
removal key the signing key stated removed the session in a run within the key's force, of a session
sealed within its reach, with the party's acknowledgment of the seal and its permit at least the
window after the later of the seal's time and the acknowledgment's, by the party's clock. It does not
establish when the removal happened, nor that the run read the registry it names, nor that the
store's tail was not cut back; a permit dated ahead holds for every reader (§5).

**An earlier verifier.** The gateway of v0.56.0 and earlier, in Go and in TypeScript, reads a line
of kind `removal-key` as no seal, loads none, finds its journal entry `journal-entry-forged`, and
reads a record under a removal key as one no key it reached signed: the session is
`sealed-session-missing`. It fails such a store, and passes nothing this release fails.

## 4. Registry-anchored verification

`verify_with_registry(verify_store, store_root, key, registry_path, authority)`:

1. Runs `verify_store` (all per-receipt findings carry through unchanged).
2. Loads the seals, **dropping any seal whose `keyId` is not the verifier's own or
   whose signature does not verify** under the public key — the verifier's own
   key being, at each line, the current key of §3b's walk of the registry: the key
   it pinned, in a registry that holds no rotation statement. The walk's finding,
   when it has one, is the registry's (§3b). Both conditions are
   required: `keyId` sits *inside* the signed payload, so a seal signed by this key
   while naming a foreign `keyId` verifies happily, and an earlier revision that
   said "signature" and nothing else was followed literally by a second
   implementation — the two then disagreed, with no vector to catch it. A seal
   forged by someone without the seed is discarded either way, so a store cannot be
   excused by a forged registry.

   A seal made after an interruption (§3c), and a seal of version 2 or 3 (§3),
   each loads by its own rule, under the same key condition. So do a hand-over
   record, a take-up line and a take-up line of a session left open (§3h), each
   read as its own kind and never as a seal: one that does not load is dropped,
   and is no finding. A line of kind `removal-key` is read as a statement of a
   removal key (§3i) and never as a seal: each loads, observed `removal-key`, or
   the first that does not is the finding `{status, statement}`.

   Where a registry contains more than one loadable seal for one session — which
   §3's append-only rule forbids a conforming gateway from writing, but says
   nothing about a verifier receiving — the **first** wins, of either kind.
3. For each session present in the store, where its **count is the number of
   `.json` files present**, whether or not each verified — so a rollback can be
   disguised by dropping a junk file in place of a deleted receipt. The store is
   rejected either way, but the diagnosis then reads `malformed` rather than
   `tail-rollback`:
   - not in the loaded seals → **`unregistered-session`** (whole-session replay, or
     a session forged without the key — or one still open: not yet sealed by the
     gateway writing it, or left unsealed, holding a receipt, by a gateway process that
     stopped, which no other process continues or seals (§6) but by a seal made after
     an interruption (§3c)). Where every one of the session's
     receipts has ladder status `ok` and their sequence and chain hold (§1.4), the
     report carries beside the finding the **observation** `session-open` on its
     last receipt, whose `callIndex` is the count less one (below). The finding
     stands: the observation tells an open session from a damaged one, and is no
     evidence that the session is whole to its end — one whose last receipts were
     taken away reads the same, which is what a seal anchors against (§2).
   - store count `<` sealed count → **`tail-rollback`**.
   - store count `>` sealed count → **`count-exceeds-seal`** (receipts beyond the
     seal; a seal is a high-water mark).
   - for a session the first loaded seal of which is a seal made after an
     interruption (§3c), the counts equal: the `signature` member, as written, of
     the file whose stem is `finalCount − 1` (as step 5 reads it) is not the seal's
     `headSignature` → **`seal-head-mismatch`**, `{sessionId, status}`; otherwise,
     under `--ordinary-seals-only`, → **`sealed-after-interruption`**,
     `{sessionId, status}`; otherwise the report carries the **observation**
     `sealed-after-interruption` on the receipt at `finalCount − 1`, and nothing is
     found. The session's per-receipt, sequence and chain findings are its own and
     stand beside either.
   - beside any of the above, for a session the first loaded seal of which names a
     scope identifier (a seal of version 2 or 3, §3, or one made after an
     interruption naming it, §3c): a receipt of the session whose ladder status is
     `ok` and that carries no top-level `scope` string, or one whose digest — in the
     session (§3, "A seal of version 2") for a seal of version 2, over the receipt's
     `scopeSalt` (§3, "A seal of version 3") for one of version 3, a receipt carrying
     no `scopeSalt` having none — is not the seal's `scopeDigest`, byte for byte →
     **`seal-scope-mismatch`**, `{sessionId, status}`, once for
     the session. The receipts' own findings stand beside it. A seal of a form that
     names no scope asks nothing of its receipts' scopes, so a session an earlier
     release sealed over receipts of several scope identifiers is verified as it was.
   - beside any of the above, for a session a hand-over record or a take-up line
     of either kind that loads names (§3h): its lines are held to the store and to
     their order, and each of §3h's findings that holds is found,
     `{sessionId, status}`, once; where none holds, the report carries the
     **observation** `handed-over` on the receipt at each record's `count − 1` and
     `taken-up-left-open` on the receipt at each take-up line of a session left
     open's `count − 1`, or, under `--ordinary-seals-only`, the finding
     `handed-over`, and the finding `taken-up-left-open`, `{sessionId, status}`, as
     §3h states.
4. For each sealed session **absent** from the store → **`sealed-session-missing`**
   (a whole sealed session deleted), unless a `session-removal` record that loads names it
   (§1.3a, "A removed session"): then nothing is found of it, and the report carries the
   **observation** `session-removed`, `{sessionId, observation}`. Where a record under a
   removal key names it by its `sessionId` (§3i), §3i's rule decides in place of this one:
   the observation `session-retained`, or `sealed-session-missing`,
   `retention-seal-time-malformed`, `retention-permit-missing`, `retention-permit-forged` or
   `retention-permit-early`. A session such a record names that the store holds is verified
   by step 3 as any other. For each session a
   hand-over record or a take-up line of either kind that loads names (§3h) that the store does not hold,
   and that is not so removed → **`handover-session-missing`**, `{sessionId, status}`. Then, for each session for which more than one
   seal loads, either of them a seal made after an interruption →
   **`seal-conflict`**, `{sessionId, status}`, once, whether or not the store holds
   the session (§3c).
5. For each version 3 receipt of kind `"action"` whose ladder status is `ok`,
   each entry of `cites` must resolve: its `sessionId` must be **exactly** one
   of the session directory names the verifier enumerated (§4 step 3), its
   `callIndex` must be **exactly** the stem of one of that directory's `.json`
   files, and that file's `signature` member must be **the same string** as
   the cited one — all three compared as strings, never by asking the
   filesystem for the cited path, so a filesystem that folds case or
   normalizes names resolves nothing the enumeration does not → otherwise
   **`citation-unresolved`**. Nothing about the cited receipt's contents is
   read beyond its signature; whether it verifies is its own finding.
6. For each such action receipt, its `decision.recordDigest` must equal the
   SHA-256 of some **candidate** under the decision-record directory the
   verifier was given → otherwise **`decision-record-mismatch`**. The directory
   is walked recursively; symbolic links are not followed. Every regular file
   found is a candidate as its whole bytes. A file whose name ends in `.jsonl`
   additionally yields one candidate per line: the file's bytes are split on
   each `0x0A`; each piece has one trailing `0x0D` removed if present; an empty
   piece is not a candidate; the piece after the last `0x0A`, if non-empty, is
   a candidate. For an action receipt whose `decision.recordBytes` is
   `"exact"`, the record is looked for under the **exact reading** instead: a
   `.jsonl` file's pieces are taken as they are, no `0x0D` removed, an empty
   piece again no candidate; every other candidate is the same under both
   readings. Each receipt is held to the reading it names, whatever reading
   another receipt over the same directory names. The verifier hashes
   candidates and compares; it interprets none of them. The directory's own outcomes follow §4.1's table: absent is an
   absent anchor, and every action receipt is then `decision-record-mismatch`;
   present and unreadable, in any of the forms the table lists, is no verdict.
   A verifier given no directory at all treats it as absent.
7. For each candidate step 6 enumerated under its first reading, one trailing
   `0x0D` removed — a regular file whole, or for a `.jsonl` file each line and
   **not** the file whole — that is one JSON object carrying a
   top-level `cites` member, the candidate is a **decision record that cites**, and
   each entry of `cites` must resolve exactly as step 5 resolves an action
   receipt's, by the same three string comparisons against the same enumeration →
   otherwise **`record-citation-unresolved`**. A `cites` member that is not an
   array of objects of the shape §1.2a gives `action.cites`, or that is given
   twice, → **`record-citation-malformed`**. Either is reported once per record, as
   `{recordDigest, status}` where `recordDigest` is `"sha256:"` + hex of the
   candidate's bytes, the same digest an action receipt would name it by. A
   candidate that is not one JSON object, or carries no `cites`, is not
   interpreted: the verifier reads a candidate for this member and for nothing
   else, and hashes it as before — a record's facts may carry what its writer
   chose, floats included, and the object is read as JSON for the one member
   while the member itself is held to the canonical domain. This is the join from
   the record's side; step 6 is the join from the action's side, and neither says
   the record cited the receipts the action did; step 8 compares the two, for a
   record it understands.
8. For each such action receipt whose decision record step 6 found, the record —
   the candidate whose bytes hash to `decision.recordDigest`, a regular file
   whole or a line of a `.jsonl` file under the reading the receipt names (step
   6), never a `.jsonl` file whole — is compared
   with what the receipt claims of it when it is a **runtime evaluation record**:
   one JSON object — read as §1.1 reads a document, a member name given twice at
   any depth, a string that is not UTF-8 or that escapes a surrogate not one of a
   pair, and nesting past §5's bound each making it none, except that a number
   may take any form RFC 8259 gives one — whose `recordVersion` is the string
   `"1"`, whose `kind` is the string `"evaluation"`, and whose `pack` is an
   object whose `digest` is a digest (§1.2a). That is the record the
   judgment-pack runtime's audit trail writes of one pack evaluated on one facts
   document. Of such a record:
   - its `pack.digest` must be the receipt's `decision.packDigest` → otherwise
     **`decision-pack-mismatch`**;
   - its citations must be the receipt's `cites` as a set — each citation the
     triple of its `sessionId`, `callIndex` and `signature`, order and repetition
     aside — where a record with no `cites` member has none, and one whose `cites`
     is not an array of objects of the shape §1.2a gives `action.cites`, its
     members held to the canonical domain, matches no set → otherwise
     **`decision-cites-mismatch`**;
   - for a receipt carrying `witness`, its `trail` member must be the string
     `witness.trail` → otherwise **`decision-trail-mismatch`**, a record with
     no `trail` member included.

   A record step 6 found that is not a runtime evaluation record — not one JSON
   object, of another `recordVersion`, a graph composite, one without a pack
   digest, a `.jsonl` file whole, an opaque file — is not compared, and nothing
   is found of it: the report carries the **observation**
   `decision-record-not-compared` for the receipt (below). The verifier reads a
   record for these members and for nothing else.

Steps 5, 6 and 8 each report once per action receipt, as `{sessionId,
callIndex, status}` with the action receipt's own session and index, beside that
receipt's `ok`; any of them may fire for one receipt, step 8 each of its
findings, and each is independent of the others and of every other finding.
Step 7 reports once per citing record, as `{recordDigest, status}`, independent
of every other finding and of whether any action receipt names that record.

9. For each journal the store holds (§3f), at most one finding, `{status, journal, ordinal}`, the first
   of `journal-entry-forged`, `journal-order`, `journal-entry-mismatch` and `journal-entry-missing`;
   otherwise the observation `journal-from`. A store that holds no journal is reported nothing of one,
   unless `--require-journal <name>` is given and it holds a removal record or a command seal: then
   `journal-missing`, `{status, journal}`; and a store whose registry holds a statement of a removal
   key that loaded (§3i) is `journal-missing` for `operator` without it, once, unless the store is
read with `--scope-export` (below). The operator journal
   is read beside the registry's statements: §3f's rules for an entry under a removal key, a
   `removal-key` entry and a line of kind `removal-key` no entry names. A refusal journal (§3f) is judged alone: at most
   `journal-entry-forged` or `journal-order`, otherwise `journal-from`, `{observation, journal,
   entries}`, and `journal-torn-tail`, `{observation, journal, bytes}`, for a torn last piece; a
   refusal journal's name under `--require-journal` that the store does not hold is
   `journal-missing` whatever else it holds.
   Each file of `journals/` that is not a journal the verifier reads (in this release,
   `operator.jsonl`, `operator.pending`, `operator.projection.jsonl` where `journals/` holds
   neither of the first two, and a refusal journal and its key, `<name>.jsonl` and
   `<name>.key` where `<name>` has a refusal journal name's form, §3f) is `journal-unknown`,
   `{status, file}`, in name order, and fails the verdict: a journal of a later release, or a file
   put there, is never passed over as though it held. So is any of those names where it is not a
   regular file (a link, a directory, a pipe), rather than read as no journal. An export
   holding one is refused by its path, and an export of the PostgreSQL kind is refused where the
   journal table holds rows of any journal but `operator` and the refusal journals, naming each.

**Observations.** A report carries, beside `ok` and `findings`, a member
`observations` when there is anything the verifier says of a receipt, or of a
session, without failing it: an array of `{sessionId, callIndex, observation}`,
with the receipt's own session and index, or, for step 4's `session-removed`,
which is of a session the store no longer holds, `{sessionId, observation}`. The
observations this document names are step 3's `session-open`,
`sealed-after-interruption`, `handed-over` and, from engine configuration version 69,
`taken-up-left-open` (§3h), step 4's `session-removed`, step 8's
`decision-record-not-compared` and `approval-cited-again` (below), §1.2b's
`action-uncertain`, `action-committed` and `action-mismatch`, and §1.3a's
`artifact-not-retained` and `artifact-removed`, each but step 4's on a receipt whose
ladder status is `ok`. An observation is
not a finding: it never makes `ok` false, a consumer's verdict (§5a) does not
read it, and a report with none may leave the member out. The corpus compares
observations where a store vector states them, and only there (§7).

**`approval-cited-again`** (ADR-0054) is on each action receipt whose ladder status is `ok` and that
cites a `single` approval (§1.2a, `approvals`) whose `id` and `digest` another action receipt of the
store, of that status, also cites. It is not a finding: a single approval is reported, not refused,
when it is cited again, and only the one store is seen. A requester that labels a single approval
`standing` avoids it, and the receipt records that it said so.

**Witnesses.** A report carries, beside them, a member `witnesses` when a
receipt whose ladder status is `ok` carries `witness` (§1.2a): an array of the
distinct `{trail, origin, keyId}` those receipts name, each once, whatever
receipts name it; absent when none does. Like an observation it is never part of
`ok`; the corpus compares it, as a set, in every store vector, its absence
expecting none (§7). It is what the
receipts' signer named, not a reading of any witness: a reader takes it only from
a verdict it acts on (§5a.1), and reads a chain from it as §6 says ("Reading the
witness a receipt names").

**Rotations.** A report carries, beside them, a member `rotations` when the walk
of §3b followed at least one rotation: `{"count": n, "keyId": k}`, `n` the
rotations followed and `k` the key id of the last key reached; absent when it
followed none. It is never part of `ok`, and the corpus compares it whole (§7). A
verifier reports the rotations it followed before a rotation finding too.

**Ordinary seals only.** A verifier may be run with the option
`--ordinary-seals-only`, given to `gateway verify` and to verify-ts's `verify` as the
first argument. Under it a session a seal made after an interruption anchors is the
finding `sealed-after-interruption` of step 3, not the observation, and a session handed
over (§3h) is the finding `handed-over`, and one taken up after it was left open the finding
`taken-up-left-open`, not the observation, and `ok` is then false;
nothing else changes. The option in any later place is a usage error (exit 2 from
`gateway verify`, 64 from verify-ts's `verify`), never read as an argument with the plain
verdict reached in its stead; a store root or decision-record directory spelled so is given
as `./--ordinary-seals-only`.

**Supplied bytes.** A verifier may be given, with the option `--artifacts <dir>`, a
directory of bytes a reader holds for receipts whose payload the store does not keep, laid
out as `<root>/artifacts/` is: a file named by the 64 lowercase hexadecimal characters of
the digest it is said to have. It follows `--ordinary-seals-only` where that is given and
comes before the store root otherwise; in any other place it is a usage error, as that
option is. The directory is read only as §1.3a's step 3 says, for a receipt that carries
`artifact: "not-retained"` or is named by a removal record and has no bytes in the store; a
file there that no such receipt names is not read, and its being there is nothing the
verifier reports. The directory is taken by its spelling as the decision-record directory is
(§4.1).

**A verdict by scope.** A verifier may be run with the option `--scope <identifier>`, given to
`gateway verify` and to verify-ts's `verify` as the first argument, before
`--ordinary-seals-only` and `--artifacts`
(`docs/adr/0042-a-seal-names-its-scope-over-a-salt-the-registry-does-not-hold.md`, decisions 6
to 9). The identifier is of the form §1.2a gives `scope`. It is never given with a
decision-record directory: an action receipt carries no scope (§1.2a), so steps 6 to 8 read
nothing of one. An identifier of another form, the option in a later place, and a
decision-record directory beside it are each a usage error (exit 2 from `gateway verify`, 64 from
verify-ts's `verify`), as for the other options; a store root so spelled is given as
`./--scope`. The verdict runs every step above over the whole store and the whole registry, and
attributes each session the store holds, and each sealed session (step 2) it does not, to the
identifier S, to another scope or none, or to neither (*unattributed*), by what the gateway
signed. A receipt is read for this where its ladder status is past §1.4's first six orders (its
form, version, key, signature, place and authority hold), whatever the artifact step and those
after it find:

1. A session the store holds is of S where one such receipt carries `scope` S, whatever its seal
   says.
2. Otherwise, a session the store holds is attributed by its first loaded seal. A seal of
   version 2, or one after an interruption naming a scope with no salt (§3c), is of S where its
   `scopeDigest` is S's digest in the session (§3), which the verifier recomputes, and of another
   scope otherwise. A seal of version 3, or one after an
   interruption naming a scope over a salt (§3c), is of another scope where such a receipt's
   `scope` and `scopeSalt` digest to its `scopeDigest`, and unattributed otherwise. A seal naming
   no scope (§3's form, and §3c's without one) is of another scope or of none where the store
   holds every receipt it counts (the files `0` to `finalCount − 1`, each such a receipt, and no
   other) and, for a seal after an interruption, the last is its head (step 3). Otherwise it is
   unattributed.
3. A session the store holds that no seal closes is of another scope where at least one of its
   receipts is such a receipt and each that is carries another scope and a `scopeSalt`, which only
   a gateway that holds a session to one scope mints (ADR-0042). Otherwise it is unattributed: a
   release before the salt minted none, and a session it left open may hold receipts of several
   scopes or have lost its last.
4. A sealed session the store does not hold is of the scope that a `session-removal` record
   naming it (step 4) states. Otherwise, of the scope a record under a removal key (§3i), of its
   form, whose `scope` digests to the seal's `scopeDigest` states, whether or not it holds.
   Otherwise its seal of version 2 attributes it to S or to another scope. Otherwise it is
   unattributed.

Before these items, a session the store holds that *holds nothing* is passed over, by the rule
§5a's export by scope reads: the store lists it with no receipt file, no seal the walk loaded
(step 2) closes it, and no line of the registry or of the removal file (§1.3a) names it. A line
names a session where its text is one JSON object in the canonical domain (§1.1) whose
`sessionId` is the session's id, whether or not the line loads as anything, whatever its length,
the last text of either file with no line feed after it among them; a seal, a hand-over record
or take-up line (§3h) and a removal record each name theirs. A session passed over is of no
scope: it is in neither list, and the verdict reports nothing of it, not even the
`unregistered-session` a verdict of the whole store finds of it. A session listing a receipt file,
whatever its bytes, and one a line names are attributed by the items above: a hand-over record
naming a session that holds no receipt leaves it unattributed by item 3, as before. A gateway
leaves a session that holds nothing where a call is refused after its admission made the session,
or a crash ends a call between the session's directory and its first receipt (§5a); it holds
nothing signed, so no scope's verdict waits on it.

The verdict reports the findings and the observations that name a session of S or an
unattributed one, and every finding that names no session (a rotation's, §3b; a statement's,
§3i). Its `witnesses`
are those the receipts of those sessions name. It carries the member `cut`,
`{"scope": <S>, "sessions": [...], "unattributed": [...]}`: the sessions of S and the sessions it
could not attribute, each list sorted by its UTF-8 bytes. Where it passed a session over, `cut`
carries `passedOverUnnamed` too, written last: the number of sessions it passed over, absent where
it passed none. An export's summary counts by the same rule what its cut read (§5a), which on the
PostgreSQL kind leaves out the empty series of other scopes' rows. It names none of them: a store's
directory shows no scope of a session that holds nothing, and callers choose session ids, so an
id it printed might be another scope's. A verdict without the option carries no
`cut`. Its `ok` is read over the findings it reports, and is false while `unattributed` names a
session: such a session may be of S, so the cut cannot be shown to hold all of S. The verdict
names the sessions that stand in the way, and reports what it finds of each, rather than leaving
them out. A session of S that neither the store nor the registry holds any more is in neither
list, as a verdict of the whole store finds nothing of it either (§4.1).

**An export by scope read as one.** A verifier may be run with the option `--scope-export`, given
to `gateway verify` and to verify-ts's `verify` after `--scope` where both are and before every
other option, and to verify-ts's `verifyStore` as `scopeExport: true`. It reads the store as an
export by scope (§5a), which holds no operator journal: a statement of a removal key that loaded
(§3i) does not ask for an operator journal the store does not hold and stages no entry of, so
the verdict finds no `journal-missing` for it, and a record under a removal key is held to §3i's
items but the run. Nothing else changes: the statements, the records' form, seal, reach, scope,
acknowledgment and permit, every other journal and every other step are read as without it. A
store read so that holds the operator journal, or stages an entry, has it judged as any store's,
and its records held to the run too: the option never passes over a journal that is there. The
option is a reader's named choice, as cutting by scope is, and separate from it: `--scope` alone
never stops the operator journal being asked for, and `--scope-export` neither requires nor
implies `--scope` (an export holds one scope's sessions, so its verdict whole is of them). It is
never given with a decision-record directory, since an export by scope holds no action receipt;
the option in another place, or with one, is a usage error (exit 2 from `gateway verify`, 64 from
verify-ts's `verify`; `verifyStore` gives no verdict), and a store root so spelled is given as
`./--scope-export`. With `--require-journal operator` the export's projection of the operator
journal (§3f) meets the requirement where the file is there; one with a finding fails the
verdict by that finding. The verdict carries the member `scopeExport`, `{"operatorJournal":
"checked"}` where the store held the operator journal or staged an entry of it, and
`{"operatorJournal": "not-checked"}` otherwise, written after `cut` where both are; a verdict
without the option carries none. Each verifier says so on standard error too, after its
command's name: `scope export: operator journal not checked; a run's place in the force of the
statement naming its key is not checked (SPEC.md §5a)`, or `scope export: operator journal
checked`. The member does not change `ok`; it says what `ok` was read over, so that a verdict of
an export is not taken for a check of the whole store's journal.

`ok` is true only if the inline verify passed **and** no registry finding fired
**and** no rotation finding fired (§3b) **and** no citation, decision-record,
decision-pack, decision-cites, decision-trail or record-citation finding fired (of a verdict
by scope, among the findings it reports) **and**, for a verdict by scope, no session is
unattributed.

The verifier must obtain the registry from the gateway (the key holder), **not** from
the untrusted store. That is the whole point: the anchor's authority comes from being
outside the store's reach and sealed under a key the store's holder does not have.

### 4.1 Absent and empty inputs

A verifier asked to check something that is partly not there still **produces a
verdict**; it does not refuse. Non-zero exit is reserved for being unable to reach
a verdict at all.

| Situation | Reading |
|---|---|
| `<root>` does not exist | zero sessions and no artifacts — judged against the registry like any other store, so every sealed session is `sealed-session-missing` |
| `<root>` exists but is not a directory | no verdict — the verifier refuses (non-zero exit); the evidence container is present and unreadable, not absent |
| `<root>` is a directory that cannot be read | no verdict — the verifier refuses (non-zero exit); the evidence container is present and unreadable, not absent |
| `<root>/receipts` does not exist | zero sessions — every sealed session is then `sealed-session-missing` |
| `<root>/receipts` exists but is not a directory | no verdict — the verifier refuses (non-zero exit); the evidence is present and unreadable, not absent |
| `<root>/receipts` is a directory that cannot be read | no verdict — the verifier refuses (non-zero exit); the evidence is present and unreadable, not absent |
| the registry file does not exist | no seals load — every session in the store is then `unregistered-session` |
| the registry path exists but cannot be read, or any existing parent path component is not a directory, or the registry or a directory above it is a link that leads nowhere, or the path is spelled so that the platform could resolve it otherwise (below) | no verdict — the verifier refuses (non-zero exit); the anchor is present and unreadable, not absent |
| a session directory holding no receipts | a session with count 0, judged against its seal like any other |
| the decision-record directory (§4 step 6) does not exist, or the verifier was given none | absent — every version 3 action receipt that passed the ladder is `decision-record-mismatch`; an absent directory cannot make an action verify, it can only fail to excuse one |
| the decision-record path exists but is not a directory, or cannot be read, or any existing parent path component is not a directory, or it or a directory above it is a link that leads nowhere, or the path is spelled so that the platform could resolve it otherwise (below), or a directory or regular file under it cannot be read | no verdict — the verifier refuses (non-zero exit); the evidence is present and unreadable, not absent |
| `<root>/artifact-removals.jsonl` does not exist | no removal record loads (§1.3a) — a receipt whose bytes are gone and that does not carry `artifact: "not-retained"` is `artifact-missing`, and a sealed session absent from the store is `sealed-session-missing` |
| `<root>/artifact-removals.jsonl` exists and is not a regular file: a directory, a FIFO or another special file, or a link, whatever it leads to, nowhere included | not read: no removal record loads (§1.3a, "Loading"), as where the file does not exist — a receipt whose bytes are gone and that does not carry `artifact: "not-retained"` is `artifact-missing`, and a sealed session absent from the store is `sealed-session-missing`. A link is not followed, so a verifier reads no record from outside the store |
| `<root>/artifact-removals.jsonl` is a regular file that cannot be read | no verdict — the verifier refuses (non-zero exit); the records are present and unreadable, not absent |
| `<root>/journals/<journal>.jsonl` absent | no journal |
| `<root>/journals/<journal>.jsonl` there and not a regular file | not read, no journal |
| the supplied-bytes directory (§4, `--artifacts`) does not exist, is not a directory, or cannot be read, or the path is spelled so that the platform could resolve it otherwise (below), or a file in it that the verifier reads (§1.3a, step 3) is not a regular file or cannot be read | no verdict — the verifier refuses (non-zero exit); a reader that names a directory of bytes is answered about those bytes or not at all |

The registry and the decision-record directory are taken by their spelling, and a path the
platform could resolve to another file than the one its spelling names is refused before
anything is read — no verdict — and a gateway refuses to start on one, before it makes
anything:

- on every platform, a `..` after a named component: Linux and macOS step back from where that
  component leads, a link's target included, while a reading of the spelling steps back from
  the component;
- for the registry, which is a file, an empty path or a path that ends in a separator;
- on Windows, a path in the `\\?\` or `\??\` namespace, which Windows takes literally, or in the
  `\\.\` namespace, which it reads as a device path; and a component — a UNC path's server and
  share included — that ends in a space or a period, which Windows trims, that holds a colon,
  which names a stream of a file, or that is a reserved device name (`CON`, `PRN`, `AUX`, `NUL`,
  `CONIN$`, `CONOUT$`, or `COM` or `LPT` followed by one of `0`–`9`, `¹`, `²`, `³`), with or
  without an extension.

A leading `..`, a `.` component and a repeated separator name the same file either way, and
are taken. A trailing separator on the decision-record directory is taken too; the walk below it
then follows a link at its last component, as the platform does, where without the separator the
walk stops at the link. The directories above an input are the prefixes of its path as spelled,
each cut before a separator. A name under the decision-record directory that Windows would not
read as spelled is a file under it that cannot be read.

For the registry and the decision-record directory, only an input the platform confirms is not
there is absent. The confirmation is the plain answer for a missing name in a directory the
walk has reached: `ENOENT`, or on Windows `ERROR_FILE_NOT_FOUND` — not `ERROR_PATH_NOT_FOUND`
or `ERROR_BAD_NETPATH`, which say a directory, a drive or a network share on the way cannot be
reached, and make an input under it present and unreadable. An input under a directory
confirmed missing is absent, and nothing below that directory is looked at. When a stat that
follows links finds nothing at a path, a look at the path itself must find nothing too, and any
other answer to that look — a link, or a failure — makes the input present and unreadable.

That confirmation concerns the namespace the filesystem shows, and no lookup proves more: a
device that has gone away can answer as a missing name does (Windows before 10 1909), and a
mount that is missing shows the empty directory beneath it. To a verifier an absent registry
fails closed every session the store still holds — each is `unregistered-session` — but a
registry and a session history lost or hidden together look like a genuinely empty store against
an empty registry, which verifies, and no classifier can tell the two apart: that takes an
expectation from outside what is read. To the gateway an absent registry could reopen a sealed
session, so the gateway makes its registry at start and takes any later absence for a registry
it cannot read (§3). It reads the registry through this classifier
before it seals into it; started from a configuration, it judges the registry and the
decision-record directory through it before it starts.

Each of these fails **closed** for what is still there: an absent anchor cannot make a
store's sessions verify, it can only fail to excuse them. A store that is genuinely empty
against an empty registry verifies, because there is nothing it contradicts — and so does a
store whose sessions were lost with its registry, which reads the same (above).

A verifier does **not** re-apply §3a's token rule to the directory names it
enumerates. Directory enumeration cannot yield `.`, `..` or a path separator, so
the escape §3a exists to prevent cannot arise on the read path; a name outside the
token rule is evidence the store was not written by a conforming gateway, but it is
not itself a finding.

## 5. Trust boundary and honest bounds

- The gateway holds **one protected signing identity** (an Ed25519 seed, or a key service's key version,
  Ed25519 or, from engine configuration version 40, ECDSA P-256, §1.5). It lives
  in the service, never in a client or a downstream consumer. A client calls
  `/acquire` and **cannot supply a receipt** — the gateway produces every receipt.
  This is what removes the model/agent from the proof path: a caller can lie about
  facts, but it cannot manufacture the gateway's signature.
- **Verification needs only the public key.** Receipt version 2 signs rather than
  HMACs, so a verifier can check every receipt and seal without holding anything
  that would let it produce one. This is the property that makes independent
  verification meaningful rather than nominal.
- **The public key must arrive out of band.** Fetching it from the gateway under
  audit and then checking that gateway's store proves internal consistency, not
  authenticity: an impostor serves its own key and its own store, and they agree.
  A receipt therefore carries a `keyId` and never a key, so an implementation
  cannot accidentally trust the key a store hands it. Establishing that channel is
  out of scope here. Only the first key arrives so: a key the gateway rotated to
  (§3b) reaches a verifier in a continuity statement the key it pinned, or a key
  that key named, signed — never from a receipt, a seal or the store.
- A signature still proves only **byte-lineage under an operator-configured
  authority label**: not that a genuinely-named source returned the bytes (the
  recorded `source`/`authority` is a label, not an authenticated origin). The seal
  inherits exactly this — it proves *this key holder sealed this count*, not *this
  count is true of the world*.
- The registry closes whole-session replay and tail rollback **relative to a
  verifier that trusts the gateway's registry over the store**. It does not defend a
  compromised gateway (key disclosure forges anything), and it is a single-identity,
  single-operator reference — not a multi-tenant or federated trust root.
- A **scope identifier** (§1.2a, `scope`) tells one source's receipts from another's
  under that one identity and that one operator. It is a label the operator fixes on a
  platform and a request repeats: not a key, a store or a registry of its own, and not
  a credential. Receipts of every scope identifier share the gateway's key, store and
  registry, a session may hold receipts of several, and a caller the gateway admits is
  served by any source whose identifier it names.
- A source that keeps no payload, and a recorded removal (§1.3a), leave a receipt
  checkable without the bytes it attests, and the bytes checkable where a reader holds
  them. They do not keep the bytes anywhere, make a removal undone, or establish that bytes
  a reader holds were the result; one who can write to the store can take a removal record
  away, which makes the receipt `artifact-missing`, and cannot make one load.
- A removed session (§1.3a, "A removed session") leaves every other session verifying as
  before, and tells a removal from a deletion by a record under the key. It does not make
  the removal undone, keep anything of the session, or establish what the session held. It
  leaves the session's seal in the registry, which names the session's id, its count, its
  time and the key and no receipt, payload or scope identifier, and the records, which name
  the scope identifier; what else remains is stated with the commands (§6). One who can write
  to the store can take a record away, which makes the session `sealed-session-missing`, and
  cannot make one load.
- A removal key (§3i) bounds what the job that holds it can make a reader accept: records removing
  sessions the acknowledging party acknowledged and permitted, under keys the statement lists, the
  permit at least the statement's window after the later of the seal's time and the
  acknowledgment's, of seals within the key's reach naming the record's scope, in runs within its
  force. Its holder can remove such sessions with records a reader accepts, and can make any other
  session fail by removing it, as one who can write to the store can. It cannot sign a receipt, a
  seal, a rotation or a statement that loads. A reader holds no clock, so a permit dated ahead of
  the time it was signed holds for every reader; only `retain`'s own bound refuses one. An
  acknowledging key gives the party's word that it held the seal and permits its removal, by the
  party's clock; it signs nothing else a reader accepts.
- Scope not claimed: no availability/HA guarantees, no authenticated transport
  (binds a loopback address unless `gateway serve --listen` names another, or a version-19
  engine configuration's `listen` does, beside an `identity` and
  `acceptOtherHostsOverPlainHTTP: true` and with neither a `witness` nor `mcp`), no
  access control on the HTTP surface beyond a witness's
  registrations (§6, "Witness endpoints") and a platform's `writeRequesters`
  (§6, "Who may ask for a write"). This is a reference for
  self-hosting a trust root and for demonstrating the mechanism, not a hardened
  public deployment.
- Version 3's `caller` and `requester` record who asked, as a token verified at
  the gateway's boundary says; neither records that anyone **approved** anything,
  and an action receipt is lineage of a request and a response, never a statement
  that the action was right. Version 3's commitments close version 2's equality
  oracle for every party but the caller, who holds the salt, and open nothing
  to a party holding the store.
- The reference parses nothing nested deeper than **ten thousand levels** — the
  bound `encoding/json` applies on the way out — and refuses a deeper document as
  unparseable before it descends, so a source cannot make the gateway recurse
  through its whole output bound in brackets. A document inside the canon domain
  but past this bound is a divergence this reference accepts: no receipt, seal or
  argument the gateway produces comes near it.

## 5a. Consuming an attestation

Everything above specifies how receipts are produced and verified. This section is
normative for the **consumer**: what a verdict means, and every step between holding
one and acting on the bytes. Each rule below was re-derived independently by early
consumers — and the first was answered two opposite ways by two consumers of the
same spec — which is why they are written down.

**5a.1 The verdict is store-wide, and fails closed.** A consumer's verdict is the
`ok` of its own verifier run (§4). `ok: false` — from any finding, in any session —
withholds **every** session in the store: a store that failed verification anywhere
is not a store to selectively believe. A consumer MAY instead apply a deliberate
**session-scoped** verdict, and then all of the following must hold for the one
session it acts on:

- its own findings are all `ok`, and at least one finding names the session — a
  session with no findings holds no accepted receipt (it is absent, or validly
  sealed at count zero, which §4.1 permits) and there is nothing in it to act on;
- it is registered: no `unregistered-session` finding names it;
- its seal holds: no `tail-rollback`, `count-exceeds-seal`, `seal-head-mismatch`,
  `seal-scope-mismatch`, `seal-conflict`, `sealed-session-missing`,
  `retention-seal-time-malformed`, `retention-permit-missing`, `retention-permit-forged` or
  `retention-permit-early` finding names it,
  and, for a consumer
  run with `--ordinary-seals-only` (§4), no `sealed-after-interruption` finding;
- its chain holds: no `sequence-broken` or `chain-broken` finding names it;
- no decision record fails to cite: no `record-citation-unresolved` or
  `record-citation-malformed` finding fired **at all** (§4 step 7). A record
  finding names a record by `recordDigest` and no session, since one record may
  cite receipts of several sessions and a malformed one names none; a consumer
  scoped to a session therefore refuses on any record finding, whichever session
  it scopes to;
- the registry's rotations hold: no `rotation-break`, `rotation-forged`,
  `rotation-order` or `rotation-key-refused` finding fired **at all** (§3b). A
  rotation finding names the rotation the walk could not take and no session: the
  walk stops there, and what it would have reached afterwards is reached for no
  session;
- the registry's statements of a removal key hold: no `removal-key-forged`,
  `removal-key-order` or `removal-key-refused` finding fired **at all** (§3i). Such a
  finding names the statement it would be and no session;
- in an export by scope, the operator journal's projection holds: no
  `journal-projection-forged`, `journal-projection-scope`, `journal-projection-stale` or
  `journal-projection-mismatch` finding fired **at all** (§3f). Such a finding names the
  journal and no session.

A sealed session the store no longer holds that a `session-removal` record names (§1.3a) is
no finding: its observation `session-removed`, or `session-retained` for a record under a removal
key (§3i), withholds nothing, store-wide or scoped, and a
store whose every finding is `ok` is `ok` beside it. A consumer scoped to such a session finds
no finding naming it, so there is nothing in it to act on (the first rule above). Without the
record, the session is `sealed-session-missing` and withholds every session, store-wide, as
any finding does.

A consumer of one scope identifier's receipts may run a verdict by scope (§4) and read its
`ok` as the verdict of the cut, store-wide within it. `ok: false` withholds every session of
the cut, whether it comes from a finding the verdict reports or from a session it names
`unattributed`. Within it, a consumer MAY take a session-scoped verdict for a session of the
cut's `sessions` under the rules above, the session's `seal-scope-mismatch` among the findings
that withhold it. A consumer may instead verify the whole store, or an export of it, and take a
session-scoped verdict for each session of the scope. Cutting by scope is a choice with a name,
as session-scoping is.

**An export by scope.** `gateway export --scope S` (`docs/design/store-contract.md`, "The audit
export") holds the sessions that the attribution of §4, made over the whole store, gives to S,
the artifacts their receipts name, and the removal records of those sessions and of S. Of the
registry it holds the rotation statements (§3b) and every line naming a session of S, in their
order and byte for byte. Its manifest names S. It holds nothing of another scope: no receipt,
artifact, seal or removal record of another session. A rotation statement is of the key and
names no scope.

On the PostgreSQL kind the export reads the series, receipts and artifacts of S's rows and of the
rows of no scope, and no other scope's (`docs/adr/0093`): of another scope it reads only whether
its rows hold the series of a session the registry seals that those rows do not. A sealed session
whose series another scope's rows hold is of another scope, unless its seal names S by a digest
of version 2; a sealed session no row holds is attributed by §4 as above.

The export is refused before anything is written where the gateway's own reading of its registry
finds anything (§3b). It is refused too, before anything is written and in one line that names the
sessions, where a session is one of these, each session counted once, under the first reason in
this order that applies:

| Reason | The session |
|---|---|
| `open-of-no-scope` | no seal loaded; every receipt file of it passes §1.4's orders 1 to 6 and carries no scope, or it holds none and a line names it; with `--sealed-only`, only a session that holds none, or one whose series S's rows hold on the PostgreSQL kind (below) |
| `open-unsigned` | no seal loaded; a receipt file fails orders 1 to 6, and none that passes carries S |
| `open-several` | no seal loaded; its receipts carry a scope with no salt, or several scopes, or a scope and none, and none carries S, which only a release before ADR-0036 or ADR-0042 mints |
| `open-not-whole` | with `--sealed-only` only: an open session that cannot be left out as it stands (below) |
| `sealed-not-held` | a seal loaded; the store holds no receipt file of it, and no removal record matches its seal |
| `sealed-unsigned` | a seal loaded; no receipt file of it passes orders 1 to 6 |
| `sealed-not-whole` | a seal loaded; receipts pass but do not match its seal: its count, its head, a file that fails, or no receipt carrying the scope a salted seal names |
| `of-scope-unsigned` | of S; a receipt file fails orders 1 to 6 |
| `of-scope-mixed` | of S; a receipt past orders 1 to 6 carries another scope or none, which only a release before ADR-0036 mints, and which the export would otherwise carry |
| `of-scope-in-other-rows` | on the PostgreSQL kind, its seal names S by a digest of version 2, and another scope's rows hold its series, which the export does not read |

The first seven reasons, but for `open-not-whole`, are the sessions §4 leaves unattributed, other
than one that holds nothing (below). The line, on standard error, opens `export: the export by
scope is refused, and nothing was written: `. It gives the count of each reason with a session, as
`<reason> <n>`, separated by `, `, in the table's order, up to the first `; `. Then, for each such
reason, it gives `<reason>: ` and the session ids under it, sorted by their UTF-8 bytes, at most
ten, and then ` and <n> more` where there are more. It ends `; gateway export --dry-run lists every
one, and gateway verify --scope over a whole export says what it finds of each`. The exit status is
1, standard output is empty, and no directory is left. The line names sessions, never files: of a
session of S holding a receipt file that fails orders 1 to 6, it names the session under
`of-scope-unsigned`, and the verdict by scope names the file. The ids are not complete beyond ten
for a reason; the dry run lists every one (below).

An export by scope also holds every line of kind `removal-key` of the registry, as it holds the
rotations, and the records under a removal key of its sessions that hold when read with the store's
operator journal (§3i); a record that does not is left out, and in the cut its session is
`sealed-session-missing` where no other record the cut keeps names it, but `session-removed` where
a record under a key the walk reached also names it: the cut holds that record alone, where the
store, reading both, does not excuse the session (§3i, "Several records naming one session"). The
exporter judges the statements, and so which records hold, under the store's key admissions
(§3g), before it writes. The cut carries only the admissions of keys its receipts name, so where a
statement is refused for naming a key an admission admits and no receipt of the cut names that
key, the cut's own reading does not see the admission and loads the statement the store refuses.
It carries no journal, at most the journal's projection (§3f), which shows the scope's own
entries and not the chain, so a reader of it holds such a record to
§3i's items but the run: it does not see that the run lay within the force of the statement naming
the record's key, and so that the window the permit met was the one in force at the run, nor a tail
cut back. That is what reading it as an export gives up, and its reader names the choice:
`gateway verify --scope-export` and verify-ts's `verify --scope-export` (§4, "An export by scope
read as one") read such a record so, and the verdict says `"scopeExport": {"operatorJournal":
"not-checked"}`. A record whose seal, reach, scope, acknowledgment or permit fails fails so with
the option as without it. Without the option the export is, as any store holding a statement that
loads and no operator journal, `journal-missing` (§3i): the manifest naming S is not signed, so
no verifier takes it for the choice. `gateway export --check --scope-export <dir>` checks the
export's files against its manifest and finds `not-a-scope-export`, `{path: "manifest.json",
status}`, where the manifest names no scope; its answer then carries `"scopeExport": {"scope":
S}`. It checks the files alone: the verdict is `gateway verify --scope-export`'s.

**Leaving the open sessions out.** `gateway export --scope S --sealed-only` leaves out the sessions
of S that no seal closes and that could be sealed as they stand, and names each in the manifest
(`docs/adr/0098`). A session of the cut is **open** where the cut holds at least one receipt file
of it and no seal that the export's walk of the registry loaded closes it. An open session is left
out, and named, where all of these hold:

1. It is of S: a receipt file of it passes §1.4's orders 1 to 6 and carries S.
2. All of it is of S: every receipt file of it passes orders 1 to 6 and carries S.
3. It is whole: its `callIndex` values are exactly 0 to count − 1, and its chain holds as §4 reads
   it: each `prevSignature`, the head's version, and no key going back.
4. Nothing else names it, and its hand-over lines hold: no line of the registry names it, whether
   it loads or not, but a hand-over record or a take-up line of either kind that loads (§3h); no
   line of the removal records names it; and where such a record or line names it, §3h's
   judgment of those lines over the cut's receipt counts and signatures, as §4 makes it, finds
   nothing of the session. A line names a session as it does for a session that holds nothing
   (below).

An open session that meets items 1 and 2 and fails item 3 or 4 is refused, `open-not-whole`. A seal
line that does not load (forged, torn, or of a version the export does not read) fails item 4, so
damaging a seal does not hide a session. An open session that fails item 1 or 2 is refused as
without the option, but for one of no scope (below). A session whose seal loaded is carried, or
refused, as without the option, whole or not. A session left out is left out whole: no receipt,
artifact, key admission, registry line or removal record of it is written. The artifact orders, 7
and 8, are not read of it.

With the option, the manifest carries `leftOpen`, beside `scope`: an array of one object for each
session left out, `{"count", "firstServedAt", "headSignature", "lastServedAt", "sessionId"}`, its
members in canonical order (§1.1), in the order of the sessions' ids by their UTF-8 bytes, each
session once and none of them in `sessions`. `count` is the number of receipt files the cut holds
of the session, an integer of at least 1; `headSignature` is the `signature` of its receipt at
count − 1; `firstServedAt` and `lastServedAt` are the `servedAt` of its receipts at 0 and at count
− 1, byte for byte. `[]` says the option was given and no session was left out. Without the option
the member is absent, and the export is byte for byte what it is without the option.

With the option, an open session the store shows of no scope (on the PostgreSQL kind, its series is
in the rows of no scope; on the filesystem kind, its receipts alone show it), every receipt file of
which passes orders 1 to 6 and carries no scope, and which meets items 3 and 4, is left out too,
and counted, not named: the manifest carries `leftOpenOfNoScope`, the number of such sessions, an
integer of at least 1, present only beside `leftOpen` and absent where it would be 0. No file of
the export, and not the summary the command prints, holds its id. One that fails item 3 or 4 is
refused, `open-not-whole`; one on the PostgreSQL kind whose series is in S's rows while its
receipts carry no scope is refused, `open-of-no-scope`. The summary carries `leftOpen`, the number
of sessions left out, and `leftOpenOfNoScope`, as the manifest carries it.

Neither member is signed, as no member of the manifest is, and `exportVersion` stays `"1"`. A
`gateway export --check` of a release before them refuses a manifest holding either (`manifest:
unknown member "leftOpen"`) and gives no answer. No verifier reads them: `gateway verify
--scope-export` and verify-ts's `verify --scope-export` read an export made with the option as any
export, and it verifies `ok` because it does not hold the open sessions, not because the list names
them. `ok` says nothing of the sessions `leftOpen` names, whose receipts no verifier saw.

`gateway export --check` holds both members to this form: a manifest whose `leftOpen` is out of
order, names a session twice, names one `sessions` names, holds an item of another form, or stands
without `scope`, or whose `leftOpenOfNoScope` is not an integer of at least 1 or stands without
`leftOpen`, is one it cannot read, and it gives no answer. It then reads the export's files by
their bytes, checking no signature, and finds `left-open-held` at `store/receipts/<id>` for each
session `leftOpen` names whose directory is there, and `left-open-named` at `registry`, and at
`store/artifact-removals.jsonl`, where a line of that file names a session `leftOpen` names: once
for each file, however many of the sessions its lines name. Each is a finding of its answer, and
`ok` is then false. It has nothing to check `leftOpenOfNoScope` against. With `--scope-export` its
answer's `scopeExport` carries `leftOpen`, the number of items, and `leftOpenOfNoScope` where the
manifest has it. Nothing in the export finds an entry deleted from the list, a count, head or time
changed, an added entry that names nothing the export holds, or a changed `leftOpenOfNoScope`
(`docs/adr/0098`, §11): a consumer that keeps the earlier exports compares them, and the whole
store's verdict finds each open session `unregistered-session`.

**A dry run.** `gateway export --config <engine.json> --scope S [--sealed-only] --dry-run` makes no
directory, writes no file, and takes no `--out`. It reads the cut, the registry and the removal
records as the export does, and attributes them with the same code, so it refuses a session, under
the same reason, exactly where the export would refuse it on attribution. It does not read the
descriptor snapshots the configuration pins, nor judge where an export directory would be made,
both of which the export does before it writes, and it reads none of the bytes the export reads
again as it writes them; the export may still fail at any of these. It prints one canonical JSON
object: `dryRun` (`true`), `scope`, `sessions` (the number of sessions the export would write),
`leftOpen` (with the option, the list the manifest would carry), `leftOpenOfNoScope`, `passedOver`
and `passedOverUnnamed`, each as the export gives it and absent where the export would leave it
out, and `refused`, which maps each reason of the table to every session id under it, sorted, with
no bound, and is `{}` where the export would be written. It exits 0 where it read and attributed
the cut, whether or not the export would be refused, and 1, with a line on standard error, where it
could not. It signs nothing, and has nothing to do with the dry-run receipt of §1.2c.

A session **holds nothing** where the store holds it with no receipt file and no line of the
registry and no removal record names it: no seal, no hand-over record or take-up line (§3h), no
record of §1.3a, nor a line of either file that loads as none of these (§4, "A verdict by scope",
says when a line names a session). The store's own listing shows it empty, in the same cut the export reads
everything else in. Nothing signed is of it, so it is of no scope's export: the export passes it
over, as it would a session the store does not hold, writes nothing of it, and says so in the
summary the command prints, in no file a verifier reads: it names the session in `passedOver`
where the store shows it of S, and otherwise counts it in `passedOverUnnamed`, printing no session
id of another scope, since callers choose session ids. On the PostgreSQL kind the store shows a
session of S by the row of S its series is held in; a series of the row of no scope is counted,
and a series of another scope's row is not read, so neither named nor counted. On the filesystem
kind an empty session directory shows no scope, so every such session is counted and none named.
Each member is absent where it would be empty or 0, and an export of the whole store carries
neither. A gateway leaves such a
session where a call is refused after its admission made the session (on the PostgreSQL kind
with several instances, its series, which an instance never removes) or a crash ends a call
between the session's directory and its first receipt. A verdict by scope passes such a session
over by the same rule (§4): it reports nothing of it, counts it in `cut.passedOverUnnamed`, and
names it in no list, as the verifier reads a store's directory, which shows no scope of it. A
session holding a receipt file, whatever its bytes, is attributed as above, by the export and by
the verdict alike. Whether a session holds nothing is judged against the store's removal file, so
a removal file that cannot be read gives no verdict by scope where the store lists a session with
no receipt file (§1.3a), as it gives none anywhere the removal records are read.

Every rotation is kept and the walk found nothing, so the walk of the export's registry from
the pinned key reaches each line it holds under the key it reached it under in the registry.
Against its own registry the export, read with `--scope-export`, therefore verifies by S as the
store does by S, and whole to the same findings, but for the operator journal's observations, the
`scopeExport` member, a record left out as above, a session it passed over, and, with
`--sealed-only`, a session it left out: the store's verdict by S passes over a session the export
passed over too and counts it in `cut.passedOverUnnamed`, while the export holds nothing of it, so
its verdict counts none; and the store's verdict finds a session left out `unregistered-session`,
while the export holds nothing of it.
That registry shows that each seal it holds is the gateway's. It does not show that the store
held no other session of S, nor, with `--sealed-only`, what the sessions `leftOpen` names hold:
that rests on the exporter's attribution, which a reader of the
export alone cannot repeat, since a seal of version 3 names its scope only over a salt carried
in receipts the export does not hold. A reader holding the gateway's registry (§5a.3) checks
that each of the export's registry lines is one of it, in order. Run against that registry, a
verdict by scope of the export names unattributed every session the export does not hold whose
seal is of version 3 or of §3's form. It finds `sealed-session-missing` for each session of S
the export does not hold whose seal is of version 2. A session of S left out is among these. Of
a seal of version 3 or of §3's form, the reader cannot tell it from a session of another scope.

Session-scoping is a choice with a name, made deliberately in the consumer's code or
configuration. Silence means store-wide. The list above leans on an invariant of
this verifier's report: **every finding carries `status`; a receipt or session
finding carries `sessionId`, a record finding carries `recordDigest` and no
`sessionId`, and a rotation finding carries `rotation` and neither.** A verifier extended with a finding that names no session must extend
this list with it, as step 7's is listed here, or the scoped check goes blind to it.

**5a.2 The verdict is the JSON, never the exit code.** Per §4.1 a verifier that
reached a verdict exits `0` whether the verdict is good or bad; non-zero is reserved
for reaching no verdict at all. A consumer gating on exit status alone accepts a
store that failed verification. Read `ok` and `findings`.

**5a.3 `GET /verify` is not evidence.** That endpoint is the audited party grading
itself. A consumer runs the verifier itself, over a store it holds, with the
registry fetched from the key holder, under a public key pinned **out of band**
(§5) — never the key the same store or gateway handed it.

**5a.4 The artifact selector is bound to an accepted receipt, then the bytes are
re-digested.** `gateway verify` re-digests every artifact while verifying and
returns none of them — and returns no receipt either, so a `resultDigest` a
consumer picked up elsewhere selects nothing trustworthy by itself: a receipt file
read *after* verification can have been replaced, and an orphan file under
`artifacts/` is invisible to verification entirely. Before any use of bytes, a
consumer therefore establishes **both** halves:

1. **Binding**: the `resultDigest` comes from a receipt the consumer itself
   checked — either read from the exact store snapshot its verifier run audited
   *and* signature-checked under the pinned key (the coverage rule of §1.2 or
   §1.2a, according to the receipt's `receiptVersion`), or the
   complete acquire response receipt (§6) signature-checked the same way — and
   that receipt's `(sessionId, callIndex)` appears among the verifier's `ok`
   findings, so the checked receipt is a member of the verified store rather
   than a look-alike.
2. **Re-digest**: the bytes actually loaded re-digest to that receipt's
   `resultDigest`, whose hex is validated as exactly 64 lowercase hex characters
   before it is ever used in a path.

Bytes nobody re-checked are bytes nobody attested, and a digest no accepted
receipt covers selects nothing.

A receipt whose `ok` carries `artifact-not-retained` or `artifact-removed` (§1.3a) is
bound the same way, and the store has no bytes for it to re-digest: the consumer
re-digests the bytes it holds itself — the result the acquire response returned beside
the receipt, or a copy kept since — or hands them to the verifier with `--artifacts`, whose
`ok` with no observation on that receipt says they re-digested to its `resultDigest`. A
consumer that holds no bytes for such a receipt has the receipt and nothing to use.

The consumer's ceremony, in order: **obtain the snapshot → verify under a pinned
key → bind the receipt → re-digest → use.** Acquiring and sealing are the
*producer's* steps and precede it; an offline consumer of an already-sealed store
starts at the snapshot. `go/ceremony_test.go` walks both executably against this
implementation, refusal legs included.

What follows the ceremony is out of scope here: turning verified bytes into a claim
by a checkable rule is a derivation rule's job — specified in the
`judgment-pack-evaluator-experiments` repository (`derivation-rule/`) — and
byte-lineage never becomes truth on the way through (§5).

## 6. HTTP surface (reference)

Loopback by default, JSON, standard library only. `gateway serve` from the command line,
which authenticates no caller, listens on another address only where `--listen` names it,
and on one that is not loopback only with `--accept-unauthenticated-callers` beside it
(README.md, SECURITY.md); `serve --config` listens on its configuration's `listen`, a
loopback address, or, from engine configuration version 19, an address that is not loopback
where the configuration also has an `identity` and `acceptOtherHostsOverPlainHTTP: true` and
has neither `witness` nor `mcp` (`docs/design/engine-config.md`). Every endpoint of such a
listener but `/registry`, `/publickey` and, from engine configuration version 65, `/ready` holds its caller to a token, which crosses plain
HTTP: the gateway terminates no TLS on either form.

| Method | Path        | Body / result |
|--------|-------------|---------------|
| POST   | `/acquire`  | `{session, source, arguments, trail, scope}`, `trail` and `scope` optional → runs the configured source, attests, chains, retains; returns `{result, receipt}` — `{result, receipt, salts}` for a version 3 receipt, below — where `receipt` is the complete receipt object of §1.2 — every member, `keyId` and `signature` included, the same object written under `receipts/<session>/<index>.json`. The response body is ordinary JSON, not the receipt's canonical form: a caller checking the signature canonicalizes the receipt per §1.1 first — a caller holding the binary has `gateway canon` for exactly that — and then applies the coverage rule of §1.2 or §1.2a according to the receipt's `receiptVersion`. No receipt is accepted from the caller. `session` must be a flat token (§3a) or the call is refused `400` before the source runs, and a sealed session is refused `400` before the source runs too — sealed by this gateway process, or, for a session this process does not hold in memory, sealed in the registry (§3) as §4 loads it: a seal whose `keyId` is the gateway's own and whose signature verifies under its public key, an empty registry and any discarded line establishing no seal — so a seal stays final across a restart; a seal made after an interruption (§3c) is such a seal. For such a session, a registry that cannot be read (§4.1) is a refusal too, never taken for the absence of a seal — and so is a registry that is not there, since the gateway made it when it started (§3); a session this process holds is judged by its own record of the seals it wrote, and a seal whose writing failed after the record may have reached the registry leaves that session sealed. A session this process does not hold and the registry does not seal is then looked up in the store, and is refused `400` before the source runs where the store holds a receipt in it — any entry of its directory whose name ends in `.json`, whatever it holds — where the store holds it as anything but a directory, a link included, and where the store cannot show it, which is never taken for empty: a gateway keeps a session's chain in memory, so one another process left open is not continued from the store, whose last receipts may have been taken away (§2), and stays `unregistered-session` (§4 step 3). A session directory that holds no receipt is taken up. Where gateway instances serve one store beside one another (the reference gateway's PostgreSQL storage kind, by its configuration), a session is held by the instance that admitted its first call, which keeps its chain: a session another instance holds while that instance still serves is refused `409` before the source runs, with a fixed sentence that names no instance and the holding instance in its `Gateway-Instance` header ("Session headers", below), and the caller sends the session's calls to the instance that holds it; once that instance has stopped, the session is judged as one another process left open, and one that holds no receipt is taken up. From the engine configuration version that admits `storage.handOver`, an instance with that member `true` answers a call into a session whose holder still serves and has marked its row of the start lease as stopping, within the mark's bound, `503` with `code` `session_handing_over` and `Retry-After` the lease's renewal interval in whole seconds, at least 1, before the source runs and before anything is written, and the caller sends the call again in the same session; an instance with the member `false` answers it `409` as above. Once the holder has stopped, such an instance takes up a session the holder handed over (§3h) where the record is the session's latest line in the registry, no take-up line names it, the registry is the one the instance walked, its own row of the start lease has not gone back, and the store holds exactly the record's `count` receipts, the one at `count − 1` carrying its `headSignature`, each with ladder status `ok`, in sequence and chained, of the call's scope: it appends its take-up line under the registry's lock before anything else is written, and continues the session from the record's count and head. From engine configuration version 69, such an instance also takes up a session of a scope identifier whose holder has stopped and that no loadable line of §3h and no seal names, where the same conditions of the registry and the instance's row hold, the session is of the call's scope, and the store's every receipt in it, read in one snapshot, has ladder status `ok`, in sequence from index 0 and chained, of one salt: it appends its take-up line of a session left open (§3h) under the registry's lock before anything else is written, reads the count and head again, and continues the session from them; and every receipt it writes in a session it holds is refused at the store, and the session stopped at that instance, where another instance has since taken the session's next turn. A session of no scope identifier, and one whose latest line is a take-up line of either kind, are not taken up so. Otherwise the session is refused `400` as one another process left open, nothing written. No `/act` takes a session up. |
| POST   | `/seal`     | `{session, scope}`, `scope` optional and read only where some source is fixed to a scope identifier, as `/acquire` reads it ("Caller scope identifiers", below) → seals the session's final count; returns the seal record. A session this process does not hold is refused `400`: one sealed in the registry as sealed, the registry read as for `/acquire` (one that cannot be read refuses), one the store holds receipts in, or holds as anything but a directory, or cannot show, as `/acquire` refuses it — its count is not sealed from the store, for the reason `/acquire` does not continue it; `gateway seal-open`, with the gateway stopped — or, where gateway instances serve one store beside one another, once the instance that held it no longer serves — seals it as a seal made after an interruption (§3c) — and any other as no such session. Where gateway instances serve one store beside one another, a session another instance holds while that instance still serves is refused `409` with the fixed sentence `/acquire` gives, and is not sealed. From the version and with the member `/acquire` names, such a session whose holder has marked its row as stopping is refused `503` `session_handing_over` as `/acquire` refuses it, and a session its stopped holder handed over (§3h) is taken up by `/acquire`'s steps and sealed at once from the record's count. |
| POST   | `/head`     | From engine configuration version 69 (ADR-0090): `{session, scope}`, read as `/seal` reads them → `{count, headSignature, state}` and nothing else: `count` the receipts the store holds for the session, `headSignature` the `signature` member of the receipt at `count − 1` (`null` where there is none), the value its next receipt names as `prevSignature` and its seal as `headSignature`, and `state` `"open"`, `"sealed"` or `"held-elsewhere"` (another live instance holds it, where gateway instances serve one store beside one another). A caller whose answer to an `/acquire` was lost reads it to learn whether the call was made. It is admitted as `/seal` is, in `/seal`'s order; a namespace the caller does not reach, one no source `/acquire` reads from serves, and a label not there are each answered `400` `no such session: <label>`, the same bytes, the first two with nothing read. It writes nothing, claims no session and takes none up, at any instance; the store is read after the registry, in one read-only snapshot on the PostgreSQL kind, by primary key, never the whole chain. A database that fails the read is `503` `store_unavailable`; any other failed read is refused, never answered a count. Below the version, and from flags, the path is answered as any path not served. |

**Request limits (engine configuration version 44, ADR-0057).** Where the configuration carries
`limits` (`docs/design/engine-config.md`), any route but `/publickey`, `/publickey/history`, `/ready` and, where a key ring serves it,
`/publickey/admission/{keyId}` may answer **`429`** with `Retry-After: 1` and
`{"error":"limit: the gateway has as many requests in flight that are not yet tied to a scope as it is allowed; send it again after Retry-After","code":"limit_reached","limit":"gateway-in-flight"}`
while the gateway-wide cap is full, before its token is read. From version 68, where `limits` sets
`total`, any such route may likewise answer **`429`** with `Retry-After: 1` and
`{"error":"limit: the gateway has as many requests in flight in all as it is allowed; send it again after Retry-After","code":"limit_reached","limit":"total-in-flight"}`
while the instance holds that many requests from their arrival to their answer, of every scope and
of none, before its token is read. `/acquire`, `/act` (a dry-run among
them), `/seal`, from version 69 `/head` (charged as `/seal` is), and `/verify` may answer **`429`** with `Retry-After` in whole seconds and
`{"error", "code": "limit_reached", "limit"}`, `limit` one of `scope-rate`, `scope-in-flight`,
`caller-rate`, `caller-in-flight` and `callers`, each with its fixed sentence (ADR-0057, decision 3),
which names no scope; `/act` adds `"refusedAt": "limit"`, at step 3a (after `storage`, before the body,
for a caller of one scope) or step 8a (after the scope step, before the session is looked up; for a
reservation sender, before its standing is read, §11.8). A
`/verify` is charged to every scope its caller reaches, all or nothing. `caller-rate` and
`caller-in-flight` are of one share for each identity in a scope, whichever step charges it: a
request made with a token is counted by that token's issuer and subject, whether it is sent as itself
or as a reservation sender (§11.8), and a delegated request by its actor, apart from its subject. Nothing is minted, journaled,
stored or forwarded for such an answer. From version 56 a throttled source's `429` carries `source_throttled`.
`/posture` adds the `request-limits` line, the `limits` member and `unauthenticatedRefusals`, the
first two judged over the caller's own scopes.

**Session labels (engine configuration version 39, ADR-0051).** From that version `/acquire`,
`/seal` and `/act` read `session` as a label (§3a): `/acquire` in the namespace of the source's
scope, `/act` in none's, and `/seal` in the namespace of the `scope` it names, or none's where it
names none. Every refusal and answer above then holds of the session the label names, and the
receipt or seal answered carries its minted `sessionId`. A label `/seal` finds no session for in
that namespace, or a namespace the caller does not reach, is answered `400` `no such session:
<label>`, with nothing else read: neither the registry nor anything of another scope, so no seal
of another scope's session is said to be one. From version 69 `/head` reads `session` and `scope`
as `/seal` does, and answers such a label so. `cites[].sessionId` in `/act` stays a session id.
Below that version `session` is the session id, as described above. From engine configuration
version 58 a nonce label (§3a) is its session's id on all three routes. Its first use in a
namespace, where the value is already a session id of the store in any scope, is refused `400`
`{"code": "session_refused", "error": "session <label>: a label of this form is its session's id, and this value is already a session id of the store, so it cannot name a new session; nothing was run: send the call again with a new random value"}`.
That sentence is the same whatever holds the value, and also when the value is taken between the
read and the admission. Nothing is run. This is the one answer of
these routes that depends on what is outside the caller's namespace. It answers one bit, about a
value the caller already holds.

A gateway minting version 3 receipts answers `/acquire` with `{result, receipt,
salts}`: `salts` is an object with one member per commitment the receipt
carries, named by the commitment's label without its colon — `args` always, and
`statement` exactly when `acquisition.statement` is not `null` — each a 32-byte
salt in lowercase hex (§1.2a), returned here and nowhere else. Every `/acquire`
receipt is of kind
`"acquisition"`. A request may name `trail`, a trail identity of 32 lowercase
hexadecimal characters, and nothing else in that member — null, another type or
another form is refused `400` — for a receipt that names the witness the gateway's
operator names for that trail (§1.2a, `witness`); a trail the configuration names
no witness for is refused `400` before the source runs. A request names a trail and
never a witness, an origin or a key: those are the configuration's. The trail is the
request's: a caller can name another trail than the record that will cite the
receipt, and the witness named is still the configuration's for the trail named,
which a reader holds to the record's own trail ("Reading the witness a receipt
names", below). A request to a source the operator's configuration fixes to a scope
identifier (§1.2a, `scope`) names that identifier in `scope`, a string, which the
gateway compares with the configuration's byte for byte. A request that names none, or
another, is refused `400` before the source runs, before the session is admitted and
before a delegation counts the call, and so is a request that names one for a source
the configuration fixes to none; each is refused with the same sentence, which names
no scope identifier, neither the source's nor the request's. A `scope` that is not a
string is refused `400` too. A gateway whose configuration fixes no source to a scope
identifier reads `scope` as any member `/acquire` does not read, and refuses it, as it
did before the member existed. The caller's token must reach the identifier too ("Caller
scope identifiers", below). A session is of one scope, on every storage kind: the scope
of its first acquisition the process admits, the source's identifier or none
(`docs/adr/0036-a-session-is-of-one-scope-identifier-and-its-seal-names-it.md`). An
acquisition into a session of another scope identifier, of a scoped source into a session
of none, or of a source of none into a scoped session, is refused `400` at admission, before
the source runs, with one sentence that names neither scope: `session <id> holds the
receipts of a scope other than this source's (another scope identifier, or none): a
session's receipts are of one scope, so acquire into a new session`. Such a session's seal
names its scope (§3, "A seal of version 3"). `POST /act` takes no scope: a platform fixed to a scope
identifier allows no write, and an action into a session of a scope identifier is refused
at its session step, since an action receipt carries none. `POST /act` mints one of kind `"action"` (the engine of
`docs/adr/0001-one-engine-four-processes.md`, described in
`docs/design/executor.md`): from an authenticated request naming a platform's
write tool, the decision record the write relies on and the receipts that
record relied on — from a requester the platform's `writeRequesters` names for
that tool, where the configuration gives the member ("Who may ask for a write",
below) — after the engine has found the cited receipts in its own
store under a key its own reading of its registry reached (§3b) — its own, or
one it rotated from — and the record under its decision-record directory —
the standard §4 applies — and, for a tool its operator holds to a decision
policy, after it has held the record and the request to that policy (§1.2a
`policy`). For a write through a binding that names a remote server's URL, the
receipt's `action.tool` names that URL, as the platform's parameters resolved
it, as its `endpoint`, and carries `transport` `"http"`; for a write through a
server the adapter runs, it names the platform's endpoint, or `null`, and no
`transport` (§1.2a, `tool.transport`). When its operator names a witness for a trail (§1.2a, `witness`), the
gateway reads the found record's `trail` too, from the bytes whose digest matched,
whatever the tool, and names that trail's witness on the receipt. The format was specified before the surface so that a verifier
written then verifies what is minted now. `gateway verify` takes
`--decision-records <dir>` for §4 steps 5 to 8.
| POST   | `/delegation/credential` | from an issuing host: binds a credential to a delegation chain's leaf (§11.3). Answered only where the configuration has `delegation`. |
| POST   | `/delegation/revoke` | from an issuing host: ends live delegation credentials (§11.6). Answered only where the configuration has `delegation`. |
| GET    | `/verify`   | → `{ok, findings}` from `verify_with_registry`, and `observations` when §4 has any (§4, "Observations") and `rotations` when the walk of §3b followed any, against the registry the gateway made when it started (§3): a registry that is not there is no verdict here, never the absent registry of §4.1 that loads no seals. The key it verifies from is the one its own reading of §3b starts at, taken from its registry — a reason more that this answer is not evidence (§5a.3). |
| GET    | `/registry` | → the raw registry bytes, for a verifier to fetch the anchor from the key holder. A registry that cannot be read (§4.1), or that is not there — the gateway made it when it started (§3) — is answered `500`, never as the empty body a verifier reads as no seals; the answer's body is `{"error":"the registry could not be read; the gateway says why on its stderr"}` whatever the reason, naming neither the registry's path nor the platform's error, since a caller needs no token, and the reason is written on the gateway's stderr. |
| GET    | `/publickey`| → `{algorithm, keyId, publicKey, authority}`: for an Ed25519 key `algorithm` is `"ed25519"` and `publicKey` its 64 lowercase hexadecimal characters, as before; for a P-256 key (§1.5, engine configuration version 40) `algorithm` is `"ES256"`, `publicKey` its compressed point in 66, and `keyId` its key id. The value is the record's `alg` identifier for P-256 and the legacy string `"ed25519"` for Ed25519, which is not an `alg` value and is not changed. Convenience only — a verifier that obtains the key here and then audits this same gateway has checked consistency, not authenticity (§5). |
| GET    | `/publickey/history` | → canon of `{keyHistoryVersion, keys}`, every key the registry proves the gateway signed under, each later key with the two statements of the rotation to it, carried across a store rotation (§3e). A history that cannot be read or does not hold is answered `500` with `{"error":"the key history could not be read; the gateway says why on its stderr"}`, never in part. |
| GET    | `/publickey/admission/{keyId}` | → the key admission (§3g) whose `admittedKeyId` is `keyId`, its line without its `0x0A`, from engine configuration version 53 with `receiptKeyWindow`; `404` `{"error":"no admission names the key id"}` where the store holds none, and for a `keyId` not of 32 lowercase hexadecimal characters. |
| GET    | `/ready`    | → the instance's readiness for a router's new sessions, from engine configuration version 65 (ADR-0084; `docs/design/engine-config.md`): `200` `{"ready":true}` while it serves with admission open; `503` with `Retry-After` and `{"code":"instance_stopping","error":…}` from its stop signal on, whether it drains or not; `503` `{"code":"admission_closed","error":…}` with no `Retry-After` while admission is closed for maintenance; `503` `{"code":"not_serving","error":…}` from an instance that waits for the start lease, as every route answers then. It takes no token, reads no body and names no session, scope, caller or key, and is no part of the request limits. |

A `source` is an operator-configured subprocess that reads the canonical arguments on
stdin and emits a JSON result on stdout. The gateway attaches no transport of its own
— it attests whatever bytes a configured source returns, which is exactly the inline
core's boundary: **proof of the bytes, not proof of their truth.**

**Session headers (ADR-0066).** Every `/acquire` or `/act` answered `200` names the session id its
receipt carries (`receipt.sessionId`; from labelsVersion the minted id, never the label) in the
response header `Gateway-Session`, and, where gateway instances serve one store beside one
another, the answering instance, which holds the session, in `Gateway-Instance` (its form below);
a `/seal` answer and a refusal name neither. A request to
`/acquire`, `/act` or `/seal` may name a session id in the request header `Gateway-Session`. Sent
more than once, or not a flat token of §3a, it is refused `400`
`{"error": "the Gateway-Session header must be sent once, naming one session id of the form ^[A-Za-z0-9._-]{1,128}$"}`
after the token and a caller of one scope's charge and before the body is read (`/act`: with
`"refusedAt": "session"`, after its step 3a). The body's `session` stays required: a header names
no session the body does not. Where both name one, the header must name the session the body names
-- the body's `session`, byte for byte, or from labelsVersion the session id the label names in
its namespace -- or the request is refused `400`
`{"error": "the Gateway-Session header names another session than the request's session member: a request names one session, so send the header with the session id the session member names, or send no header"}`
(`/act`: at the session step), a sentence that names neither, before the registry, the store, the
admission or the source: on `/acquire` once the caller's reach holds the source's scope and the
label is looked up there; on `/seal` before anything is read, or from labelsVersion once the label
is found in a namespace the caller reaches. A label's first call names no id, and is refused with
a header. The exception, from engine configuration version 58, is a nonce label (§3a): its first
call's id is the label, so a header naming that value is held to it. Where gateway instances serve one store beside one another, the `409` of a session
another instance holds carries `Gateway-Instance`: that instance's identifier in the database's
start lease, `instance-` and 32 lowercase hexadecimal digits, drawn at random at its start, which
names no host and grants nothing; its sentence still names no instance. It is answered only to a
caller whose reach holds the session's scope, since a session of a scope the caller does not reach
is answered as before (`400` of another scope on `/acquire`, `no such session` on `/seal`) and
before the holder is read. No receipt, seal, registry line or verifier reads either header.

### Caller scope identifiers

A caller is held to the scope identifiers its verified identity allows
(`docs/adr/0037-a-caller-is-held-to-the-scope-identifiers-its-token-and-the-configuration-allow.md`).
"Scope identifier" here is §1.2a's `scope`, never a delegation's scope (§11) or an action
key's.

**The claim.** A caller's signed token may carry `scope_ids`: a JSON array of 1 to 256
strings, each once, each a scope identifier in §1.2a's form or the marker `"unscoped"`, which
names the sources of no scope identifier and is never a scope identifier a caller is granted.
The Runner reads the same claim in the same form, so one issuer serves both. It is read only
after the token's signature, issuer, audience, subject and validity hold. A claim present and
not of the form is refused `401` with `the token's scope_ids is not 1 to 256 scope
identifiers, each once`.

**The configuration.** `identity.callerScopes` (engine configuration version 27): the string
`"unchecked"`, or an object whose names are subjects of the identity's issuer and whose values
are `"unscoped"`, `"installation"`, or an array of 1 to 256 strings, each once, each a scope
identifier or `"unscoped"`. A subject with no entry is `"unscoped"`; without the member every
subject is. `"installation"` grants every scope identifier and the marker: an installation's
own caller, a Runner for one, that may use any configured scope identifier.

**What a token reaches**, where caller scope identifiers are checked:

| Claim | Entry | The request reaches |
|---|---|---|
| absent | `"installation"` | every source |
| absent | `"unscoped"`, none, or an array holding `"unscoped"` | the sources of no scope identifier |
| absent | an array without `"unscoped"` | refused `401` |
| present, every member granted | any | the claim's scope identifiers, and the sources of no scope identifier only where the claim holds `"unscoped"` |
| present, a member not granted | any | refused `401` |

The two `401`s are one sentence: `the token's scope_ids names a scope identifier the
configuration does not grant its subject`; neither names a scope identifier or the subject.
They, and the claim's form refusal, are answered before the route reads the request on every
route that takes a token, but the witness's `/witness/*` routes: those verify the token under
the same identity, do not read the claim, and carry no scope data. `/registry`,
`/publickey`, `/publickey/history`, `/publickey/admission/{keyId}` and `/ready` take no token.
A claim wider than the entry is refused, never narrowed. A request under a delegation (§11)
carries no claim and its subject is the issuing host's statement: it reaches the sources of no
scope identifier where its subject's claimless token would, and never a scope identifier, unless
its chain is bound to one (§11.1, *A chain bound to one scope identifier*): then it reaches that
scope identifier's sources alone, where its subject's entry grants it. A reservation sender other
than the run's actor admitted for a scope identifier (§11.8, *A scoped delegated action*) reaches
that identifier's sources alone in the same way. With
`"unchecked"` the claim is not read and every caller reaches every source; without `identity`
every request reaches every source. Where `identity` is configured, or some source is fixed to a
scope identifier, the start says which of the three holds, and `/posture` reports
`caller-scope-identifiers`, `enforced` where checked and `not-enforced` otherwise: with
`identity` and no scoped source a token whose claim names a scope identifier its subject is
not granted is still refused `401`, and the start and `/posture` say so.

**Each route's rule.**

- `/acquire`: the source's scope identifier must be the one the request names and one the
  caller reaches; otherwise the request is refused `400` with the sentence of a wrong scope,
  `scope: the request's scope does not match the source's`, before the trail, the publisher
  policy, the grant, the admission, a delegation's count or the source. The store, the
  admission and the receipt take the source's scope identifier once both hold; on the
  PostgreSQL kind the transaction's view is that one, never one the body alone names. A caller
  that does not reach every source gets the same answer for a source the configuration does
  not name (or a write source), rather than `unknown source`, so it does not learn which names
  the sources of other scopes have.
- `/act`: a write source and an action receipt are of no scope identifier. A caller that does
  not reach the sources of none is refused `403`, `{"error": "scope identifier: a write source
  is of no scope identifier, and this caller's token does not reach the sources of none",
  "refusedAt": "scope-identifier"}`, before the body is read, whatever session it names; a
  request naming a `reservation` is held so again as the delegation's subject.
- `/seal`: a session whose scope the caller does not reach is answered `400` `no such session:
  <id>`, the answer for a session the gateway does not hold, whatever its state: held by this
  process, left open by another (§3c), held by another instance serving the database (`409`
  otherwise), or unreadable. A caller that does not reach every source gets that answer too
  where the store cannot say the session's scope. A request may name `scope`, a string, where
  some source is fixed to a scope identifier (elsewhere the member is refused as one `/seal`
  does not read, and a `scope` that is not a string is refused `400`); it then reaches only a
  session of that scope identifier, and only where the caller reaches it: a session of another
  scope identifier, or of none, is answered `no such session: <id>` in the same way, whoever
  asks (`docs/adr/0041-what-one-scope-learns-of-another-through-a-shared-gateway.md`). A
  session this process does not hold that is sealed in the registry is said to be so to every
  caller, whatever scope the request names, as `/registry` serves its seal to anyone.
  An `/acquire` into a session whose receipts are of a scope other than the source's is
  refused `400` with that refusal's sentence, whatever else the session holds.
- `/head` (from engine configuration version 69, ADR-0090): a namespace the caller does not
  reach, or that no source `/acquire` reads from serves, is answered `400` `no such session:
  <label>` with nothing read, the bytes of the answer for a label the namespace does not hold;
  unlike `/seal`, a session sealed in the registry is said to be so only to a caller that
  reaches its namespace. On the PostgreSQL kind, an instance that has found its database gone back
  answers a caller that reaches the namespace `503` `instance_stopping`, as it answers `/seal`,
  for any label and with no count: a head read from such a store is not one to act on.
- `/verify`: served to a caller that reaches every source, and, where no source is fixed to a
  scope identifier and the store holds no session of one (no receipt holding `scope`, no seal
  of version 2 or 3), to one that reaches the sources of none; otherwise `403`, before the store is
  read where the configuration decides it, and with the same answer once the verdict finds a
  session of a scope identifier, one of a scope since removed from the configuration among
  them. The verdict covers every scope's sessions and is not cut by scope.
- `/registry`, `/publickey` and `/publickey/history` need no token and are served whole: no registry line carries a
  scope identifier or a caller, and a registry cut by scope would not walk. A seal of version 3
  names its session's scope by a digest over the session's scope salt, which no registry line
  holds (§3, "A seal of version 3"), so a reader of `/registry` who guesses a scope identifier
  has nothing to test the guess against. A seal of version 2, which a release before version 3
  wrote, names it by an unkeyed digest over the identifier and the session's id (§3), so
  anyone who reads `/registry` and guesses a scope identifier (an organisation's name, say) can
  test the guess against each session sealed so and learn which sessions are of that scope,
  their `finalCount` and their `sealedAt`, though never a receipt. Where that must stay hidden
  for a registry holding such seals, scope identifiers are chosen with at least 128 bits of
  entropy (for instance 22 or more characters drawn at random from a 64-character alphabet),
  and a name a person reads is kept outside the identifier. Every seal's `sessionId`,
  `finalCount` and `sealedAt` remain open, of either version.
- `/posture`: served to a caller that does not reach every source, the report is of the sources
  it reaches alone: `programs` and `readOnlySources` list only them, and every protection line is
  judged over them, its state, its counts and the sources or platforms it names, so the report
  is the same, byte for byte, whether or not the sources of a scope identifier the caller does
  not reach exist, and whatever they hold
  (`docs/adr/0041-what-one-scope-learns-of-another-through-a-shared-gateway.md`). Where the
  caller reaches no source, the line of who runs the sources says the caller's token reaches
  none, and where it reaches none fixed to a scope identifier, `caller-scope-identifiers` says
  so of the sources it reaches. The lines that are not of the sources (the seed, custody, the
  listener, the descendants' probe, the delegation's narrowing and sender constraint) are the
  same for every caller. The installation's caller, `"unchecked"` and a gateway without
  `identity` are given the report of every source, and they alone its `timings` member, the
  serving instance's durations and gauges over every scope's acquisitions together
  (`docs/design/engine-config.md`, "Durations and gauges: `timings`").

The receipt's `caller` is the caller as before; the claim is not recorded, the receipt's
`scope` being the identifier the request was held to. A scoped caller's subject and issuer are
in its scope's receipts alone: no seal, registry line, `/verify` finding or `/posture` line
carries either.

### The MCP server on scoped platforms

The MCP front (`docs/design/mcp-server.md`) serves platforms fixed to a scope identifier only
in one of two forms of engine configuration version 28
(`docs/adr/0038-the-mcp-server-on-platforms-fixed-to-a-scope-identifier.md`). An `mcp` of
neither form serves no such platform, and a configuration that fixes one beside it is refused.

- **Fixed** (`mcp.scope`): the front serves the live tools of the platforms fixed to that
  scope identifier and no other, and every `/acquire` it sends names it.
- **Of each caller** (`mcp.scopeFrom: "caller"`): the front serves every platform, and each
  `/acquire` it sends names the scope identifier of its tool's platform, or no `scope` for a
  platform of none. This form requires `identity` with `callerScopes` checked, and is served
  over HTTP only, where each request carries its caller's token. Over stdio it is refused at
  start.

In both forms, `tools/list` lists and `tools/call` admits only the platform tools whose
platform's scope identifier the caller's token reaches, by the rule above. The seal tool is
listed to every caller; a front fixed to a scope identifier names it in every `/seal` it sends,
so it seals that identifier's sessions alone. A call of any other tool is refused exactly as a call of a tool the
front does not hold, and nothing is sent. A token this section refuses `401` is refused `401`
at the front's HTTP transport, and over stdio the server does not start. A scope identifier
is never read from the client: no tool's input schema has a member for one, and a call's
arguments and `_meta` do not change the `scope` sent. Every `/acquire` the front sends carries
the caller's token and is held by this section as a direct request is. The receipt's `scope` is
the identifier sent. The front serves no write tool. In both forms it serves only live tools
whose owner declares effect `read-external`: under `mcp.scope` those of the platforms fixed to
it, and under `mcp.scopeFrom` those of every platform, platforms of none included. A
configuration under which it would serve a tool declared `propose` or `act`, or a tool with no
declaration, is refused at start, by the front and by the gateway, in a refusal that names the
platform and the tool and no scope identifier
(`docs/adr/0044-a-scoped-mcp-front-serves-only-live-tools-declared-read-external.md`).

### When an acquisition does not happen

An `/acquire` that is refused, or whose source fails, mints nothing, retains nothing and
holds no session open: no receipt, no artifact, no registry line, and a session the request
would have begun is not begun, so the same session can be named again. A refusal of a call
under a delegation answers as §11.5 states. Every other such answer is
`Content-Type: application/json` with a body of exactly one member, `error`, a string (an
expired reference, below, carries `code` beside it), and is one of these six, with no other
status:

- **`404`** with `{"error":"not found"}` for a method other than `POST`, before anything else
  of the request is read.
- **`401`** with `WWW-Authenticate: Bearer`, from a gateway with an identity configured, for a
  request whose `Authorization` carries no bearer token it admits (§1.2, `caller`): the text names one
  reason, never the token. A gateway with no identity configured answers no `401` here.
- **`400`** for a request refused before the source runs (above), a body past the request
  bound among them; for a source that failed; and for any other failure of the acquisition. A
  failed source's text is `source failed: ` followed by what the source wrote on stderr, of
  which the gateway keeps the first 4096 bytes: the whitespace around it dropped, each byte
  outside printable ASCII (`0x20` to `0x7E`) replaced by `?`, and, when what remains is longer
  than 200 bytes, its first 200 bytes followed by `…(N bytes)`, *N* the decimal length in bytes
  of what remains. Or it is another of the gateway's sentences, for a source that did not
  finish within its timeout, ran past its output bound, could not be started or answered with
  no result the gateway takes. This includes a source whose endpoint answered with any status
  this section does not name below — a `500`, a `502`, a `504` — and one whose endpoint could
  not be reached.
- **`429`** or **`503`**, the class the source reported, for a source of shape `http` whose
  adapter reported a throttled answer ("Adapter sources", below): its endpoint, or its token
  step's token endpoint (`docs/design/engine-config.md`), answered `429` or `503`. The body is
  exactly, for `429`,

  `{"error":"source failed: the source's endpoint answered 429 Too Many Requests; nothing was retained or minted"}`

  and for `503` the same sentence with `503 Service Unavailable` in place of
  `429 Too Many Requests`, whatever the endpoint's answer held: nothing of its body or its other headers, and nothing
  of the adapter's stderr, reaches the caller. When the adapter reported a wait, the answer
  carries `Retry-After` as delta-seconds, the decimal digits of a whole number from 0 to 3600
  that the gateway writes from the number reported, never the endpoint's bytes; when it
  reported none, the answer carries no `Retry-After`. The text begins as a failed source's
  does, so a reader that reads only the text reads it as one.
- **`410`**, for a source of shape `http` whose adapter reported an expired reference
  ("Adapter sources", below): its endpoint answered `410`, the cursor, change token or other
  reference the request sent being no longer held there. The body is exactly

  `{"code":"source_reference_expired","error":"source failed: the source's endpoint answered 410 Gone: the reference the request sent has expired; nothing was retained or minted"}`

  whatever the endpoint's answer held: nothing of its body or its headers, and nothing of the
  adapter's stderr, reaches the caller, and the answer carries no `Retry-After`. `code` is what
  a caller acts on: the reference it kept is of no further use, and it reads again from its
  first value. The gateway classes every `410` of the endpoint so, whether or not the request
  sent a reference: a `410` answered to a read from the first value (a retired endpoint, say)
  means the source cannot be read, and a caller stops rather than reading again, since each try
  is counted as any failed call. The status is the endpoint's class, as a throttled answer's is. A token step's
  token endpoint that answers `410` is a refused token request, answered `400` as before, since
  a token request sends no reference. The text begins as a failed source's does.
  A source whose binding declares, under `errorCodes.referenceExpired`, a pair of a status and
  the endpoint's error code (`docs/design/engine-config.md`; ADR-0047) is answered the same
  for an answer of that status whose error code is that code: `410`, the same `code`, nothing
  of the endpoint's answer, the sentence naming the status the endpoint gave, for `400`

  `{"code":"source_reference_expired","error":"source failed: the source's endpoint answered 400 Bad Request with an error code its binding declares an expired reference: the reference the request sent has expired; nothing was retained or minted"}`

  An undeclared pair is a failed source, `400`, as before.
- **`403`** with the code `source_access_refused`, for a source of shape `http` whose adapter
  reported an access refusal ("Adapter sources", below): its endpoint answered `403`, or `401`
  to a request that carried no token a token step obtained. The body is exactly, for `403`,

  `{"code":"source_access_refused","endpointCode":"unlisted","endpointStatus":403,"error":"source failed: the source's endpoint answered 403 Forbidden: it refused this read to the source's credential; nothing was retained or minted"}`

  and for `401` the same with `401` and `401 Unauthorized`, whatever the endpoint's answer
  held: nothing of its body or its headers, and nothing of the adapter's stderr, reaches the
  caller. `endpointStatus` is the endpoint's status. `endpointCode` is the endpoint's error
  code when the source's binding lists it under `errorCodes.accessRefused`, the binding's own
  copy of it, and `unlisted` otherwise, including where the body could not be read for a code.
  An answer past the source's output bound is classed by its status all the same, as a `401`,
  `403`, `410` and `429` are above, and no code is read from it; only a success past the bound
  is a failed source for that reason.
  The answer is `403` for an endpoint's `401` too, since a `401` of the gateway's is the
  caller's own credential refused. It is not receipted and takes no `callIndex`, and the session
  is left open. A source's `401` to a token its token step obtained is the token refused,
  answered `400` with the token step's fixed sentence as before, and a token endpoint's `401` is
  a refused token request. The text begins as a failed source's does.
- **`503`** with `{"error":"admission is closed for maintenance; nothing was admitted"}` while
  the gateway's admission is closed (`docs/design/mcp-server.md`, "Rotation"). It carries no
  `Retry-After`: the closure ends when its operator reopens admission, which the gateway does
  not know in advance.
- **`503`** with `code` `store_unavailable`, `Retry-After: 1` and the refusal's own sentence,
  when the connection to the database failed, or the database answered with an error, before
  the call ran anything: reading or recording a session's label, or reading a session. From
  engine configuration version 71 `/act` on the PostgreSQL kind answers so too where the database
  fails its read of the session's series, its admission of the series, or its read of who holds
  the key's dispatch marker, with the sentence its `400` at `session` or `action-key` had below
  71 (gateway #822); a failed read of the holder is never taken for a holder that ended. A
  stored state the same call would meet again keeps the status and code it had. Nothing was taken for empty or unused, and no source ran, so the call sent again is the
  remedy. A refusal of what the caller sent keeps its status and code.

A gateway whose configuration names a receipt sink (§6a) has one more answer. It is **`503`**
with `code` `receipt_not_forwarded` beside the fixed sentence of §6a, and it is the one refused
acquisition after which a receipt is in the store. Where it forwards seals as well
(`receiptSink.seals`, engine version 37), `/seal` has the same status and code beside the
seal's fixed sentence of §6a, and it is the one refused seal after which a seal is in the
registry.

An acquisition is one receipted read, however many runs of its adapter it takes: a token
step's token request, the request, and the token request and run once more after a sealed
token the adapter could not open (`docs/adr/0027-an-http-source-obtains-its-token-by-a-client-assertion.md`).
A throttled answer at any of them is the answer of the whole acquisition, and nothing of it is
receipted. A throttled token request leaves no token held, so the next acquisition requests
one again; a throttled request to the source leaves the sealed token held, since the source did
not refuse it. The gateway does not retry, wait or queue: the caller decides whether and when to
ask again, and a request it sends again is a new acquisition, receipted as its own if it
succeeds. A call under a delegation is admitted, and counted, immediately before its source
starts (§11.5), and the platform's grant records its use then (§10, rule 3): a throttled call,
as any call whose source fails, has used one of the delegation's counted calls and one use of
the grant, and each time the caller asks again is counted again. An expired reference is
answered in the same way: nothing of it is receipted and it takes no `callIndex`, a sealed
token is left held, a session it would have begun is not begun, and a session already open is
left open and unsealed, so the caller reads again from its first value either in that session,
the next read taking the next `callIndex`, or in a new one; a call under a delegation that
met it has been counted as any failed call. There is no receipt for it to carry the code on:
`code` is in the answer alone. The MCP front (`docs/design/mcp-server.md`) lists no tool of a platform whose `live`
is of shape `http`, so no forward of it reaches such a source; its error result for a refused
forward carries the signer's status, as before, and no `Retry-After`.

### Payloads a gateway does not keep

**`/acquire` on a source that keeps no payload** (§1.3a) answers as on any source: `result`
is the result, and the receipt's `resultDigest` its digest. It writes nothing under
`<root>/artifacts/`, and the receipt carries `artifact: "not-retained"`. The response is
then the one place the gateway hands the bytes out: a caller that needs them later keeps
them. Such a source is an acquisition source of a version 22 engine configuration
(`docs/design/engine-config.md`, `artifact`), of a gateway minting version 3 receipts; a
platform that sets `write: true` refuses the member, since `/act` keeps the result of every
action it runs.

**`gateway remove-artifact`** removes the bytes a receipt's call kept, with the gateway
stopped, held as `gateway seal-open` holds it (§3c): `--receipt <sessionId>/<callIndex>`,
once or more, `--by <label>`, and `--scope <identifier>` for a receipt that carries one,
beside `--config <engine.json>` or the store, seed, registry and authority by flag. For each
receipt named, in the order given, it refuses, naming the receipt and changing nothing for
it, a receipt that: The call's entry in the operator journal (§3f) is written as ADR-0056, section 5, sets out.

- is not in the store, or does not have ladder status `ok` (§1.4) under the keys the walk
  of its registry reached — so bytes changed before their removal are `artifact-mismatch`
  and are not removed;
- is an action, whose result `/act` and its recovery read back;
- carries `artifact: "not-retained"`, whose call kept nothing;
- carries a `scope` that `--scope` does not give byte for byte, or none where `--scope` is
  given — one sentence for each, naming no scope identifier, as `/acquire` refuses;
- shares its `resultDigest` with a receipt in the store that is not named in the same run,
  does not carry `artifact: "not-retained"` and is named by no removal record, since the
  bytes are that receipt's too — the refusal names each such receipt; or whose digest a
  descriptor statement or snapshot in the store has, since descriptor provenance (§9) reads
  them there.

Otherwise it appends the receipt's removal record (§1.3a), signed by the key in force, and
then removes the bytes. Where anything is at `<root>/artifact-removals.jsonl` that is not a
regular file — a link, whatever it leads to, included — it refuses every receipt and writes
nothing: it reads no record through a link and appends none through one, nor beside it. A receipt a record already names is not recorded again: its bytes,
if still there, are removed. A removal stopped between the two leaves the record and the
bytes, which verify `ok` with no observation (§1.3a, step 1), and a second run completes it.
The command prints each record it appends as its line. `--by` is a label of the form of a
scope identifier, required, and not checked against anything.

**Citations of such receipts.** A receipt carrying `artifact: "not-retained"`, or one a
removal record names, has ladder status `ok` under the conditions of §1.3a, so a decision
record may cite it and `/act` resolves the citation as it resolves any other (§4 step 5):
the action reads no cited payload. `gateway seal-open` seals a session holding such receipts
as it seals any whole session. An action's own result is always kept.

### Removing one scope identifier's records

**`gateway remove-scope`** removes, from a store of the filesystem kind, every session of one
scope identifier and the payloads only those sessions name, with the gateway stopped, held as
`gateway seal-open` holds it (§3c): `--scope <identifier>` and `--by <label>`, beside
`--config <engine.json>` or the store, seed, registry and authority by flag
(`docs/adr/0034-removing-one-scope-identifiers-records.md`). A receipt **carries** the scope
identifier when it passes orders 1 to 6 of the ladder (§1.4) under the keys the walk of its
registry reached, so the `scope` it carries is signed, and that `scope` is `--scope`'s byte
for byte; its artifact step may find it `ok`, `artifact-missing` or `artifact-mismatch`. The
command removes each session that holds a receipt and all of whose receipts carry the scope
identifier. It refuses the whole call, naming each session and receipt, and appends and removes
nothing, where: The call's entry in the operator journal (§3f) is written as ADR-0056, section 5, sets out.

- a session holds a receipt that carries the scope identifier beside one that does not — of
  another scope identifier, of none, or not passing orders 1 to 6 — since a store an earlier
  release wrote on this kind may hold such a session (a gateway of this version binds a session
  to one scope, §6, `/acquire`), and removing a part of it would break the chain of the
  receipts left (§4 step 1);
- a receipt left in the store cites a receipt of a session it would remove, in an action's
  `cites` or an acquisition's `reconciliation.action`, or does not parse and its bytes spell
  such a receipt's signature, since the citation would no longer resolve (§4 step 5);
- something that is not a regular file is at the path of a payload it would remove, or at
  `<root>/artifact-removals.jsonl`;
- `<root>/artifacts/`, `<root>/receipts/` or the directory of a session it would remove is a
  symbolic link or something other than a directory, since it removes only within the store's
  root and a path leading out of it would otherwise be refused after the records are written;
- the directory of a session it would remove holds anything other than receipt files (regular
  files named `*.json`), which it would neither count nor record.

A payload it removes is the file at the `resultDigest` of a receipt of a removed session,
unless a receipt left in the store names the same digest (or does not parse and spells it) and
neither carries `artifact: "not-retained"` nor is named by a removal record, or a descriptor
statement or snapshot in the store has that digest (§9): those bytes are kept.

It appends first, and makes durable, a `session-removal` record (§1.3a) for each sealed session
it removes that no record of the same scope identifier names yet, and one `scope-removal`
record of what it removes, each signed by the key in force and read back as a verifier reads
the file; then it removes the payloads, and then each session's receipt files and its directory,
then empty. A run cut off after the records leaves sessions a record names still in the store,
which are verified as they are (§1.3a), and payloads that a receipt still there names, and a
second run completes the removal, appending a `scope-removal` record of what it removes and no `session-removal` record
again. A sealed session's directory left holding no receipt, which a verifier finds
`tail-rollback`, is removed by a second run where a record of the scope identifier names the
session. An open session's directory left so is not, since no record names an open session: a
verifier finds it `unregistered-session`, as it found the open session before the call, and
removing it by hand, as it holds no receipt, completes the removal. A call that finds no
session of the scope identifier appends nothing and changes nothing. Refusals and notes name
sessions and receipts and never the scope identifier; the command prints each record it
appends as its line. `--by` is a label of the form of a scope identifier, required, and not
checked against anything.

**`gateway store remove-scope`** removes one scope identifier's rows from a store of the
PostgreSQL storage kind: its sessions, receipts, payloads and documents, and its row of the
scope identifiers recorded. It runs as the migration login acting as the owner role, in one
transaction that holds the migration's advisory lock and the start lease, and is refused while
an instance holds the lease. On that kind a session's receipts are of one scope and no receipt
cites another, so neither refusal above arises. The transaction keeps the same records, each
signed by the key the registry's walk ends at and read back as above: a `session-removal`
record for each sealed session of the scope and one `scope-removal` record of what it removes.
They are kept as rows of no scope, one for each line of `<root>/artifact-removals.jsonl`, and an
export writes them as that file. The rows, the records and the identifier's row commit
together or not at all, and a second run finds nothing and appends nothing
(`docs/postgresql-store.md`, "Removing one scope identifier's rows").

What remains in and beside the store after a removal is stated in `README.md`, "What a removal
of a scope identifier leaves".

**`gateway removal-key`** and **`gateway store removal-key`** (ADR-0092; engine configuration
version 70) state a removal key in the registry (§3i), the first on the filesystem kind with the
gateway stopped, the second on the PostgreSQL kind beside the serving instances: one `removal-key`
line, signed by the key in force, naming the key `--public-key` gives and copying the
configuration's `retention.acknowledgedBy` and `retention.window`, and the operator journal's
`removal-key` entry naming it (§3f). `--none` writes a withdrawal, which names no key. Each reads
its line and entry back as §4 reads them before it writes, refuses a key a key admission admits
(§3g), and refuses while a statement finding stands (`docs/design/engine-config.md`, "A removal
key the registry states").

**`gateway retain` under a removal key.** From the same version a configuration whose `retention`
carries `removalKey` has `gateway retain` and `gateway store retain` sign their `session-removal`
records and the run's `retain` entry with the removal key alone, from a seed of its own or a key
service's key version held to its public key; the run opens neither the top-level seed nor
`signingKeyVersion`. Each record carries its session's acknowledgment and its permit (§3i), and the
entry lists the statement's acknowledging keys. `--permits <file>` is then required, and refused
without the member: one canonical `retention-permit` line each (§3i), read whole before the
registry, within the acknowledgment file's bounds. The run signs only within the force of a
statement, signed by the key in force, naming that key with the configuration's acknowledging keys
and window, and refuses otherwise; it never signs a record of `retain` with the signing key while
a removal key is in force. It judges each permit by §3i's rule under the statement in force, and
refuses one stamped more than 300 seconds past its own clock, which no reader can. It keeps a
session whose seal names no scope, for which no reader accepts a record under a removal key, and a
sealed session holding no receipt, whatever its seal names. Before it writes, it reads its records
and its entry back as §4 reads them. On the PostgreSQL kind it judges the permits before the migration's lock,
and under it reads the statement in force again: a change refuses the run, and what it signed is
discarded.

### `/act`: a scope, a dry-run and approvals

ADR-0054 adds three request members to `/act`. This engine reads the first, `scope`, from the
engine configuration version 43 (`actScopeVersion`); below it `scope` is refused as a
member `/act` does not read, as before. From that version a platform may set `scope` beside
`write: true` where `identity.callerScopes` is an object and the platform names its own
`decisionRecords`, disjoint from the gateway's and from every other scope's. `scope` is then read as
`/acquire` reads it. A reservation sender names `scope` only for a scoped delegated key, where the
issuing host's `scopeIds` lists it, the subject's entry grants it and its own token reaches it (§11.8,
*A scoped delegated action*); otherwise it is refused, as a scope identifier that exists nowhere is.
Under a delegation the chain's scope binding governs (§11.1, *A chain bound to one scope
identifier*): a delegated `/act` names a scope exactly when its chain is bound to that same scope
identifier, the issuing host's `scopeIds` lists it and the subject's entry grants it. A subject whose
entry reaches no write source is refused at step 2, before the body is read, `403` at
`refusedAt: "scope-identifier"`, as every such caller is. Otherwise it is refused at the scope step,
before the session, the platform and any admission read, with `/acquire`'s sentence. Under a bound chain a request that names no scope is refused there too, and an unbound chain
names none. A write source of another scope than the one named is refused at the platform step with
the same sentence, under a delegation as for every caller. A scoped action's receipt carries `scope` and `scopeSalt`; it
cites only receipts of its own scope; its decision record is found in its platform's directory alone,
and `/verify` looks for it in its scope's directories alone; and its key is kept in its scope's own
journal, so one key in two scopes names two actions. An action of none is answered, minted and kept
as before. The order of the refusals, the key's namespace by scope, the read-back and
`gateway remove-scope` are as ADR-0054 decision 1 states them.

The other two, `dryRun` and `approvals`, this engine reads from the same version, with or without a
scoped write source; below it each is refused as a member `/act` does not read, so a dry-run sent to
such an engine is refused whole and never sent as a write.

**The dry-run.** `"dryRun": true` is read at its own step, after the members `/act` reads and before
the credential is presented or a reservation's sender authenticated. Only the JSON value `true` is
read. Any other value, `dryRun` beside `keyScope`, `reconcile` or `reservation`, and `dryRun` under an
engine that mints version 2 receipts are refused `400` with `{"error", "refusedAt": "dry-run"}`. A
dry-run then runs the write's ladder through the decision record and its policy, with the write's
refusals and bodies, then the publisher policy and the named-grant check, and in place of session
admission the same checks with no effect: the signer's gate is open, and the session is not sealed,
was not made by another instance or an earlier start, is of the request's scope, and holds no
receipt the receipt sink has not acknowledged. A receipt held is read and not sent, and the dry-run
is refused as the write is while the sink does not acknowledge it: `503`, the same code and
sentence. Under
`engineVersion` 14 and later it requires `actionKey`, which is set as the idempotency argument and
nothing else. Under a delegation only the run's actor may ask; the grant's state is read, and §11.5
steps 0 to 12 are made with the admission read at `"count": false`, so the host counts nothing. A
dry-run does not lock, read, reserve, close or give a first scope to an action key, record a label,
make a session directory, hold a session, deliver to the receipt sink, make a dispatch marker, use
the grant or make its owner read, start the executor, run a read-back, or write to the store or the
registry. It answers `200` with exactly `{"dryRun": <the dry-run receipt, §1.2c>, "request": {"tool",
"arguments"}, "salts": {"request"}}`: the request the executor would be handed, and the salt that
opens the receipt's `action.request`. The receipt is signed by the serving key, so under a key
service each dry-run is one signing call; it is in no session and is not retained. A dry-run can pass
where the write would then be refused at its key: it establishes nothing about the key. It is one
`/act` request, and a per-scope limit on `/act` requests counts it.

**Approvals.** `approvals` is §1.2a's form, read after the citations resolve and before the decision
record is found, and refused `400` at `approvals` when out of form or empty. Where no approval-record
directory is named for the action's scope, nothing is read, fetched or compared: each entry is the
requester's claim. The receipt carries it as `action.approvals`, in the order given, and it enters
the key's approved content as identity version `"3"` (§1.2b).

**Resolved approvals** (ADR-0063; engine configuration version 52). Where the configuration names
`approvalRecords` for the action's scope (the gateway's for an action of none, the platform's own
for a write fixed to a scope identifier, never another's), every citation is resolved next, at step
16a, before the decision record is found and before anything of the key is read:

1. Each citation's `kind` and `id` are each one path segment: not empty, `.` or `..`, with no `/`, `\`
   or control character, and every code point below U+0300. Otherwise the action is refused `400` at
   `approvals`, naming the citation's index and the rule. This rule is the contract: a segment with a
   code point at or above U+0300 is refused whether or not it is in NFC (ADR-0063, amendment of
   2026-12-25). A verifier does not check it.
2. The record is the file `<dir>/<kind>/<id>`. The directory, the kind's directory and the record are
   each looked at without following a link; the record is a regular file, opened without following a
   link, and the file opened is the file looked at. At most 1 MiB + 1 byte is read, and the
   SHA-256 of the bytes, `"sha256:"` and 64 lowercase hexadecimal characters, is the citation's
   `digest`, the record at most 1 MiB long. The kind's directory and the record are each found under
   the name cited, byte for byte, never under another case or normalization of it. Below engine
   configuration version 71 each is held to its directory's listing, read once per request. From
   version 71 (ADR-0063, amendment of 2026-12-25) the start probes each approval-record directory
   with one scratch file it makes and removes, and refuses to start where the directory finds that
   file under another case or another normalization of its name. A request then looks each name of
   ASCII characters alone up with no listing. Before it trusts a look, the directory and the kind's
   directory must be on the filesystem the start probed (their device), and neither the kind's
   directory nor the record may be found as the same file under its name with the case of each
   letter swapped; an ASCII name with no letter (digits alone) gets no such look and needs none,
   since nothing in it folds. A name with any other code point is found by listing its directory, as
   below 71, since a filesystem that folds case folds it in full (`ß` as `ss`), which no swap of a
   letter's case shows. Where the start could not make its file, the requests list the directory as
   below 71.
3. A citation for which step 2 fails, for whatever reason, refuses the action `400` at `approvals`
   with one sentence: "a cited approval record does not resolve: every citation names a record this
   gateway holds, by its kind, its id and the digest of its bytes, before anything is sent". It names
   no directory, path, check or citation, and is the same whether or not another scope holds the
   record. Nothing is locked, reserved, dispatched or minted. From version 71 one case has a sentence
   of its own: where a probed directory, or a kind's directory in it, is on another filesystem than
   the start probed, or finds a name under the swapped case as the same file, the action is refused
   `400` at `approvals` with "the approval-record directory is not as this gateway found it at its
   start: it, or a kind's directory in it, is on another filesystem or looks a name up by another
   case of it, so no citation is resolved in it; nothing is sent". It names no directory or path,
   and nothing falls back to the look by name.

Every citation resolves or the action is refused. The receipt then carries `action.approvalsResolved:
true`. A dry-run resolves alike and its receipt carries the member too. `approvals` itself is
unchanged, so the key's approved content and identity are those of the same request without the
directory. Without the member, and below version 52, `/act` is as above, byte for byte.

### `/act`: one key per signed record, a record's age, a required approval

ADR-0085 adds three members to a decision policy (§1.2a, `policy`), read from engine configuration
version 67 (`recordUseVersion`) and refused by name below it; each is off unless set. `singleUse` and
`maxRecordAgeSeconds` are refused at the configuration's load in a policy without
`requireSignedRecord`, and `requireApproval` for a write with no approval-record directory (the
gateway's for a write of none, the platform's own for a scoped one). On the PostgreSQL storage kind
a write platform is refused at the load, so none of them is reached there.

**One key per record.** Under `singleUse` a signed record is acted on under the tool by one action
key: the **take** of the record, named by the platform, the tool and `decision.recordDigest`, is the
store's. Where a write would be sent — after the publisher policy and the named-grant check, before
the session is admitted — a take by another key refuses the request `400` at `policy-record-used`:
"the decision record was relied on already by another action key under this tool, and the tool's
decision policy lets one action key alone act on a record". After admission, immediately before the
key's dispatch marker, the gateway takes the record for the key, exclusively, and a take another key
made first refuses it there with the same sentence, nothing sent. A request under the key that took
the record is answered as every request under a key is: from its first result, from its record of an
uncertain dispatch, or, where nothing was sent, by sending it once. A request that names no
`actionKey` is refused at `action-key`. A refusal before the take takes nothing; from the take on the
record is the key's, whatever the write's outcome, and a key closed after its take leaves the record
taken. A take is never removed by the gateway: journal compaction and a scope's removal leave it, a
store rotation carries it into the new store. Records acted on before the policy set the member are
not known to have been.

**A record's age.** Under `maxRecordAgeSeconds` the record must state `at`, RFC 3339 in UTC with
`Z`, or the request is refused at `policy-record-age` whatever the clock. Where a write would be
sent, beside the check above, the request is refused `400` at `policy-record-age` when the gateway's
clock is more than `maxRecordAgeSeconds` after `at` ("the decision record is older than the tool's
decision policy lets a write rely on"), or more than 30 seconds before it ("the decision record
states a time later than the gateway's clock, and a write does not rely on a record from later than
now"). The clock is the engine's own. A request answered from a key's first result, or its record of
an uncertain dispatch, is answered whatever the record's age.

**A required approval.** Under `requireApproval`, a non-empty array of `"single"` and `"standing"`,
none twice, the request must cite approvals that all resolved (above) and one of a kind the policy
names, or it is refused `400` at `policy-approvals`: "the tool's decision policy requires a resolved
approval of a kind it names, and the request cites none". A citation that does not resolve never
satisfies it.

The three refusals are checked after the policy's other checks and name no directory, record or key.
A dry-run takes nothing and reports each: a record taken by any key, its own key's included, a record
too old or from later than now, an approval missing. No receipt member is added: `action.policy`
commits the three members, and with none of them set, and below version 67, `/act`, its receipts and
the store are as above, byte for byte.

### Who may ask for a write

A platform's configuration may give `writeRequesters` (engine configuration version 18,
`docs/design/engine-config.md`): the requesters `POST /act` takes a write from, for each of
the platform's write tools.

```json
"writeRequesters": {
  "platform": [{"issuer": "https://issuer.example", "subject": "user-17"}],
  "tools": {"update_ticket": [{"issuer": "https://issuer.example", "subject": "user-42"}]}
}
```

- **Which list holds a tool.** A tool named under `tools` is held to its own list, which
  replaces the `platform` list for that tool; every other write tool is held to the `platform`
  list; a tool with neither is held to no list. A list admits only the requesters it names, and
  a list that is present and empty names none, so the member only ever narrows who may ask.
  Without the member no tool is held to a list, and `/act` behaves exactly as it did before the
  member existed.
- **Who the requester is.** The one the action receipt names as `action.requester` (§1.2a), by
  `issuer` and `subject`: for a bearer token, the configured issuer and the token's `sub`; for a
  delegation credential (§11.4), the chain's `sub`, the person or service the run acts for,
  never the agent that presents the credential or the host that bound it; for a request naming a
  `reservation` (§11.8), the reservation's `sub`, never the subject of the token that sends it,
  whether the subject's own, the issuing host's or an operator's. The member restricts
  requesters; nothing in it names a sender.
- **How they are compared.** An entry admits a requester whose `issuer` and `subject` are the
  entry's, each compared as a string byte for byte: no case folding, no Unicode normalization,
  no trimming. Every entry is bound to its issuer, so a subject of one issuer never matches an
  entry naming the same subject of another. Under a delegation (§11) the `issuer` and `subject`
  compared are the chain's `sub` as its issuing host signed it: nothing ties an issuing host to
  an issuer, so an entry admits a chain that any configured issuing host signs naming that
  `sub`, of any issuer, the configured identity's included.
- **Where it is held.** Once the requester is authenticated (a delegation credential presented,
  a reservation's sender authenticated against the reservation, which for the subject's own
  token includes the read of its standing at the issuing host) and the session, platform and
  tool steps have passed, and before anything else in the request is read: the arguments, the
  action key and its members, the decision, the cites and the decision policy. A requester the
  tool's list does not name is refused `403` with exactly the body
  `{"error":"the requester is not one the configuration's writeRequesters names for this tool","refusedAt":"write-requesters"}`,
  the same sentence for everyone, naming no requester and no list. Nothing is sent to a target,
  no read-back runs, nothing is journaled and nothing is minted. On the caller's side the refusal
  is recorded nowhere, as no refusal of the action ladder is: no receipt, no session journal and
  nothing any caller reads. Where the configuration sets `refusalJournal` (ADR-0059), the refusal of
  a request charged to a scope is signed into that scope's refusal journal (§3f) for the operator,
  after it is answered and with its answer unchanged.
- **What it covers.** Every request on `/act`: a first dispatch, a replay of a key, a
  reconciliation (§1.2b), the read-back of an uncertain key, a delegated actor's request and a
  reservation's. A requester the list no longer names is refused on a key it reserved while it
  was named, and is not given that key's retained evidence. `/acquire` runs no write source and
  is not held.
- **What it does not establish.** It restricts who may ask; it is no approval and no decision.
  A requester it admits is still held to every later step, the decision policy (§1.2a,
  `policy`) included, and the target system's own authorization is unchanged. The session,
  platform and tool steps answer a requester it would refuse exactly as they answer anyone.
- **Loading.** A file of a version before 18 that carries the member is refused by name. The
  member is also refused:
  - on a platform that does not set `write: true`;
  - in a configuration with no `identity`;
  - with a member other than `platform` and `tools`, or with neither;
  - with a `tools` that names no tool, names a tool by the empty string, or names a tool the
    binding's write operation does not name;
  - with an entry that is not exactly `{issuer, subject}`, each a non-empty string;
  - with a requester named twice in one list;
  - in a configuration with no `delegation`, with an entry whose issuer is not
    `identity.issuer`, since no requester of another issuer can then reach `/act`.

  Each refusal names the entry by its place and repeats no requester.
- **Posture.** `/posture` and `gateway posture` add a `write-requesters` line where some
  platform gives the member, and no line where none does. It is `enforced` when every write tool
  is held to a list and `not-enforced` otherwise, and its reason counts the write tools held,
  never naming a requester.

### Adapter sources

`--source-shape NAME=airbyte|mcp|http` declares a configured source to be an adapter
of that shape (§1.2a). An adapter's stdout is not the result but an **envelope**: an
object whose members are exactly `acquisition`, `result` and, optionally, `page`.

- `result` is the value the gateway attests: `resultDigest` is over its canonical
  form, it is retained as the artifact, and it is what the acquire response returns
  as `result`.
- `acquisition` is an object whose members are exactly `adapter`, `endpoint`,
  `statement`, `snapshot`, `peerIdentity`, `schema`, `upstreamToken` and
  `observedAt` — and, from a source declared `mcp` whose adapter reached a remote
  server, `transport` and `server` besides (below) — each of the type and form §1.2a
  states for the receipt member of that name, except that `statement` is the
  statement text itself — the query, resource path or tool call — as a string, or
  `null`; `adapter` carries exactly `name`, `version` and `digest`, and `server`
  exactly `name` and `version`; and `observedAt` is of the form
  `YYYY-MM-DDThh:mm:ssZ` — UTC, whole seconds, the form `servedAt` takes — which
  is what this gateway accepts from an adapter, beyond the string a verifier
  checks for. It carries neither `shape` nor `pageItems`. (A
  verifier tolerates a member it does not know at any depth, since a signed one is
  the signer's own; the signer, reading an envelope, tolerates nothing it did not
  ask for.)
- `page`, when present, is `true`, and `result` is then an array of items: the
  receipt carries `pageItems`, the digest of each item's canonical form, in order.

**Shape `mcp`, by transport.** `adapter-mcp` reaches its server over stdio — a pinned
image or a local command — or over Streamable HTTP at a URL the operator fixed
(`docs/adr/0015-a-remote-mcp-server-as-a-source-and-executor.md`). Over stdio the
envelope carries the eight members and no others: `adapter` names the image, or the
command with the version the server gave itself and the digest of its executable;
`endpoint` is the host the operator named, or `null`; `peerIdentity` is `null`. For a
remote server it carries the eight and `transport` and `server`: `adapter` names
`adapter-mcp` itself, with the digest of its own executable; `endpoint` is the URL as
configured, of the form §1.2a states; `peerIdentity` is the identity of the TLS peer whose answer carried the
tool's result, or `null` over plaintext loopback; `transport` is `"http"`; and
`server` is the name and version the server gave itself, each held to its form as
§1.2a states. In both, `statement` is the call, `snapshot` and `upstreamToken` are
`null`, and `schema` is the tool's declared output schema, digested, or `null`. The
credential the adapter sends a remote server is never in the envelope, and neither
is the session id the server issues: both are the adapter's alone. An envelope
whose `transport` and `server` depart from §1.2a's forms, or that carries them from a
source declared with another shape, is refused like any other departure.

**In the engine.** `serve --config` declares its sources from its platforms' bindings
(`docs/design/engine-config.md`) rather than from `--source-shape`: `<platform>/history`
of shape `airbyte`; `<platform>/live` of shape `mcp`, or of shape `http` for a binding whose
one operation is `live` of that shape, run by the program the plain form runs for it,
`adapter-http` (`docs/adr/0024-an-http-source-in-the-engine.md`), or of shape `http` for a
binding whose live operation is of shape `gcp-asset` (engine configuration version 29, and 30
for its `groups`), run by
`adapter-gcp-asset`
(`docs/adr/0039-a-read-only-asset-inventory-connection-for-configuration-drift.md`), whose
envelope and receipt are the `http` shape's and which alone may report a read-only refusal
(below); and `<platform>/write` of
shape `mcp`, the executor's alone and never named by `/acquire`. A source is held to this
contract whichever form declared it: the envelope of an `http` source in the engine is the
plain form's and is refused as any other departs, and the receipt minted from it is the
plain form's, member for member. The binding fixes the endpoint and the paths, each sent
as written: a gateway refuses, when it loads the binding, a path or an endpoint's path that
holds a character the adapter would send percent-escaped. From engine configuration version 31
a path may be a template whose one placeholder, `{id}`, is a whole segment that a request's path
fills with a GUID and nothing else; and a request may name, in place of a path and a query, a
`link`: an absolute URL the endpoint handed out, sent as written only when its scheme, host and
port are the endpoint's, it carries no user and no fragment, and its path, which carries no
percent sign, is the endpoint's path followed by one the binding admits
(`docs/adr/0040-path-templates-and-links-on-an-http-source.md`). The statement such a request
commits to is of the request as sent: the path under the endpoint and the link's query as
`rawQuery`, not the link. A platform whose `live` is of
shape `http` names no connection grant, so a call under a delegation, with a delegation
credential presented or not, is refused `grant-unknown` (§10, rule 3) before the scope
check or the source; a grant would admit nothing, since an `http` acquisition names no tool and the scope check (§11.5)
refuses it `out-of-scope`, reason `source` when no scope entry names the source and `tool`
when one does.

The gateway refuses an envelope that departs from this in any way — not an object,
a member missing or unlisted at either level, a member of another type or form,
`page` other than `true`, a page whose result is not an array — and the acquisition
fails with nothing minted and nothing retained. An adapter source requires version 3
receipts: a gateway asked for `--receipt-version 2` refuses to start with one
declared, and refuses the acquisition if one is configured in process. The envelope
keeps the contract of one request and one result: what an adapter reports rides
inside the result it was always allowed to write, and the gateway, not the adapter,
decides what of it is signed.

**A throttled answer, shape `http`.** An adapter refuses by exiting with a status other
than 0, and the gateway reads nothing of its stdout then — with two exceptions, this and an
expired reference (below). An adapter
of a source declared `http` whose endpoint, or whose token step's token endpoint, answered
`429` or `503` may exit with status **7** and write on stdout exactly

```json
{"throttled": {"status": 429, "retryAfter": 30}}
```

— one member, `throttled`, an object of exactly `status`, `429` or `503`, the class the
endpoint answered, and `retryAfter`, the wait it asked for in whole seconds, an integer from
0 to 3600, or `null` for none; each member once, the whole one JSON value in the canonical
domain (§1.1), each integer spelled in digits alone with no sign (`-0` is not `0` here), and
nothing before or after it, whitespace included; whitespace between its tokens is its
spelling. The gateway reads stdout beside status 7 from a source
declared `http` and from no other, and answers the acquisition with that class ("When an
acquisition does not happen", above). Status 7 from a source of another shape, or from a bare
command, status 7 beside anything else on stdout — a member more or missing, another class, a
wait past 3600 or below 0, a number of another form — and the report beside any other status
are a failed source, answered `400` with the stderr text, as before the report existed. So an
adapter written before it, which never wrote the report, is answered as it was.

How the adapter reads the wait from the endpoint's `Retry-After` (RFC 9110 §10.2.3) is its own,
and `adapter-http`'s is: exactly one `Retry-After` line, either delta-seconds — one or more ASCII
digits, leading zeros allowed — or an HTTP-date of any of the three forms RFC 9110 §5.6.7 has a
recipient accept, the date counted from the adapter's clock up to the next whole second; a
wait past 3600 seconds is 3600; and no line, two or more, a value of neither form (a sign, a
fraction, a list, a word) and a date at or before the adapter's clock are no wait (`null`),
never a wait the endpoint did not state. Its stderr for the answer is the diagnostic it wrote for
any refusing answer, unchanged.

**An expired reference, shape `http`.** An adapter of a source declared `http` whose
endpoint answered `410` to the acquisition's request may exit with status **8** and write on
stdout exactly

```json
{"referenceExpired": {"status": 410}}
```

— one member, `referenceExpired`, an object of exactly `status`, `410`; each member once, the
whole one JSON value in the canonical domain (§1.1), the integer spelled in digits alone with
no sign, and nothing before or after it, whitespace included. The gateway reads stdout beside
status 8 from a source declared `http` and from no other, and from no token step's token
request, and answers the acquisition `410` with the code `source_reference_expired` ("When
an acquisition does not happen", above). Status 8 from a source of another shape, or from a
bare command or a token request, status 8 beside anything else on stdout, and the report
beside any other status are a failed source, answered `400` with the stderr text, as before
the report existed. `adapter-http` reports a `410` from the source's endpoint so, and a `410`
from its token endpoint as a refused token request (status 4), as before; its stderr for the
answer is the diagnostic it wrote for any refusing answer, unchanged.

A source of a binding that declares `errorCodes.referenceExpired` may also exit with status
**8** and write `{"referenceExpired": {"code": "syncStateNotFound", "status": 400}}`: exactly
`status` and `code`, held as above, and read only when the two are a pair the source's binding
declares. A pair it does not declare, or this form from a source whose binding declares none, is
a failed source as before. `adapter-http` reports so an answer whose status and error code, read
from at most 4 KiB of its body (ADR-0047), are a declared pair.

**An access refusal, shape `http`.** An adapter of a source declared `http` whose endpoint
answered `403`, or `401` to a request that carried no token a token step obtained, may exit with
status **10** and write on stdout exactly

```json
{"accessRefused": {"code": "unlisted", "status": 403}}
```

— one member, `accessRefused`, an object of exactly `status`, `401` or `403`, and `code`, the
string `unlisted` or a code of 1 to 64 ASCII letters, digits, `_`, `.` and `-`; each member once,
held as the reports above are. The gateway reads stdout beside status 10 from a source declared
`http` and from no other, from no token step's token request, and a `401` from no source with a
token step, and answers the acquisition `403` with the code `source_access_refused` ("When an
acquisition does not happen", above). It passes on the reported code only when the source's
binding lists it under `errorCodes.accessRefused`, and `unlisted` otherwise. Status 10 from a
source of another shape, or from a bare command, status 10 beside anything else on stdout, and
the report beside any other status are a failed source, answered `400` with the stderr text, as
before the report existed. `adapter-http` reads the error code at `errorCodes.at` from at most
4 KiB of the body: exactly one JSON value, no member name repeated in any object, a string of
the code form. It reports that code only when it is on the access list, and `unlisted` for any
other body. Its stderr for the answer is the diagnostic it wrote for any refusing answer,
unchanged.

**A read-only refusal, shape `gcp-asset`.** The engine's source of a `gcp-asset` binding (above)
refuses a credential it cannot show to be read-only by exiting with status **9** and writing on
stdout exactly

```json
{"refused": {"reason": "credential-can-write", "subject": "run.services.update"}}
```

— one member, `refused`, an object of exactly `reason` and `subject`: `reason` is
`credential-scope-unknown` (the scopes a token was granted could not be shown to be the one
requested alone), `credential-can-write` (the write check found a write permission granted on a
configured project, or the platform answered one of its calls with neither a grant nor none) or
`credential-bound-at-resource` (an
`IAM_POLICY` page bound the source's own principal, or `allUsers` or `allAuthenticatedUsers`, to
a role outside the adapter's read-only list); `subject` is the permission found or the asset
named, a string of 1 to 1024 printable ASCII characters, or `null`; each member once, the whole
one JSON value in the canonical domain (§1.1) of at most 4096 bytes, and nothing before or after
it, whitespace included. No report carries a token, a digest of one or any part of one. The
gateway reads stdout beside status 9 from such a source and from no other, on its token request
(`--token-only`) as on its acquisition. Unlike statuses 7 and 8, a report out of this form is
not a failed source: status 9 is the adapter refusing the credential, and a report that does not
say why does not make the credential read-only, so the gateway reads it as a refusal of no
stated reason. Status 9 from a source of another shape, or from a bare command, is a failed
source, as before the report existed.

A refusal closes the source. At the start it refuses the start, before anything is served.
After it, the acquisition is answered `400` with the refusal's sentence, and so is every
acquisition of that source after it, with nothing run, minted or retained, until the engine
restarts; the engine's stderr says the closure once, with where it was met (a refresh or a
page), and `/posture` reports the source `closed`, with the reason and where it was met and
never the subject. Only an answer of the platform refuses. A check that could not finish,
because a call of it brought back no answer (the adapter's own time ended, or the request's, or
the connection failed before the platform answered), is not a refusal, since nothing the
platform answered shows the credential can write, and is never status 9: the adapter exits 1
and obtains no token, the start is refused or that acquisition fails as a failed source, and the
source is not closed. A status other than 200, a redirect among them, is an answer and refuses.
The gateway hands the adapter, as `--timeout`, the time left on the acquisition less a margin
for its start and its report, so the adapter ends such a check itself rather than being killed.

**Grants through groups, shape `gcp-asset`.** A source whose binding sets `groups` with `resolve`
true (engine configuration version 30) answers every acquisition on stdout, with status 0, as
exactly

```json
{"envelope": {"acquisition": {}, "result": {}}, "groupBindings": {"unresolved": 2, "reason": "time"}}
```

— `envelope` the envelope this section describes, read as any other; `groupBindings` an object of
exactly `unresolved`, an integer from 0, the groups the page's bindings name that were left
unresolved, and `reason`, `null` where `unresolved` is 0 and otherwise the last one's reason, one
of `unreadable`, `unavailable`, `malformed`, `member-type`, `depth`, `members`, `groups`, `time`
or `no-token`. An answer out of this form is a failed source, and nothing of it is served. A
principal found in a group is status 9 with `credential-bound-at-resource`, as above. Where the
binding sets `unresolved: "refuse"`, a page with a group unresolved is status **1** with exactly
`{"groupUnresolved": {"reason": R, "groups": N}}` on stdout (R one of the reasons above, N from
1, the whole at most 256 bytes and nothing before or after it): the acquisition fails as a failed
source, answered with the gateway's sentence naming the reason and the count, and the source is
not closed. A report out of its form, or beside status 1 from a source that does not refuse, is
a failure as any other. No report names a group, a member or the platform's text. A source
whose binding does not set `groups` answers the envelope alone, as before.

### Witness endpoints

A gateway that is a witness (§8) — an engine whose configuration carries a `witness` member
(`docs/design/engine-config.md`) — answers five more endpoints, a submission, two reads and two
acts of its operator (below, "Administration"), and a gateway that is not one serves no path
under `/witness/`. They are the signer's, on the same loopback address as every other
endpoint: a witness's signer listens on a loopback address, since an engine configuration
that carries `witness` is refused a `listen` that is not loopback. Three of them — the submission, `/witness/checkpoints`, and the two reads under
`/witness/trails/{trail}/` — are the first meant to be reached from other hosts by other
parties: through the TLS-terminating front that address requires (`SECURITY.md`). A front for
other parties is to pass those three and `GET /publickey`, open already, which a reader with no
pinned key fetches and holds to the key identifier a receipt names (below, "Reading the witness a
receipt names"), and no other path of the signer. It keeps the operator's
two acts, `/witness/registrations` and `/witness/trails/{trail}/retirement`, on the operator's
side, as it keeps the signer's other endpoints: a submitter's token is a token of the
configured issuer, which the signer's other endpoints that take a token take as well, and the
operator's acts take any token the engine takes, or, where `witness.operators` is given, the
token of an operator it names (below, "Administration"), so a front that passes all of
`/witness/` lets an engine-audience token from another host administer the witness — any such
token without the list, and a named operator's with it.

| Method | Path | Body / result |
|--------|------|---------------|
| POST | `/witness/checkpoints` | Submit. The body is `application/jsonl`: one or more checkpoint lines (§8.1) as `jpack audit checkpoint --since` prints them, each in its canonical form and ended by a newline, all of one trail, their sequences strictly increasing; at most 1 MiB (1048576 bytes), this gateway's request bound, and each line at most 4096 bytes, its newline not counted. A bearer token is required, and the trail must be registered to the token's issuer and subject (below). **Only the last line is signed**: the earlier lines are compared with what the witness holds, for conflicts, and otherwise discarded, and with them the evidence of what they said. `200`, `application/jsonl`: a `checkpoint` statement for the last line — the one already held for the same trail, sequence and digest, so that sending a checkpoint again gives the same statement and appends nothing, or a new one at the chain's next index. `409` with `reason` `"conflict"` and `statements`, two JSON strings each holding a statement's exact line: the `checkpoint` statement the witness holds at a line's sequence, and the `conflict` statement recording another digest offered for it — the first offered for that sequence, made durable and marked when it is made, which acknowledges nothing of the digest just sent. `409` with `reason` `"below-head"`, with the head statement, when the last line's sequence is below the latest checkpoint statement's and not held. `409` with `reason` `"retired"`, with the retirement statement. `400` for a body out of shape, `401` without a valid token, `403` for a subject the witness does not allow, or a trail not registered or registered to another subject, `413` over a bound, `415` for a body of another type, and `429` over the submitter's rate or, for a trail that holds no statement yet, over its number of trails. `503` when a statement signed could not be kept, after which the witness signs nothing more, for any trail, until it has restarted. |
| GET | `/witness/trails/{trail}/head` | The trail's last statement (§8.5), `application/jsonl`, exactly as the witness keeps it. `400` for a `{trail}` that is not 32 lowercase hexadecimal characters; `404` for a trail the witness holds nothing for, which reads as a trail never submitted (§8.8). |
| GET | `/witness/trails/{trail}/statements?from=<index>&limit=<n>` | The trail's statements from index `from` (0 when absent), at most `limit` of them (1 to 1000, 1000 when absent), in index order, `application/jsonl`, each exactly as the witness keeps it; none, from an index past the head's. `400` for a `{trail}` or a query out of shape, `404` as for the head. A reader asks again from the next index until it reaches the head's. |
| POST | `/witness/registrations` | The operator registers a trail, or changes its registration (below, "Administration"). The body is `application/json`, an object of exactly `trail`, `issuer` and `subject`, each a string, at most 1 MiB: the issuer the configuration's `identity.issuer` and, where `submitters` is given, the subject one of them, since a registration no token could match is refused rather than kept. `200`, `application/json`: `{"trail", "issuer", "subject", "changedFrom"}`, `changedFrom` the `{"issuer", "subject"}` the trail was registered to before, when that was another, and `null` otherwise; a registration the same as the one the trail holds is answered alike, and appends nothing. Each string is UTF-8 text with no lone surrogate escape, refused rather than rewritten. `400` for a body out of shape or a registration no token could match, `401` without an engine-audience token or with a submitter's, or where no identity is configured, `403` for one of a caller `witness.operators` does not name, `413` over the bound, `415` for a body of another type, `503` when the witness is stopped. |
| POST | `/witness/trails/{trail}/retirement` | The operator retires the trail (below, "Administration"). No body. `200`, `application/jsonl`: the trail's `retirement` statement, the last of its chain, repeating its latest witnessed checkpoint, as the head serves it from then on. `409` with `reason` `"retired"`, with the retirement statement, for a trail retired already, and nothing is signed; `404` for a trail the witness holds no statement for. `400` for a `{trail}` out of shape or a request with a body, `401` without an engine-audience token or with a submitter's, or where no identity is configured, `403` for one of a caller `witness.operators` does not name, `503` when the witness is stopped. |

**Answers.** A statement is answered `200`, `Content-Type: application/jsonl`, each statement
its canonical form (§8.2) exactly as the witness keeps it, ended by a newline. A refusal is
`application/json`, `{"error": <a sentence>, "reason": <a word>}`, and a `409` carries
`statements` too. The sentence is the witness's own, but for a `401`'s, which is the token
check's reason as every endpoint of this gateway gives it; none repeats a token or a file's
name. Every answer states its `Content-Length` and carries
`Cache-Control: no-store`. The reasons:

| Status | `reason` | When |
|---|---|---|
| `400` | `malformed` | a path spelled with any percent-encoding, a `{trail}` out of shape, a query a read does not take or a submission or an operator's act any query, a body out of shape, a registration no token could match, a retirement with a body; a spelling the server would otherwise clean (`//`, `/./`, `/../`) or `/witness` without its slash, which the witness answers itself, never by a redirect |
| `401` | `unauthenticated` | a submission without a valid token, or an operator's act without a valid engine-audience token or with a submitter's (below), with `WWW-Authenticate: Bearer` |
| `403` | `not-a-submitter` | a subject the configuration's `submitters` does not name |
| `403` | `not-an-operator` | an operator's act under an engine-audience token whose issuer and subject the configuration's `operators`, where given, does not name (below) |
| `403` | `not-registered` | a trail not registered, or registered to another subject: one answer for both, so that a submitter learns nothing of another's registration; and, where the first submission registers, a submitter whose issuer and subject no registration line of 4096 bytes can hold |
| `404` | `not-found` | a path under `/witness/` that is no endpoint |
| `404` | `unknown-trail` | a trail the witness holds no statement for |
| `405` | `method` | a method the table above does not name for the path, with `Allow` |
| `409` | `conflict`, `below-head`, `retired` | as the table says, with `statements` |
| `409` | `index-bound` | a trail whose chain is at index 2⁵³−2, the largest a statement holds |
| `413` | `too-large` | a `Content-Length` over 1048576, a body over it, or a line over 4096 bytes |
| `415` | `media-type` | a submission whose `Content-Type` is not `application/jsonl`, or a registration whose is not `application/json` (their parameters are not read) |
| `429` | `rate` | a submitter over its rate, with `Retry-After` (below) |
| `429` | `trails` | a submitter over its number of trails (below) |
| `500` | `internal` | an answer the witness could not make; the reason is on the signer's standard error |
| `503` | `busy` | as many submissions in flight as the witness takes, or as it takes from one submitter, an operator's acts counted among them, or as many reads, with `Retry-After: 1` |
| `503` | `stopped` | a submission or an operator's act to a witness whose writer failed (below) |

**A submission, in order.** Everything that needs no body is decided before a byte of it is
read: the method; that there is no query; the bearer token, verified as every other endpoint
of this gateway verifies one (`docs/design/engine-config.md`, `identity`); the subject, when the
configuration names `submitters`; the submitter's rate; the type; a `Content-Length` over the
bound; and a place among the 32 submissions the witness takes in flight, at most 4 of them one
submitter's, so that a submitter sending slowly holds no more. The body is then read
through its bound a line at a time, and each line is held as it arrives — a checkpoint in its
canonical form, ended by a newline, of the first line's trail, its sequence above the line
before's — so the first line that fails ends the read, with at most a line's bound read past
it. Then, under the one writer lock that the witness's log and marks are written under
(ADR-0013 §4): a witness stopped is `503`; the registration is checked; a trail that holds no
statement is refused at the submitter's number of trails; where the first submission
registers, a trail registered to nobody is then registered to the submitter, appended and
synced before anything is signed for it; and the answer is the table's, a statement being
answered only once it is published: its line appended and synced, its mark appended and
synced. A second
submission of the same checkpoint while the first is in flight waits at the lock and is answered
with the statement the first made.

**Registration.** A trail is registered to exactly one issuer and subject before anything is
signed for it: by the witness's operator, by default, or, where that operator opts in, by the
first submission accepted for the trail — which lets any subject the witness allows claim a
trail whose identity it has learned. A registration is never in a statement, and no read or
submission serves it: only the operator's own act is answered with it. A token establishes an
issuer and a subject and nothing more: every deliverer of one trail submits under the one
subject registered for it, and the witness cannot tell the trail's operator from a holder of
the operator's credential (§8.8).

**Submission tokens.** A submission's token names the witness's audience (`witness.audience`),
not the engine's: the witness verifies it as every other endpoint verifies one — issuer, keys and
validity window alike — under that audience, and refuses a token that names the engine's audience
alone. A token that names the witness's audience, with or without the engine's, or that is of a
subject among `witness.submitters`, is refused `401` by every other token-checked endpoint of the
signer, `/seal` among them, and by the MCP transport, with "a token for the witness is refused
here": a submitter's credential opens the witness and nothing else.

**Administration.** On a running witness, its operator registers a trail, or changes its
registration, and retires a trail at the two endpoints the table names. Each takes an
operator's token: a token the signer's other token-checked endpoints take, verified as they
verify one, under the engine's audience (`identity.audience`), and, where the configuration
gives `witness.operators`, of an issuer and subject the list names. A token the engine takes of
a caller the list does not name is refused `403` `not-an-operator`, with "an operator named by
witness.operators is required here"; a list present and empty names no one, so no token
administers the running witness, and the commands (below, "The witness's operator's acts")
remain for a stopped one. Where the list is absent, the witness tells its operator from a
submitter by the token's audience and subject alone, so any such token is the operator's here,
as it is at `/seal`: whoever holds an engine-audience token of the configured issuer, of any
subject not among `witness.submitters`, can at these two paths retire any trail it names, which
nothing undoes, and register any trail to any subject the configuration allows, taking it from
the submitter it was registered to, who is then refused `not-registered`. A named operator's
token can do the same, and so can whoever holds it: the list says which callers may, not who
holds their credentials, and the signer's other endpoints, `/seal` among them, take any token
the engine takes as before. That is why a front for other parties does not pass the two paths,
with the list or without it (above). A submitter's token — one naming the witness's audience,
with or without the engine's, or of a subject among `witness.submitters` — cannot register or
retire anything: it is refused `401` with "a token for the witness is refused here", and a
submission refuses an operator's token in turn, since it names the engine's audience alone. No
operator may be among `witness.submitters`, so the two roles stay apart. Each act is decided,
before a byte of a body is read, on its method, its query, its token and, where the list is
given, whether it names the token's caller; then a
registration on its type and the length it states, and a retirement on its trail and on having
no body; then on a place among the submissions in flight, its caller counted by issuer and
subject as a submitter is there. No rate counts it: the submitter's rate (below) counts
submissions alone. It then writes under the one writer lock a submission writes under, and is
answered only once what it wrote is kept: a registration once its line is appended to the
registrations and synced, after which the next submission for the trail is judged by it — one
the same as the trail holds already, being kept already, appends nothing; a retirement once
its statement is durable and marked, and so published, after which a submission for the trail
is `409` `retired`. The retirement is the statement `gateway witness retire` signs over the same
files. A witness whose writer failed refuses both, `503` `stopped`, and a registration whose
append or sync fails stops the writer as a statement's does. Repair has no endpoint.

**Rate.** The witness's operator bounds each submitter — an issuer and a subject — to a number
of submissions a minute, from 1 to 6000, 60 by default: counted when each arrives, after its
token and before its body is read, whatever becomes of it, in windows of the witness clock's
whole minutes, the same for every submitter; past the bound a submission is `429` with
`Retry-After`, the seconds until the minute turns. One minute counts at most 65536
submitters, and one not yet counted in a minute that has counted that many is refused alike
until it turns. The operator bounds the trails each submitter submits for too, from 1 to
100000, 100 by default: counted as the trails registered to the submitter that hold a
statement and are not retired, so that a submission for a trail that holds none is `429` when
the submitter has that many, and registers nothing; a retirement gives its trail's place back.

**After a failure.** When a statement's append, its sync, its mark or the mark's sync fails, or
a registration's append or sync, where the first submission registers or the operator registers
on a running witness, the witness signs nothing more, for any trail, until it restarts and its
start-up checks pass (§8; ADR-0013 §4). That submission and every one after it is `503`, a
statement the witness holds and the head a line falls below included: a statement signed after
that head may have been made durable and marked, and is served after the restart. The reads go
on serving what was published. The signer's standard error says, once, which step failed.

**Reads are open.** The two reads need no token, as `/registry` and `/publickey` need none:
a verifier holds no token, and a read does not look at one. Naming a trail is what lets one
read it, and no endpoint lists trails; whoever holds one of a trail's checkpoints can
therefore follow its continuing activity (§8.8). A read serves only statements the witness
published, of a log its start-up checks passed, and never bytes a repair set aside or a
registration: a trail registered and not yet signed for is `404` as a trail never named is.
The reference bounds how many reads it answers at once, 64, past which a read is `503`, and how
long any answer of the witness's may take to be written: 30 seconds from the moment its request
is handled, after which it is abandoned. It bounds no reader's rate, since a read carries no
identity. A witness reached from other hosts sits behind the TLS-terminating front
`docs/design/engine-config.md` requires for any other host, and that front bounds reads.

**Retention.** A witness keeps every statement it signs for as long as it runs: this
reference prunes nothing and removes nothing, and serves a retired trail's chain as before. A
party that runs a witness publishes how long it keeps a trail; removing a trail's statements is
not something this reference does (ADR-0013, question 4).

**The witness's operator's acts.** `gateway witness register --config <engine.json> --trail
<id> --issuer <issuer> --subject <subject>` registers a trail, or changes its registration,
appended and synced and never served; the issuer must be the configuration's `identity.issuer`
and, where `submitters` is given, the subject one of them, since a registration no token can
match is refused rather than kept. `gateway witness retire --config <engine.json> --trail <id>`
signs the trail's retirement, the last statement of its chain, repeating its latest witnessed
checkpoint, made durable and marked like any statement, and prints its line; a trail retired
already is answered with its retirement, and nothing is signed. `gateway witness repair
--config <engine.json>` does what ADR-0013's three rules of recovery allow and nothing else,
and prints `{"outcome", "findings", "repaired", "starts"}`, exiting `0` when the witness can
then start and `1` when it cannot — when only a log copy that passes the checks against the
marks, or a new key, lets it go on. Each takes the witness's files as the witness does, each locked by what it is
and with exactly one name. A running witness holds them for as long as it runs, so an act on
a running witness says so, changes nothing and exits `1`; `register` and `retire` then name
the endpoint at which the running witness does the same ("Administration"), and repairing the
files alone takes a stop of the witness.

### Reading the witness a receipt names

A receipt may name the witness its trail is registered with (§1.2a, `witness`;
`docs/adr/0014-a-receipt-names-the-witness.md`). A verifier's report lists what the receipts
that passed name (§4, `witnesses`); a reader then reads the chain, after a verdict it acts on
(§5a.1), online, in these steps, which no vector holds — the corpus holds the member and the
report, and this surface has one implementation, held by its tests and an end-to-end scenario in
CI:

1. It takes each `{trail, origin, keyId}` whose trail is the record's; with none, "No receipt
   names a witness for this trail." Several, after a change of witness, are each read and
   reported apart.
2. It holds `origin` to `https`; to `http`, at a loopback address, only when the reader asks, for
   its own machine and for tests — otherwise **`witness-origin-refused`**, and nothing is read.
3. The key is the reader's pinned key whose identifier is `keyId`; otherwise the `publicKey` of
   `GET <origin>/publickey`, no redirect followed, held to §8.4's rule and to `keyId` — otherwise
   **`witness-key-not-named`**, and nothing from that origin is read. The report says which. The
   key is never the receipt's: a receipt names a key and carries none (§5).
4. It fetches `GET <origin>/witness/trails/{trail}/head`, held to its form — exactly one
   statement line of §8.2's form, ended by a newline — then `/witness/trails/{trail}/statements?from=`
   from index 0, or after this witness's own continuation, a page at a time until a page is
   short, each page statement lines of that form, within §8.7, with no token and no redirect.
   The form is all it holds: a signature, a key or a trail that is wrong is the runtime's
   finding, never the reader's.
5. It runs the runtime's reader, `jpack audit verify --trail <file> --witness-key <key> --witness
   <statements> --witness-head <head>`, with `--witness-resume`, `--witness-save` and
   `--require-countersigned-through` as the reader chooses, a continuation of each witness's own,
   by its `{trail, origin, keyId}`, so that after a change of witness one witness's continuation
   is never handed to another's reading. The runtime's report — `countersigned`, its `witness`
   section, its sentences — is the reading.

When the witness cannot be reached — no answer, a timeout — or answers outside its form — a
redirect, a status or a type a read does not take, a head or a page not of the form above — the
runtime reads, without a head, the statements the reader holds, under its pin, and the reading is
historical, as far as supplied; with no pin there is no key, and with none held nothing is read.
The reading says which: "The witness the receipts name could not be reached.", or that it
answered outside its form, and how. When it refuses a read — the head or any page of
statements, the first or a later one, answered as §6's "Answers" give a refusal — nothing is
read and nothing credited, the runtime is not run whatever the reader holds, and the refusal's
status, reason and sentence are given as it gave them, with the read it refused. A `404`
`unknown-trail` reads as a trail never submitted (§8.8): "The witness the receipts name holds
nothing for this trail." When it serves another key than the one named, the
reading is `witness-key-not-named`; statements of its own under the key named are
`witness-signature-invalid` to the runtime, the key named being the only one supplied. Two fixed
sentences join every reading: "The operator's gateway named this witness for this trail under its
own key at T; that is not a statement of the witness.", T each `servedAt` of the receipts naming
it; and, for a served key, "The key was served at an origin the operator's gateway named, so this
reading is as independent of the operator as the operator's choice of witness."

`gateway witness fetch --store <dir> --registry <file> --authority <label> --public-key <file>
[--decision-records <dir>] --record <file> --trail <file> --runtime <path> --out <dir>
[--witness-key <file>]... [--statements <file>]... [--allow-loopback]
[--require-countersigned-through <sequence>] [--witness-save <dir>] [--witness-resume <dir>]`
is this reference's reader: it verifies the store as `gateway verify` does, under the operator's
gateway key pinned out of band, refuses to read anything unless the verdict is `ok`, takes the
record's trail from the record (a runtime evaluation record, one line), writes what it fetched and
the key it used under `--out`, and prints `{trail, witnesses}`, each reading its `origin`, `keyId`,
`namedAt`, `key` (`"pinned"`, `"served"` or `null`), `outcome` (`read`, `unreachable`,
`answer-not-of-form`, `refused`, `witness-key-not-named` or `witness-origin-refused`), whether a
head was handed over, the witness's `refusal` as given (`at`, `status`, `reason`, `error`), the
name of its `continuation` in the directories `--witness-resume` and `--witness-save` name, the
sentences, and the runtime's `report` as it wrote it, with its `exit`. It
exits `0` whenever it gave a report, as `gateway verify` does (§5a.2). The runtime is named by its
path, version 0.28.0 or later.

### Scoped HTTP reads from engine configuration version 64

An explicit empty `scopes` object on a valid multi-scope platform preserves
its scoped routing and confers no access. The configured live source name
must match exactly. A bare platform name cannot select it. Where authorized
to learn scope state, a caller receives `unknown_scope` for an unknown
scope or `scope_revoked` for a known removal. Other authentication and
nondisclosure rules, including those on `/verify`, continue to apply.
A last removal neither seals sessions nor changes the snapshot of admitted
calls. Seal grace and the signed version 63 admission commitment still apply.
No acquisition receipt is issued for a refusal.

[Version 64 catalog rules](docs/design/engine-config.md#idle-platforms-and-http-catalog-extensions-engine-version-64)
govern typed paths, fixed path headers and POST body limits. A POST
read has the same request commitment and receipt rules as other reads.

For HTTP acquisition adapter failures, including token exchanges,
`endpointStatus` is the observed HTTP status or JSON null if unavailable.
It describes the failed exchange, which can differ from the gateway status.
Match the following discriminators. Diagnostic sentences can change.
Generic failures use fixed text in place of earlier adapter diagnostics.

| code | reason or limit | Meaning |
| --- | --- | --- |
| `source_failed` | `gateway_timeout` | A deadline elapsed |
| `source_failed` | `provider_http_error` | Unclassified HTTP error or redirect |
| `source_failed` | `provider_invalid_response` | An observed reply could not be used |
| `source_failed` | `provider_unavailable` | Exchange failed without an observed status |
| `source_failed` | `source_execution_failed` | No usable adapter report |
| `source_failed` | `source_output_too_large` | Answer exceeded the output bound |
| `source_throttled` | — | Classified 429 or 503, retain Retry-After when available |
| `source_access_refused` | — | Classified access refusal, retain endpointCode |
| `source_reference_expired` | — | Classified expired reference |
| `limit_reached` | `gateway-in-flight`, `scope-rate`, `scope-in-flight`, `caller-rate`, `caller-in-flight`, `callers`; from version 68 `total-in-flight` | Local admission refused before dispatch |

Use `code` and `reason` together for generic adapter failures and `code`
and `limit` together for the six local refusals, seven from version 68. These pairs are what
a caller branches on. The table grows only with an engine configuration version, as it did at
68: a caller that meets a `reason` or `limit` it does not know under a `code` it knows
treats the answer as that `code`. Existing specialized
challenges retain their own codes. Only approved response metadata can
appear in `providerHeaders`. These observations are unsigned and grant
no authority to retry or widen access.

## 6a. Receipt forwarding

A gateway whose engine configuration names `receiptSink` (engine version 35,
`docs/design/engine-config.md`; ADR-0049) delivers each receipt `/acquire` mints to that one
endpoint. `/acquire` answers only once the sink has acknowledged the receipt. Where
`receiptSink.seals` is `true` (engine version 37), each seal goes to the same endpoint too,
after its session's receipts ("Seals", below). Nothing here changes a receipt, a seal or the
registry, and a receipt or a seal verifies (§4) with or without the sink.

**The endpoint.** `receiptSink.url` is `https`, or plain `http` to a loopback address written
as one: 127.0.0.0/8 in dotted decimal, or `[::1]`. A name, `localhost` included, is refused
for plain http at load. The url carries no user, query or fragment. An `https` host is
resolved by the system resolver when a connection is opened, never at load. No proxy is
taken from the environment, the certificate is verified for the url's host, and no redirect
is followed.

**The delivery.** One `POST` per receipt, `Content-Type: application/json`. The body is the
canonical JSON (§1.1) of exactly these members:
- `deliveryVersion`, `"1"`;
- `payloadDigest`, the receipt's `resultDigest`;
- `receipt`, the stored receipt, whole;
- `receiptDigest`, `sha256:` followed by the lowercase hexadecimal SHA-256 of the receipt's
  canonical bytes (the line under `receipts/` without its line feed);
- `payload`, the result as `/acquire` answers it. It is present only where
  `receiptSink.payload` is `true` and the source keeps its payload. A source that keeps none
  ("Payloads a gateway does not keep", §6) never has its result carried.

**The acknowledgment.** A `200` whose body is exactly `{"acknowledged":"<receiptDigest>"}`,
optionally followed by one line feed, naming the delivered receipt's digest. At most 512 bytes
are read. Anything else is not an acknowledgment: another status, a redirect, another digest,
another member, other whitespace, or a longer body.

**Order and at least once.** A session's receipts are delivered in the order of their
`callIndex`, one delivery at a time for the session. A receipt is sent, in the same bytes,
until it is acknowledged. A sink keeps each `receiptDigest` once: the same receipt arrives
again where its acknowledgment was lost. Receipts of different sessions are in no order to
one another.

**Retries and deadlines.**
- A receipt is sent at most three times in one call, with waits of 250 ms and then 500 ms
  between sends.
- Each send is bounded as a whole by 5 seconds.
- A call stops at the first receipt not acknowledged, so a failing sink adds at most 15.75
  seconds of sending to it. A call may first wait, at most 5 seconds, for another call of the
  same session to end its delivery, so a call that waits adds at most 20.75 seconds.

The source's timeout bounds the source's run alone; delivery starts after it and adds its
time to the acquisition's.

**When the sink does not acknowledge.** The answer is `503`, `Content-Type:
application/json`, with no `Retry-After` and exactly this body:

`{"error":"receipt not forwarded: the receipt sink did not acknowledge a receipt of this session; nothing was answered, and the receipt is held to be delivered again before the session's next acquisition or seal","code":"receipt_not_forwarded"}`

It is the same whatever the cause: an unreachable sink, a send past its deadline, or an
answer that is not the acknowledgment. Nothing of the sink's answer, the receipt or the result
reaches the caller.

The receipt is in the store at its `callIndex`, and the session is begun. The receipt is
held, and is delivered again, oldest first with any other held receipt of the session:
- before the session's next acquisition proceeds: before a delegation counts it, the grant is
  asked or the source runs;
- before an action (`/act`) of the session runs its executor;
- before the session is sealed, for a caller that reaches the session's scope identifier.

While a held receipt is not acknowledged, all three are answered with the same `503`. The
acquisition and the action run nothing and mint nothing, and the session is not sealed. A held
receipt is never answered to any caller.

Held receipts are kept in the serving process's memory, and each is in the store. A session
left open by a stop or a crash is sealed after the interruption (§3c, by `seal-open --config` or
by the start's own seal, `sealOpenAtStart`) only once each receipt the store holds of it, oldest
first, has been delivered and acknowledged; one whose receipts are not all acknowledged is left
open and named (ADR-0049, consequences). A start without `sealOpenAtStart` delivers no receipt
the store holds, and the sessions it finds open stay open.

**Seals (engine version 37).** A gateway whose `receiptSink.seals` is `true` delivers each seal
it appends to the same endpoint: the seal `/seal` appends, and a seal made after an
interruption (§3c) at the start or by `gateway seal-open --config`. Without the member, or
under engine version 35, no seal is delivered.
- **The delivery.** One `POST` per seal, `Content-Type: application/json`. The body is the
  canonical JSON (§1.1) of exactly these members:
  - `deliveryVersion`, `"2"`;
  - `seal`, the seal record, whole;
  - `sealDigest`, `sha256:` followed by the lowercase hexadecimal SHA-256 of the seal's
    canonical bytes (its registry line without the line feed).

  A sink tells a seal's delivery from a receipt's by `deliveryVersion` alone.
- **The acknowledgment.** A `200` whose body is exactly `{"acknowledged":"<sealDigest>"}`,
  optionally followed by one line feed, under the bounds of a receipt's acknowledgment.
  Anything else is not an acknowledgment. Under `receiptSink.retentionAcks` (engine version 68;
  docs/design/engine-config.md, "The sink's signed line") a seal's delivery, in either form, also
  carries the member `retentionAck`, `"requested"`, and its acknowledgment is instead exactly the
  canonical JSON of `acknowledged`, the digest, and `retentionAck`, a `retention-ack` line naming
  this session, seal and `finalCount` under a key `retention.acknowledgedBy` lists, its
  `acknowledgedAt` not earlier than the seal's `sealedAt` and at most 300 seconds ahead of the
  gateway's clock, at most 4096 bytes with its optional line feed.
- **Order and at least once.** A seal is appended only once every receipt of its session has
  been acknowledged, and is delivered after them. It is sent, in the same bytes, until it is
  acknowledged, under the retries and deadlines above. A sink keeps each `sealDigest` once.
- **When the sink does not acknowledge.** `/seal` answers `503`, `Content-Type:
  application/json`, with no `Retry-After` and exactly this body:

  `{"error":"seal not forwarded: the receipt sink did not acknowledge the session's seal; the session is sealed in the registry, nothing was answered, and the seal is held to be delivered again by the session's next seal while the gateway that sealed it runs, and after a restart only by the next start or by gateway seal-open","code":"receipt_not_forwarded"}`

  The seal is in the registry, and held. The session's next `/seal` delivers it again, and
  answers it once it is acknowledged; a `/seal` after that is answered as one of a sealed
  session. A `/seal` that waits past its deadline behind a delivery of the session's seal
  still in flight is answered with this body too. While a receipt of the session is held, `/seal` is refused with the receipt's
  sentence, and no seal is appended.
- **A seal pending forwarding.** The gateway records in the store, before it appends a seal,
  that the seal is pending forwarding, and removes the record once the sink acknowledges
  the seal: on the filesystem kind a file under `seal-forwarding/` in the store's root, on
  the PostgreSQL kind a document of no scope (ADR-0049, amendment). The start, whether or not
  it seals sessions left open, and `gateway seal-open --config` deliver each pending seal the
  registry holds before they serve or seal, and name each one the sink does not acknowledge,
  which stays pending. The record is not part of the store's verified form, and no verifier
  reads it.

**Hand-over records (engine version 66).** A gateway with `storage.handOver` and
`receiptSink.seals` delivers each hand-over record (§3h) it writes at its stop, before it
appends it, as the `deliveryVersion` `"3"` envelope of kind `"session-handover"` whose member
`handover` is the record, and appends it only once the sink acknowledges it by its digest. A
record the sink does not acknowledge is not appended, and its session is left open. A record the
sink acknowledged may still never be appended: the append fails, or the registry already seals
or names one of the sessions appended with it, and the whole append is refused. A sink may
therefore hold a hand-over record, and later a seal made after the interruption, for a session
the registry never handed over: the registry, not the sink, says whether a session was handed
over. A take-up line is not delivered.

**What is not forwarded.** These are unchanged:
- an action's receipt minted by `/act`;
- a seal, where `receiptSink.seals` is not `true`;
- every other registry line, a take-up line among them;
- a removal record.

## 7. Conformance

An implementation of this specification is checked against the frozen vectors in
[`corpus/`](corpus/README.md), never against another implementation's source. The
corpus is **frozen**: hand-maintained normative data, not output regenerated from
whichever implementation exists. Changing a vector is a specification change and
needs the same justification as changing this document. Three families:
**canon vectors** (a value → its exact canonical bytes, or a refusal); **store
vectors** (a complete store and registry, verified plain or under `--ordinary-seals-only`
→ the expected `(ok, findings)`, and what else §4 reports, below), with one
store vector per status this document names; and **witness vectors** (a trail, keys
and witness statements → a refusal or a reading, §8.6), with one vector or more per
refusal and finding §8 names.

`gateway conform` runs them, and `--impl CMD` drives any other implementation
through a small process contract, so an implementation in any language can answer
to the corpus without depending on this one. Findings are compared as a multiset: **order is not normative.** Witnesses (§4) are compared as a set, and rotations (§4) whole, in every store vector, a vector that gives neither expecting none.

**Member names, and a member given twice.** An answer through the process contract, a
verdict or a witness answer (§8.6), is read by its members' exact names: JSON compares
names as strings, so a member whose name differs from one the runner reads, if only in
case, is a member the runner does not read. A vector that member would have answered
disagrees as it does with an answer that leaves the member out. Where an object is compared
whole (a finding, an observation, a witness, the rotations, a witness answer's refusal and
its `latestCheckpoint`), such a member is one more member, and the object disagrees. An
answer in which an object, at any depth, gives one name twice is not a conforming answer,
whichever of the two would agree: it disagrees with that vector, the disagreement naming
the member, and the run goes on to the next. A name given twice is looked for once the
answer is read as one JSON value and before any member is read, so such an answer
disagrees even where it also gives a member of the wrong type. An answer the runner cannot
read, one that is not a single JSON value, is not an object, or gives a member it reads
with the wrong type, still stops the run (`corpus/README.md`). The vectors are read the
same way. Each file is one JSON
value in which no object gives a name twice, its members read by their exact names. In a
store vector, a witness vector and a witness recovery vector, a member of any other name,
another case included, refuses the run as any member no runner reads does. `canon.json`'s
vectors may carry members no runner reads, so there such a member is passed over. None of
this changes a receipt, the registry, or what verification finds: a verifier that writes
each member of its answer once, under its name, answers to the corpus as it did.

**Observations, and ordinary seals only.** Observations (§4) are compared where a store
vector states them, and only there. A vector that gives `observations` in its expected
answer is compared with the observations the implementation reports, as a multiset: order
is not normative, and how many is, since each observation §4 and §1.2b name is carried
once, on the one receipt, or the one session, they name for it. `[]` expects none, and a report that leaves the
member out reports none. A vector that does not give the member is not compared on observations
at all, and what an implementation reports of them there is not read. A store vector may
be run under `--ordinary-seals-only` (§4), and then says so (`"ordinarySealsOnly": true`):
the process contract passes the option to the implementation's `verify` first, before the
store root, as `gateway verify` takes it, and passes nothing in its place otherwise. A
conforming verifier:

- reports a session a seal made after an interruption anchors (§3c), its count and its last
  receipt holding, with the observation `sealed-after-interruption` on the receipt at
  `finalCount − 1` and no finding of its own; under `--ordinary-seals-only`, with the
  finding `sealed-after-interruption`, `{sessionId, status}`, `ok` false, and that
  observation not carried; and changes nothing else for the option, so a session a seal of
  §3's form anchors, and one no seal anchors, are reported as without it;
- reports, wherever a vector states observations, those §4 names, each once on the receipt,
  or for step 4's `session-removed` the session, it names: among them `session-open` on the last receipt of a session no seal closes whose
  receipts are whole, beside its `unregistered-session`.

`corpus/README.md` names the vectors that hold each. Neither changes what a receipt means
or what verification finds: a verifier that conformed before verifies every store as it
did. What changes is what it must report to answer to the corpus. One that reports no
observations, or that takes the option and ignores it, can disagree only with vectors that
state observations or run under the option. One that gives no verdict for a vector run
under the option, exiting non-zero as a verifier written before it does when it refuses an
option it does not know, disagrees with that vector, and the run goes on to the next. No
verdict for a vector run without the option is not an answer to it: the run stops there, as
it did before the option (`corpus/README.md`).

**Payload retention.** The store vectors of §1.3a state their observations, so a verifier
that does not report `artifact-not-retained` and `artifact-removed` disagrees with them. A
store vector may carry supplied bytes (`"suppliedArtifacts"`, `corpus/README.md`): the
process contract then passes `--artifacts <dir>` to the implementation's `verify`, after
`--ordinary-seals-only` where the vector gives both and before the store root, and passes
nothing in its place otherwise. No verdict for such a vector, as a verifier written before
the option gives, disagrees with that vector, and the run goes on to the next, as under
`--ordinary-seals-only`. A verifier written before §1.3a disagrees with the vectors whose
receipts carry `artifact: "not-retained"` or are named by a removal record and pass, and
agrees with the rest but one kind: it holds `artifact` to no form, so a receipt whose member
is not of its form or is on an action, its bytes in the store, is `ok` to it and `malformed` to
this version.

**A verdict by scope.** A store vector may give a scope identifier (`"scope"`,
`corpus/README.md`): the process contract then passes `--scope <identifier>` first, before
every other option, and the vector states the `cut` it expects, which the runner compares
whole; a vector without it expects no `cut`. No verdict for such a vector, as a verifier written
before the option gives, disagrees with that vector, and the run goes on to the next, as under
`--ordinary-seals-only`. A verifier written before it passed over a session that holds nothing
(§4, "A verdict by scope") names such a session unattributed: it disagrees with the vectors whose
cut counts sessions passed over, and agrees with those that pass none over.

**An export by scope read as one.** A store vector may give `"scopeExport": true`
(`corpus/README.md`): the process contract then passes `--scope-export` after `--scope` where
both are and before every other option, and the vector states the `scopeExport` it expects,
`{"operatorJournal": "checked" | "not-checked"}`, which the runner compares whole; a vector
without it expects no `scopeExport`. No verdict for such a vector disagrees with it, and the run
goes on to the next, as under `--ordinary-seals-only`. Such a vector may give
`"requireJournal": ["operator"]` too: the `v3-scope-export-projection-*` vectors hold an export's
projection of the operator journal (§3f), one that holds and one for each of its four findings.

**Removed sessions.** The store vectors of §1.3a's removed session state their observations,
so a verifier that does not report `session-removed` disagrees with those that observe one. A
verifier written before the records reads none of them and reports such a session
`sealed-session-missing`: it disagrees with the vectors whose record names the session, and
agrees with the rest.

The rows of `testdata/interruption-seal/cases.json`, which both readers in this repository
read, hold more of §3c over the same stores — a receipt taken away or torn after the seal,
a registry edited beside it — and are tests of those readers, not conformance.

The store vectors of §3b's walk are signed under the test seed and under two further
keys, the keys rotated to, whose seeds `corpus/README.md` states as it states the
test seed's; they are verified from `corpus/TEST-PUBLIC-KEY` alone, as a verifier
verifies a rotated store from the one key it pinned.

One question this specification does not settle, surfaced by building the
corpus and recorded in [`corpus/README.md`](corpus/README.md): the order of
findings, which is why they are compared as a multiset. The other question that
record raised — whether a receipt that fails verification is *required* to also
produce the `sequence-broken` that follows from its exclusion from the chain
reconstruction — is settled by §1.4: it is, and the vectors expect it.

The vectors are signed under a published test seed (`corpus/TEST-SEED`), which signs
nothing real and must never be used by a deployment; a witness statement is signed under
it too, since a witness signs with the gateway's seed (§8.3). Verification consumes only
public keys — `corpus/TEST-PUBLIC-KEY`, and the keys a witness vector supplies — so
running the corpus never hands the runner a secret, which is the same property receipt
version 2 gives a real verifier.

The version 3 store vectors live under `corpus/v3/stores/`. They are written
against §1.2a and §4 and are as frozen as the rest; `gateway conform` reads
both directories (`corpus/README.md`). A version 3 store vector may carry a
`decisionRecords` map beside `files`, materialized as the directory §4 step 6
names and handed to the implementation as the process contract's optional
fourth argument.

The witness vectors live under `corpus/witness/`, each a reading of §8.6: the trail being
verified, the keys supplied, statements files and a head file, and the answer expected — a
refusal by its reason, or findings compared as a set of names, and, for a reading with
none, what §8.6 says it reports. `gateway conform` reads them, and drives any other
implementation through the process contract's `witness` command (`corpus/README.md`). The
runner refuses a corpus holding an entry it does not read and a vector of a family it does
not know, so no family of vectors lands in the corpus unread.

Beside them, `corpus/witness-recovery/` holds a witness's own storage: its log, marks and
registrations, and what its start-up checks, its repair and its writer must do with them,
by `docs/adr/0013-checkpoint-witness.md` §4. No reader reads that storage, so these vectors
are not in the process contract: `gateway conform` runs them against this reference's
witness, and under `--impl` reads them and holds them to their form and their counts
without running them.

The removal key (§3i) has its vectors in `corpus/v3/stores/` (`v3-removal-key-*`,
`v3-session-retained-*`, `v3-session-removed-*`, and two `v3-cut-*`), under Ed25519 and P-256
removal and acknowledging keys, each run by both verifiers, and in `corpus/retention-permit/`: a
permit line and the acknowledgment beside it, the keys and window a statement lists and the seal
they name, with the finding a reader gives and the sentence it gives it with, and, where they
differ, what `gateway retain` answers when it reads the line as its permits file gives it.

## 8. The checkpoint witness

A **witness** is a gateway, run by a party other than a decision trail's operator, that
signs the judgment-pack runtime's audit checkpoints and serves what it signed to any
verifier who names the trail (`docs/adr/0013-checkpoint-witness.md`). What it signs is a
**witness statement**: a record of its own beside the seal (§3), not a receipt, under a
prefix of its own. Nothing a statement adds changes what a receipt, a seal or a registry
means, and no receipt verifier reads a statement.

What makes a gateway a witness is who holds its key, not its software. A gateway whose
key the trail's operator can use is no witness against that operator, and nothing in a
statement can show independence: the witness cannot know who runs it. A verifier decides
which witness keys it trusts, as it decides which time-stamping roots it trusts.

This section is normative for statement version 1: the checkpoint it covers (§8.1), its
members (§8.2), what its signature covers (§8.3), the key rule and the one equation a
reader holds a witness key and a signature to (§8.4), how statements chain per trail
(§8.5), how a reader reads a chain (§8.6) and within what bounds (§8.7), and what a
statement establishes (§8.8). The vectors under `corpus/witness/` hold each of these (§7).
The format and the reading are specified before the service, so that a reader written now
reads what a witness serves later. A witness's own storage — its log, its marks, its
registrations, the order in which it signs, keeps and publishes a statement, the checks it
makes before it starts and the repair they allow — is the witness's, not a reader's, and
is not specified here: `docs/adr/0013-checkpoint-witness.md` §4 states it, and this
reference keeps it in its core, on Unix, held to the vectors under `corpus/witness-recovery/`
(§7). `gateway witness verify --log <file> --public-key <file> [--marks <file>]` applies
those checks, all but the registrations, to a copy of a witness's log, and gives its
verdict in its JSON as `gateway verify` does (§5a.2): exit `0` whenever it reached one.
The service that answers submissions and serves statements is this reference's too: the
endpoints of §6, the configuration that makes a gateway a witness, and the witness's
operator's acts, `gateway witness register`, `retire` and `repair`, and, on a running witness,
`POST /witness/registrations` and `POST /witness/trails/{trail}/retirement` (§6, "Witness
endpoints").
A reader holds a statement to this section alone, whatever served it.

### 8.1 The witnessed checkpoint

The witness signs a checkpoint as `jpack audit checkpoint` prints it, carried as an object
of exactly four members, each once:

| Member | Form |
|---|---|
| `checkpointVersion` | the string `"1"` |
| `trail` | 32 lowercase hexadecimal characters: the trail's identity |
| `sequence` | an integer from 1 to 2⁵³−2: the record's line number in the trail |
| `recordDigest` | a digest (§1.2a): the SHA-256 of the record line's exact bytes, without its newline |

Its canonical form (§1.1) is the checkpoint line without its newline, byte for byte: the
member names are ASCII and already in code-point order, and the values are hex strings, a
fixed string and an integer below 2⁵³, so the canonical form is also the RFC 8785 form the
runtime prints. The bytes inside a statement's signing input are therefore the bytes a
holder's checkpoint file holds, and their SHA-256 is what a time stamp of the checkpoint
imprints. A witness accepts a submitted checkpoint line only in that form and never
re-encodes one. A verifier holding the trail recomputes the checkpoint for a sequence N
from the trail's line N: the SHA-256 of its exact bytes, without the newline, is
`recordDigest`, and its `trail` member is `trail`.

### 8.2 The statement

Every member is required, and the set is closed: a statement with a member not listed
here is malformed, because a new member is a new `witnessVersion`. (A receipt verifier
tolerates a member it does not know; a statement reader refuses one, so that a reader
unaware of a new version refuses rather than skips.)

| Member | Form | Meaning |
|---|---|---|
| `witnessVersion` | the string `"1"` | this format |
| `kind` | `"checkpoint"`, `"conflict"` or `"retirement"` | §8.5 |
| `checkpoint` | the object of §8.1 | for `"checkpoint"`, the checkpoint witnessed; for `"conflict"`, a checkpoint offered and refused; for `"retirement"`, the trail's latest witnessed checkpoint, repeated |
| `index` | an integer from 0 to 2⁵³−2 | this statement's place in the witness's chain for `checkpoint.trail` |
| `prevSignature` | `null`, or 128 lowercase hexadecimal characters | the `signature` of the statement at `index` − 1 for the same trail; `null` at index 0 (§8.5) |
| `witnessedAt` | `YYYY-MM-DDThh:mm:ssZ`, a digit where each letter but `T` and `Z` stands: UTC, whole seconds, the form `servedAt` takes (§6) | the witness's clock when it signed |
| `keyId` | 32 lowercase hexadecimal characters, derived as §1.2 derives it | the witness's key |
| `signature` | 128 lowercase hexadecimal characters, the 64 bytes of an Ed25519 signature | §8.3 |

A statement is read by its JSON value, under §1.1's grammar: whitespace, the order of
members and the escapes in a string are its spelling, not the statement, and a member name
given twice, a string that is not UTF-8 or a lone surrogate make it malformed. Each form is
held on the value read. An integer is spelled in digits alone, with no sign, fraction or
exponent — `-0`, `1.0` and `1e0` are not integers here, as they are not in a checkpoint's
`sequence` when the runtime reads one — and a string is held to its form as its escapes
decode. Two statements with the same canonical bytes are one statement.

`witnessedAt` is held to its form and to nothing else: a reader compares it with no clock
and with no other statement's. A witness never states a time earlier than the previous
statement's for the trail — it takes the later of its clock and that time — and that is the
witness's rule, which a reader does not check.

A statement at index 7 and sequence 120, its hexadecimal elided, as a witness serves it:

```
{"checkpoint":{"checkpointVersion":"1","recordDigest":"sha256:…","sequence":120,"trail":"…"},"index":7,"keyId":"…","kind":"checkpoint","prevSignature":"…","signature":"…","witnessVersion":"1","witnessedAt":"2026-10-04T12:00:00Z"}
```

With its hexadecimal in full it is 608 bytes. A witness serves every statement as one line,
its canonical form, ended by a newline.

### 8.3 What the signature covers

`signature` = Ed25519, under the gateway's signing seed (§5) — the seed that signs its
receipts and seals, so a statement's `keyId` is the gateway's own, and after a rotation
(§3b) the key rotated to — over
`"judgment-pack-gateway/witness/1:"` followed by `canon` of the statement with **its
top-level `signature` member removed and every other member retained**, the nested
`checkpoint` included. That is §1.2's rule: appending anything anywhere invalidates the
signature. The prefix is neither the receipt's nor the seal's, so none of the three can be
replayed as another. A party that wants the witness's role apart from its receipts runs a
second gateway with a seed of its own.

Every value of a statement that reads (§8.2) is an ASCII string, an integer below 2⁵³ or
`null`, so the signed bytes are exactly

```
judgment-pack-gateway/witness/1:{"checkpoint":{"checkpointVersion":"1","recordDigest":"<recordDigest>","sequence":<sequence>,"trail":"<trail>"},"index":<index>,"keyId":"<keyId>","kind":"<kind>","prevSignature":<null, or "<prevSignature>">,"witnessVersion":"1","witnessedAt":"<witnessedAt>"}
```

built from the values read, each integer in decimal digits. That is also their RFC 8785
form, so a reader without this gateway's `canon`, such as the runtime, builds them so.

### 8.4 The key rule and the equation

A reader never takes a witness key from a statement. It is given the keys it trusts, out
of band (§5) — or, for a key the witness's gateway rotated to, from a continuity
statement it followed from such a key (§3b, §8.5) — and holds each to the runtime's
public-key rule before it reads anything signed. 32 bytes are a key a reader may trust exactly when they are the canonical encoding
(RFC 8032 §5.1.2) of a point of the curve whose order does not divide 8. The encoding is
read as written, before anything reduces it: `y` is its low 255 bits, little-endian, and
its top bit is the sign of `x`. A key is refused when, taken in this order:

1. **it is not canonical** (`key-not-canonical`): `y` is p = 2²⁵⁵ − 19 or more, or `x` is 0
   (`y` is 1 or p − 1) and the sign bit is set. A lenient decoder, Go's `crypto/ed25519`
   among them, reads such an encoding as another key: `y` = p as `y` = 0, the all-zero key;
2. **it is of small order** (`key-small-order`): it is one of the eight points whose order
   divides 8, by their canonical encodings — every other encoding of them is refused by 1:

   ```
   0100000000000000000000000000000000000000000000000000000000000000
   ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
   0000000000000000000000000000000000000000000000000000000000000000
   0000000000000000000000000000000000000000000000000000000000000080
   26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
   26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85
   c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
   c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa
   ```

   Under such a key a signature can be made without a private key — for most messages, `R`
   a point of small order and `S` zero verify — and the all-zero key, a plausible
   placeholder, is one;
3. **it is no point** (`key-not-on-curve`): (`y`² − 1) / (d·`y`² + 1) has no square root
   modulo p, so nothing verifies under it.

A key of mixed order — a point of prime order plus one of small order — is not refused,
since its order does not divide 8, and no key a seed derives is refused. This is the rule
the runtime's guide writes down ("Record signatures, exactly") and holds every public key
it reads to, and the rule `requireSignedRecord` holds a runtime key to here (§1.2a).

A signature is 64 bytes: `R`, the first 32, and `S`, the last 32 read as a little-endian
integer. It verifies under a key's 32 bytes `A` over the signed bytes `M` (§8.3) exactly
when `S` is below L = 2²⁵² + 27742317777372353535851937790883648493 and the canonical
encoding of [`S`]B − [h]A is `R`, byte for byte, B being the base point and h the SHA-512
of `R` ‖ `A` ‖ `M` read as a little-endian integer and reduced modulo L. That is RFC 8032's
check without the cofactor and with a canonical scalar, as Go's `crypto/ed25519` verifies.
The cofactored check RFC 8032 §5.1.7 also allows, [8][`S`]B = [8]`R` + [8][h]A, accepts
more — an `R` with a part of small order, and, under a key of mixed order, a signature that
holds only up to that part — and is not used. `R` is not otherwise decoded: an encoding of
it that is not canonical never verifies, and one of a point of small order verifies when
the equation holds.

### 8.5 The chain

A witness keeps one chain of statements per trail. Along it:

- `index` runs from 0 with no gap, and each statement's `prevSignature` is the `signature`
  of the statement before it, `null` at index 0. The last statement therefore commits to
  every one before it, and a witness that drops, reorders or alters a statement it served
  breaks the chain for anyone who holds a later one.
- The sequences of its `checkpoint` statements strictly increase. Its **latest witnessed
  checkpoint** is its last `checkpoint` statement, and coverage is always stated by that
  one: a `conflict` at sequence 100 after a checkpoint at 200 does not move coverage back
  to 100.
- A **`conflict`** statement records that a submitter the witness allowed for the trail
  offered another `recordDigest` for a sequence at which the witness holds a `checkpoint`
  statement. The first such offer is the evidence, and there is at most one per sequence.
  Since a witness holds only sequences it signed, a conflict's sequence is at or below the
  latest `checkpoint` statement's before it, and that is what a reader checks of it. That
  the sequence was held, and that no sequence has two conflicts, are the witness's rules,
  which a reader does not check.
- A **`retirement`** statement is the last of its chain: the witness accepts nothing more
  for the trail, and keeps and serves the chain as before. Its `checkpoint` repeats the
  latest witnessed checkpoint, all four members, so it names the trail and pins where the
  chain ended; a chain with no `checkpoint` statement has nothing to retire.
- The witness's **head** for a trail is the chain's last statement, of any kind.

**A rotation.** When the witness's gateway rotates its key (§3b), the witness's chains go
on. For each trail, the first statement it signs after the rotation is at the next index,
names the last statement's `signature` as its `prevSignature`, and carries the key id of
the key rotated to: one chain, across the hop. This is not the new key of
`docs/adr/0013-checkpoint-witness.md` §4, rule 3, under which chains begin again at
index 0: a rotation is a succession the key rotated from signed. A reader (§8.6)
supplies the key rotated to beside the key it pinned, taking it only from continuity
statements it holds to §3b's walk from that key — the registry the witness's gateway
serves (§6) holds them — so that a key a walk refuses is never supplied; the reading is
unchanged, each statement checked under the key its `keyId` names among those
supplied. Such a reader holds no statement to the place of the hop: the holder of a
key rotated from can sign a statement it accepts at any index, and two statements at
one index that differ are still `witness-equivocation`. The witness's own checks — its
start-up checks and `gateway witness verify --registry <file>` — hold its log to the
walk: every statement under a key the walk reached, and none under a key it reached
before the key of a statement above it in the log, since after a rotation the witness
signs under the key rotated to alone; a statement that is not so is
`witness-signature-invalid`. Given a registry whose walk finds anything, `gateway
witness verify` refuses, `{"refused": <the walk's status>}`, before the log is read, and
a witness does not start.

A witness cannot check that a checkpoint extends the one before it: that needs the
records, which it never sees. A rewrite of a trail from sequence k on is caught by holding
the trail to an **earlier** statement whose sequence is k or above, which the rewritten
trail no longer matches — even when a later checkpoint of the rewritten trail was signed.
Whoever presents a chain can leave that statement out, so a chain is read from its first
statement and never late (§8.6), and the head, fetched from the witness, says how far the
chain reaches. The witness serves the latest statement it holds as the end of the chain,
not in place of it.

### 8.6 Reading a chain

A reading takes the identity of the trail being verified — for a reader holding the trail,
the `trail` its chained records carry; the witness keys the reader trusts, in an order; the
statements supplied, in files of statement lines; and, optionally, a **head** the reader
fetched from the witness, in a file of its own. A file's lines are its bytes up to each
`0x0A`, the piece after the last one included. A line that is empty, or holds only spaces,
tabs and carriage returns, is passed over; every other line is one statement as served
(§8.2), its surrounding JSON whitespace allowed. A head file holds exactly one statement
line.

Before any statement is read the reading is refused — no reading at all, never a reading
of part — by the first of these: more keys than §8.7 allows (`keys-over-bound`); a key the
key rule refuses, the keys taken in their order, with that key's reason (§8.4); the files
over §8.7's bound on bytes (`bytes-over-bound`); and the files over its bound on statements
(`statements-over-bound`). Otherwise:

1. **Each statement.** The statements of every file and the head are one set, whatever
   files they came in and in whatever order. Two with the same canonical bytes are one, and
   each statement is checked once, against, in this order: its form (§8.2), or
   **`witness-malformed`** — a head file of other than one statement line too; its
   signature, under the key its `keyId` names among those supplied, by §8.4's equation over
   §8.3's bytes, or **`witness-signature-invalid`**, a `keyId` that names no key supplied
   included; and its trail, which must be the trail being verified, or
   **`witness-trail-mismatch`**. A statement takes the first of these findings and no other.
   A statement that fails is never passed over, whatever it claims: it fails the reading.
2. **Equivocation.** Two statements that passed step 1, are of one index and differ are
   **`witness-equivocation`**: the witness signed two chains.
3. **The chain.** A set in which steps 1 and 2 found anything is not walked: the findings
   are those steps', and a hole a failed statement leaves is not reported. Otherwise the
   **chain** is the set, less a head whose index is more than one past the index of every
   other statement of the set. Taken in index order, it must begin at index 0 with
   `prevSignature` `null` and hold every index from there to its highest, each
   `prevSignature` after the first the `signature` of the statement before; each
   `checkpoint` statement's sequence must exceed the latest `checkpoint` statement's before
   it; each `conflict` statement must have a `checkpoint` statement before it and a sequence
   at or below the latest one's; and a `retirement` statement must have a `checkpoint`
   statement before it, repeat the latest one's checkpoint, all four members, and be the
   chain's last. Otherwise **`witness-chain-broken`**. A set that begins late is never read
   from where it begins, and a set of no statement does not begin at index 0.
4. **The head.** A head left out of the chain in step 3 is **`witness-head-unreached`**: the
   statements supplied do not reach it. A head at an index the chain holds is the chain's
   statement at that index, by its signature, since step 2 found no other; a head one index
   past every other statement was walked in step 3 as the chain's last. The chain may run
   past the head: statements the witness signed after the reader's fetch, supplied from
   elsewhere, are checked like the rest.

A reading with any finding is credited nothing. A reading with none is **current** when a
head was supplied, as of the reader's fetch of it — a signature does not say when it was
fetched — and **historical** when none was: it ends at the highest statement supplied and
says nothing of any statement after it. It reports the chain's highest index, the head's
index, the latest witnessed checkpoint's index, sequence and `witnessedAt`, the sequence of
each `conflict` statement in index order, and whether the chain is retired;
`corpus/README.md` gives the form `gateway conform` compares.

A reader that holds the trail then holds each `checkpoint` statement's checkpoint against
it as a holder's checkpoint is held: line N's exact bytes against the statement for
sequence N. That comparison, continuing a reading in steps from a continuation the
reader's own earlier reading saved, the coverage a credited chain gives a trail, and the
sentences a report states, are the runtime's verifier's
(`docs/adr/0013-checkpoint-witness.md` §6), and are not specified here.

### 8.7 Bounds

One reading takes at most **16** keys; statement files and a head file of at most
**67108864 bytes** (64 MiB) together; and at most **110000** statements, counted as the
lines step 1 would read — every line of every file, the head file's included, that is not
passed over — before two copies of one statement are one. Over any of them the reading is
refused before any statement is checked (§8.6), and is never truncated. The bytes are
bounded first, by the files' sizes, before any file is read. The statements are then
counted as the files are split into lines, the statements files in their order and the
head file last, and the reading is refused at the first line past the bound, keeping and
reading none of the lines after it: a file of many short lines costs a reader no more than
110000 statements do. Each statement costs one Ed25519 verification, under the one key its
`keyId` names, so the work of a reading is bounded by its statement count. A chain longer
than one reading takes is read in steps, each continuing from what the step before saved,
which is the runtime's (§8.6): 110000 statements are about 30 hours of a witness taking 60
submissions a minute, and about 12 years at one an hour.

### 8.8 What a statement establishes, and what it does not

| | Establishes | Does not establish |
|---|---|---|
| A `checkpoint` statement, verified under a key the verifier trusts | the key's holder was given this checkpoint and signed it as statement `index` of its chain for the trail, and states that it did so at `witnessedAt` | that the checkpoint names a real record; that it extends the one before; that the submitter was the trail's operator; that `witnessedAt` is true; anything against a witness that colludes, or whose key is stolen |
| The same, held against a trail copy | lines 1 to its sequence are the lines that existed when the witness signed, if the witness is independent of the operator | anything after that sequence; that this is the project's only trail; that the records are true, or that every decision was recorded |
| A chain read from index 0, every statement present and linked, up to the signature of a head the reader fetched from the witness | the reader holds every statement of the chain that head commits to, as the witness signed them: none is missing, out of order or altered, and none starts late | that the head is still the witness's head after the fetch; that the witness signed no second chain for the trail, for another audience; that it will serve these tomorrow |
| The same chain read only as far as it was supplied, with no head | the same, up to the highest statement supplied | anything about statements after it: the reading is historical |
| A `conflict` statement | a submitter the witness allowed for the trail offered another record for a sequence the witness held | which of the two is the trail's; who that submitter was, beyond the witness's own registration |
| A `retirement` statement | the witness accepts no more statements for the trail, and the chain ends there | why; whether the trail's operator went on under another trail |

A witness learns of a trail its identity, the sequences submitted — so how many lines the
trail had at each submission — the record digests at those sequences, when, and the
submitter it registered; never a record's contents, pack, inputs or outcome. Its reads are
open to anyone who names a trail (§6), so anyone who holds one of a trail's checkpoints can
follow its continuing activity — its sequences, the time of each statement, every conflict
— for as long as the witness serves it.

Against the trail's operator, a chain read from its first statement and held against a
trail copy establishes that no record up to the latest checkpoint statement's sequence was
edited, removed, inserted or moved since the witness signed the first statement covering
it; a copy cut short below that sequence fails; and a rewrite from any sequence at or below
an earlier statement's fails at that statement. It does not establish:

- anything against a witness that colludes, or whose key is stolen: it can sign any
  checkpoint at any time it states, and a second chain for a trail for another audience.
  Two statements of one trail and one index that differ, both verifying, prove that it
  signed two chains; a statement someone kept that the chain served lacks shows a second
  chain to whoever holds both. One witness gives no protection against collusion;
- who submitted: the witness cannot tell the trail's operator from a holder of the
  operator's credential, and a verifier cannot either. A credential stolen can have a
  checkpoint signed at a sequence no honest checkpoint will exceed, and that statement
  stays in the chain: the trail is then retired, not repaired;
- anything about an operator who stops submitting, about records after the latest
  checkpoint statement, or about a trail rewritten before its first submission;
- that the trail is the project's only one: a verifier must hold the trail identities it
  expects;
- that the witness keeps what it signed: a witness that loses or withholds its latest
  statements serves an older head that is internally consistent, and for a trail it holds
  nothing for it answers as for one never submitted. A statement of a higher index than the
  head served shows that the served view is not the whole one; it does not show whether the
  witness forgot or withholds;
- when anything happened: `witnessedAt` is the witness's clock, an upper bound on when it
  held the checkpoint as it states it, under no certificate policy, and it says nothing of
  when a record was made.

## 9. Descriptor-snapshot provenance

A version-3 acquisition of shape `mcp` may carry `descriptorProvenance`, an
object with exactly three string members: `snapshot` and `statement`, each a
`sha256:` digest, and `binding`, a binding reference (`name@sha256:<64 lowercase
hex>`, with a nonempty name containing neither slash, backslash nor `@`, and not
`.` or `..`). Its presence on another acquisition shape is malformed. Absence
preserves the historical receipt's meaning: it makes no descriptor-provenance
claim. Receipt version and signing domain remain unchanged. An older verifier
that ignores this member does not establish this section's property.

The snapshot and statement are retained in the store's ordinary artifact space,
each under the SHA-256 of its exact bytes. The snapshot is at most 327680 bytes;
the statement at most 16384 bytes. The statement is canonical JSON, with exactly
these members:

| Member | Form |
| --- | --- |
| `statementVersion` | string `"1"` |
| `authority` | string, the receipt authority |
| `keyId` | 32 lowercase hexadecimal characters |
| `source` | string, the receipt source |
| `binding` | the binding reference above |
| `snapshot` | the snapshot digest above |
| `endpoint` | string: empty for a local server, otherwise a remote endpoint of §1.2a |
| `capturedAt` | valid RFC 3339 UTC timestamp, exactly `YYYY-MM-DDTHH:MM:SSZ` |
| `signature` | 128 lowercase hexadecimal characters |

The signature is Ed25519 over UTF-8
`judgment-pack-gateway/descriptor-statement/1:` followed by the canonical object
with only its top-level `signature` removed. The statement's key must be among
the registry's reached keys, no later in that walk than the receipt's key. A statement a P-256 key
signs holds `alg` beside the members above, signed with them, and verifies, by ES256, only under a
reached key of that algorithm (§1.5).

After §1.4's artifact checks, a receipt with this member undergoes two further
checks, in order. If either referenced artifact is absent, unreadable, not a
regular file or beyond its bound, its status is
`descriptor-provenance-missing`. Otherwise its status is
`descriptor-provenance-mismatch` if either exact-byte digest differs, the
statement is not canonical or has another form, its signature fails, its
authority/source/binding/snapshot differs from the receipt's corresponding
values, or its nonempty endpoint differs from the acquisition endpoint. When
the acquisition carries `transport` `"http"` (a remote server, §1.2a), the
statement's endpoint must be nonempty and equal to the acquisition endpoint: an
empty endpoint records a local capture and does not cover a remote acquisition.
All
these checks must succeed for the receipt's ladder status to be `ok`. These
statuses affect session and registry verification as any other failed receipt
does. The verifier does not reinterpret the snapshot's tool schemas.

Registration signs only a validated capture, recording its reported endpoint,
capture time, binding and operation's source name. It durably retains both
artifacts before publishing the configuration that names them. Acquisition uses
the operator-pinned reference, never a reference supplied by the adapter or the
caller, and refuses a missing or invalid statement before starting the source.
A recapture with changed snapshot bytes has a new snapshot digest and statement.
Unreferenced artifacts left by an interrupted registration authorize nothing.

This testifies to the descriptors reported at capture and the operator's pinned
binding. It does not establish the server's honesty, the descriptors' truth,
the capture clock's accuracy, or that the server's external state is unchanged.

**As a command.** `gateway verify-capture --config <engine.json> --source <platform>/<operation>
--snapshot <file> --statement <file> [--registry <file>] [--json]` holds a capture kept as two files
to the check a gateway's start makes of a source's retained capture, without starting the gateway
(#691). The source is one the configuration derives with a pinned statement (`descriptorStatements`);
any other is refused as `source-not-pinned`. Then, in order, stopping at the first failure: each file
is there and within its bound above (`snapshot-missing`, `statement-missing`); its exact-byte
digest is the one the configuration pins for the source, `operationDescriptors` (or `descriptors`
for a binding without owner declarations) and `descriptorStatements` (`snapshot-not-pinned`,
`statement-not-pinned`); and the statement holds to the checks above, for the source, the
configuration's authority, the binding the platform pins and the source's endpoint
(`statement-form`, `statement-authority`, `statement-source`, `statement-binding`,
`statement-snapshot`, `statement-endpoint`), under a key the registry's walk reaches from the
configured key, `signingPublicKey` beside `signingKeyVersion` or else the seed's
(`statement-signature`). The two `-missing` reasons are the start's `descriptor-provenance-missing`,
the others but `source-not-pinned` its `descriptor-provenance-mismatch`. The registry is read from
the configuration's store, the filesystem kind's file or the PostgreSQL kind's rows in read-only
transactions holding no lease and no lock, or, given `--registry`, from that file (an export's
`registry`), the store then not opened. The command writes nothing to the store, the registry, a
journal or a file. A capture that verifies writes one line on standard output, `verified: source
<source>, snapshot <digest>, statement <digest>`; a refusal writes one line on standard error naming
the reason, the start's status and, where they differ, the digests compared, never a file's bytes.
With `--json` standard output is instead, for either verdict, one canonical JSON object on one line
with exactly the members `verdict` (`"verified"` or `"refused"`), `source`, `binding`, `snapshot`,
`statement`, `reason` and `status`: `binding` and `snapshot` as the verified statement names them and
`statement` the digest of its bytes, the form the configuration pins it in, each `null` for a
refusal; `reason` and `status` the refusal's, `null` for a capture that verifies, `status` `null`
too for `source-not-pinned`. The command exits 0 for a capture that verifies, 1 for a refusal, and 2,
writing no object, for a usage error or a check it cannot make: the configuration, the seed or the
registry unreadable, a snapshot or statement file that is there but is not a regular file or cannot
be read, or a walk that does not end at the configured key.

## 10. Connection grants

Spec RFC 0030 §5 (a Draft) proposes the connection grant: the standing provider authorization
behind a connection, held by a principal. This section states the record the reference keeps of
one, in the connection custody and never in the signer's store. It is not a receipt, it is not
signed, and it changes no receipt, seal, registry line or statement. Its design, the operator's
commands and the departures from the RFC are in
[docs/design/connection-grants.md](docs/design/connection-grants.md).

**The record, version 1.** One per connection of Google Drive, Gmail, Notion, Databricks and
Azure DevOps, with the members `connection`, `provider`, `owner` (a principal reference
`{"kind": "person" | "service", "issuer", "subject"}`, or `null`), `ownerHost` (a flat token, or
`null`), `scopes` (`required` and `granted`, sorted strings, `granted` `null` where the provider
does not report it; `used`, each `{"scope", "lastUsedAt"}`), `excess`, `wider`, `createdAt`, `lastUsedAt`,
`idleExpiry` (integer milliseconds, or `null`), `state` (`active`, `quarantined` or `revoked`,
the last terminal) and `revocation`. A time is UTC with exactly milliseconds. The record carries
no credential, no token, no token digest, no provider account and no content.

**The rules.**

1. A connection whose granted scopes include one that none of its operations declares is
   refused, `excess-scope` followed by the extra scopes: at connect, at a Google renewal that
   states it, and at each use. A scope admitted as wider than needed (Databricks' `all-apis`) is
   recorded in `wider` and reported, not refused.
2. A scope is used when a dispatched acquisition or action's operation declares it and it is
   granted; where none it declares is granted, a scope admitted as wider than needed that is
   documented to cover the operation (Databricks' `all-apis`, for a statement or a catalog
   listing, never a managed MCP server's call) is used instead. The report lists granted minus
   used.
3. Before each use of the credential of a grant with an owner (an acquisition, an action, a
   search, a connection test), the gateway reads the owner's standing from its issuing host. `removed` applies the operator's removal and refuses
   (`owner-removed`); any answer other than `current` or `removed`, and no answer, refuses
   (`owner-unknown`). A grant without an owner record is used as before and reported.
   An engine platform's operations, `<platform>/history`, `<platform>/live` and
   `<platform>/write`, take their tokens from the credentials files the configuration names,
   not from the custody. A **delegated** call is admitted under the connection grant its
   platform names (below): an action through `/act`, an acquisition through `/acquire`, and the
   read-back of a delegated key's uncertain action (§11.8), which runs `<platform>/live`. The
   custody admits it as it admits every use of its own credentials, with this rule's owner read
   and rules 1, 4 and 5, and records the use as rule 2 says but with no scope used, since the
   call's token is the platform's. A delegated action or acquisition on a platform that names no
   grant, or whose grant the custody holds no record of, is refused (`grant-unknown`). A
   custody that cannot be read, a custody program that cannot be run or does not answer, and an
   answer of any other form refuse (`grant-unreadable`): what could not be read is never taken
   for a grant that is not there. A read-back the grant does not admit, for any of these
   refusals, does not run, and its key stays uncertain (rule 7): it answers `409`
   `action-reconciliation-unavailable`, naming the refusal, with its uncertain record, and
   nothing is sent again or counted. An undelegated action or acquisition, and the read-back of
   an undelegated key, are the operator's own and use no grant, as before.
4. A grant with an idle expiry whose last use, or creation where it was never used, is at least
   that long before now is expired; equal is expired, and so is a time that cannot be read. It is
   revoked and refused (`grant-idle-expired`) at its next use of any kind.
5. Removing an owner revokes, or quarantines as the operator chooses, every grant it owns; revoke
   where neither is chosen. A quarantined grant keeps its credential and admits no call
   (`grant-quarantined`).
6. Revoking a grant deletes its credential, and asks the provider to revoke it where the provider
   offers a revocation endpoint (RFC 7009 for Google). Until the provider confirms, the record
   reports `provider-grant-may-persist`.
7. Revoking or quarantining a grant deletes no record of a pending action. An action that the
   grant would have read back stays `unknown` while the grant is revoked, quarantined or refused
   by its owner read (rule 3).
8. A customer MCP binding may declare its publisher: `{"kind": "registry" | "repository" |
   "domain", "name"}`, a domain being the registrable domain, never a host under it or on a shared
   platform. Its liveness is read at registration and on the operator's schedule, and
   kept beside the engine configuration under its lock, with its mode and owner: `maintained`,
   `unmaintained` (evidence of a lapse: deprecated, archived, expired, in redemption or pending
   deletion, or a domain its registry's RDAP service answers is not registered), `unverifiable` (a
   package or repository the public source does not show, or a top-level domain with no RDAP
   service), `unknown` or `undeclared`, with
   the time it was checked. No read follows a redirect that leaves HTTPS, and the npm and GitHub
   reads follow none; such a read is `unknown`. An unmaintained publisher is reported as
   `publisher-unmaintained`, an unverifiable one as `publisher-unverifiable`, which never
   refuses. An inconclusive reading (`unknown` or `unverifiable`) never replaces a conclusive one
   (`maintained` or `unmaintained`) of the same declared publisher (its kind and name, a
   repository's name compared without case): the conclusive state is kept and the failed read
   recorded beside it. Under the operator's `refuse` policy, an unmaintained publisher refuses
   the registration, each acquisition, and each action that would dispatch now (a first
   dispatch, a freed attempt, or an action with no key) of that binding, as does a record that
   cannot be read.
   A keyed request on a key that already has state is answered from what it holds: a completed
   key replays its retained answer, under either policy and whatever the record says. A read-back
   is an acquisition of the platform, run with its credential, so it is refused like any other:
   an uncertain key answers `action-reconciliation-unavailable`, naming the refusal, with its
   uncertain record, and no program runs. A first request the policy refuses has already reserved
   its key, and recorded its first scope if it sent `keyScope` (§1.2b): nothing was begun, and the
   key is its scope's once the policy allows. A registration whose name closely matches an
   integration the gateway ships, under another publisher, is flagged `name-lookalike`.

**The platform's grant** (`engineVersion` 16). A platform may name the custody connection its
delegated calls are admitted under, whichever of its operations a call runs, and whether or not it
sets `write: true`:

```json
"grant": {"provider": "azure-devops", "connection": "boards", "stateDir": "/var/lib/connections", "principal": "operator", "user": "engine-custody"}
```

`provider` is one of the providers above, `connection` the connection's name in custody (a flat
token), `stateDir` the custody's absolute root, `principal` the custody's principal, and `user`
the OS user the custody belongs to. The signer never reads the custody: for each delegated
action or acquisition it runs `gateway-connections` as `user`, with an empty environment and the
request `{"connection", "provider"}` on stdin, for at most 30 seconds each, twice: `--grants
check` before the admission read (§11.5), the grant's state alone (rules 1, 4 and 5, no owner
read and no record), answered `{"check": "pass", "connection", "provider", "version": 1}`; and,
once the admission read answers `admit`, `--grants admit`, the use with this rule's owner read,
answered `{"admission": "admit", "connection", "provider", "version": 1}`. A read-back makes no
admission read, and runs `--grants admit` alone before its program starts. A refusal is
`grants: <refusal>` on stderr with exit 1; each stream is bounded at 4096 bytes. Only the
refusals of rules 1, 3 (from `admit` alone), 4 and 5, `grant-revoked` and `grant-unknown` are
read as themselves,
and the requester is told the refusal's name and a fixed sentence, never the scopes or the
connection. `user` is never root, the signer's, the MCP server's or a platform's, whose adapters
would then read the custody's credentials.

## 11. Delegated authority

Spec RFC 0030 (a Draft) proposes how an agent acts for a person or a service: a signed, bounded
**delegation statement** from an *issuing host*, a credential bound to it, and an *enforcing host*
that admits each call under it. For a gateway source the gateway is the enforcing host. This
section states what the reference does as one, and every wire detail the RFC leaves open. The RFC
is a Draft and this is its first implementation, so the text below is normative for this gateway
and pre-commits nothing for the RFC. Where it departs from the RFC or defines what the RFC leaves
open, it says so (§11.10).

A gateway configured with no `delegation` (§11.2) behaves exactly as before: it answers no
delegation endpoint, admits no delegation credential, and mints every receipt byte for byte as
before. A call made under no delegation carries no `delegation` member and no `reconciler`
member, whatever the configuration.

### 11.1 The statement

A delegation statement is the RFC's §2 object, version `"1"`, with the forms its §2 states: the
canonical form is `canon` (§1.1); a digest is §1.2a's; a time is UTC with exactly milliseconds,
`YYYY-MM-DDTHH:MM:SS.sssZ`, of a date that exists; an opaque identifier is 32 lowercase
hexadecimal characters; a flat token is §3a's; a principal reference is
`{"kind": "person" | "service", "issuer", "subject"}` with `issuer` and `subject` non-empty
strings. Its signature is made over `"judgment-pack/delegation/1:"` followed by `canon` of the
statement with its top-level `signature` removed, under the issuing host's key: Ed25519, held to
§8.4's key rule and equation, with `keyId` derived from the key as §1.2 derives one; or, where the
statement holds `alg`, ES256 under a P-256 key, held to §1.5's key rule and its low-S rule, with
`keyId` derived from the key's compressed point as §1.5 derives one. Its digest is `"sha256:"` and
the hexadecimal SHA-256 of `canon` of the whole statement, `signature` included.

**A chain bound to one scope identifier** (spec RFC 0030, amendment of 2026-11-22, §2 *Binding a
chain to one scope identifier*; §3, clause 9). `scope` is `{"sources"}`, or, on a bound link,
`{"sources", "scopeId"}`, where `scopeId` is a scope identifier in §1.2a's form and never
`"unscoped"`; any other `scopeId`, and any other member of `scope`, is `malformed` (step 3). A link
without it is byte for byte what it was. Every link of a chain has the same binding, the root's:
an unbound child of a bound link, a bound child of an unbound one, and a child bound to another
scope identifier are `widened` (step 7). The **request check** (`scope-id-mismatch`) is made once
step 0 has resolved the chain and before step 8 and any admission read, and reads nothing, counts
nothing and dispatches nothing. It refuses a request that, under a bound chain, names no scope or
another than `scopeId`, or names one the issuing host's `scopeIds` (§11.2) does not list; and,
under an unbound chain, names any scope. On `/acquire` it is answered as a wrong scope, `400` with
`scope: the request's scope does not match the source's`, which names no scope identifier; on
`/act`, at the scope step (ADR-0054, step 8), at `refusedAt: "scope-identifier"` with the same
sentence (ADR-0054, decision 1, *Who may name it*): a delegated `/act` names a scope only under a
chain bound to it, on a write fixed to it, and its receipt carries `scope` and `scopeSalt` as every
scoped action's does. A read-back is not a request under the delegation and is not checked: it runs
in its action's admitted session with the action's scope, which the check held before the action was
admitted. The last case is also refused at binding (§11.3), as `scope-id-mismatch`, before step 8,
so no credential is bound to a chain every call would be refused under. A request that passes the
check reaches only that scope identifier's sources, and only where its subject's own entry in
`identity.callerScopes` grants it (§6); a source fixed to another scope identifier, or to none, is
refused as a wrong scope.

**ES256 statements** (spec RFC 0030, amendment of 2026-11-22, §2 *Signing with a P-256 key*). A
statement a P-256 key signs holds the top-level member `alg`, the string `"ES256"`, inside what is
signed and what is digested. A statement an Ed25519 key signs holds no `alg`, and is byte for byte
what it was, under the same prefix and the same digest. The gateway verifies each link by the
algorithm its `alg` names, Ed25519 where it holds none, under the key its `keyId` names among the
keys pinned for its `host` **with that algorithm** (§11.2), and never chooses the algorithm from a
key's length. An ES256 signature is `r||s`, each 32 bytes big-endian, as 128 lowercase hexadecimal
characters, and verifies exactly when 1 ≤ r ≤ n − 1, 1 ≤ s ≤ (n − 1)/2 and ECDSA verification
holds with SHA-256 over the signing input (§1.5): a high-S signature does not verify, and a
DER-encoded one is not of the form. A chain may mix the algorithms, link by link: each link is
verified at steps 4 and 5 by its own `alg` and `keyId`, root first, and the narrowing check compares
neither. Only a host whose keys pin a P-256 key, from engine configuration version 41, has ES256
links that verify; under any other configuration every ES256 link is `key-mismatch`.

A **chain** is a JSON array of one to five statements, root first. The gateway verifies a chain
by the RFC's steps 1 to 7, in order, stopping at the first failure; within a step the links are
taken root first:

| Step | Refusal | Condition, as this gateway reads it |
| --- | --- | --- |
| 1 | `malformed` | the chain is not an array of one to five objects, a value is outside the `canon` domain or a member name repeats anywhere in it, or a link lacks a string `delegationVersion` |
| 2 | `unsupported-version` | a link's `delegationVersion` is a string other than `"1"` |
| 3 | `malformed` | a link violates a structural constraint of version 1: a member missing or of another type or form; `scope.sources` empty or over 256 entries, out of order (by `audience.kind`, then `audience.name`, then `source`, each by code point) or repeating an `audience` and `source`; `tools` empty, over 256, out of code-point order or repeating; `effects` empty, outside the five effect classes, out of their strength order or repeating; `limits` over 16 names, a name other than `calls` or `x-` followed by a flat token, or a value that is not a non-negative integer; `expiresAt` not after `issuedAt`, or more than 24 hours after it; `parent` `null` with a `depth` other than `0`, or not `null` with a `depth` of `0`; `signature` not 128 lowercase hexadecimal characters, a DER-encoded ES256 signature among them; an `alg` that is not the string `"ES256"` (`"EdDSA"`, `"Ed25519"`, `"es256"` and a number among them); or `canon` of the link over 65536 bytes |
| 4 | `key-mismatch` | a link's `keyId` is not the `keyId` of a key the configuration pins for its `host` with the link's algorithm: ES256 where it holds `alg`, Ed25519 where it holds none. A key of the other algorithm is not that key, so an Ed25519-signed statement given `alg: "ES256"`, and an ES256 statement with its `alg` removed, are refused here |
| 5 | `signature-mismatch` | a link's signature does not verify under that key: by §8.4's equation for Ed25519; for ES256, by §1.5's rules, the low-S rule included |
| 6 | `chain-broken` | the RFC's narrowing clauses 0 to 3 fail: the root's `parent` is not `null` or its `depth` not `0`; a child's `parent` does not name its parent's `id` and digest; a child's `depth` is not its parent's plus one, or is over 4; a child's `host` is not its parent's |
| 7 | `widened` | the RFC's clauses 4 to 9 fail: a child's `sub` is not its parent's, member for member; its `issuedAt` is before its parent's or its `expiresAt` after its parent's; an entry of its scope has no entry of its parent's with the same `audience` and `source` whose `tools` and `effects` contain its own; such an entry lacks a limit name of the parent's entry or exceeds its value; or its parent's `mayDelegate` is not `true`; or its `scope.scopeId` is not its parent's, both absent or both the same bytes (clause 9) |

A member a link carries at its top level beside those of version 1 and `alg` is not refused by
steps 1 to 3: it is signed with the rest, as a receipt's unknown member is, so a member appended after
signing fails step 5. Every object within a link — `sub`, `act`, `act.software`, `scope`, an
entry, its `audience`, `parent` — holds exactly the members version 1 names, or step 3 refuses it.
Equality of two values is equality of their `canon` bytes.

### 11.2 Configuration

The engine configuration's `delegation` member (`engineVersion` 15) makes the gateway an
enforcing host. It requires `identity`, since an issuing host authenticates to the gateway by a
token from that issuer:

```json
"delegation": {
  "hosts": [
    {
      "host": "desk",
      "requester": "service:desk",
      "keys": [
        "<64 lowercase hexadecimal characters: an Ed25519 public key>",
        {"alg": "ES256", "key": "<66 lowercase hexadecimal characters: a P-256 compressed point, from engine configuration version 41>"}
      ],
      "admission": {"url": "https://desk.example/delegation/admission", "credential": "/etc/engine/desk-admission-token"}
    }
  ],
  "operators": ["operator:on-call"],
  "bearerReadOnly": false
}
```

- `hosts`: one entry per issuing host, at least one, `host` a flat token named once. `requester`
  is the subject of the issuing host's own token from the configured issuer: a request to a
  delegation endpoint (§11.3, §11.6) authenticates as that host only with a token the identity
  verifies whose subject is `requester`. `keys` are the host's pinned signing keys, at least one,
  each pinned with its algorithm and held to that algorithm's key rule when the configuration is
  loaded. A string of 64 lowercase hexadecimal characters is an Ed25519 key, held to §8.4's key
  rule, at every version. From engine configuration version 41, the object
  `{"alg": "ES256", "key": <66 lowercase hexadecimal characters>}`, with no other member, is a P-256
  key, its compressed point held to §1.5's key rule, as `retention.acknowledgedBy` lists one; a
  point that fails the rule is refused as `is not a sound P-256 public key`. A bare string of 66
  characters is refused, naming both forms, since its length would choose the algorithm; so is
  every other entry from version 41. Before version 41 the object is refused by name. A host may
  pin keys of both algorithms while it moves from one to the other, or of one. `scopeIds`, from
  engine configuration version 46, is optional: the scope identifiers the host's delegations may be bound to (§11.1), at
  least one, each in §1.2a's form, none `"unscoped"`, none repeated. Absent is none, so every bound
  chain of that host is refused. Before that version it is refused by name. `admission` is where the gateway reads the
  host's state (§11.5): `url` an `https://` URL, and `credential` an absolute path to a file
  holding the bearer credential the gateway presents there, read once at start. From engine
  version 47 (ADR-0058), `admission` also takes an
  optional `readVersion`, the string `"1"` or `"2"`: the version of every read the gateway sends
  that host (§11.5), absent being `"1"`. Any other value refuses the configuration, naming the
  host and the value; below version 47 the member is refused by name. It is read once at start,
  is never negotiated, and is never retried at another version.
- `operators`: optional, the subjects of the configured issuer that the gateway accepts as its
  operators for §11.8's sender table, none of them a host's `requester`. Absent is none.
- `bearerReadOnly`: optional, `false` when absent. `true` is the operator's acceptance of a
  credential with no sender constraint for a chain whose every entry admits only `pure`, `read`
  or `read-external` (RFC §2, open question 8). Posture reports it (§11.9).

### 11.3 Binding a credential

`POST /delegation/credential`, from the issuing host alone, binds a credential to a chain's leaf.
The request carries the host's token (`Authorization: Bearer`) and the body
`{"chain": [statement, ...], "software": <software>, "key": <JWK> | null}`, where `software` is
the run's software in the form of a statement's `act.software`, and `key` is the public key of
the run's proof-of-possession key pair as an RFC 7517 JSON Web Key: Ed25519
(`{"kty": "OKP", "crv": "Ed25519", "x"}`) or P-256 (`{"kty": "EC", "crv": "P-256", "x", "y"}`),
with no private member. The gateway, in order:

1. refuses a token the identity does not verify, or one whose subject is no host's `requester`
   (`401`);
2. verifies the chain by §11.1, and refuses a chain whose root's `host` is not the host the token
   authenticated (`host-unauthenticated`);
3. judges the RFC's step 8 at its own time (`not-yet-valid`, `expired`), refuses a leaf whose
   `act.software` is not `software` (`software-mismatch`), and makes an admission read naming no
   call (§11.5), which answers steps 9 and 10;
4. refuses a `null` key unless `bearerReadOnly` is set and every entry of every link admits only
   `pure`, `read` or `read-external` (`sender-constraint-required`).

It answers `200` with `{"credential", "tokenType", "expiresAt", "binding": {"id", "chain"}}`:
`credential` is `"jpd1_"` followed by the unpadded base64url of 32 random bytes; `tokenType` is
`"DPoP"`, or `"Bearer"` for a `null` key; `expiresAt` is the earlier of five minutes after the
binding and the leaf's `expiresAt`; `binding.id` is the leaf's `id` and `binding.chain` the
chain's digests. The gateway keeps the binding — the chain's bytes and digests, the software, the
key's RFC 7638 thumbprint and the expiry — in memory only, so a restart ends every credential and
the host binds another. A refusal is `403` with `{"error", "refusal"}`, `refusal` one of the names
above or of §11.1.

### 11.4 Presenting a credential

A run presents its credential on `/acquire` and `/act` as `Authorization: DPoP <credential>`
with an RFC 9449 proof in the `DPoP` header, or, for a credential bound with a `null` key, as
`Authorization: Bearer <credential>`. The proof is a compact JWS whose header has `typ`
`"dpop+jwt"`, `alg` `"EdDSA"` or `"ES256"` and the public `jwk`, and whose claims are `jti` (a
string of 1 to 256 bytes, not seen before while a proof of its `iat` could still be accepted), `htm` (the request's
method), `htu`, `iat` (within 60 seconds of the gateway's time either way) and `ath` (the unpadded
base64url SHA-256 of the credential). `htu` is `"http://"` or `"https://"`, the request's `Host`,
and the request's path, with no query and no fragment: the gateway serves plain HTTP, and may be
reached through a proxy that terminates TLS, so either scheme is read. Where the configuration
names `mcp.publicURL` (engine version 53), `/acquire`, and not `/act`, also accepts a proof whose
`htu` is exactly that URL, the one a client sends the MCP server's messages to, since the MCP server
relays a delegated call's proof unchanged; every other claim, and the one memory of `jti`s, are
the same for both URLs. A request may also carry the chain it believes it acts under as the body member
`delegation`; the gateway never admits on it, and refuses the call when its `canon` bytes are not
the bound chain's.

Step 0 refuses (`credential-mismatch`, answered `401` with `WWW-Authenticate: DPoP`) a credential
that is not bound at this gateway, has expired or was revoked (§11.6); a DPoP credential without a
proof that verifies, whose key's thumbprint is the bound one, and whose claims hold as above; a
bearer credential presented under `DPoP` or the reverse; and a request whose `delegation` member
is not the bound chain. A request carrying a `delegation` member with a token that is not a
delegation credential is refused the same way. The token's digest is the receipt's `tokenDigest`
(§11.7).

### 11.5 Admission

Every call presented with a credential is admitted **immediately before it is dispatched**: for
`/acquire`, after the session is admitted and before the source starts; for `/act`, after the
action-key lookup (§11.8) and before the dispatch marker (§1.2b) is created. A request that the
key lookup answers from retained evidence, sends to a read-back, or refuses, dispatches nothing
and is not admitted. The gateway has no approval pause of its own; every dispatch is admitted at
that point, after any wait for an action key's lock. For `/act` and `/acquire` alike, the
platform's connection grant (§10, rule 3) comes first: a delegated call on a platform that names
no grant is refused before the session is admitted; the custody's check of the grant's state is
made after the session is admitted and before step 0, so a grant not live is refused before the
issuing host is read and consumes nothing of the delegation's limits; and the custody's
admission, with its owner read, is made after the admission read answers `admit` (RFC 0030 §2): a
call steps 0 to 12 refuse reports that refusal, and one the owner read refuses is not dispatched
and leaves its count used, which fails closed. On a platform that names a grant, a call the
gateway's own part of step 11 refuses is not checked against the grant: a first keyed request
whose leaf excludes the write (§11.8), and any other `/acquire` or `/act` (for `/act`, one with no
`actionKey`, or one whose key holds a reservation in its scope). Each is refused as its admission
refuses it, which reads the issuing host, `out-of-scope` unless the host refuses it first, and
since it never dispatches, it uses no grant. On a platform that names no grant, every delegated
call is refused `grant-unknown` with no host read, these included, except the first keyed request
whose leaf excludes the write, which is refused as its admission refuses it. Admission applies, in
order, steps 0 to 7
(§11.4, §11.1), then:

| Step | Refusal | Condition |
| --- | --- | --- |
| 8 | `not-yet-valid`, then `expired` | at the gateway's time *t*, to the millisecond, some link has *t* before its `issuedAt` (the skew allowance is zero), or *t* at or after its `expiresAt` |
| 9, 10 | as the admission read answers | the issuing host's answer for its inventory, its record of issuing each link and its revocations |
| 11 | `out-of-scope` | the call is outside some link's scope, the first reason, in the order `source`, `tool`, `effect`, `limit-unknown`, `limit` |
| 12 | as the admission read answers | the subject's standing for the call |

**The call's scope.** The audience is `{"kind": "gateway", "name": <authority>}`. The source is
the gateway's source name (`<platform>/live`, `<platform>/write`, …). The tool is, for an
`/acquire` of an `mcp` source, the `tool` member of the request's arguments, and for `/act` the
request's `tool`; an acquisition of another shape names no tool and is out of scope with reason
`tool`. The effect is the effect the platform owner's taxonomy declares for that tool in the
binding (`docs/adr/0021-owner-taxonomy-binds-current-tool-approval.md`); a tool with no declared
effect is out of scope with reason `effect`, and the effect is never read from a request. This
gateway declares no source limit, so a limit name beginning `x-` is `limit-unknown`; `calls` is
the issuing host's, which answers it.

**The admission read** is a `POST` to the host's `admission.url` with
`Authorization: Bearer <admission credential>` and the `canon` body
`{"readVersion": "1", "host", "audience", "chain": [digest, ...], "call", "at"}`, where `call` is
`{"source", "tool", "effect", "count"}` or `null` for a binding (§11.3), and `at` is *t*. The read
is HTTPS only, follows no redirect, has 5 seconds, and takes only a `200` answer of at most 4096
bytes that the `canon` parser reads as exactly `{"admission": "admit"}`,
`{"admission": "refuse", "refusal": R}` with *R* one of `expired`, `agent-unregistered`,
`software-mismatch`, `not-issued`, `revoked`, `subject-mismatch` or `subject-unauthorized`, or
`{"admission": "refuse", "refusal": "out-of-scope", "reason": X}` with *X* one of step 11's
reasons, for a read that names a call. Anything else, no answer included, refuses the call as
`admission-unknown` (fail closed). `count` is `true` only on the admission immediately before a
dispatch whose steps 0 to 8 and the gateway's own part of step 11 hold, so the host counts each
dispatch once and a call out of scope consumes no budget. When the gateway's own part of step 11
fails, it still reads, with `count` `false`; a refusal of steps 8 to 10 the host answers, or a
read that cannot be made, is reported before the gateway's own, and the gateway's own before the
host's step 11 or 12. A lost answer to a counting read refuses
the call, which the host may already have counted: that fails closed.

**Version "2"** (spec RFC 0030 §2a; ADR-0058). For a host whose `admission.readVersion` is `"2"`,
every read carries `readVersion` `"2"`: the binding read with `call` `null`, the standing read
(§11.8), and the call read, whose `call` is `{"source", "tool", "effect", "count", "version",
"skills"}`. `version` is the `descriptorDigest` of the called tool's entry in the descriptor
snapshot the call's operation pins (the live operation's for `/acquire`, the write operation's for
`/act` and a dry run), read once at start from the pinned bytes, or `null` where the operation
pins no snapshot or one of a version holding none; it is never taken from the request. `skills` is
always `null`: the gateway does not observe what a run has loaded. Beside the three answers above,
such a read takes `{"admission": "refuse", "refusal": R}` with *R* `tool-version-refused` or
`skill-refused` for a read that names a call (step 12, reported after the gateway's own part of
step 11, as `subject-mismatch` is), and `{"refusal": "read-version-unsupported"}` or
`{"refusal": "read-malformed"}` for any read, reported where steps 8 to 10 are. Each refuses the
call, or at `POST /delegation/credential` the binding, under its own name; a step-12 refusal
answering a binding read is `admission-unknown`, and a standing read answered either form is
`standing-unknown`. A host at `"1"` is sent exactly the bodies above, and every one of these
answers is `admission-unknown` there. A refused read is never sent again at `"1"`, nor at any
version.

**Refusals** are answered `403` with `{"error", "refusal"}` (and `reason` for `out-of-scope`);
`/act` adds `"refusedAt": "delegation"`, or `"refusedAt": "grant"` for the grant's refusals.
Nothing is dispatched, retained or minted.

### 11.6 Revocation

`POST /delegation/revoke`, from an issuing host authenticated as in §11.3, with a body of exactly
one of `{"credential": <digest of the credential>}`, `{"delegation": <id>}` or
`{"agent": <id>}`, ends at once every live credential it names among those bound to chains that
host issued: the one credential, every
credential whose chain has a link of that `id`, or every credential whose chain has a link whose
`act.agent` is that agent. It answers `{"revoked": n}`. It is the second barrier the RFC's §4
rule 1 names: the first is the admission read, which every dispatch makes and which answers
`revoked` from the instant the host recorded the revocation. Neither changes the subject's own
access, and neither touches the action journal: a pending action key follows reconciliation
(§11.8).

### 11.7 Receipts

A receipt for a call dispatched under a delegation carries the signed top-level member
`delegation`:

| Member | Form | Meaning |
| --- | --- | --- |
| `id` | opaque identifier | the leaf's `id` |
| `host` | flat token | the issuing host |
| `actor` | opaque identifier | the leaf's `act.agent` |
| `subject` | principal reference | the chain's `sub` |
| `chain` | array of one to five digests | the chain's digests, root first |
| `admittedAt` | time, with milliseconds | *t* at the admission immediately before dispatch (§11.5) |

On such a receipt `caller.issuer` and `caller.subject` are `delegation.subject.issuer` and
`delegation.subject.subject`, and so are an action's `requester.issuer` and `requester.subject`;
`tokenDigest` is the digest of the delegation credential that dispatched the call, which the
gateway issued and not `caller.issuer`. `caller` is never `null` beside `delegation`.
`receiptVersion` stays `"3"` and the signing input is §1.2a's. A receipt of an action whose
dispatch marker was found without its answer (§1.2b) is the receipt of that dispatch: it carries
the `delegation` member, and the `tokenDigest` of the credential, that the marker recorded when
the dispatch was admitted, whoever's request found the marker. The finder dispatched nothing and
is not named on it; the read-back that follows names it in `reconciler`, and where no read-back
can run (`action-reconciliation-unavailable`), no receipt names it.

A read-back (§1.2b) of an action reserved under a delegation carries the signed top-level member
`reconciler`, `{"kind": "actor" | "subject" | "host" | "operator", "issuer", "subject"}`, the
sender as §11.8 authenticated it, and no `delegation` member: a read-back is not a call under the
delegation, and nothing counts it. Its `caller` is the reservation's subject pair, with the
`tokenDigest` of the token the sender presented. For the actor, `reconciler.issuer` is the
issuing host and `reconciler.subject` the agent's identifier.

**What a verifier checks.** At §1.4 order 1 a verifier that reads the members holds them to the
forms above (`subject` exactly a principal reference), and, as a stated exception to order 1
being structural, requires within the one
receipt that `caller` is not `null` and names `delegation.subject`'s issuer and subject, and that
an action's `requester` does too. It holds `reconciler` to its form, and requires that a receipt
carrying it be an acquisition that carries `acquisition.reconciliation`. A member of either object
beside those named is tolerated. §1.2b's resolution of a read-back already compares `caller` with
the action's `requester` by `issuer` and `subject` alone, which a read-back carrying `reconciler`
satisfies. A verifier written before these members tolerates both, as any signed member it does
not know, returns the status it returned before, and reads `caller` as naming the subject. It
does not see the actor, and it takes every read-back for the subject's own.

### 11.8 Action keys under a delegation

An action reserved under a delegation is scoped to the gateway's authority, the chain's `sub` —
`kind`, `issuer` and `subject` — the chain's **root actor** (the root's `act.agent`) and the
issuing host, whose identifiers an agent's are, and records that scope beside its intent
(`scope.json`). Neither the transport token, the delegation's `id`, the lease nor the worker is
in it, so a takeover under a new lease or a re-issued delegation for the same subject and root
actor finds the same reservation, and is answered from retained evidence, a freed attempt or the
read-back, never a new mutation. The actor's first reservation of a key, when its leaf names the
write, records the key's first scope (§1.2b) with this section's scope in it, and any request on the
key under another scope, another root actor or another subject, delegated or not, is refused as
`action-key-scope-conflict` before anything is reserved (RFC 0030 open question 9): a takeover that
changes the root actor or the subject finds the key taken, never a new reservation to send the write
again under. It is recorded for the subject as well, in a record that outlasts the first-scope
record's loss for another root actor of that subject. A reservation made under no delegation keeps
§1.2b's scope and rules.

A delegated request sends no `keyScope` (§1.2b): its scope is its chain's. It sends `reconcile` as
§1.2b describes. A sender other than the actor is compared with the first scope and never creates
a record or closes a key: where nothing was dispatched it is refused as `action-key-actor-only`,
unless its reconciling request finds a key the actor has closed and a first scope recorded for it.
Before closing a key it has not reserved, the actor is held to the same subject record.

A leaf that does not name the write's source and tool reaches nothing by its key and takes
nothing, whatever the journal holds and before any first scope is read: a reconciling request, or
one whose scope holds a reservation, is refused as `action-key-unauthenticated`, and any other as
its admission would be (§11.5), leaving no reservation, no record and no session, with no call
counted. The one exception to "reaches nothing": on a plain request it can tell whether its own
scope reserved a key it holds, by which of those two it is told.

A leaf that names the source and tool, and that its own scope check would still refuse (the effect,
or a limit this gateway does not know), could never dispatch. Its plain request, with no reservation
in its scope, is likewise refused as its admission would be and leaves nothing, so it cannot bind a
key to its content. For what the key lookup answers it is not held to the effect (spec #284 NC1): with
a reservation in its scope it reads what is there, and a reconciling request is answered as the
actor's is, closing a key if nothing has begun. A request the issuing host refuses at admission
does take the first scope and the reservation before it is refused, so it can deny a key: knowing
that needs a host read before anything is taken, holding a key needs no right to send under it, and
a first scope is no authorization (§1.2b).

The key grants nothing on its own. Every request on a delegated key authenticates its sender
against the reservation's scope before the journal is read:

| Sender | Authenticated by | Before revocation | After revocation |
| --- | --- | --- | --- |
| the run's actor | its credential (§11.4), steps 0 to 7, of a chain whose `sub` and root actor are the scope's; for a request the key lookup answers, the write's source and tool in the leaf's scope (spec #284 NC1), and for one the read-back answers, the read-back's source and tool as well (below) | evidence, read-back, freed attempt, first dispatch (each dispatch admitted, §11.5) | none: its credentials are ended, and a dispatch's admission answers `revoked` |
| the subject | a token the identity verifies whose issuer and subject are the scope's `sub`, and a standing read (below) answering `current` | evidence, read-back | evidence, read-back, unless removed |
| the issuing host | a token whose subject is the `requester` of the scope's host | evidence, read-back | evidence, read-back |
| an operator | a token whose subject is among `operators` | evidence, read-back | evidence, read-back |

A sender other than the actor names the scope it reaches in the `/act` body member
`reservation`, `{"sub": <principal reference>, "rootActor": <id>, "host": <flat token>}`; the
actor's scope is its chain's, and a `reservation` member it sends must equal it. Any other sender,
a credential bound to another scope, or a `reservation` naming a scope the sender does not
authenticate as, is refused as `action-key-unauthenticated` (`403`), which says nothing about the
reservation. A sender other than the actor never creates a reservation and never reaches a
dispatch: a key that names no reservation in the scope it authenticated against, or one under
which nothing was dispatched, is refused as `action-key-actor-only`. The exception is a key whose
first scope is another's, the first scope being compared first (§1.2b): if nothing was dispatched
in the scope the sender names, whether that scope holds no reservation or one under which nothing
was dispatched (a state a lost first-scope record leaves, as does a close that lost its first-scope
race), it is refused as `action-key-scope-conflict`; an entry there whose attempts are exhausted
answers `action-journal-exhausted`. That tells it a first scope exists and nothing of whose, and leaves
the journal as it was. The **standing read** (spec #284 NC5) is a `POST` to the host's
`admission.url`, as an admission read is, with the body
`{"readVersion": "1", "host", "audience", "standing": <principal reference>}` (`readVersion` `"2"`
for a host read at `"2"`, §11.5), answered `200` with
exactly `{"standing": "current"}` or `{"standing": "removed"}`; `removed` refuses as
`action-key-unauthenticated`, and anything else as `standing-unknown`.

**A scoped delegated action.** A sender other than the actor names the scope identifier of a key that
a delegated request made in a scope in the `/act` member `scope`, as the actor's request does; its
`reservation` is unchanged. It may name it only where all three hold: (a) the reservation's issuing
host lists it in its `scopeIds`; (b) the caller entry of the reservation's `sub` grants it (§6); and
(c) the sender's own token reaches it (§6), the issuing host's requester and an operator as well as the
subject. An operator whose token does not reach it is granted it in its caller entry first. The three
are held once the table has said, from the configuration alone, who the token is, and before the
subject's standing is read. Where any fails, the request is answered exactly as one naming a scope
identifier that exists nowhere: `400`, `refusedAt: "scope-identifier"`, with `/acquire`'s sentence.
Nothing of the standing, the issuing host, the session, the key or the journal is read. So a sender
learns nothing of a scope it does not reach. Where it does reach the scope (c), the issuing host's
requester or an operator can still tell from the answer whether (a) and (b) hold, that is whether
the subject's entry grants the scope. That is by design: the sender already reaches the scope, and
learns only whether the subject's entry grants it too. Under the request limits a sender whose
token reaches several scopes is charged step 8a's charge to the scope it is admitted to, once the
three are held and before the subject's standing is read, so a request over its share reads nothing
at the issuing host; it is charged once, and keeps the charge if its standing then refuses it. One
whose token reaches one scope alone is charged to that scope at step 3a. Either way it is counted by its own
token, in the one per-caller share its direct requests take in that scope. Admitted, the
sender reaches that identifier's sources alone (§6), and the key's namespace is the actor's, derived
as before. The table holds as written within that one scope: evidence and read-back only, never a
dispatch or a reservation; `action-key-actor-only`, `action-key-scope-conflict` and
`action-journal-exhausted` as above. A read-back answers no member the actor's own read-back of the key
does not, beyond `reconciler`. A sender that names no scope on a platform whose write source is fixed
to one, or names a scope on a platform of another scope or of none, is refused at the scope step with
its one sentence. A request is never answered about a scoped key as if it were of no scope. Nothing
recorded changes: `scope.json` and the first-scope record keep their three members. The delegated
caller still reconciles such a key under its bound chain (§11.1).

**The read-back.** A key the lookup finds uncertain is answered by its declared read-back, which
runs `<platform>/live` with the declared read tool, not the write's source (spec #291 L1). Once the
key is found uncertain, and before anything else of the read-back is asked -- the platform's grant,
its owner read, the publisher policy (§10, rules 3 and 8) -- the run's actor is held to that source
and tool: every link of its chain must pass step 11's `source` and `tool` conditions for them, as
for the write's. A link that excludes either is refused as `action-key-unauthenticated`, and no
read-back runs. A key is found uncertain also where the lookup finds a dispatch marker without its
answer, or where another request claims the attempt before this request's marker is created: such a
request still mints the uncertain receipt into its own session and records it as the key's, as any
request finding the marker does, but is refused `action-key-unauthenticated` and is not given it. A request whose own dispatch left the key uncertain, and only that one, is not refused,
since the write
may have been sent: where a link excludes either, no read-back runs, and the request answers `409`
`action-reconciliation-unavailable` with its uncertain record. A request answered from retained
evidence is not held to the read-back's source and tool. For every sender, the read-back is then a
use of the platform's grant (§10, rule 3), counted against no limit: a grant the custody does not
admit leaves the key uncertain.

A first dispatch, or a freed attempt, under a delegated key is the actor's alone and is admitted
by §11.5 with counting; the dispatch marker of attempt *n* (§1.2b) records the receipt's
`delegation` member and the digest of the dispatching credential as
`{"attempt": n, "delegation": …, "tokenDigest": …}`, so a receipt minted for a marker found
without its answer names the admission and the credential that dispatch was made under (§11.7),
and a marker that records either not refuses as `action-journal-invalid`.

### 11.9 Posture

A gateway with `delegation` adds three lines to its posture (`gateway posture`, `/posture`), in
this order: `delegation-narrowing`, `enforced`, saying that a delegation's scope is enforced by the
gateway before dispatch and that no platform's standing credential is narrowed — the gateway
enforces the narrowing, the platform does not; `delegation-sender-constraint`, `enforced` when
every credential is bound to a proof-of-possession key, `not-enforced` when `bearerReadOnly` admits
a bearer credential for a read-only chain; and `delegation-grants`, whether each platform a
delegated call can reach names the connection grant its delegated calls are admitted under (§10,
rule 3). A delegated call reaches a platform through its write source or a source of the `mcp`
shape, the calls that name a tool; a platform's other sources are not counted. The line is
`enforced` when at least one platform reached names a grant, its reason counting the platforms
that do; `not-applicable` when none does, or none is reached, since the delegation then serves no
call. Its reason names each platform reached that names no grant, sorted, at most five and the
rest counted, as refusing every delegated call `grant-unknown` until it names one: such a
platform is refused, never open, so the line is never `not-enforced`. Served to a caller that
does not reach every source, the line is judged over the sources it reaches (§6, `/posture`), so
a platform of another scope identifier is neither counted nor named. From engine version 47 a
fourth line follows, `delegation-read-version`, naming each issuing host with its
`admission.readVersion`: `enforced` when every host is read at `"2"`, so each is named the called
tool's descriptor digest, `partial` when some are, and `not-applicable` when none is (version `"1"`
is the default, not a protection turned off). Served to a caller that does not reach every source,
it names no host and counts the hosts at each version alone, since a host's name can say which
scope identifiers its delegations are bound to. Below version 47 the line is absent. Where some
issuing host names `scopeIds` and some write source is fixed to a scope identifier, a last line
follows, `delegation-scoped-reservation`, `enforced`, saying that a reservation sender names a scoped
delegated key's scope identifier only where §11.8's three conditions hold, and is otherwise refused as
for a scope identifier that exists nowhere; elsewhere it is absent. A gateway without `delegation`
reports none of these lines, and its posture is the one it was.

### 11.10 Definitions and departures

What this section defines where the RFC leaves it open, and where it departs from the RFC:

- **Credential.** The gateway mints an opaque credential of its own, kept in memory, rather than
  narrowing a platform's credential, which none of its platforms can do: the narrowing is
  gateway-enforced, and posture says so. The RFC permits this (RFC 8693 issuance is not required).
- **Sender constraint.** RFC 9449 (DPoP) only. RFC 8705 needs a TLS client certificate, and this
  gateway serves plain HTTP and terminates no TLS. `htu` is read with either scheme (§11.4).
- **Wire forms.** The credential, revocation and admission-read endpoints, their bodies and
  answers, the `delegation`, `reservation`, `keyScope` and `reconcile` request members, the `jpd1_`
  credential form, the `scope.json` journal record, the first-scope record, and the dispatch
  marker's `delegation` and `closed` members are this gateway's.
- **Statement.** Unknown members are left to the signature (§11.1); a lifetime over 24 hours and
  more than five links are refused at steps 3 and 1, enforcing the RFC's open-question bounds.
- **Scope.** Only `mcp` sources name a tool; the effect is the owner taxonomy's; no `x-` limit is
  declared.
- **Admission read.** It carries no grant owner (spec #284 NC2). A delegated `/act` or
  `/acquire` is admitted under its platform's connection grant (§10 rule 3), whose owner's
  standing the custody reads with its own owner read after the admission read answers `admit`, as
  the RFC orders a separate owner read, rather than having the admission read carry it. The
  read-back of a delegated key makes no admission read, and the custody's owner read comes before
  it runs. The answer names the first refusal of steps 8 to 12 the host finds; the gateway orders
  it with its own.
- **The actor row** also requires the write's source and tool in the leaf's scope for a request
  the key lookup answers (spec #284 NC1), and the read-back's source and tool for one the
  read-back answers (spec #291 L1); the subject row reads the subject's standing (spec #284 NC5).
- **Action-key scope.** The issuing host is part of a delegated key's scope beside the RFC's
  authority, subject and root actor, since an agent's identifier is its host's; and a key's first
  scope is recorded, for the key and for its subject, so that another root actor or another subject
  is refused (`action-key-scope-conflict`, open question 9) rather than given a reservation of its
  own. The RFC keeps scopes independent under another subject: a key is one write, so here they are not.
- **Undelegated takeovers** are held by §1.2b's first scope (#352), from the first request that
  sends `keyScope`.
- **Not built.** `delegation-unresolved` (the RFC's offline resolution of a receipt's chain
  against given statements), key rotation for an issuing host (open question 1), and revocation
  statements (open question 20).
