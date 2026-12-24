---
status: proposed
date: 2026-12-23
deciders: maintainer
---

# A caller that may acquire into a session reads its head, to learn whether a call whose answer was lost was made

## Context and problem statement

`/acquire` writes its receipt into the store before it answers. When the connection drops after the
write and before the answer arrives, the caller cannot tell whether the call was made. If it sends
the call again, the session may hold two receipts for one intent. If it does not, it may hold none.
Nothing the gateway serves today answers the question: `/registry` holds no count of an open
session, and `/verify` reads every session.

Gateway #778 (point 3) asks for a way out. The maintainer decided: "A lost answer: a caller holding
the session's credential can read the session's last receipt index and its digest. An idempotency key
on an acquisition is not built now."

The session's credential, today, is the caller's bearer token, its reach holding the session's scope
identifier (ADR-0037), and the session's label in that scope's namespace (ADR-0051). This record says
which caller may read the head, what it is told and why, how it is read with several instances on one
database, and what it does not tell.

## Decision drivers

- The read requires at least what an `/acquire` into the session requires. A caller who could not
  acquire into it is answered as a label with no session is answered: the same status, code, body,
  headers and refusal line, and nothing read. Nothing tells it whether a session of another scope
  exists.
- The answer is the store's, not one instance's memory: right at any instance, including one that does
  not hold the session.
- The read writes nothing, claims no series, takes no turn and takes nothing up.
- One bounded read: lookups by primary key, never the whole chain, within `storage.operationSeconds`.
- No new digest form. The chain already names its head.
- An older configuration is served exactly as before.

## Considered options

- **A read of the session's head, `POST /head`** (chosen).
- **An idempotency key on `/acquire`.** The caller names a key, and the gateway answers a repeated key
  with the receipt it already wrote. This answers the question directly, even with several callers in
  one session. But it adds a store table, a retention rule and a replay window to the hot path. The
  maintainer decided it is not built now.
- **The head from the instance's memory.** This is wrong at an instance that does not hold the session,
  and wrong after a take-up. Rejected.
- **`GET /sessions/{label}/head`.** A label in the path is written by every proxy and access log on
  the way. The session and the scope go in the body, as `/seal` reads them. Rejected.

## Decision outcome

Chosen option: "`POST /head`", because it answers the lost-answer question from what the store
holds, for exactly the callers who could make the call again, without touching the write path.

1. **Who may read.** The route admits a caller as `/seal` does, in `/seal`'s order. First the bearer
   token (`authenticate`): a token of another audience, a witness submitter's and the front's
   identity are refused `401` as `/acquire` refuses them. Then a caller of one scope is charged
   before the body. Then the `Gateway-Session` header's form, then the body `{session, scope}`
   (`scope` read only where some source is fixed to a scope identifier). Then the scope the request
   names, held to the caller's reach; a caller of several scopes is charged to it, or holds a
   gateway-wide slot where its reach does not hold it.

   Then `sessionHead` (`go/session_head.go`): a namespace the caller does not reach, and a
   namespace no source that `/acquire` reads from serves (a write source does not count), is
   answered `400` `{"code": "request_refused", "error": "no such session: <label>"}` with nothing
   read: not the labels, not the registry, not the store. A label with no session there gets the
   same answer, after its one label lookup in the caller's own namespace. A label there is held to
   the `Gateway-Session` header's session, where the header names one (`400` `session_refused`).

2. **What is returned.** `200` with `{"count", "headSignature", "state"}` and nothing else. The answer
   carries no session id, no payload, no arguments, no source names and neither `Gateway-Session` nor
   `Gateway-Instance`.
   - `count` is the number of receipts the store holds. The last index is `count − 1`.
   - `headSignature` is the `signature` member of the receipt at `count − 1`, or `null` where there
     is none.
   - `state` is `"open"`, `"sealed"` (a seal is in the registry, or this process sealed the
     session) or `"held-elsewhere"` (another live instance holds it).

   The digest is the one the chain already defines. A session's next receipt names it as
   `prevSignature`, and the seal, the hand-over record and both take-up lines name it as
   `headSignature` (SPEC.md §3, §3h). A caller compares it byte for byte with the `signature` of the
   receipt it last received. The signature is over the receipt's canonical form, so it commits to the
   whole receipt, and anyone who holds the receipt holds it already. No new form is introduced.

3. **How it is read.** The registry is read first, as `/acquire` reads it for a session it does not
   hold, with its wait for a pooled connection bounded by `storage.connectionWaitSeconds`. The store
   is read second. A seal is appended after a session's last receipt, so a session found sealed is
   never answered short of its final count.

   On the PostgreSQL kind, the store read is one `REPEATABLE READ READ ONLY` transaction of the
   session's scope view: entry probes by the entries' primary key with `pgProbeByKey` set, then the
   last entry's bytes, then the series' holder as `pgSeriesHolder` reads it. On the filesystem kind
   each probe is one `Lstat` of `<index>.json`, and the last entry is read as `getEntry` reads it.
   The probes double to the first index not there, then halve: at most about twice the count's
   logarithm of them (`searchCount`), never the series whole. The receipts of a session are named 0
   to the last with none missing, as a chained write keeps them.

   The last receipt is held to the session's id, to `callIndex = count − 1` and to the namespace's
   scope. A receipt of another scope is answered no such session, and any other mismatch is refused
   with `refusalHeadUnread`. A database failure, a deadline or a connection wait passed is `503`
   `store_unavailable` with `Retry-After: 1`.

4. **Several instances on one database.** The head is the store's at every instance. An instance that
   does not hold the session answers it with `state` `"held-elsewhere"` while the holder's row of the
   start lease is live, a holder that is handing over included. The transaction cannot write: no
   series is made or claimed, no turn is taken, and no take-up of ADR-0084 or ADR-0088 runs. A
   session whose holder's row has ended reads `"open"`. The next `/acquire` decides whether it is
   taken up.

   Once the PostgreSQL kind has found the database gone back (#740), the head is refused as `/seal`
   is: `503` `instance_stopping` with the lease's renewal interval as `Retry-After`, and no count.
   The store may then hold fewer receipts than one the caller holds, and a count read from it would
   tell the caller its call was not made. The refusal comes after the namespace checks, which read
   nothing, so a caller outside the namespace is answered `no such session` whatever the instance's
   state. It comes before the label lookup, so it says the same of every label in the namespace.
   The maintenance gate and the drain are not checked: a read mints nothing, and while an instance
   drains or stops, the head is still the store's.

5. **Limits and lines.** The route counts against the request limits as `/seal` does. A refusal writes
   the signer's refusal line, route `/head`, from `refusalLogVersion`. The route writes no
   acquisition line. The signed refusal journal does not list the route, and its format is
   unchanged. `mcp.signer.listen` does not serve it (`front_route_not_served`).

6. **Version.** From engine configuration version 69 (`headReadVersion`, an alias of
   `takeUpLeftOpenVersion` in `go/engine.go`). Below it, and from flags, the path is a route the
   gateway does not serve: the mux's `404`, and no refusal line.

### What it does not tell

- **Which call made the receipt.** With one caller in a session, a count one past the last one it saw
  is its call. With several callers in one session, the count also rises with the others' calls, and
  only an idempotency key would tell them apart.
- **The answer the call would have had.** A receipt the receipt sink has not acknowledged is counted,
  although its call would have been answered `503` `receipt_not_forwarded`. Reading the head
  redelivers nothing.
- **Anything but the head.** The read does not verify the chain (`gateway verify` does) and does not
  return the payload, the arguments or the source. A database owner who changes rows changes what it
  reads, as for every other read of the kind.

### Consequences

- Good, because a caller who lost an answer sends the call again only where it was not made, at any
  instance, without a new store table or a new digest.
- Good, because the read gives a caller no more than an `/acquire` into the same session would: the
  next receipt names `callIndex` and `prevSignature`.
- Bad, because a client must hold the last `signature` it saw to compare, and a session shared by
  several callers still needs a key to tell their calls apart.
- Revisit when an idempotency key on an acquisition is decided.

### Open

- A delegation credential (SPEC.md §11.4) is not admitted. The route takes a bearer token, as
  `/seal` does, so an agent that acquires under a credential alone cannot read the head. This is the
  more refusing choice.
- The MCP front does not relay the route, and its tools do not offer it.
- A session of a scope removed from the configuration is answered no such session, even within
  `removedScopeSealGrace`, where `/seal` may still seal it.

## More information

SPEC.md §6, the `/head` row and "Request limits"; `docs/design/engine-config.md`, "Reading a
session's head (ADR-0090; engine version 69)"; `docs/postgresql-store.md`, "A lost
answer"; code in `go/session_head.go`; tests in `go/session_head_test.go` and
`go/session_head_pg_test.go`. Related: ADR-0037 (caller scopes), ADR-0051 (labels), ADR-0057
(limits), ADR-0066 (session headers), ADR-0074 (refusal lines), ADR-0084 and ADR-0088 (take-up).
