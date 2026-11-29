---
status: accepted (autopilot; maintainer may revise)
date: 2026-11-29
deciders: maintainer
---

# A session and its holding instance named in headers

## Context and problem statement

On the PostgreSQL kind with several instances, a session is served by the instance that admitted
its first call. Another instance answers `409` (ADR-0035, option C, decision 7;
`go/open_sessions.go`, `refusalHeldElsewhere`). The session is named in the request body, which a
managed load balancer does not route on, and the `409` names no instance, so a front cannot send
the retry anywhere (#638). The maintainer kept the single-writer design and asked for affinity
that a front can route on.

## Decision drivers

- Nothing signed changes: receipts, seals, registry lines and verify-ts carry nothing new.
- No refusal is weakened. Every check of the body, the reach and the store runs as before.
- A caller of one scope learns nothing of another scope that it does not learn today (ADR-0041).
- The instance identifier is opaque and stable for the instance's run, never a host address.

## Considered options

- The request header: (a) one session-id header, held equal to the body's session where both name
  one; (b) the header as an alternative to the body's `session`; (c) the header from labelsVersion
  being the label.
- The instance identifier: (a) the instance's holder in the start lease, as drawn at its start;
  (b) a digest of it; (c) an operator-named identifier in the configuration.
- Gating: (a) none; (b) from engine configuration version 53.

## Decisions

1. **Headers.** `Gateway-Session` names a session id, on requests and on answers.
   `Gateway-Instance` names an instance: the holder on the `409`, and the answering instance on
   every answer that opens or continues a session, where instances serve one database beside
   one another.

2. **Answers.** Every `/acquire` or `/act` answered `200` names the session id its receipt carries
   (`receipt.sessionId`) in `Gateway-Session`. From labelsVersion (ADR-0051) that is the minted
   id, never the label. Where instances serve one database beside one another, the same answer
   names the answering instance, which now holds the session, in `Gateway-Instance`. That is the
   instance's holder in the start lease, as on the `409` (decision 5). So a front pairs the session
   with its backend from the answer alone, and can map a `409`'s holder to a backend from any
   earlier answer, without a table of sessions. The one-instance forms send no `Gateway-Instance`.
   A `/seal` answer closes the session and names neither, and neither does any other refusal.

3. **Requests, option (a).** `/acquire`, `/act` and `/seal` read `Gateway-Session`.
   - **Form.** The header must be sent once and be a session id (`^[A-Za-z0-9._-]{1,128}$`, §3a).
     Otherwise the request is refused `400` with one fixed sentence
     (`refusalSessionHeaderForm`) before its body is read. On `/act` that refusal is at the
     session step: `"refusedAt": "session"`.
   - **Match.** The session the header names must be the one the body names: before labelsVersion
     the body's `session`, byte for byte; from it, the id the label names in its namespace. A
     mismatch is refused `400` with one fixed sentence (`refusalSessionHeaderMismatch`). The
     sentence names neither session, so a caller learns nothing of a label's mapping: a label in
     use and an unused one get the same answer. Nothing is admitted, claimed, recorded, minted or
     run. A label's first call cannot name its id yet, so it carries no header, or it is refused.
   - **The body's session stays required.** A request with only the header (option b) is refused
     as a request with no `session` is refused today. The body is what every existing check
     reads, including the label lookup, the scope, the registry and the store. A second source for
     the same value would give a front a way to set a session that the caller never named.
     Option (c) would key a front's table on labels, which repeat across scopes.

4. **The order of checks.** On `/acquire`: the method, the token (`401`), the one-scope charge,
   then the header's form, then the body (members, delegation chain, `session`, `scope`, the
   several-scope charge). In the acquisition that follows, the checks run in this order:
   - `session`'s form;
   - the source and the caller's reach;
   - delegation, grant and provenance;
   - from labelsVersion, the label's lookup in the source's namespace;
   - **the header's match**;
   - the registry's seal, the admission and the series' claim (where a `409` arises);
   - the receipt sink;
   - the source.

   On `/seal`: the token, the one-scope charge, then the header's form, then the body. Before
   labelsVersion the match runs next, before anything is read. From labelsVersion it runs once
   the label is found in a namespace the caller reaches, and before the registry or the store.
   On `/act`: after the requester, the reach of writes, the storage step and the step-3a charge,
   the header's form runs, then the body. The match runs at the session step, after the label
   lookup and before the session's state is read. A front routes on the header alone. The
   gateway reads the header's form before the body, so a malformed header costs no body read.

5. **The 409, option (a).** The `409` of a session another live instance holds carries that
   instance's holder from the start lease in `Gateway-Instance`. The holder is the primary key
   of its `gateway.start_lease` row, `instance-` and 32 hexadecimal digits from 16 random bytes
   drawn at the instance's start (`go/store_pg_lease.go`). It is read in the same transaction
   that finds the session held (`claimSeries`, `seriesHolding`). Only after two instances take a
   session up at once is it read again, in the session's own scope, and if that read fails the
   `409` carries no header. The body's sentence is unchanged and still names no instance.
   - **What it reveals.** That two answers came from one instance or from two, and that an
     instance started again, which draws a new holder. A caller that sees several answers can
     count the instances it reaches. The holder is not a credential. Every fence and claim
     compares it in SQL under the instance's own login, so knowing it grants nothing. It names
     no host, address, port or configuration. An operator matches it to the row of
     `gateway.start_lease`, which `start-lease-held` already names to the operator.
   - **Why not (b) or (c).** A digest hides nothing the holder reveals, and it stops the operator
     from matching the header to the row directly. An operator-named identifier would be one
     more configuration member, and it would last across restarts, when the sessions with
     receipts it held do not.

6. **Scopes (ADR-0041).** Neither header discloses anything across scopes.
   - **`Gateway-Session`, and `Gateway-Instance` on a `200`,** answer only the caller's own
     session. A `200` is given only to a caller admitted into the session's scope, and names the
     id its receipt already carries and the instance that answered.
   - **The `409`** is answered only where the caller's reach holds the session's scope. On
     `/acquire`, `claimSeries` reads the source's own scope first. A series of another scope
     answers `seriesOfOtherScope`, refused `400` with no holder, and the source's scope is one
     the caller reaches, or the scope check refused first.
   - **On `/seal`,** a caller that does not reach every scope is checked against the session's
     stored scope first (`storedScope`). A session it does not reach is answered
     `no such session`, with no header, before the holder is read.
   - **The mismatch sentence** names nothing. A caller that does not reach a session learns
     neither that it is held nor by which instance
     (`go/caller_scopes_pg_test.go`).

7. **Gating, option (a).** No configuration member is added, and no admission reads one. The
   answers gain headers. The one new refusal is of a request form that did not exist, a
   mismatching `Gateway-Session`. Gated below version 53 it would be read and ignored, which
   would serve a call whose header and body disagree: a silent pass.

8. **What stays the same.** Receipts, seals, the registry, the key history, the journals'
   lines, `gateway verify`, verify-ts and every store vector are unchanged. A receipt's
   `sessionId` is what it was. The filesystem kind, with one instance, answers `Gateway-Session`
   and holds the request header as above, and never answers the `409`, so it never sends
   `Gateway-Instance`. The MCP endpoint is unchanged. Its sessions are named by the server and
   carried by the MCP transport's `Mcp-Session-Id`.

### Consequences

- Good, because a front can keep a session on its instance from the request header, and can
  route a `409`'s retry by the instance it names.
- Good, because a header and a body that disagree are refused, not served by whichever the
  front or the gateway reads.
- Good, because a front learns each backend's instance from the answers it passes. It needs no
  table of sessions to route a session or a `409`'s retry.
- Bad, because a caller can count the instances it reaches and see restarts, from its own answers
  as well as from a `409`.
- Revisit when sessions continue across instances (ADR-0035, option A).

## More information

- Issue #638; ADR-0035 (decision 7, amended here: the sentence still names no instance, the
  header does); ADR-0041; ADR-0051.
- SPEC.md §6, "Session headers"; `docs/postgresql-store.md`, "Several instances on one database".
- Code: `go/session_headers.go`, `go/open_sessions.go` (`sessionHeldElsewhere`),
  `go/store_pg_instances.go` (`claimSeries`, `seriesHolding`, `takenUpBy`), `go/serve.go`
  (`/acquire`, `/act`, `/seal`, `fail`), `go/session_labels.go` (`sealLabelled`), `go/act.go`.
- Tests: `go/session_headers_test.go`, `go/instances_pg_test.go`, `go/caller_scopes_pg_test.go`.
