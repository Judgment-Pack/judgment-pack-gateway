---
status: accepted
date: 2026-12-06
deciders: maintainer
---

# An operator log line for every refused request, from one closed code table

## Context and problem statement

A refusal is answered to the caller and, for some refusals, journaled (ADR-0059) or counted for
`/posture` (ADR-0057). An operator who watches the processes' stderr sees almost none of them.
A throttled source, a 401, a scope refusal and an unknown source answer the caller and leave
no line, and several of those answers carry no `code`, so even a caller's own logs cannot be
grouped by cause (#704). The MCP front makes it worse: most of its refusals are an HTTP 200
whose body is a JSON-RPC error or a tool result with `isError`, which a proxy's status counters
never see.

An operator needs one line per refused request, with a cause from a fixed list, on the stream
the operator already collects. The line must not become a second channel for what the caller
sent, must not slow or change an answer, and must stay bounded under a flood.

## Decision drivers

- Every refused request of a call route leaves exactly one line, at the signer and at the front,
  including a refusal carried by an HTTP 200.
- One closed list of codes, shared by the two roles, held to every refusal site by a test.
- Nothing a caller sent reaches the line unless the configuration holds the same value.
- The answer is written and flushed first; the line never delays or changes it.
- Bounded under a flood, with what was not written still counted.
- A configuration on an earlier version is answered and logged byte for byte as before.

## Considered options

1. **Lines from the existing diagnostic stream (`diagnosticStream`).** It is bounded, but its
   lines are free text, and the refusal sites build sentences from what the caller sent.
2. **Extend the refusal journal (ADR-0059).** It is signed, per scope, and only for refusals
   charged to one scope; an unauthenticated request or a gateway-wide limit is outside it.
3. **A new line, one JSON object per refusal, written from fixed members after the answer, from
   a closed table.** Chosen.

## Decision

### 1. The gate and the member

Engine configuration version `56` (`refusalLogVersion`) adds the top-level member
`refusalLog`, `true` or `false`, read by `gateway serve` and by `gateway mcp`. From 56 it is
`true` where absent: the line is on by default. `false` turns the lines off, and then no line or
summary of this record is written; the answer codes of section 7 follow the version alone, so a
caller sees the same answers whatever the member says. Below 56 the member is refused by name ("refusalLog is a version-56 member;
engineVersion N has no refusalLog"), and nothing new is written. `gateway serve` run from flags,
with no configuration, writes no line.

### 2. The line

One JSON object on its own line on the process's stderr (the signer's reports writer, the
front's diagnostic writer), with these members in this order, each written only where stated:

| member | value |
|---|---|
| `event` | `"refusal"` |
| `role` | `"signer"` or `"front"` |
| `route` | at the signer `/acquire`, `/act` or `/seal`; at the front the MCP method, only when it is one of `initialize`, `ping`, `tools/list`, `tools/call`, and absent otherwise |
| `status` | the HTTP status of the answer; at the front over HTTP the front's own status (200 for a JSON-RPC error or a tool result with `isError`); absent over stdio |
| `rpc` | front only, where the answer is a JSON-RPC error: its error number |
| `code` | a code of section 3 |
| `retryAfter` | only where the answer carries one: the `Retry-After` seconds, or the front's `retryAfterSeconds` |
| `source` | the source name, only where the configuration holds a source of that name (section 4) |
| `scope` | the scope identifier, only where the configuration fixes a platform to it (section 4) |

There is no timestamp: the existing stderr lines carry none, and the collector stamps them.
The members are written from fixed strings and integers; no member is a sentence. The signer
writes lines for its three call routes alone: the delegation host endpoints, the admission
route, the key and registry routes and any other path keep their answers and write no line.

### 3. The closed code table

This is the final list. A refusal site answers with exactly one of these codes, and no other
string is ever a `code` of the line. Existing answer codes keep their strings, including the
hyphenated `descriptor-snapshot-not-served`.

| code | role | the refusal sites it covers |
|---|---|---|
| `unauthenticated` | both | signer: the bearer or caller token refused (401) on `/acquire` and `/seal`; `/act` step `requester`. front: the bearer refused at the transport (401); the signer's 401 of the bearer, answered as the transport's |
| `delegation_refused` | signer | a delegation refusal of the chain itself (SPEC.md §11.5), the 401 `credential-mismatch` included; `/act` step `delegation` |
| `grant_refused` | signer | a refusal of the platform's connection grant; `/act` step `grant` |
| `action_key_refused` | signer | `/act` step `action-key` (403 and the key-state 409s) |
| `scope_refused` | both | signer: `scope: the request's scope does not match the source's` on `/acquire` and `/seal`; `/act` step `scope-identifier`. front: a tool whose source the caller's token does not reach (answered as an unknown tool) |
| `unknown_source` | signer | log only where the answer conflates it: a source the configuration does not hold, whether answered `unknown source` or, to a caller that does not reach every source, as `scope_refused` (ADR-0037) |
| `unknown_scope` | signer | a scope identifier no configured platform is fixed to; answered as `scope_refused`, but from engine version 60 answered to a caller granted it (ADR-0078) |
| `scope_revoked` | signer | answered from engine version 60 to a caller granted the scope alone: its scope was removed from the source, or a seal grace after the removal does not hold (ADR-0078) |
| `platform_refused` | signer | `/act` step `platform` |
| `unknown_tool` | both | signer: `/act` step `tool`. front: a tool name the table does not hold |
| `requester_not_listed` | signer | `/act` step `write-requesters` (403) |
| `session_refused` | signer | a session name or state refused, the `Gateway-Session` header's form and its match; `/act` step `session` |
| `session_held_elsewhere` | signer | another live instance holds the session (409) |
| `session_left_open` | signer | an interrupted session that is still open (400) |
| `session_handing_over` | signer | 503 with `Retry-After`: the session's holder is handing its sessions over and the call is sent again in the same session (ADR-0084; the signer sends it from engine version 66 with `storage.handOver`). The front relays it and does not resend |
| `trail_refused` | signer | the request's trail refused |
| `publisher_policy_refused` | signer | a publisher policy refused the acquisition |
| `evidence_refused` | signer | `/act` steps `decision`, `cites`, `approvals`, `record`, `consistency` |
| `policy_refused` | signer | `/act` steps `policy-bind`, `policy-signed`, `policy-packs`, `policy-reviewed`, `policy-outcome`, `policy-handoff`; from engine version 67 also `policy-approvals`, `policy-record-age` and `policy-record-used` ([ADR-0085](0085-a-signed-record-is-acted-on-once-within-its-age-and-a-policy-may-require-an-approval.md)) |
| `action_uncertain` | signer | `/act`: an earlier action's outcome is not known (409) |
| `action_held_elsewhere` | signer | `/act` step `action-key`: another instance whose row of the start lease is live holds the key's dispatch, within its bound (409 with `Retry-After`; [ADR-0086](0086-the-action-journal-on-the-postgresql-kind-is-insert-only-tables-behind-a-contract.md), decision 2). Answered only on the PostgreSQL kind, from the engine version that admits `write: true` there |
| `request_malformed` | signer | the body or a member of it refused for its form: members, session, source, arguments, trail, scope, snapshot; `/act` steps `arguments` and `dry-run` |
| `request_refused` | signer | any other 400 of `fail` that no class above names, and a refusal answer written with no code noted |
| `route_unsupported` | signer | `/act` steps `storage` (501) and `receipt-version` |
| `method_not_allowed` | both | signer: a method other than POST on a call route (404). front: GET or another method on the endpoint, a method other than GET on the metadata document (405) |
| `limit_reached` | signer | a request limit's 429: the gateway-wide cap, a caller's, a scope's; `/act` step `limit` |
| `limit_uncounted` | signer | a request the limiter could not count (500) |
| `admission_closed` | both | signer: 503, admission closed for maintenance. front: an acquisition refused at arrival or while it waited because admission is closed |
| `instance_stopping` | signer | 503 with `Retry-After`: the instance is stopping and another serves the call sent again |
| `not_serving` | signer | 503 with `Retry-After` while the start waits for the database's start lease |
| `source_throttled` | signer | the source's endpoint answered 429 or 503: that status and its `Retry-After` |
| `source_access_refused` | signer | the source's endpoint answered 401 or 403 (403) |
| `source_reference_expired` | signer | the source's endpoint answered 410 (410) |
| `dpop_nonce_required` | signer | the source asked for a DPoP nonce (400) |
| `source_failed` | signer | the source failed, did not finish in time, left its output open, exceeded the output bound or returned no canonical JSON value (400) |
| `receipt_not_forwarded` | signer | the receipt sink did not acknowledge a receipt, an action receipt or a seal (503) |
| `store_unavailable` | signer | the store could not be read or written for a reason that is not the caller's, so the call was refused before anything ran: a label or a session the store would not read, a label it would not record, a handed-over session's take-up line whose append failed or whose outcome is not known, so the instance does not continue the session (ADR-0084, decision 4, step 6) (503 with `Retry-After`); a store's refusal of what the caller sent stays the code it was |
| `descriptor-snapshot-not-served` | both | signer: the snapshot named is not served (409). front: the call's snapshot is not held (409 tool result) |
| `origin_refused` | front | an Origin not admitted (403) |
| `protocol_version_refused` | front | an `MCP-Protocol-Version` other than the one the front speaks (400) |
| `message_too_large` | front | a message over the bound (413; over stdio, the JSON-RPC error) |
| `message_unreadable` | front | a body that could not be read (400) |
| `message_malformed` | front | a message that does not parse or is not a request (JSON-RPC -32700 or -32600; HTTP 400 for an input that is neither a request nor accepted) |
| `transport_session_required` | front | no `Mcp-Session-Id` on a request that needs one (400) |
| `transport_session_unknown` | front | an unknown, expired or ended transport session (404) |
| `not_acceptable` | front | an `Accept` that does not admit JSON (406) |
| `sessions_full` | front | every transport session is open, or admission is closed, at initialize (503) |
| `lifecycle_refused` | front | a request before `initialize`, or a second `initialize` (-32600) |
| `method_not_found` | front | a method the front does not answer (-32601) |
| `params_invalid` | front | the params, `_meta`, the seal tool's arguments, the arguments' form, the delegation headers or the passthrough header refused (-32602) |
| `front_full` | front | the front's queue full at arrival, no forward slot within the wait, or the call ended before a slot was free |
| `call_rate_reached` | front | the session's calls per minute reached, with `retryAfter` |
| `snapshot_not_taken` | front | the signer refused the snapshot the front has in force: the two have not both taken the file |
| `outcome_unknown` | front | the signer's answer did not arrive, or was not a seal or an acquisition |
| `signer_refused` | front | a signer refusal relayed whose answer carries no code of this table |
| `front_identity_missing` | both | from 57 (ADR-0075), on `mcp.signer.listen`: the `Gateway-Front-Authorization` header absent, sent twice, empty, of another scheme or over the bound (401); the front answers it as a tool error, never the caller's challenge |
| `front_identity_refused` | both | from 57 (ADR-0075), on `mcp.signer.listen`: a front token that does not verify as the front's, or fails its subject, single-audience or lifetime check (401); the front answers it as a tool error, never the caller's challenge, and lets its token go |
| `front_route_not_served` | signer | from 57 (ADR-0075), on `mcp.signer.listen`: a method or path other than `POST /acquire` and `POST /seal` (404) |
| `front_identity_unavailable` | front | from 57 (ADR-0075), with `mcp.signer`: no identity token of the front's own could be had, so nothing was forwarded (503 in the tool error) |
| `front_dial_refused` | front | from 57 (ADR-0075), with `mcp.signer`: the name in `mcp.signer.url` resolved to a loopback or unspecified address, or to one of the front's own host, so nothing was forwarded (503 in the tool error) |

A relayed signer refusal is logged at the front under the signer's code when the signer's
answer carries one of this table, and `signer_refused` otherwise. The signer logs its own line
for the same request; the two roles' lines are read side by side, not added.

### 4. What is never logged

- A source's body or any byte of its answer, its error or its exit text.
- A token, a proof, a credential, a chain, or a header's value.
- A session name, a transport session id, a subject, an issuer, a caller or holder id, a key id.
- The arguments, the tool name a caller sent, the MCP method a caller sent outside the four.
- A digest the caller named (`descriptorSnapshot`, `_meta`).
- An error sentence, the request's path beyond the three routes, its query, its body.

`source` is logged only where the configuration holds a source of the name the request named
(at the front, the source the configuration derives for the tool); `scope` only where some
configured platform is fixed to the identifier the request named (at the front, the scope the
front itself forwards). A value the configuration does not hold is never logged: the member is
absent, and where that is the refusal, the code says so (`unknown_source`, `unknown_scope`).

### 5. After the answer

The line never stands between the answer and the caller:

- At the signer, the outermost handler keeps a refusal's answer (status 400 or more, up to
  64 KiB as the journal keeps one, written through past that), writes it with the
  `Content-Length` the server would have set, flushes it, and only then hands the line off.
  A flush the handler asks for writes the answer through at once. The order of the header lines
  on the wire may differ; the status, the header fields and the body do not.
- At the front over HTTP, the same handler keeps the answer of every request a refusal was
  noted for, 200s included. Over stdio, the line is handed off after the answer line is written
  and flushed.
- The hand-off is a send that never waits: a bounded queue (256 lines) and one writer goroutine
  per process. A slow, blocked or failing stderr fills the queue; what does not fit is counted
  (section 6) and the answer is not delayed or changed.

### 6. The bound

Each process writes at most 300 refusal lines in each 60-second window. A refusal past that, or
one that does not fit in the queue, is not written and is counted by its code. When a window
that counted any ends, one summary line is written:

```json
{"event":"refusal-summary","role":"signer","seconds":60,"notWritten":{"limit_reached":4120,"unauthenticated":7}}
```

with the codes in the table's order. A summary that does not fit in the queue is kept and added
to the next one. An instance that waits for the database's start lease answers `not_serving`
through the logger the service then takes, so the bound is one for the process across the
hand-over. At most 300 lines and one summary per minute: at the longest line (about 200
bytes), about 60 KB a minute per process.

With several scopes the bound is the process's, not a scope's: a flood under one scope can move
another scope's lines into the summary's counts. That is visible to the operator alone. The
line goes to the operator's stderr only; no answer, no `/posture` line, no journal, no header
and no timing a caller can see depends on it, so it creates no cross-scope oracle.

### 7. Answer-body codes (the second change)

From engine version 56, every refusal answer of `/acquire`, `/act` and `/seal` that carries no
`code` gains one: its site's code from section 3. The front's own refusal answers do too: its
HTTP refusal bodies and its tool results with `isError`, and it relays every signer code of the
table (before 56 it relays `session_held_elsewhere`, `session_left_open`,
`descriptor-snapshot-not-served` alone, and `dpop_nonce_required` with its nonce where the call
passed a proof).

- Existing codes keep their strings and their sites.
- The log-only distinctions are not answered: an answer conflated under ADR-0037 says
  `scope_refused` whatever the line says; `unknown_source` is answered only where the sentence
  already says `unknown source`; `unknown_scope` is never answered (but, from engine version 60,
  to a caller granted the scope it asks for, ADR-0078).
- A JSON-RPC error keeps its bytes: its `code` is the JSON-RPC number, and the table's code is
  in the line alone.
- The answer that refuses a snapshot the front has in force, which before 56 carries no code
  so that no caller re-lists on it (ADR-0073 §6), carries `snapshot_not_taken` from 56.
- The waiting answer of an instance that waits for the start lease gains `not_serving` from 56,
  and the limiter's 500 for a request it could not count gains `limit_uncounted`. The limiter's
  429 already carries `limit_reached`.
- At the front, the signer's 401 answered as the transport's carries `unauthenticated`.

The member is gated on the version, so a configuration on an earlier version is answered byte
for byte as before; an answer body gaining a member is an upgrade note of the release.

## Consequences

- An operator can alert on a code, count refusals by cause and see the front's 200 refusals.
- A caller from 56 can group its own refusals by `code`, the throttled source, the 401, the
  scope refusal and the unknown source included.
- The line is the first stderr line to name a configured scope identifier and a configured
  source; the other diagnostics, the journal's drop line (ADR-0059) among them, still name none.
  Where stderr reaches readers who should not see the scopes, `"refusalLog": false` turns the
  lines off.
- A refusal's answer is written once more through a kept buffer, as the journal's already is.
- Under a flood the lines stop at 300 a minute and the rest are counts: a burst's first lines
  name its causes, the summary its size.
- A new refusal site needs a code of the table, or a new code and an amendment to this record;
  the vocabulary test refuses one without.

## What is not established

- The line says nothing of who was refused. Correlating a line with a caller is the journal's
  (ADR-0059) and the receipt's work, not this one's.
- The lines are not signed, not durable and not shared between instances: they are what stderr
  keeps.
- The counts of a summary not yet written are lost at a stop.
- A signer refusal relayed by the front is two lines, one per role; nothing joins them.

## Tests

- Every refusal site is held to a code of the table by a source scan: no refusal is written in
  the routes, the limiter, the waiting answer or the front except through a coded writer, every
  code argument is a constant of the table, every `/act` step maps to one, and the table in the
  operator documentation is this one.
- Marker strings in every caller-controlled place (token, headers, session, source, scope,
  arguments, trail, digest, delegation, path query, MCP method and tool name, transport session)
  reach no stderr line, at the signer and at the front.
- The answer is flushed before the line is handed off, at the signer, at the front over HTTP and
  over stdio; a blocked stderr delays and changes no answer.
- The bound: lines past the cap are counted and summarised once per window, by code.
- The front writes a line for a JSON-RPC error and for a tool result with `isError`, both HTTP
  200.
- Below 56 the member is refused and nothing new is written or answered; `false` writes nothing.
- From 56 the four answers named in #704 carry their code; below 56 they carry none.

## Amendment (2026-12-22): an opt-in line for each acquisition (gateway #774)

`/posture`'s `timings` (#769) say where time goes in aggregate and cannot show one slow request.
Engine configuration version 68 (`acquisitionLogVersion`) adds the top-level member
`acquisitionLog`, `true` or `false`, `false` where absent, read by `gateway serve`; below 68 it
is refused by name. With it, each acquisition `/acquire` answers after its admission, answered or
refused, writes one line on the signer's stderr, `"event":"acquisition"`, in this record's style:

- members in a fixed order: `event`, `role` (`signer`), `route`, `status`, `code` (only where the
  status is 400 or more, from section 3's table, `request_refused` where none was noted),
  `source`, `scope`, `micros` (the acquisition's durations by the names of `timings`, only the
  stages it reached), `admissionTransactions`, `receiptTransactions`;
- `source` and `scope` under section 4's rule, the same noting, so nothing the configuration does
  not hold is written; everything section 4 never logs is never in this line either, the
  session's id and label among them;
- handed off as section 5 says, after the answer is written and outside every lock, by a send
  that never waits;
- bounded as section 6 says, by a logger of its own: its own queue of 256, its own 300 lines in
  each 60-second window and its own summary, `"event":"acquisition-summary"`, counting the
  answered first and then each code in the table's order. Neither line takes the other's room.

The reads before the source (the label's lookup, the registry read for a session the process
does not hold, the series' first claim) are attributed to their acquisition on the PostgreSQL
kind, through a view of the store that adds their connection waits and statements to it, and
`/posture`'s `timings` give them from 68 (`admissionConnectionWait`, `admissionStatements`,
`admissionTransactions`). Section 6's note holds: the line is the operator's alone and creates no
cross-scope oracle, since no answer, header or timing a caller sees depends on it.

Tests: the member at 67, at 68 absent, true, false and of another type; one line per admitted
acquisition with its members on an answer and on a refusal, none for a refusal before
admission, and no caller's value in any; no line, and the refusal lines byte for byte as before,
without the member; a hostile configured name escaped to one line; the bound counted in its own
summary with the refusal logger's budget untouched; a blocked stderr delays no answer; the reads
before the source on the PostgreSQL kind for a new labelled session.
