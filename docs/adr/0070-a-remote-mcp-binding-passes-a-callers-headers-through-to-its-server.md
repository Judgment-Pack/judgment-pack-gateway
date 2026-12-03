---
status: accepted (autopilot; maintainer may revise)
date: 2026-12-03
deciders: maintainer
---

# A remote MCP binding passes up to two of a caller's headers through to its server

## Context and problem statement

A host that calls a remote MCP source through the MCP front cannot send a per-call credential to the
upstream (issue #663). The front forwards none of the client's headers (`go/mcp.go`, `forward`). The
adapter sends only the binding's fixed `server.headers`, which are on the command line, and its own
Authorization, which is the binding's bearer or, with ADR-0067's identity token, the gateway's own.

Example: an upstream `upstream-api` checks, on each call, an end user's short-lived token in
`X-Subject-Token`. It may also take a sender-constrained token with its RFC 9449 DPoP proof.

## Decision drivers

- The value is never on a command line, never in an environment a process listing shows, and never
  in a receipt, journal, diagnostic, refusal, `/posture` line or adapter stderr line.
- The front still requires the caller's verified bearer. A header never stands in for it.
- A header reaches the adapter only for a binding that names it. The front and the signer ignore a
  header the called binding does not name, whether another binding names it or none does, so a
  caller cannot probe other bindings' names.
- The gateway never makes, alters, checks or replays a proof. It carries bytes.
- A configuration without the member loads and runs byte for byte as before.

## Considered options

1. The front relays the header in the /acquire body, and the signer hands it to the adapter in an
   environment variable, as ADR-0060 hands the call reference.
2. The front relays it as a header of its /acquire request. The signer hands it to the adapter on
   stdin, beside the canonical arguments. Chosen.
3. A fixed header per binding, written by the operator, as `server.headers` is.

Option 1 puts the value in what the refusal journal commits to (ADR-0059: a salted hash over the
body bytes), and in `/proc/PID/environ`, which the platform user's other processes can read. The
sealed identity token is safe in the environment because it is sealed. This value is not sealed: the
signer has no seal key (ADR-0027). Option 3 does not carry a per-call value.

## Decision outcome

1. **The configuration.** From engine configuration version **54** (`passthroughHeaderVersion`, the
   v0.43.0 engine version), a remote mcp live operation's `server` may carry `passthroughHeaders`:
   one or two entries of `{"name", "upstreamName", "whenAbsent", "on"}`. Two covers a token and its
   DPoP proof, and every refusal and test can name each case. Under an earlier version, a binding
   naming the member is refused at load. The member is refused on a write or history operation, and
   on a server the adapter runs (`passthroughMatch`, `go/passthrough_header.go`). The engine must
   have an identity (decision 8).
2. **Names.** `name` is the client-side name, which the front and /acquire read. `upstreamName` is
   the name the adapter sends. Each is an RFC 9110 token of 1 to 64 bytes. No name is given twice,
   and no `upstreamName` is a `server.headers` name. `name` may not be a header the gateway reads for
   itself: Authorization, Proxy-Authorization, Cookie, DPoP, Delegation-Authorization,
   Delegation-Chain, Gateway-Session, Gateway-Instance, Origin, any `Mcp-*`, Forwarded, any
   `X-Forwarded-*`, X-Real-IP, Via, or the transport's (Connection, Transfer-Encoding, Host, TE,
   Trailer, Upgrade, Keep-Alive, Proxy-Connection, Expect). `upstreamName` may not be a header the
   adapter's client writes or a credential's (`reservedHeaders`, `adapters/mcp/remote.go:70`), nor
   one of the transport's just named, which the client drops or refuses. DPoP is allowed there.
3. **Absence.** With `whenAbsent: "refuse"`, a call without the header is refused at the front and at
   the signer before anything runs. With `"omit"`, the call is made without it.
4. **Request scope.** `on: "call"`, the default, sends the header on the one upstream POST that
   carries `tools/call` alone. `on: "session"` sends it on every request of that call's own upstream
   session (initialize, the initialized notification, tools/list, tools/call, the session's end),
   and on no other session's. An `upstreamName` of DPoP must be `"call"`: a proof is single-use.
   The upstream sees the binding's own bearer (the credentials member or the identity token) on
   every request. Under `"call"`, initialize and tools/list carry that bearer and not the caller's
   headers.
5. **Carriage.** The front relays each value byte for byte under its client-side name, as a header
   of its /acquire request, beside the caller's `Authorization` (`forward`). The refusal journal's
   commitment is over the body and does not cover headers (`refusalCommitment`,
   `go/refusal_journal.go:200`). The signer reads the client-side names that the admitted sources
   name. It hands the values to the adapter on stdin, in the request's `passthroughHeaders` member
   (`[{"name": UPSTREAM, "value": V}]`), beside the canonical arguments the receipt digests. The member is
   spliced in ahead of the canonical bytes, which stay byte for byte as they were, so the
   acquisition's statement and every commitment are those of a call that passes nothing
   (`withPassthrough`; a re-encoding would escape `<`, `>` and `&`). The adapter's command line carries the upstream names alone
   (`--passthrough-header` or `--passthrough-session-header`). A body that itself names
   `passthroughHeaders` in an mcp request's arguments is refused at the signer.
6. **Values.** Each value is 8 to 8192 bytes of visible ASCII (VCHAR, 0x21 to 0x7E) with no quote,
   no backslash and no comma. That is a strict subset of RFC 9110's field-value: no space, tab, CR, LF, NUL,
   other control or non-ASCII byte. A header given more than once, in several lines or several
   values, is refused; with no comma, two values a proxy folded into one line (`a,b`) are refused
   too. The form keeps the bytes an answer could repeat the value in equal to the
   bytes sent, so the refusal in decision 7 finds them.
7. **Never recorded.** No receipt member names a passthrough, configured or carried. The receipt of
   a call that carried values has the shape of one that carried none, and SPEC.md is unchanged. The
   adapter adds each value to its redaction secrets. Its client refuses an answer that repeats one,
   as written or as decoded, with the credential's fixed sentence (`Options.Secrets`,
   `adapters/mcphttp/client.go`). Every refusal names the header, never a value. A passthrough
   refusal is given no refusal-journal code, so it is not journaled.
8. **The caller.** A binding that names the member needs the engine's identity at load. The front
   then requires the caller's verified bearer as before (`go/mcp_http.go:80`), and /acquire
   authenticates it. A binding can require both: identity plus `whenAbsent: "refuse"`.
9. **DPoP.** The gateway never parses or validates a proof. The upstream does. Its `htu` is the
   binding's `server.url` exactly as configured: scheme, host and path, with no query or fragment
   (`EndpointProblem`). The receipt records that URL as the acquisition's endpoint. Its `htm` is
   POST: `tools/call` is one POST to that URL, with no rewrite (`post`, `adapters/mcphttp/client.go`).
   A client learns the URL from the tool's `tools/list` entry (decision 12), from the operator, or
   from the endpoint of an earlier receipt of that tool. The token passes unchanged, so its `ath` holds. The client-side name of a proof is never
   `DPoP`, which at the front is a delegated call's own proof (ADR-0069). The binding maps a name of
   its own, such as `X-Upstream-DPoP`, to upstream `DPoP`. So a delegation's proof and a passthrough
   proof cannot be confused.
10. **Nonce challenge.** A 401 to that tool call, carrying `WWW-Authenticate: DPoP
    error="use_dpop_nonce"` and one `DPoP-Nonce` of 1 to 256 NQCHAR bytes, is not retried. It is
    handed back as a failure whose text ends `DPoP-Nonce NONCE`, which the front returns as a tool
    error, so the client can make a new proof. The nonce travels whole, up to its 256 bytes: the
    adapter exits with status 11 and writes `{"dpopNonce":"NONCE"}` on stdout
    (`DPoPNonceStatus`); the signer reads that report, not the adapter's stderr, whose quoted text
    is bounded at 200 bytes (`source_dpop_nonce.go`), and /acquire answers 400 with code
    `dpop_nonce_required`, its sentence ending with the nonce, and a `dpopNonce` member. The front
    carries the code and `dpopNonce` into its tool error. A nonce is no secret, but it is in no
    receipt: a failed call mints none. For a binding with an identity token step this is not
    ADR-0067's "source refused the token", so the token is kept.
11. **A 401 to the caller's value.** The upstream's 401 to a request that carried a passthrough
    value cannot say which credential it refused, and the binding's token (an identity token, held
    by source and scope for every caller, `go/token_step.go`) must not be dropped for one caller's
    bad value. So such a 401 is the caller's: the adapter reports it as a failed source with the
    sentence `passthrough-refused: ...`, never ADR-0067's exit 5, and the signer keeps the token
    (`ErrPassthroughRefused`, `adapters/mcphttp/client.go`). Under `on: "call"` that is a 401 to a
    tools/call that carried a value. Under `on: "session"` the value is on every request, initialize
    included, so a 401 to any of them is the caller's. A 401 to a request that carried no value,
    such as initialize under `on: "call"` or a call whose `"omit"` header was absent, is the
    binding's as before (exit 5, the token dropped). A binding token the upstream truly stopped
    honouring is then replaced at its stated expiry, or by the next call that carries no value.
12. **The listing names it.** From v0.44.0, each `tools/list` entry of a tool whose binding passes
    headers through carries `_meta.passthrough`: `headers`, one `{name, upstreamName, whenAbsent,
    on}` per configured entry in configured order, and `url`, the binding's `server.url`. A client
    so learns which headers to send and the `htu` to make a proof for, without asking the operator.
    The url is the endpoint the tool's receipts already name, and a scoped caller is listed only
    the tools it reaches (ADR-0041), so the listing tells a caller nothing a call would not. It
    grants nothing and is no part of a receipt. Another tool's entry, and the seal tool's, carry no
    `passthrough` member, byte for byte as before.

### Answers to the review questions

- **Authorization toward the upstream.** The caller's bearer goes to the signer alone
  (`go/mcp.go`, `forward`). The adapter's client sets its own Authorization
  (`adapters/mcphttp/client.go`, `setHeaders`). Values pass byte for byte (tests).
- **Caches.** Nothing on the call path caches an answer. The front serves tools/list from the
  listing built at load (`go/mcp_scope.go:246`). The signer's token cache holds sealed tokens by
  source and scope (`go/token_step.go:644`), never a passthrough value. Each call runs its own
  adapter process (`runSourceUnder`, `go/serve.go:1893`).
- **Gateway-made calls.** The check, its probe, the descriptor capture, the token-only run and an
  action's read-back (`go/action_execution.go:351`) carry no value. The check and the capture are no
  call, so `whenAbsent` does not apply to them: they run and load as before. A read-back under
  `"refuse"` is refused, and under `"omit"` it is made without.
- **Retries.** The client follows no retry. The signer re-runs the adapter once on a seal it could
  not open (`go/token_step.go:858`), which is reported before any upstream request. Nothing persists
  stdin, so no journal or receipt replays a value.
- **Sessions.** One adapter process and one upstream session serve one call. The session ends with
  it, and a value is never kept past it.
- **Redirects.** Not followed by the front's client or the adapter's (`CheckRedirect`,
  `adapters/mcphttp/client.go:305`, `go/mcp.go:200`).
- **Restart.** The front's transport sessions are in memory. After a restart, a client's next
  request is answered 404 "no such session" (`go/mcp_http.go:132`), and it initializes again.
  Values live for one request.

### Consequences

- Good, because a per-user token and its proof reach the upstream, and neither is on a command line
  or in an environment, or recorded anywhere.
- Good, because a binding without the member, and an engine below version 54, are unchanged.
- Bad, because a client must send the header on each call. A front reached over stdio has no
  headers, so a `"refuse"` binding cannot be called that way.
- Bad, because an upstream that needs the caller's token on initialize must name it `"session"`.
- Bad, because a client must learn the upstream URL to make a proof (decision 9).
- Bad, because under `on: "session"` a binding token the upstream revoked early is kept until its
  stated expiry while every call carries a value (decision 11).

## More information

- Tests: `go/passthrough_header_test.go`, `adapters/mcp/passthrough_test.go`.
- [engine-config.md](../design/engine-config.md), "Passthrough headers (engine version 54)";
  [mcp-server.md](../design/mcp-server.md).
