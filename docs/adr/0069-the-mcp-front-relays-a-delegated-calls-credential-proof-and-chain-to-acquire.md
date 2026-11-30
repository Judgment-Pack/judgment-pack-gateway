---
status: proposed (gateway #639; the relay and the proof naming the front's URL decided on the issue, 2026-11-29; the headers, the bounds and the member's form chosen here)
date: 2026-11-29
deciders: maintainer
---

# The MCP front relays a delegated call's credential, proof and chain to /acquire, and decides nothing about them

> **Summary.**
>
> - On the streamable HTTP transport, a live tool's call may carry `Delegation-Authorization`
>   (`DPoP <credential>` or `Bearer <credential>`), `DPoP` (the proof) and `Delegation-Chain`
>   (the chain, unpadded base64url of its JSON), beside the bearer that admits it.
> - The front holds each to form and size, then forwards them to that call's one `/acquire`,
>   byte for byte: the credential as `Authorization`, the proof as `DPoP`, the chain as the
>   body's `delegation` member. The bearer is not sent on that forward.
> - A standard DPoP client makes the proof for the front's URL, which the operator writes as
>   `mcp.publicURL` (engine version 53). `/acquire`, and not `/act`, accepts a proof whose `htu`
>   is exactly that URL, beside one for its own URL. Every other claim and the one `jti` memory
>   are unchanged, so a proof is spent once, through the front or directly.
> - The front never makes, changes or re-signs a proof, and a proof for any other URL is
>   refused by `/acquire`.
> - Every check stays `/acquire`'s. Nothing is kept or reused. `/acquire`'s refusal, its `401`
>   included, is the call's error result.
> - One configuration member, `mcp.publicURL`, at engine version 53. No receipt change. stdio
>   carries no delegation.

## Context and problem statement

`gateway mcp` verifies the caller's bearer and forwards `Authorization: Bearer` and a body of its
own making to the signer's `/acquire` (`go/mcp.go`, `forward`). A delegated run presents a
credential, a DPoP proof and optionally its chain to `/acquire` (SPEC.md §11.4). The front drops
all three, so a run connecting through MCP cannot act under a delegation. The maintainer decided
on gateway #639 that the front carries them through to `/acquire`, which keeps every check
(signature, DPoP binding, admission read, scope binding), and that the front itself decides
nothing about delegations. Three things needed settling: where a client puts the values, what
the proof's `htu` and `htm` name when the front relays it, and what stops the front from adding,
dropping, changing or reusing a delegation.

## Decision drivers

- `/acquire` stays the one place a delegation is checked, in its order. The DPoP binding is
  widened by one URL alone, the operator's, and every other check is unchanged.
- A standard DPoP client sets `htu` to the URL it sends the request to. That is the front's URL,
  and the signer's `/acquire` URL may be unreachable or unknown to the client behind a load
  balancer.
- The front makes, changes and re-signs no proof and invents no delegation. A value from one
  request reaches no other call, transport session or caller.
- A call without the values is the call it was before, byte for byte.
- The front's admission does not weaken. Its bearer still admits every request, and its own
  bounds (64 KiB of headers, one mebibyte of message) are not raised.
- A refusal reaches the MCP client in the shape every signer refusal already takes, with no new
  detail.

## Considered options

- **Where the values travel:** (a) HTTP headers on the streamable HTTP transport; (b) the
  `tools/call` `_meta`, on both transports.
- **What the proof names:** (c) the `/acquire` request the front makes; (d) the front's own MCP
  URL, configured, with `/acquire` taught to accept it; (e) a proof the front makes or rewrites.
- **Who checks:** (f) `/acquire` alone, the front holding form and size; (g) the front
  pre-checking the proof or the chain.

## Decision outcome

Chosen: (a), (d) and (f), with (c) kept for a configuration without the member.

1. **Headers on the streamable HTTP transport (a).** A credential and its proof are HTTP
   authentication. SPEC.md §11.4 presents them as `Authorization` and `DPoP`. The protocol's
   authorization puts a credential in a header on this transport and never in the message. The
   front already reads its caller from a header, and ADR-0038 holds `_meta` to the receipt
   session alone, so (b) would move authentication into the message and into every host's logs
   of it. Each HTTP request carries one message, so one proof goes with one `/acquire`. The
   stdio transport carries none: it has no per-request header, and its one caller is fixed at
   start (the `ENGINE_TOKEN` it was given).

2. **The three headers and their bounds.**
   - `Delegation-Authorization`: the value the run would send to `/acquire` as `Authorization`,
     under `DPoP` or `Bearer`, naming a delegation credential (its `jpd1_` prefix). This keeps
     the header from carrying another bearer past the one the transport admitted. At most
     256 bytes, exactly once.
   - `DPoP`: at most once, 1 to 8192 bytes, `/acquire`'s own bound.
   - `Delegation-Chain`: at most once, at most 32 KiB encoded, unpadded base64url of one JSON
     value. The front checks it is one value so it cannot add a member to the body it is
     spliced into, and never decodes and re-encodes it.

   A proof or a chain without the credential is refused. So is a call carrying any of them
   where the configuration names no `delegation`: its signer would not read them, and the call
   would otherwise run under the bearer alone. Each refusal is the JSON-RPC error `-32602`,
   naming the header and not its value, with nothing forwarded. Only a live tool's `tools/call`
   reads the headers. `initialize`, `tools/list` and the seal tool are made under the bearer as
   before, and `/seal` reads no credential.

3. **The proof names the front's URL (d).** A standard DPoP client makes its proof for the URL
   it sends the request to: `htm` `POST`, and `htu` the front's URL. The operator writes that URL
   as `mcp.publicURL`, from engine version 53, exactly as clients write it behind any load
   balancer or proxy that terminates TLS. It is an absolute `https` URL, or an `http` URL of a
   loopback host, with a path and no user information, query or fragment, spelled as it parses: the host in lower case, and no port that is the scheme's default (`:443` for `https`, `:80` for `http`), since a client leaves it out of the `htu` it signs.
   The signer reads it from the same file. `/acquire` accepts a proof whose `htu` is exactly that
   URL, beside one for its own URL as before. `/act` does not, since the front forwards to
   `/acquire` alone. Every other claim is held as before: `htm` the request's method, `iat`
   within the window, `ath` the credential's digest, the key's thumbprint the credential's, and
   the signature.

   Accepting a second URL is safe only because of two things together:
   - **One `jti` memory serves both URLs.** A proof is spent once, whichever path reaches
     `/acquire` first, and a proof seen through the front cannot be spent again directly, nor the
     reverse. So capturing a proof at the front gains nothing that capturing it on its way to
     `/acquire` did not.

     That memory is one process's (the delegation service's `proofs`, in
     `delegation_credential.go`), and that is enough across several instances on one PostgreSQL
     database (ADR-0035) that share one `mcp.publicURL`. A delegated credential is held in the
     memory of the instance that bound it alone (ADR-0035 §5, SPEC §11.3), a proof names that
     credential by its `ath`, and any other instance refuses the credential as not live there
     before it reads the proof. So a proof can be spent at one instance only, and once there.
     (Amended 2026-11-30: an earlier text of this record said the once was per instance; it was
     not.)
   - **Every other binding is unchanged.** The proof still names this credential, this key, this
     method and this minute.

   The second URL is the operator's, the one the same resource is reached at, never one a request
   names. A proof for any other URL, the front's URL at `/act`, or an empty `htu` is refused at
   step 0 (`credential-mismatch`), and nothing starts.

   Without the member, `/acquire` accepts its own URL alone (c). A client of the front must then
   make its proof for `http://` followed by the signer's `listen` and `/acquire`, which the
   operator gives it. Option (e) would make the front a signer of proofs.

   **What an operator configures:** `mcp.publicURL`, the URL clients send MCP messages to; the
   `delegation` member, as before; and a bearer of the identity for each delegated run, which the
   front admits it under.

4. **`/acquire` checks everything (f).** The front verifies neither the credential nor the
   proof nor the chain, and reads no delegation state. A proof is single-use, so the front
   could not pre-check it without spending it (g). The forward sets `Authorization` to the
   credential's value and `DPoP` to the proof, byte for byte. The chain, when given, becomes
   the body's `delegation` member, byte for byte as the run encoded it, which `/acquire` holds
   to the bound chain and admits on nothing it says. The bearer is not sent on that forward,
   since `/acquire` reads one `Authorization`. `/acquire`'s step 0, the grant, the admission
   read and the scope binding run in its order. The receipt names the delegation and the
   credential's digest as a direct call's receipt does.

5. **No laundering.** The values are read from the one HTTP request that carried the message
   and passed down that call's path to its one forward. None is stored on the transport
   session or the server, and none reaches another call, transport session or caller. The
   front makes none, so without them the forward is exactly today's. The bearer still admits
   the request, and in a scoped front the tools a call may name are still the bearer's
   (ADR-0038). `/acquire` holds the delegated call to its chain's scope, so the front's reach
   can only narrow what the delegation allows.

6. **Refusals.** `/acquire`'s refusal reaches the client as the call's error result: `isError`
   with the session, the status and the signer's bounded reason, as every signer refusal does,
   and nothing more. A delegated call's `401` refuses the credential or its proof, not the
   bearer. It is therefore the call's error result rather than the transport's `401` with the
   front's `Bearer` challenge, which would send a conforming client to its authorization server
   for a bearer that is good. A `401` on a call without a delegation is the transport's, as
   before.

7. **One version.** `mcp.publicURL` is engine version 53's member, refused by name below it. The
   relay itself needs no member: the configuration's `delegation` member (engine version 15) is
   already the operator's opt-in to delegated calls, and the headers are read only when sent. A
   release before this one ignores them, and its call runs under the bearer. A gate would not
   change that, since an earlier release does not read the gate either. No receipt, verifier or
   corpus change. SPEC.md §11.4 names the second URL.

### Consequences

- Good, because a run reaches the engine's live tools through one MCP server under its
  delegation, receipted as over HTTP, with every check where it was.
- Good, because the front stays a client of the signer that holds no key, no credential and no
  state of a delegation.
- Good, because a standard DPoP client works unchanged where `mcp.publicURL` is configured.
- Bad, because `/acquire` accepts a second `htu`. The single-use `jti` and the unchanged
  bindings are what keep that safe, and a change to either reopens this record.
- Neutral, because the `jti` memory is per process and that suffices only while a credential is
  bound at one instance (ADR-0035 §5). If bindings ever move into the shared store, the `jti`
  memory must move with them, and this record is reopened.
- Bad, because without `mcp.publicURL` the client must know the signer's `/acquire` URL as the
  front reaches it.
- Bad, because a client pointed at a release before this one has its call run under the bearer,
  undelegated. It should check the receipt's `delegation` member, as a client already binds a
  receipt to what it meant to ask.
- Bad, because a delegated run through the front needs a bearer the front admits, which a run
  calling `/acquire` directly does not.
- Revisit when the signer is reached over TLS or at an address the run cannot be told, or when
  stdio carries a caller per call.

## More information

[docs/design/mcp-server.md](../design/mcp-server.md), "Delegated calls"; SPEC.md §11.4 and §11.5;
[ADR-0003](0003-a-fifth-process-speaks-mcp.md), amended by this record;
[ADR-0038](0038-the-mcp-server-on-platforms-fixed-to-a-scope-identifier.md), whose `_meta` rule
stands; `go/mcp_delegation.go`; `go/mcp_delegation_test.go`.
