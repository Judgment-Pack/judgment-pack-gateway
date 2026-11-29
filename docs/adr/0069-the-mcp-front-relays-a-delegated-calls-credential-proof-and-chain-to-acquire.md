---
status: proposed (gateway #639; the relay decided by the maintainer on the issue, 2026-11-29; the headers, the proof's binding and the bounds chosen here)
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
> - The run makes the proof for the `/acquire` request the front makes: `htm` `POST` and `htu`
>   `http://<listen>/acquire`. The front never makes, changes or re-signs a proof, and a proof
>   for any other URL is refused by `/acquire`.
> - Every check stays `/acquire`'s. Nothing is kept or reused. `/acquire`'s refusal, its `401`
>   included, is the call's error result.
> - No engine configuration version, no new configuration member, no receipt change. stdio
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

- `/acquire` stays the one place a delegation is checked, in its order, with every check
  unchanged. The DPoP binding in particular is not widened to accept a URL other than the
  request's own.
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
  request, with `/acquire` taught to accept it; (e) a proof the front makes or rewrites.
- **Who checks:** (f) `/acquire` alone, the front holding form and size; (g) the front
  pre-checking the proof or the chain.

## Decision outcome

Chosen: (a), (c) and (f).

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

3. **The proof names `/acquire` (c).** The run makes the proof for the request the front sends:
   `htm` `POST`, and `htu` `http://` followed by the configuration's `listen` and `/acquire`.
   The front sends that request to that address, and `/acquire` reads its `Host` and path as
   for any other request. `/acquire`'s step 0 refuses a proof made for the front's own URL, or
   any other (`credential-mismatch`), and nothing starts. Option (d) would widen `/acquire`'s
   binding to a URL it did not receive. That would make a proof for the front good at the
   signer whoever sent it, and the binding is what stops a proof being used somewhere else.
   Option (e) would make the front a signer of proofs. The client must therefore know the
   signer's `/acquire` URL as the front reaches it. The operator gives it with the credential.
   The front does not announce it.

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

7. **No version.** No configuration member is added, and the configuration's `delegation`
   member (engine version 15) is already the operator's opt-in to delegated calls. The headers
   are read only when sent. A release before this one ignores them, and its call runs under the
   bearer. A gate would not change that, since an earlier release does not read the gate
   either. No receipt, verifier or corpus change.

### Consequences

- Good, because a run reaches the engine's live tools through one MCP server under its
  delegation, receipted as over HTTP, with every check where it was.
- Good, because the front stays a client of the signer that holds no key, no credential and no
  state of a delegation.
- Bad, because the client must know the signer's `/acquire` URL as the front reaches it, an
  address inside the resource, to make its proof.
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
