---
status: proposed
date: 2026-12-16
deciders: maintainer
---

# Isolate reusable HTTP connections inside the platform sandbox

## Context and problem statement

ADR-0024 starts one adapter per acquisition. Each invocation reads a credential,
hashes its executable and opens a connection. The connection is gone before
the next call. A long-lived process changes the lifetime of both credentials
and provider-controlled input in the platform account.

## Decision drivers

- A caller, scope or tenant must never inherit another's authenticated transport.
- Preserve one independently authorized request per acquisition, no transport
  replay, bounded cancellation, and the existing receipt and sandbox checks.
- Keep the signer free of provider credentials and provider networking.

## Considered options

- Retain one-shot adapters. This remains the default and compatibility path.
- Put a client in the signer. This violates the module and credential boundary.
- Opt into bounded adapter workers, isolated under the existing platform user.

## Decision outcome

Propose the third option only where all the following conditions can be proved.

1. Require authenticated, nondelegated calls. Partition by source, scope,
   binding digest, verified token digest (including issuer and subject), platform account,
   sandbox, executable and environment generation. Retire idle workers at key or platform reload, token expiry,
   idle timeout, shutdown or any framing error. In-flight calls retain their
   admitted deadline. Never pool them across reload or token expiry. Never reuse
   an unverified partition. Use the one-shot path before dispatch if unsupported.
2. Launch through the normal sandbox, user switch and anchored process group.
   Admit one active request per worker. Limit the total live workers and idle
   lifetime. Recheck the path, method, credential and trust inputs every call.
   Only the adapter reads the credential. Close connections on generation
   change before sending. Exclude token steps until their lifetimes can be
   independently enforced without caching an expired sealed token.
3. Use length-bounded request and response frames with a fresh correlation
   value. Validate status, size, optional metadata and envelope independently
   on each response. Never let a second frame answer a later caller. A timeout,
   overflow or protocol error kills and reaps the worker and refuses the call.
4. Disable implicit retries including stale pooled connections. A request
   that might have been sent must never be reissued. Test against a provider
   that closes a previously used connection after receiving the next request.
5. Count handshakes at the provider. Prove reuse for healthy calls and
   separation on each partition change. Exercise credential rotation, worker
   expiry, cancellation, shutdown, malformed responses and unavailable
   sandbox evidence. Verify all successful chains and check that every
   refusal leaves the receipt count unchanged.

### Consequences

Workers retain memory beyond one call. Independent material-decision review
must cover that lifetime and cleanup before adoption. The candidate keeps reuse off by default. Production qualification and review remain pending.

## More information

Gateway issue #725 and ADR-0024 section 3.
