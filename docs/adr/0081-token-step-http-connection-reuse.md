---
status: proposed
date: 2026-12-16
deciders: maintainer
---

# Bound token-step workers to trusted cache generations

## Context and problem statement

ADR-0079 excludes token steps until their lifetimes can be enforced independently.
The signer already holds sealed tokens and a trusted token-endpoint lifetime, while
only the adapter can open those seals and read the credential. Reusing a worker
must preserve that boundary and the existing one-read, no-replay contract.

## Decision drivers

- Preserve independently verified caller partitions and platform sandbox isolation.
- Refuse stale cache generations before dispatch without blocking unrelated scopes.
- Keep token plaintext and credential material inside the adapter.

## Considered options

- Retain the one-shot token-step path for all credentials.
- Infer worker identity or expiry from provider JWT claims without verification.
- Admit workers only against a trusted, current sealed-cache generation.

## Decision outcome

Propose the third option, partially superseding ADR-0079 decision 2's exclusion of
token steps, only from engine version 62. Versions through 61 retain the exclusion.
All other ADR-0079 requirements continue to apply, including Linux worker support,
nondelegated verified caller identity and expiry, sandbox checks, global worker
limits, serial exchanges, frame bounds, executable identity and no replay.

The binding must opt into `reuseConnections`. A sealed token is eligible only while
its current cache generation is retained, before the refresh margin. The refresh
deadline starts at the beginning of token acquisition and subtracts the existing
60-second margin from the endpoint's stated lifetime. Unknown lifetimes, short
lifetimes and requests that exhaust the margin use the one-shot path selected
before dispatch. An opaque token with a trusted endpoint lifetime is eligible;
provider JWT claims are never decoded to infer identity, audience or expiry.
Credential verification errors remain errors, rather than reuse ineligibility.

Worker partitions include the sealed-cache generation in addition to the existing
source, scope, filled request, binding, caller token digest, platform account,
resolved environment, sandbox and executable inputs. The verified caller token
digest binds its issuer, subject, audience and expiry without trusting provider
claims. Worker eligibility expires at the earlier of caller expiry and cache
refresh. Each dispatch checks eligibility again after obtaining a worker.

Refresh, token refusal, cache invalidation and platform removal retire the old
lease. Invalidation closes admission immediately without waiting for provider I/O.
A dispatch admitted before invalidation may complete within its admitted deadline;
its worker cannot return to the idle pool. Idle invalidated workers are closed
promptly. A worker is never reassigned to a new generation, even when the provider
issues the same token text. Reload also retains the existing pool retirement.

For every frame the adapter rereads credentials, including a `federatedTokenFile`,
and opens the seal against the current credential and configuration. Renewal of
that file or private-key rotation makes an old seal unusable before provider I/O.
The existing bounded seal-unusable recovery may acquire another token because no
provider read was dispatched. An outer provider 401 invalidates the cache and fails the
acquisition without a retry.
An inner batch 401 also retires its token generation. The ordered mixed results
remain available with one receipt and no automatic retry.
Certificate, trust and bearer changes close the old socket before sending. Token-only operations never pool.

A failed exchange, closed connection, framing error or timeout never triggers a
one-shot replay. Successful results pass the same envelope and receipt path.
Storage, checkpoint and receipt formats do not change. Both single reads and the
independently admitted Graph batch profile may use an eligible worker.

## Consequences

Workers can retain an opaque token beyond one frame inside the existing sandbox.
Short-lived and unknown-lifetime credentials remain valid through the existing
one-shot path. No remote revocation is inferred before a provider signal; caller
verification and local invalidation remain authoritative for admission. Capacity
qualification must separately measure token acquisitions, connections, CPU, memory
and latency for cold, warm and refresh work, with and without batching.

## Validation

Handwritten cache tests cover missing and short lifetime, request duration,
source separation, generation replacement and invalidation. Authenticated HTTP
acquisition tests exercise the actual adapter, signed client assertion, opaque
token, warm connection reuse, provider refusal and generation replacement. Adapter
tests reopen warm seals and reject expiry, tampering and credential rotation before
I/O; existing transport tests exercise connection loss without replay. The stable
integrated candidate retains the repository's checklist and independent review.
