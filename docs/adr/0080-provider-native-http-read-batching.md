---
status: proposed
date: 2026-12-16
deciders: maintainer
---

# Admit independent Graph reads before constructing a provider batch

## Context and problem statement

One acquisition previously represented one HTTP request. Provider-native batching
can reduce transport overhead while retaining independently admitted inner work.
A caller-provided batch POST would bypass the binding's path and method boundary.

## Decision outcome

From engineVersion 62, an HTTP live operation may opt in with
`batchProfile: "graph-v1"`. This partially supersedes ADR-0079's one-request
restriction: one acquisition may contain 1–20 independent reads, on one source,
credential, caller, scope and execution context. It does not relax its sandbox,
transport isolation, no replay or worker eligibility rules.

The binding must use bearer credentials, a root endpoint and GET alone, with
individually admitted `/v1.0/...` paths. The built-in catalog remains unchanged.
A caller supplies only `requests`, an ordered array of objects containing `id`,
`method: "GET"`, `path` and optional string-valued `query`. IDs are 1–64 visible
ASCII bytes, unique without regard to case. Unknown members, links, bodies,
headers, raw URLs, dependencies, nested batches and endpoint overrides are refused.
Both the gateway and adapter validate all inner reads before acquiring a token or
sending provider traffic. An ordinary single read retains its prior shape.

The adapter alone constructs `POST /v1.0/$batch`, with version-relative inner URLs
and sorted structured queries. It uses the binding's fixed headers and bearer.
The signer performs no provider networking and sees no plaintext token.

Scope and caller request buckets and in-flight caps charge each inner read,
including shared leases, before dispatch. A failed extension gives its additional
holds back. The ordinary outer admission remains charged. One batch worker has
one active envelope; inner execution concurrency cannot exceed 20 reads.

The adapter bounds the raw outer answer and normalized result to 4 MiB, each raw
and normalized inner response to 1 MiB, and the final envelope to the configured
output limit, applying stricter limits. It refuses duplicate or unknown response
IDs, missing responses, ambiguous headers and malformed JSON without a receipt.
IDs match exactly. The normalized result is `{"responses":[...]}` in input order;
each item has `id`, integer `status`, `retryAfter` (null or 0–3600 whole seconds)
and `body`. Missing body is permitted for 204 and becomes null. JSON bodies retain
continuation members such as `@odata.nextLink`; nothing follows or retries them.
Mixed 429 and successful results are valid and are signed together. Response
headers other than Retry-After are omitted. Outer errors retain existing refusal
behavior. A response repeating a credential is refused, including omitted headers.

The existing version 3 receipt commits once to the full ordered caller arguments,
once to the ordered batch statement and once to the entire normalized result.
The outer endpoint is recorded as `/v1.0/$batch`. Receipt, storage and checkpoint
formats do not change. Versions through 61 cannot opt in.

## Verification

Handwritten admission vectors are read by both modules. Focused tests exercise
binding/version admission, exact IDs, order restoration, throttling, continuation,
raw and normalized byte bounds, work charging and the real token/acquisition path.
Independent verifier vectors cover commitments and tampering. Integrated capacity
qualification and release approval remain separate gates.
