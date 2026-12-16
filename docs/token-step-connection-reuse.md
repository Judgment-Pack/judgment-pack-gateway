# Token-step connection reuse

Engine version 62 allows an HTTPS live binding with `reuseConnections: true` to
reuse an eligible token-step adapter worker. The ordinary caller verification,
scope authorization, sandbox and connection limits still apply. Earlier engine
versions retain the static-credential restriction.

Eligibility requires a verified nondelegated caller with an expiry and a current
sealed-cache token whose trusted endpoint lifetime leaves the 60-second refresh
margin. Opaque access tokens are supported. Missing or short endpoint lifetimes
use the ordinary one-shot acquisition path; unverified token claims never supply
the lifetime. The refresh deadline includes time spent obtaining the token.

Workers remain private to their caller, source, scope, binding, sandbox and token
cache generation. Each dispatch rechecks the deadline and generation. Invalidation
prevents later dispatches; an already admitted call can complete under its original
deadline. Refresh, provider token refusal, reload and invalidation retire idle
workers. Every frame reopens the seal against freshly read credential material,
so private-key rotation and `federatedTokenFile` renewal cannot retain a stale
credential. An unusable seal can recover before provider I/O using the existing
bounded token reacquisition path.

Provider 401, connection loss and exchange failures never replay a provider read.
No receipt is produced for a failed acquisition. Eligible single reads and Graph
batches use the same worker eligibility checks and existing receipt path. See
[ADR-0081](adr/0081-token-step-http-connection-reuse.md) for the proposed contract.
