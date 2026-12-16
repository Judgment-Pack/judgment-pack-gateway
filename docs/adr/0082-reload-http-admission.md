---
status: proposed
date: 2026-12-16
deciders: maintainer
---

# Keep the configuration that admitted a read through receipt signing

## Context and problem statement

An operator can add platforms and scopes without restarting. A new HTTP
output bound or a change to a retained scope's directory still interrupts
unrelated sessions. A read can finish after several reloads, so the latest
journal timestamp cannot tell a verifier what admitted it.

## Decision drivers

Preserve scope and caller isolation, the existing metering and sandbox
checks, the source binding pin, and one signed result per acquisition.
Let operators verify the file used without publishing a stable identifier
across tenants.

## Considered options

- Restart every time a retained entry changes. This cuts off admitted calls.
- Accept any pin with matching operation names. This allows a different
  authority or path list under an existing grant.
- Compare both parsed definitions under an explicit compatibility rule
  and keep immutable admission data for each request.

## Decision outcome

Choose the third option for file-based engine version 63. This partially
supersedes ADR-0064's retained-entry rule and ADR-0077 §6. Keep the same
file watcher, signal, validation, journal and platform teardown paths.

A retained HTTP platform may change scope values and parameter forms within
the existing token template. An HTTP pin may move within one binding name
when the loaded definitions agree after removing only the live operation's
output limit, timeout and allowed response headers. Validate both definitions
under the normal loader. Reject any other change under the existing rules.
Descriptor repins and key rotations remain separate operations.

A request takes one snapshot of sources, caller grants and issuing-host
scope lists. A compatible pin change preserves the session. A changed
token request or removal replaces the affected scope's session identity.
A session spanning a replacement can finish its admitted work and cannot
read the replacement target. A fresh session must pass the ordinary caller
and scope checks. The operator must revoke credentials and grants separately
when transferring ownership. A scope identifier is an authorization boundary
and must never be reassigned across tenants.

Retain current limiter state. Separate replaced token and worker keys even
on rollback. Drain older calls before discarding their exact cache entries.
The existing pool retirement at publication can cost warm connections.
An older call can stamp after a newer one. Each receipt commits to its
own configuration under [SPEC §1.2a](../../SPEC.md), including a batch
whose independently checked reads all use that same admission.

## Consequences

An operator must collect and privately retain each opening before the next
installation or shutdown. The journal records accepted file digests and
readable refusals. A lost opening cannot be reconstructed from a public
receipt. One instance can publish independently of another. There is no
cluster-wide swap, new store transaction or provider retry.

See [operating instructions](../design/config-admission.md).
