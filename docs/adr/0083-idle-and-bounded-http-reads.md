---
status: proposed
date: 2026-12-16
deciders: maintainer
---

# Preserve scoped authority while idle and bound catalog reads

## Context and problem statement

The first and last scope changes should use the same admission boundary as
other scope changes. An operator should also be able to pin new read paths
and clients should be able to classify failures without parsing prose.

## Decision drivers

Preserve caller isolation, signed evidence, bounded adapter traffic and
compatibility for existing deployments.

## Considered options

A placeholder supplies unnecessary authority. Free-form path substitution
and caller headers delegate control over the request target. Returning raw
diagnostics can disclose provider content.

## Decision outcome

From engine version 64 retain the distinction between absent and empty
scope tables throughout validation, admission and reload. This changes
ADR-0077's lower bound to zero. Keep exact scoped routing even without
executable sources. Use ADR-0082's immutable snapshot through signing.

Extend the operator-pinned path grammar with two closed segment types.
Select additional fixed headers only for literal declared paths. Bound
canonical bodies on dedicated POST reads. Check the catalog at load and
enforce request controls at dispatch. Operators remain responsible for
reviewing endpoint semantics and credential privileges.

After optional quota metadata a failed HTTP adapter may prefix its report
with ASCII HTTP, a colon, three digits (000 for unavailable or 100 through
599), a colon, true or false for timeout, and LF. Only a valid failure
prefix earns the extra bytes. Keep the class report authoritative and the
success envelope unchanged. Publish the discriminators in SPEC §6.

## Consequences

Upgrade paired binaries together. An idle platform needs valid credentials
and configuration. A newly admitted read can observe a scope change while
an earlier read finishes. Status metadata can be unavailable if a process
exits without a complete report. No change to signed receipt formats.
