---
status: proposed
date: 2026-12-06
deciders: maintainer
---

# A session that outlives its holding instance: a drain before any take-up

## Context and problem statement

In the several-instances mode (ADR-0035) a session is held by the instance that admitted its
first call (ADR-0066). When that instance stops, a later call in the session is refused before
anything runs: `409` while another live instance holds it, `400` (`session_left_open`) once the
holder has stopped and the session holds receipts. The session is then sealed after the
interruption (SPEC.md §3c) by the next start where `sealOpenAtStart` is on, or by
`gateway seal-open`. A caller that keeps one session for a run of several calls therefore loses
the rest of the run at a rollout and must open a new session (gateway #694). This record weighs
the two ways to let a session outlive its holder, and one narrower way at the front. It is
analysis only; nothing is built from it yet.

## Decision drivers

- SPEC.md §3c: a gateway keeps a session's count and chain in memory and seals from them; "no
  other process continues it or seals it by `/seal`", and a session sealed after an interruption
  "is never continued". A count read from the store is not the minting process's count, since
  the store is outside the trust boundary and its last receipts may have been taken away
  (SPEC.md §2, "Final-tail rollback"; ADR-0035, option C).
- No refusal may become a silent pass, and nothing may run twice: today both refusals come
  before the source runs, so repeating the call in a new session is safe for any call.
- A rollout on a platform that moves all traffic to the new revision and then stops the old one
  sends the old instance nothing once it has moved.
- A change to a record form is a change to SPEC.md, both verifiers and the corpus.

## Considered options

1. **Take-up with receipts.** A live instance takes up a session whose holder's lease has run
   out, reading its count and chain head and going on at the next call index.
2. **A drain with a readiness signal.** A stopping instance keeps serving the sessions it holds
   for a bounded time, refuses new ones, and says on a readiness route that it is draining, so a
   router sends new sessions elsewhere and a held session's calls to its holder.
3. **A resend at the front.** Where the signer refuses a session the front generated itself
   (the host forwarded no `_meta` session), the front opens a new session and sends the call
   once more.
4. **Nothing new.** The caller recovers as documented: on `409` it sends the call to the instance
   `Gateway-Instance` names or to a new session; on `400` it sends it to a new session.

### What each option needs

**Take-up (1).** As sketched in #694, reading the count and chain from the kind's rows, it is
not allowed by SPEC.md §3c: the rows cannot tell a whole shorter session from one whose last
receipts were taken away, and a chain continued from them signs over that rollback. To be
allowed it needs the releasing instance's count and chain head in a record signed with the
registry's protection: a new registry record form, a hand-over, written at an orderly stop
before the lease is released. SPEC.md would say when a session with a hand-over record is
continued rather than sealed after the interruption, and how a verifier reads a session minted
by two instances under one chain; `gateway verify`, verify-ts and the corpus change with it. It
also needs settled: a delegation bound at the old instance (bound again, or the call refused);
limits counted in the old instance's memory (a session's calls counted afresh, or carried in the
record); and a crash, which writes no hand-over, so a crashed holder's sessions are still sealed
after the interruption. Take-up therefore helps an orderly rollout only.

**Drain (2).** No record changes: the draining instance holds its sessions' counts and chains as
it does now and seals them as it does now. It needs a bounded drain time beside
`storage.operationSeconds` (today the stop drains only what was admitted, answering every new
acquisition `503` with `Retry-After`, `go/handover.go`); a readiness answer that says
"draining"; the start lease, which one instance holds at a time, held through the drain or
shared for it, which is a change to ADR-0035's lease; and a router that sends a held session's
calls to its holder by `Gateway-Session` and `Gateway-Instance` (ADR-0066). Where the platform
moves traffic by revision alone, the draining instance gets nothing, and the option does
nothing for the caller.

**Resend (3).** Safe against running twice, since both refusals come before the source runs. But
the run's receipts are then split over two sessions, the first sealed after the interruption and
the second named only in the answer, and a caller that verifies a run by one session name finds
part of it missing unless it reads every answer's `session`. It hides an interruption the
evidence records.

## What SPEC.md's interruption semantics allow

- A session left open by a stopped holder is sealed after the interruption and never continued
  (§3c). Option 1 needs SPEC.md changed first; options 2, 3 and 4 do not.
- A seal after the interruption anchors the count the sealing process read, and a verifier can
  report it as `sealed-after-interruption` (`--ordinary-seals-only`). A drain that ends with the
  holder's own seal keeps the ordinary seal, which is the stronger evidence.

## Effect on a caller that keeps one session for a run

- Option 1: an orderly rollout continues the run in the same session; a crash still ends it.
- Option 2: the run continues in the same session while the drain lasts and the router keeps
  sending its calls to the holder; a run longer than the drain, or a platform that does not route
  by session, ends as today.
- Option 3: the run continues under a new session name the caller must read from the answer.
- Option 4: the caller opens a new session at the refusal and goes on; nothing ran twice.

## Decision outcome

Proposed: option 4 for now, with the recovery documented, and option 2 first when a caller with
long runs behind a router that sends a session's calls to its holder needs more. Option 1 only
by a hand-over record designed with SPEC.md, both verifiers and the corpus, and only if a drain
cannot serve. Option 3 is not recommended: it moves a run between sessions behind the caller's
back.

### Consequences

- Good, because no record form changes and no session is continued from rows the store could
  have rolled back.
- Bad, because a rollout still ends a caller's run where the platform does not route by session.
- Revisit when a caller with runs longer than a rollout's overlap asks for it, or when a router
  that routes by `Gateway-Instance` is the common deployment.

## More information

SPEC.md §2 ("Final-tail rollback"), §3c, §6; ADR-0035 (option C, option D); ADR-0066;
`go/handover.go`; gateway #694.
