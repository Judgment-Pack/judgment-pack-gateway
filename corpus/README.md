# Conformance corpus

Frozen vectors that any implementation of this gateway's attestation format must
reproduce. The corpus is **the arbiter** — not tests belonging to an
implementation, but a third thing every implementation answers to, including the
one in this repository.

```
cd go && go build -o gateway .
./gateway conform                     # this implementation
./gateway conform --impl ./other      # any implementation (contract below)
```

## The corpus is frozen, and that now matters more than it did

These vectors are **hand-maintained normative data**. They are not regenerated
from the implementation that reads them, and there is deliberately no generator in
this repository any more.

That constraint used to be a nicety and is now load-bearing. This repository had
two implementations — a Python reference and a clean-room Go one — and the corpus
was generated from the Python. With the Python retired, a generator would
regenerate expectations from the *only* implementation, which makes the corpus a
mirror of that code rather than a check on it: drift would be dutifully recorded
as the new correct answer, and every vector would still pass.

So: **changing a vector is a specification change.** It needs the same
justification as changing `SPEC.md`, and the two should move together. If a vector
looks wrong, the question is whether `SPEC.md` is wrong — not whether the code
disagrees with it.

The standing this data has comes from history rather than from authority: an
implementation written from `SPEC.md` and these vectors alone, by an author barred
from reading the reference, converged on all of them. What it could *not* derive
from `SPEC.md`, and had to reconstruct from these files instead, is recorded in
[`../go/AMBIGUITIES.md`](../go/AMBIGUITIES.md) — and is why `SPEC.md` §1 exists.

## The corpus has teeth, and that is tested

A conformance suite everything passes proves nothing, so
[`../go/teeth_test.go`](../go/teeth_test.go) checks the other direction: each of
these defects must be **caught**. Every one is the *default* behaviour of some
standard library.

| Divergence | Where it comes from |
|---|---|
| `<` `>` `&` escaped to `<…` | Go's `encoding/json` does this by default |
| non-ASCII escaped to `café` | many encoders default to ASCII-only output |
| member names ordered by UTF-16 code unit | RFC 8785 — and the judgment-pack runtime's own `internal/jcs` |
| per-receipt checks pass, registry anchor ignored | the exact gap this gateway exists to close |

The third is worth dwelling on: an implementer would very reasonably reach for an
existing JCS package. It orders by UTF-16 code unit, this format orders by code
point, and the two disagree on any member name outside the BMP. One vector catches
it; no amount of code review would.

## What is in it

**`canon.json`** — 30 vectors mapping a value to its exact canonical bytes. Inputs
are carried as JSON *text*, not parsed JSON, deliberately: a vector has to
distinguish the integer `1` from the number `1.0`, and to express a lone
surrogate, and neither survives being written into a document each language
re-parses with its own defaults. Accepting vectors carry `expectedHex`; refusing
vectors carry `reject: true`.

**`stores/*.json`** — 102 vectors, each a complete store (a `path → text` map plus
the registry text) and its expected `(ok, findings)`. There is one per status an
implementation can emit. Two of them, `key-mismatch` and `unsupported-version`,
exist because a second implementation pointed out that those statuses were
unspecified *and* untestable — the claim of one vector per status had quietly
become false.

Four hold what makes a registry line a seal (`SPEC.md` §4 step 2): a seal whose
signature the key did not make is dropped (`forged-seal-is-dropped`), and so is
one the key signed naming a foreign `keyId`
(`seal-with-foreign-key-id-is-dropped`); a seal the key signed counting below
zero is not. As the first of three seals for its session it is the one the
session's count is compared with (`negative-seal-count-loads`); and a session
sealed so, at the least integer §1.1 admits, is `sealed-session-missing` when
the store lacks it (`negative-seal-count-session-missing`). The first of those
two exists because the two implementations disagreed on such a store, with no
vector to see it: the reference dropped the seal counting below zero, and the
second implementation loaded it, as the text reads. It also holds step 2's rule
that the first loadable seal for a session wins, first in the registry's lines:
its three seals are ordered so that a verifier letting the last seal, the
largest count or the latest `sealedAt` win grades it `ok`, as one that drops the
seal counting below zero does, and one letting the smallest count or the
earliest `sealedAt` win compares the session with a seal of -2. When it was
written no other store vector, of either receipt version, held two loadable
seals for one session, so an edit to it can take that rule's coverage with it.

Seven, each named `rotation-*`, hold the walk of a registry's key rotations
(`SPEC.md` §3b; issue #317), each verified from `TEST-PUBLIC-KEY` alone, as a
verifier verifies a rotated store from the one key it pinned: two rotations
followed, with a session sealed before the first, one running across it and one
after the second, `ok`, the report naming both (`rotation-followed-twice`); a
continuation with no rotation the current key signed, `rotation-forged`; a
rotation with no continuation on the line after it, `rotation-break`
(`rotation-missing-continuation`); a second rotation carrying the first one's
ordinal, `rotation-order` (`rotation-ordinal-replay`); a rotation to the identity
point, a key of small order under which a signature needs no private key,
`rotation-key-refused` (`rotation-next-key-small-order`); a seal the key rotated
from made after the rotation, which loads nothing (`rotation-old-key-seal-dropped`);
and a session whose second receipt goes back to the key rotated from,
`chain-broken` (`rotation-key-goes-back`). Five more hold a check each that a
verifier could drop with the seven still passing: a continuation another key
signed, `rotation-break` (`rotation-continuation-signed-by-another-key`); a
`key-rotation` as the registry's last line, `rotation-break` after one rotation
followed (`rotation-registry-ends-in-a-rotation`); a rotation back to a key
reached, `rotation-key-refused` (`rotation-back-to-a-key-reached`); a seal the
next key made before the rotation, which loads nothing
(`rotation-seal-before-its-key`); and a hop the current key signed whose `keyId`
names another key, `rotation-forged` (`rotation-hop-names-another-key`). Each walk that stops leaves the keys
after it reached by nothing, so the sessions under them are `key-mismatch` and
`unregistered-session` beside the walk's finding, which a verifier that follows
the broken rotation would grade `ok`. The keys rotated to are made from published
seeds, as `TEST-SEED` is: the SHA-256 of the ASCII text `judgment-pack-gateway
corpus rotation key 1`, and of the same text ending in `2`; the key-history vectors also use rotation
key 3, the same text ending in `3`. Like `TEST-SEED` they
sign nothing real and must never be used by a deployment. A vector whose walk
followed a rotation gives `rotations` in `expected`, `{"count", "keyId"}`, and a
runner compares it whole with the implementation's; a vector without the member
expects none, and an implementation that followed none leaves the member out.

Nine hold the store continuation (`SPEC.md` §3d), each verified alone or with the
registry before it under `--previous`: one that links (`store-continuation-links`),
one read alone (`store-continuation-read-alone`), the three links that do not hold
(`store-continuation-digest-mismatch`, `store-continuation-key-mismatch`,
`store-continuation-key-not-the-seals`), one misplaced
(`store-continuation-not-first`), and three forged though the test key signed each:
a `keyId` not the test key's (`store-continuation-wrong-key-id`), no
`keyHistoryDigest` (`store-continuation-key-history-digest-missing`), and a
`keyHistoryDigest` not of `previousDigest`'s form, prefixed `sha256:`
(`store-continuation-key-history-digest-malformed`). The member names the key
history a store rotation carries beside the new registry (§3e); no vector holds that
history, which a verifier is not given.

Thirteen, each named `interruption-seal*`, hold the seal made after an
interruption (`SPEC.md` §3c; issue #395), each over the three receipts of
`valid-sealed`: the seal the operator's command makes, which anchors the session
and verifies `ok` (`interruption-seal`), and the one the gateway's start makes
(`interruption-seal-by-the-start`); one another key signed, which loads nothing
(`interruption-seal-forged`); a line of that kind carrying the signature a seal of
§3's form would carry, which loads nothing either, since a line of that kind is
read as that seal and as nothing else (`interruption-seal-is-not-an-ordinary-seal`
— a reader from before §3c grades it `ok`); one with a member its form does not
hold (`interruption-seal-member-more`); one naming another receipt as the last,
`seal-head-mismatch` (`interruption-seal-head-mismatch`); one counting fewer
receipts than the store holds, `count-exceeds-seal`, and one counting more,
`tail-rollback` (`interruption-seal-counts-fewer`, `interruption-seal-counts-more`);
one beside a seal of §3's form for the same session, and two for one session,
each `seal-conflict` (`interruption-seal-beside-an-ordinary-seal`,
`interruption-seal-twice`); one for a session the store does not hold,
`sealed-session-missing` (`interruption-seal-session-missing`); and, after the
first rotation of `rotation-followed-twice`, one the key rotated to signed over
receipts the key rotated from signed, `ok`, and one the key rotated from signed,
which loads nothing (`interruption-seal-after-rotation`,
`interruption-seal-old-key-after-rotation`). They state no observations and are run
without the option, so they hold what they held when they were written.

Five hold what a verifier reports of such a session beyond `ok` and findings (`SPEC.md`
§4, §7; issue #398), each over the store and registry of the vector its name ends in,
unchanged, and each stating its observations: the session the operator's seal anchors,
`ok`, observed `sealed-after-interruption` on receipt 2, the receipt at `finalCount − 1`
(`observations-interruption-seal`); and four run under `--ordinary-seals-only`
(`ordinarySealsOnly`, below): that session, now the finding `sealed-after-interruption`
and observed nothing (`ordinary-seals-only-interruption-seal`); two such seals for it, the
finding beside `seal-conflict`, once, and observed nothing
(`ordinary-seals-only-interruption-seal-twice`); one another key signed, which anchors
nothing, so the option finds no more — `unregistered-session`, and the session's receipts
whole, observed `session-open` on its last
(`ordinary-seals-only-interruption-seal-forged`); and a seal of §3's form, for which the
option changes nothing, `ok` and observed nothing (`ordinary-seals-only-valid-sealed`). A
verifier that reports no observations disagrees with the first and the fourth, and one that
takes the option and ignores it with the second and the third, and each agrees with every
other vector; one that refuses the option, giving no verdict, disagrees with the four run
under it and with no other. The last holds the option to changing nothing for a seal of §3's
form. The
rows of
[`../testdata/interruption-seal/cases.json`](../testdata/interruption-seal/cases.json),
which both implementations run, hold more over these stores — a receipt taken away or torn
after the seal, a registry edited beside it — and are not conformance.

Twenty-nine hold the hand-over record and the take-up line (`SPEC.md` §3h; ADR-0084, decision
2), each over the three receipts of `valid-sealed` but three, its registry lines written by
`go/handover_vectors_test.go`, and each stating its observations. Five verify: a session handed over
at count 1, taken up, continued and sealed by a seal of §3's form, observed `handed-over` on receipt
0 (`handover-taken-up`), and the same under `--ordinary-seals-only`, the finding `handed-over`
(`ordinary-seals-only-handover-taken-up`); two hand-overs in a row (`handover-taken-up-twice`); a
record no take-up line names, sealed after the interruption (`handover-sealed-after-interruption`);
and a take-up line whose taker signed nothing, sealed after the interruption
(`handover-taker-signed-nothing`). One holds each finding of §3h: `handover-session-missing`,
`handover-rollback`, `handover-head-mismatch`, `handover-scope-mismatch`, `takeup-without-handover`,
`takeup-mismatch`, `handover-taken-twice` and `handover-not-taken-up`, each named for its finding;
`handover-not-taken-up` again where the line after a record is another record
(`handover-not-taken-up-before-a-record`); and `handover-order` three times, a line after the seal, a record of another holder than the take-up
line before it, and a record's count below an earlier line's (`handover-order-after-the-seal`,
`handover-order-holder`, `handover-order-count-below`). Five hold a line that loads nothing: a
record another key signed and one with a member more, each before a seal of §3's form, which verify
(`handover-record-forged`, `handover-record-member-more`), and a take-up line another key signed,
one with a member more and one signed under the record's prefix, each `handover-not-taken-up`
(`handover-takeup-forged`, `handover-takeup-member-more`,
`handover-takeup-under-the-record-prefix`). The last takes up an earlier record than the session's
latest, `handover-taken-twice` and `handover-not-taken-up` (`handover-takeup-of-an-earlier-record`).
Three hold a line's spelling, which loads only as the canonical form of its object: a copy of a
record taken up, its `kind` moved first and signed alike, loads nothing, so the store verifies as
without it (`handover-record-respelled-copy`); a take-up line with a space after its commas loads
nothing, `handover-not-taken-up` (`handover-takeup-respelled`); and a record with a carriage return
before its line feed loads, its digest over the bytes without it, `ok`
(`handover-record-carriage-return`). Three are over `interruption-seal-after-rotation`, rotation key
1 in force: a record and its take-up line signed by that key, `ok` (`handover-after-rotation`), and a
take-up line signed by it naming the test key's keyId, and one the retired test key signed, each
loading nothing, `handover-not-taken-up` (`handover-takeup-names-another-key`,
`handover-takeup-by-a-retired-key`).
Thirteen more over `valid-sealed`, and two over `p256-scoped-seal` in `p256/stores`, hold the take-up
line of a session left open (`SPEC.md` §3h; ADR-0088), written by the same file. Four verify with
an observation: a session taken up at count 1 with no record, continued and sealed by a seal of §3's
form, observed `taken-up-left-open` on receipt 0 (`takeup-left-open`, and `p256-takeup-left-open`
naming the session's scope); the line, then a record of the taking instance taken up by another,
observed `taken-up-left-open` on receipt 0 and `handed-over` on receipt 1
(`takeup-left-open-handed-over-after`); and the line at 3 and a seal made after an interruption
(`takeup-left-open-sealed-after-interruption`). Under `--ordinary-seals-only` the first is the
finding `taken-up-left-open` (`ordinary-seals-only-takeup-left-open`). Three hold a line that loads nothing, so the store
verifies with no observation: one signed under the take-up line's prefix, one carrying a
`handoverDigest`, and one another key signed (`takeup-left-open-under-the-takeup-prefix`,
`takeup-left-open-names-a-record`, `takeup-left-open-forged`). The rest hold a finding:
`handover-order` for a line after a record, which is then `handover-not-taken-up` too, a second line,
and a line after the seal (`takeup-left-open-after-a-record`, `takeup-left-open-twice`,
`takeup-left-open-after-the-seal`); `handover-rollback`, `handover-head-mismatch` and
`handover-scope-mismatch` (`takeup-left-open-rollback`, `takeup-left-open-head-mismatch`,
`takeup-left-open-scope-mismatch`, and `p256-takeup-left-open-scope-unnamed` for a line naming no
scope over a scoped session).

A verifier written before §3h reads every line of either kind as a seal that loads nothing, and
disagrees with each vector that finds something or observes `handed-over`.

**`observations` and `ordinarySealsOnly`.** A vector that states observations gives them in
`expected` as `observations`, each `{"sessionId", "callIndex", "observation"}` (`SPEC.md`
§4), and a runner compares them with the implementation's as a **multiset**: order aside,
and how many counted, since each observation is carried once, on the one receipt §4 names
for it. `[]` expects none, and an implementation that reports none may leave the member
out. A vector that states the member as `null`, or with an element that is `null` or no
object, refuses the run: it states nothing a runner could compare. An implementation's
`"observations": null` counts as none, as a left-out member does, and a member that is no
array of objects disagrees with a vector that states observations. Unlike `witnesses` and `rotations`, a vector **without** the member is not compared on
observations at all: what an implementation reports of them there is not read, so every
vector written before the member holds what it held. A vector run under the option gives
`"ordinarySealsOnly": true` beside `registry`, and the runner passes `--ordinary-seals-only`
to the implementation's `verify` first (the process contract, below); a vector without the
member is run without it.

**`witness/*.json`** — the checkpoint witness's vectors, below.

**`witness-recovery/*.json`** — the witness's own storage: what its start-up checks,
its repair and its writer do with its log, marks and registrations, below.

**`ed25519-vectors.json`** — signature vectors generated by the `cryptography`
Python package, an independent vetted implementation that is a dependency of
nothing here. They are how that implementation's verdict travels to a machine that
does not have it, so the signature layer is never checked against itself.

**`TEST-PUBLIC-KEY`** — what verification consumes, and the only key the runner
reads. **`TEST-SEED`** — published solely so a maintainer can construct new
vectors deliberately; no verifier needs it, and `conform` never reads it.

Read either **whitespace-stripped**: a checkout that converts line endings would
otherwise leave a `\r` inside the key, and then every signature in the corpus
fails for a reason that looks exactly like a format disagreement. That is not
hypothetical — it is how this corpus first failed on Windows CI. `.gitattributes`
marks `corpus/**` non-text so the fixtures are never converted in the first place.

Receipts are signed, so conformance vectors cannot exist without a key; crypto
RFCs publish test vectors with their keys for the same reason. It signs nothing
real and must never be used by a deployment.

## What the corpus covers, and what it does not

The corpus is the arbiter of the **format**: canonicalization and
verification, the two layers where a second implementation silently drifting
would void every receipt. It deliberately does not exercise the HTTP
reference surface — an implementation could return a response shape SPEC.md
§6 forbids and still pass every vector here (issue #15 records this). That
trade holds while the Go binary is the only server; a second independent
implementation of the HTTP surface is the reopening condition for an
acquire/response vector class.

A checkpoint witness's endpoints (`SPEC.md` §6, "Witness endpoints") are on the same
terms: no vector holds a submission or a read and its answer. What a witness serves is
statements, and those are held by `witness/`, whose vectors a reader reads whatever served
them; a deliverer's hand-over is to be acknowledged by such a statement, read so (ADR-0013,
question 5). The requests and answers themselves have one implementation, this one, held by
its tests (`go/witness_serve_test.go`), and a second implementation of the surface reopens
the question for them too.

## Version 3 vectors, and when they arbitrate

**`v3/stores/*.json`** — 416 vectors for receipt version 3 (`SPEC.md` §1.2a,
§4 steps 5 to 8), in the same shape as `stores/` plus an optional
`decisionRecords` map, materialized as the directory a verifier is handed for
§4 step 6, and an optional `witnesses` in `expected` (below). Ten of them,
`v3-journal-*`, are the operator journal's (`SPEC.md` §3f and §4 step 9; ADR-0056): each is
`v3-artifact-removed` with `journals/operator.jsonl`, an entry signed under the test seed that
names the removal file's bytes, and some give `requireJournal`, `["operator"]`. They cover a
journal that holds (`journal-from`); an entry forged (`journal-entry-forged`); the first entry
removed, and a second entry whose `previous` is not the line before it (`journal-order`, at ordinal
0 and 1); a second entry whose range is not of its digest, and a second entry naming a command seal
the registry no longer holds (`journal-entry-mismatch`, at ordinal 1); a staged entry
never committed (`journal-entry-missing`); a torn last piece of the removal file that loads as no
record, the observation `journal-torn-tail` beside `journal-from` and no finding; the same piece
when it loads as a record, `journal-entry-missing`; and a store with no journal under the option,
`journal-missing`. The ten `v3-journal-refusal-*` vectors are the refusal journals' (ADR-0059
§8): each is `v3-journal-holds` with `journals/refusal-<name>.jsonl` beside its operator journal,
the journal of the synthetic scope `corpus-a`: one that holds (`journal-from`, with its `entries`);
one closed by its tally with `full: true`; one whose entries name the tool their route resolved, the first with its pinned `descriptorDigest`; an entry naming a `descriptorDigest` and no `tool` (`journal-entry-forged`, at ordinal 1); an entry forged; an entry of another scope's journal; an
operator body in a refusal journal (each `journal-entry-forged`, at ordinal 1); a `previous` that
is not the line before it (`journal-order`); a torn last piece (`journal-torn-tail`, with its
`bytes`); and the journal's name under the option with no journal (`journal-missing`). The two
`v3-journal-remove-scope-*` vectors are `v3-journal-refusal-holds` after `gateway remove-scope` of
`corpus-a`, which holds the refusal journal and no session (ADR-0059 §8, as built 2026-11-24): the
journal is gone, and the operator journal's second entry is `remove-scope`'s, naming no removal
record (`removalBytes` 0) and the journal by `refusalJournalBytes` and `refusalJournalDigest` (no
finding, `journal-from`); and the same entry with `refusalJournalDigest` dropped and signed again
(`journal-entry-forged`, at ordinal 1). The four `v3-journal-platform-reread*` vectors are
`v3-journal-holds` with a second operator entry, a platform re-read's (ADR-0064 §8): one applied,
adding and removing a platform, and one refused, naming its reason (each no finding,
`journal-from`); and the applied entry with a `reason` added, and with its `added` out of
platform byte order, each signed again (`journal-entry-forged`, at ordinal 1). The two
`v3-journal-platform-reread-scopes*` vectors are `v3-journal-holds` with a second operator entry, a
platform re-read's naming two scopes of one platform in `added` and in `removed` (ADR-0077 §6), in
(platform, scope) byte order (no finding, `journal-from`); and the same entry with `added`'s two
items of one platform out of scope byte order, signed again (`journal-entry-forged`, at ordinal 1).
The five `v3-journal-*-in-flight*` vectors are `v3-journal-holds` with a second operator entry
(gateway #783): a platform re-read's of engine configuration version 69, whose `inFlightChanged`
names the in-flight limits it changed (`beforeScope`, `default`, `scopes` and `total`, in byte
order, none twice), one naming `default` and `total` and one empty (each no finding,
`journal-from`); the first with its names out of order, and with a name that is none of the four,
each signed again; and an identity key re-read's entry with the member, which only a platform
re-read's entry has, signed again (each `journal-entry-forged`, at ordinal 1). The earlier
`v3-journal-platform-reread*` vectors, which have no such member, are the entry of version 68 and
earlier, and still load. The two `v3-journal-removed-scope-seal*` vectors are `v3-journal-holds` with a second operator
entry, a seal's within the grace after its scope's removal (ADR-0078 §4), with `graceSeconds` 60
(no finding, `journal-from`); and the same entry with `graceSeconds` 0, signed again
(`journal-entry-forged`, at ordinal 1). The two
`v3-journal-identity-keys-reread*` vectors are `v3-journal-holds` with a second operator entry, an
identity key re-read's (ADR-0064's amendment): one applied, adding one key id and removing another
(no finding, `journal-from`); and the same entry with its `added` out of byte order, signed again
(`journal-entry-forged`, at ordinal 1). The two `v3-journal-front-keys-reread*` vectors are
`v3-journal-holds` with a second operator entry, a re-read of the MCP front's key file (ADR-0075
section 6): one applied, adding one key id and removing another (no finding, `journal-from`); and
the same entry refused with the caller identity key file's reason, which is not of its own set,
signed again (`journal-entry-forged`, at ordinal 1). The `v3-journal-descriptor-repin` vector is
`v3-journal-holds` with a second operator entry, a repin's (ADR-0073 §8), its pairs written by
hand: one platform repinned from one snapshot and statement to another under the same binding,
with `overlapSeconds` 300 (no finding, `journal-from`). The five `v3-journal-abandon-action-key*`
vectors are `v3-journal-holds` with three more operator entries, an operator's abandonments of an
action key (ADR-0097 §9), as the gateway's writer writes them: one by an answer's digest, one by an
attempt with its claim's holder and time written, and one by an attempt alone (no finding,
`journal-from`); and the last of them changed to name no state, to name both an answer's digest and
an attempt, to carry a holder with no time written, and to name attempt 17, each signed again
(`journal-entry-forged`, at ordinal 3). The five `v3-journal-release-scope*` vectors are
`v3-journal-remove-scope-refusal-journal` with a third operator entry, an operator's release of
`corpus-a` after its removal (ADR-0095 §8), as `gateway store release-scope` writes it, naming
`by` and `scope` (no finding, `journal-from`); and that entry with its `scope` dropped, with an
abandonment's `entry` member added, or with a `scope` holding a tab, each signed again, or with
its `by` changed after signing (`journal-entry-forged`, at ordinal 2). They cover: a valid sealed version 3 session; an action receipt whose
citation and decision record both resolve; `citation-unresolved` for a wrong
signature; `malformed` for the right signature cited in another case, since a
cited signature has the form §1.2a gives it; `decision-record-mismatch`,
with the directory present and with it absent;
`malformed` for a `kind` outside its values, for a `null` requester, for a
version 2 receipt relabelled `"3"`, for an `argumentsDigest` carried into
version 3, for a session id that is not a flat token, and for an
`action.policy` that is not a digest; `signature-mismatch` for a member appended
inside `acquisition` after signing and for a version 3 receipt signed under the
version 2 prefix; a store holding one session of each version; and a session
that mixes versions, which is `chain-broken`. For §4 step 8: an action receipt
carrying `action.policy` whose record is a runtime evaluation record bearing it
out, its citations given twice where the receipt gives them once;
`decision-pack-mismatch`; `decision-cites-mismatch` for a record that cites
nothing; and a graph composite, which is not compared, so the receipt that
names it is `ok` whatever it claims. The records of the earlier action vectors
carry no pack digest, so they are not runtime evaluation records and are not
compared either.

Six hold `decision.recordBytes` (§1.2a; ADR-0012): a receipt whose member is
`"exact"` finds its record by a line's exact bytes, and one without it by step
6's reading, one trailing `0x0D` removed. A record stored as a line ending in
`0x0A` is found exactly; the same record stored with `0x0D 0x0A` after it is
`decision-record-mismatch` for the exact receipt and found for one without the
member, over the same archive; a record named with its trailing `0x0D`, the
only and unterminated piece of its file, is found exactly and compared —
`decision-pack-mismatch` — where step 6's reading finds the digest only as the
file whole and compares nothing; a line of `0x0D` alone is a candidate under
the exact reading, where step 6's leaves an empty piece; and a `recordBytes` of
another value is `malformed`.

Nine hold the `witness` member (§1.2a, §4;
`docs/adr/0014-a-receipt-names-the-witness.md`), each named `v3-witness-*`: an
acquisition and an action naming one witness for one trail, the action's record
a runtime evaluation record of that trail, both `ok` and the witness reported
once; two witnesses named for one trail after a change, the second at a loopback
address over `http`, both reported; a receipt naming a witness that fails the
ladder (`artifact-missing`), which names nothing; an action whose record is of
another trail than its witness names, `decision-trail-mismatch` beside its `ok`;
`malformed` for an `http` origin off loopback, for an origin with a path and for
a `keyId` in upper case; `signature-mismatch` for the member added after signing;
and the member on a seal, which a seal does not sign, so the seal loads by its
four members and names nothing. The witnesses are keys the witness vectors
already name, the base point times 1 and times 2, so no secret beyond `TEST-SEED`
is in the corpus.

Eighteen hold what a remote MCP server adds to an acquisition (§1.2a, §6 shape `mcp`;
`docs/adr/0015-a-remote-mcp-server-as-a-source-and-executor.md`), each named
`v3-mcp-remote-*`: a sealed session of two, one over TLS with an `https` endpoint
and a `tls:sha256:` peer identity and one over plaintext at a loopback address with
a null one, both `ok`; `malformed` for a `transport` outside its one value, for an
`http` endpoint at a name, for an endpoint with a user, for a peer identity in upper
case, for a null peer identity over TLS, for `transport` without `server`, and for
the two on shape `http`; and a `server` carrying a member beside its two, which a
verifier tolerates as it tolerates any signed member it does not know, `ok`. Nine
more, each named `v3-mcp-remote-endpoint-*`, hold the endpoint to the one form
§1.2a states for the adapter, the signer and both verifiers (issue #251): `malformed`
for a percent escape that is not one (`%zz`), for a port and no host, for a `$` in
the host, for an address in brackets that is no IPv6 address (`[abc]`), for a `:`
after the host and no port, for the port 65536, for an endpoint
of 2049 characters, and for `http` at the name `localhost`; and an endpoint with a
port and a percent escape in its path, each of the form, `ok`, so a verifier holding
the endpoint tighter than the form is caught as well as one holding it looser. Every one is signed with its members, so what
each holds is the member's form and not the signature.

Six hold what a write to a remote MCP server adds to an action (§1.2a; issue #268), each
named `v3-action-*` and each the action of `v3-action-valid` with its `action.tool` changed
and signed again: `transport` `"http"` with an endpoint of the form, `ok`; `malformed` for
`transport` with the endpoint `https://:443/`, for a `transport` of `"stdio"`, for one of
`null`, and for `transport` on a tool of shape `http`; and a tool with no `transport` whose
endpoint is `https://:443/`, `ok`, since without the member the endpoint is the platform's and
held to nothing more, so a verifier that applies the form to every endpoint, or reads the
transport from the endpoint's spelling, is caught as well as one that drops the rule. The
earlier action vectors carry no `transport`, and their endpoint, `https://mcp.example.com/`,
is held to nothing by it.

Twelve hold what a call made under a delegation adds (`SPEC.md` §11.7; issue #356), each
named `v3-delegation-*` or `v3-reconciler-*` and signed with its members by a signer that shares
no code with the gateway: an acquisition and an action carrying the `delegation` member, `caller`
and `requester` naming its subject, both `ok`; a member beside the six §11.7 names, tolerated,
`ok`; `malformed` for a requester, and for a caller, naming another subject than the member's,
for a `null` caller, for an empty `chain`, for an `admittedAt` without milliseconds, and for a
`subject` carrying a label; `signature-mismatch` for the member's `actor` changed after signing;
an uncertain delegated action and its read-back sent by the issuing host, whose `caller` is the
subject's and whose `reconciler` names the host, all three `ok` and the action observed
committed; and `malformed` for a `reconciler` of another kind and for one on an acquisition that
carries no `reconciliation`. A verifier written before the members (v0.23.0, in Go and in
TypeScript) answers `ok` for every one of them but the tampered member, and reads `caller` as
naming the subject: that is the compatibility §11.7 states, and these vectors hold the readers
that know the members to more.

Thirteen, `v3-admission-*`, are the key admission's (`SPEC.md` §3g; ADR-0068): receipts signed by a
short-lived key that the pinned key admits in `key-admissions.jsonl`. `admits-the-receipt` and
`renewal-overlap` verify `ok`. `absent`, `forged`, `signer-not-reached`, `key-id-not-the-keys`,
`window-over-its-bound` and `bound-over-the-ceiling` each break one load condition, so no admission
loads and every receipt is `key-mismatch`. `served-before-the-window` and `served-at-the-window-end`
each put one receipt's `servedAt` outside the window, and that receipt alone is `key-mismatch`.
`rotation-after-the-admission` and `admitted-key-after-a-later-key` follow the admission with a
rotation from the pinned key to rotation key 1, so the walk reaches two keys, and hold where the
admitted key stands: at the place of the key that admitted it, the first. A session under the
admitted key and then the pinned key is `ok`; one under rotation key 1 and then the admitted key
goes back, and is `chain-broken`. A verifier that places the admitted key at the last key reached
answers each the other way. The admitted key's seed is the SHA-256 of the ASCII text
`judgment-pack-gateway corpus admitted key 3`. `handover-two-instances` is `renewal-overlap` with its
second admission made for another instance, so the session's receipts are under two instances'
admitted keys, and a hand-over at 1 between them whose record and take-up line the pinned key signs
(`SPEC.md` §3h): `ok`, observed `handed-over` on receipt 0.

Three, `v3-admission-es256-*`, are the same under ECDSA P-256 (ADR-0053): they give
`"publicKeyAlg": "ES256"` and pin `TEST-P256-PUBLIC-KEY`, which admits a short-lived P-256 key by
an admission carrying `alg: "ES256"`, and the seal is the pinned key's. `admits-the-receipt` is `ok`;
`forged`, signed by another P-256 key, admits nothing; `served-at-the-window-end` refuses its second
receipt alone.

Two, `v3-call-ref-valid` and `v3-call-ref-absent`, are a call reference's (`SPEC.md` §1.2a,
`callRef`; ADR-0060), made from `v3-scope-valid`'s session without its scope by a signer that, like
every generator of this corpus, is not kept here, and checked to reproduce that vector's first
receipt byte for byte: a sealed session of two acquisitions, each carrying its own `callRef`, and
the same session without it. Both are `ok`. The member is optional and signed: a verifier of its
release holds it to 64 lowercase hexadecimal characters, one written before it tolerates it, and
the signature, over every member, verifies either way.

Seventeen are of the `scope` member (§1.2a; `docs/adr/0026-a-scope-identifier-fixed-on-a-platform.md`;
issue #420), each named `v3-scope-*` and signed with its members by a signer that shares no code
with the gateway; sixteen hold the member, and one held it when signed and has had it removed: a sealed session of two acquisitions whose scope identifiers differ, one of them
non-ASCII and holding a space, both `ok`, since no scope identifier is compared with another; one
of exactly 128 bytes, made of four-byte and two-byte characters, `ok`; an action carrying the
member, `ok`, since the format admits it on either kind; `malformed` for 129 bytes that are 128
code points and 128 UTF-16 code units, for the empty string, for `null`, for a C0 control, for a
tab and for a line feed, which display policy 1 admits and a scope identifier does not, for
U+200B, for U+202E, for a private-use code point, for U+2FFC, unassigned in Unicode 15.0.0 and
assigned later, so a verifier reading its runtime's own later tables is caught, and for a
noncharacter; and `signature-mismatch` for the member changed, added and removed after signing.
A verifier written before the member (v0.26.0, in Go and in TypeScript) answers `ok` for every
one of them but the three tampered receipts, which it answers `signature-mismatch`: that is the
compatibility §1.2a states, and these vectors hold the readers that know the member to more.

Thirty-six are of payload retention (§1.3a; `docs/adr/0028-payloads-a-gateway-does-not-keep.md`;
issue #422), each named `v3-artifact-*` and signed, receipts, seals and removal records alike,
by a signer that shares no code with the gateway, its expected answers written from §1.3a; the
signer reproduces the frozen seal of `v3-scope-valid` byte for byte. Each states its
observations. Of a source that keeps no payload: a receipt carrying `artifact: "not-retained"`
with no bytes anywhere, `ok` with the observation `artifact-not-retained`; with its bytes in the
store, `ok` and no observation, and with other bytes there, `artifact-mismatch`; with its bytes
supplied, `ok` and no observation, with other bytes supplied, `artifact-mismatch`, and with a
supplied directory holding only another digest's bytes, `ok` with the observation; two
receipts of one digest, one never kept, both `ok` on the bytes the other kept. Of the member's
form: `malformed` for the string `"kept"`, for `true`, for `null`, and on an action;
`signature-mismatch` for the member added after signing to a kept receipt whose bytes are gone,
and removed after signing. Of a recorded removal: a record naming the receipt, `ok` with the
observation `artifact-removed`; with its bytes supplied, `ok` and no observation, and other bytes
supplied, `artifact-mismatch`; other bytes put back after the removal, `artifact-mismatch`; the
bytes still there, `ok` and no observation; and `artifact-missing` for a kept receipt with no
record whose bytes are supplied, for a record under a key no walk reaches, for one signed by
another key under the test key's id, changed after signing, carrying a tenth member, torn, naming
another receipt, naming another index, naming another session, naming another digest, and with a
`removedAt` of its form that names no instant. Two hold the bound on a line (§1.3a): a record on
a line of exactly 4096 bytes before its line feed loads, `ok` with the observation; one on a
line of 4097 loads nothing, `artifact-missing`, and the record on the line after it loads. Three hold a rotation: a
record signed by the key rotated to names a receipt made under the key rotated from, `ok` with
the observation; a record signed by the key rotated from names no receipt made under the
key rotated to, `artifact-missing`; and, beside two such records, one signed by the key rotated
to names it, `ok` with the observation, whichever comes first. One holds the record between
lines that load nothing, `ok` with the observation; one holds two receipts of one digest and a
record naming one of them, the one `ok` with the observation and the other `artifact-missing`.
Six supply bytes (`suppliedArtifacts`, below). A verifier written before §1.3a (v0.26.0, in
Go and in TypeScript) answers `artifact-missing` where these vectors expect `ok` with an
observation, gives no verdict for the six that supply bytes, and answers `ok` for the four
receipts whose member is not of its form or is on an action; it agrees with the rest.

Fourteen are of a removed session (§1.3a, "A removed session"; §4 step 4;
`docs/adr/0034-removing-one-scope-identifiers-records.md`; issue #434), each named
`v3-session-removed*` and signed, receipts, seals and records alike, by a signer that shares no
code with the gateway, its expected answers written from §1.3a and §4; the signer reproduces
the frozen seal of `v3-scope-valid` and the frozen removal record of `v3-artifact-removed` byte
for byte. Each states its observations. A store of two sealed sessions, `s1` of one scope
identifier and `s2` of another, `s1` removed: with a `session-removal` record naming `s1` and the
call's `scope-removal` record, `s2` is `ok` and `s1` is observed `session-removed`; with the
`session-removal` record taken away, `s1` is `sealed-session-missing` again; and
`sealed-session-missing` for a record changed after signing, naming another seal's signature,
naming another count, carrying a tenth member, and signed under the `artifact-removal` prefix.
One holds the session still in the store beside its record, as a removal cut off before its
files went leaves it: every receipt `ok` and nothing observed. Two hold a rotation to rotation
key 1 (above): a record signed by the key rotated to names a seal made under the key rotated
from, observed `session-removed`; a record signed by the key rotated from names no seal made
under the key rotated to, `sealed-session-missing`. Four hold which seal a record names and
under which key: `s1` closed by a seal made after an interruption (§3c), which a record naming
it by its signature and count names, observed `session-removed`; a second seal of §3's form for
`s1`, which anchors nothing, and a record naming it, `sealed-session-missing`; a record signed by
rotation key 1 in a registry holding no rotation, a key no walk reaches, `sealed-session-missing`;
and a seal made after an interruption for `s1` after its ordinary seal, the record naming the
first, observed `session-removed` beside the finding `seal-conflict`, which stands whether or not
the store holds the session. A verifier written before the records (v0.28.0, in Go and in
TypeScript) answers `sealed-session-missing` where four of these vectors expect the
observation, and agrees with the rest.

Seventeen are of a seal that names its session's scope identifier by its digest in the session (§3,
"A seal of version 2"; §3c; §4 step 3;
`docs/adr/0036-a-session-is-of-one-scope-identifier-and-its-seal-names-it.md`; issue #442), each
named `v3-seal-scope-*` and signed, receipts, seals and records alike, by a signer written for them
from `SPEC.md` alone, which, like every generator of this corpus, is not kept here (above); their
expected answers were written from §1.3a, §3, §3c and §4, and the signer was checked to reproduce
the frozen seal of `v3-scope-valid` byte for byte. Each states its observations where it has any. A
session of two receipts of `scope-a` sealed by a seal of version 2 naming it is `ok`; the same seal
naming `scope-b`, a seal naming `scope-a` over two receipts of no scope, and one over them whose
digest is that of the empty string, are `seal-scope-mismatch`, the seal anchoring the count. A seal
of version 2 loads nothing, and the session is `unregistered-session`, observed `session-open`,
when its `scopeDigest` is changed after signing, taken out, or taken out with `sealVersion` (the
line then read as a seal of §3's form, whose signature does not verify), when it names
`sealVersion` `"3"`, holds an eighth member (`scope`, the identifier itself), holds a digest in
uppercase hexadecimal, or is signed under §3's prefix. A seal after an interruption of ten members
naming `scope-a` is `ok`, observed `sealed-after-interruption`; naming `scope-b`, or naming
`scope-a` over two receipts of no scope, observed so and `seal-scope-mismatch`; signed under §3c's
first prefix, it loads nothing. A session sealed by a seal of version 2 naming `scope-a` and
removed, beside a session of no scope kept whole, is observed `session-removed` where its
session-removal record names `scope-a`, and is `sealed-session-missing` where the record, signed as
well, names `scope-b` (§1.3a, "A removed session"). A verifier written before these seals (v0.30.0,
in Go and in TypeScript) loads none of them: it answers `unregistered-session` for the seven
vectors whose seal this version loads, finds nothing of `s1` in the two removal vectors (`ok`, with
no observation), and agrees with the eight whose seal loads nothing. `v3-seal-scope-other-version`
names `sealVersion` `"3"` signed under version 2's prefix: since version 3 (below) it loads nothing
because its signature does not verify under version 3's prefix, the answer it expects unchanged.

Twenty-four are of the scope salt and of a seal of version 3, which names its session's scope by a
digest over the salt the session's receipts carry, so that the registry alone tests no guessed
identifier against it (§1.2a, `scopeSalt`; §1.3a; §3, "A seal of version 3"; §3c; §4 step 3;
`docs/adr/0042-a-seal-names-its-scope-over-a-salt-the-registry-does-not-hold.md`), named
`v3-scope-salt-*` and `v3-seal-salted-*` and signed, receipts, seals and records alike, by a signer
written for them from `SPEC.md` alone and not kept here; their expected answers were written from
§1.2a, §1.3a, §3, §3c and §4, and the signer was checked to reproduce the frozen seals of
`v3-scope-valid` and `v3-seal-scope-valid` byte for byte. An acquisition of `scope-a` carrying a
salt of its form is `ok`; a salt in uppercase hexadecimal, of 62 characters, or with no scope
beside it is `malformed`, and one changed after signing `signature-mismatch`. A session of two
receipts of `scope-a` carrying one salt and sealed by a seal of version 3 over it is `ok`, and two
such sessions of `scope-a`, each with a salt of its own, both verify. The same seal naming
`scope-b`, naming `scope-a` over another salt, over receipts of `scope-a` carrying no salt, or over
receipts of no scope, is `seal-scope-mismatch`, the seal anchoring the count, and so is the
seal over two receipts of `scope-a` of which only the first carries its salt, the second
carrying another or none, since every receipt that passed the ladder is held to it; a seal of version 2
whose digest is version 3's over the salt loads, as version 2, and is `seal-scope-mismatch`. A seal
of version 3 loads nothing, and the session is `unregistered-session`, observed `session-open`,
when its digest is changed after signing, when it is signed under version 2's prefix, or when it
names `sealVersion` `"4"`. A receipt whose salt was changed after signing is `signature-mismatch`
beside an `ok` one, and the seal asks nothing more of the session. A seal after an interruption
of version 3 is `ok`, observed `sealed-after-interruption`; over another salt, observed so and
`seal-scope-mismatch`; signed under §3c's second prefix, it loads nothing. A session sealed by a
seal of version 3 and removed is observed `session-removed` where its session-removal record
carries the salt (ten members), and is `sealed-session-missing` where the record carries none or
another. By §3, a verifier that knows no version 3 loads none of these seals.

Sixteen are of a verdict by scope (§4, "A verdict by scope";
`docs/adr/0042-a-seal-names-its-scope-over-a-salt-the-registry-does-not-hold.md`, decisions 6
to 9), named `v3-cut-*` (two more of that name are the removal key's, below) and signed by a second signer written for them as the first was and not
kept here. Each gives `"scope"` beside `registry`, which the runner passes as `--scope <identifier>`
first (the process contract, below), and states `cut` in `expected`, `{"scope", "sessions",
"unattributed"}` and `passedOverUnnamed` where the verdict passes a session over (below), which
the runner compares whole; a vector without `scope` expects no `cut`. Over
`s1` of `scope-a` and `s2` of `scope-b`, each sealed by a seal of version 3, and `s3` of no scope
sealed in §3's form, the cut by `scope-a` is `s1`, by `scope-b` `s2`, and by `scope-c` none, each
`ok` and reporting the findings of its sessions alone. `v3-cut-a-refusal-journals-of-others` adds four refusal journals to
that store, `scope-a`'s that holds, `scope-b`'s with a forged entry, `scope-c`'s with a torn tail and
that of the sources of no scope (`refusal-` of `unscoped`, `s3`'s) that holds: the verdict by `scope-a` reports `scope-a`'s `journal-from` alone and is `ok`, since a refusal
journal's finding or observation stands in the verdict of the scope it names alone (ADR-0059 §8). Sessions sealed by seals of version 2 are
cut by the scope those name. A session no seal closes whose receipts carry another scope and a
salt is of another, its `session-open` observation not reported; one whose receipts carry no salt
is named unattributed, its findings reported, and the verdict is not `ok`; so is a session sealed
in §3's form at a count the store does not hold (`tail-rollback`), and a sealed session of version 3
the store does not hold that no record names (`sealed-session-missing`). A session holding no
receipt under a seal of version 3 is named unattributed with no finding naming it, and the verdict is
not `ok` by the cut alone; one sealed by a seal of version 3 that no receipt's scope and salt digest
to is named unattributed too, beside its `seal-scope-mismatch`. A removed session is cut
by the scope its record names, observed `session-removed` in that cut alone. A session whose
receipts carry `scope-a` is of `scope-a` whatever its seal names (`seal-scope-mismatch`) and
whatever the artifact step finds of them (`artifact-mismatch`). A receipt changed after signing
to carry `scope-a`, in a session sealed by a seal of version 3 for `scope-b`, is
`signature-mismatch` and carries no scope the cut counts: the session is of another by the receipt
that passes the signed orders. A verifier written before the
option refuses it, which disagrees with each of these vectors.

Five more of that name are of a session that holds nothing (`SPEC.md` §4, "A verdict by scope";
§5a; ADR-0042, decision 10 and its amendment), each over the store of `v3-cut-two-scopes` with a
session `s4` more, cut by `scope-a`, and written by `go/empty_session_vectors_test.go`, whose
hand-over record and take-up line are signed under `TEST-SEED`. Two session directories holding
no receipt file, closed by no seal and named by no line, are passed over: the verdict is `ok`,
reports nothing of them, and counts them in `cut.passedOverUnnamed`, 2
(`v3-cut-sessions-holding-nothing`). Each of the others is unattributed, its findings reported,
and the verdict not `ok`: the same directory named by a hand-over record at count 1, or by a
take-up line of a session left open, each `handover-rollback` beside `unregistered-session`
(`v3-cut-a-session-holding-nothing-a-hand-over-record-names`,
`v3-cut-a-session-holding-nothing-a-take-up-line-names`); named by the removal file's only text, an
object with no line feed after it, which loads no record but names the session
(`v3-cut-a-session-holding-nothing-a-removal-line-names`); and a directory holding one receipt file
of no bytes, `malformed`, beside a directory holding none that is passed over and counted, 1
(`v3-cut-a-session-holding-an-empty-receipt-file`). A verifier written
before the rule (v0.57.0, in Go and in TypeScript) names every session holding nothing
unattributed: it disagrees with the first and the last, and agrees with the other three. The store's verdict whole finds each directory holding nothing
`unregistered-session`, as `empty-session-directory` does.

Ninety are of the removal key (`SPEC.md` §3i; ADR-0092): a line of kind `removal-key` in
the registry, signed by the key in force, names a key that signs `session-removal` records alone,
the keys that acknowledge and permit, and a window; a record under it holds only in the force of
its statement, in a `retain` range under its key, for a seal of version 3 its scope and salt digest
to, before its run, and carrying an acknowledgment and a permit signed under a key the statement
lists, the permit no earlier than the window after the later of the seal's time and the
acknowledgment's. Each is signed under `TEST-SEED` and holds `journals/operator.jsonl` but for
eight (`v3-removal-key-statement-without-a-journal`, `v3-session-retained-journal-deleted`, the
third `v3-cut-*` and five of the `v3-scope-export-*`), and its observations name each statement that loads (`removal-key`). The removal keys and
the acknowledging keys are made from published seeds, as `TEST-SEED` is: the SHA-256 of the ASCII
text `judgment-pack-gateway corpus removal key 1`, of `judgment-pack-gateway corpus acknowledging
key 1`, and of each ending in `2`; one vector lists the P-256 test key to acknowledge and permit.
They sign nothing real and must never be used by a deployment. The thirty-five `v3-removal-key-*`
are the statement's: stated, replaced, withdrawn, restated after a rotation and with another
window, each `ok`; forged, changed after signing, with a member more, without a window, with a
window of 0, out of order and replayed (`removal-key-forged`, `removal-key-order`); naming the
key in force, an earlier signing key or its own acknowledging key, or a key an admission admits,
and an admission of a stated key (`removal-key-refused`, `key-mismatch`); a rotation to a stated
removal or acknowledging key (`rotation-key-refused`); a line of the first form a run writes,
which stops the statements after it; a line of kind `removal-key` with a float member, which
§1.1's parser does not read and so is no statement, leaving the statement before it in force; a statement no entry names, one in a store with no journal,
and an entry naming another line (`journal-entry-missing`, `journal-missing`,
`journal-entry-mismatch`); and what the removal key may not sign, a receipt, a seal, a rotation,
a statement, a take-up line, an artifact removal, a scope removal, records in a `remove-scope`
range and a `remove-scope` or platform re-read entry, each refused or passed over as a line no
key the walk reached signed. The forty-six `v3-session-retained-*` and `v3-session-removed-*` are
the records': `s1` sealed and absent, observed `session-retained` where its record holds, and
`sealed-session-missing`, `retention-seal-time-malformed`, `retention-permit-missing`,
`retention-permit-forged` or `retention-permit-early` where it does not; one of them, a store of
two scopes whose journal was deleted, is `journal-missing`. The three `v3-cut-*` give
`"scope": "scope-a"`, `s1` of the scope by its record; one of them is an export by scope, holding
no journal, and gives `"scopeExport": true` too, its run after a withdrawal what no journal shows.
The six `v3-scope-export-*` are a store as an export by scope holds it, no operator journal: read
with `"scopeExport": true`, `s1` `session-retained`, and `retention-permit-early`,
`retention-permit-missing` or `retention-permit-forged` for a permit that fails, each stating
`scopeExport`, `{"operatorJournal": "not-checked"}`, in `expected`; the same store without the
option, `journal-missing`; and a store that holds its journal read with the option, the journal
judged, `{"operatorJournal": "checked"}`. The nineteen `v3-scope-export-projection-*` are
`v3-cut-two-scopes` with an operator journal, exported by `scope-a` as the gateway's writer
writes it, under a fixed salt and time (ADR-0096). Thirteen are of a journal of three abandonments, of `scope-b`, `scope-a` and
`scope-b`: the export holds `store/journals/operator.projection.jsonl`, a hidden item, the
`scope-a` entry restated, a hidden item and the signed statement, and read with
`"scopeExport": true` and `"requireJournal": ["operator"]` it gives no finding and
`journal-projected`; the statement cut away, two items swapped, two hidden items side by side,
and a statement signed by a key the walk does not reach are each `journal-projection-forged`;
the export read with `"scope": "scope-b"`, and a statement naming `scope-b` beside its `scope-a`
item, are each `journal-projection-scope`; one binding another registry (`older-cut`)
`journal-projection-stale`, and an own item whose `registryFrom` is past the registry, or
before the statement's `journalFrom` (`offset-decreases`), `journal-projection-mismatch`, each
signed again by the key in force; the export without the file reads as before, no finding; the
export read as a whole store observes `journal-projected`; and the store it was made from, the
projection beside its journal, is `journal-unknown`. `removed-scope-seal` is of a journal holding
a `removed-scope-seal` entry of `scope-a` between two of `scope-b`: its projection restates it as
an own item, `journal-projected`. The last four are of a journal of an abandonment of `scope-b`
and the entry `gateway store remove-scope --scope scope-a` makes, its range `s1`'s
session-removal record and `scope-a`'s scope-removal record: the projection restates it, and the
export gives `journal-projected` beside `s1` `session-removed` (`remove-scope-holds`); the item's
`removalDigest` changed (`range-mismatch`), and the item taken away so that the scope-removal
record lies in no own range (`scope-removal-unheld`), each signed again, are
`journal-projection-mismatch`; and the export without the file, its removal file holding records,
is `journal-missing` (`required-absent`). `release-scope` is of that journal with the entry
`gateway store release-scope --scope scope-a` makes after the removal's: the projection restates
both as own items (ADR-0095 §8), `journal-projected`. A verifier written
before the statement (v0.56.0, in Go and in TypeScript) loads none and reads every record under a
removal key as one no key it reached signed, `sealed-session-missing`.

**`witnesses`.** A vector whose report names witnesses gives them in `expected`
as `witnesses`, each `{"trail", "origin", "keyId"}`, and a runner compares them
with the implementation's as a **set**, order and repetition aside; a vector
without the member expects none, and an implementation that reports none leaves
the member out. They are compared in every vector, where observations are compared
only in a vector that states them: a verifier that does not read the member
reports none, and those vectors catch it.

They are as frozen as the rest and were written against the specification, not
against an implementation: no implementation answered them when they were
written, and the first that did was built afterwards to the text. `gateway
conform` reads both directories. A vector that fails is a specification
question before it is an implementation one, the same rule as above.

## P-256 vectors

**`p256/stores/*.json`** — 20 vectors for ECDSA P-256 with SHA-256, the `ES256` algorithm of
[ADR-0053](../docs/adr/0053-an-ecdsa-p256-signer-at-a-key-services-hsm-protection-level.md): a
record a P-256 key signs carries `alg: "ES256"` inside what it signs, its signature is `r||s` in
128 lowercase hexadecimal characters with s ≤ (n − 1)/2, and its key is the 33-byte compressed point
in 66. Each vector is a store, read by the store runner and the process contract as the vectors of
`stores/` are. Each but one pins `TEST-PUBLIC-KEY` and reaches the P-256 test key through a rotation
in its registry, whose `key-rotation` carries `nextAlg` and whose `key-continuation` carries `alg`.
That one, `p256-pinned-from-first-receipt`, is a store the P-256 test key signed from its first
receipt, with no rotation; it gives `"publicKeyAlg": "ES256"`, and the runner passes
`--public-key-alg ES256` with the 66 characters of `TEST-P256-PUBLIC-KEY` on standard input (the
process contract, below).

Three verify: the rotation from Ed25519 alone (`p256-rotation-from-ed25519`, `rotations` one), a
version 3 receipt and its seal of `SPEC.md` §3's form signed over five members, `alg` among them
(`p256-receipt-sealed`), and receipts of a scope identifier under a seal of version 3 carrying `alg`
(`p256-scoped-seal`). Eleven refuse: the receipt with s replaced by n − s, `signature-mismatch`
(`p256-receipt-high-s`); a version 2 receipt holding `alg`, `malformed` (`p256-v2-receipt-with-alg`);
the receipt's signature as DER, `malformed` (`p256-receipt-der`); `alg: "ES384"`, `malformed`
(`p256-receipt-unknown-alg`); `alg` beside the key id of `TEST-PUBLIC-KEY`, and a P-256 signature with
no `alg`, each `key-mismatch` (`p256-receipt-alg-on-ed25519-key`, `p256-receipt-no-alg`); the seal
with `alg` removed, which loads nothing, `unregistered-session` (`p256-seal-alg-stripped`); and four
rotations: a 66-character `next` with no `nextAlg`, `rotation-break`
(`p256-rotation-next-alg-missing`); the `key-continuation`'s s replaced by n − s, `rotation-break`
(`p256-rotation-continuation-high-s`); a `next` whose x has no point, `rotation-key-refused`
(`p256-rotation-next-off-curve`); and a `next` of 130 characters, the uncompressed point,
`rotation-break` (`p256-rotation-next-uncompressed`).

Three hold the hand-over record and the take-up line (`SPEC.md` §3h) over `p256-scoped-seal`, each
line carrying `alg: "ES256"` and signed by the P-256 test key: a record naming the session's scope
by its seal's digest, and its take-up line, `ok`, observed `handed-over` on receipt 0
(`p256-handover-taken-up`); a record naming no scope over the scoped session,
`handover-scope-mismatch` (`p256-handover-scope-unnamed`); and a take-up line without `alg`, which
loads nothing, `handover-not-taken-up` (`p256-handover-takeup-alg-stripped`).

**`retention-ack/*.json`** — 6 vectors for the acknowledgment line `gateway retain` reads
(ADR-0053 §9), which no verifier reads. Each holds an `acknowledgedBy` list, read as a version-40
engine configuration reads it, one `line`, and `expected`: `{"accepted": true}`, or
`{"refused": <why>}`, the sentence `retain` gives after `acknowledgment line <n> `. `gateway conform`
runs them in process, with no process-contract command, whatever implementation is under test: a
valid P-256 line, a high-S one, a DER one, one with an unknown `alg`, one with `alg` on a key listed
as Ed25519, and a P-256 signature with no `alg`.

**`retention-permit/*.json`** — 28 vectors for the permit line (ADR-0092 point 3a; `SPEC.md` §3i),
which a verifier reads inside a record under a removal key beside the acknowledgment line. Each
holds an `acknowledgedBy` list, read as a version-40 engine configuration reads it (`TEST-SEED`'s
key and the P-256 test key), a `window` in days, the seal (`sessionId`, `signature`, `finalCount`,
`sealedAt`), the `acknowledgment` line, the permit `line`, `now`, the job's clock, which no reader
reads, and `expected`: `{"accepted": true}`, or `{"refused": <why>, "finding": <status>}`, the
sentence and the finding a reader gives the session, with `retain` beside them where the answer
`gateway retain` gives differs. `gateway conform` runs them in process, with no process-contract
command, whatever implementation is under test. Four are accepted (an Ed25519 permit, a P-256
one, a P-256 permit beside an Ed25519 acknowledgment, and one at the window to the second); two
are early, one of them by one second; eight state a time outside the one grammar,
`YYYY-MM-DDThh:mm:ssZ` naming an instant the calendar holds (an offset, a fraction, a 60th
second, 30 February and a date alone in the seal; a fraction in the acknowledgment; an offset
and a 60th second in the permit); one acknowledgment precedes the seal; four are another line
(over the acknowledgment's prefix, the acknowledgment itself, a member more, changed after
signing); five are refused for the key (unlisted, P-256 with no `alg`, `alg` on an Ed25519 key,
high S, DER); three name another session, seal or count; and a permit dated a year ahead is
accepted by a reader and kept by `retain`, more than 300 seconds past its clock. A verifier or a
`retain` that reads a time with a general parser takes the offset and the fraction, and fails
those vectors.

**Scoped actions and their read-backs** (ADR-0054 decision 1; `SPEC.md` §1.2a, §1.2b).
`v3-action-scope-valid` holds an action receipt in a session of a scope identifier, carrying `scope`
and `scopeSalt`, under a version 3 seal: `ok`. `v3-action-scope-seal-mismatch` seals it over another
scope: `seal-scope-mismatch`. `v3-readback-scope-same` holds an uncertain action and its read-back of
one scope: the read-back resolves it, and every receipt is `ok`. In `v3-readback-scope-differs`
(two scopes), `v3-readback-scoped-of-unscoped-action` and `v3-readback-unscoped-of-scoped-action`, the
read-back is in another session, of another scope or of none, and is
`action-reconciliation-unresolved`; v0.38.0 makes no such check.

**`key-history/*.json`** — 29 vectors, verify-only, for the key history a consumer of
`GET /publickey/history` checks (`SPEC.md` §3e, both versions; ADR-0055 §9), which no verifier of a store
reads. Each holds `pin`, the name of a published key (`TEST-PUBLIC-KEY` in every vector), or
`{"alg": "ES256", "key": <hex>}`; `requireVersion`, optional, `"2"`; `history`, the answer's exact bytes
as a JSON string; and `expected`: `{"accepted": {"keys": <distinct keys>, "inForce": <keyId of the last
entry>}}`, or `{"refused": <class>}`. The class is one of eight, and is part of the corpus contract: a
check that refuses a vector for another class disagrees with it. `version` is a version unknown or not
the one required; `form`, the members, their forms and their presence; `key`, a key rule, a `keyId`, a key
repeated, or a first key that is not the key pinned or the key at the boundary; `rotation`, a pair that is
not a rotation from the entry before; `ordinal`, an ordinal that is not its place in its store; `time`,
`validFrom`, `validTo`, `rotatedAt` or `continuedAt` out of order; `continuation`, a continuation of the
wrong form, signed by the wrong key, or of the wrong `keyId` or `alg`; and `carried`, a `keyHistoryDigest`
that is not the history before. `gateway conform` runs them in process, whatever implementation is under
test, and `verify-ts`'s corpus test runs them through its own check. `gateway verify-key-history` and
verify-ts's `verify-key-history` (`SPEC.md` §3e) are run over them too, from a file, each held to one line
of output for each vector: `{"accepted":true,"version":<version>,"keys":<keys>,"inForce":<inForce>}`, or
`{"accepted":false,"refused":<class>}`. Eight are accepted: one key under
version `"1"`; `kh-v1-ordinal-given-twice`, two rotations of ordinal 1 that version `"1"` accepts; one
store; two stores across a continuation, with the same two statements; three stores under one key; a
`base`; a `base` holding the repeated ordinal; and a continuation a P-256 key signs. Twenty-one are refused:
`kh-v2-ordinal-given-twice`, the same two statements in one store, `ordinal`, which is the pair a reader of
the history alone could not tell apart before version `"2"`; an ordinal skipped, and ordinals that keep
counting across a store, `ordinal`; a store without a continuation, a `base` of version `"2"`, a store
with an unknown member, and four values the canonical form does not hold (a lone surrogate as
`keyHistoryVersion`, the number `1.0` as `keyHistoryVersion`, a lone surrogate inside a `keyRotation` string
and one inside a continuation string), `form`; a continuation signed by another key, with one bit of its signature
changed, and with its `alg` removed, `continuation`; a digest naming the version `"1"` bytes, and a history
before the continuation changed, `carried`; a store that does not start at the key before it, and a key
repeated across stores, `key`; a continuation stamped before its key or after the next rotation, `time`;
version `"1"` where `"2"` is required, and version `"3"`, `version`. The statements and continuations were
signed once, from `TEST-SEED`, the published rotation seeds and `TEST-P256-SCALAR`, by a script
independent of this repository (its own canonical form, Node's Ed25519 and ECDSA P-256, low-S), and are
frozen: no test signs them again.

**Approval citations** (ADR-0054 decision 3; `SPEC.md` §1.2a, `action.approvals`). Fifteen of
`v3/stores` hold an action receipt that cites approval records. `v3-action-approvals-valid` cites a
single and a standing record and is `ok`. Twelve are `malformed` at §1.4 order 1, one for each rule of
the form: a `kind` other than `"single"` or `"standing"` (`-kind-other`), a digest in uppercase
(`-digest-uppercase`), an id holding a tab (`-id-control-character`), an empty array (`-empty`), nine
entries (`-nine-entries`), one id twice (`-id-twice`), an entry with a fourth member
(`-member-extra`), an object in place of the array (`-not-an-array`), an entry that is a string
(`-entry-not-an-object`), an entry with no digest (`-entry-member-missing`), a digest with no
`"sha256:"` prefix (`-digest-prefix-missing`), and an empty id (`-id-empty`). `-appended-after-signing` adds a well-formed citation after the receipt was signed,
and is `signature-mismatch`. `v3-action-single-approval-cited-again` holds two action receipts that
cite one single record, by id and digest: both are `ok`, and each carries the observation
`approval-cited-again`. v0.38.0, which does not read the member, returns `ok` for every one but
`-appended-after-signing`, and makes no such observation.

**Resolved approval citations** (ADR-0063; `SPEC.md` §1.2a, `action.approvalsResolved`). Five more
of `v3/stores` hold the gateway's mark that every citation resolved in its approval-record
directory before the write. `v3-action-approvals-resolved` is `v3-action-approvals-valid` with the
mark `true`, and is `ok`; `v3-action-approvals-claimed-only` cites one single record with no mark,
as a gateway that names no directory signs it, and is `ok`. Three are `malformed` at §1.4 order 1:
the mark `false` (`-resolved-false`), the string `"true"` (`-resolved-string`), and the mark on an
action that cites no record (`-resolved-without-approvals`). A verifier resolves nothing again: it
holds no directory. v0.40.0, which does not read the mark, returns `ok` for all five.

**`dry-run/*.json`** — 12 vectors for the dry-run receipt (`SPEC.md` §1.2c), which `gateway
verify-dry-run` and verify-ts's `verifyDryRun` read and no receipt verifier accepts. Each holds the
receipt's bytes as `receipt`, `publicKeyAlg` `"ES256"` where it is signed by the P-256 test key,
`expected`, the report's `ok` and the statuses of its `findings` (`malformed`, `key-mismatch` or
`signature-mismatch`), and `asReceipt`, the §1.4 status that every receipt verifier gives the same
bytes held as `receipts/s1/0.json` of a store: this release's, and v0.38.0's, which has no dry-run
command. `gateway conform` runs them in process, whatever implementation is under test: a valid one
under each key (`valid`, `p256-valid`), one whose action carries `adapter` (`adapter-present`), one
with no `request` (`member-missing`), a receipt's members signed under the dry-run prefix
(`relabelled-as-receipt`, `signature-mismatch` as a receipt), a scoped one as a store holds it
(`in-a-store`), one naming another key (`key-mismatch`), the same holding a number canonical JSON
admits none of (`non-canonical-under-another-key`, `malformed` before the key is compared), and one
signed under the receipt prefix (`signed-under-the-receipt-prefix`), and one whose action carries
`approvalsResolved: true` (`approvals-resolved`, ADR-0063), `ok`.

**The key and the signature vectors.** `TEST-P256-SCALAR` is the synthetic scalar, the 32 bytes `01`
repeated, published for building vectors alone, as `TEST-SEED` is. `TEST-P256-PUBLIC-KEY` is its
compressed point, `026ff03b…ca16`, key id `dbdb99c64b3d511f72c88fb6c054da73`. `p256-vectors.json`
sits beside `ed25519-vectors.json`: ECDSA P-256 SHA-256 signatures under that key, each with its
high-S twin, which every implementation's own tests verify and refuse.

**Made once, independently, and frozen.** Every P-256 signature here, and the Ed25519 signatures of
the records these vectors re-sign, were made once by a script using Python's `cryptography` 44.0.0
(over OpenSSL), not by this repository's code: the signing input is the kind's prefix and `SPEC.md`
§1.1's canonical form, which the script checks against the canonical bytes of the vectors it starts
from, and each ECDSA signature is normalized to low-S and written as `r||s`. ECDSA signatures are not
reproducible, so the vectors are verify-only: no test signs them again, and the script is not kept
in the repository.

## Witness vectors

**`witness/*.json`** — 54 vectors for the checkpoint witness's statement (`SPEC.md` §8),
each a reading of §8.6: the trail being verified (`trail`), the witness keys supplied, in
order (`keys`, each 64 lowercase hexadecimal characters), the statements files
(`witness`), a head file when there is one (`head`), and the answer expected
(`expected`). Each also names its family and says in `note` what it holds and why.

| Family | Vectors | What they hold |
|---|---|---|
| `valid` | 9 | chains that read: one statement; read to a head; a conflict after a later checkpoint, which leaves coverage where it was; a retired trail; one chain in two files, out of order, with blank lines, a statement in both and a last line with no newline; a statement respelled, which is the same statement; a chain running past its head; a head one past the statements supplied, which joins the chain; a head alone at index 0 |
| `begins-late` | 3 | a chain without its index 0, with and without a head, and nothing supplied: `witness-chain-broken` |
| `equivocation` | 2 | two statements at one index, both verifying, in one file and as a head: `witness-equivocation` |
| `head` | 2 | a head more than one index past the statements supplied, `witness-head-unreached`; and one index past, naming another statement's signature, `witness-chain-broken` |
| `key` | 6 | the key rule of §8.4: two encodings that are not canonical, which a lenient decoder reads as the identity, and two keys of small order, each with a statement no private key made that such a decoder verifies, refused before anything is read; a key that is no point, refused although the chain verifies under another key supplied; and a key of mixed order, accepted |
| `signature` | 8 | the equation of §8.4: a signature only the cofactored check accepts, two ways; `S` of L or more; an `R` of small order that the equation accepts; a `keyId` naming no key supplied, and one naming another key supplied than the one that signed; a statement altered after signing, whose findings are its own and no hole's; and a signature checked before a trail |
| `trail` | 1 | a statement of another trail: `witness-trail-mismatch` |
| `malformed` | 6 | a member the format does not define and a fifth member of the checkpoint, each signed with it; another `witnessVersion`; an index spelled `-0`; a signature in upper case; a head file of two statements: `witness-malformed` |
| `chain` | 10 | the chain rule of §8.6: a hole, and one whose next statement names the signature before it; a previous signature not the one before; index 0 naming a previous and index 1 naming none; a checkpoint sequence not increasing; a conflict above the latest checkpoint and one with none before it; a retirement not last and one repeating an earlier checkpoint: `witness-chain-broken` |
| `bound` | 7 | the bounds of §8.7, at and one past each: 16 keys, 67108864 bytes, 110000 statements; and 4194304 one-byte lines, far over the statement bound within the byte bound, refused without keeping every line |

**The answer.** A refusal is `{"refused": <reason>}`, compared whole: its reason, and no
other member. A reading is
`{"ok": false, "findings": [...]}`, its findings compared as a **set** of names — how many
times, and where, a reader reports one is not normative here — or, with no finding,
`{"ok": true, "findings": [], "reading", "headIndex", "highestIndex", "latestCheckpoint":
{"index", "sequence", "witnessedAt"}, "conflicts", "retired"}`, every member compared:
`reading` is `"current"` with a head and `"historical"` without; `headIndex` is the head's
index, or `null`; `highestIndex` is the chain's; `conflicts` are the conflict statements'
sequences in index order.

**A file at the bound.** A file is a string, its text exactly, or
`{"parts": [{"text": …, "times": n}, …]}`, the bytes of each part's text repeated `n`
times, in order. The five vectors of the byte and statement bounds are stated so: one
statement and 67107902 or 67107903 blank lines, or one statement line 109999 or 110000
times — each beside a head file holding the same statement — or 4194304 lines of `x`,
rather than landing files of up to 64 MiB. A runner writes the bytes out in full before an
implementation reads them, so what is read is the file, never the description of it.

**The keys.** The statements are signed under `TEST-SEED`, since a witness signs with the
gateway's seed (`SPEC.md` §8.3), and verify under `TEST-PUBLIC-KEY`. No other seed is in
the corpus. The other keys a vector supplies are public keys only: the base point times 1
to 16, whose secret is their own name and which sign nothing here; the test key plus the
point of order 2, a key of mixed order, under which statements are signed with the test
seed's scalar; and encodings the key rule refuses. The signatures were made from
`TEST-SEED` with the `cryptography` package, and those no honest signer makes — an `R` with
a part of small order, `S` with L added, an `R` that is the identity, a key of mixed order,
and the statements under keys of small order — by the arithmetic each vector's note
states, each checked against both the equation and the cofactored check. Every expected
answer was written from `SPEC.md` §8, not computed by a reader; the reference and
`verify-ts` were then written to agree with them. Like the rest of the corpus, no
generator for them is kept here.

**No vector lands unread.** `gateway conform` refuses a corpus that holds an entry it does
not read — a file or directory at the top it has no rule for, anything but vectors among
the vectors — a witness vector with a member it does not know or of a family it does not
read, one whose `name` is not its file's, and one whose `expected` holds a member its form
does not, at any depth, and a store vector, of `stores/` or `v3/stores/`, with a member it
does not know, at the top or in `expected`. Store, witness and witness recovery vectors are
held to that: a member the runner does not read refuses the corpus. `canon.json` is not:
read for its vectors' `inputJson`, `expectedHex` and `reject`, it passes over any other
member, such as a vector's `expectedUtf8`. A member is read by its exact name, in every
family (`SPEC.md` §7): one whose name differs from a member the runner reads, if only in
case, such as `Authority` beside or in place of `authority`, is a member it does not read,
refused in a store, witness or witness recovery vector and passed over in `canon.json`.
Every file is UTF-8, and a name is compared as decoded, its escapes read: `"\u006fk"` is
`ok`, so an object giving both gives one name twice. In every family `note` is the member
for commentary, read by no comparison. Every file of every family is read as exactly one JSON value, with
nothing after it and no member given twice in one object at any depth, and a recovery vector
whose run never reaches a fault it declares disagrees. It also refuses a corpus whose counts
this README misstates: the
totals of `canon.json`, `stores/`, `v3/stores/` and `witness/`, and each row of the family
table above. `gateway conform` checks them on every run, the image's and a release's
included; `go/conformance_test.go` holds that check to each misstatement. `TEST-SEED` is read by no runner, and
`ed25519-vectors.json` by each implementation's own tests rather than through the process
contract, which carries no raw signature.

## Witness recovery vectors

**`witness-recovery/*.json`** — 25 vectors for the witness's own storage, written against
`docs/adr/0013-checkpoint-witness.md` §4 ("Endpoints and storage": the log, the marks, the
registrations, the order sign, durable, marked, published, the start-up checks, and the three
rules of recovery), not against `SPEC.md`, which leaves a witness's storage to it. They live
beside `witness/` rather than in it because they are not readings of a chain: a reader holds a
witness's statements, never its log, its marks or its registrations, so neither `verify-ts` nor
the runtime has anything to answer them with, and they are not in the process contract.
`gateway conform` runs them against this implementation's witness only, and only on Unix,
where a witness keeps its files; with `--impl`, or elsewhere, it reads every one and holds it
to its form and to the counts here, and runs none.

Each vector gives the files a witness finds (`files`: `log`, `marks`, `registrations`, each
its exact text, a file absent when it is not given), the witness's clock (`clock`), how it
registers trails (`registration`), the statements its writer may make (`statements`), and
`steps`, each one action with what it is expected to give:

- `open`: the start-up checks, expected to give an `outcome` and `findings`, the set of names
  found. The witness starts on `start` alone, and stays open for the steps that write.
- `repair`: what the three rules allow and nothing else, expected to give the outcome it acted
  on and its findings; `files` then states each file as it must be afterwards, `null` for one
  that must not be there, so a refusal is held to having written nothing.
- `replace`: the operator puts files in place, as a restored log copy.
- `submit`, `retire` and `register`, to the witness open, expected to give an `answer`: the
  statement answers `signed`, `held`, `conflict`, `below-head` and `retired`, each with its
  statements' exact lines, or `failed`, `stopped`, `unregistered`, `registered-elsewhere`,
  `refused-lines`, `nothing-to-retire` or `registered`. `registerOffline` registers a trail
  with the witness stopped. A `fault` fails the first write or sync of one step of the fixed
  order — `append`, `sync`, `mark`, `mark-sync`, `publish`, `register`, `register-sync` —
  leaving in its file `nothing` of what it wrote, a `torn` half of it, all of it but its newline
  (`unterminated`) or all of it (`whole`); a failed sync leaving `nothing` loses what was
  written, and one leaving `whole` keeps it; a sync fails only when it is the one that covers a
  write of that step. That is the state a crash at that step leaves, since the writer writes
  nothing after a failure.
- `concurrent`: submissions at once with one `fault`, reached by whichever writes first, their
  `answers` compared as a set, and at most `notEndingCleanlyAtMost` of the log and the marks
  not ending in a newline afterwards.
- `files` alone compares the files as they are.

The outcomes are the rules' own: `start`; `mark-completed` and `newline-and-mark-completed`,
rule 2's one mark; `set-aside`, rule 1's one release; `registration-set-aside`, for the last
bytes of the registrations, which are never served and are written before anything is signed
under them; `refused`, when the marks are intact and the log does not satisfy them, so that only
a copy of the log that passes the checks against them, or a new key, lets the witness go on —
or when a trail with statements has no registration or a registration line does not read,
until the registrations are restored or the trail is registered with the witness stopped;
and `new-key`, rule 3. Findings use the reader's names where they apply —
`witness-malformed`, `witness-signature-invalid`, `witness-chain-broken` — and, of the files
only a witness keeps, `witness-log-torn`, `witness-log-unterminated`, `witness-marks-lost`,
`witness-marks-torn`, `witness-marks-unterminated`, `witness-mark-malformed`,
`witness-mark-unreached`, `witness-unmarked`, `witness-registration-malformed`,
`witness-registrations-torn`, `witness-registrations-unterminated` and `witness-unregistered`.
As a reader does, the checks stop walking chains at the first statement that fails, so a hole it
leaves is not reported as well.

| Family | Vectors | What they hold |
|---|---|---|
| `accepted` | 2 | a log damaged on disk, refused, then a restored copy that passes against the intact marks, which starts with no repair; and a witness of two trails and every kind of statement answering from what it holds — retired, held, below the head, a conflict signed once and given again |
| `mark` | 2 | a whole unmarked last statement, its mark completed; and one missing only its newline, its newline and mark completed and no index released |
| `set-aside` | 1 | torn last bytes of the log with the marks ending cleanly, set aside and their index released |
| `refused` | 5 | a stale valid backup behind the marks; an acknowledged last statement cut short; a retirement erased by a stale restoration; more than one unmarked statement; an unmarked statement before the log's end |
| `new-key` | 8 | an unmarked last statement that fails the checks, nothing written; a torn published mark with a stale backup log, the statement a retirement; torn, and unterminated, last bytes of the marks; a lost marks file; a damaged mark line and an unreadable one, neither the file's last bytes; both files not ending cleanly |
| `registration` | 2 | a trail with statements and no registration, refused until the operator registers it; torn last bytes of the registrations, set aside |
| `writer` | 5 | an append, a sync and a mark failure on one trail, each stopping signing on another trail until restart; one crash under the writer lock with two trails submitting, in an append and in a mark, at most one file not ending cleanly |

**The order, as well as the outcome.** Every operation a vector's witness makes on its files —
an append, a sync, a cut, a file made, a directory synced, a lock, and the notes of a hold, a
read, a start, a publication, a read-back and the end of a repair or a registration — goes
through one seam, and the runner
holds their order to one rule: nothing is relied on, served or built upon until the bytes it
rests on are durable (`go/witness_trace.go`). In particular, no mark is appended before the
log line it names is synced; nothing is published, and no witness starts, before the log, the
marks and the registrations are synced; no file is cut before the bytes it loses are kept in
the set-aside file, synced and read back from it as its reader reads them; a file made has its
directory synced before anything is written to it; no file is read before it is locked; what a
start, a repair or a registration read is synced, files and directories, before anything after
it; a repair or a registration ends with what it wrote synced; and no statement is appended
while its registration is not synced. A vector whose outcome is right and whose order is not
disagrees. The tests hold the order in which syncs are requested; that each request reaches
the system is one line, `syncToSystem` in `go/witness_log.go`, which a Linux test observes
asking the kernel; that the kernel and its disk then keep the bytes, no test here shows. Every
line a witness writes is held, before it is written, to the function and the 4096-byte bound
its own start reads that kind of line with, and no line is appended to last bytes another write
left: the set-aside file's own are ended where they stand. Every repair leaves every line of the
set-aside file a record, or kept whole by records of the set-aside file itself, and reads the
whole file back to that before it cuts anything. A start or a repair refuses a file whose length
differs from what it read; other bytes of the same length, written by something that ignores
the locks, are not found, and the locks are what keep every other writer of this program out.

**No secret.** The statements are signed under `TEST-SEED` and checked under
`TEST-PUBLIC-KEY` before a step runs. A writer step signs nothing: the runner gives the writer
a statement's signature only for exactly the bytes a statement of the vector signs, so a writer
that builds other bytes — another time, another index, another previous signature — gets no
signature, and the step disagrees. The expected outcomes, findings, answers and files were
written from ADR-0013 §4, not computed by the witness; like the rest of the corpus, no
generator for them is kept here.

## The process contract

`--impl CMD` drives any implementation, in any language, with no dependency on
this one:

- `CMD canon` — stdin: one JSON document (the *text*). stdout: the canonical
  bytes, exactly, no trailing newline. Exit 0 if inside the domain, non-zero if
  refused.
- `CMD verify [--public-key-alg ES256] [--scope <identifier>] [--scope-export] [--ordinary-seals-only] [--artifacts <dir>] [--require-journal <name>]... [--previous <registry>] <store-root> <registry-path> <authority> [<decision-records-dir>]`
  — stdin: the 32-byte Ed25519 **public** key, raw bytes, never a secret; under
  `--public-key-alg ES256`, exactly the 66 lowercase hexadecimal characters of a P-256 compressed
  point, nothing around them.
  stdout: `{"ok": bool, "findings": [...]}`, and optionally the
  `observations` member of `SPEC.md` §4, which the runner compares as a multiset
  for a vector that states them and does not read for any other (above), the
  `witnesses` member, which it compares as a set (above), and the `rotations`
  member, which it compares whole (above). Exit 0
  whenever a verdict was produced; a *failing* verdict is still exit 0. The fourth argument is the
  decision-record directory of `SPEC.md` §4 step 6; the runner passes it
  exactly when the vector carries a `decisionRecords` map, materialized with
  each key as a path under a fresh directory, and passes nothing when the map
  is absent, so an absent map means an absent directory and never an empty one.
  `--ordinary-seals-only` is the option of `SPEC.md` §4, given first, before the
  store root, as `gateway verify` and verify-ts take it; the runner passes it
  exactly when the vector gives `"ordinarySealsOnly": true`, and nothing in its
  place otherwise. An implementation that gives no verdict for a vector run
  under the option, exiting non-zero as one that does not take the option does
  when it refuses it, disagrees with that vector, `store <name>: no verdict
  under --ordinary-seals-only:` and at most 256 bytes of its standard error,
  quoted; the run goes on, and exits 1. No verdict for a vector run without the
  option still stops the run, exit 2.
  `--artifacts <dir>` is the supplied-bytes option of `SPEC.md` §4, given after
  `--ordinary-seals-only` where both are and before the store root; the runner passes
  it exactly when the vector carries a `suppliedArtifacts` map, each key the 64
  lowercase hexadecimal characters of a file's name in a fresh directory and each value
  that file's bytes, and nothing in its place otherwise. No verdict for a vector run
  with it disagrees with that vector, `store <name>: no verdict under --artifacts:`, and
  the run goes on, as under `--ordinary-seals-only`.
  `--require-journal <name>` is the option of `SPEC.md` §4 step 9 (ADR-0056 §6), given after
  `--artifacts` where both are and before `--previous` and the store root, once for each name;
  the runner passes it exactly when the vector gives `requireJournal`, a list of journal
  names, once for each in order, and nothing in its place otherwise. No verdict for a vector
  run with it disagrees with that vector, `store <name>: no verdict under --require-journal:`,
  and the run goes on.
  `--scope <identifier>` is the verdict by scope of `SPEC.md` §4, given first, before every
  other option, and never with a decision-record directory; the runner passes it exactly when
  the vector gives `scope`, and nothing in its place otherwise. Its verdict gives the `cut`
  member, `{"scope", "sessions", "unattributed"}`, and `passedOverUnnamed` where it passed a
  session over, which the runner compares whole, and a
  verdict without the option gives none. No verdict for a vector run with it disagrees with
  that vector, `store <name>: no verdict under --scope:`, and the run goes on.
  `--scope-export` reads the store as an export by scope (`SPEC.md` §5a), given after `--scope`
  where both are and before every other option, never with a decision-record directory; the
  runner passes it exactly when the vector gives
  `"scopeExport": true`, and nothing in its place otherwise. Its verdict gives the `scopeExport`
  member, `{"operatorJournal": "checked" | "not-checked"}`, which the runner compares whole, and a
  verdict without the option gives none. No verdict for a vector run with it disagrees with that
  vector, `store <name>: no verdict under --scope-export:`, and the run goes on.
  `--public-key-alg ES256` pins a P-256 key (ADR-0053 §11), given first, before every other option,
  `--scope` among them; the runner passes it exactly when the vector gives `"publicKeyAlg": "ES256"`,
  standard input then the 66 characters of `TEST-P256-PUBLIC-KEY`, and nothing in its place
  otherwise. An implementation that gives no verdict for a vector run under it, as one that does not
  take the option does, disagrees with that vector, `store <name>: no verdict under
  --public-key-alg:`, and the run goes on, as under `--ordinary-seals-only`.
- `CMD witness --trail <hex> --witness-key <file>... [--witness <file>]...
  [--witness-head <file>]` — the flags of the runtime's `audit verify`: the trail being
  verified; each key a file holding its 64 lowercase hexadecimal characters and a
  newline, in the vector's order; each statements file, in the vector's order; and the
  head file, exactly when the vector has one. stdout: the answer, as above, a refusal
  among them. Exit 0 whenever an answer was given; non-zero when none could be, which the
  runner reports as an implementation that could not answer, never as a refusal.

Findings are compared as a **multiset**: order is not normative. Observations are
compared as a multiset too, and only for a vector that states them; witnesses are
compared as a set, and rotations and a cut whole.

An answer, a verdict or a witness answer, is read by its members' exact names, as decoded
(`SPEC.md` §7). A member whose name differs from one the runner reads, if only in case, is not read:
the answer is compared as one without that member, and an object compared whole (a finding,
an observation, a witness, the rotations, a witness answer's refusal and its
`latestCheckpoint`) holding it disagrees. An answer in which an object, at any depth, gives
one name twice disagrees with that vector, `store <name>: the verdict gives a member twice
in one object:` or `witness <name>: the answer gives a member twice in one object:` and the
name, quoted, at most 256 bytes of it; the run goes on, and exits 1. A name given twice is
looked for once the answer is read as one JSON value and before any member is read, so an
answer giving one beside a member of the wrong type disagrees too. An answer that is not
one JSON value, is not an object, or gives a member the runner reads with the wrong type
still stops the run, exit 2.

## Two implementations again

[`../verify-ts/`](../verify-ts/README.md) is a second implementation of the
format — the canonical form, and registry-anchored verification of both
receipt versions — in TypeScript, written from `SPEC.md` and these vectors
without reading the Go source. CI drives it through the contract above, with
`gateway conform --impl ../verify-ts/impl`, so each implementation answers to
the corpus and neither to the other. Its author was not barred from the
reference, as the Go implementation's author was from the Python one; its
README says what it is on those terms, and its
[`AMBIGUITIES.md`](../verify-ts/AMBIGUITIES.md) records the questions it had
to answer that neither `SPEC.md` nor these vectors settle.

## Ambiguities this corpus surfaced

Recorded rather than silently pinned. Both are now stated in `SPEC.md`, but the
history is kept, because it is the argument for writing specifications down.

1. **Findings order is not normative.** Compared as a multiset. An implementation
   emitting per-session findings in filename-string order reports `0, 1, 10, 2, …`
   for a session with ten or more receipts; one sorting numerically is not wrong.
2. **A failing receipt produces a second, consequential finding.** A receipt that
   fails is excluded from the chain reconstruction, so a failure at `callIndex` 0
   also yields `sequence-broken`, while the same defect later in the session does
   not. That second finding is informative about *position*, not about the defect.

The four `v3-descriptor-*` stores hold SPEC.md §9: a valid capture reference,
missing statement or snapshot artifacts, and changed statement bytes. Inputs and
expected findings are hand-authored; signatures were computed independently
with the published corpus test key, without calling either implementation.
