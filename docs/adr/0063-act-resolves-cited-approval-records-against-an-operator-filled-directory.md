---
status: accepted, 2026-11-24 (accepted at review on gateway #625; option K decided by the maintainer on gateway #581; the directory, the refusal, the scope rule, the byte-identity rule and the unchanged key settled before the build; the mark's form, the segment rule and the bound chosen here)
date: 2026-11-24
deciders: maintainer
---

# /act resolves cited approval records against an operator-filled directory, and the receipt marks the citations it resolved

> **Summary.**
>
> - **Chosen (ADR-0054's option K, as the maintainer decided it on gateway #581):** a member of
>   engine configuration version `52` (`approvalRecordsVersion`), `approvalRecords`, names an
>   approval-record directory: the gateway's, and a scoped write platform's own. The operator fills
>   it. Nothing is synchronized or fetched.
> - **A record** is the file `<dir>/<kind>/<id>`, and its digest is the SHA-256 of the file's bytes.
>   Resolution looks at three names and hashes one file, at most 1 MiB of it. It walks nothing.
> - **Every citation must resolve** before the decision record is looked for and before anything of
>   the key is touched. One that does not is refused `400` at `approvals` with one fixed sentence.
> - **The receipt marks it:** `action.approvalsResolved: true`, under the signature, beside
>   `approvals`, on an action whose citations all resolved.
> - **Without the member,** and below version 52, nothing changes, byte for byte. A citation is then
>   the requester's claim, as ADR-0054 has it. The action key and its identity never change.
> - Option L (a policy that requires a resolved citation) is gateway #622, not this record.

## Context

ADR-0054 decision 3 lets an action cite approval records as `action.approvals`, each
`{kind, id, digest}`, and checks only their form. A citation is the requester's claim. ADR-0054
deferred option K because approval systems keep their records elsewhere, and a directory would need
a synchronization path. The maintainer decided on #581 that the operator fills the directory, by
whatever means it chooses, and that the gateway only reads it. Decision records are the model:
`decision` already resolves its record in a directory per scope (ADR-0054 decision 1).

## Decision

### 1. The member

`approvalRecords` is an absolute path of plain spelling, at the top level and on a platform. It is a
version-52 member. Below 52 either one is refused by name:
`approvalRecords is a version-52 member; engineVersion <m> has no approvalRecords`, with
`platform <name>:` before it for a platform's.

Resolution is turned on by naming the directory, not by the version. At 52 a configuration without
the member is read exactly as at 51, and every citation stays a claim. A gateway that refused every
citation at 52 would make the upgrade itself a refusal of writes that worked the day before.

### 2. Placement, ownership and the scope rule

The directories are placed as `decisionRecords` are:

- A platform's `approvalRecords` is allowed only on a write fixed to a scope identifier. Elsewhere it
  is refused by name, because an unscoped write resolves in the gateway's.
- Where the gateway names one, every write fixed to a scope identifier must name its own. Otherwise
  one scope's citations would stay claims while the gateway's are resolved, and the operator would
  not see it.
- A scoped write's directory is never the gateway's, never another scope's, and never beneath or
  above either (`approvalRecordsApart`). The load compares spellings; the start compares what each
  resolves to, as `decisionRecordsApart` does. Platforms of one scope may share one.
- At start each directory must be there, a directory and not a link, because the gateway never makes
  it and resolution follows no link. It is then held to `holdDecisionRecords`: it, everything
  beneath it and every directory on the way to it are owned by root, the signer or its owner, and
  writable by nobody else.

A scoped action resolves in its platform's directory alone (`approvalRecordsFor`), and an unscoped
action in the gateway's alone. No action looks in another scope's directory. Its answer is therefore
the same, byte for byte, whether or not another scope holds the record (ADR-0041).

### 3. Resolution

At step 16a, after `approvals` is held to its form, each citation is held to the segment rule:

- `kind` and `id` are each one path segment: not empty, not `.` or `..`, and with no `/`, `\`, NUL or
  other control character.
- Every code point is below U+0300.

No code point below U+0300 decomposes, combines or is reordered under NFC. Such a segment is
therefore in NFC, and no other spelling of it names the same file on a filesystem that normalizes
names. Telling an NFC segment with higher code points from a non-NFC one needs the Unicode
normalization tables, which the module does not carry (it has no dependency). So every code point at
or above U+0300 is refused, whether or not the segment is in NFC. This rule is the contract, not a
stopgap (amendment of 2026-12-25, gateway #624). A citation outside the rule is
refused `400` at `approvals` with a sentence that states the rule and names the citation's index.
That sentence is decided by the request alone, before any file is looked at.

Then the directory is opened once for the request as an `os.Root` (Go 1.24 and later): `Lstat` of
the directory must show a directory, not a link, and the root opened must be that directory
(`os.SameFile`). Every look, listing and open below is made through the root, which refuses any path
that leads outside it, a link swapped in at any level included. Each record is resolved:

1. `Lstat` of `<kind>`: a directory, not a link.
2. `Lstat` of `<kind>/<id>`: a regular file, not a link. The directory's listing must hold
   `<kind>`, and `<dir>/<kind>`'s listing must hold `<id>`, each byte for byte, because a look by
   name succeeds by another case of the name on a filesystem that folds case. A citation of `CHG-1`
   is then not resolved by a record stored as `chg-1`. Each listing is read once for the request
   and shared by its citations.
3. The record is opened through the root with `O_NOFOLLOW` and `O_NONBLOCK`. The descriptor's `fstat` must show a
   regular file, and it must be the file of step 2 (`os.SameFile`: the same device and inode).
4. At most 1 MiB + 1 byte is read. More than 1 MiB does not resolve, and the read stops there, so no
   file is read whole to learn that it is too long.
5. `"sha256:"` and the hex SHA-256 of the bytes read must equal the citation's `digest`.

A record that is missing, listed under another spelling of its name, not a regular file, a link at any level, longer than the bound, replaced
between steps 2 and 3, or of another digest does not resolve. Each is answered with the one sentence:

> a cited approval record does not resolve: every citation names a record this gateway holds, by its
> kind, its id and the digest of its bytes, before anything is sent

It names neither the directory nor a path. It does not say which check failed or which citation it
was. Every citation of the action must resolve, not only one. The refusal comes before the decision
record is looked for and before the key is locked, so it leaves no dispatch, no attempt, no
reservation and no receipt. A request on a key whose record has since been removed is refused in the
same way before its retained answer is read, as a removed decision record already refuses one.

On Windows, `O_NOFOLLOW` is not a flag. The open is plain, and the `Lstat` of step 2 refuses a link.
The engine configuration does not run there (`engine_other.go`), so no Windows gateway resolves a
citation.

### 4. The mark: one action-level member

`action.approvalsResolved` is `true` where every citation of the action resolved, and absent
otherwise. It is signed with every other member. The alternative was a `resolved: true` on each
`approvals[]` entry. The action-level member was chosen for three reasons:

- **It says what is true.** Resolution is all or nothing: an action with one citation that does not
  resolve is refused. A mark on each entry could express a partial resolution that the gateway never
  signs, and verifiers would have to classify it.
- **Older verifiers read it.** An `approvals[]` entry is exactly `{kind, id, digest}`, so a v0.40.0
  verifier would call every receipt with a fourth member `malformed`. An action receipt's `action`
  tolerates a member it does not know, so a v0.40.0 verifier returns the verdict it returned before.
- **It keeps the key.** `approvals` stays the request's own member, the one the key's approved
  content and identity version 3 are computed over (decision 6).

The mark is `malformed` (§1.4 order 1) when it is present and not the JSON value `true`, and when it
is present on an action with no `approvals`.

**What the mark proves.** A verifier holds no approval-record directory and resolves nothing again.
A receipt that verifies and carries the mark establishes that the signing gateway found a regular
file with each digest under its directory, at `<kind>/<id>`, before the write was sent. That
directory is the one for the action's scope. It does not establish what the record says, that its
issuer wrote it, or that it is there now. A receipt without the mark establishes what ADR-0054 says
of a claim.

### 5. A dry-run

A dry-run runs the write's ladder through the decision record, so it resolves the citations as the
write does. A citation that does not resolve refuses it with the same sentence. One whose citations
resolve carries `approvalsResolved: true` in its dry-run receipt's `action`, which this release's
`verify-dry-run` accepts. A v0.40.0 `verify-dry-run` finds such a dry-run receipt malformed; it accepts
the action receipt.

### 6. The action key and identity

Resolution is the gateway's fact, not the request's. The approved content of §1.2b and identity
version 3 are computed over the request's `approvals`, which resolution does not change. A key
reserved without the directory and replayed with it, or the reverse, is answered from its reservation
and is never `action-key-conflict`.

## Consequences

- **Good:** a receipt can tell a checked citation from a claimed one. Option L (#622) can then
  require a checked one.
- **Good:** no synchronization path is designed or run. The operator owns the directory's freshness.
- **Bad:** one more directory per scope for an operator who wants resolution. A scoped write must
  name one once the gateway names one.
- **Bad:** ids with a code point at or above U+0300 cannot be resolved, even in NFC. This is kept as
  the contract (amendment of 2026-12-25, gateway #624).
- **Bad:** a request lists the directory and each cited kind's directory, once each, whatever the
  number of its citations (at most 8), so its cost grows with the number of records of a kind. A
  listing kept between requests is not built. From engine version 71 a request lists nothing in a
  directory the start probed (amendment of 2026-12-25, gateway #626).

## What is not established

- A level swapped for another directory inside the root between the look and the open is opened
  through, and the record there is then held to be the file looked at (step 3). A level swapped for a
  link leading outside the root is refused by the root.
- The directory's ownership is checked at start, not on each request, as for decision records.

## Tests

`go/approval_records_test.go` and `go/approval_records_unix_test.go`: one citation and eight of both
kinds resolve; each way of not resolving gives the one answer, byte for byte, with no dispatch,
reservation or store change, and so does one bad citation among eight; each rejected segment; a
symlinked record and a symlinked kind directory; a record replaced, between the look and the read,
by a file of the same bytes; scope isolation with byte-identical answers; the bound and one over; no
directory answers as before; the member refused by name below 52, and a configuration without it
read alike at 51 and 52; the key replayed across the switch; a dry-run; placement and the start
check. Corpus vectors `v3-action-approvals-resolved`, `-claimed-only`, `-resolved-false`,
`-resolved-string` and `-resolved-without-approvals` are read by `gateway conform` and by verify-ts.

## Amendment (2026-12-25): the segment rule is the contract (gateway #624)

Gateway #624 asked how to accept every NFC `kind` and `id`, not only those whose code points are all
below U+0300. Three ways were weighed: the module's first dependency for Unicode normalization,
generated normalization tables carried in the module, or the rule kept as it is. The maintainer
chose the last. The rule of section 3 is the contract:

- each of `kind` and `id` is one path segment: not empty, not `.` or `..`, with no `/`, `\`, NUL or
  other control character;
- every code point is below U+0300.

A segment with a code point at or above U+0300 is refused, in NFC or not, by the request alone,
with the sentence of section 3. The reason: these names become file names, and a small, stated set
of characters is the usual practice for such names. No code point below U+0300 decomposes, combines
or is reordered under NFC, so no table is needed to hold it, and the module keeps no dependency.
Nothing changes in what the gateway reads, answers or signs, so no engine version is needed. A
request to cite records in another script reopens the question.

Verifiers do not check the rule. A verifier holds `approvals[].id` to the form of `scope` (SPEC.md
§1.2a) and `kind` to `single` or `standing`, and never to the segment rule, which is the gateway's
rule for naming a file, not a form of the receipt. So no vector is added. The bound is tested in Go
instead: U+02FF is accepted alone and beside other characters, and U+0300 is refused alone, first,
last and between (`TestTheApprovalSegmentBoundIsBelowU0300`); at `/act` a record whose id ends in
U+02FF resolves, and a citation whose id holds U+0300 is refused with the rule's sentence
(`TestAnApprovalIDAtTheBoundResolvesAndOnePastItIsRefused`).

## Amendment (2026-12-25): a start check in place of the listing (gateway #626)

Section 3 holds a name byte for byte by listing the directory and the kind's directory at each
request. Its cost grows with the records of a kind. Gateway #626 weighed the choices, and the
maintainer chose a start check. From engine configuration version 71 (`approvalLookupVersion`):

1. **The probe.** At start, after the ownership checks, each approval-record directory, the
   gateway's and each scope's, is opened as an `os.Root`. Its device is read. One empty file is
   made in it, exclusively, at mode 0600, named `.gateway-name-probe-`, 32 random hexadecimal
   characters and `-é` (U+00E9). It is looked for under its name with its ASCII letters in upper
   case, and under its name with `é` decomposed (e and U+0301). Then it is removed. A look that
   finds it, or one that answers neither found nor absent, refuses the start, naming the member.
   So does a removal that fails, naming the file. Each kind's directory there at start must be on
   the directory's device, or the start is refused.
2. **Nothing left behind.** The file is removed before the start goes on. Only a start stopped
   between the make and the remove leaves it. It is a dot-file at the top level and not a kind's
   directory, so it resolves nothing. Its name is random, so a later start never meets it.
3. **A directory the gateway's user may not write.** The make fails (no write permission, a
   read-only mount, or any other cause). Then the start looks for each kind's directory there
   under its name in upper case, which writes nothing, and refuses where one is found as the same
   directory. Otherwise the directory keeps the listing of section 3, and the start says so on
   stderr. This is safe: the listing is the check of every version below 71, and it holds a name
   byte for byte on any filesystem. Refusing instead would make a read-only directory, which
   section 3 serves today, stop a start at 71 that has no other reason to stop.
4. **The look by name.** In a probed directory a request lists nothing for a name of ASCII
   characters alone. It looks the kind's directory and the record up by the name cited, as before,
   without following a link. Before it trusts a look:
   - the directory and the kind's directory must be on the device the start read;
   - neither the kind's directory nor the record may be found as the same file under its name with
     the case of each letter swapped.

   A kind or an id with any code point outside ASCII is found by the listing of its directory
   instead, as below version 71. A filesystem that folds case folds such a name in full (`ß` as
   `ss`), and no swap of one letter's case shows that: the swap of `ß` is `ß` itself, and that of
   `İ` is `i`, which is not its fold.

   Where either fails, the citation is refused `400` at `approvals` with a sentence of its own,
   `approvalUnprobed`. It names no directory or path. Nothing falls back to the look by name. The
   swapped-case look catches a directory that folds case on its own, which a device does not show:
   one created with a case-folding flag on a filesystem that offers it, moved in on the same
   device. Two names of one file that differ only in case (hard links) are refused the same way.
   The directory's inode is not compared, so a directory replaced by a rename on the same
   filesystem still serves.
5. **Scoped directories.** Each is named in the configuration and must exist at start, so each is
   probed at start. None is created later.
6. **Links on the way.** The directory itself is never a link (section 2). A link on the way to it
   is followed, as before. One changed after start to lead to another filesystem is refused by the
   device check. One changed to lead elsewhere on the same filesystem meets the swapped-case look.
7. **A kind's directory that is a mount point.** Refused at start. One mounted after start is on
   another device, and its citations are refused.
8. **A configuration re-read** (ADR-0064) runs the start's checks again, so it probes every
   directory again and is refused where a start would be. A platform it adds or reloads takes the
   new probe. A platform it keeps keeps the probe in force.
9. **Windows.** The engine configuration does not start there (section 3). A device number is
   read on a Unix system alone, so a version-71 start with an approval-record directory is refused
   there too.

Below version 71 nothing is probed, and each request lists as in section 3, byte for byte. No member
is added, and no receipt or answer changes but the new refusal.

A filesystem that ignores case or normalization for the whole volume, as some desktop systems do by
default, is refused at 71. Such a directory serves at 70, through the listing.

**What is not established.** The look by name serves ASCII-only names. A name with any other code
point is found by listing, as before version 71, so its request still lists the directory that
holds it. An ASCII name with no letter (digits alone) gets no swapped-case look and needs none,
since nothing in it folds, by case or by normalization. A filesystem that folds names in some of its
directories by another means than a flag (a userspace filesystem, for example) is caught at start
only for the top directory, and at a request only by the swapped-case look or the listing. On a
directory found to fold after the start, the refusal `approvalUnprobed` is given only once a file
answers to the cited name, so it tells the requester that some record exists under a case variant
of that name in their own directory.

Tests: a folding directory refused at start, named, with nothing left (an injected answer to the
probe's looks); the probe at 70 not run; a kind's directory on another device refused at start;
a request that lists no level, by a count of the listings, where 70 lists two; a directory the
probe cannot write kept on the listing, with its statement; a directory or a kind's directory on
another device refused with `approvalUnprobed` and nothing sent, and resolving again once back; a
name that differs only in case never matched, and a hard link in the other case refused; a
name with `ß` or `İ` held to the listing, never resolved by a record stored under its folded
spelling, and a name of digits alone and one with ASCII letters looked up with no listing.
