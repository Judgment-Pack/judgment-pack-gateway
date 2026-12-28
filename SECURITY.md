# Security policy

## Customer MCP bindings

Customer bindings are operator-reviewed source declarations. Their per-tool owner
taxonomy is not an execution grant. Registration refuses contradictions with the
server's recognized annotations, captures complete descriptor digests and pins the
resulting version 3 snapshot. Dispatch checks that approval before calling a tool;
it never refreshes approval on drift. The source's statement names the binding and
snapshot digest, and the existing receipt commits to that statement. A valid receipt
establishes byte lineage under the gateway key, not the honesty of a customer server,
the truth of a descriptor, or that a tool obeyed its declared effect. The descriptor
snapshot is also covered by a separately domain-separated signed capture statement
for new registrations (SPEC.md §9). Its exact bytes and statement are retained as
artifacts. An acquisition names the operator-pinned snapshot, statement and binding;
the verifier refuses either missing artifact or an invalid/mismatched statement.
It trusts only keys reached no later than the receipt's own key. The statement
records the capture's reported time and endpoint, not an independently authenticated
clock. Legacy registrations and receipts without this reference make no such claim;
explicit recapture upgrades a registration. An older verifier's success does not
establish descriptor provenance, because it may ignore the new receipt member.

Registered customer commands default to workspace-write under the operator's
separate sandbox policy. Bubblewrap on Linux restricts writable mounts; the Landlock
fallback is reported as partial because it does not restrict filesystem metadata
changes or connections to local sockets. macOS uses Seatbelt, which is reported as
partial for the same reason about sockets and system services. Windows has no shipped restricted-command backend:
read-only and workspace-write local customer commands refuse before execution,
including registration and acquisition under an existing approval. No token/ACL
sandbox or job-containment claim is made on Windows. Explicit operator-selected
full access runs unrestricted and is reported as not enforced.
A platform without an implemented backend refuses a
restricted command with `sandbox-not-enforced`; full access is an explicit operator
choice. Engine version 13 applies this boundary to the adapter itself and its
descendants through `adapter-sandbox`, which the core holds as it holds an adapter;
the launcher that helper runs comes only from the fixed locations below. The engine
image carries a static bubblewrap at the first of them, `/usr/bin/bwrap`, root's and
with no set-user-id bit, so it confines only where the container's runtime lets the
source's user make a user namespace ([docs/adr/0030](docs/adr/0030-the-engine-image-carries-the-sandbox-launcher.md)). Each
launch is bound to the posture reported for its source: the probe's mode, backend
and policy digest go to the helper, which refuses a changed policy or a backend
that fails at launch rather than falling back, and a launch whose probe measured
the boundary as not holding refuses. Inside bubblewrap the per-user runtime
directory, every listening Unix socket bound to a path, the known container-runtime
sockets and the one `DOCKER_HOST` or `CONTAINER_HOST` names are masked, after the
writable binds, except for a container image source's runtime client, which is
reported as partial. These masks are defence in depth: `enforced` means the
filesystem write boundary holds, and says nothing of local services. A program may
still reach a local service over a Unix socket (one created after the launch,
bound in another network namespace or by a relative path is not masked), and what
that service does is outside this boundary; every bubblewrap report states this
limit. A listening socket with an abstract name, which no mask hides while the
network namespace is shared, makes the state partial. The policy
file is held at start as an adapter is (owned by root or the signer, writable by
nobody else), and its path may not pass through a link inside a source workspace. Its customer adapter
receives the explicit operator flag `--sandbox-enclosing`, which skips only a
redundant inner sandbox. That flag is not proof of enforcement: the adapter reports
`enclosing-operator` / `not-enforced`; the core independently probes the enclosing
boundary. A standalone operator using that flag must supply the enclosing boundary.
Without the flag, customer command startup still establishes its own sandbox.
The check reports the actual backend selected. These controls restrict local
filesystem writes, not network effects or reads available to the source's user.
A customer command's approval (snapshot version 4) binds its executable: the
resolved absolute path and digest of the command's file, of each interpreter a
`#!` line runs (the program `env` finds on the server's PATH included), and of a
script operand. Each start re-resolves and re-digests all of them and refuses a
difference before starting anything. On Linux (amd64, arm64) a binary runs from a
sealed in-memory copy of exactly the bytes digested, so neither a replaced nor an
in-place rewritten file runs. A `#!` script and its interpreters, a script operand,
and every file on macOS and Windows are executed or opened by path after a digest
taken immediately before the start, so a change after that re-check is not
detected. Code loaded by other means (modules, imports, packages fetched at launch,
a binary's shared libraries) is not bound. The sandbox launcher is taken only from
fixed root-owned locations (`/usr/bin/bwrap`, `/bin/bwrap`, `/usr/local/bin/bwrap`;
`/usr/bin/sandbox-exec`), never from PATH; one there that is not root's, or that
group or others can write along its path, or whose program interpreter or library
search path is not held the same way, refuses with `sandbox-launcher-untrusted` and
nothing falls back.
The sandbox launcher starts with an empty environment, and a configured
environment or credentials member naming a dynamic-loader variable (`LD_*`,
`DYLD_*`, `GCONV_PATH`) is refused at registration and every start; at engine
version 13 a platform environment naming one is refused for every wrapped source.
Keep the policy, credentials, signing material and approval evidence outside the
source's writable workspace. Source user separation and the existing custody rules
remain necessary. See [the customer binding contract](adapters/README.md#customer-bindings)
for modes, limits and receipt interpretation.

The wrapper confines container runtime clients, not an external container daemon.
Program posture reports that class as partial even when the client's filesystem
restriction is complete. A runtime socket retains the daemon authority the operator
gave that source. Read-only mode permits no temporary writes; adapters or runtime
clients that require scratch files can fail under it. Such a child failure is not
evidence that the sandbox failed. Expanded permission presets describe companion
approval and operation-family settings; this gateway's filesystem backend enforces
only the mode and does not replace effect approval or source-user separation.

## Support status

This is a **reference gateway**, not a hardened deployment. It is pre-1.0, provides no security,
compatibility, or support service-level guarantee, binds a loopback address unless `gateway serve
--listen` names another, or an engine configuration's `listen` does beside an `identity` and an
acknowledgement and with neither a `witness` nor `mcp` ([Security boundary](#security-boundary)),
has no authorization on its HTTP
surface beyond a checkpoint witness's registrations, its named operators and a platform's `writeRequesters`, and no authentication unless an `identity` is configured (which decides who may call,
never from where; a token presented off the machine can be replayed), and runs as a single operator holding a single signing identity.
It must not be used as the sole control for consequential production decisions, and a `/verify` that
answers `ok` must not be read as a statement that the underlying facts are true — see
[Security boundary](#security-boundary).

## Reporting a vulnerability

Do not open a public issue for a vulnerability that could forge a receipt or a seal, cause
verification to miss a session the gateway actually attested, escape the receipt or artifact store,
disclose or recover the signing key, bypass a fail-closed refusal, or otherwise make the gateway
answer `ok` for a store that is not faithful.

Use this repository's [private vulnerability reporting](https://github.com/Judgment-Pack/judgment-pack-gateway/security/advisories/new)
(Security → Report a vulnerability). If that is unavailable, open a minimal non-sensitive issue
asking a maintainer to establish a private channel. Include:

- a minimal synthetic reproduction;
- the affected endpoint or module and the commit;
- expected and actual behaviour;
- likely impact; and
- any suggested mitigation.

Never include real keys, receipts, source responses, credentials, or proprietary data in a report.
Synthetic fixtures only.

## Security boundary

The ceiling is **byte-lineage, not truth**. Everything below describes what the gateway proves and,
more importantly, what it does not.

**The key is the trust root.** The signing key lives in the service. Its disclosure forges
everything — every receipt, every seal, retroactively. There is no defence against a compromised
gateway, and none is claimed.

**Verification is asymmetric** (receipt versions 2 and 3). Receipts and seals are Ed25519 signatures, so
checking one requires only the **public** key. A verifier gains no power to forge by being able to
verify, and needs no trust relationship with the operator beyond holding the right public key. This
replaced an HMAC format in which anyone who could verify could also forge; that format is gone rather
than deprecated, so the symmetric caveat does not survive in a legacy path.

**But the public key itself must arrive out of band.** Fetching a gateway's public key from that same
gateway and then verifying its store proves *internal consistency*, not authenticity — an impostor
serves its own key and its own store, and both agree. The public key has to be pinned through a
channel that does not depend on the party being audited. Nothing in this repository establishes that
channel; a receipt carries a `keyId`, never a key, precisely so that an implementation cannot
accidentally trust the key a store hands it.

**Signing uses Go's standard library `crypto/ed25519`** — vetted and constant-time. An earlier
revision carried a hand-written pure-Python Ed25519 that was explicitly *not* constant time and was
documented as unfit to hold a real key. Retiring the Python removed that caveat rather than
mitigating it, which is the largest security improvement in this repository's history.
`corpus/ed25519-vectors.json` still checks the signature layer against vectors produced by an
independent implementation.

**A seed and a public key are both 32 bytes**, so no length check distinguishes them. Passing one
where the other belongs is not refused — it silently becomes a *different identity*, whose receipts
fail verification with `key-mismatch`. The gateway prints its `keyId` on startup so an operator can
confirm which identity is live.

**An attestation is not an authentication of the source.** A receipt proves the bytes the gateway
retained are the bytes it attested, under a *caller-configured authority label*. It does not prove
that a genuinely-named upstream produced them. A validly attested but fabricated, incomplete, stale,
or misleading source response yields a valid receipt.

**The caller is outside the trust boundary.** A client supplies a session id, a source name, and
arguments — never a receipt. The gateway produces every receipt, which is what keeps a model or agent
structurally out of the proof path: a caller can assert anything, but it cannot manufacture the
gateway's signature.

Because the caller is untrusted, its inputs are constrained where they reach the filesystem. A session
id names a directory under the store and a verifier **discovers** sessions by enumerating that
directory, so session ids are restricted to a flat token
([`SPEC.md` §2a](SPEC.md)) at the HTTP boundary, at `Registry.seal`, and again at `Store.stamp`. A
value that escaped the receipts root would produce genuinely signed receipts that verification could
never enumerate — `/verify` would answer `ok` for a store missing sessions the gateway itself signed,
silently voiding the coverage guarantee in [`SPEC.md` §3](SPEC.md). Treat any input that can steer
where the gateway writes as a vulnerability in this class, not as a configuration mistake.

**Serve from the command line authenticates no caller, and listens on loopback unless told
otherwise.** `gateway serve <store> <seed> <authority> <registry>` has no `identity`: every request
is admitted and no caller is recorded, so whoever reaches its listener can run any source it is
configured with, with arguments of their choosing, have receipts signed under its key, seal any
session it holds and read `/verify` and `/posture`; `/registry`, `/publickey` and `/publickey/history` are
open to every caller in every form, by design; `/act` is refused, since nobody is a requester. It listens on
`127.0.0.1` unless `--listen` names another address, which is an IP address written out: a name is
refused, so no resolver decides where it listens, and every address of a family is bound only when
`0.0.0.0` or `::` is written out. An address that is not loopback is taken only with
`--accept-unauthenticated-callers` beside it, and the start then writes a line on stderr saying that
other hosts can reach the gateway and that it authenticates no caller; `/posture` says the same in
its `listener-reach` line, `not-enforced`, naming neither the address nor the port. Such a listener
needs something in front of it that decides who reaches it: an authenticating proxy that terminates TLS,
or a private network that admits only the intended callers. The gateway limits neither the rate of
requests nor the number of connections, so what is in front should limit them too. A listener that
is not loopback, in either form of serve, closes a connection idle for a minute, bounds a request's
headers at 64 KiB, and gives the answer of `/registry`, of `/publickey` and of `/publickey/history` 30
seconds each to be written; the bound is per answer, not a server-wide write timeout, since an `/acquire` or an `/act`
has no fixed longest run (a source runs to its timeout, and requests under one action key wait on
each other). The transport is
plain HTTP, so on the
network between a caller and the listener every result and a version 3 response's salts can be read,
and a request changed. `serve --config` takes no `--listen`: an engine configuration's `listen` is a
loopback address unless the configuration has an `identity` and acknowledges that its tokens cross
plain HTTP (below).

**Version 3 receipts, the default, commit to arguments under a per-receipt salt** that is returned
in the acquire response and never retained (SPEC.md §1.2a). A party holding only the store learns
nothing about the arguments from the commitment and cannot compare it with another receipt's;
revealing a committed value takes its salt, so whoever holds the salt can reveal that one value
and nobody else can. Who holds it is a matter of transport and custody: this reference delivers
the response over unauthenticated plaintext HTTP, on localhost unless `gateway serve --listen`, or
an engine configuration's `listen`, names another address, so the holder is whoever can read that exchange, and exclusivity to the caller is
not something the reference provides. What the retained artifact itself discloses is the source's
affair. `--receipt-version 2` keeps the version 2 form for a consumer not yet updated, and with
it the oracle described next.

**For the `"command"` shape, a version 3 acquisition record names the source by the digest of the
file the command's first word resolved to**, resolved once and read before anything is started. It is that file at that
moment: a replacement between the read and the start is not detected, and a file that is not a
regular file is refused rather than opened. A directly executed script is digested as the script;
`python3 fetch.py` is digested as the interpreter, and the script, like every further argument of
the command, is operator configuration the record does not repeat. What the record says is which
program the operator configured, not that the program is honest.

**An adapter's acquisition record is its testimony under the gateway's signature.** For a
source declared with `--source-shape`, the endpoint, snapshot, schema, peer identity, upstream
token, adapter identity and observation time in the receipt are what the adapter wrote in its
envelope, held to their stated forms and otherwise taken on its word; the shape, the statement
commitment and the page-item digests are the gateway's own. A compromised adapter can
therefore misreport its acquisition exactly as it can misreport its bytes, and the receipt
attributes both to the source it was configured as. What it cannot do is sign — provided it
cannot read the seed: that is the separation the paragraphs above describe, it is the
operator's to establish with `--source-user` today, and declaring a shape establishes none of
it; an adapter run as the signer's own identity can read the seed, as any source can. A bare
command cannot make its output read as an adapter's record, because the shape is declared by
the operator and never by the source. Only the statement is committed: what an adapter writes
into the endpoint, the snapshot, the peer identity, the upstream token or the result itself is
in the receipt or the artifact in the clear. The adapter binary itself is not named in the
receipt, and nothing in the receipt binds the source name to a program: attributing an
adapter-shape receipt to the program that produced it takes the operator's own record of what
was configured as that source, until the engine configuration and its release make that record
(ADR-0002 records this as open).

**A remote MCP server is a network party that holds the operator's credential for the
connection** ([ADR-0015](docs/adr/0015-a-remote-mcp-server-as-a-source-and-executor.md)).
`adapter-mcp --url` sends the member of its credentials file that `--bearer` names, and nothing
else of the file, to the one URL the operator fixed — `https`, or `http` at a loopback address
written as one, of the one form `SPEC.md` §1.2a states, which the signer and both verifiers hold
a receipt's `endpoint` to as well: a host of letters, digits, `-`, `.` and `_` or an IPv6 address
in brackets, a port from 1 to 65535, no user, query or fragment, every `%` the start of an escape —
follows no redirect, and refuses an answer that repeats the credential; the
server holds it for as long as it holds the connection, and what it does with it is bounded by
what the platform lets that credential do, not by the adapter. **The adapter cannot tell a read
tool from a write tool**, over HTTP as over stdio: `--tools` is the only thing that keeps a source
to reads, so the tools a binding's `live` operation names are the operator's statement of what may
be called, and a credential the platform holds to reading is what makes that statement true. A
read-only header the server honours, given with `--header`, is the server's promise and nothing
the receipt claims. The record names the URL, the TLS identity the answer came under and the name
and version the server gave itself; it does not say the tool read rather than wrote, that the
server is honest or the vendor's, or anything the session carried. The session id the server
issues is the client's alone and is in no record. For a write, the executor is the same adapter
and the same rules: the write credential goes to the URL its binding names, after the decision
policy has held the write, and a write the policy refuses reaches no server. The action receipt
names that URL in `action.tool.endpoint` beside `transport` `"http"`, and both verifiers hold it to
the same form (#268); a write over stdio names no transport, and its endpoint, the platform's, is
held to nothing more. A verifier written before the member holds no endpoint of an action to the
form.

**An HTTP API read in the engine is reached by `adapter-http`, as the platform's user, with that
platform's credential, at the endpoint its binding fixes** (gateway #384,
[ADR-0024](docs/adr/0024-an-http-source-in-the-engine.md)). For a platform whose binding's `live`
operation is of the `http` shape, the process that makes the request is `adapter-http`, a program
of the adapters module the signer is never linked with, which the signer starts for each
acquisition as it starts every engine source: as the platform's OS user — never root, the
signer's own, the MCP server's or another platform's — with `no_new_privs`, under the source
sandbox from engine version 13. It reads the platform's live credentials file, owned by that user
at mode `0600` under a path the signer walked and resolved, sends the one member `bearer` or
`credentialHeader` names and nothing else of the file to the endpoint the pinned binding fixes —
of the endpoint form above — under a path and by a method the binding names, follows no redirect,
and refuses an answer that repeats a credential. No request steers the host: the endpoint, the
paths, the methods and the headers are the binding's, a path carrying a comma is refused since the
command line would read it as two, a template's `{id}` (engine version 31) admits a GUID in that
one segment and nothing else, a link a caller follows is sent only when its scheme, host and port
are the endpoint's and its path is one the binding admits, as written
([ADR-0040](docs/adr/0040-path-templates-and-links-on-an-http-source.md)), a credential may not be sent under `Proxy-Authorization`,
which a proxy reads, and the platform may name no endpoint, parameter or grant beside the binding.
The signer never reads the credential: it reads the envelope from the adapter's stdout, within the
engine's default one mebibyte and thirty seconds, and signs what it attests. Engine version 61 allows a binding to raise the envelope to 8 MiB and the enclosing budget to 60 seconds. This is stricter than the
plain form, whose `--source NAME='adapter-http …'` runs as the gateway's own user unless
`--source-user` names another. The receipt names the URL sent to, the TLS identity the answer came
under and the answer's validator; it does not say the API is honest, that the answer is current, or
that the request read rather than wrote — a `POST` the binding allows is one the API may treat as a
write, so the binding's paths and methods, and a credential the API holds to reading, are what keep
the source to reads. An `http` source is never a write tool: its platform derives no write source,
`/act` takes no write for it, the MCP server lists no tool of it, and a delegated acquisition of it
names no tool and is refused.

**Opt-in HTTP workers (engine version 61).** A reusable process retains memory
and a transport between acquisitions. Every call still passes authentication,
scope, route and credential checks. The worker runs under the source account
and sandbox. The signer receives framed adapter output. Each frame has a
fresh 128-bit correlation value and an enforced length. A worker belongs
to one caller token and source partition. A refusal or broken exchange
retires the worker. Operators should keep the one-shot default where each
read must start with a fresh address lookup, trust store or process.
Only allow quota metadata safe for the source's readers. It is unsigned
and cannot change Gateway admission or retry headers.

**An http source's token step keeps the key and the token with the platform's user; the signer
holds the token sealed** (engine configuration version 21; gateway #421;
[ADR-0027](docs/adr/0027-an-http-source-obtains-its-token-by-a-client-assertion.md)). A platform's
`credentials.live.tokenStep` has `adapter-http`, as the platform's user, obtain the access token it
sends from a token endpoint the configuration fixes, by a client assertion: a JWT it signs with a
key held as a member of the platform's live credentials file, or a federated identity token read
from a file held as that credentials file is — owned by the platform's user, readable by that user
alone, on a way no other user may replace. That file is found again at each token request under
the directory it is named in, fixed at start: a link on the way is followed only when root owns
it and only within that directory, so a rewrite in place and a link swap inside the directory, as
a platform renews a projected token, are both followed, and a target outside it is refused as no
credential; the file is opened once and held by its open handle, a regular file the platform's
user owns and alone may read. The signer reads neither, nor the assertion, nor the
access token: the adapter answers the token sealed with AES-256-GCM under a key HKDF derives from
the credential, bound to the source's configuration, and the signer holds that ciphertext, in
memory alone, per source and scope identifier, and hands it to the next acquisition, where the
adapter opens it. What the seal holds is the signer as written: it never reads the credential or
the token in the clear, so neither is in its memory, a dump of it or anything it writes. It is
not a boundary against a compromised signer: one that can read every credential, as under
`rootSigner`, or switch users, as a non-root signer holding `CAP_SETUID` can (below), can derive
the key as the platform's user does. The token endpoint is held to the endpoint form
above, follows no redirect, is bounded to 64 KiB and ten seconds, and is reached against the
system's roots; an answer is taken only as a `Bearer` `access_token` with an `expires_in` of at
most a day, or none. Each failure — no credential, a refused or malformed token answer, a token the
source refused — is one fixed sentence that names the source and quotes nothing of the endpoint's
answer, and nothing the gateway or the adapter writes of its own — a receipt's members, a record,
`/posture`, a response, an error, a log line — carries the key, the federated token, the
assertion, the token or the sealed token. A source whose answer quotes the request's headers
back puts the token in the result the receipt attests, as it would a static bearer; what a
source answers is the source's. A source that
answered 401 to the token is not asked again under the same receipt: the token is dropped and the
acquisition fails. Acquisitions waiting on a token request that fails are each told its failure
rather than sending one each, and the source's one timeout bounds the whole acquisition, the
token request included, so a token endpoint that hangs holds an acquisition no longer than a
source that hangs. A request naming a path or a method the operation does not allow is refused
before a token is requested for it. The token step does not establish which identity the token was issued to, or
that the token endpoint is the one the source trusts; it changes how the credential is obtained,
not what the receipt says. A token step whose federated token is asked of the platform's metadata
server (`federatedToken`, engine configuration version 32, the version after the path-template change; gateway
#502; [ADR-0043](docs/adr/0043-a-federated-token-from-the-platforms-metadata-server.md)) presents
the compute's own identity, not a file the platform's user holds, so every process on that compute
can ask for an identity token and the separation by the platform's user above does not hold for
that credential; its access token is sealed under the credentials file's `sealKey` instead,
which the adapter checks at the source's first acquisition, not the engine at load.
A token step whose identity token is itself the upstream bearer (`identityToken`, engine
configuration version 53; gateway #645;
[ADR-0067](docs/adr/0067-an-upstream-bearer-is-an-identity-token-from-the-metadata-server.md)),
for an http source or a remote mcp server, presents the compute's identity as well, so the same
holds: every process on that compute can ask for a token of any audience. The live credentials
file holds `sealKey` alone, so no member of it supplies a bearer beside the token.
A token step whose assertion the service account credentials API signs (`signedBy`, engine
configuration version 33; gateway #503;
[ADR-0045](docs/adr/0045-a-delegated-subject-token-signed-by-the-credentials-api.md)) holds no
key: the adapter asks the metadata server for the compute's access token and the credentials API,
at an address built in, to sign the configured claims. It presents the compute's identity again,
so every process on that compute can ask for the same token and call `signJwt` as that identity,
and the separation by the platform's user does not hold for it. Domain-wide delegation means the
service account acts as the subject over the whole domain, within the scopes the domain's
administrator granted it: whoever can call `signJwt` as that identity can name any subject and
any of those scopes. The gateway's configuration fixes the subject and holds the scopes to the
Admin SDK's read-only list, which bounds what the gateway asks for, not what the identity can; a
deployment keeps the delegation's grant to that list and the subject to an administrator whose
role reads alone.

**A read-only asset inventory source is one more program that holds a credential, with the
platform's user; the signer holds its list token sealed** (engine configuration version 29;
[ADR-0039](docs/adr/0039-a-read-only-asset-inventory-connection-for-configuration-drift.md) and
its Amendment). For a platform whose binding's `live` operation is of the `gcp-asset` shape,
`adapter-gcp-asset`, a program of the adapters module the signer is never linked with, is started
for each token request and each acquisition as every engine source is: as the platform's OS user,
under the source sandbox. It reads the platform's live credentials file, held as every
credentials file is: a service account's key, or, where the token comes from the metadata
server of the platform's own compute, only the key its token is sealed under. It obtains two
tokens, each requested for one scope alone and held to the scopes it was granted, and runs the
write check before either is used. The signer reads neither the credential nor a token in the
clear: the adapter answers the list token sealed with AES-256-GCM under a key HKDF derives from
that credential, bound to the source's configuration, and the signer holds the ciphertext in
memory and hands it to the next acquisition in the environment variable
`ADAPTER_GCP_ASSET_SEALED_TOKEN`, which a platform's configured environment may not set. The seal
has the token step's limits (above): it is not a boundary against a compromised signer, and the
variable is in the environment of the one process started as the platform's user, readable as
any process's environment is by that user and by root. The read-only guarantee rests on the
check, not on the scopes: a fixed list of write permissions asked of `testIamPermissions` on
each configured project, at the start and with every token after it, and the bindings at a
resource read from the `IAM_POLICY` pages callers request. The list is fixed, not complete; a
grant on an asset type the source does not serve is not seen, nor is a grant through a group
unless the binding opts in to `groups` (engine configuration version 30): then a third token, of
the `cloud-identity.groups.readonly` scope alone and read-only by that scope rather than by a
write check, reads each group's memberships to a depth and within bounds, the principal found in
one refuses as a direct grant does, and a group it could not read whole is reported unchecked on
`/posture` (or refuses the page, with `unresolved: "refuse"`), never passed. That token widens
what the source can read to the memberships of every group the principal may view; nothing it
reads leaves the adapter but a reason, and nothing outlives the acquisition. A refusal
closes the source until the engine restarts, and a check that could not finish (its time ended,
or the connection failed, before the platform answered) fails that token without closing it.
Grant the source's account `roles/cloudasset.viewer` alone.

**A write-back platform writes as the credential its operator configured, under a decision
policy, and its receipt names the URL it wrote to** (issue #248;
[executor.md](docs/design/executor.md), "The write-back platforms"). The `azure-devops` and
`databricks` bindings name a vendor's remote MCP server for their `write` operation alone, at a URL
template the platform's `parameters` fill. The template writes the scheme and the host, or names
the host `{workspace}` alone, held to a Databricks workspace's host forms; a value is letters,
digits, `.`, `_` and `-`, and cannot leave the path segment it fills; a resolved URL out of the
endpoint form, a placeholder no parameter gives and a parameter no placeholder names refuse the
start; so no parameter can send the write credential to a host the binding does not state. A
parameter is never a secret: the credential is the operation's credentials file, sent by the
adapter as the bearer, and Azure DevOps' read-only header is not sent, since a write needs it
absent. The executor is narrowed to the one tool asked for, and a write is held to its decision
before anything is sent. A decision policy holds what it names and nothing else: Azure DevOps'
write tools are dispatchers whose `action` argument chooses the operation, and `bind` fixes no
value of its own and refuses no member it does not name, so a policy that binds an id and a
revision alone leaves the action and every other operation to the request. Such a tool is held by
`fix`, which holds an argument to a value the operator states, and `closed`, which refuses every
member and array element no pointer of `bind` or `fix` reaches (engine configuration version 9,
[ADR-0016](docs/adr/0016-a-policy-fixes-a-value-and-closes-the-argument-set.md)); the engine never
fills a value in, so what is sent and committed to is what the requester asked. A pointer reads a
numeric token on an object as a member's name, so those members hold the values under a container
and not whether it is an array or an object; `shape` holds the value at a pointer to one of the
two, and an array to a length (engine configuration version 10,
[ADR-0018](docs/adr/0018-a-policy-holds-a-containers-shape.md)), and a closed policy that shapes
each container its pointers reach only by an index admits one shape of request. A closed policy
establishes that the request's arguments were exactly those the policy names, each bound to the
record or fixed by the policy, at the moment of the check. It does not establish that the target
interpreted them as intended — what an `action` means, and any default the server supplies for an
argument left out, are the server's — and a policy that is not closed establishes nothing of an
argument it does not name. A Databricks function does what its body does, as the identity's
grants allow; every parameter it declares, defaults included, is bound or is the requester's to
fill. **Raw SQL is no write tool**: a decision could
then authorize an arbitrary statement, and no policy can bind a statement argument by argument.
The `postgres` binding names no write operation for that reason (its server's one write tool,
`execute_sql`, takes a statement), and a platform that pins it with `write: true` is refused at
start. The receipt establishes who asked, which judgment was cited and found verifying, what was sent, to
which resolved URL and which tool, and what the target answered; it does not name the credential
or the TLS identity of the write's answer (ADR-0015, question 2), and it does not establish that
the target applied the write as intended, that the tool did only what its name says, or anything
of the service's own permissions beyond the credential's.

**Version 2's arguments commitment is an equality oracle to callers.** `argumentsDigest` is a deterministic
keyed digest of the canonical arguments, with no per-receipt salt. The keying stops a party that only
holds receipts from brute-forcing a small argument space; it does not stop a party that can also
invoke `/acquire` under the same key, which — since the acquire response carries the complete
receipt — is every caller: such a party can recover another caller's low-entropy arguments by
submitting candidates and comparing digests. Treat arguments as non-secret against the gateway's
caller set. A salted commitment would close this and is a receipt-format change, out of scope for
version 2.

**Sources are operator-configured subprocesses.** The gateway executes what the operator configures
and attests whatever bytes come back. It attaches no transport, authentication, or schema of its own.
Configuring an untrusted command is equivalent to running it.

**A source is started with the environment declared for it, plus `PATH`, and nothing else of the
gateway's.** `--source-env` sets a variable or copies one by name from the gateway's environment
at spawn time; `PATH` is copied unless declared, because it carries no secret and a source that
cannot find a shell is not a source. On Windows, os/exec adds `SYSTEMROOT` to any explicit
environment that lacks it, and that one variable reaches a source there undeclared. The copy-by-
name form is for passing a path through, not a secret: a credential placed in the gateway's
environment is in the signer's memory whatever is declared, and this design does not cover that
configuration — give a source a path to a file its own identity can read.

**The public web source reads one public HTTPS origin, and an operator's redirect policy is the one
exception.** `adapter-web` admits a URL and every redirect only as HTTPS on port 443 without
userinfo, at addresses that are public on every DNS answer at the dial, and holds every redirect to
the requested origin ([public web sources](docs/design/public-web-sources.md)). The operator may
enable `google-grounding` on the adapter's command line (`--redirect-policies=`, or
`JPACK_WEB_REDIRECT_POLICIES` for the managed local plan); nothing in a request, a model's output
or a URL can. It permits exactly one change of origin: from the first response of a plain read of
`https://vertexaisearch.cloud.google.com/grounding-api-redirect/<token>`, with no query, to a
destination admitted like any URL, whose origin every later hop is then held to. Every other
guarantee is unchanged: the address checks and re-resolution on every hop, TLS verification, the
six-request bound, the timeouts, the header and body bounds and the media checks; no cookie,
authorization or referrer is sent on any hop; discovery and site-scoped reads follow no policy
hop. A refusal names the two origins, never a path, a token or a query, and only for a
destination whose DNS answers are all public; one that is private or mixed is refused as
`web-public-only` with no member, policy or not. Enabling the policy is
not evidence about the publisher: a provider choosing the destination makes its content no more
trustworthy, and the record's `redirectPolicy` says which policy was followed, not that
following it was right. Under it the reader's address reaches the publisher the result names,
as it reaches any server the reader reads.

**A Databricks connection reads as the identity its operator configured, and only that identity's
grants keep it to reads** ([connection catalog](docs/design/connection-catalog.md#databricks-version-3)).
A read is one request to a workspace's REST API, over HTTPS to a host of Databricks' own workspace
domains, with no redirect followed and no proxy. The personal access token, or the service
principal's secret and the access token minted for it, stay in the companion's private custody and
are in no receipt, record, status, error or log line: an answer that repeats one, as written or in
JSON escapes, is refused; a failed statement's message that repeats one has it replaced before it
is cut to its bound; and a request that carries one, in its statement, parameters, names or cursor,
is refused before it is sent. A read's receipt establishes the bytes
from that workspace endpoint, under the TLS identity it names, for that statement or listing, at
that time, under the credential the operator configured. It does not establish that the data is
current or correct, that the identity's grants are what the operator intends, or that a statement
read rather than wrote: the statement is sent as given, and the SQL warehouse's and Unity Catalog's
grants on the identity are what keep the profile to reads.
Since the Azure DevOps provider's first review round (#255), what it shares with that provider holds
here too: every request, answer and outgoing text is held against every credential the provider's
custody holds for the principal (each connection's token or secret and each token held), escapes
decoded to the point where decoding changes nothing; `configure` refuses a connection whose own text
spells one; a failed statement's message that still spells one is not repeated; every control answer
is held once more as a whole; and compression is neither asked for nor undone.
Its MCP profile reaches the workspace's managed MCP servers and the Unity Gateway services the
operator enables by exact name, each an endpoint under the workspace with the tools a read may call
on it, over Streamable HTTP under the same credential (a service principal's scope must name
`ai-gateway` for a Unity Gateway service): a server or a tool named with the credential is refused by `configure`; a tool outside
the list, and arguments, a tool or a server carrying the credential, are refused before anything is
sent; no redirect is followed; every answer (`initialize`, each tool listing page, the call) that
repeats the credential, the token in use, any credential custody holds or the session id the server
issued, as written or in escapes, is refused before anything of it is read, the whole message,
envelope and every member, since the Azure DevOps MCP profile's first review round (#256), and a
test's whole answer is held to each session id and not written where it would still spell one; the handshake and the listing are read by their
members' exact names; a refusal's or a failed tool's text has every credential replaced before it is
cut to its bound, and is not reported at all where it still spells one once its own JSON escapes are
decoded; and every error, test field and status field is held once more against the credential, the
token and the session id, which is in no record, error or report. Its receipt establishes the bytes from that server's endpoint, under the
TLS identity it names, for that tool and those arguments, at that time, under the credential the
operator configured. It does not establish that the answer is true, or that the tool read rather
than wrote: Databricks states that its Genie Agent server does not write to tables, while its SQL
server runs what it is sent as far as the identity may, a Unity Catalog function does what its
body does, and a Unity Gateway service is any MCP service registered in Unity Catalog, an external
connector among them, which may write and which the connection claims nothing about; so the
service list, the tools list and the identity's grants are what keep the profile to reads.

**An Azure DevOps connection reads as the credential its operator configured, and only that
credential's scopes keep it to reads** ([connection catalog](docs/design/connection-catalog.md#azure-devops-version-3)).
A read is one request, or for a query-and-get two, to one project of an organization's REST API, over
HTTPS to `dev.azure.com/{organization}` or `{organization}.visualstudio.com` and nothing else, with
no redirect followed, no proxy and nothing retried. The personal access token, its basic
authentication value, or the Microsoft Entra access token the operator pasted, stays in the
companion's private custody; the `Authorization` header is built from it when a request is made and
is stored nowhere. None of them is in any receipt, record, status, test answer, error or log line,
and "them" is every credential the provider's custody holds for the principal, every connection's,
not only the one a request names. Escapes are decoded as deeply as they nest, to the point where
decoding changes nothing; a text still changing after 32 passes is held to carry one. A request that
carries one, in its query, fields, repository, path, version or cursor, is refused before it is sent,
and a `test` is held to the same screen; an answer (or a continuation token) that repeats one is
refused before anything of it is read, a test's answer too; a configured name or project that spells
one is refused by `configure`; a threshold an organization names has every whole one replaced before
it is cut, and is not named where it still spells one; and every error and every control answer,
fixed words included, is held once more against them, written with each replaced, or as a sentence
saying it is not reported, or as an error with no text. Compression is neither asked for nor undone,
so the result bound is on the bytes received. The
members a read is decided by (a query's work items and their ids, an items answer's ids, an error's
type) are read by their exact names, and the ids of a query-and-get's second request are the ids
its query answered, at most 200. An access token at or within a minute of its configured expiry is
not sent, checked immediately before every request; the connection mints none. A read's receipt establishes the bytes from that organization's
endpoint, under the TLS identity it names, for that query or listing, at that time, under the
configured credential, acting with its scopes and its identity's permissions. It does not establish
that a work item is current or complete (a query's results are truncated at 20,000 items without an
error), that the credential's scopes are what the operator intends, or that a call read rather than
wrote: the connection makes only the reads it names, but a token with write scopes would let another
use of it write, and Microsoft's guidance is to select only the scopes a task requires; for this
profile that is Work Items, Code and Build, each Read.
Its MCP profile reaches the organization's remote MCP server, `https://mcp.dev.azure.com/{organization}`,
built from the configured organization URL and never from a request, over Streamable HTTP under the
connection's access token (Microsoft documents no personal access token for it, and a user's token
only; the companion mints none). Each request carries the server's read-only header,
`X-MCP-Readonly: true`, unless the operator turns it off for the server, and the token is held to its
expiry immediately before each one. A tool off the connection's list, and arguments, a tool or a
server carrying any credential custody holds, are refused before anything is sent; a tool named
with one is refused by `configure`; no redirect is followed; compression is neither asked for nor
undone and an answer whose `Content-Encoding` names anything but `identity` is refused; the
session's end is a request like the others and comes before anything is kept, so an end the expiry
refuses leaves nothing; every whole message (`initialize`, each tool listing page, the call, each
event of a stream), envelope and every member, that repeats a credential or the session id the
server issued, as written or as decoded, is refused before any member of it is read; a test's whole
answer is held to the session id too, and not written where it would still spell it; the handshake, the listing and the result are
read by their members' exact names; a refusal's or a failed tool's text has every credential
replaced before it is cut, and is not reported where it still spells one; and every error, test
field and status field is held once more against them and the session id, which is in no record,
error or report. Its receipt establishes the bytes from that organization's MCP endpoint, under the
TLS identity it names, for that tool and those arguments, at that time, under the configured token
acting with its user's permissions. It does not establish that the answer is true or that the tool
read rather than wrote: the read-only header is the server's promise, which the connection neither
checks nor records, a listed tool may be called with any action it takes, and the tools list and
the token's permissions are what keep the profile to reads. The organization's local MCP server is
no connection: the connections run no third-party server process, and an operator runs it as a
source under `adapter-mcp`, whose own rules then hold.

**On Unix a source runs in a process group led by an anchor**, a process the gateway starts before
the source and reaps only after the group has been killed. A group is addressed by its leader's
pid, and a leader that has been reaped frees a pid another process can take; the anchor holds the
group id until the last kill has been sent, so no kill reaches an unrelated process. Cancelling a
source — on the source's timeout (thirty seconds unless `--source-timeout` sets another), on
overflow, or on the gateway's own shutdown — kills the
source and every descendant still in the group, and the group is killed again after the source is
waited for, since an overflow a descendant writes after the source has exited cancels nothing
os/exec still watches. A descendant that has left the group is not reached: it gets a bounded wait
for its pipe, not the acquisition; `adapter-mcp` reaches a command server's descendants that
left it on Linux alone, and elsewhere only the server itself
([adapters/README.md](adapters/README.md)). On Windows there is no process group; the direct child is
killed and any descendant gets the same bounded wait. The gateway carries its own interrupt to
every source in flight, because a source in its own group no longer receives the terminal's, and
it answers every request in flight before it exits — or, if a request is still open when the
grace (the pipe wait plus ten seconds) expires, aborts it and exits non-zero saying so. The anchor
is this executable's own running image where the kernel exposes it (`/proc/self/exe`); elsewhere
the executable's path is re-opened for each acquisition, so replacing or removing the binary
while the gateway runs is not supported — stop and restart it. The anchor mode is selected by an
internal marker variable and an argument together and requires a pipe on stdin; an ordinary
invocation that inherits the marker refuses to run rather than silently succeed. On Linux a root
gateway asked to run a source as another user must hold `CAP_SETUID`, `CAP_SETGID` and
`CAP_KILL`, and refuses to start without them: a process that can switch but cannot kill could
start the source and never stop it. **`--source-user`** runs a source as another OS
user where the platform has one, with that user's own supplementary groups and none of the
gateway's, and `serve` refuses to start rather than fall back to running the source as the signer
when it cannot switch: root may switch, and so may a process that is not root but holds
`CAP_SETUID`, `CAP_SETGID` and `CAP_KILL` on Linux as file capabilities, holding nothing
ambient or inheritable and nothing that reads past permissions, which is how the engine runs its
signer as a user of its own. A source run as another user is started held to the kernel's
`no_new_privs` on Linux, which it inherits and cannot clear, so executing the gateway binary — or
any set-user-id file — grants it nothing; and the engine refuses to start when its binary carries
file capabilities and is executable by anyone but its owner. A process stripped of the capability to switch passes the startup
check only where capabilities cannot be read, and fails at its first acquisition, where the
operating system's reason is reported. **A
source's run is bounded in time** (thirty seconds, or its own `--source-timeout`, from one second
to seven days; an adapter may hold itself to less by a deadline of its own, and the document
and rendering adapters take none past ten minutes), **a request body in size** (one mebibyte;
`/acquire`'s set by `--max-request`, from 1 byte to 64 MiB), and **a source's stdout**
(`--source-max-output`, one mebibyte by default, from 1 byte
to 64 MiB as well — a source's output is parsed under no value budget, so its bytes are the whole
of what bounds that parse); its stderr is bounded and truncated: a source that crosses the stdout
bound is killed, its
acquisition fails, and nothing it wrote is retained. An operator raising `--max-request` weighs
it against what one request may cost. The body is read whole, and its arguments are parsed into
values and canonicalized again for the source's stdin, so a request holds a multiple of its body
that depends on the arguments' shape. As measured on this implementation (the heap's peak,
sampled every millisecond, for one request under Go's default `GOGC`, in a test that streams the
body to the handler), and varying from run to run: an argument that is one large string peaked
at about five and a half to six and a half times the body, 360 to 410 MiB for a 64 MiB body; arguments of
many small values cost far more for each byte — a one-mebibyte body of one-member objects nested
in one another (`{"":{"":0}}`, a hundred deep) peaked at about 85 MiB, and half a million empty
objects, about 1.5 MiB, at about 67 MiB; at the 64 MiB ceiling, one-member objects nested a
hundred deep with names of 129 to 140 bytes peaked at about 550 to 690 MiB of heap, around ten
times the body, with resident memory reaching about 800 MiB. These figures are for one request
and are not bounds: which of the shapes measured cost most changed between runs, a shape not
measured may cost more, and requests in flight at the same time add to them. The arguments are held to a budget of 524,288 JSON values, past which the
request is refused with 400 — a budget a one-mebibyte body cannot reach, so it changes nothing
under the default bound. It limits how many values a raised bound admits, not the memory they
take: member names are not counted. A refusal quotes text taken from the request — a source
name, a member name, a number, a tool name a message to the engine's MCP server carried —
bounded: short text as it was sent, longer text as its first bytes and how long the whole was,
so an answer to a refused request is not itself a multiple of the body sent. The engine's MCP
server holds what it repeats of the signer's own refusal to a bound of its own — 512 bytes and
how long the whole was — so that answer is bounded at the front as well, whatever the signer
sent. What is answered
costs as well: an answer is built whole in memory before any of it is written, and JSON spells
some bytes six times over (`<` becomes `\u003c`), so a result raised towards
`--source-max-output` can be answered as several times its own size — six, for a result made of
such bytes; about its own size for ordinary text.
Parsing and canonicalization run before the source's timeout
starts and are not bounded by it; their time grows with the body. `--max-request`,
`--source-timeout` and `--source-max-output` are command-line options: under an engine
configuration `/acquire` keeps its one-mebibyte bound, derived sources default to
thirty seconds and one mebibyte of output. The HTTP binding may override these
defaults at version 61. Its separate quota metadata line is at most 16 KiB.
**The seed is opened once and judged as the file that was opened** —
a regular file, on Unix also owned by the gateway's own user and readable by nobody else — before
it is read through that same descriptor, so the file checked is the file loaded, and a file larger
than a seed file can be is refused rather than read in part. A Unix seed that fails is refused at
startup with the `chmod` to run. What owner and mode do not see: an access-control list that
grants another user read access, which macOS honours before the mode bits; an operator who grants
one has opened the seed, and nothing here notices. Windows checks that the seed is a regular file
and says the rest is the filesystem's. **On Unix, descriptors the launcher left open are marked
close-on-exec at startup**, enumerated exactly where the kernel lists them (`/proc/self/fd` on
Linux, `/dev/fd` on macOS and the BSDs), so a seed passed as `3<gateway.seed` reaches no source
whatever user or mode protects the file. Where neither listing exists the sweep runs by number up
to the hard limit, capped, and misses a descriptor opened above a limit that was lowered
afterwards — a last resort on platforms this reference does not test. os/exec on Windows hands a
child only the handles it is told to.

What none of this gives: a source that runs as the gateway's own user, because no `--source-user`
was given, can read what that user can read, including the seed; a gateway that runs as root
can read the files a source user holds. Sources still read what their operating-system
user can read and reach the network. Legacy source configurations do not confine
program writes; engine version 13 adds the filesystem policy described above, whose
backend limitations remain material. The separation is only as strong as the identities the
operator gives the two sides. **`serve --config`** holds a configuration to both sides at once
([docs/design/engine-config.md](docs/design/engine-config.md)): every platform's adapters run as
a user of their own that is neither root nor the signer nor another platform's, each credentials
file — one per operation — must be owned by that user and readable by nobody else under
directories nobody else can replace it in, a signer that is root must be accepted by name, and so must a host
container-runtime socket an adapter could reach; a non-root signer may hold no capability that
reads past permissions, in its effective or permitted set, and none that is ambient or
inheritable, since either could cross into an adapter and let it switch back — the three it
needs are file capabilities on the gateway binary, and nothing is cleared, as clearing is per
thread. What that holds is
the signer as written: a signer holding `CAP_SETUID` can assume any user, so a compromised
signer is not held out of credentials by the configuration — that takes a privileged launcher
separate from the signer, which is the engine image's job. The checks hold the configuration
to what the filesystem and the kernel report; an access-control list or a socket at another
path is not seen. **`connect`** holds the configuration it would write to the same checks
before it runs a platform's adapters once in check mode — as the platform's user, in the
environment `serve` would give them — and writes the entry only when they answered; the
report an adapter writes crosses to the operator, redacted by the adapter as its diagnostics
are, and nothing is signed from it.

**See `gateway posture`** for which of these protections the host it runs on enforces: the user
switch for sources, the reaping of a source's descendants, the engine image's custody, the seed
file's owner and mode, the confinement of the programs the gateway starts, and whether the
gateway listens on a loopback address and, where it does not, whether it authenticates its
callers — one line each, `enforced`, `partial`, `not-enforced` or `not-applicable`, with the
reason.
Version 13 adds per-source program-class entries backed by a fixed native write probe
run as the source's user. The probe selects no customer code and emits no credentials;
its result is cached for that resolved source until restart. The original descendant
probe still runs as the gateway's own user. Linux
checks every line it can, the descendants' by a probe that kills a source group holding a
grandchild, kept for the life of the process once it reaches a verdict and saying when it ran;
macOS and Windows state the descendants' and the image's lines from this section and
check the seed where the platform has an owner and a mode. `serve` answers the same report at `/posture`
([docs/design/engine-config.md](docs/design/engine-config.md)). The report is information, not a
gate, and it judges as the user it runs as; an engine configuration of version 23 with
`measureSandboxAtStart` makes the sources' sandbox entries a gate at the start, which does not
start where a source's launches would refuse. Where the gateway is the container's first process
(PID 1) with no init, an orphaned descendant of a source is reparented to it and stays a zombie
until the gateway exits; the probe waits for its own grandchild, and nothing else does, so run
the image with an init (`docker run --init`, [docs/design/engine-image.md](docs/design/engine-image.md)).

**`identity` decides who may call, never from where.** A configured issuer's tokens are verified
against a key file the operator holds, with the standard library and no fetch on the request path;
a token names who asked at the engine's boundary and proves nothing about what they approved. The
token is never stored and never signed into a receipt, only its digest. Transport is still plain
HTTP: a token presented off the machine can be captured and replayed, and reaching the engine from
another host safely means a TLS-terminating front the operator runs and trusts.

**`serve --config` listens off loopback only with an `identity` and an acknowledgement**
([ADR-0025](docs/adr/0025-serve-config-listens-off-loopback-with-an-identity-when-acknowledged.md);
[docs/design/engine-config.md](docs/design/engine-config.md), "Listening off loopback (engine version
19)"). From engine configuration version 19 its `listen` may name an address that is not loopback,
an IP literal and a port written as the gateway binds them, no name and no zone, every address of a
family only when `0.0.0.0` or `[::]` is written out, bound in its own family. It is taken only where
the configuration also has an `identity` and `acceptOtherHostsOverPlainHTTP: true`, and has neither
a `witness` nor `mcp`; either member alone is refused at load, and so is the acknowledgement beside a
loopback `listen` (from version 57, unless the MCP front's hop crosses hosts in plain HTTP, below). Every endpoint of such a listener but `/registry`, `/publickey` and `/publickey/history` then holds its
caller to a token, the start says on stderr that other hosts can reach the gateway over plain HTTP,
and `/posture` reports its `listener-reach` line `partial`. What it does not give: the gateway
terminates no TLS and cannot check that anything in front does, so on the network between a caller
and the listener a bearer token can be read and replayed within its validity window, every result
and a version 3 response's salts read, and a request changed; `/registry`, `/publickey` and `/publickey/history` are
readable by anyone who reaches the listener; and the gateway limits neither the rate of requests nor
the number of connections. A front that terminates TLS and limits them still belongs in front of
it. The three open routes disclose, to anyone who reaches the listener, the whole registry log
(`/registry`: every line it holds, as written), the signer's algorithm, authority, key id and
public key (`/publickey`), and every key the registry proves, with its rotation statements, which
`/registry` holds already (`/publickey/history`, SPEC.md §3e); a `/registry` or a history that cannot
be served answers `500` with a fixed sentence that names no path, and the reason goes to the
gateway's stderr. From engine version 65 `GET /ready` (and `HEAD`) is a fourth open route, for a
router's probe: it says whether this instance is ready for new sessions, stopping, or closed for
maintenance, with fixed sentences, and names no session, scope, caller or key. Such a listener has the limits of
any listener off loopback (above): a connection idle for a minute is closed, a request's headers
are bounded at 64 KiB, and each answer of the two open routes has 30 seconds to be written. A
separate process on the same host can still reach the signer, over loopback where `listen` is
`0.0.0.0` or `[::]`, and is held to a token like any caller.

**From engine version 57 the signer may serve the MCP front on a second listener that admits the
front's identity token and two routes alone** (and, from engine version 65, the probe
`GET /ready` with no token, which the `front-reach` posture line then says)
([ADR-0075](docs/adr/0075-the-mcp-front-in-its-own-unit-reaches-the-signer-by-an-identity-token.md);
[docs/design/engine-config.md](docs/design/engine-config.md), "The MCP front in a unit of its own").
With `mcp.signer`, which requires `identity` and is refused beside `witness`, `serve` binds
`mcp.signer.listen` beside the main `listen`, which stays on loopback beside `mcp`. That listener
holds a slot of a pool of its own (64, apart from the gateway-wide cap) across the check of
`Gateway-Front-Authorization`, which comes before the method, the path or the body is read: a token
of the configured issuer under keys read from a file, the front's audience alone, its subject, and a
lifetime of at most an hour. A refusal is `401` with no challenge and the connection closed, and a
request the pool is full for is refused `429`. Only `POST /acquire` and `POST /seal` are served
there (any other route is `404`); a request that has them then holds a slot of the gateway-wide cap,
with no route passed by its path, and each route is held to its caller's token as on the main
listener. The one request answered there before that check is, from engine version 65,
`GET /ready` (and `HEAD`), with no token and the answer the main listener gives for the same state
of the instance (ADR-0084, amending ADR-0075 §2), the connection then closed as after a `401`, so
that no party holds connections open there with no token: any other method or path, `/ready` with another
method included, is held to the front's token first, as before. The front's identity is never a caller, on either listener. The gateway
serves no TLS: `url` is `https` to a terminator in the signer's unit, or the file acknowledges
plain HTTP between hosts with `acceptOtherHostsOverPlainHTTP: true`, and `/posture` reports
`front-reach` `partial`. What it does not give: the front's token is a bearer token bound to no
connection or key, so a token taken from the network, or carried off by a taken-over front, works
from any host that reaches the listener until it expires; a network policy under which only the
front's unit reaches the listener is the operator's.

`gateway mcp` with `mcp.signer` sends nothing to the signer without its own token in that header,
beside the caller's `Authorization`; with none to be had, from the platform's metadata server or a
token file held to the trusted-file rule, the call is answered `front_identity_unavailable` and
did not run. Its client takes no proxy from the environment and follows no redirect, and its
dialer connects to no loopback or unspecified address and no address of its own host, whatever
name the url's host resolved to: a front sharing the signer's network namespace cannot pass as a
unit of its own that way. That refusal compares the resolved addresses with the addresses this
host's interfaces hold, and nothing more: an address that a port mapping or an address
translation sends back to the signer's unit is not among them, so a front in the signer's network
namespace can still reach the signer through one. Keeping the units apart at that layer is the
operator's network policy. It checks its token's issuer, audience, subject, lifetime and an `iat`
not ahead of its clock before it serves and does not start on a mismatch. A `401` that refuses the front's token is answered as a
tool error, never as the caller's challenge. What it does not establish: the claims the front
checks are read without verifying a signature, so they guard against a misconfigured source, not
a forged token, which the signer's check refuses.

**`writeRequesters` decides who may ask for a write, and nothing else.** A platform's member
(engine configuration version 18; [`SPEC.md`](SPEC.md) §6, "Who may ask for a write") holds
`/act` to the requesters each write tool's list names, by issuer and subject compared byte for
byte, before the request's arguments, key, decision or policy are read. A refused requester is
answered one fixed sentence, `403` at `write-requesters`, and nothing is sent, read back or
minted. What it establishes is that the receipt's requester was on the list when the request was
taken. It does not establish:
- that the requester approved the write, or was right to ask for it;
- that the write meets a decision: the decision policy is still the only check of that;
- that the target system would itself permit the write: its own authorization is unchanged.

It restricts the requester only. Under a delegation that is the delegation's subject, so it says
nothing about which agent or which reservation sender carried the request; the delegation's own
scope and admission (§11.5) bound those. The lists are as strong as the identity behind them: an
issuer that will mint a token for any subject admits anyone a list names. With `delegation`
configured they are also as strong as every issuing host the configuration names: a chain's
`sub` is what its issuing host signed, of any issuer, `identity.issuer` included, and nothing
ties a host to an issuer, so an entry admits any chain a configured issuing host signs naming
that `sub`. Which tools a platform
offers is not hidden, since the session, platform and tool steps answer every requester alike.

**A platform's `scope` labels its receipts, and authorizes a caller only where callers' scopes are checked.** The member (engine
configuration version 20; [ADR-0026](docs/adr/0026-a-scope-identifier-fixed-on-a-platform.md);
[`SPEC.md`](SPEC.md) §1.2a, `scope`) fixes the platform's sources to a scope identifier that each
`/acquire` to them must repeat, byte for byte, and that their receipts carry under the signature.
A request naming none or another is refused `400` before the source runs, with one fixed sentence
that names no scope identifier, and no line is written for it. What a verifying receipt
establishes is that the operator held the source to that identifier and the request named it.
It does not establish:
- that the caller was entitled to the identifier, unless the configuration checks it. Without
  `identity.callerScopes`, or with it `"unchecked"`, the identifier is a label a request repeats,
  not a credential, so any caller the gateway admits that names it is served. With it checked
  (engine configuration version 27;
  [ADR-0037](docs/adr/0037-a-caller-is-held-to-the-scope-identifiers-its-token-and-the-configuration-allow.md)),
  a caller reaches only the identifiers its token's `scope_ids` claims and the configuration
  grants its subject, a wider claim is refused `401` before any route, and the receipt records
  the caller (issuer, subject and token digest) under the signature. Even then the check is as
  strong as the issuer and the grants: a receipt does not establish that the issuer was right
  to mint the token;
- that no other source or gateway uses it. A gateway holds a session to one identifier, or to
  none ([ADR-0036](docs/adr/0036-a-session-is-of-one-scope-identifier-and-its-seal-names-it.md)),
  and the seal of a session of an identifier names it under the signature by its digest over a
  salt the session's receipts carry (a seal of version 3,
  [ADR-0042](docs/adr/0042-a-seal-names-its-scope-over-a-salt-the-registry-does-not-hold.md)),
  never by the identifier or the salt, so no registry line carries one and a reader of the open
  registry cannot test a guessed identifier against it, which a verifier of this version holds
  the session's accepted receipts to (`seal-scope-mismatch`); a seal of version 2, which v0.31.0
  and v0.32.0 wrote, names it by an unkeyed digest in the session, which a guess can test, so for
  such seals an identifier stays hidden only where it cannot be guessed; a seal of the earlier
  forms, every seal a gateway before v0.31.0 wrote among them, names none, so of such a session
  only its receipts say which identifiers it holds;
- anything kept apart by it: every scope identifier shares the gateway's one key, store and
  registry.

A verifier written before the member holds it to no form, and answers `ok` for a signed receipt
whose `scope` a verifier of this version reports `malformed`. Which sources are fixed to a scope
identifier can be learned by an admitted caller from how the gateway answers a request that
leaves `scope` out; which identifier, never.

What a caller held to scope identifiers learns of another scope identifier through the gateway
they share is bounded too ([ADR-0041](docs/adr/0041-what-one-scope-learns-of-another-through-a-shared-gateway.md)).
`/posture` is judged over the sources the caller reaches alone. The MCP front that takes each
caller's scope identifiers bounds each one's listing on its own, and a front fixed to one
scope identifier seals that identifier's sessions alone. So none of those answers changes with
another scope's sources, platforms or sessions. One disclosure is left: the session namespace
is the gateway's. A caller that names a session another scope identifier (or none) uses is
refused, where an unused name is accepted, so it learns the name is in use, though not by which
scope, nor anything the session holds. `/seal` tells the same by its time even where its answer
is the same bytes: a session this process holds is answered without a read, and an unused name
after reading the registry and the store. Session ids that must not be guessed carry at least 128
bits of randomness. One `/seal` answer is shared by every scope: a session another process
sealed in the registry is said to be sealed to any caller, a front fixed to another scope
identifier included, since `/registry` shows that seal to anyone.

**A verdict or an export by scope holds what the signatures show of the scope.** `gateway verify
--scope` and `gateway export --scope` ([`SPEC.md`](SPEC.md) §4, "A verdict by scope", and §5a;
[ADR-0042](docs/adr/0042-a-seal-names-its-scope-over-a-salt-the-registry-does-not-hold.md),
decisions 6 to 9) attribute a session to a scope identifier only by what the gateway signed: a
receipt carrying the identifier, a seal of version 2 naming it, or a seal of version 3 matched
through the salt its receipts carry. A session they cannot attribute is named, and the verdict
is not `ok`. The export refuses it. Neither leaves it out. An open session of no scope carries
no salt, so until it is sealed it is unattributed for every scope identifier: one caller's
abandoned session blocks another scope's export, and that scope's verdict is not `ok`, until the
session is sealed by `/seal`, or by `gateway seal-open` or `sealOpenAtStart` for a session this
process does not hold. With `--sealed-only` the export leaves out instead an open session of the
scope that could be sealed as it stands, naming it in its manifest's `leftOpen`, and a whole open
session of no scope, counting it in `leftOpenOfNoScope`; it refuses every other open session
of the scope or of no scope.
Neither member is signed, and no verifier reads them: such an export is `ok` because it does not
hold those sessions, and says nothing of what they hold
([ADR-0098](docs/adr/0098-an-export-by-scope-may-leave-its-open-sessions-out-and-name-each-in-its-manifest.md)).
An export by scope carries nothing of
another scope beyond the key's rotations. In the operator journal's place it carries the journal's
projection onto its scope
([ADR-0096](docs/adr/0096-an-export-by-scope-carries-a-signed-projection-of-its-scopes-operator-entries.md)):
the entries whose body names the scope, and one salted digest for each run of others, which shows
that entries are there and nothing of how many or what they are; the salt is fresh for each
export, so runs of two exports cannot be matched. The projection is the operator's account under
the operator's key: its holder can leave out or add an entry of the scope, which a reader of the
export alone finds only where a scope-removal record of the scope has no entry, and a holder of
the whole journal finds by rebuilding it. It does not establish that the store held no other
session of the scope: that is the exporter's attribution over the whole store. A reader of the
export alone cannot repeat it, since a seal of version 3 that is left out names its scope only
over a salt carried in receipts the export does not hold. A reader holding the gateway's
registry bounds it, but cannot close it.

**What holds between scope identifiers on one gateway, and what does not.** This summarizes the
paragraphs above for a gateway that several scope identifiers share, with `identity.callerScopes`
checked. What holds:
- a caller reaches the sources of the identifiers it is granted, and no others. `/acquire` gives
  the wrong-scope refusal for any other identifier; the MCP front lists and calls only the tools
  of the sources the caller reaches; `/seal` answers another identifier's session `no such
  session`, but for one already sealed in the open registry, which it says is sealed (above); a
  delegated request reaches no identifier; `/act` is refused to a caller that does not reach the
  unscoped sources (those of no identifier), and `/verify`, whose verdict is of the whole store, to
  one that does not reach every source (ADR-0037 gives the one exception, where nothing is scoped);
- `/posture` and the MCP listing answer the same whatever another identifier holds
  ([ADR-0041](docs/adr/0041-what-one-scope-learns-of-another-through-a-shared-gateway.md));
- a seal of version 3 names its identifier over a salt the registry does not hold
  ([ADR-0042](docs/adr/0042-a-seal-names-its-scope-over-a-salt-the-registry-does-not-hold.md));
  a seal of version 2 already in a registry stays testable against a guessed identifier;
- a verdict or an export by scope attributes a session only by what the gateway signed, names
  the sessions it cannot attribute, and an export carries nothing of another scope beyond the
  key's rotations (above);
- an MCP front that names `mcp.scope` or `mcp.scopeFrom` serves no write tool, and serves only
  live tools declared effect `read-external`: a configuration under which it would serve another
  refuses both starts, and `connect` refuses to write it
  ([ADR-0044](docs/adr/0044-a-scoped-mcp-front-serves-only-live-tools-declared-read-external.md));
- a platform fixed to a scope identifier takes only live tools declared effect `read-external`,
  whatever the front, a configuration with no `mcp` included: one with another refuses `serve`
  and `gateway mcp` at start, and `connect` refuses to write it, so no `/acquire` of such a tool
  reaches its adapter ([ADR-0046](docs/adr/0046-a-scoped-platforms-live-tools-are-declared-read-external-whatever-the-front.md)).

What does not hold:
- every identifier shares the gateway's one process, signing key, store and registry, so a
  compromise of the host or of the seed is every identifier's;
- `/registry` is an open route, and the session namespace is shared (above);
- no rate or connection limit is per identifier, so one identifier's load is every
  identifier's;
- the rule on live tools holds a declaration, not a behaviour: a scoped platform's tool declared
  `read-external` that writes is run, and what keeps it to reading is the credential the
  operator gives it; a platform of no scope identifier, outside a front that names `scopeFrom`,
  still runs a live tool declared `act` for any caller that reaches the sources of none
  (ADR-0044, ADR-0046);
- identifiers that can be guessed can be told apart where the disclosures above allow, so give
  each one at least 128 bits of randomness.

**A checkpoint witness is reached from other hosts by other parties** ([ADR-0013](docs/adr/0013-checkpoint-witness.md);
[`SPEC.md`](SPEC.md) §6, "Witness endpoints"). It is the first surface of this reference meant
for that, and what the reference does for it is narrow. A submission carries a bearer token of
the configured issuer, verified as every other endpoint verifies one, and is taken only for a
trail registered to the token's subject; each submitter is held to a number of submissions a
minute and a number of trails, and the witness to 32 submissions in flight, 4 of them from one
submitter, and 64 reads, a body
of one mebibyte and a line of 4096 bytes, each read through its bound and held to its form as it
is read, and 30 seconds to write an answer. Reads are open to anyone who names a trail, and the
reference bounds no reader's rate. What it does not do: it speaks plain HTTP on a loopback
address — a configuration with a `witness` is refused a `listen` that is not loopback — so
reaching it from another host takes a TLS-terminating front the witness's operator runs, which is
also where reads are bounded. A submitter's token opens the witness and nothing
else: it names the witness's audience (`witness.audience`), not the engine's, and every other
token-checked endpoint of the signer — `/seal` among them — and the MCP transport refuse a token
that names it, or that is of a subject among `witness.submitters`; a front that exposes the
submission and the two reads alone is defence in depth, not what keeps the signer's other
endpoints from a submitter; it is one key and one operator, not a multi-tenant service — every trail it
witnesses is signed under the gateway's own seed, the key of its receipts and seals, and its
submitters are the subjects of one issuer, told apart by nothing else; and **a credential is
enough to spoil a trail at that witness for good**: whoever holds a token of a trail's registered
subject can have a checkpoint at the largest sequence signed, after which no honest checkpoint of
the trail is above the latest, and that statement stays in the chain. Revoking the token does not
unsign it: the trail is retired and its operator goes on under a new trail. Under
`"first-submission"`, any subject the issuer names, and `submitters` allows, can claim a trail
whose identity it has learned before its operator does. A witness whose log or marks are damaged
refuses to start, and the rules it recovers by can cost it its key, which is the gateway's key for
receipts and seals too. **An operator's credential administers the witness**: it registers and
retires trails on a running witness, at `POST /witness/registrations` and
`POST /witness/trails/{trail}/retirement`. With `witness.operators`, only the engine-audience
token of an issuer and subject the list names is an operator's credential there, and any other
token the engine takes is refused `403`; with the list present and empty, none is, and the
offline commands remain. Without the list, any token the signer's other token-checked endpoints
take — an engine-audience token of the configured issuer, of any subject not among
`witness.submitters` — is, so name the operators. Whoever holds an operator's credential can
retire any trail it names, for good, and move any trail's registration away from its submitter,
who is then refused; the list says which callers may, not who holds their tokens, and `/seal`
and the signer's other endpoints take any token the engine takes either way. A submitter's
credential cannot, and is refused there as at `/seal`; no operator may also be a submitter. So
a front for other parties passes `/witness/checkpoints`, the two reads under
`/witness/trails/{trail}/` and `GET /publickey`, which a reader with no pinned key holds to the
key identifier a receipt names (below), only, and keeps those two paths on the operator's side, as it keeps
the signer's other endpoints, with the list or without it: a front that passes all of
`/witness/` lets a token from another host administer the witness — any engine-audience token
without the list, a named operator's with it. Repairing the files takes a stop of the witness,
since a running witness holds its files.

**A receipt may name the witness its trail is registered with** ([ADR-0014](docs/adr/0014-a-receipt-names-the-witness.md);
[`SPEC.md`](SPEC.md) §1.2a, `witness`, and §6, "Reading the witness a receipt names"). The member
is the operator's gateway's word and no more. On a receipt that verifies under the operator's
gateway key, it establishes that the holder of that key, minting the receipt at its `servedAt`,
named this origin and this key identifier for this trail. It does not establish that the witness
holds anything for the trail or registered it, that a checkpoint was submitted, that the chain is
countersigned, that the origin serves the key named, that the witness is independent of the
operator, who chose it, or anything about the operator's honesty; and a receipt without it does
not establish that the trail has no witness. Only the operator's configuration names a witness
(`witnessedBy`, `--witnessed-by`), and the gateway refuses its own key as one, since a gateway
whose key the operator can use is no witness against the operator; a request names at most a
trail, and an acquisition's trail is the request's, so a caller can name another trail than the
record that will cite the receipt — the witness named is still the configuration's for that trail,
and a reader holds it to the record's own trail. A reader never takes the witness's key from a
receipt, which names a key and carries none: it uses its own pin whose identifier the receipt
names, or else the key the named origin serves at `/publickey`, held to that identifier and the key
rule, and a reading under a served key is as independent of the operator as the operator's choice
of witness. With `witnessedBy` given, `/act` reads the `trail` of every record it finds, whatever
its tool's policy. The receipt records no token, no registration's issuer or subject, and nothing
of the witness but its origin and key identifier.

**The registry closes replay and rollback only relative to a verifier that trusts the gateway's
registry over the store.** The anchor must be fetched from the key holder, not from the store being
checked. A verifier that reads both from the same untrusted place gets no guarantee.

**A receipt whose payload is not kept establishes less than one whose payload is.**
A receipt carrying `artifact: "not-retained"`, or one a removal record names (SPEC.md
§1.3a), verifies `ok` with an observation that says so, and the verifier checks bytes for it
only where it has them. Neither observation establishes what the payload was, or that a holder
of bytes has the ones the digest names; a reader that holds them checks them with `gateway
verify --artifacts <dir>`. A removal record is signed by a gateway key and binds one receipt by
its signature, so one who can write to the store without the key cannot make a record load or
move one to another receipt; deleting the file or a line of it makes the receipt
`artifact-missing`, a failure. `removedBy` is a label the operator typed: nothing establishes
who ran the command. A verifier of `v0.26.0` or earlier reports both kinds `artifact-missing`.

**A seal made after an interruption does not establish that the session was never sealed.**
`gateway seal-open` and the start switch seal a session no seal closes (SPEC.md §3c), and
neither can tell a session that was never sealed from one whose seal line was taken out of the
registry. One who can write to the store and the registry, without the key, can therefore shorten
a sealed session, take its seal line away, and have the shortened session sealed by a key
holder; with `sealOpenAtStart` on, that happens at the next start without an operator looking.
The seal says the key holder sealed what the store held then, not that it was all the minting
process wrote. A consumer that needs to rule this out verifies with `--ordinary-seals-only`,
under which such a session is a finding. On the PostgreSQL kind the run-time login may only read
and insert receipts and registry lines, so taking a receipt or a seal line away takes the owner
role (or a database superuser), not the gateway's own login.

**A hand-over record says a stopping instance released a session; the stopping mark changes an
answer, nothing more.** With `storage.handOver` (engine version 66, ADR-0084), an instance that
stops cleanly signs, with the key that signs seals, one hand-over record (SPEC.md §3h) for each
session it holds open, and only where the session holds a receipt, has nothing in flight, holds
no seal for the sink, has every receipt acknowledged by the receipt sink, and the instance's start
lease is still renewed and holds at the append's fence. The record names the session's count and
last signature; it seals nothing. A session handed over and never taken up is sealed after the
interruption as before, and the paragraph above applies to it. The stopping mark is two
columns of the instance's row of `gateway.start_lease`, written by the database's clock. The
run-time login holds UPDATE on that table, so any holder of it, or the owner role, can mark any
live row: the only effect is that the row's sessions are answered `503` `session_handing_over`
instead of `409` `session_held_elsewhere` by instances with the member on, until
`stopping_since` plus at most 1,800 seconds plus 30 by the database's clock, or until the row
expires or is taken, which clears the mark. A mark dated ahead of the database's now does not
count. The same login can write `stopping_since` again, later, and so keep a live row's mark
counting past that bound for as long as it rewrites it: callers are answered `503`
`session_handing_over` for longer instead of `409`. Both answers admit nothing.

**The start lease's engine version holds the instances of one database to one configuration
version; it is a record the instances keep, not a guard against the run-time login.** From schema
version 17 (ADR-0091) each row of `gateway.start_lease` records the `engineVersion` its instance
started at, and a start in the several-instances mode, or a `gateway seal-open` of such a
configuration, is refused `instance-mismatch` beside a live row of another version or of none. The
rows are read and compared under the lease's lock, so two starts at two versions at once are not
both admitted. The run-time login holds UPDATE on that table, so any holder of it, or the owner
role, can rewrite a live row's version: to refuse every start beside the row until it expires, as
a forged live row already can, or to have a start at another version admitted beside it. Neither
changes what an instance signs, admits or answers once it serves; the second removes the
assurance that the instances serving read one configuration version. Hold the run-time login's
password by the gateway's instances alone.

**The start lease's limits record holds the instances of one database to one way of counting the
request limits; it is a record the instances keep, not a guard against the run-time login.** From
schema version 24 (ADR-0100) each row of `gateway.start_lease` records whether its instance counts
the limits together (`limits.shared`) and, where it does, a digest of the values of each scope its
platforms serve. A start in the several-instances mode, or a `gateway seal-open` of such a
configuration, is refused `instance-mismatch` beside a live row of the other `limits.shared`, of
other values for a scope both serve, or of none, under the lease's lock; a re-read under
`limits.shared` that adds a scope writes its own row under that lock, and is refused beside a row
that counts the scope otherwise. The refusal names the instance and the scope, never a value or a
digest, and is an operator's start refusal that no caller reads. The run-time login holds UPDATE
on that table, so any holder of it, or the owner role, can rewrite a live row's record: to refuse
every start beside the row until it expires, or to have a start of other values admitted beside
it, which lets the instances together admit more than one configuration's limit. That is the reach
it has over the engine version; it cannot make an instance count by values other than its own
configuration's. Hold the run-time login's password by the gateway's instances alone.

**The start lease's mark of an instance counting the limits alone is a record the instances keep,
not a guard against the run-time login.** From schema version 26 (ADR-0100, part 2) an instance
under `limits.shared` that counts the request limits alone writes its N on its own row of
`gateway.start_lease` (`limits_alone`), and the instances still sharing lease each scope's rate
less the alone instances' shares, never less than a floor (one instance's share, ceil(limit/N),
held lower beside a stale mark, as below), each mark
lowering only the scopes its row lists (`shared_limits`; a marked row whose record lists none the
gateway can match lowers every scope). The run-time login holds UPDATE on that table, so any holder
of it, or the owner role, can write a false mark on any live row. A mark only lowers what the
sharing instances lease: a mark of 1 on every row reads as a stale mark whose shares take every
scope whole, and leaves the sharing instances of the database the floor's least, one request of
each shared scope's burst and one a minute of its rate, together; the same login can already lower
it to none by moving a scope's row of `gateway.limit_rates` ahead. It never raises what they lease, and it
does not reach the in-flight or per-caller limits, the gateway-wide cap, an instance's own bucket
while it counts alone, or an instance outside `limits.shared`. Clearing the mark of an instance
that does count alone leaves that instance unaccounted until its next renewal writes the mark
again (within 10 seconds) and the others count it; however often it is cleared, the instances
admit no more than the mixed-state bound that held before the mark (ADR-0061 §3). Hold the
run-time login's password by the gateway's instances alone.

**Where the alone shares leave less than one share of a scope, the instances admit up to N shares
of it, or the alone shares plus one beside a stale mark.** The instances still sharing lease a
floor of each scope's burst and rate (ADR-0100, amendment, point 9): one instance's share,
ceil(limit/N), held so that the floor and the alone instances' shares, S, come to at most N shares,
and never less than 1. So every scope stays served and an instance alone returns once its probe
finds the database, whatever the marks. Where the alone shares leave less than one share, as at a
burst of 1 on three instances with one alone, the instances admit up to max(N times ceil(limit/N),
S + 1) of that burst or rate. With every mark at least N that is N times ceil(limit/N), at most
N - 1 above the limit, what N instances counting alone admit; with every instance honest and N - 1
alone, it happens exactly where N does not divide the burst or the rate. A mark is stale where an
alone instance's own count last succeeded while fewer instances were live: its n is below N and its
share above one of N, so the alone shares may by themselves reach N shares, and the instances still
sharing then add exactly one, leasing as little as one request of the burst and one a minute of the
rate. A stale mark lasts until that instance's count succeeds (its next renewal writes the higher n)
or its row expires. Treat a lasting fallback as an alert condition.

**A take-up continues a session from its latest signed record alone; the database's own tables
only refuse one.** Another instance with `storage.handOver` takes a handed-over session up in
ADR-0084's order (decision 4): the old holder's row settled; its own registry walk found again,
and no renewal of its lease row reading an earlier `renewed` than it acknowledged; the record the
session's latest loadable line, with no take-up line naming it; the record's holder the series'
latest in `gateway.series_holders`; the rows whole by the verifier's ladder at exactly the
record's count, head and scope digest. It appends its signed take-up line first, under the
registry's lock with the registry checks held again in that append, takes the series' next turn
after it commits, and only then signs a receipt, chained from the record's head at its count.
The run-time login signs nothing, so it makes no record, take-up line or seal. What it can write
refuses a take-up and grants none: a copy of an old record is not the session's latest line once
a take-up line names it; a holder table naming another holder fails the holder check; rows
removed, added or changed fail the count, the head or the ladder. A row of
`gateway.series_holders` it inserts moves no session from a live holder: of the instances named
at a turn of a session, one whose row of the start lease is live holds it whatever a later turn
names, so while that row lives another instance answers the session `409`, and no process takes
it up, takes a sealer's turn of it or seals it; every take-up, and seal-open before its turn and
its reading, waits first for each write of every instance named at a turn of the session. From
engine version 69 such a row refuses its holder's next receipt write in the session, which reads
a latest turn not its own: the session stops there, and is taken up or sealed once the holder's
row ends. An entry the login inserts at a session's next index refuses that write at any version.
Both are a denial: no index holds two receipts. At engine version 68 the login can also make an
ended row of the start lease live again after a take-up, and a write of that instance then passes
its fence; version 69's turn fence refuses that write. The login can also append a
copy of a session's signed record line after that record's take-up line: no instance takes it up,
since the take-up line already names its digest, and `gateway verify` reports `handover-order`.
The session's holder then does not hand it over again at its stop, and it is left open, to be
sealed after the interruption. A copy appended between a sealer's read of the session and its
seal's append refuses that seal, and the login can repeat it for as long as it appends. That is
a denial and a verifier finding, not a forgery. Of two
instances taking up one record, one take-up line is appended and the other instance is answered
`409` and signs nothing.
A seal after an interruption of a session whose latest registry line is a take-up line goes on
only once the instance that line names, where it holds a turn of the session, has no live row of
the start lease: a later holder row the run-time login inserts does not make the session the
sealer's while that instance still signs into it. A sealer whose read of the registry came before
a session's record does not seal over a take-up that follows it: with `storage.handOver` on in its
configuration it holds the series' next turn before it reads the session, so a later taker signs
nothing, and in any configuration its seal's append, under the registry's lock, is refused where
a record or a take-up line of the session was appended since the sealer read it.
A take-up line whose append's outcome is not known is followed by no receipt; the session is
then left open and sealed after the interruption. Not answered inside the database (ADR-0084,
decision 9): the owner role, or a database that loses acknowledged commits at a failover, removing
a take-up line together with the taker's receipts, seal and turn, before another instance's walk
passed it, lets that record be taken up again, a fork. Two receipts at one index, held outside
the database, prove it. An instance refuses take-ups from the first loss it can see (its walk not
found again, a renewal reading back), and the operator's duty after such a failover
(docs/postgresql-store.md, "What `handOver` asks of the database") stands.

**Not in scope for this reference:** availability or HA, authenticated transport, access control
beyond a checkpoint witness's registrations, named operators and a platform's `writeRequesters`, multi-tenancy, key rotation or custody, rate limiting
beyond a witness's bounds on its submitters, and resistance to a local attacker who can
concurrently rename or replace store ancestors. Run it from a directory whose ownership and write
permissions you control.

### The receipt sink

A configuration's `receiptSink` (engine version 35; SPEC.md §6a;
[ADR-0049](docs/adr/0049-a-receipt-is-acknowledged-by-the-sink-before-it-is-answered.md)) sends
each receipt `/acquire` mints to one endpoint before the caller is answered.

**What the sink learns.** Every receipt the gateway answers, of every scope identifier:
- session ids, call indexes and sources;
- the caller each receipt names, and any delegation and witness it names;
- the argument and result digests;
- each session's scope salt (ADR-0042). With it, the sink can tell which seals in the public
  registry are of which scope identifier, as any holder of a session's receipts can.

It learns the payload too, but only where `payload` is `true`, and never for a source that
keeps no payload. It does not learn the argument salts, which are in the caller's answer and
in no receipt, so it cannot open an argument commitment.

**What it is trusted for.**
- *Availability.* While the sink does not acknowledge, every acquisition and every seal is
  refused. Whoever controls the sink, or the path to it, can stop the gateway answering.
- *Keeping what it acknowledged.* The gateway takes an acknowledgment as delivery. A sink that
  acknowledges and then drops a receipt loses it, and the gateway cannot tell.

**What it is not trusted for.** Verification. Receipts and seals verify against the gateway's
public key and its registry, with or without the sink, and the sink holds nothing a verifier
needs. The sink is sent the stored receipt bytes, which it can check against the gateway's
pinned public key. Neither the sink nor anyone else who posts to it can make a receipt the key
did not sign pass as one. The member names no credential for the sink. A party that posts old,
valid receipts to the sink posts only what the sink deduplicates by digest.

**The path.**
- `https`: the certificate is verified for the url's host against the system roots, no proxy
  is taken from the environment, and no redirect is followed.
- Plain `http`: accepted only to a loopback address written as one, and the dial is held to a
  loopback peer. Any local process that can bind that port can act as the sink. It then sees
  what the sink sees, and can withhold the acknowledgment.

**Not covered.** A receipt held, unacknowledged, when the process stops is in the store but is
not delivered again by the next start. The operator reconciles it from the store's export.
`/act` receipts and seals are not forwarded.

### Durable action identity

Keyed `/act` requests reserve a private durable journal entry before mutation.
The namespace includes authority and authenticated issuer/subject, independent
of session and token renewal; the fingerprint includes the approved arguments,
decision, citations, binding, resolved write/read source identities and recovery declaration. Existing, incomplete or
corrupt entries never authorize a second dispatch. The current implementation
requires Unix file and directory synchronization and refuses keyed dispatch on
other hosts. A storage rollback or loss of the journal loses dispatch history;
backup and restore must keep it with the store.

A decision policy's `singleUse` (engine version 67,
[ADR-0085](docs/adr/0085-a-signed-record-is-acted-on-once-within-its-age-and-a-policy-may-require-an-approval.md))
keeps one file per record taken, `actions/used/<id>`, beside the journal, and a
mark in the taking key's entry. Whoever can write the store — its owner, root,
the gateway's own user, a process running as it — can delete a take and so let
another action key act on that record again, or write a take and so refuse a
record no key acted on; the gateway detects neither. A take that does not read,
or whose mark does not, refuses the write and is never read as unused. A store
restored from a backup older than a take has forgotten it, as it has the key's
entry. `maxRecordAgeSeconds` reads the gateway host's clock: whoever sets that
clock back extends every record's age. Both hold only records a trusted runtime
key signed, and establish nothing against the holder of such a key, who can sign
a new record for each write. On the PostgreSQL kind both are in force from
engine version 69, where a write platform is served, the take a row of the
database (below); below version 69 a write platform is refused there, and
neither is.

From schema version 16 the PostgreSQL kind's database holds the action
journal's tables ([ADR-0086](docs/adr/0086-the-action-journal-on-the-postgresql-kind-is-insert-only-tables-behind-a-contract.md)),
whose rows an instance writes from engine version 69, where a write platform and
`/act` are served on that kind, and below it never. The run-time database login may read and
insert action rows (reservations, answers, marks, dispatch claims, first scopes
and takes) and may not update, delete or truncate any: it cannot remove a
dispatch claim, cannot remove a take and so let a record be acted on again, and
cannot rewrite an answer or a reservation. Row security keeps a transaction to
its own scope's entries, records, claims and first scopes; a take is of no scope,
and every transaction reads it: the record's identifier, the platform, the tool,
the scope's name and the entry that took it.

Whoever holds that login's password can insert rows the gateway did not. No
action row is signed, so the gateway reads such a row as its own:

- **Deny.** A take refuses a record no key acted on. A dispatch claim or a close
  holds a key so that it never dispatches; inserted under another scope with a
  key's namespace, the claim is one that key's own scope cannot see or remove.
- **A second dispatch.** A not-dispatched record inserted for an attempt whose
  dispatch is in flight or uncertain reads as that attempt released: the next
  request under the same key claims the next attempt and sends again, where the
  design reads the write back first. A single use does not stop it, since the
  take is that key's own.
- **A forged answer.** An answer inserted for a reservation that has none is
  returned to that key's retries as the first result, and the true answer is
  then refused as a second one.

The same party with write access to the filesystem kind's journal directory can
do each of these there. The run-time login's password is to be held as the
store's directory is: by the gateway's instances alone. The
migration login, acting as the owner, can change and remove every action row,
and so do what the run-time login cannot. Of its commands, `gateway store
remove-scope` removes a scope's entries, records, dispatch claims and first
scopes with its sessions, refused while a key of the scope is pending, and
leaves every take and every row of another scope, a claim inserted there with
one of the removed scope's namespaces among them; `gateway store retain` and
`gateway store rotate-key` read and change no action row; `gateway store
rotate` carries every take and every scope's first scopes into the new
database, held there to the old database's bytes, so a record taken before the
rotation stays taken and a key's first scope stays its own. It carries no key's
entry, dispatch claim or answer, and is refused, naming each key, while one is
dispatched without an answer or answered uncertain with no read-back in the
store that resolves it: a retry of a key after the rotation cites receipts the
new database does not hold and is refused at its citations, so such a key could
never be read back there. A request under the same key citing the new
database's receipts is a first reservation there and may dispatch, as on the
filesystem kind, whose rotation carries the takes alone (ADR-0086, decision 8).
The rerun of a rotation cut off before its mark holds every action row the new
database holds, of every scope, to those bytes, and is refused otherwise.

On the PostgreSQL kind `gateway store remove-scope` marks the scope identifier
removed (ADR-0095 §3, §7). The run-time login holds no `UPDATE` or `DELETE` on
`gateway.scope_identifiers` and inserts only its `scope` and `identifier`
columns, so no instance, caller or start clears or sets the mark, and a start, a
platform re-read or a descriptor capture naming the identifier is refused. A
restart, a retention run or a rotation releases nothing: a rotation carries the
mark. Only `gateway store release-scope`, as the migration login, deletes it,
with its signed `release-scope` entry in the operator journal in the same
transaction, and is refused while an instance live at the removal still runs,
since such an instance may hold the scope's old sessions in memory. A holder
refuses the release while its row of the start lease is live, so an instance
that keeps running, or a party with the run-time login that keeps a lease row
renewed, holds the release back: that is by design, and stopping the instance,
or ending its login, ends it. After a release a caller may send again an action
key the removal retired or abandoned, and the scope identifier begins with no
key: check the key's target, through the write source itself, before the
release.

The removal runs beside serving instances (ADR-0095 §3). A party with the
run-time login, or any login that connects -- the database checks no privilege
for advisory locks -- can hold the scope's advisory key, the migration's lock,
the start lease's or the log's lock, or an open transaction of the scope, and
so delay a removal: each run waits no longer than its `--timeout` (2 seconds
for the start lease's and the log's) and ends with nothing removed, and
`pg_locks` names the backend. The scope is out of service from the removal's
request of its key, so such a holder keeps it so for up to `--timeout` a run.
The operator ends the backend (`pg_terminate_backend`) and, for a holder that is
not an instance, rotates the run-time login's password (docs/postgresql-store.md). It cannot make the removal take another scope's
rows, keep a row of the scope past the commit, or clear the mark. A caller of
another scope learns nothing of the removal: its calls take none of the scope's
locks, and the two shared locks the removal takes -- the start lease's, then the
log's, both at its eighth step and to its commit -- it holds only through its
last few statements. It signs its operator journal entry before taking either,
so a key-service signer's call is made with neither held, and from its seventh
step no one lock wait lasts longer than 2 seconds: the bound is per wait, and a
start waits behind it for at most about 4 seconds of waits, a seal for about 2,
beside the statements' own time, the run as a whole stopping at `--timeout`.
A holder of either lock delays another scope's seal or start by its own hold
alone (ADR-0095 §3, as built). A caller of the scope learns that it is being removed, and then that it
was removed, by fixed sentences that name no identifier.

A dispatch claim and a take hold only as long as the database keeps its
acknowledged commits. A failover that loses some can lose a claim, and the next
request under its key sends the write again, or a take, and another key acts on
the record; an instance finds that the database went back only after the fact,
and a request served before then is not held by it. A write platform on this
kind needs a database that loses no acknowledged commit at a failover
(`docs/postgresql-store.md`, "What a write platform asks of the database").

Recovery uses only the binding's declared live read tool, source identity,
credentials, sandbox and descriptor approval. The receipt records what that
target reports, not proof of its honesty or consistency. Neither an unknown
read-back nor unsupported recovery authorizes a resend. An action key is not
a lease fence or an authorization credential. The gateway does not validate
an external lease merely because its caller supplied a key.

### A signer in a key service (ADR-0050)

With `signingKeyVersion` (engine version 36), an Ed25519 key version in Cloud KMS signs in place of
the seed's key ([ADR-0050](docs/adr/0050-an-external-signer-in-a-key-service.md)).

What holds:

- **The private key never reaches the gateway's host.** It is not exportable, so a copy of the host's disk or memory holds no signing key.
- **Every signing is an access-checked, audited call** of the service. Removing the gateway identity's permission stops signing at once.
- **Every signature is checked before use.** It is verified under the public key read and checked at start before anything is written with it. A service that refuses, cannot be reached, or answers a signature that does not verify fails the acquisition closed, and nothing is minted unsigned.
- **The API host is built in.** The API is asked at `https://cloudkms.googleapis.com`, which no configuration names, through no proxy and following no redirect. The access token comes from the metadata server at its fixed link-local address (ADR-0043).

What does not hold:

- **The compute's identity can ask the service to sign.** Whoever controls the compute, or the identity's permissions, can mint receipts the registry's key verifies, as ADR-0043 and ADR-0045 state for their calls. The key service bounds who can sign. It does not bound what is signed.
- **The key is protected in software (FIPS 140-2 Level 1), not in hardware (Level 3).** The service offers Ed25519 at its software level only. ECDSA P-256 at Level 3 needs a specification change and is left for a later ADR.
- **The seed file is still on disk and still secret.** It keys the arguments commitment, whose bound is stated above. It signs nothing, and its key is not the registry's.

### A removal key for retention (ADR-0092)

From engine version 70, `retain` and `store retain` sign their session-removal records and their
journal entry with a removal key that a statement in the registry, signed by the signing key,
names, beside the acknowledging keys and the retention window
([ADR-0092](docs/adr/0092-retain-signs-its-session-removal-records-with-a-removal-key-the-registry-states.md)).
The job holds that key and not the signing key. Each record carries the acknowledging party's
acknowledgment of the session's seal and its permit, signed at least the stated window later by the
party's own clock. The acknowledging party is a receipt sink or a keeper of the operator's.

A compromise of the removal key gives: records that make a sealed session read as retained where
the acknowledging party acknowledged its seal, no earlier than the seal's time, and permitted its
removal, under keys the statement lists, the permit at least the stated window after the later of
the seal's time and the acknowledgment's; the seal naming the session's scope, under the signing
key that stated the removal key or an earlier one, and before the key was replaced or withdrawn;
and, in a store and its whole export, the run within the key's force in the operator journal. With
write access to the store, which the job has, that is removing such sessions so that a reader sees
a retention. These are the sessions an honest run given the same lines would remove, with two
differences: the holder is not bound by the run's `--scope`, `--limit` and citation checks; and a
permit the party dated ahead of the time it signed it holds for a reader at once, so the holder can
use it before its date, where the run refuses a permit dated more than 300 seconds past its own
clock. A reader holds no clock and cannot refuse such a permit. A session of no scope identifier,
which no run removes, is not among them: a reader refuses every record under a removal key whose
seal names no scope, and the party signs no permit for such a session.

It does not give: a receipt, a seal, a rotation, a statement, a hand-over or take-up line, an
artifact-removal or scope-removal record, or a journal entry other than a `retain` entry; each fails
or loads nothing under it. Nor a session read as removed that the party did not acknowledge and
permit, before the party's permit, before the stated window by the party's signed times, whose seal
names no scope, sealed under a later signing key, or sealed after the key was replaced or withdrawn:
removing one leaves `sealed-session-missing`, `retention-seal-time-malformed` or a permit finding,
though another record naming the session holds. Nor, in a store and its whole export, a run
appended after the key's withdrawal.

A compromise of an acknowledging key gives: acknowledgments and permits, with times its holder
chooses, for any seal it knows. Alone it signs no record. With the job running, it has the job
remove sessions past the window by the job's clock that the party does not hold, as a party that
lies could before this record (ADR-0048); the job still holds the window on its own clock and
refuses a time more than 300 seconds past it. With the removal key as well, it gives any sealed
session within that key's reach and force, at once.

A wrong clock: no reader reads the clock of the host that runs `retain`, and the seal's time, signed
by the signing key, can only lengthen the window. The three times are read by one grammar,
`YYYY-MM-DDThh:mm:ssZ` naming a calendar instant, in Unix seconds; a seal whose time is outside it
is `retention-seal-time-malformed`, never read without its time. Where one key's holder signed both
the acknowledgment and the permit, a constant error of its clock cancels. Where two listed keys
signed them, it does not: the window is shortened by as much as the permit's clock runs ahead of
the acknowledgment's. A clock that moved forward between the two lines shortens the window by as
much, and a permit dated ahead holds for every reader at once. The party is trusted for its clocks
as for its holdings.

What binds only the job, and no holder of the removal key writing records by hand: `--scope`,
`--limit`, the citations a run checks, the 300-second bound on an acknowledgment's and a permit's
time against its clock, the permit grace, and the refusal to sign with the signing key while a
removal key is in force.

A withdrawal is as durable as the store's tail: one who can rewrite the store can cut it back to
before the withdrawal, as to before any change, and only a copy kept elsewhere shows it. On the
filesystem kind the job writes the store's directory. On the PostgreSQL kind `store retain` runs as
the migration login acting as the owner role, which can change and remove every row: the removal
key bounds what that login can make a reader accept, not what it can change. The run-time login can
insert registry lines and journal entries and read the removal records; it cannot sign a statement,
a record or an entry, change or remove one, or insert a record. A line it appends that claims to be
a statement is `removal-key-forged`, and a statement it appends again is `removal-key-order`: a
failure it can cause, as it can append a rotation that does not load today, never a statement or a
record that loads. No statement after such a line loads, and while that finding stands every run of
`retain` and `store retain` refuses, at every engine version: under the signing key as under a
removal key, and on a store that never stated a removal key. A store rotation alone ends it, and
verification fails until then. It is the same class as a rotation line that does not load, which
the run-time login can append as well and which stops retention too. Serving continues: a statement
finding stops no start, where a rotation finding does.

A key is not both an admitted receipt key and a stated key: a statement naming a key an admission
admits is `removal-key-refused`, and an admission of a key a signed statement names admits nothing.
The removal key is a key of its own. At load, a configuration is refused whose key version's
`publicKey` is the signing key the member pins (the top-level `signingPublicKey` where given) or an
acknowledging key, whose `seed` is at the top-level seed's path, or whose `keyVersion` is
`signingKeyVersion`. At a start, one is refused whose key version's `publicKey` is a key the
instance signs with: the key in force, the seed's, or a key the walk reached. A seed's key is known
only once its seed is read, so a start does not check it; at a run of `retain` or `store retain`
the removal key, of either form, is refused where it is the signing key the member pins or an
acknowledging key. The run opens neither the top-level seed nor `signingKeyVersion`, so it does not
compare the removal key with the seed's key or with an earlier signing key.

A verifier of v0.56.0 or earlier fails a store holding a statement, and withdrawing the key does
not change that. Once a statement is written, no command of an earlier release writes the store.
