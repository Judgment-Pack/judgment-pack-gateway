---
status: proposed
date: 2026-12-11
deciders: maintainer
---

# One platform serves several scope identifiers, each with configured parameters

## Context and problem statement

A platform is fixed to exactly one scope identifier (ADR-0026, ADR-0033), and its token step is
all fixed strings (ADR-0027, ADR-0043, ADR-0045). A gateway that reads one upstream source for
many tenant directories therefore needs one platform entry per directory, each with its own
operating-system user and credentials file, and the number of engine users grows with the number
of tenants (gateway #716). The owner's decisions are taken in the issue; this record states the
form built for them and the choices left to the build.

## Decision drivers

- A caller names its scope identifier and nothing else; it never supplies a parameter value.
- ADR-0001's isolation is unchanged: one user and one credentials file per platform.
- A bad parameter refuses the start or the whole re-read, never a call.
- Every check that holds a platform's one scope (a caller's reach, ADR-0037; per-scope limits,
  ADR-0057; the refusal journal, ADR-0059; the store's view of a scope, ADR-0033; a re-read's
  teardown, ADR-0064; `remove-scope`, ADR-0034) holds each scope of such a platform alike.
- A configuration that does not use the form reads and behaves byte for byte as before.

## Decision

### 1. The form (engine version 59)

A platform entry may give `scopes` in place of `scope`, beside `scopeParameters`:

```json
"records": {
  "binding": "records@sha256:…",
  "user": "engine-records",
  "credentials": {"live": {"file": "/etc/gateway/records-live.json",
    "tokenStep": {"endpoint": "https://login.example.test/{directory}/oauth2/token",
                  "clientId": "client-7", "privateKey": "SIGNING_KEY",
                  "requestScope": "api://{directory}/.default"}}},
  "scopeParameters": {"directory": "uuid"},
  "scopes": {
    "tenant-a": {"directory": "00000000-0000-0000-0000-000000000001"},
    "tenant-b": {"directory": "00000000-0000-0000-0000-000000000002"}
  }
}
```

The parameters reach the platform's sources through the token step alone, so the form is held
to a reading platform whose binding's one operation is an `http` live operation with a token
step at an endpoint: `endpoint` and `clientId`, with `privateKey`, `federatedTokenFile` or
`federatedToken` (ADR-0027, ADR-0043). `scopes` refuses `scope`, `write: true`, a history
operation, a binding with a history or write operation or a live operation of another shape,
and a token step of the `signedBy` (ADR-0045) or `identityToken` (ADR-0067) form. A platform
with scopes is served by no MCP front: the front serves the tools of `mcp` live operations
(ADR-0038), and an `http` operation has none. Opening the form to those is a later decision.
For the same reason `callReference` (ADR-0060), which reaches an MCP server's `tools/call`, is
refused beside `scopes` when the configuration is read, rather than ignored (gateway #719).

Each scope is served as a source of its own, held in the set of sources under the key
`<platform>/live#<scope>` and fixed to that scope identifier alone. A request names the source
`<platform>/live` and its scope, as for a platform fixed to one; the gateway resolves that
scope's source. A scope the platform does not serve, or none, is answered by the one scope
refusal (`scope: the request's scope does not match the source's`), and the key itself is never
a source name a request may give. A platform name holds no `/`, so the key is no other
platform's source.

A sandbox selection (`sandbox.workspaces`, and a per-source entry of a sandbox policy) names a
platform with scopes by its source name `<platform>/live`, and applies to every scope's source:
the scopes share the platform's one user and credentials file (§3), and the sandbox is told that
name. A selector naming a scope's key is no source and refuses the configuration (gateway #719).

### 2. Parameters, their forms and the placeholders

`scopeParameters` declares 1 to 8 names (`^[a-z][A-Za-z0-9]{0,31}$`), each with a form from a
closed set:

| Form | Values |
|---|---|
| `uuid` | `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` |
| `alnumId` | `^[A-Za-z0-9]{1,64}$` |
| `label` | `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` |

A free regular expression is not taken. Go's engine cannot be made to backtrack, but an
operator's pattern could still admit `/`, `.`, `%`, `@`, `?`, `#`, `:` or white space, and a
value could then leave the path segment, name another host or split `requestScope`. Each form
here is anchored and bounded and admits none of those characters, so `..`, `%2F` and a host name
are refused by the form itself, and the set is read whole in one table, as ADR-0045's `{id}` and
`{alnumId}` are.

`scopes` maps 1 to 1024 scope identifiers, each of the form of `scope` (and not `unscoped`), to
exactly the declared parameters. The token step's `endpoint` and `requestScope` may hold
placeholders `{name}`. When the configuration is read, at start and at each re-read:

- every placeholder names a declared parameter, and every declared parameter is named by a
  placeholder; a brace that opens or closes none is refused;
- an endpoint with placeholders is `https`, and its placeholders are in its path, after its host;
- each scope's values are of their forms, and each filled endpoint is of the endpoint form on the
  template's host; each filled `requestScope` is of its form;
- no two scopes fill the endpoint and `requestScope` alike: two scope identifiers never share a
  token request.

Any refusal refuses the start, or the whole re-read. It names the platform, the member and a
scope's position in the file, and quotes no scope identifier and no value. A platform with no
`scopes` keeps the rule before version 59: its endpoint names no placeholder.

### 3. One user and one credentials file

Every scope of the platform runs as the platform's one user with its one live credentials file
(ADR-0001). No user is shared with another platform, pooled or chosen per call, and no
credential is given per call.

### 4. The token cache and the seal key

The signer keeps a sealed token under the source the request names and the scope of the source
it runs, as since ADR-0027, so each scope keeps its own. For a scope of a platform with scopes
the key also holds the digest of its filled token request: SHA-256 over the filled `endpoint` and
`requestScope`, each preceded by its length in bytes as eight big-endian bytes, in lowercase
hexadecimal. A scope removed and added again with other parameters therefore never finds the
token obtained under the earlier ones, whatever the teardown's progress (gateway #719). The
digest is no secret, is never written, and leaves the signer never; a source of a platform with
no scopes is keyed as before. adapter-http is run for a scope with
`--token-seal-scope=<scope>`, and derives the sealed token's AES-256-GCM key for it:

- `K0 = HKDF-SHA256(IKM = material, salt = empty, info = "adapter-http sealed token 1", L = 32)`,
  as before: `material` is the credential the step reads (the key's PEM text, or the federated
  token, ADR-0027) or the credentials member `sealKey` (ADR-0043);
- `K(scope) = HKDF-SHA256(IKM = K0, salt = "adapter-http sealed token scope 1",
  info = the scope identifier's UTF-8 bytes, L = 32)`.

No secret exists per scope, and no scope's key derives another's: a token sealed for one scope
does not open for another or for the step with no scope. The vectors are in
`adapters/httpsource/seal_scope_test.go`, computed by hand from RFC 5869.

### 5. The receipt seal

Unchanged (ADR-0036, ADR-0042): no signing key per scope. A receipt carries its scope identifier
as a receipt of a platform fixed to one does.

### 6. A re-read (ADR-0064)

Adding or removing a scope, with its parameters and its grants (`limits.scopes`,
`identity.callerScopes`, delegation `scopeIds`), inside a platform entry that stays is not a
change to that entry. The comparison of a staying entry leaves its `scopes` member out, and
compares the scopes that stay one by one. A scope that stays with other parameters, or any other
difference in the entry, refuses the whole re-read as before.

An added scope is set up as an added scoped platform is (its limiter scope, shared count,
refusal journal and, on the PostgreSQL kind, its row in `gateway.scope_identifiers`), and is
refused while a teardown of the same scope has not ended. A teardown holds the names of the
sources it removed, a scope's by its key `<platform>/live#<scope>`, until it ends: a re-read
that adds a platform or a scope owning one of them is refused with the reason `an added scope's
teardown has not ended`, also where the scope itself is not torn down because another platform
still serves it (gateway #719: as built for #716 only the torn-down scope keys were held, so a
scope removed from one of two platforms serving it could be added back while its old source's
token was still cached). Its user is the staying entry's, in
force before the re-read, so it is not held to ADR-0064 §5's rule for an added platform's user.
A removed scope behaves as a removed scoped platform does: answered as never configured, its
sealed tokens dropped, its sessions and records left in the store, and its limiter scope and
refusal journal torn down when no other source holds its scope. The other scopes' sources,
sessions and sealed tokens are untouched.

The `platform-reread` journal entry carries no new member: `added` and `removed` list one item
`{"platform", "scope"}` per scope, for a platform with scopes as for a scope added to or
removed from an entry that stays, in byte order of the platform name and then of the scope key,
each pair once: one platform is named by several items, and `gateway verify` and verify-ts read
the arrays in that order (gateway #722; ADR-0064 §8's platform-name order with each name once
held one item per platform alone, and refused such an entry as forged). An entry is bounded at 4096 bytes (ADR-0056); a re-read
whose entry would pass the bound is refused whole, with the reason `the entry would pass 4096
bytes: add or remove fewer platforms per re-read`, so a large add is made in several re-reads. With scope identifiers
of 128 bytes about twenty items fit; with identifiers of the length of the example, well over
a hundred. A start writes no such entry and is not bounded so.

### 7. One file

The map is in the one configuration file: no include, no separate scopes file.

### 8. Versions and the store

The form is version 59 (`multiScopeVersion`). Below it `scopes` and `scopeParameters` are
refused by name and a token step endpoint with a placeholder is refused as before. On the
PostgreSQL kind each scope identifier is recorded in `gateway.scope_identifiers` from the
sources at start, and from the added scopes at a re-read, as for scoped platforms (ADR-0033).
The store schema stays at 14.

### 9. The cost of many scopes

`maxPlatformScopes` is 1024. Each scope is one derived source, so a start, or a re-read that adds
scopes, reads, fills and holds each scope's parameters to their forms, compares each scope's
filled token request with the others', and runs the start's per-source checks once per derived
source, as for any source; each is of the platform's one user and one credentials file. No token
is obtained at a start or a re-read: each scope's first acquisition obtains its own. A re-read
is bounded further by its journal entry (§6), so one re-read adds or removes at most a few
hundred scopes. The time a start with 1024 scopes takes has not been measured here.

## Places that assumed one scope per platform

| Place | Handling |
|---|---|
| `scopeHolds`, `acquisitionHeld`, `reachesEverySource`, `anyScoped`, `limitScopeKeys`, `sourceScopes`, caller reach (`caller_scopes.go`), limits charge | read each source's `scope`: each scope's source carries one, unchanged |
| `acquireNamed`, `/acquire`'s limits charge, the refusal log's source | resolve the source by name and scope (`resolveSource`); an unmatched scope is the one scope refusal |
| `deriveSources` | one source per scope, its token step filled, `--token-seal-scope` |
| `runAcquisitionSource` token key, `tokenCache.dropSources` | key by name, scope and the filled token request's digest; a removed scope's key drops its token alone |
| sandbox selection (`engine.go`, `source_sandbox.go`) | a scope's source is selected by `<platform>/live` (§1) |
| `engine.go` scope sets for `limits.scopes` and `refusalJournal` | every scope of every platform (`platformScopeKeys`) |
| `servedPlatforms`, `scopedLiveReads` (MCP front) | a platform with scopes is scoped, and serves `mcp.scope` when it is one of its scopes |
| `mcp.go` tool table (`scope: p.scope`) | not reached: an `http` operation has no tools |
| re-read `diffConfigurations`, `heldScopes`, `heldUsers`, `apply`, `rereadBody` | per scope, as above |
| `retainCapturePins` (`store_retain.go`) | each scope's rows |
| `connect --replace` | refuses an entry with `scopes`, which it neither writes nor keeps |
| writes: `act_scope.go`, `approval_records.go`, decision records | not reached: a platform with scopes allows no write |
| descriptor repin, `operation_descriptors.go` | not reached: an `http` operation pins no descriptors |
| `remove-scope`, `retain`, `seal-open`, `export` | read the store's records by scope, never the platform; unchanged |

## Consequences

- One user and one credentials file serve many directories of one upstream source; the number of
  engine users no longer grows with tenants.
- A scope's parameters cannot reach a call: they are fixed when the file is read.
- Not established here: an end-to-end acquisition through a token step for two scopes of one
  platform against a live token endpoint; the tests hold the derivation, the resolution, the
  cache key, the diff, the journal body and the token drop each on its own, and since gateway
  #719 a re-read rig whose sources are the test helper drives `apply` through a removal and an
  add of a scope served by two platforms (`multi_scope_reread_test.go`).
