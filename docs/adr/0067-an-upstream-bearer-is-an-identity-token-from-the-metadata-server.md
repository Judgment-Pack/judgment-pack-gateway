---
status: accepted (autopilot; maintainer may revise)
date: 2026-11-29
deciders: maintainer
---

# A binding's upstream bearer is an identity token the token step asks of the metadata server

## Context and problem statement

An http live binding's `bearer` and a remote mcp server's `server.bearer` name a member of the live
credentials file, which the platform's user reads (`go/engine.go`, `parseRemoteServer`;
`adapters/mcp/remote.go`, `bearerOf`). Some platforms mount secrets owned by root, and do not let
each file be given an owner of its own. There the bearer is either unreadable by the platform's user
or readable by every adapter user (issue #645).

The maintainer's decision for v0.42.0 is a token step kind that asks the metadata server for an
identity token of a configured audience and sends that token as the upstream bearer. No file holds
the token. The kind serves http and remote mcp live bindings. Until now `tokenStepMatch` admitted
http alone.

## Decision drivers

- No configuration member, flag or environment variable names a host for this path. The metadata
  server's address stays built in (ADR-0043, decision 3).
- The token reaches no disk, log, diagnostic, receipt or `/posture` line, and the signer holds it
  sealed, never in the clear.
- One bearer per binding: the identity token or a credentials member, never both.
- A configuration without the new member loads and runs byte for byte as before.
- The metadata client's guards (no proxy, the pinned address alone, no redirect, the header and body
  bounds) are the ones ADR-0043 uses. They are not a second copy.

## Considered options

1. A sidecar writes the identity token to a file, and the binding names it as today.
2. `tokenStep.identityToken: {"kind": "metadata", "audience": …}`, fetched by the adapter, sealed,
   and held by the signer. Chosen.
3. The signer fetches the token and hands it to the adapter in the clear.

Option 1 puts the token on disk, which is the problem in the issue. Option 3 breaks ADR-0027's rule
that the signer never holds a source's credential in the clear. It would also make the signer's
process the one that asks the metadata server.

## Decision outcome

1. **The configuration.** From engine configuration version **53** (`identityTokenVersion`), the
   v0.42.0 engine version, `credentials.live.tokenStep` may be
   `{"identityToken": {"kind": "metadata", "audience": "AUDIENCE"}}`. `identityToken` is the whole
   step: no `endpoint`, `clientId`, assertion, thumbprint or `requestScope` stands beside it, and an
   unknown member is refused by name. `kind` is `"metadata"` alone, the tag ADR-0043's
   `federatedToken` uses. The object is closed, and no member names an address. Under an earlier
   version the member is refused by name.
2. **The audience.** It is ADR-0043's `audienceForm`: 1 to 256 bytes of ASCII letters, digits, `.`,
   `_`, `~`, `:`, `/`, `@` and `-`. That covers an https URL, the usual audience of an identity
   token a service verifies, and a bare client identifier. It can add no query member. The engine
   holds the audience at load and the adapter holds it again. It is percent-encoded into the request
   besides. A refusal repeats no value.
3. **Which bindings.** An http live operation that sends its credential as `bearer` (not under
   `credentialHeader`), or a remote mcp live operation (`server.url`). A server the adapter runs
   from an image or a command sends no bearer and is refused. Other token step kinds stay http-only,
   with the refusal they had.
4. **Who fetches.** The adapter fetches, as in ADR-0043: `adapter-http` or `adapter-mcp`, running as
   the platform's user. The token is the compute instance's, not a file's, so the adapter asks the
   metadata server at the fixed address through the shared metadata client
   (`adapters/internal/metadataclient`). The fetch and its strict reading of the answer moved into
   `adapters/internal/identitytoken`, which ADR-0043's federated path now calls too. It keeps the
   same sentences. The answer needs `Metadata-Flavor: Google` exactly once, status 200 and at most
   16 KiB, and is a compact JWS of the audience asked whose `exp` is more than 60 seconds ahead. The
   claims are read, not verified: the upstream verifies the token.
5. **The bearer and the seal.** The engine passes `--identity-token-audience=AUDIENCE` in place of
   the binding's `--bearer`, to `adapter-http` (beside no other token step flag) and to
   `adapter-mcp`. `--token-only` asks for the token and answers `{"sealed", "expiresIn"}`. The
   token is sealed, AES-256-GCM under a key derived by HKDF from the live credentials file's
   `sealKey` (at least 32 bytes), as ADR-0043 seals an access token. The seal is bound to the
   source's endpoint (`adapter-http`) or the server's URL (`adapter-mcp`), and to the audience. The
   signer holds the sealed token per source and scope (ADR-0027, decision 5), and hands it to each
   call in `ADAPTER_HTTP_SEALED_TOKEN`. The adapter opens it and sends `Authorization: Bearer
   TOKEN`. A run handed none, such as a check or a capture of descriptors, asks the metadata server
   itself. An mcp source's call is held by its tool allowlist, as before. The http source's
   path-and-method admission before a token is obtained (`tokenStepAdmits`) stays http-only.
6. **Refresh.** `expiresIn` is the token's `exp` less the time now, never more than one hour
   (`identitytoken.MaxLifetime`), because `exp` is read and not verified. The signer obtains a new
   token 60 seconds before that (`tokenRefreshMargin`). The adapter stops opening a seal 30 seconds
   before it. A token lapsing within 60 seconds is refused at the fetch.
7. **Exclusive with credentials.** With this step the live credentials file holds `sealKey` and
   nothing else. A file with any other member is refused as no credential, so no member of it can
   also supply a bearer. `adapter-mcp` refuses `--identity-token-audience` beside `--bearer`, and
   `adapter-http` refuses it beside `--bearer`, `--credential-header` or any other token step flag.
8. **Never shown.** The token is in each adapter's redaction set. An answer that repeats it is
   refused, as for any bearer. Every refusal is a fixed sentence that quotes nothing of the answer.
   The engine never holds the token in the clear. No receipt member, `/posture` member or signer
   sentence is added.
9. **Failures.** For `adapter-http`, every metadata failure is ADR-0043's no credential (exit 3).
   A flavored 429 or 503 is ADR-0029's throttled answer (exit 7). For `adapter-mcp`, every metadata
   failure, a throttled answer included, is no credential (exit 3), a seal it cannot open is
   exit 6, and a server's 401 to the token it was handed is ADR-0027's "the source refused the
   token" (exit 5), so the signer drops the token it holds, as it does for `adapter-http`. The signer reads both as it reads `adapter-http`'s.

### Consequences

- Good, because no secret mount is read for the bearer, and the token is never on disk.
- Good, because one metadata client and one strict reader of identity tokens serve all three paths.
- Bad, because, as ADR-0043 says, the identity is the compute's: every process on it can ask for a
  token of any audience. Platforms on one gateway with this step are told apart by audience alone.
  The seal stops the signer, as written, from holding the token in the clear. It is no boundary
  against a process that asks the metadata server itself.
- Bad, because the operator still writes a `sealKey` into the live credentials file. It is a seal
  key and not a credential the upstream takes, and it can be generated at the start of the instance.
- Bad, because the runs that are not acquisitions, the check of an identity-token binding and the
  reconcile or capture of its descriptors, take no token from the signer. The engine gives them the
  source's command line with `--identity-token-audience` and no sealed token, so the adapter,
  running as the platform's user, fetches the token from the metadata server in that run. The
  signer holds no token for them, and the fetch is no acquisition and makes no receipt. Their
  failures are those of decision 9, and no token is cached or evicted by them.
- IPv6-only compute is not served, as in ADR-0043.

## More information

- Tests: `go/token_step_identity_test.go`, `adapters/internal/identitytoken`,
  `adapters/httpsource/identity_test.go`, `adapters/mcp/identity_test.go`,
  `adapters/cmd/adapter-mcp/identity_test.go`. ADR-0043's metadata tests in `adapters/httpsource`
  now also cover the shared reader.
- [engine-config.md](../design/engine-config.md), "An upstream bearer from the metadata server
  (engine version 53)".
