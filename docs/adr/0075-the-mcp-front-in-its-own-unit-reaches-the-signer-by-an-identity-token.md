---
status: accepted
date: 2026-12-06
deciders: maintainer
---

# The MCP front may run in a unit of its own, and reaches the signer on a listener of its own that admits one platform-issued identity and two routes

## Context and problem statement

With an `mcp` member the signer listens on a literal loopback address. `engineListen`
(`go/engine.go`) refuses `mcp` beside a `listen` that is not one ("the MCP server reaches the
signer at listen, and fronts a signer that listens on a loopback address"; ADR-0025), and
`newMCPServer` (`go/mcp.go`) sets the front's signer to `"http://" + cfg.listen`. So `gateway mcp`
runs where the signer's loopback is: on the signer's host, or in the signer's network namespace.

The front is the process that parses requests from outside. ADR-0003 keeps it from the seed, the
credentials and the store by a user of its own (`engine-mcp`, uid 65533), an empty capability set,
and a check at its start (`mcpReachCheck`, `go/mcp_check.go`) that each of those paths answers a
denial. Where each process has its own user, that holds. Some platforms run the containers of one
unit in one network namespace under one workload identity. There it does not hold: the front's
container can ask the platform's metadata server for the unit's identity, which is the signer's,
and reach what that identity reaches, such as the seed's secret, a key service's key and the store.
The user check keeps the front from the signer's files. It does not keep it from the signer's
platform identity.

So the front has to run in a unit of its own, with an identity of its own, and reach the signer
across a network. The loopback rule gave three things for free, and each now has to be provided
another way.

- **Who may call the signer.** On loopback, only the signer's host reaches it. Off loopback, any
  party that reaches the address does. The front enforces bounds the signer does not: the call
  rate, the concurrency, the number of sessions and a fixed scope identifier (`mcp.callsPerMinute`,
  `mcp.concurrency`, `mcp.sessions`, `mcp.scope`; `parseMCPConfig`). A caller that reached the
  signer directly would get past them.
- **What crosses the network.** The gateway serves no TLS. The caller's bearer, a delegated call's
  credential and proof, and passthrough values all ride the forward (`forward`, `go/mcp.go`).
- **One file, one host.** The front loads the signer's own configuration file (`runMCP`,
  `go/mcp_cmd.go`, by `loadEngineConfig`), checks its reach against the paths that file names, and
  re-reads it on the same 5-second watcher (ADR-0064, amendments G to J). Two units means two copies.

The maintainer accepted the following for v0.47.0 (#700), and this record settles how:

- the signer knows the front by a platform-issued identity token with a fixed audience, sent in a
  header of its own beside the caller's token;
- the signer holds that token to an issuer, an audience and a subject from its configuration, and
  refuses any other caller on that listener;
- what a call may do is still decided by the caller's own token, verified by the signer;
- the front holds no seed, no key and no store credential.

## Decision drivers

- A front that is taken over reaches no signing key, seed, store or credential, on any platform,
  by the deployment the configuration names.
- Every caller from outside the signer's unit passes the front's bounds. The signer's listener for
  the front serves the front and nothing else.
- The caller's token, verified by the signer, decides what a call may do. The front's token adds a
  check. It widens nothing and replaces nothing.
- No refusal becomes a pass. A front that cannot get its token forwards nothing. A configuration
  that cannot be held to these rules is refused at load.
- Nothing is fetched on a request's path that was not fetched before. The gateway names no
  platform's API.
- A configuration without the new member behaves byte for byte as today.

## Considered options

Where the front reaches the signer:

1. **Lift ADR-0025 rule 5**, so `listen` may be off loopback beside `mcp` and the front reaches the
   signer there. Every caller that reaches the address would also get past the front's bounds. The
   front's identity would either be checked on the listener the operators and workflows use, which
   refuses them, or not checked, which admits everyone. Rejected.
2. **A second listener on the signer, for the front alone.** `listen` stays as it is, on loopback
   beside `mcp`. `mcp.signer.listen` serves `/acquire` and `/seal` to a request that carries the
   front's identity token. Chosen.
3. **A shared secret between the units.** A secret in the front's unit is a credential the front
   holds, and a rotation the operator does by hand. The platform already issues each unit an
   identity. Rejected.
4. **Mutual TLS between the units.** The gateway serves no TLS and holds no certificate store. A
   terminator's check of a client certificate belongs to the operator, and the signer cannot see
   it. Out of scope (*What is not established*).

For several instances, the options are (a) the front routes a session's call to the instance that
holds it, or (b) the front answers the signer's coded refusals as today. Section 7 decides.

## Decision

### 1. The gate, the member and the listen rule

The gate is engine configuration version `57` (`frontUnitVersion`), the version after ADR-0074's
`56`. If this build lands first, `56` is held in `reservedEngineVersions` (`go/token_step.go`)
until ADR-0074's does. Below 57, `mcp.signer` is an unknown member and is refused, as is every
member a version does not have.

```json
"engineVersion": "57",
"listen": "127.0.0.1:8790",
"identity": { "issuer": "https://callers.example.internal", "audience": "https://engine.example.internal", "keys": "/etc/engine/callers.jwks.json" },
"mcp": {
  "listen": "127.0.0.1:8792",
  "resource": "https://mcp.example.internal/mcp",
  "signer": {
    "url": "https://signer.example.internal:8443",
    "listen": "127.0.0.1:8791",
    "frontIdentity": {
      "token": { "kind": "metadata", "audience": "https://signer.example.internal/front" },
      "issuer": "https://issuer.example.internal",
      "subject": "front-unit-0001",
      "keys": "/etc/engine/front-issuer.jwks.json"
    }
  }
}
```

`mcp.signer` is an object with exactly the members `url`, `listen` and `frontIdentity`.

- **`url`** is read by the front. It is where the front sends `/acquire` and `/seal`.
  - The scheme is `https` or `http`.
  - The host is a DNS name of letters, digits, `-` and `.`, or an IP literal, with IPv6 in
    brackets.
  - A port from 1 to 65535 is optional.
  - There is nothing else: no path, user information, query or fragment.
  - It is written in one spelling: lower case, and no default port.
  - The host is never a loopback IP literal or `localhost`, and never the main `listen` address
    (the rules at load, below). A name is resolved when the front dials, and the front's dialer
    refuses a loopback address the name resolves to, and an address of the front's own host
    (section 3).

  The front sends to `url + "/acquire"` or `url + "/seal"` in place of `"http://" + listen`
  (`newMCPServer`).

  Decided by the maintainer: DNS names are allowed in `url`, under `https` or the acknowledgement
  (section 4), with the loopback rules of this section. Over `https`, the certificate binds the
  name. Over plain HTTP, a resolver the operator does not control could send both tokens
  elsewhere, and the acknowledgement already makes the network the operator's.
- **`listen`** is read by the signer. It is a second listener, for the front alone (section 2).
  - It is an IP address and a port, never a name.
  - A loopback address is held to `loopbackAddress`'s rule, and any other address to
    `otherHostsListen`'s (`go/serve_listen.go`).
  - Port 0 is refused, since the front must know the address.
  - A port equal to the main `listen`'s port is refused.
- **`frontIdentity`** splits between the two units. The front reads `token` (section 3). The signer
  reads `issuer`, `subject` and `keys` (section 2). Both read `token.audience`.

The rules at load all apply from version 57. Each refusal names the member and repeats no value.

- `mcp.signer` requires `identity`. The caller's token is what decides a call, and without an
  identity the signer admits every request (`authenticate`, `go/serve.go`: "With no identity
  configured every request is admitted"). This holds on both transports. A stdio front with
  `mcp.signer` forwards the token it was given at start (`ENGINE_TOKEN`), as today.
- A `url` whose host is a loopback IP literal or `localhost` is refused, naming
  `mcp.signer.url`. The relaxed start checks of section 5 are for a front in a unit of its own. A
  front that reaches the signer on its loopback shares the signer's network namespace, the case
  this record exists to end. It uses the configuration without `mcp.signer`, with today's checks.
- A `url` that names the main `listen` address is refused. Beside `mcp` the main `listen` is a
  loopback address (rule 5, below), so the loopback refusal already meets a literal one. This
  check is its own all the same, so that keeping the front off the main listener does not rest on
  rule 5 alone. The main listener ignores the front's header (section 2).
- `mcp.signer` beside `witness` is refused (section 8).
- `frontIdentity.token.audience` may not equal `identity.audience`, the witness's audience, or
  `mcp.resource`.
- ADR-0025 rule 5 stands unchanged: `mcp` beside a main `listen` that is not loopback is refused,
  with `mcp.signer` or without it.
  - The main listener stays the one that operators and workflows inside the signer's unit use.
  - The front no longer reaches the signer there.
  - A caller from outside the signer's unit reaches the signer only through the front.
- `acceptOtherHostsOverPlainHTTP` is read as section 4 says.

Without `mcp.signer` nothing changes. The front reaches `http://<listen>`, the signer binds one
listener, and none of the rules above is read.

### 2. The front's identity at the signer

**The header.** `Gateway-Front-Authorization: Bearer <token>`, sent once on every forward.

- The scheme is matched without regard to case, and the token is the compact JWS, as `bearerToken`
  (`go/identity.go`) reads `Authorization`.
- A header that is sent twice, is empty, names another scheme, or is over 8192 bytes
  (`maxTokenBytes`) counts as missing.
- From version 57, this name and `Gateway-Front-Configuration` (section 6) join
  `passthroughReserved` (`go/passthrough_header.go`). So no binding may pass a caller's value
  through under either name. This matters: `forward` sets passthrough headers after the front's own
  headers, so a passthrough header with the same name would replace the front's token.

**Where it is read.** Only on `mcp.signer.listen`. The main listener never reads it. A request
there that carries it is served as today, as its caller's request.

**The verifier.** `verifyTokenFor` (`go/identity.go`), the one function every caller token passes.
It runs against an `identityConfig` built from `frontIdentity`: its `issuer`, the key set from its
`keys` file, and `token.audience` as the audience. So:

- the token's header names no `crit`, and names a `kid` the key set holds and the `alg` that key is
  for;
- its signature verifies;
- `iss` is the issuer exactly, `aud` contains the audience, and `sub` is not empty;
- `exp` is present and not past, and `nbf`, where present, has been reached, each within
  `tokenLeeway` (30 s).

Then come three checks of the front token's own, since `verifyTokenFor` makes none of them:

- **`sub` is `frontIdentity.subject`, byte for byte.** The issuer may be a platform's, which issues
  tokens to every workload it runs. The subject is what names this front.
- **`aud` names the front's audience alone**, as a string or as an array of that one string. A
  token that also named the callers' audience would serve as both.
- **`iat` is present and bounds the token's life.** It is an integer, no later than now plus the
  leeway, and `exp − iat` is at most 3600 seconds. This bounds what a token taken from the network
  is worth, whatever lifetime the platform would grant.

Decided by the maintainer: the one-hour cap stays. It matches the hour for which ADR-0067's
adapters hold a fetched token (`identitytoken.MaxLifetime`). A platform whose tokens live longer
is refused, at the front's start (section 3).

**Key discovery.** Keys come from the `keys` file alone, and nothing is fetched.

- The file is a JSON Web Key Set, read by `parseKeySet`'s rules: RSA of at least 2048 bits, P-256
  or Ed25519, with a `kid` on each key.
- It is held at start by `holdKeyFile` (`go/identity_reread.go`): a regular file owned by root or
  by the signer's own user, and writable by its owner alone.
- It is re-read when it changes (section 6).
- The signer opens no connection on a request's path to learn a key, just as `loadIdentity` reads
  `identity.keys` today.
- Where the front's issuer is the callers', the file may be the same one `identity.keys` names.

Decided by the maintainer: the issuer's keys are a file in v0.47.0. A key set fetched off the
request path is its own later record, for both `identity` and `frontIdentity`.

**Clock skew.** `tokenLeeway`, 30 seconds, as for a caller's token.

**Replay.** There is no `jti` memory. The front presents one token on every forward for the
token's life (section 3), so a one-time check would refuse the front's own second call. A token
taken from the network can serve another party for the token's life: at most an hour plus twice
the leeway, 3660 seconds. A token is accepted from `iat` minus the leeway (the lifetime check
above) to `exp` plus the leeway (`verifyTokenFor`). Even then, it serves only beside a caller's
token that party also holds (section 9).

**The front's identity is never a caller.** At every endpoint that authenticates a caller, on
either listener, a verified caller token is refused `401` where:

- its audiences include the front's audience; or
- its issuer and subject are `frontIdentity.issuer` and `frontIdentity.subject`.

This is how a submission token is refused on every endpoint that is not the witness's
(`witnessSpec.refusesToken`, `go/witness_config.go`, #214). The reason: a front that is taken over
can ask the platform for a token of any audience under its own identity. Where the callers' issuer
is the platform's, that token could name the callers' audience. It would then be admitted under the
default caller entry, which reaches every source of no scope identifier (`reachOf`,
`go/caller_scopes.go`).

**The order of checks on `mcp.signer.listen`.**

1. **The listener's bounds**, applied on loopback too:
   - `ReadHeaderTimeout` 10 s and `ReadTimeout` 30 s (`listenerReadHeaderTimeout`,
     `listenerReadTimeout`);
   - `IdleTimeout` 60 s and 64 KiB of header (`offLoopbackIdleTimeout`, `offLoopbackMaxHeaderBytes`;
     `listenerServer`, `go/serve.go`).
2. **The start lease and the re-read's hold.** While the instance waits for the start lease, the
   waiting answer (`go/handover.go`, section 8), served with the bounds of step 1. Then the
   re-read's hold (`heldHandler`, `go/platform_reread.go`), as on the main listener (`handler`,
   `go/serve.go`).
3. **The front's token**, before the method, the path or any byte of the body is read. *Amended by
   PR C:* the check holds a slot of the listener's own pool, `frontListenerSlots` (64, the largest
   `mcp.concurrency`, `go/front_listener.go`), taken before it and given back after it. A full pool
   is answered `429` `limit_reached`, limit `gateway-in-flight`, and counted as unauthenticated.
   The pool is bounded with or without `limits`, and a flood of refused front tokens takes none of
   the main listener's slots of the gateway-wide cap. Sixty-four is enough for a front at its
   largest concurrency to have each of its calls checked at once; the check reads no body and
   calls nothing, so a slot is held for microseconds.
4. **The route.** `POST /acquire` and `POST /seal`, and nothing else. Every other method or path is
   `404` with one fixed sentence: `/act`, `/posture`, `/registry`, `/publickey` and the witness's
   routes among them.
5. **The cap, then the route as it is today.** The gateway-wide cap (`limitedHandler`,
   `go/limits_serve.go`) for every request that passed the front's token, built without the main
   listener's exemptions by path (`limitExempt`), since those routes are not served there. Then the
   caller's token (`authenticate`, `authenticateCall`, `401`), under the cap's slot as on the main
   listener (ADR-0057, decision 2), the one-scope charge, `Gateway-Session`'s form, the body, and
   the acquisition.

*Amended 2026-12-21, by ADR-0084 (decision 6), from engine version 65:* `GET /ready`, and `HEAD`,
is answered after step 1 and ahead of the rest, with no front token, no slot of the listener's
pool and no cap: the answer is the main listener's for the same state of the instance
(`readyHandler`, `go/serve.go`, applied by `frontHandler`, `go/front_listener.go`), and it reads no
body and names no session, scope, caller or key; the connection is then closed, as after a refused
front token, so that a party with no token holds no connection open there to the idle bound
(gateway #714). It is the one request answered before step 3,
and an instance that waits for the start lease answers it `not_serving`, as it answers every route. Every other request, any other
method of `/ready` and any other spelling of the path included, is held to steps 1 to 5 as above,
the front's token before the method or the path; the listener still serves `POST /acquire` and
`POST /seal` alone. Below version 65 the listener answers `/ready` as it answers any other path.

**The answer.** A refused front token is answered `401` with one fixed sentence. The sentence
names the header and repeats nothing of the token. The connection is closed after the answer. No
`WWW-Authenticate` is sent, since this is not a caller's challenge. Two codes say the cause without
a second sentence:

- `front_identity_missing`: the header is absent, sent twice, empty, of another scheme, or over the
  bound.
- `front_identity_refused`: the token does not verify, or fails one of the three checks above. The
  signer's stderr says which check failed. The answer never does.

The route's `404` carries the code `front_route_not_served`.

These refusals come before any caller and any scope, so:

- they are counted as unauthenticated (`noteUnauthenticated`, `go/limits_serve.go`);
- they are not journaled, since ADR-0059 journals only refusals charged to a scope;
- under ADR-0074, which adds the closed vocabulary of codes and the refusal line on stderr, the
  three codes join that vocabulary. The line covers them, with the signer's `role`, `route` the
  path asked, and no `source` or `scope`. The codes follow ADR-0074's spelling.

### 3. How the front obtains its token

`frontIdentity.token` has the shape `tokenStep.identityToken` has had since engine version 53
(ADR-0067; `parseIdentityToken`, `go/token_step.go`): an object of `kind` and `audience`, with the
audience in the same form (`^[A-Za-z0-9._~:/@-]{1,256}$`). The kind is the extension point. There
are two.

- **`"metadata"`** asks the platform's metadata server, at its fixed link-local address, for an
  identity token for the audience.
  - No member names an address. The address is built in, as it is for the adapters (ADR-0067) and
    for the key service's signer (`keyServiceMetadataBase`, `go/key_service_signer.go`).
  - The gateway module imports no other module's packages. So the front's fetch is the gateway
    module's own copy of the rules of `identitytoken.Fetch` (`adapters/internal/identitytoken`),
    run over `pinnedClient` (`go/key_service_signer.go`): the pinned IP literal alone, no proxy, no
    redirect, and a bounded header and answer.
  - The answer's `aud` must be the audience asked, as a string, and its `exp` must be more than 60
    seconds ahead.
- **`"file"`**, with a third member `path`, reads a token the platform writes into the front's unit
  and replaces before it expires. This kind names no platform at all.
  - The file holds one compact JWS of at most 8192 bytes, and a final newline is allowed.
  - The file is held to the trusted-file rule, as `readKeyFileHeld` holds a key file: a regular file
    owned by root or by the front's own user, writable by its owner alone, read through one
    descriptor and checked by `fstat`.
  - It is read again whenever the token held is within 60 seconds of its `exp`.

A third kind would be a later version's member, not a new string in the configuration.

**Holding and refreshing the token.**

- The front holds one token until 60 seconds before its `exp` (ADR-0067's `Margin`), and never for
  more than an hour.
- The token is obtained on demand, by the first forward that needs it, with one fetch at a time.
  Calls that need it meanwhile wait up to 5 seconds for that fetch.
- After a failed fetch, the front does not try again for 2 seconds, like the key service signer's
  latch (`keyServiceLatch`). So a platform that is down is not asked by every call.
- A `401` the signer answers with `front_identity_refused` drops the token held, so a later
  forward obtains another. (Amended for #708: the drop latches as a failed fetch does, so a
  forward within 2 seconds of it is answered `front_identity_unavailable` and asks for no token.
  A signer that refuses every token the source gives is then not met by a fetch on every call.)
- (Added for #708.) One fetch is bounded by 5 seconds whether its kind heeds the deadline or not.
  A read of the file kind that hangs is a failed fetch at that deadline: latched, and no longer
  in flight, so a fetch after the latch is made. What the hung read returns, if it ever does, is
  let go.

**At start.** The front obtains one token before it serves. It reads the token's claims without
verifying them, since it holds no key set for them. If `iss`, `aud` or `sub` is not the
configuration's, or `iat` is absent or more than an hour before `exp` (section 2), the front does
not start, and the refusal names the member, not the value. (Amended for #708: an `iat` more than
30 seconds ahead of the front's clock, the signer's own leeway, is refused too, at start and at
every fetch after it, as the signer refuses it.) So a source that issues longer-lived
tokens fails the start, not every call. A front that cannot obtain a token at start does not
start.

**When no token can be had.** The call is refused and nothing is forwarded. The caller gets this
tool error, and the seal tool is answered the same way:

```json
{"session": "...", "status": 503, "code": "front_identity_unavailable",
 "error": "the server could not obtain its own identity token; nothing was forwarded, so the call did not run"}
```

The front's stderr names the kind and the category of failure, in `transportErrorCategory`'s words.
It never names an address or a token. A forward without the header is never sent.

**The forward's client.** With `mcp.signer`, the front's client takes no proxy from its environment
(`Proxy: nil`), follows no redirect (`CheckRedirect`, as today), and bounds the answer's header.
Today's client is an `http.Client` with the default transport (`newMCPServer`, `go/mcp.go`), which
honours the proxy variables. That is harmless while the signer is at a loopback address, which the
standard library never proxies. Once the signer is elsewhere, it would send both tokens to a proxy.

**The forward's dialer.** A `url` names no loopback host (section 1), but a DNS name can resolve
to one. The front's dialer refuses to connect to a loopback address, whatever name it was resolved
from. It refuses in the same way an address that one of its own host's interfaces holds: a front
that shares the signer's network namespace could otherwise reach the signer by the unit's own
address, and pass as a unit of its own. The refusal comes at dial, before any byte is sent, so
nothing is forwarded. The caller gets a tool error saying that nothing was forwarded and the call did not run. Today's answer to a
forward that fails, "the engine's answer did not arrive; the call may have run" (`runCall`), would
be untrue here. The front's stderr names the category and never the address.

What the dial refusal does not hold apart (named for #708): it compares the addresses the url's
host resolves to with the addresses this host's interfaces hold, and nothing more. An address
that a port mapping or an address translation on the host or the network sends back to the
signer's unit is not one of them, so the dialer connects to it, and a front in the signer's
network namespace can reach the signer that way. Keeping the two units apart at that layer is
the operator's, by the network policy section 4 asks for.

Settled with the front's side, where the record named no code or status for it: the tool error
is the following, and `front_dial_refused` is added to ADR-0074's table beside
`front_identity_unavailable`.

```json
{"session": "...", "status": 503, "code": "front_dial_refused",
 "error": "the engine's address is one this server does not connect to; nothing was forwarded, so the call did not run"}
```

**What the front does with the signer's answer.** Today, any `401` on a call that relays no
delegated credential becomes the caller's transport challenge (`runCall`, `go/mcp.go`: `status ==
http.StatusUnauthorized && relay == nil`), so the client is told to authenticate again. A `401` that
carries `front_identity_missing` or `front_identity_refused` is not the caller's. The front answers
it as a tool error, with no transport challenge:

```json
{"session": "...", "status": 401, "code": "front_identity_refused",
 "error": "the engine refused this server's own identity; nothing ran, and the caller's token was not judged"}
```

`relayedCode` relays the three codes it relays today, and these two.

### 4. TLS and the acknowledgement

The gateway serves no TLS, and this record does not change that. Both tokens cross whatever lies
between the units. There are two deployments.

- **TLS between the units.** `url` is `https`.
  - The front verifies the certificate for the url's host against the system's roots. A private
    authority is added by the standard `SSL_CERT_FILE` or `SSL_CERT_DIR`, and no member names one.
  - A terminator in the signer's unit, a container that shares its network namespace, ends TLS and
    passes the request to `mcp.signer.listen` on a loopback address.
  - No plaintext crosses hosts, and nothing is acknowledged.
- **Plain HTTP between the units.** Either `url` is `http`, which names a host other than a
  loopback one (section 1), or `mcp.signer.listen` is not a loopback address. Both tokens then
  cross the network in the clear, and the configuration must say so with
  `acceptOtherHostsOverPlainHTTP: true`.
  - This is the acknowledgement ADR-0025 asks of a main `listen` off loopback.
  - It is now required where any one of three things crosses hosts in plaintext: the main
    `listen`, `mcp.signer.listen`, or an `http` `url` to another host.
  - It is refused, as today, where none of them does.

Decided by the maintainer: `acceptOtherHostsOverPlainHTTP` is widened, at 57 alone, and no member
of its own is added. It is one acknowledgement of one fact: tokens in the clear between hosts.
Below 57 it means what it means today, and is refused beside a loopback `listen`. From 57 it is
accepted there where the front's hop crosses hosts.

The rule is the same in both units, since both read the same file (section 5).

- The front's start line names the kind of hop, `https` or `plain HTTP, acknowledged`, and never
  the address.
- The signer's `/posture` gains a line, `front-reach`. Like `listener-reach`, it names no address.
  - `enforced` where `url` is `https` and `mcp.signer.listen` is a loopback address, that is, TLS
    to a terminator in the signer's unit.
  - `partial` wherever the front's hop is plain HTTP across hosts under the acknowledgement: `url`
    is `http`, or `mcp.signer.listen` is not a loopback address. A bearer token over plain HTTP
    can be read and replayed on the network, as `listenerReachLine` (`go/posture.go`) says of the
    main listener off loopback with callers authenticated.
  - Without `mcp.signer` no `front-reach` line is written. (Amended with the front's side: the
    record first said `not-applicable` there; the signer's side, as built, writes no line.)

**The operator's duty.** Under TLS and under plain HTTP alike, a network policy under which only
the front's unit reaches `mcp.signer.listen` (or its terminator). TLS keeps the tokens from being
read on the way, but a token a taken-over front carries off works from any host that reaches the
second listener (section 9). Then, either TLS between the units, or the acknowledgement together
with control of the network between them, so that nothing else reaches either unit's listener.

### 5. The configuration file in the front's unit

**The same file, byte for byte.** A file derived for the front was weighed and rejected. It would
need a second schema and its own refusals. It would also end the comparison of digests by which
the two units are seen to agree (section 6). Both units read every member, and each acts on its
own.

**What the front reads:**

- the file;
- the catalog's bindings, by the pins the file names (`resolveEngineConfig`, `loadBinding`);
- the served snapshots beside the file (`<config>.descriptors/`), held to the file's owner
  (`openServedDirectory`, `go/descriptor_start.go`);
- `identity.keys`, held as today (`mcpHoldKeyFile`);
- its token's source (section 3).

**What the front need not have:** the seed; the store or its storage file; the storage variable;
any platform's credentials files; the decision and approval records; `frontIdentity.keys`; the
sandbox and the runtime; and the platforms' users. Two of today's start checks assume otherwise.
Both change with `mcp.signer` alone. A `url` names no loopback host and the front's dialer reaches
no loopback address (sections 1 and 3), so a front that reaches the signer on its loopback runs
without `mcp.signer`, under today's checks.

- **`mcpReachCheck`** (`go/mcp_check.go`) requires the seed, the store or storage file, and each
  credentials file to answer `fs.ErrPermission`. It refuses any other answer, `ErrNotExist` among
  them ("not a denial; the deployment is not in place").
  - With `mcp.signer` it accepts a denial or an absence.
  - It still refuses a path the front can open, and any other error.
  - The storage variable must still be unset.
  - The user, group and capability checks stand, since the image's contract is the same in either
    unit.
- **`resolveEngineConfig`** (`go/engine.go`) looks up every platform's `user` and `grant.user` in
  the user database (`account`), and refuses the file where one is missing. Nothing in `gateway mcp`
  (`go/mcp*.go`) reads the uid or the home it learns. With `mcp.signer`, `gateway mcp` resolves them
  by a lookup that answers nothing and refuses nothing. Serve's lookups are unchanged.

`frontIdentity.keys` belongs to the signer, and the front never opens it. As today, a front that
cannot read the catalog, the snapshots or `identity.keys` does not start.

### 6. The re-read with two units

**Each unit re-reads its own copy.** It does so on SIGHUP or on the watcher's 5 seconds
(`rereadWatchInterval`, `go/platform_reread.go`; `newMCPReread`, `go/mcp_reread.go`). Each says the
digest in force on its stderr ("the configuration in force has SHA-256 …", ADR-0064 amendment J).

A change to `mcp.signer` is a change outside the platforms, so it is refused at a re-read
(`diffConfigurations`, `outsideDifference`) in both units. It takes a restart of both. (Amended
for #708: the change is named before the platforms are compared, adding or removing the member
among them, since with it added or removed the front looks up the platforms' users otherwise and
would say a platform's user changed. A re-read that would also repin a platform is therefore journaled as a refused platform re-read, not as a refused descriptor repin (#712).)

**The front's key file.** The signer's watcher already compares the digest of `identity.keys`
(`platformReread.watch`). It now compares the digest of `frontIdentity.keys` too, and re-reads it
under the same rule and hold as ADR-0064 D14's re-read of the identity key file.

- A re-read is an operator-journal entry of a new body, `front-keys-reread`, with the shape of
  `identity-keys-reread`: the key ids added and removed, and the file's digest. `gateway verify`
  and verify-ts read it.
- A key set that does not parse, or a file that fails the trusted-file rule, is refused. The key
  set in force is kept, and the refusal is journaled as `identity-keys-reread`'s is.
- Where `frontIdentity.keys` and `identity.keys` name one file, one change makes two entries, one
  of each body.
- As built (PR C): the front's key file is one change of its own, as the identity key file is. A
  re-read where it changed beside the configuration file, or beside a changed identity key file
  that is another file, is refused (`reasonOneChange`), journaled under the body of each file that
  changed, and nothing is swapped. (Amended for #708, to say what is built: where the two key
  files are two files and both changed, the refusal is one entry, not one per file, as any other
  refused re-read is: the caller identity's body with its file's digest where the configuration
  file changed beside them, and the front's body with its file's digest where it did not.)
- (Added for #708.) Where the two are one file and its caller identity entry is journaled but its
  front entry is not, the front's key set stays as it was, and the file is not taken as seen, so
  the watcher reads it once more, as a change of the front's file alone; a refusal then is journaled in the front's body and the file is taken as seen, as any front key re-read's. (Amended for #712: once more, not until swapped, so a refusal that repeats is journaled twice, not on every pass.) A front-keys-reread body gives its own two reasons for a file
  that does not load or fails the rule, and shares the others with `identity-keys-reread`
  (`go/front_keys_reread.go`).

**Drift is seen at the signer.** On each forward the front sends
`Gateway-Front-Configuration: sha256:<hex>`, the digest of its configuration in force. The signer
admits nothing on it, since a front that is taken over can send any value. It compares the digest
with its own, and reports the result in two places.

- Its stderr says each change of state: `front: configuration: same as in force`, or
  `front: configuration: differs from the one in force (sha256:<the front's>)`.
- Its `/posture` gains a line, `front-configuration`:
  - `enforced` where the last forward named the configuration in force;
  - `partial`, with the seconds it has differed, where it did not;
  - `not-applicable` before the first forward, or without `mcp.signer`.
  - Without `mcp.signer` no `front-configuration` line is written. (Amended with PR C, as for
    `front-reach` in section 4: the record first said `not-applicable` there; as built, `/posture`
    without `mcp.signer` is as before.) The line names no digest.

A value out of form is reported as such in both places, and the call is served as any other. The
header is compared after the front's token is admitted, so only the front's forwards move the
line (`go/front_drift.go`).

(Amended for #708.) The digest compared is that of the configuration file in force, as each unit
read it. After a signing-key rotation at the signer's re-read, where nothing else of the file
changed, it is the digest of the file read, not of the document the rotation builds from the one
in force, so the two units agree again once the front has the same file (the front takes a key
change at its restart, ADR-0050). `/posture`'s `configuration` line keeps the digest it named
before. Each change of the comparison's result writes one line, a traffic line of the
diagnostics stream, which is dropped past that stream's buffer and counted; only a front whose
token is admitted can move it.

**ADR-0073's window across units.** On one host the front and serve take a new file within one
watcher interval of each other. Across units the gap is the time between the file's two deliveries
plus each unit's interval, and the gateway does not bound it. What a caller sees depends on which
unit takes the file first.

- **The signer takes it first.** The front's calls name the snapshot the caller listed, which is
  now the earlier one. They are served under it for `descriptorOverlapSeconds` (default 300).
  After the overlap they are refused `descriptor-snapshot-not-served`. The front still has that
  snapshot in force, so it answers with its sentence for that case (`mcpSnapshotNotTaken`). The
  call can be sent again, and is refused each time until the front takes the file.
- **The front takes it first.** Its calls name a snapshot the signer does not serve yet. They are
  refused the same way until the signer takes the file.

Nothing runs under a snapshot the caller did not list, in either order. Today's sentence, "the
engine has not taken this configuration yet", is wrong in the first order. With `mcp.signer` it
becomes "the server and the engine have not both taken this configuration yet; send the call
again", which is true in both. Without `mcp.signer` it is unchanged.

**The operator's duty.** Deliver a changed file to the signer's unit first and the front's second,
within the overlap. The `front-configuration` line says when the two part, and for how long.

### 7. Several instances

**Chosen: the front answers the signer's coded refusals, as today, and routes nothing.** The front
reaches the signer through one `url`. Where that url is a router over several instances serving one
database (ADR-0035), a session's later call may reach an instance that does not hold it. The front
does not learn instances, keep a table of sessions, or retry elsewhere.

What the caller sees is today's result (`runCall`, `relayedCode`, `go/mcp.go`), with `isError:
true`. Nothing ran and nothing was minted.

```json
{"session": "<id>", "status": 409, "code": "session_held_elsewhere",
 "error": "session <id> is held by another gateway instance serving this database: ..."}
{"session": "<id>", "status": 400, "code": "session_left_open",
 "error": "session <id> was left open by another process: ..."}
```

`Gateway-Instance` is not relayed. The front reads no answer header (`forward`), and behind one url
it could not reach the instance named anyway.

The caller recovers by starting a new session in one of two ways:

- a new `io.judgment-pack/session` name in the call's `_meta`; or
- a new transport session, whose receipt session is new (`newSession`).

A transport session that names no session in `_meta` keeps one receipt session for its life.
Behind a router that spreads requests, it meets the `409` again. Three deployments avoid this:

- a session for each call, named in `_meta`;
- a `url` that names one instance;
- one front paired with each instance, its `url` naming that instance, with the router in front of
  the fronts keeping each client on one front (below).

Routing (option a) would need the front to:

- learn each answer's `Gateway-Instance` (ADR-0066, decision 2);
- map each instance to an address it can reach, which one url does not give;
- hold session-to-instance state for each transport session and each `_meta` name.

That state is the session state ADR-0073 declined, and #694 asks what happens when a holding
instance is gone. Routing is out of scope here.

**Front replicas.** The front's transport sessions live in its memory (`mcpServer.sessions`), and a
replica holds only its own.

- A request that names an `Mcp-Session-Id` another replica issued is answered `404` "no such
  session" (`serveMCP`, `go/mcp_http.go`). An MCP client starts a new session on that answer.
- So transport-session state cannot be spread over replicas. Either the router in front of the
  fronts keeps each client on one replica by `Mcp-Session-Id`, or clients re-initialize.
- Each replica's bounds (`mcp.sessions`, `mcp.concurrency`, `mcp.callsPerMinute`) are its own, so
  n replicas admit n times each bound.
- The signer's own limits (ADR-0057) hold across all replicas, since every replica's forward passes
  `limitedHandler`.

### 8. What else rests on the loopback rule

- **The witness.** ADR-0025 keeps a witness's signer on loopback, behind a front that passes only
  its submission, its two reads and `/publickey` (`engineListen`). A second listener would be a
  second way into that signer. So `mcp.signer` beside `witness` is refused, and a witness signer's
  MCP front stays on its host, as today.
- **`/posture`, `/registry`, `/publickey` and `/act`.** These are served on the main listener
  alone. `mcp.signer.listen` answers them `404` after the front's token check (section 2).
- **The stdio transport with no identity.** Today, without an identity, the front forwards no
  token and the signer admits every call (`authenticate`). With `mcp.signer`, `identity` is
  required on either transport.
- **`mcp.listen`.** It stays held to a loopback address at every version (`parseMCPConfig`, by
  `loopbackAddress`). In the front's unit, a terminator serves the clients and passes requests to
  it. Unchanged.
- **The limits the front enforces and the signer does not.** These are the call rate, the
  concurrency, the sessions, the idle time, the fixed scope identifier (`mcp.scope`,
  `forwardScope`), `mcp.origins`, and the listing a call is held to (ADR-0073 §6).
  - They hold for every caller outside the signer's unit, since the listener for the front admits
    the front alone and the main listener stays on loopback.
  - A process inside the signer's unit can still reach the main listener and get past them, as
    today.
- **A delegated call's proof.** `/acquire` accepts a proof whose `htu` is `mcp.publicURL` or the
  request's own URL (`go/delegation_credential.go`: `"http://"+r.Host+r.URL.Path`). A standard
  client makes the proof for `mcp.publicURL`, which does not change. On `mcp.signer.listen`, the
  request's own URL is the url's host. Unchanged. What that Host-based comparison admits on the
  second listener is not analysed here (*What is not established*).
- **The readiness line and the start lease.** The start binds `mcp.signer.listen` where it binds
  the main listener (`serveOn`), and names it on its readiness line. While an instance waits for
  the start lease, both listeners give the waiting answer (`go/handover.go`); the second gives it
  with its own bounds of section 2, step 1 (#708). Where either bind fails, the other listener is
  closed before the start ends.
- **The `listener-reach` line** judges the main listener alone, as today. `front-reach` judges the
  second listener (section 4).

### 8a. The delegated proof's htu on the second listener

Settled by PR A. `/acquire` accepts a proof whose `htu` is the request's own URL, built from its
`Host` (`"http://"+r.Host+r.URL.Path`, or `https://`). On the main listener, on loopback, that
names an address on the signer's host. On `mcp.signer.listen` the `Host` is whatever the front or
a terminator sends, so the comparison would hold the proof to its path alone: a proof made for any
host, the request's own `Host` set to match, would pass, and the URL binding a DPoP proof gives
(RFC 9449 §4.3) would be lost on the listener that faces another unit.

The decision: on the second listener the request's own URL is `mcp.signer.url` followed by the
path, the URL the front reaches the signer at, fixed by the operator, never read from the request.
`mcp.publicURL` stays accepted for `/acquire` as ADR-0069 says, and a client of a front without
`mcp.publicURL` makes its proof for the URL the front reaches, as ADR-0069 already says, which is
now `mcp.signer.url`. The `jti` memory, `htm`, `iat`, `ath`, the thumbprint and the signature are
unchanged.

On the main listener, a proof whose `htu` is `mcp.signer.url` followed by the path is refused
(#708, PR C): that URL names the second listener, and the main listener's own URL is built from a
`Host` its sender may set to the signer url's host. The main listener is otherwise unchanged.

Why not refuse the request's own URL there outright: a client of a front without `mcp.publicURL`
has no other URL to name. Why not the `Host`-based form: it binds nothing on a listener whose
`Host` the sender chooses.

### 9. Threat notes

**A front that is taken over** runs as `engine-mcp` in its own unit, under its own platform
identity. It can:

- read every caller's bearer, delegated credential, proof and passthrough value that passes it, and
  replay each to the signer within its validity (a DPoP proof only once, by `/acquire`'s `jti`
  memory);
- send any call a caller's token reaches: another source, another scope identifier the token is
  granted, other arguments, or another session name;
- get past its own bounds;
- drop or alter answers on their way back, though not a receipt's signature;
- deny service;
- carry off its own front token and every caller token that passed through it. Each works from any
  host that reaches `mcp.signer.listen`, without the front's bounds, until it expires: the front
  token up to an hour plus twice the leeway, a caller token up to its `exp` plus the leeway. That
  holds even after the front is recovered. A network policy that admits only the front's unit to
  the second listener (section 4), under TLS as under plain HTTP, is what keeps them from use
  elsewhere;
- read the configuration and the snapshots: paths, names, issuers and audiences, but no secret;
- ask the platform for tokens of any audience under its own identity. This is why the front's
  identity is never a caller (section 2), and why the operator grants that identity nothing else.

It cannot:

- sign, or read the seed, the key, the store or any credential;
- reach the main listener;
- call `/act`, `/posture` or `/registry`;
- widen any caller's reach past that caller's token;
- be taken for a caller.

Before this record, with the front in the signer's unit on such a platform, it could do all of
these through the unit's identity.

**A front token taken from the network** (over plain HTTP, or from a terminator that logs it)
admits its holder to `mcp.signer.listen` for at most an hour plus twice the leeway.

- Alone, it runs nothing: every route still requires a caller's token.
- With a caller's token taken the same way, its holder acts as that caller does through the front,
  but without the front's bounds.
- This is the exposure ADR-0025 accepts for a main listener off loopback under the same
  acknowledgement. TLS, or the network policy the acknowledgement makes the operator's, is what
  bounds it.

**A party that reaches `mcp.signer.listen` without a front token** learns that the listener
exists, gets a `401`, and sees its two codes. It holds a slot of the listener's own pool (section
2, step 3) for the token check alone, taken after the request's headers are read, so the header
timeout is no part of how long it is held. It never holds a slot of the gateway-wide cap, which the
main listener's callers keep; at most it fills the second listener's pool, refusing the front's
forwards `429` while the flood lasts.

**One listener or two.** One listener with the front's check would refuse the operators and
workflows inside the signer's unit. One listener without it would let every caller get past the
front. Two listeners keep both properties, at the price of a second address to configure and watch.

**The operator's duties**, in one place:

- a network policy under which only the front's unit reaches the second listener, under TLS and
  under plain HTTP;
- TLS, or the acknowledgement and control of the network between the units;
- the front's identity granted nothing else, and listed as no caller;
- a front audience used for nothing else;
- the issuer's key file kept current;
- a changed file delivered to the signer first and the front second, within the overlap;
- for replicas, affinity by `Mcp-Session-Id`.

### 10. Build plan

Three pull requests, in order. Each is a security boundary change, with an Opus build and review.
Each carries its docs:

- SECURITY.md's statements about loopback;
- `docs/design/mcp-server.md`'s "Where it lives" and Identity;
- `docs/design/engine-config.md`'s "Listening off loopback", and a new section for `mcp.signer`;
- `docs/design/engine-image.md`, where the user's contract is stated.

The last pull request adds a deployment note for two units.

**PR A, the signer side** (about 700 lines with tests). It adds:

- version 57;
- `mcp.signer`, parsed with every load rule of section 1 and the acknowledgement of section 4;
- `frontIdentity.keys`, held and loaded;
- the second listener, with its bounds, its order of checks and its allowlist of routes;
- the front-token check, with its three checks of its own;
- the refusal of the front's identity as a caller, on both listeners;
- the reserved header names;
- `front-reach` and the readiness line;
- the three codes, added to ADR-0074's vocabulary.

Until PR B lands, `gateway mcp` refuses a configuration with `mcp.signer` ("this gateway mcp does
not yet reach a signer in another unit"), so the member is never read by one side alone.

Its tests:

- each load refusal, among them:
  - a `url` whose host is `127.0.0.1`, `[::1]` or `localhost`, refused naming `mcp.signer.url`;
  - the check that `url` does not name the main `listen`, tested on its own, since the loopback
    refusal would otherwise meet the same file first;
  - `mcp.signer` without `identity`, refused, since with no identity every request is admitted
    (`authenticate`, `go/serve.go`);
  - the acknowledgement: refused without it where `url` is `http` and where `mcp.signer.listen` is
    not a loopback address, accepted with it in each case, and refused where nothing crosses hosts;
- a front token with no header, two headers, another scheme, or too long;
- a front token with the wrong issuer, audience, subject, `kid`, `alg` or signature;
- a front token that is expired, not yet valid, has no `iat`, has an `iat` in the future, or has a
  lifetime over an hour;
- an audience array that also names another audience;
- each of the above answered `401` with its code, and nothing of the body read;
- a valid front token with no caller token, and with a caller token that does not verify, each
  answered `401` as the caller's;
- every route but the two answered `404`;
- the front's token sent in `Authorization`, and a caller token with the front's issuer and
  subject, each refused on both listeners;
- a caller token whose audiences are both the callers' and the front's, refused on both listeners.
  This is the test of the audience branch. A front token in `Authorization` already fails the
  caller audience check in `verifyTokenFor`, so it alone does not kill that branch's mutant;
- the main listener unaffected by the header: a request there with a valid front token and no
  caller token answered `401` as the caller's;
- `/publickey`, the key history and an admission path on the second listener, each answered `401`
  with no front token, under the cap;
- `front-reach` `partial` where `url` is `http` and where `mcp.signer.listen` is not a loopback
  address, and `enforced` only with `https` to a loopback listener;
- the listener's bounds applied on loopback.

**PR B, the front side** (about 600 lines). It adds:

- the forward to `url`, the client with no proxy, and the dialer's refusal of a loopback address;
- both token kinds: the copy of the metadata fetch over `pinnedClient`, tested against a stand-in,
  and the file kind, with the trusted-file rule;
- the held token, the single fetch and the latch;
- the start's check of the token's claims;
- the header on every forward;
- the coded `401` answered as section 3 says, and `front_identity_unavailable`;
- `mcpReachCheck` accepting an absence with `mcp.signer`, and the account lookups;
- the removal of PR A's refusal.

Its tests:

- an end-to-end pair over two listeners: a call, a seal, and a delegated call;
- no token to be had: nothing forwarded, the tool error given, the seal tool answered the same way;
- a refused front token drops the held token;
- a proxy variable set and not used for the signer's hop;
- a `url` name that resolves to a loopback address, and one that resolves to an address of the
  front's own host: the dial refused, nothing forwarded, and the tool error given;
- a redirect not followed;
- the reach check with an absent seed, accepted with `mcp.signer` and refused without it, and with
  a readable seed, refused;
- the start refused on a mismatched `iss`, `aud` or `sub`, on no `iat`, and on a lifetime over an
  hour;
- a passthrough header named after either reserved name, refused at load.

**PR C, re-read and drift** (about 400 lines). It adds, with #708's carried items (the waiting
answer's bounds, the main listener's `htu` refusal, the bind tests, the listener's own pool, and
a token's `kid` and `alg` kept off the refusal line):

- `front-keys-reread`: the watcher, the body, `gateway verify`, verify-ts and a corpus vector;
- `Gateway-Front-Configuration`, its stderr lines, and the `front-configuration` posture line;
- the neutral `mcpSnapshotNotTaken` sentence with `mcp.signer`;
- a re-read that changes `mcp.signer`, refused in both units.

Its tests add a refused `front-keys` re-read, by a key set that does not parse and by a file that
fails the trusted-file rule: the key set in force is kept, so a token under an old key is still
admitted and one under the refused set's new key is not.

**Mutation checks**, one mutant each, in a scratch copy. There are twenty-one, over the three PRs:

1. the front-token check removed;
2. the subject check removed;
3. the single-audience check removed;
4. the lifetime check removed;
5. the front-token check moved after the body is read;
6. the allowlist of routes removed;
7. the caller-token check skipped on the front's listener;
8. the refusal of the front's identity as a caller removed;
9. the reach check's acceptance of an absence applied without `mcp.signer`;
10. the reserved names removed;
11. a forward sent without the header when no token can be had;
12. the re-read's refusal of a change to `mcp.signer` removed;
13. the refusal of a loopback `url` at load removed;
14. the dialer's refusal of a loopback address removed, and, apart from it, its refusal of an
    address of the front's own host;
15. the check that `url` does not name the main `listen` removed;
16. the front-token check applied on the main listener as well;
17. `mcp.signer`'s requirement of `identity` removed;
18. the acknowledgement no longer required where the front's hop crosses hosts in plaintext;
19. the front's client given the environment's proxy;
20. the audience branch of the refusal of the front's identity as a caller removed;
21. a refused `front-keys` re-read installing the refused key set.

**Out of scope:**

- TLS served by the gateway;
- fetching the issuer's key set, its own later record (section 2);
- routing to instances, and any session state shared between front replicas;
- a front token bound to a key (mTLS or DPoP);
- a witness beside the second listener;
- `mcp.listen` off loopback;
- a third token kind.

## Consequences

- Good, because a front that is taken over in its own unit reaches no key, seed, store or
  credential. The isolation ADR-0003 claims holds on a platform of shared units, by the deployment
  the configuration names.
- Good, because the signer's listener for the front serves one identity and two routes, so every
  caller from outside the signer's unit passes the front's bounds.
- Good, because the caller's token still decides every call, and the front's identity can never be
  a caller.
- Good, because without `mcp.signer` nothing changes, in either process.
- Bad, because the operator owns more: TLS or a network policy, an issuer key file, a second
  address, the order in which a changed file reaches the two units, and affinity in front of front
  replicas.
- Bad, because a taken-over front still holds every caller token that passes it, for that token's
  life, as today. With its own front token, those work from any host that reaches the second
  listener until they expire, even after the front is recovered, unless a network policy admits
  only the front's unit there.
- Bad, because a front token taken from a plaintext network is good for up to an hour plus twice
  the leeway, beside a caller token taken the same way.
- Bad, because with several instances behind one url, a transport session's later call is refused
  where it lands elsewhere. The caller recovers by a new session, not transparently.

## What is not established

- The front's token is a bearer token: nothing binds it to the connection or to a key. mTLS, or a
  DPoP-bound token, is a later record.
- The gateway does not bound the gap between the two units' copies. The `front-configuration` line
  shows the gap but does not close it.
- The key set is a file. If an issuer rotates its keys faster than the operator delivers the file,
  the front is refused until the file is delivered. A fetched key set is its own later record.
- A delegated call's proof may name the request's own URL, which `/acquire` builds from the
  request's `Host` (`go/delegation_credential.go`: `"http://"+r.Host+r.URL.Path`). What that
  admits on the second listener, where the `Host` is whatever the front or a terminator sends, is
  not analysed here. The first build pull request (PR A) settles it: section 8a.
- Several instances get no routing, and front replicas share no state. (#694 asks what a session
  becomes when its instance is gone.)
- A process inside the signer's unit can still reach the main listener and get past the front's
  bounds, as today. This record moves the front out of that unit, not the operator's tools.

## More information

- Issue: #700.
- Related records:
  - ADR-0003, the fifth process;
  - ADR-0025, listening off loopback;
  - ADR-0035, several instances;
  - ADR-0057, limits;
  - ADR-0059, the refusal journal;
  - ADR-0064 and its amendments: the re-read, and D14, the key file;
  - ADR-0066, session and instance headers;
  - ADR-0067, identity tokens;
  - ADR-0069, a delegated call's relay;
  - ADR-0070, passthrough headers;
  - ADR-0073, the repin and its overlap;
  - ADR-0074, codes and the refusal line.
- This record amends ADR-0003 (where the fifth process may run) and ADR-0025 (what the
  acknowledgement covers). It supersedes nothing.
- Engine version `57` is this record's. ADR-0074 holds `56`.
