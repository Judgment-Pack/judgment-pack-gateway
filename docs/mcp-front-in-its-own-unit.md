# The MCP front in a unit of its own

From engine version 57, `gateway mcp` (the MCP front) may run in a deployment unit apart from the
signer's (`gateway serve`), under its own platform identity, so that a front that is taken over
reaches no seed, key, store or credential
([ADR-0075](adr/0075-the-mcp-front-in-its-own-unit-reaches-the-signer-by-an-identity-token.md)).
The configuration member is `mcp.signer`
([engine-config.md](design/engine-config.md), "The MCP front in a unit of its own"). This note is
the operator's side: what each unit holds, what the network must allow, and how a change reaches
both units.

Every name, address and path below is an example.

## The two units

| | The signer's unit | The front's unit |
|---|---|---|
| Runs | `gateway serve --config /etc/engine/engine.json` | `gateway mcp --config /etc/engine/engine.json` |
| The configuration file | the file, byte for byte | the same file, byte for byte |
| The catalog's bindings and the served snapshots beside the file | yes | yes |
| The seed, the store, the storage variable | yes | no (the storage variable unset) |
| The platforms' credentials files and users | yes | no |
| `identity.keys` (the callers' issuer keys) | yes | yes |
| `mcp.signer.frontIdentity.keys` (the front's issuer keys) | yes | not read |
| Its own platform identity | the signer's | the front's, granted nothing else |
| Listens on | `listen` (loopback) and `mcp.signer.listen` | `mcp.listen` (loopback), behind a terminator |

The front's identity is never a caller: list it nowhere in `identity`'s callers, and give its
audience (`mcp.signer.frontIdentity.token.audience`) to nothing else.

## The network

- Only the front's unit reaches `mcp.signer.listen`, whether the hop is TLS or plain HTTP. A
  network policy is the operator's; the gateway checks the front's token on every request, but a
  token taken from the front is good from any host until it expires.
- `mcp.signer.url` is the address the front dials. It names no loopback host, and the front
  connects to no loopback address and no address of its own host, whatever the name resolves to.
  It does not see an address that a port mapping or an address translation sends back to the
  signer's unit, so a front in the signer's network namespace can still reach it that way: the
  network policy above is what keeps the two apart.
- With `https` in `url` and a loopback `mcp.signer.listen`, a terminator in the signer's unit ends
  TLS. Otherwise both tokens cross the network in the clear, and the file says so with
  `acceptOtherHostsOverPlainHTTP: true`.
- The main `listen` stays on loopback in the signer's unit, for the operator's tools and the
  workflows that run there.

## Starting

Start the signer first. Its readiness line names both listeners:
`gateway on http://127.0.0.1:8790 (authority …, key …), and for the MCP front on http://127.0.0.1:8791`.
Where either listener cannot be bound, neither is left open and the start ends 1. While an
instance waits for the start lease (the PostgreSQL kind), both listeners give the waiting answer.

Then start the front. It obtains its own token before it serves and does not start where the
token's `iss`, `aud`, `sub` or lifetime is not what the file says.

## A changed configuration file

Each unit re-reads its own copy, on `SIGHUP` or within the watcher's 5 seconds, and each says the
digest it has in force on its stderr.

1. Deliver the changed file to the signer's unit, and wait for its `reread: applied` line.
2. Deliver it to the front's unit, within `descriptorOverlapSeconds` (300 by default).

Until both have taken it, a call may be refused with `the server and the engine have not both
taken this configuration yet; send the call again`; nothing runs under a descriptor snapshot the
caller did not list. A change to `mcp.signer` itself is refused at a re-read in both units and
takes a restart of both. A changed signing key is the signer's alone, and the front keeps the key
members it started with until it restarts.

**Seeing the gap.** Every forward names the front's configuration digest in
`Gateway-Front-Configuration`, which the signer compares with its own and admits nothing on. The
signer's stderr says each change (`front: configuration: same as in force`, or `front:
configuration: differs from the one in force (sha256:…)`), and its `/posture` has the line
`front-configuration`: `enforced` while the front's last forward named the configuration in force
there, `partial` with the seconds since they parted, where it did not. Alert on `partial` that
lasts past the overlap.

## The front's issuer keys

The signer reads `mcp.signer.frontIdentity.keys` again at each re-read, as it reads
`identity.keys`, under the same trusted-file rule: a regular file, owned by root or the signer's
user, writable by its owner alone, on a path no other user can change.

- A changed key file, delivered alone, replaces the front's key set in one step, after the
  operator journal holds its `front-keys-reread` entry. Stderr says `reread: applied: the MCP
  front's identity keys: <n> added, <m> removed; …`.
- Add the issuer's new key before the issuer signs with it, and remove the old key once every
  front token under it has expired (an hour and a minute at most).
- A file that does not load, or fails the trusted-file rule, is refused: the key set in force
  stays, and the refusal is journaled.
- Deliver the key file and the configuration file as two changes, each re-read before the next. A
  re-read that sees both changed, or both key files changed where they are two files, is refused.

## Replicas

Several front replicas each hold their own transport sessions: route a session's requests to one
replica by `Mcp-Session-Id`. Several signer instances behind one `url` are answered as ADR-0075
section 7 says; the front routes nothing.
