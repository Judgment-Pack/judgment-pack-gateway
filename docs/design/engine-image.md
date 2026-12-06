# Design note: the engine image

**Status: design note, not normative.** How the release described in
[ADR-0001](../adr/0001-one-engine-four-processes.md) is assembled and what runs inside it.

## What the image contains

The `Dockerfile` at the repository root builds it: both modules with CGO disabled, so the
binaries are static, on a base that carries no shell and no libc (distroless static), every
base pinned by the digest of its manifest index as the catalog pins what it names. The three
capabilities the signer needs to switch each adapter to its platform's user and stop it
afterwards — `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL` ([engine-config.md](engine-config.md)) — are
file capabilities on the gateway binary, written in the builder stage by `build/setcap.go` as
the kernel's own attribute, and nothing more: none that reads past permissions, none ambient or
inheritable. Build with BuildKit, Docker's builder since 23.0: the legacy builder copies the
binary between stages without that attribute, and the image it makes cannot switch a user,
which is what CI's capability check exists to catch.

| Path | What | Pinned how |
|---|---|---|
| `/usr/local/bin/gateway` | the core binary from `go/`: `serve`, `verify`, `canon`, `conform`, `keygen`, the engine's `connect`, and `mcp`; owned by `engine`, mode 0700, since it carries file capabilities | built from this repository at the tagged commit |
| `/usr/local/bin/engine-mcp` | the same executable, copied before the capabilities were written: root's, mode 0755, no capability; what the MCP server ([mcp-server.md](mcp-server.md)) runs as `engine-mcp` | the same build |
| `/usr/local/bin/adapter-airbyte` | runs a connector image and reads its record stream | built from `adapters/` at the same commit |
| `/usr/local/bin/adapter-mcp` | an MCP client: live reads and tool calls | same |
| `/usr/local/bin/adapter-http` | one request over TLS to a fixed endpoint: a provider's JSON API, a reader service, a resource a URL names | same |
| `/usr/local/bin/jpack` | the runtime ([judgment-pack-runtime](https://github.com/Judgment-Pack/judgment-pack-runtime)): validates packs, evaluates them, writes the decision record that cites receipts; root's, executable by everyone, holds no seed and no credential | the released binary, taken from the runtime's own distribution image at the digest the `Dockerfile` names (`FROM ghcr.io/judgment-pack/judgment-pack:<version>@sha256:… AS runtime`), never rebuilt here |
| `/usr/share/engine/runtime/` | the runtime's `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES`, and its `CONFORMANCE.md` — the conformance statement every evaluation payload points the reader at, stated in full and only there | from the same image |
| `/usr/share/engine/catalog/` | the binding files ([catalog/](../../catalog/README.md)) | by content; each is referenced by digest from the configuration |
| `/usr/share/engine/corpus/` | the frozen corpus, so `gateway conform` runs inside the image | by content |
| `/usr/bin/bwrap` | bubblewrap 0.13.1, the source sandbox's launcher: one static executable linked with musl and libcap, no program interpreter; root's, mode 0755, no set-user-id bit, no capability | built in the `Dockerfile` from the release tarball, fetched by its SHA-256, on the pinned Alpine base; the compiler and the two libraries come from that Alpine release's signed repository at build time, not pinned by content, and the build refuses library versions other than the ones its notices name ([ADR-0030](../adr/0030-the-engine-image-carries-the-sandbox-launcher.md)) |
| `/bin/true` | a static one-line program, which bubblewrap's start check runs | the same stage |
| `/usr/share/engine/bubblewrap/` | bubblewrap's `COPYING` and the exact source tarball it was built from, musl's `COPYRIGHT`, libcap's `License`, and a README naming what is linked | the tarball by content; the two library texts from `build/notices/` |
| `/usr/share/engine/LICENSE`, `/usr/share/engine/THIRD_PARTY_NOTICES` | the gateway's licence and the notices of the modules its programs link | the checkout's, byte for byte |
| `/etc/passwd` | the signer's user `engine` (uid 65532), the MCP server's user `engine-mcp` (uid 65533) and the platform users `engine-1` … `engine-N` (uids 65601 … 65600+N), eight unless the build argument `PLATFORM_USERS` says otherwise ("Platform users" below), each with a home of its own alone | written at build |

Not yet in the image, and said so here rather than promised: a container runtime
for the Airbyte connectors and MCP server images (the section below). `adapter-http`, the
generic shape the envelope contract names, is in the image and is wired as a `--source`
with `--source-shape NAME=http` ([adapters/README.md](../../adapters/README.md)); a
catalog binding naming the `http` shape is still refused, since a binding's operations
are history, live and write and none of them is an HTTP endpoint yet. The executor is
`adapter-mcp` on a platform's `write` binding ([executor.md](executor.md)), already there; the adapters find `docker` or `podman` on the engine's `PATH` or at
the path the configuration names, which in this image means a runtime the deployment provides
beside it.

**The runtime pin.** The `Dockerfile` names the runtime release once — its tag for the reader
and the digest of its image index for the builder — and takes `/jpack` and the notices from
that image, so the binary in the engine image is byte for byte the one the runtime's release
attests, on every architecture that index carries. CI takes the same binary from the same
digest and holds the image's to it. Moving the pin is one line and a deliberate change: the
runtime's own changelog says what a release adds, and the engine's says which release it
carries.

The image carries **no seed, no store, no registry, and no configuration**. All four live on a
volume the operator mounts; the image's command is `serve --config /etc/engine/engine.json`,
and it refuses to start until that file is there. A first run with no seed at the configured
path is the operator's `keygen`, so pinning out of band stays the operator's explicit act. The
platform users are a convention of the image: a configuration names one per platform, and an
operator who needs more derives an image with more; the engine refuses a platform whose user is
root, the signer's, or another platform's, whatever the image carries.

CI builds the image from every commit and pushes it nowhere public: it builds both
architectures with the release's own script and pushes them to a registry on the runner's
loopback (`scripts/checks/image-platforms.sh`), and a release pushes the image past its gate
(Provenance, below). What CI checks is that it builds
from the pinned bases, that the core inside it agrees with the corpus it carries, and that the
filesystem a container created from the image unpacks to — `docker export`, the runtime's own
unpacking, not a model of the layers, so that what is judged is what runs and a bypass would have
to be the unpacker's own — is what this note states: the gateway binary with exactly its three capabilities (read from the v2
or the v3 attribute, not compared as bytes), mode 0700 and the signer's, reached through
directories that are root's and that nobody else may write, with no link on the way; nothing
else carrying a capability or a set-user-id or set-group-id bit, hard links included; every
home its user's alone at 0700; the adapters, the catalog and the corpus root's, unwritable by
others, reached the same way, the last two byte for byte the checkout's, and the runtime byte for
byte the pinned release's; every home under a root-owned
`/home` that nobody else may write, so no home can be renamed away; every such path passable and
readable by everyone, since the signer and the platform users are not root; the catalog and the
corpus trees exactly the checkout's, nothing more; the users and groups as the engine reads them
— by the first line naming them, a name or an id twice refused, each user's own group primary
and its home under `/home`; the helper that made the homes gone; and the entrypoint and command
from the image's configuration. Two things an export cannot show are held otherwise: the root
directory, which the exporter omits, by the act — neither a platform user nor the signer may
create a top-level path — and the capability attribute's revision and root id, which the exporter
normalises to revision 2, by a scan of the saved image's layer headers for that one attribute:
every entry carrying it, in any layer, must be the gateway with exactly the stated capabilities,
which needs no model of how layers combine, since a later layer cannot make an earlier attribute
more than it was. The
check's own tests hold each invariant with a negative case of its own, one thing wrong per case,
so that no other refusal can mask the one under test. The image is unpacked and run on a
case-sensitive filesystem: a case-folding one, under which two spellings name one directory, is
not supported, and the check does not model it. It then starts the image as built, with no
override, and holds the two launch overrides below to what is stated here. That run is of the
image CI builds for its own host. The image the release script builds for both architectures is
held by the same check, each architecture's filesystem apart (`build/engine-image.sh check`, run
by CI and by the release before its push): each platform's image is pulled from the loopback
registry by its manifest's digest and created as a container, which unpacks it and runs nothing,
and its export, its saved layers and the pinned runtime for that platform are judged as above.
No `arm64` code is executed; the write probes and the start are of the host's image alone.

**Launch overrides.** With every capability dropped (`--cap-drop ALL`) the kernel refuses to
execute the gateway at all — the binary's attribute has the effective bit set, which demands its
permitted set in full, and the bounding set no longer allows it — so the engine never starts and
no refusal of its own is reached; the supported minimum is `--cap-drop ALL --cap-add SETUID
--cap-add SETGID --cap-add KILL`, under which it starts as it does by default. Run as root
(`--user 0`) the engine refuses to start unless the configuration sets `rootSigner: "accepted"`
([engine-config.md](engine-config.md)), and an accepted root signer is not confined to the three
capabilities: it holds whatever the container runtime gives root, which is a deployment outside
this note's claim.

**A platform that strips file capabilities.** There the image as built cannot start: `engine`
holds none of the three. Run it as uid 0 with `"engineUser": "engine"` in the configuration
(engine version 53, [ADR-0065](../adr/0065-a-signer-started-as-root-drops-to-the-engine-user-on-every-thread.md)).
Before anything but the configuration is read, the signer drops to `engine` (uid 65532, group
65532 alone) on every thread, keeping `CAP_SETUID`, `CAP_SETGID` and `CAP_KILL` alone in its
effective, permitted and bounding sets, nothing inheritable or ambient, with its securebits locked.
It reads every thread's status back before it goes on, and the start says so in one line. The files
the operator mounts are owned as for the default layout, the state directory `engine`'s. The
configuration is read again after the drop, so it must be readable by `engine`. Root
needs `CAP_SETPCAP` besides the three for the drop, which Docker's default set gives. The default
image does not change. `image-root-drop` runs this layout in CI and reads the kernel's status of
the process and each thread from the host. What it restores is the start-time claim of the
non-root layout, no more: a signer holding `CAP_SETUID` can still switch to any user.

**The source sandbox.** The image carries `adapter-sandbox`, through which an engine
configuration of version 13 or later launches every source, bubblewrap at `/usr/bin/bwrap`, the
first of the fixed locations the helper looks in, and `/bin/true` for bubblewrap's start check.
bubblewrap carries no set-user-id bit: it makes a user namespace as the source's user, which the
container's runtime gives or refuses. Docker's default seccomp profile refuses it to a container
without `CAP_SYS_ADMIN`, and on some Docker versions refuses Landlock's calls too. bubblewrap
also mounts a fresh `/proc` for the source, which the kernel can refuse in a container whose
`/proc` has paths Docker masks or makes read-only; `systempaths=unconfined` turns that
confinement off for the container, and the quickstart says what the operator gives up by it. On
CI's runner, whose Docker lists AppArmor, under `seccomp=unconfined` and `apparmor=unconfined`
bubblewrap's start check could not mount `/proc` and posture read `workspace-write landlock
partial`; with `systempaths=unconfined` added it read `workspace-write bubblewrap enforced`. On a
host whose Docker lists seccomp alone, `seccomp=unconfined` was enough.
The [quickstart](../engine-quickstart.md) shows what posture says then and what to change. Where no
backend can be had the engine starts and serves, `gateway posture --config` reports each such
source `not-enforced`, and each of its restricted launches refuses with `sandbox-not-enforced`;
with `measureSandboxAtStart` (engine version 23) the engine does not start instead. CI runs the
image as built under a seccomp setting that leaves it no backend and holds the start to that,
and under `seccomp=unconfined` and `systempaths=unconfined` with the container's mandatory
access control profile relaxed where `docker info` lists one, where it requires posture to say `workspace-write bubblewrap enforced`
and the start with the member on to say the same: a fallback to Landlock or to none fails the
step (`scripts/checks/image-sandbox-start.sh`). What each backend needs of the kernel is in
[engine-config.md](engine-config.md#source-sandbox-policy-engine-version-13), "When the sandbox
cannot be had".

**What is pinned is the inputs, not the bytes.** Two clean builds of the same commit are the
same in content and differ in digest: built files, the account files and the homes carry the
build's timestamps, and the image metadata is not normalised. A release publishes the digest of
one build; the pins are what make a rebuild comparable in content, not identical in bytes. The
launcher is the exception: its compiler and libraries are the Alpine repository's at build time,
held to their upstream versions and not by content, so a later rebuild may link a newer package
revision of the same version and carry a `bwrap` and a `/bin/true` of other bytes. Making
the image reproducible byte for byte — a fixed `SOURCE_DATE_EPOCH` and an exporter that rewrites
timestamps — is a limit accepted here, not a defect: the default builder does not rewrite
timestamps, and the claim this image makes rests on its contents.

## Platform users

The engine refuses a platform whose user is root, the signer's, the MCP server's or another
platform's, so a configuration of N platforms needs N platform users. The image makes them at
build: `PLATFORM_USERS`, a whole number from 1 to 999, defaulting to 8.

```
docker buildx build --build-arg PLATFORM_USERS=300 …
```

- **Users and uids.** User `engine-n` has uid and gid 65600+n and the home `/home/engine-n`, its own
  alone (mode 0700). With N at most 999, the highest uid is 66599. No other account of the image
  falls in 65601 … 66599. A runtime that maps the container's users onto a host range, such as a
  rootless one, must map past 66599 for the largest count; the default count already needs 65608.
- **The default.** At 8 the account files are byte for byte the ones of earlier releases, and the
  homes are the same ten. `build/mkhomes.go` now makes a home for each account of `/etc/passwd`
  whose home is under `/home`, so the count is held in the Dockerfile alone. The released image is
  built at 8 unless a release says otherwise. As stated above, two builds of one commit are the
  same in content, not in bytes; that holds here too.
- **What a larger count costs at start.** Under `measureSandboxAtStart`, serve probes each source's
  sandbox as its user, one source after another, before it serves. Each probe launches the sandbox
  helper, which launches bubblewrap. On a 16-core development host, outside the image, the helper's
  probe took about 7 ms and one bubblewrap launch about 5.5 ms: roughly 13 ms a source, about 4 s for
  300 sources (300 platforms of one live operation each). Each operation of a platform is a source
  of its own and is probed once. A probe that does not finish within 12 s refuses the start for
  that source. These figures are an order of magnitude, not a bound; `gateway posture --config`
  shows each source's result.

## The processes

The container's first process is `gateway serve`, reading the engine configuration
([engine-config.md](engine-config.md)). It is the only process that ever holds the seed. It
carries the admission gate the rotation contract closes ([mcp-server.md](mcp-server.md),
"Rotation"): `SIGUSR1` closes it — every acquisition and action is then refused `503` at
admission and sealing goes on — `SIGUSR2` reopens it, and each closure's drain is reported on
its stderr.

The image's entrypoint is the gateway itself, with no init, so in a container run as built it is
PID 1, and every orphan in the container is reparented to it. The gateway waits for the processes
it starts — a source, its group's anchor — and for the grandchild of its own posture probe
([engine-config.md](engine-config.md), `/posture`), but not for a descendant a source left behind:
once the source's group is killed, such a descendant's zombie stays until the gateway exits. Run
the image with an init (`docker run --init`, or the orchestrator's equivalent) to reap them.

The MCP server ([mcp-server.md](mcp-server.md)) is a fifth process the operator starts
beside it, as the runtime and the verifier are started: `/usr/local/bin/engine-mcp mcp
--config /etc/engine/engine.json --http` as the user `engine-mcp` (uid 65533, its own group,
home `/home/engine-mcp`, no supplementary group but its own, no capability). The executable is the
gateway's, copied in the build before the signer's capabilities were written to it: root's,
mode `0755`, with no capability attribute, and the image check holds it to the gateway's bytes.
The signer's `0700` binary is never the one that process runs, and the engine's loader refuses
a platform on that user. What the image cannot see — a seed, a credentials file or a store the
operator mounts — the process checks at start: it refuses to run unless opening each is
denied to it. With `mcp.signer` (engine version 57) it may run in a unit of its own: there a path
that does not exist is accepted beside a denial, the platforms' users need not exist and are not
looked up, and the contract of the user, the group and the capabilities is the same.

Adapters are **spawned, never linked**. When a request names a platform, the gateway resolves
its binding to an adapter binary and starts it over the source contract of SPEC.md §6:
canonical arguments on stdin, one JSON result on stdout. Two clocks run on an acquisition, and
they start apart. The adapter gives its work twenty seconds, its default, since the engine
gives it no other. The gateway cancels the source thirty seconds after it began to start it,
which is before the adapter's clock. Starting the adapter, what it clears up after its deadline
and its report all come out of the ten seconds between the two.
`serve` bounds the incoming HTTP body at one mebibyte and a source's output at one mebibyte
(`--source-max-output`; the engine's default), killing a source that crosses it. The spawn
differs from a plain `serve` in three ways that the isolation claim depends on: the environment
is **what is declared and no more** — `HOME` from the platform user's account, `PATH`, and the
variables the platform's `environment` names, with the credentials path travelling in the
adapter's arguments, never in the environment — the adapter runs under a **distinct OS identity** where the platform
provides one, and the engine has already refused to start if the seed file is readable by that
identity. The adapter reads its secret in its own process and the gateway never sees it. A
connector image for a history read is run by the Airbyte adapter, not by the gateway.

The runtime is in the image and is not launched by it: nothing in the engine starts `jpack`, and
nothing needs to. Whoever evaluates — a desk, an orchestrator, an operator's shell in a derived
image — runs `/usr/local/bin/jpack` as itself, with its own project on a volume of its own, and
the decision records it writes cite receipts by session, index and signature
([ADR-0033](https://github.com/Judgment-Pack/judgment-pack-runtime/blob/main/docs/adr/0033-a-record-cites-the-receipts-it-relied-on.md)
in the runtime), recorded as given and verified by nothing in the runtime. The runtime holds no
seed and no credential, so its identity is whoever runs it; it runs as the signer or as a
platform user only if the caller chooses that user. What that caller provides: a project the
chosen user owns, mounted where the caller says, with the working directory and `HOME` on
that mount — the image's own working directory is the signer's home, which no other user may
enter — as in `docker run --user 65601 -e HOME=/project -w /project -v <project>:/project
--entrypoint /usr/local/bin/jpack <image> experimental evaluate --pack-id <id> --facts
facts.json --cites cites.json`. The record the runtime appends to the project's audit directory
carries the citations as given, and that directory is what `verify --decision-records` reads;
CI runs exactly this as a platform user and holds the record to the citations. Nothing about
`verify` waits on it:
`gateway verify <store> <registry> <authority> --decision-records <dir>` takes the
decision-record directory as an argument — it reads no engine configuration — hashes every
candidate under it in its own process for the action receipts' `decision.recordDigest`, and
reads a candidate that carries a `cites` member for that member alone, resolving each citation
as an action receipt's ([SPEC.md §4](../../SPEC.md) steps 6 and 7). It needs the public key and
nothing else, and it runs the same way outside the image, on a copy of the store, which is the
only way its verdict is evidence ([SPEC.md §5a.3](../../SPEC.md)).

## The container runtime problem

Airbyte connectors are container images. An engine that runs in a container cannot start
another container without help, and the choices are all operational:

1. **A mounted container-runtime socket.** The Airbyte adapter runs connectors as sibling
   containers through the host's runtime. Simple and standard — and it hands the adapter
   process the authority to start any container on the host, with any mount, which is
   authority to read the seed. An adapter holding a rootful daemon socket holds everything the
   signer holds, and a volume mount described as "into the adapter's process only" is a
   description, not a restriction.
2. **A rootless runtime inside the image.** Heavier image; the adapter's own OS identity runs
   connector images nested, with no authority beyond its own.
3. **The connector protocol without containers.** Some connectors are plain Python packages
   and run in-process under a Python interpreter shipped with the image; the Java connectors
   for databases do not.

None of the three ships in the image, and the image is built for **2** arranged beside it,
since it is the only one of the three under which the boundary this design claims survives.
What that arrangement is, stated as the contract it is rather than as a default: a runtime
client binary (`docker` or `podman`, static) at the path the configuration's `runtime` names,
executable by the platform users; a runtime socket that client reaches, belonging to a daemon
that runs **as that platform user** — a rootless daemon started as a service outside the
adapter, since a switched adapter is held to `no_new_privs` and cannot itself gain privilege
through helpers such as `newuidmap` ([engine-config.md](engine-config.md)), whose socket that
platform user alone may reach, and whose subordinate uid and gid ranges — the identities its
containers may take — are disjoint from every other platform's and exclude the signer's, since
a rootless daemon's authority is its user's plus those ranges and a range that overlapped
another platform's identity would reach that platform's credentials; and the adapter's
temporary directory visible to that daemon at the same absolute path, because the adapter
stages a connector's credentials under it and names that path in the mount it asks for — a
daemon in another mount namespace would mount nothing, or something else. The adapter's
temporary directory is its own `TMPDIR`, or `/tmp` when the platform's declared environment
sets none; the engine forwards nothing of its own environment, so a deployment either shares
`/tmp` between the engine and each daemon or sets each platform's `environment.TMPDIR` to the
path it shares. A deployment that provides a client and a socket and not the rest has not
provided a runtime. **1** is available, and it is outside the isolation claim: the engine refuses
a host-socket configuration unless the operator sets `hostRuntime: "accepted"` in the engine
configuration, the startup log says in one line that the Airbyte adapter now holds host
authority equivalent to the signer's, and the deployment is then one in which the seed's
protection rests on the host, not on this design — a seed held in a hardware module or a key
service the host cannot read is what makes that acceptable. **3** is not pursued: it would make
the adapter's behaviour depend on which connector language it met.

MCP servers are pulled the same way, as pinned container images run as sibling processes, and
the adapter speaks to them over stdio — a container's or a command's. A remote server reached
over HTTPS with a token the adapter holds is the adapter's remote form
([ADR-0015](../adr/0015-a-remote-mcp-server-as-a-source-and-executor.md)), for which nothing is
pulled. `npx`-style
installation at run time is refused: nothing runs that was not pinned by digest.

## What `verify` reads

Inside or outside the image, one command:

```
gateway verify <store> <registry> <authority> --decision-records <dir> < publickey.raw
```

It performs the version 2 verification unchanged, then the version 3 findings
([receipt-v3.md](receipt-v3.md)): every action receipt's citations resolve to receipts in the
store, and for every action receipt some file under the decision-record directory re-digests
to its `decision.recordDigest`. It hashes those bytes and interprets none of them; a
digest-shaped filename satisfies nothing. The verdict is the JSON, never the exit code, as
§5a.2 requires.

## Provenance

The release workflow publishes the image with the binaries ([releasing.md](../releasing.md),
[ADR-0030](../adr/0030-the-engine-image-carries-the-sandbox-launcher.md)): built from the tagged
commit for `linux/amd64` and `linux/arm64`, its image index's bytes a release asset whose SHA-256,
the image digest, is in the same `checksums.txt` that names the binaries and under the same
attestation, each platform's filesystem held to this note before the archive leaves the
package job, and pushed to `ghcr.io/judgment-pack/judgment-pack-gateway` under the version, by
that digest, only past the `production` gate and once the draft is held to the run's files. The index's annotations name the source
repository, the commit (`org.opencontainers.image.revision`) and the version, so that an
operator pins the image by digest and can name the tagged state it was built from, as
[CONTRIBUTING.md](../../CONTRIBUTING.md#tags) already says of the binary; that commit's
`Dockerfile` names the runtime pin and every base. No software bill of materials is published
yet, and that is a gap, not a claim.

## What is deliberately not in the image

- No identity provider. The engine verifies tokens against a key file the operator supplies;
  it issues none.
- No connector code. Connector images and MCP servers are pulled at run time by digest.
- No policy, pack, or decision. Packs live in the application's own project; the runtime
  evaluates what it is handed.
- No network listener beyond the configured `listen` address, which the engine holds to a
  loopback address unless the configuration, of version 19, has an `identity` and
  `acceptOtherHostsOverPlainHTTP: true` and neither `witness` nor `mcp`; then it may name an
  address the container's published port reaches, `0.0.0.0:8787` for one, and every endpoint
  but `/registry` and `/publickey` holds its caller to a token. Either way the transport is
  plain HTTP: an identity decides who may call, never from where, and reaching the engine from
  another host safely means a TLS-terminating front the operator runs and trusts
  ([engine-config.md](engine-config.md), "Listening off loopback (engine version 19)"). That is
  the image's command, `serve --config`. A deployment that runs `gateway serve` from the command line in the image
  instead gets a listener on `127.0.0.1` inside the container, which its published port does
  not reach, unless `--listen` names another address; that form authenticates no caller, so an
  address that is not loopback takes `--accept-unauthenticated-callers` and an authenticating
  proxy or a private network in front of it (README.md, SECURITY.md). From version 57 a
  configuration with `mcp.signer` adds one listener, `mcp.signer.listen`, which admits the MCP
  front's identity token and `POST /acquire` and `POST /seal` alone, over TLS to a terminator in
  the unit or under `acceptOtherHostsOverPlainHTTP: true` ([engine-config.md](engine-config.md),
  "The MCP front in a unit of its own").
