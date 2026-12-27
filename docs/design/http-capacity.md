# Measuring HTTP acquisition capacity

Use a dedicated Linux host for sizing. The opt-in Go probe uses a synthetic
HTTPS server on loopback, one engine process and a fresh store per cell. The
store is a filesystem store unless `GATEWAY_CAPACITY_STORE=postgres` asks for
the PostgreSQL kind (see below). It authenticates one distinct token per
session, runs the built HTTP adapter with disposable credentials, retains
results, signs with a local seed, seals each session and verifies the receipt
counts and chains. It omits user switching, external sinks, network delay and
configured rate limits. By default it also omits sandbox launch. Set
`GATEWAY_CAPACITY_SANDBOX=1` to build and run the candidate sandbox helper and
record its measured protection for each cell. This refuses unrestricted or
unmeasured launches. Check the reported state when interpreting a partial
result. The provider repeats the same JSON body. Content-addressed storage
therefore reuses a name but still writes each payload. Measure real storage and network costs separately.

From the gateway module directory (`go/`), run a short check first.

```sh
GATEWAY_CAPACITY=smoke go test . -run '^TestHTTPAcquisitionCapacity$' -count=1 -v -timeout 10m
```

For qualification, use the following command on a host provisioned for up
to 640 simultaneous requests and the adapter processes they can start.
Worker reuse is limited to 32 live workers across the instance. Overflow
uses one-shot adapters. Check host memory, process and descriptor limits
and free space before running the wide sweep.

```sh
GATEWAY_CAPACITY=measure GATEWAY_CAPACITY_WIDE=1 go test . -run '^TestHTTPAcquisitionCapacity$' -count=1 -v -timeout 45m
```

To measure the PostgreSQL storage kind, point the PostgreSQL tests' variable at
a server whose login may make roles and databases and add the store setting.

```sh
GATEWAY_TEST_POSTGRES_DSN='postgresql://<login>:<password>@127.0.0.1:<port>/<database>?sslmode=disable' \
GATEWAY_CAPACITY=measure GATEWAY_CAPACITY_WIDE=1 GATEWAY_CAPACITY_STORE=postgres \
  go test . -run '^TestHTTPAcquisitionCapacity$' -count=1 -v -timeout 45m
```

Each cell then makes its own database and roles the way the PostgreSQL tests
do, migrates it, and starts the engine on it as `serve --config` starts on that
kind: the start lease is taken and the registry is walked. The cell is dropped
afterwards. The pool is the kind's default of 4 connections (`storage.connections`)
unless `GATEWAY_CAPACITY_PG_CONNECTIONS` sets 1 to 64; the engine holds one more
for its start lease. The result line names the store and the pool size. The
store cannot be verified in place on this kind, so after sealing the probe
exports the store as an operator would, checks the export against its
manifest, counts the receipts of each session in the export and verifies the
chains there. Provider counts, sealing and receipt counts are checked as for the
filesystem store. The staged-sync counters read zero on this kind. Run the
database where the deployment will keep it: a server on the same host makes the
database's network and disk cost small and is not a sizing figure for a remote
one.

Set `GATEWAY_CAPACITY_COLD=1` to disable reuse for an otherwise identical
comparison. Repeat the qualification three times under the same conditions.
Record the commit, any local changes, CPU, RAM, OS, Go version, storage and host
load. Never publish throughput from a failed cell.

| Provider JSON | Sessions | Concurrent calls per session |
|---|---:|---|
| 2 KiB and 900 KiB | 1 | 1, 4, 8, 16, 32, 64 |
| 2 KiB | 5, 10, 20 | 32 |
| 3 MiB under a 4 MiB envelope | 1 | 1, 4 |

Each session is primed once. A ten-second warm-up precedes a sixty-second
closed-loop measurement. Both phases drain their last requests. Use only
`phase=measure`. Divide completed acquisitions by elapsed wall time including
drain. Report pooled nearest-rank p50 and p95 from the caller's POST through
reading the complete response. The rate also includes client-side validation
before the next call. Check the per-session counts for imbalance. The TLS
counter counts opened provider connections, including replacements on expiry.
Include any failed cells and their reasons beside the table. The smoke mode's
two requests per worker only exercise correctness.

## Measurements on v0.58.0

These rows were taken on the released v0.58.0 code (commit `4f2d678`) with the
probe of this change added on top and nothing else changed: the tag's own probe
file differs from it only by the opt-in PostgreSQL store and the store and pool
fields on the result line. The scope and caller rate limits were unset. Three full passes were run
for each store, one after another and never together, each with
`GATEWAY_CAPACITY=measure GATEWAY_CAPACITY_WIDE=1`.

**The host was a shared development machine, not a dedicated one.** It was a
Linux 6.18 amd64 system under a virtual machine with 16 logical CPUs, 31 GiB
RAM, Go 1.26.11 and an ext4 filesystem on a virtual disk. Other projects ran
builds, tests and database containers on it throughout. The load average was
sampled each minute during the last three passes only, and averaged 6.6 to
8.1 there, in part from the probe itself. The one-minute load average read when each pass started was 0.27, 1.21,
1.53, 1.64, 1.89 and 3.16 for the six passes in run order (filesystem and
PostgreSQL alternating, filesystem first), and 1.24 for the extra pool pass.
The host was given a few minutes to settle before each pass whose reading was
above 2. The last PostgreSQL pass started after the longest wait allowed,
at 3.16. The filesystem store lived on that same disk, as did the PostgreSQL
data.

The PostgreSQL server was PostgreSQL 16.15 from the project's Debian-based
container image, on loopback on the same host, with its default settings:
`shared_buffers` 128 MB, `fsync` and `synchronous_commit` on, `wal_sync_method`
`fdatasync`, `max_connections` 100. Its data lived on the container's local
volume, on the disk above. The gateway's pool was the default 4 connections
(5 with the start lease's own). A single extra pass used 16.

All 17 cells of every pass completed with provider counts, sealing, receipt
counts and chain verification passing, on both stores. No measured request failed or was throttled
(the probe stops the cell on the first error). No cell failed, so no
throughput is withheld.

Spread is the highest minus the lowest rate of the three passes, divided by the
median. Each row gives the median of the three passes and the lowest and highest
values. A row whose spread is within about 5% repeated closely; a row with a
larger spread did not, and its range is the figure to read, not its median.

### Filesystem store

| JSON | Sessions | In flight per session | Total in flight | Reads/s median | Reads/s lowest–highest | Spread | p50 ms median | p95 ms median | p95 ms lowest–highest |
|---|---:|---:|---:|---:|---|---:|---:|---:|---|
| 2 KiB | 1 | 1 | 1 | 47.91 | 47.87–48.93 | 2% | 20.26 | 24.30 | 23.25–24.83 |
| 2 KiB | 1 | 4 | 4 | 52.18 | 52.08–53.33 | 2% | 75.04 | 88.87 | 85.35–89.42 |
| 2 KiB | 1 | 8 | 8 | 53.05 | 52.06–53.45 | 3% | 148.83 | 170.93 | 166.40–171.78 |
| 2 KiB | 1 | 16 | 16 | 52.58 | 51.68–53.17 | 3% | 300.42 | 340.22 | 337.18–340.42 |
| 2 KiB | 1 | 32 | 32 | 52.29 | 51.63–53.16 | 3% | 606.35 | 680.85 | 678.30–707.00 |
| 2 KiB | 1 | 64 | 64 | 51.51 | 46.10–53.67 | 15% | 1,217.65 | 1,352.71 | 1,306.65–2,333.44 |
| 2 KiB | 5 | 32 | 160 | 145.88 | 132.12–148.50 | 11% | 1,073.93 | 1,241.39 | 1,203.96–1,625.68 |
| 2 KiB | 10 | 32 | 320 | 282.57 | 278.92–286.64 | 3% | 1,097.11 | 1,262.52 | 1,231.08–1,298.76 |
| 2 KiB | 20 | 32 | 640 | 503.45 | 459.18–525.82 | 13% | 1,203.47 | 1,535.23 | 1,414.20–1,842.46 |
| 3 MiB | 1 | 1 | 1 | 5.59 | 5.44–5.59 | 3% | 161.99 | 190.97 | 189.67–192.69 |
| 3 MiB | 1 | 4 | 4 | 17.92 | 15.93–18.91 | 17% | 201.44 | 258.70 | 249.07–322.42 |

On the filesystem store the single-session 2 KiB rows from 1 to 32 in flight
repeated within 3% and sit at 52 to 53 reads/s from 4 in flight upward: beyond
four in flight only latency grows. The probe's own timer read 9.3 to 9.8 ms of
file syncs per read in those rows, about half of the 19 ms between completions
at that rate, which is the single chain's limit described under
"Choosing concurrency". At 64 in flight one pass fell to 46.10 reads/s
with a 2.3 s p95. The 5 and 20 session rows differed by 11% and 13% between
passes, the 10 session row by 3%. The 3 MiB row at one in flight agreed within
3%; at four in flight the passes were 15.93, 17.92 and 18.91.

### PostgreSQL store, pool of 4

| JSON | Sessions | In flight per session | Total in flight | Reads/s median | Reads/s lowest–highest | Spread | p50 ms median | p95 ms median | p95 ms lowest–highest |
|---|---:|---:|---:|---:|---|---:|---:|---:|---|
| 2 KiB | 1 | 1 | 1 | 67.91 | 65.96–72.42 | 10% | 13.91 | 18.18 | 16.15–21.29 |
| 2 KiB | 1 | 4 | 4 | 80.63 | 62.67–86.63 | 30% | 48.54 | 58.69 | 54.11–86.96 |
| 2 KiB | 1 | 8 | 8 | 81.46 | 61.70–87.95 | 32% | 95.04 | 121.43 | 105.21–157.61 |
| 2 KiB | 1 | 16 | 16 | 82.57 | 70.89–84.50 | 16% | 192.23 | 224.26 | 219.87–264.92 |
| 2 KiB | 1 | 32 | 32 | 67.99 | 59.66–84.15 | 36% | 481.73 | 626.54 | 449.53–655.61 |
| 2 KiB | 1 | 64 | 64 | 82.88 | 60.71–84.62 | 29% | 757.62 | 880.07 | 876.26–1,149.75 |
| 2 KiB | 5 | 32 | 160 | 233.37 | 119.01–240.74 | 52% | 680.08 | 758.84 | 753.87–2,166.42 |
| 2 KiB | 10 | 32 | 320 | 222.17 | 161.22–227.73 | 30% | 1,398.34 | 1,784.32 | 1,548.81–2,498.29 |
| 2 KiB | 20 | 32 | 640 | 205.02 | 146.42–231.53 | 42% | 2,998.99 | 4,060.14 | 3,039.54–5,404.89 |
| 3 MiB | 1 | 1 | 1 | 5.36 | 2.63–5.51 | 54% | 167.98 | 201.77 | 199.35–492.62 |
| 3 MiB | 1 | 4 | 4 | 18.50 | 10.36–18.97 | 47% | 196.68 | 227.88 | 224.71–471.51 |

The PostgreSQL rows did not repeat closely on this host. Their spreads run from
10% to 54%, so no PostgreSQL row of this table has a stable median. The 5, 10
and 20 session rows were far lower in the first pass (119.01, 161.22 and 146.42
reads/s) than in the other two (233.37 and 240.74, 222.17 and 227.73, 205.02 and
231.53). Read these rows as ranges that a shared host produced, with its own
disk and other containers sharing the database's disk, not as a property of the
storage kind. In every row and pass the single-session 2 KiB rate on PostgreSQL
(59.66 to 87.95 reads/s) stayed above the filesystem store's (46.10 to 53.67)
on the same disk. With the pool at 4 the aggregate rate stopped growing between
5 and 20 sessions (medians 233, 222 and 205 reads/s) while the p95 grew from
0.8 s to 4.1 s. That is consistent with sessions waiting for a connection; the
probe does not read the pool's gauges, so it does not show it.

### PostgreSQL store, pool of 16 (one pass)

One pass with `GATEWAY_CAPACITY_PG_CONNECTIONS=16`, started at a one-minute load
of 1.24 on the same host and server. It is one pass, so it carries no spread.

| JSON | Sessions | In flight per session | Total in flight | Reads/s | p50 ms | p95 ms | Completions per session |
|---|---:|---:|---:|---:|---:|---:|---:|
| 2 KiB | 1 | 1 | 1 | 65.62 | 14.74 | 19.03 | 3938 |
| 2 KiB | 1 | 4 | 4 | 81.34 | 48.22 | 58.68 | 4884 |
| 2 KiB | 1 | 8 | 8 | 81.70 | 96.18 | 111.91 | 4909 |
| 2 KiB | 1 | 16 | 16 | 79.38 | 197.41 | 238.65 | 4776 |
| 2 KiB | 1 | 32 | 32 | 83.31 | 379.85 | 427.96 | 5028 |
| 2 KiB | 1 | 64 | 64 | 82.91 | 758.17 | 864.20 | 5036 |
| 2 KiB | 5 | 32 | 160 | 243.25 | 618.07 | 846.97 | 2940–2955 |
| 2 KiB | 10 | 32 | 320 | 482.44 | 646.97 | 774.53 | 2913–2927 |
| 2 KiB | 20 | 32 | 640 | 651.15 | 948.66 | 1,142.47 | 1975–1989 |
| 3 MiB | 1 | 1 | 1 | 5.50 | 163.72 | 198.09 | 330 |
| 3 MiB | 1 | 4 | 4 | 17.12 | 206.47 | 271.88 | 1032 |

At 5 sessions the larger pool changed little (243.25 reads/s against 233.37 and
240.74 in the two later passes at 4; the first pass at 4 gave 119.01). At 10 and 20 sessions it gave 482.44 and 651.15 reads/s at a p95 of 0.77
and 1.14 s, against 161 to 228 and 146 to 232 reads/s at a p95 of 1.5 to 5.4 s
with 4 connections. The rate at 20 sessions was above the filesystem store's
median (503.45) on this host; the filesystem store's 20-session passes spanned
459 to 526. Size the pool from the sessions the instance serves at once, as
"Sizing the pool" in the [PostgreSQL storage kind](../postgresql-store.md)
describes, and measure it on the deployment's own database.

### Balance and connections

With 32 in flight per session the competing sessions completed within 1.1% of
each other in every pass on both stores (the largest gap, 1.04%, was the first
PostgreSQL pass at 5 sessions; the pool-of-16 pass's largest was 0.7%). For
the filesystem store the provider saw 91 to 115 new TLS connections at 5
sessions, 176 to 188 at 10 and 413 to 585 at 20 across the three passes; for the PostgreSQL
store with a pool of 4, 18 to 27, 32 to 33 and 77 to 104. The probe does not
explain the difference.

### Near-limit responses (900 KiB)

The same passes ran one session against 900 KiB JSON under the default 1 MiB
output bound.

**Filesystem store**

| JSON | Sessions | In flight per session | Total in flight | Reads/s median | Reads/s lowest–highest | Spread | p50 ms median | p95 ms median | p95 ms lowest–highest |
|---|---:|---:|---:|---:|---|---:|---:|---:|---|
| 900 KiB | 1 | 1 | 1 | 11.32 | 5.97–14.86 | 79% | 78.65 | 110.28 | 69.98–341.20 |
| 900 KiB | 1 | 4 | 4 | 43.87 | 37.63–44.12 | 15% | 84.77 | 102.57 | 99.47–149.88 |
| 900 KiB | 1 | 8 | 8 | 44.50 | 39.21–46.03 | 15% | 173.39 | 199.26 | 188.37–304.91 |
| 900 KiB | 1 | 16 | 16 | 45.12 | 38.67–45.80 | 16% | 343.38 | 397.65 | 380.17–625.53 |
| 900 KiB | 1 | 32 | 32 | 42.85 | 33.56–45.55 | 28% | 694.89 | 1,077.08 | 751.93–1,368.64 |
| 900 KiB | 1 | 64 | 64 | 45.13 | 42.44–45.27 | 6% | 1,384.00 | 1,595.18 | 1,529.89–1,778.14 |

**PostgreSQL store, pool of 4**

| JSON | Sessions | In flight per session | Total in flight | Reads/s median | Reads/s lowest–highest | Spread | p50 ms median | p95 ms median | p95 ms lowest–highest |
|---|---:|---:|---:|---:|---|---:|---:|---:|---|
| 900 KiB | 1 | 1 | 1 | 13.19 | 12.21–15.49 | 25% | 59.16 | 90.96 | 71.15–134.05 |
| 900 KiB | 1 | 4 | 4 | 50.17 | 48.56–50.68 | 4% | 72.47 | 90.19 | 89.81–103.83 |
| 900 KiB | 1 | 8 | 8 | 52.11 | 51.29–53.77 | 5% | 146.05 | 170.78 | 169.62–171.31 |
| 900 KiB | 1 | 16 | 16 | 42.02 | 39.35–49.40 | 24% | 353.25 | 537.58 | 384.70–635.51 |
| 900 KiB | 1 | 32 | 32 | 43.14 | 29.78–48.69 | 44% | 672.18 | 1,063.21 | 767.36–1,505.05 |
| 900 KiB | 1 | 64 | 64 | 41.62 | 26.98–46.93 | 48% | 1,465.92 | 2,026.56 | 1,662.77–3,837.80 |

Both stores reach their highest rate by 4 to 8 in flight (filesystem 44 reads/s
at 8, PostgreSQL 52) and do not gain beyond it; on PostgreSQL the 16, 32 and 64
rows lost 17% to 20% of that rate. The p95 at 64 in flight was about eight
times its value at 8 on the filesystem store (199 to 1,595 ms) and twelve times
on PostgreSQL (171 to 2,027 ms). The filesystem store's 1-in-flight row varied the most (5.97 to 14.86 reads/s). Repeat before setting
concurrency limits for a deployment. The pool-of-16 pass gave 14.34, 42.46,
49.14, 35.49, 39.19 and 32.24 reads/s at 1, 4, 8, 16, 32 and 64 in flight.

### What these rows do not establish

These numbers describe one synthetic workload on one shared host. They do not
establish a service level, and they are not a prediction for a dedicated host,
another disk, a remote database or a real provider. Only the filesystem store's
single-session rows from 1 to 32 in flight, its 10 session row, its 3 MiB row at
one in flight and the PostgreSQL 900 KiB rows at 4 and 8 in flight repeated within 5%.
For every other row, compare ranges and do not rely on the median alone.
These passes do not measure peak memory or the cost of the sandbox. The sandbox
and memory samples below were taken earlier, in one pass each, on a candidate
that preceded the release, and were not repeated on the released code. They
are the only figures on this page that are not from v0.58.0.

### Linux sandbox and memory samples

An earlier run on that candidate enabled `GATEWAY_CAPACITY_SANDBOX=1`. The real sandbox helper reported workspace-write with partial
Landlock protection. This backend restricts file writes and directory
mutations. Local sockets, metadata changes and networking remain accessible.
The fixture ran as the test account throughout, so a production platform
account switch remains unmeasured. Dependency setup overlapped part of the
large-response run.

For each row a new test binary process ran one cell. Starting after warm-up,
sample its resident pages and those of all descendants about every 200 ms
until exit. The maximum sum includes the HTTPS fixture, client, engine,
anchors, helpers, adapters and final verification. Shared pages can count
multiple times, and brief spikes can fall between samples. The number
does not predict a deployment's memory limit.

| JSON | In flight | Completions | Total reads/s | p95 ms | Peak summed RSS MiB |
|---|---:|---:|---:|---:|---:|
| 3 MiB | 1 | 272 | 4.52 | 267.27 | 125.9 |
| 3 MiB | 4 | 841 | 13.99 | 325.91 | 355.7 |
| 2 KiB | 32 | 2354 | 38.45 | 1211.41 | 1046.5 |

All three cells passed verification and worker shutdown. During measurement
the provider counted 1, 4 and 28 new TLS connections respectively. The
sandboxed small-response row fell below 50 acquisitions per second. The
earlier unsandboxed row used a different build and host load, so their
difference cannot isolate the cost of sandboxing.

## Choosing concurrency

Start with four in flight per session for small answers or eight for
near-limit answers on comparable hardware. Measure with the real endpoint,
sandbox, caller mix and storage before increasing the limits. Each repeat
read is a separate authorized acquisition and earns its own receipt on
success. Reuse saves process launches and TLS handshakes. It does not cache
answers, combine receipts or retry an uncertain request.

The single-session test target is 50 successful 2 KiB reads/s with 32 in
flight. The single-instance test offers up to 640 concurrent calls across
20 sessions and checks that all sessions progress. On v0.58.0 the
single-session 2 KiB row at 32 in flight measured 51.63 to 53.16 reads/s on the
filesystem store of the shared host above, within 6% of that target, and 59.66
to 84.15 reads/s on PostgreSQL. The measurements do not establish a sustained
per-session minimum at that load. Use the
aggregate row that matches the deployment, with headroom for variable load.

Without configured request limits there is no per-scope or per-caller rate
or concurrency cap. With `limits`, the pre-scope default is 1024 in flight.
Each scope can set 1–4096 in flight and 1–600000 requests per minute with
burst 1–10000, and the same ranges per caller within that scope. An explicit
scope entry replaces the default entry. See the
[engine configuration](engine-config.md) for admission and shared limits.

Acquisitions and actions serialize the durable stamp per session, on
every kind, signer and sink, short-lived receipt keys among them
(ADR-0087; first, from #726, the filesystem kind with a seed signer, no
key schedule and no sink). Admission and
session state updates still briefly take the service lock. Each retained read stages and
syncs the payload and the receipt separately, including for repeated data,
and attempts a directory sync after each publication. These writes limit
single-chain scaling even with a warm provider connection. A separate sandboxed 2 KiB run with 32 in flight measured 5796
staged file syncs for 2898 successful reads in 60.612 seconds. The two
file syncs averaged 10.373 ms combined per read, about half of the
20.92 ms between completions on that chain. This excludes directory
syncs. That run delivered 47.81 reads/s at 822.99 ms p95. The probe
times the actual file sync and propagates its error. No durability
requirement was relaxed.

## Token-step and batch comparison

The version 62 probe uses the existing acquisition harness. A local token
endpoint verifies a freshly signed ES256 client assertion and issues an opaque
bearer with a ten-minute lifetime. Each session has a distinct authenticated
caller. Each cell uses a single source and provider token cache. Compare one
GET with a [batch of 20 GETs](http-batching.md), each returning a 2 KiB JSON
body. Both modes can use [token-step workers](../token-step-connection-reuse.md).

Run from the Go module on Linux. This example checks four combinations with
one session and four concurrent acquisitions.

```sh
GATEWAY_CAPACITY=smoke GATEWAY_CAPACITY_SANDBOX=1 go test . -count=1 -v -timeout 5m \
  -run '^TestTokenHTTPAcquisitionCapacity$/^sessions1$/^workers4$'
```

Set the mode to `measure` for a ten-second warmup and a one-minute sample.
Remove the session and worker selectors for the full matrix of one and five
sessions at 4, 8, 16 and 32 concurrent acquisitions per session. Allow at
least 45 minutes for the full matrix. Test the 32-worker instance limit
separately from any provider rate limit. The fixture returns successful reads
without provider throttling. Use actual inner statuses to count successful
reads in deployments.

The probe reports acquisition latency, new provider connections and total
verified reads per second. Each acquisition contributes one receipt.
It times the initial cold acquisition and one acquisition after forced cache
invalidation separately. Those are individual observations. The timed rate
excludes those probes, sealing and offline verification. A connection is
counted when the fixture accepts a socket. A new connection after invalidation
is required even if the old one could still carry traffic.

### Version 62 development measurements

Linux amd64, Go 1.26.11, four acquisitions in flight per session. The
sandbox reported partial Landlock protection in workspace-write mode.
This was a shared development host. Other builds overlapped the first
comparison, and host load changed during the run. Treat these as local
observations. There was no live provider, network transit or external
throttling. All inner statuses in this comparison were 200. A separate
mixed-result test covers a 429 alongside a successful response.

The probe ran from the integration checkout based on `b74ece1`. Its Go
test binary had SHA-256
`5d6b5527a89736aa844ce9b88d5c6db807986ac0dabd8799e449e148776bb0da`.
The adapter was built from the checkout at the start of each cell.
The measurements preceded final validation and include development
iterations on the normalized item size check and cache timing for
one-shot calls. Each body here was well below the size bound, and the
provider token remained valid throughout each timed window.

| Sessions | Reads/call | Reuse | Reads/s | Receipts/s | p95 ms | New TLS | Calls per session | Cold ms | Refresh ms | RSS MiB | CPU s |
|---:|---:|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | false | 22.68 | 22.68 | 306.64 | 1363 | 1363 | 154.58 | 153.88 | 142.2 | 136.97 |
| 1 | 1 | true | 38.13 | 38.13 | 151.28 | 4 | 2294 | 118.67 | 110.92 | 173.2 | 16.06 |
| 1 | 20 | false | 624.66 | 31.23 | 194.12 | 1877 | 1877 | 175.90 | 172.41 | 119.6 | 200.1 |
| 1 | 20 | true | 745.94 | 37.30 | 158.20 | 4 | 2241 | 120.16 | 163.98 | 177.5 | 47.09 |
| 5 | 1 | false | 62.07 | 62.07 | 512.68 | 3736 | 743–752 | 193.41 | 146.35 | 403.0 | 468.75 |
| 5 | 1 | true | 108.91 | 108.91 | 235.11 | 19 | 1310–1312 | 130.75 | 182.14 | 717.8 | 51.03 |
| 5 | 20 | false | 971.92 | 48.60 | 639.72 | 2933 | 580–594 | 178.61 | 221.12 | 438.0 | 448.99 |
| 5 | 20 | true | 2093.33 | 104.67 | 255.30 | 20 | 1258–1262 | 301.80 | 228.80 | 767.6 | 158.08 |

The calls column shows the minimum and maximum per-session completions
during the sample. Cold and refresh each time a single call outside that
window. Each cell verified its sealed chains and exactly one provider
call per acquisition. With reuse enabled the provider still saw a new
connection after token invalidation.

RSS is the peak summed resident memory sampled about every 250 ms across
the test process and its visible descendants after warmup through exit.
Shared pages can be counted more than once. CPU seconds are an approximate
delta of Linux process user and system time including reaped children,
from the end of warmup through the last sample. This includes the provider
fixture, client, refresh and receipt verification. Workers still live at
the last sample can be missing from CPU totals. These values cannot
isolate the gateway's production CPU or memory requirements.

Batch width and acquisition concurrency are separate controls. Four
simultaneous batches of 20 require room for 80 inner reads under both
the scope and caller limits. Choose a smaller batch when the local share
of a shared rate budget is smaller. For capacity planning, measure
successful inner responses, including the cost of partial batches and
throttled items, against the deployed provider.
