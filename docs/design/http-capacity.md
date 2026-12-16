# Measuring HTTP acquisition capacity

Use a dedicated Linux host for sizing. The opt-in Go probe uses a synthetic
HTTPS server on loopback, one engine process and a fresh filesystem store per
cell. It authenticates one distinct token per session, runs the built HTTP
adapter with disposable credentials, retains results, signs with a local seed,
seals each session and verifies the receipt counts and chains. It omits user
switching, external sinks, network delay and configured rate limits. By default
it also omits sandbox launch. Set `GATEWAY_CAPACITY_SANDBOX=1` to build and
run the candidate sandbox helper and record its measured protection for each
cell. This refuses unrestricted or unmeasured launches. Check the reported
state when interpreting a partial result. The provider repeats the same JSON body. Content-addressed storage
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

## Preliminary measurements for #725

One pass per row on a shared Linux amd64 host with 16 logical CPUs, 31 GiB
RAM, Go 1.26.5 and local filesystem storage. The candidate was based on
`477f23e` with the HTTP worker and per-session receipt changes. The scope
and caller rate limits were unset. All rows passed sealing, receipt counts
and chain verification. Each session used a separate authenticated caller.
The first sequential attempt used a session label as a storage identifier
and failed the count check. Its measurements are excluded. The probe now
resolves the label before counting receipts. No measured request in the passing
rows failed or was throttled. The 8, 16 and 64 rows were collected separately
under changing host load. Local checks overlapped the 8 and 64 rows. These
numbers predate the worker image-digest cache and shutdown changes.

| JSON | Sessions | In flight per session | Total in flight | Total reads/s | p50 ms | p95 ms | Completions per session |
|---|---:|---:|---:|---:|---:|---:|---:|
| 2 KiB | 1 | 1 | 1 | 33.77 | 29.14 | 32.72 | 2026 |
| 2 KiB | 1 | 4 | 4 | 50.29 | 77.86 | 91.36 | 3021 |
| 2 KiB | 1 | 8 | 8 | 41.68 | 175.06 | 295.23 | 2508 |
| 2 KiB | 1 | 16 | 16 | 48.55 | 324.59 | 372.02 | 2928 |
| 2 KiB | 1 | 32 | 32 | 50.08 | 629.68 | 704.71 | 3035 |
| 2 KiB | 1 | 64 | 64 | 34.14 | 1857.77 | 2624.09 | 2097 |
| 2 KiB | 5 | 32 | 160 | 133.55 | 1168.37 | 1344.92 | 1632–1634 |
| 2 KiB | 10 | 32 | 320 | 220.28 | 1380.82 | 1690.00 | 1348–1355 |
| 2 KiB | 20 | 32 | 640 | 362.73 | 1641.88 | 1968.90 | 1105–1126 |
| 3 MiB | 1 | 1 | 1 | 4.76 | 189.34 | 231.80 | 286 |
| 3 MiB | 1 | 4 | 4 | 11.31 | 300.37 | 522.60 | 681 |

The provider saw 1, 4, 8, 16, 32 and 48 new TLS connections during the
single-session 2 KiB measurement windows, respectively. The two 3 MiB
windows opened 1 and 4 connections. With 32 in flight per session, the
competing sessions completed the following counts in session order.

| Sessions | New TLS connections | Successful acquisitions per session |
|---:|---:|---|
| 5 | 102 | 1634, 1634, 1632, 1634, 1633 |
| 10 | 294 | 1352, 1355, 1349, 1352, 1350, 1349, 1349, 1350, 1349, 1348 |
| 20 | 973 | 1107, 1110, 1121, 1108, 1115, 1107, 1109, 1105, 1108, 1116, 1113, 1112, 1108, 1118, 1105, 1120, 1116, 1118, 1126, 1116 |

Four concurrent reads matched the single-session rate at 32 with a lower
p95. Across 20 sessions the average rate per session was 18.14 reads/s.
Allow for contention when sizing shared instances. These results describe
one synthetic workload. They do not establish a production service level.

### Near-limit responses

A separate pass used the worker image-digest cache, token expiry and graceful
retirement changes on the same base. One session, default 1 MiB output bound,
900 KiB JSON. All six rows passed provider counts, sealing and verification.
No measured requests failed or were throttled. Host load varied during this pass.

| In flight | Completions | Total reads/s | p50 ms | p95 ms | New TLS connections |
|---:|---:|---:|---:|---:|---:|
| 1 | 473 | 7.86 | 95.06 | 220.23 | 1 |
| 4 | 1422 | 23.65 | 107.79 | 341.49 | 4 |
| 8 | 2279 | 37.87 | 195.57 | 254.29 | 8 |
| 16 | 2275 | 37.70 | 400.50 | 524.19 | 16 |
| 32 | 1824 | 29.71 | 1090.44 | 1361.10 | 31 |
| 64 | 2353 | 38.29 | 1616.03 | 1835.94 | 64 |

At eight in flight the rate was within 2% of the highest observed rate.
Going to 64 increased p95 by a factor of seven. Repeat on a dedicated host
before setting concurrency limits. These passes do not measure peak memory.

### Linux sandbox and memory samples

A separate run enabled `GATEWAY_CAPACITY_SANDBOX=1` with the same worker
changes. The real sandbox helper reported workspace-write with partial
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
20 sessions and checks that all sessions progress. The measurements above
do not establish a sustained per-session minimum at that load. Use the
aggregate row that matches the deployment, with headroom for variable load.

Without configured request limits there is no per-scope or per-caller rate
or concurrency cap. With `limits`, the pre-scope default is 1024 in flight.
Each scope can set 1–4096 in flight and 1–600000 requests per minute with
burst 1–10000, and the same ranges per caller within that scope. An explicit
scope entry replaces the default entry. See the
[engine configuration](engine-config.md) for admission and shared limits.

Local filesystem acquisitions with a seed signer, no key schedule and no
sink serialize the durable stamp per session. Admission and session state
updates still briefly take the service lock. Other signer and store paths
retain the original lock during stamping. Each retained read stages and
syncs the payload and the receipt separately, including for repeated data,
and attempts a directory sync after each publication. These writes limit
single-chain scaling even with a warm provider connection. A separate sandboxed 2 KiB run with 32 in flight measured 5796
staged file syncs for 2898 successful reads in 60.612 seconds. The two
file syncs averaged 10.373 ms combined per read, about half of the
20.92 ms between completions on that chain. This excludes directory
syncs. That run delivered 47.81 reads/s at 822.99 ms p95. The probe
times the actual file sync and propagates its error. No durability
requirement was relaxed.
