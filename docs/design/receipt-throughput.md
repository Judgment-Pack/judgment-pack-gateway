# Can one session commit receipts faster?

## Recommendation for v0.51.0

Keep the current writer and measure the remaining queue after native read
batching. A provider batch can represent several reads in one acquisition.
Group commit would still produce a separate signed receipt for each acquisition,
even when those receipts share a storage flush. Only the latter changes the
recovery protocol. No store or verification behavior changes in this assessment
(Gateway #729).

## Where time goes

In the [v0.50.0 capacity report](http-capacity.md), a sandboxed run with
32 small reads in flight completed 2,898 acquisitions in 60.612 seconds.
The two staged file syncs per acquisition averaged 10.373 ms combined,
about 50% of the 20.92 ms between completions. Those numbers describe one
filesystem and workload. They do not separate directory sync, hashing,
signing, publication and lock contention. There was no forwarding sink in
that measurement. Even eliminating all 10.373 ms in a simple serial model
would leave about 10.55 ms per completion. That arithmetic is a sensitivity
estimate, not a throughput forecast.

The [acquisition path](../../go/serve.go) computes the payload digest before
taking the session writer lock. Reads and actions share the chain. Index and
previous signature advance together after a successful stamp. The local seed
signer without a key schedule or sink can release the service lock during
storage I/O. Other configurations can couple the progress of multiple sessions.

The [filesystem store](../../go/store_fs.go) syncs staged file contents before
publishing names. A receipt uses an exclusive link. Directory sync is best
effort. A queue in front of those same writes would still require every file
sync and could increase latency at low load. Combining directory syncs alone
would leave both measured file syncs in place.

## What a future experiment would have to prove

1. Bound waiting by count, retained bytes and time. Preserve admission limits,
   session reservations and fairness. Flush a lone request promptly. Cancel
   queued work before assigning its index or finish an already committed write
   without redispatching the provider operation.
2. Use one ordered writer per chain across reads and actions. Fence competing
   processes, including after takeover. Verify each signature before retaining
   its payload. Preserve payload holds, retention choices and exclusive indices.
   Treat sealing, key rotation and snapshots as barriers.
3. To share a flush, evaluate a framed append-only journal with a recoverable
   commit boundary. A receipt-only journal still pays the payload sync cost.
   A journal containing payloads changes retention, deletion and access controls.
   Specify which copy is authoritative for readers, backups, exports and recovery
   before introducing a second representation.
4. Acknowledge only the durable, verified contiguous prefix with all required
   payloads available. Keep existing sink ordering and delivery obligations.
   On ambiguous publication, stop that chain and reconcile durable state
   before allocating another index. Never infer absence from a timeout.
5. Exercise process death before and after each flush, publication and reply,
   including a torn tail, conflicting owner, full disk, unavailable sink and
   restart during recovery. Verify every acknowledged receipt and its payload,
   detect gaps or conflicting signatures, and preserve a committed receipt
   whose reply was lost. Never replay an acquisition to repair its chain.

## Decision after measurement

Compare single reads and full and partial batches with and without connection
reuse. Keep the provider, payload, signer, filesystem and sandbox fixed per
comparison. Record useful successful reads/s, acquisitions/s, receipts/s,
per-session p95 and p99, throttling and peak memory. Time the wait for the
writer separately from serialization, signing, file and directory sync,
publication and forwarding. Include a non-batchable workload and a low-load
control. Report sink and shared-store results separately.

Open a storage proposal only if the residual workload misses its target
and time waiting on durable writes dominates. A change to recovery or
acknowledgement needs independent review before adoption.
