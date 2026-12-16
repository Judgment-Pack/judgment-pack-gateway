# Independent Graph reads

Use engineVersion `62` and an explicitly pinned custom HTTP binding. Add
`"batchProfile":"graph-v1"`, keep `"methods":["GET"]`, a root endpoint and bearer
credentials. Each configured path must begin `/v1.0/`. The shipped Graph binding
does not enable batching automatically.

An `/acquire` request uses its ordinary source, session and scope, with arguments:

```json
{"requests":[
  {"id":"users","method":"GET","path":"/v1.0/users","query":{"$top":"2"}},
  {"id":"groups","method":"GET","path":"/v1.0/groups"}
]}
```

The adapter constructs the outer Graph POST. Callers cannot supply URLs, headers,
credentials, bodies, dependencies or a different outer path. Up to 20 reads share
one caller, source, scope and credential; each spends request and in-flight budget.
Ordinary single-read arguments continue to work.

The signed result contains `responses` in input order. Each entry carries the exact
ID, integer status, nullable bounded retryAfter and JSON body. A 429 beside a 200
is a successful acquisition of that mixed result. A 204 may have a null body.
Continuation links remain in the body for a subsequent separately admitted call;
there is no automatic paging or retry. Unknown, missing or duplicate IDs refuse
the whole answer. Raw and normalized answers are bounded to 4 MiB in aggregate
and 1 MiB per inner response; stricter configured output limits still apply.
See [ADR-0080](../adr/0080-provider-native-http-read-batching.md).

### Token rejection in a mixed batch

An inner 401 on a token-step source retires the token used for the batch.
The gateway returns the ordered mixed results with one receipt, including
the failed item. It never retries an item automatically. The next acquisition
must obtain a fresh token unless a replacement is already active. Only the
normalized item status counts. Status fields in payloads have no such effect.
An outer 401 still fails the acquisition without a receipt.
