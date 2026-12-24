# Configuration admission evidence

Gateway #730's normative proof contract is SPEC.md §1.2a, `admission`.
The contract led this implementation; the frozen corpus stays unchanged.

An acquisition carries a signed commitment to the exact configuration file
digest and an independent random installation generation. The admission is
captured at admission time and retained through execution, so a configuration
change during execution cannot relabel a completed call. The configuration
manager creates `newConfigAdmission(bareDigest)` once for each successful
installation and passes the captured pointer through `receiptInput.admission`.
The receipt builder computes the commitment only after its unique session and
index are assigned. Legacy receipt versions and calls without that pointer
keep their previous form.

The generation is operator-only. A clear generation, or a single salted
commitment reused on each call, would correlate receipts across tenants.
Instead each receipt derives a salt using HMAC-SHA256 keyed by the generation
over a domain-separated canonical authority/session/index identity. The
commitment includes the opening itself, binding the generation as well as the
configuration digest. Independent 256-bit generations conceal configuration
guessing; salt derivation ensures calls do not share a public identifier.
This privacy depends on operators keeping posture openings private. Revealing
an opening allows recognition of that generation's receipts and checking
guesses of its configuration bytes. The config digest is never canonicalized:
even a whitespace-only file change is distinguishable by the operator.

Archive the opening with the operator's
configuration, outside receipt stores, exports and sinks. The offline command
verifies the signature with a directly pinned signing key before opening the
commitment. Registry, key-admission and chain evidence remain the ordinary
store verifier's responsibility. The TypeScript opening function intentionally
requires callers to verify that evidence first.

Shared handwritten vectors cover the version and both signed members, the
private opening's members, malformed forms and changed identity. The fixed
expected salt and commitment were calculated independently from the specified
formula, rather than captured from either implementation. Go additionally
checks distinct generations, different per-call commitments, exact file bytes,
legacy absence, and the public command. Both languages check signature
tampering and the same malformed and opening mutation rows.

## Rollout and operation

Upgrade the gateway, adapter and verifiers together. Existing version 3
receipts remain valid. Older verifiers cannot establish admission and strict
external schemas can reject the new member. Test consumers before moving
the engine file to version 63 and restarting once. Test through a separate
instance first. Keep the restart procedure available until validation passes.

| Change | How to apply |
|---|---|
| Platform or scope added or removed | Existing reload, including permitted per-scope grants and limits |
| Values in retained HTTP scopes, or their declared forms | Reload under the existing token template, platform account and credentials |
| HTTP binding digest | Reload only within one binding name for changes to live `maxOutputBytes`, `timeoutSeconds` or permitted `responseHeaders` |
| Descriptor pins or caller key files | Existing separate reload procedures |
| Signing keys | Existing dedicated rotation procedure |
| Engine version, store, identity policy, sandbox, platform account, credential source, token template or incompatible binding | Restart |

Stage the binding before replacing the configuration file at its existing
path by atomic rename. The gateway checks the file digest every five
seconds. Send SIGHUP to trigger an immediate check. A refused digest needs
a corrected file or an explicit signal for another attempt. Monitor each
instance independently. Require an applied outcome and the expected SHA-256
of the exact bytes on the configuration line of `GET /posture`. On a fresh
start check the digest even though no reload has run. A new SIGHUP can
install identical bytes as a fresh generation.

Validate changes in chunks that fit the existing 4096-byte journal entry
bound. An invalid candidate leaves the current generation in service.
Check stderr, the configuration line and the signed `platform-reread`
journal body. Its added and removed arrays can both be empty for a retained
change, or for a change of in-flight limits; from engine version 69 its
`inFlightChanged` array names those (`beforeScope`, `default`, `scopes`,
`total`). An unreadable file can have no digest, and a failed journal append
cannot record itself. The watcher ignores unreadable paths. SIGHUP reports
a read failure. Never use a journal timestamp to attribute an overlapping call.

A caller still granted a removed identifier receives `scope_revoked` on the
next acquisition. Other callers retain the existing non-disclosure rules.
A retained scope whose destination changed needs a new session and a new
admission check. Existing grants still authorize that scope. Always use a
fresh identifier and update grants when changing tenant ownership. A
removed source must drain before it can be re-added. Existing seal grace
rules still apply. No call is replayed by a reload.

## Operator evidence

Use a checked installation identity without a scope claim over a protected
operator connection. Restrict that identity to trusted operators. Request
`GET /posture?admissionOpening=1`. The ordinary monitoring response omits
the opening. Unchecked, anonymous and restricted callers cannot obtain it.
For deployments without a checked installation identity, configure one
before enabling version 63 if offline attribution is required.

At startup and after **each** applied change, save the JSON object following
`admission opening ` at the end of the configuration protection's reason.
Keep the original file bytes and opening in private storage. An operator
can extract the opening from the protected response with the following
command, writing to a fresh file in a private directory.

```sh
umask 077
jq -e '.protections[] | select(.name == "configuration") |
       .reason | split("; admission opening ")[1] | fromjson' \
       operator-posture.json > opening.json
```

Wait for collection before publishing the next change. A missed opening
is unavailable after replacement or process exit. Keep privileged posture
responses out of application logs, shared dashboards and receipt exports.
First verify the store and key history, then use the receipt signing key
from that verified history, including the short-lived key when enabled.

```sh
gateway verify-config-admission --receipt receipt.json --opening opening.json \
  --public-key "$RECEIPT_PUBLIC_KEY_HEX" --config engine.json
```

Add `--public-key-alg ES256` for a P-256 key. A successful opening identifies
the admitting configuration even when calls finish out of order.
