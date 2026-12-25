package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The executor (docs/design/executor.md): a write through the engine, minted
// as the action receipt SPEC.md §1.2a defines and verify already resolves.
// Nothing here decides whether the write is right; what it holds is that the
// judgment the requester says the write relies on exists -- the cited
// receipts in this engine's own store under its own key, the decision record
// under its own decision-record directory -- before anything is sent to a
// target, and that the receipt names who asked. For a tool the operator holds
// to a decision policy (ADR-0011) it holds one thing more, still before
// anything is sent: that the record is the runtime's, signed by a key the
// policy trusts when it says so, that the request's claims are the record's,
// and that the record meets the policy (holdToPolicy). For a tool with none,
// nothing in the record is read.

// actRefusal is why an action was refused before any executor ran, and at
// which step of the ladder; it is answered as a bad request naming the step.
type actRefusal struct {
	step   string
	reason string
}

func (r actRefusal) Error() string { return r.step + ": " + r.reason }

// sessionStepRefusal is err, a failure of the session step's label reads and
// records, as the ladder answers it: the step's refusal, but for a store that
// could not be read or written for a reason that is not the caller's, which
// stays what it is and is answered 503 (store_unavailable.go).
func sessionStepRefusal(err error) error {
	if isStoreUnavailable(err) {
		return err
	}
	return actRefusal{"session", err.Error()}
}

// act performs one write for an authenticated requester, or refuses it.
func (g *gatewayService) act(sessionRaw, platformRaw, toolRaw, argumentsRaw, decisionRaw, citesRaw json.RawMessage, who *caller, actionKeyRaw ...json.RawMessage) (map[string]any, error) {
	var members actionKeyMembers
	if len(actionKeyRaw) > 0 {
		members.key = actionKeyRaw[0]
	}
	return g.actKeyed(sessionRaw, platformRaw, toolRaw, argumentsRaw, decisionRaw, citesRaw, who, members)
}

// actKeyed is act with everything a request may ask of its key.
func (g *gatewayService) actKeyed(sessionRaw, platformRaw, toolRaw, argumentsRaw, decisionRaw, citesRaw json.RawMessage, who *caller, keyMembers actionKeyMembers) (map[string]any, error) {
	if who == nil {
		return nil, actRefusal{"requester", errNoRequester.Error() + "; this engine has no identity configured"}
	}
	if g.receiptVersion != receiptVersion3 {
		return nil, actRefusal{"receipt-version", "an action receipt is a version 3 receipt; this engine mints version " + g.receiptVersion}
	}
	// The scope identifier the request names (ADR-0054, step 8), held before
	// its session is looked up and before anything of its key is read; under
	// a delegation, held to its chain's scope binding there too (spec RFC
	// 0030 §2), before the session, the platform and any admission read.
	sources := keyMembers.sources
	if sources == nil {
		sources = g.sourcesNow()
	}
	asked, err := g.actScope(sources, keyMembers.scopeIdentifier, who)
	if err != nil {
		return nil, err
	}
	// step 8a (ADR-0057): a caller of several scopes is charged to the one
	// step 8 held, before step 9 looks up the label or the session
	if keyMembers.limit != nil {
		if err := keyMembers.limit(asked, who); err != nil {
			return nil, err
		}
	}
	// Each member is read at its own step, so a request with several
	// faults -- a member of the wrong type among them -- is answered by
	// the earliest step it fell at.
	sessionID, err := parseString("session", sessionRaw)
	if err != nil {
		return nil, actRefusal{"session", err.Error()}
	}
	if err := requireSession(sessionID); err != nil {
		return nil, actRefusal{"session", err.Error()}
	}
	// From labelsVersion the session is a label in the namespace of none,
	// the scope of every action (ADR-0026, ADR-0051), minted on its first
	// use there; cites[].sessionId stays a session id. The label is looked
	// up here and a minted id is not recorded yet: it is recorded once the
	// action is admitted, before anything is claimed or sent (below), so an
	// action refused before then -- at its platform, its tool, its
	// requesters, its evidence, its session's admission, its delegation or
	// its grant -- leaves no label, as an acquisition leaves none.
	label, labelMinted := "", false
	if g.labels != nil {
		id, minted, err := g.labelledSession(sessionID, asked.value)
		if err != nil {
			return nil, sessionStepRefusal(err)
		}
		label, sessionID, labelMinted = sessionID, id, minted
	}
	// the header's session is the body's (ADR-0066): from labelsVersion, the
	// id the label names in the namespace of none, before the session's state
	// is read; a label minted here names an id no header can, and a nonce
	// label's (nonceLabelVersion) id is its value
	if err := sessionHeaderHeld(keyMembers.sessionHeader, sessionID); err != nil {
		return nil, actRefusal{"session", err.Error()}
	}
	// a nonce label's first use whose value another request took since its
	// read is answered as the read answers a value taken (nonceRaced)
	nonceFirst := labelMinted && nonceEntry(label, sessionID)
	if refused := g.sessionOpenRefusal(sessionID, asked.value); refused != nil {
		if reason, isAct := refused.(actRefusal); isAct && nonceFirst && nonceRaced(reason.reason, sessionID) {
			return nil, actRefusal{"session", fmt.Sprintf(refusalNonceTaken, label)}
		}
		return nil, refused
	}
	platform, err := parseString("platform", platformRaw)
	if err != nil {
		return nil, actRefusal{"platform", err.Error()}
	}
	source := platform + "/write"
	spec, known := sources[source]
	if refusal := g.actPlatformScope(sources, platform, spec, known, asked, who); refusal != nil {
		return nil, refusal
	}
	tool, err := parseString("tool", toolRaw)
	if err != nil {
		return nil, actRefusal{"tool", err.Error()}
	}
	if !contains(spec.tools, tool) {
		return nil, actRefusal{"tool", fmt.Sprintf("tool %q is not one the platform's write binding names", requestText(tool))}
	}
	if keyMembers.resolved != nil {
		keyMembers.resolved(tool, spec.versions)
	}
	// Who may ask for a write through this tool (writeRequesters,
	// engineVersion 18): held to the requester the receipt would name, as
	// soon as the tool is known and before anything else of the request is
	// read, so a requester the tool's list does not name learns nothing of
	// the policy, the record or the key.
	if err := spec.requesters.refusal(tool, who); err != nil {
		return nil, err
	}
	// The executor is started for this tool alone (executor.md): a binding
	// naming several write tools offers each request one of them.
	spec = narrowTools(spec, tool)
	policy := spec.policies[tool]
	arguments := value(newObject())
	if len(argumentsRaw) > 0 {
		// The same value budget an /acquire body's arguments are held to
		// (maxArgumentValues): an action's body is bounded at one mebibyte,
		// which cannot hold that many values, so the budget changes nothing
		// a request can reach today -- but the arithmetic of one bound is
		// not the reason the other bound is there, and an action's arguments
		// are parsed, canonicalized and committed to exactly as a read's
		// are.
		parsed, err := parseJSONWithin(argumentsRaw, maxArgumentValues)
		if err != nil {
			return nil, actRefusal{"arguments", "arguments: " + err.Error()}
		}
		arguments = parsed
	}
	if _, isObject := arguments.(*vObject); !isObject {
		return nil, actRefusal{"arguments", "arguments must be a JSON object: the executor sends the request as an object, and the commitment is over what is sent"}
	}
	var key string
	if len(keyMembers.key) > 0 {
		key, err = parseString("actionKey", keyMembers.key)
		if err != nil || !isLowerHexOfLen(key, 64) {
			return nil, actRefusal{"action-key", "actionKey must be 64 lowercase hexadecimal characters"}
		}
	} else if g.requireActionKey {
		return nil, actRefusal{"action-key", "actionKey is required by engineVersion 14"}
	}
	// A request on a delegated scope (SPEC.md §11.8): the run's actor, or a
	// sender the table authenticated against the scope its reservation member
	// names. A sender other than the actor reaches a delegated action only by
	// its key, and never a dispatch.
	delegated := who.delegated
	if delegated != nil && delegated.kind != "actor" && key == "" {
		return nil, refuse(refusalActorOnly, "a sender other than the run's actor reaches a delegated action only by its key")
	}
	keyScoped, reconcile, err := parseActionKeyScope(keyMembers, key, delegated)
	if err != nil {
		return nil, err
	}
	recovery := spec.actionRecovery[tool]
	if key != "" {
		if err = recovery.applyKey(arguments.(*vObject), key); err != nil {
			return nil, actRefusal{"action-key", err.Error()}
		}
	}
	decisionV, err := parseMember("decision", decisionRaw)
	if err != nil {
		return nil, actRefusal{"decision", err.Error()}
	}
	decision, err := parseDecision(decisionV)
	if err != nil {
		return nil, actRefusal{"decision", err.Error()}
	}
	citesV, err := parseMember("cites", citesRaw)
	if err != nil {
		return nil, actRefusal{"cites", err.Error()}
	}
	// The verifier tolerates members it does not know inside a signed
	// receipt (signed extensibility); a requester's citation is not signed
	// yet, and what the receipt will carry is exactly what was given, so a
	// citation is exactly its three members or it is refused.
	if arr, ok := citesV.(vArray); ok {
		for i, entry := range arr {
			if obj, ok := entry.(*vObject); ok {
				if err := exactlyMembers(obj, map[string]bool{"sessionId": true, "callIndex": true, "signature": true}, fmt.Sprintf("cites[%d]", i)); err != nil {
					return nil, actRefusal{"cites", err.Error()}
				}
			}
		}
	}
	cites, err := parseCitations(citesV, "action")
	if err != nil {
		return nil, actRefusal{"cites", err.Error()}
	}
	if len(cites) == 0 {
		return nil, actRefusal{"cites", "an action cites at least one receipt; a judgment that relied on nothing is not one this engine stands behind"}
	}
	// A cited receipt is held to the keys the engine's own reading of its
	// registry reached (SPEC.md §3b, §6): a receipt minted before a rotation
	// is cited as it is verified.
	keys, err := g.reachedKeys()
	if err != nil {
		return nil, actRefusal{"cites", "the cited receipts cannot be resolved: " + err.Error()}
	}
	// the store's removal records, read once for every citation
	removals, err := g.actionRemovals(keys)
	if err != nil {
		return nil, actRefusal{"cites", "the cited receipts cannot be resolved: the store's removal records cannot be read"}
	}
	// A citation is resolved within the caller's reach (ADR-0037): a
	// session of a scope identifier the caller does not reach is answered
	// as one this engine does not hold, as /seal answers it.
	reach := g.reachOf(who)
	for _, c := range cites {
		if reason := g.resolveCitationWith(c, keys, removals, reach, asked); reason != "" {
			return nil, actRefusal{"cites", fmt.Sprintf("citation %s/%d does not resolve in this engine's store: %s", c.sessionID, c.callIndex, reason)}
		}
	}
	// The approval records the requester cites (ADR-0054, step 16), held to
	// their form alone: nothing is read, fetched or compared. Named, they are
	// signed in the receipt and enter the key's approved content; nil where
	// the request names none, which is the action it was.
	approvals, err := requestApprovals(keyMembers.approvals)
	if err != nil {
		return nil, err
	}
	// Where the action's scope names an approval-record directory
	// (ADR-0063, step 16a), every citation resolves there or the action is
	// refused, before the decision record is looked for and before anything
	// of the key is touched. A write fixed to a scope identifier resolves in
	// its platform's directory alone. Resolution is the gateway's fact, not
	// the request's: approvals is unchanged, so the key's approved content
	// and its identity are what they are without the directory.
	approvalsResolved := false
	if dir, lookup := g.approvalRecordsFor(spec); approvals != nil && dir != "" {
		if err := resolveApprovals(dir, lookup, approvals); err != nil {
			return nil, err
		}
		approvalsResolved = true
	}
	// A write fixed to a scope identifier finds its record in its platform's
	// directory and nowhere else (ADR-0054, step 17); every other write in
	// the gateway's.
	records := g.decisionRecords
	if spec.scope != "" {
		records = spec.decisionRecords
	}
	if records == "" {
		return nil, actRefusal{"decision", "this engine was started without a decision-record directory, so no record can be found for an action to rely on"}
	}
	recordHex := strings.TrimPrefix(decision.recordDigest, "sha256:")
	// A policy that requires a signed record finds the record under the
	// exact reading: a line of a .jsonl file is all its bytes before the
	// 0x0A, since the digest a signature binds is of the bytes the runtime
	// wrote and a line converted to CRLF is other bytes. The receipt says
	// so (decision.recordBytes), and verify then finds the record the same
	// way. Every other request is found under §4 step 6's reading.
	exact := policy != nil && len(policy.signers) > 0
	wanted, exactWanted := map[string]bool{recordHex: true}, map[string]bool(nil)
	if exact {
		wanted, exactWanted = nil, map[string]bool{recordHex: true}
	}
	// The record's bytes are kept only for a tool held to a policy, and
	// for a gateway that names a witness for some trail (ADR-0014), which
	// reads the record's trail: the bytes that hashed to the digest, which
	// are then the bytes judged and read.
	var recorded []byte
	hooks := decisionWalk{exact: exactWanted}
	if policy != nil || len(g.witnessedBy) > 0 {
		hooks.onWanted = func(_ string, _ bool, data []byte) { recorded = append([]byte(nil), data...) }
	}
	// For a policy that requires a signed record, the walk also notes every
	// directory the record is found in, and reads each sidecar it meets for
	// the lines that name the record's digest: the sidecar beside the record
	// is the one in such a directory, found as the record is.
	recordDirs := map[string]bool{}
	sidecars := map[string][]recordSignature{}
	if exact {
		hooks.onWantedIn = func(_ string, _ bool, path string) { recordDirs[filepath.Dir(path)] = true }
		hooks.onFile = func(path string, data []byte) {
			if filepath.Base(path) == sidecarName {
				sidecars[filepath.Dir(path)] = recordSignaturesFor(data, decision.recordDigest)
			}
		}
	}
	found, foundExact, present, err := walkDecisionRecords(records, wanted, hooks)
	if err != nil {
		// What went wrong is the operator's to read in the log; the
		// requester learns that the directory could not be read, not where
		// it is.
		return nil, actRefusal{"decision", "the decision-record directory could not be read"}
	}
	if !present || !(found[recordHex] || foundExact[recordHex]) {
		return nil, actRefusal{"decision", fmt.Sprintf("no candidate under the decision-record directory has the digest %s", decision.recordDigest)}
	}
	// use is what a policy's singleUse and maxRecordAgeSeconds hold the
	// write to where it would be sent (ADR-0085), nil for a policy that
	// sets neither, and for a tool with no policy.
	var use *recordUse
	if policy != nil {
		var signed sidecarEvidence
		for dir := range recordDirs {
			if lines, beside := sidecars[dir]; beside {
				signed.beside = true
				signed.lines = append(signed.lines, lines...)
			}
		}
		// The arguments held are those that will be sent: applyKey above has
		// set the idempotency argument, and a closed policy reaches that one
		// member, holding the key, as the gateway's.
		madeAt, err := holdToPolicy(recorded, decision, cites, arguments, policy, signed, recovery.supplied(key), approvalEvidence{approvals, approvalsResolved})
		if err != nil {
			return nil, err
		}
		use = newRecordUse(policy, platform, tool, spec.scope, decision.recordDigest, madeAt)
	}

	request := newObject()
	request.set("tool", vString(tool))
	request.set("arguments", arguments)
	canonicalRequest := canon(request)
	// A dry-run stops here (ADR-0054, decision 2): it has run the ladder
	// through the decision record and its policy, and goes on to the checks
	// of the write's last step with no effect. Nothing of the key -- its
	// lock, first scope, reservation, evidence or close -- is touched.
	if keyMembers.dryRun {
		return g.dryRunAct(dryRunInput{
			sessionID: sessionID, scope: asked.value, platform: platform, source: source, tool: tool,
			spec: spec, who: who, decision: decision, exact: exact, cites: cites, policy: policy,
			approvals: approvals, approvalsResolved: approvalsResolved, request: request, canonicalRequest: canonicalRequest,
			use: use,
		})
	}
	var claim actionEntry
	// namespace is the key's entry
	var namespace string
	actions := g.actions()
	var closedKey func() error
	attempt, begun := 0, false
	if key != "" {
		// One request per key at a time in this process; other keys proceed
		// concurrently. The durable reservation and the dispatch marker hold
		// one key exclusive across processes and restarts on their own.
		namespace = g.actionNamespaceIn(who, key, spec.scope)
		defer g.actionLocks.lock(namespace)()
		fingerprint, err := actionFingerprintWith(platform, tool, arguments, decisionV, citesV, approvals, spec, recovery, sources[platform+"/live"])
		if err != nil {
			return nil, actRefusal{"action-key", err.Error()}
		}
		journal, openErr := actions.journal(spec.scope)
		if openErr != nil {
			return nil, actRefusal{"action-key", openErr.Error()}
		}
		defer journal.close()
		// What a leaf of the actor's chain may do, before any first scope is read and before
		// anything could be reserved (SPEC.md §11.8, spec #284 NC1). One that does not name the
		// write's source and tool reaches nothing by its key: a reservation in its scope or a
		// reconcile is unauthenticated. One that names them is not held to the effect for what
		// the key lookup answers. A plain request that nothing in its scope answers, and that its
		// own leaf would refuse, is refused as its admission would be, leaving nothing behind: it
		// could never dispatch, so it must not bind the key to its content.
		if delegated != nil && delegated.kind == "actor" {
			chain, held := delegated.credential.chain, journal.has(namespace)
			if chain.sourceToolRefusal(g.authority, source, tool) && (reconcile || held) {
				return nil, refuse(refusalKeyUnauthenticated, "")
			}
			if !reconcile && !held && chain.scopeRefusal(g.authority, source, tool, spec.effects[tool]) != nil {
				if _, refusal := g.delegation.admitDelegated(delegated, delegatedCall{source: source, tool: tool, effect: spec.effects[tool], count: true, version: spec.versions[tool]}); refusal != nil {
					return nil, refusal
				}
				return nil, refuse(refusalKeyUnauthenticated, "")
			}
		}
		// A recorded first scope is held to by every request on the key, sending
		// the members or not, before anything new is reserved or sent (SPEC.md §1.2b).
		// It takes nothing a scope already holds: what this scope reserved before it
		// stays its own to read, so such a request is answered from that reservation,
		// and never dispatches or closes under it.
		first := g.actionFirstScope(who, key, namespace)
		indexed, err := journal.keyIndexed(first)
		foreign := errors.Is(err, errActionKeyFirstScope)
		taken := func() error {
			return refuse(refusalKeyScopeConflict, "this key's first scope is another's; nothing was reserved or sent")
		}
		if foreign && !journal.has(namespace) {
			return nil, taken()
		} else if err != nil && !foreign {
			return nil, actRefusal{"action-key", err.Error()}
		}
		// Who makes a first scope: a request that sends keyScope, and a delegated run's
		// actor, whose leaf by now names the write. A sender other than the actor never does.
		mayHold := keyScoped
		var scope *vObject
		if delegated != nil {
			scope = delegated.scope.value()
			// Only the actor makes a reservation: another sender finds one or
			// is refused, and leaves nothing behind.
			if delegated.kind != "actor" && !journal.has(namespace) {
				return nil, refuse(refusalActorOnly, "no evidence is retained under this key that a sender other than the run's actor can reach")
			}
			if delegated.kind == "actor" {
				mayHold = true
				if !foreign {
					if err := journal.holdSubjectKey(g.actionSubjectNamespace(delegated, key), scope); errors.Is(err, errActionScopeConflict) {
						return nil, refuse(refusalKeyScopeConflict, "this subject reserved this key under another root actor")
					} else if err != nil {
						return nil, actRefusal{"action-key", err.Error()}
					}
				}
			}
		}
		if reconcile && !journal.has(namespace) {
			// Never a reservation to dispatch under. No reservation in this scope with a
			// first scope recorded says nothing: the entry may have been removed, or a
			// first request may be on its way. With neither, the key has never been seen:
			// it closes, intent and close together.
			if indexed {
				return nil, refuse(refusalKeyOutcomeUnknown, "a first scope is recorded and no reservation: that cannot say whether anything was sent")
			}
			if err := journal.reserveClosed(namespace, fingerprint, scope); err != nil && !errors.Is(err, errActionRecordExists) {
				return nil, actRefusal{"action-key", err.Error()}
			}
			g.actionStepped("closed-entry")
		}
		if mayHold && !reconcile && !foreign {
			if err := journal.holdKeyIndex(first); errors.Is(err, errActionKeyFirstScope) {
				// Another scope took it just now. What this one holds stays its own.
				if !journal.has(namespace) {
					return nil, taken()
				}
				foreign = true
			} else if err != nil {
				return nil, actRefusal{"action-key", err.Error()}
			}
			g.actionStepped("index-durable")
		}
		if reconcile || foreign {
			claim, err = journal.openEntry(namespace, fingerprint, scope)
		} else {
			claim, err = journal.reserveEntry(namespace, fingerprint, scope)
		}
		if err != nil {
			return nil, actRefusal{"action-key", err.Error()}
		}
		defer claim.close()
		// What a closed key answers. A close means every earlier attempt was answered
		// as not dispatched, so it outranks what a request that lost a race to it may
		// have recorded since: a reconciling request answers as it did.
		closedKey = func() error {
			switch {
			case foreign:
				return taken()
			case reconcile:
				return g.closedAnswer(journal, claim, first, indexed, delegated)
			case delegated != nil && delegated.kind != "actor":
				return refuse(refusalActorOnly, "no evidence is retained under this key that a sender other than the run's actor can reach")
			}
			// Its maker may have died before syncing it, and this says it is so.
			if err := claim.settle(); err != nil {
				return actRefusal{"action-key", err.Error()}
			}
			return refuse(refusalKeyClosed, "a reconciling request closed this key, and nothing under it was or will be dispatched")
		}
		if !claim.made() {
			if claim.closed() {
				return nil, closedKey()
			}
			// A reconciling request that may hold the first scope holds it before it is
			// answered from anything, so a first scope is held from the first request
			// sending the member. If another took it first, what this scope holds is
			// read, and nothing closes.
			if reconcile && mayHold && !foreign {
				g.actionStepped("before-hold")
				if err := journal.holdKeyIndex(first); errors.Is(err, errActionKeyFirstScope) {
					foreign = true
				} else if err != nil {
					return nil, actRefusal{"action-key", err.Error()}
				} else {
					indexed = true
				}
			}
			// Retained evidence answers before admission: a replay, a
			// conflict or an invalid entry opens no session of its own.
			saved, readErr := claim.answer()
			if readErr == nil {
				prior, err := g.readActionResponse(saved, who, key, recovery.digest(), arguments, canonicalRequest)
				if err != nil {
					return nil, err
				}
				if prior.outcome == "response" {
					// under delivery "3", answered only once the receipt
					// it carries is acknowledged (sink_delivery_v3.go)
					if err := g.redeliverAnswered(prior.response); err != nil {
						return nil, err
					}
					return prior.response, nil
				}
				// an uncertain record's receipt is acknowledged before it is
				// reconciled, or answered as uncertain (sink_delivery_v3.go)
				if err := g.redeliverAnswered(prior.response); err != nil {
					return nil, err
				}
				// the read-back is receipted in the request's session, so a
				// label minted for it is recorded before the read-back runs
				if labelMinted {
					if sessionID, err = g.recordMinted(label, asked.value, sessionID); err != nil {
						// an earlier call of this key ran: never the answer
						// that says nothing did (store_unavailable.go)
						return nil, actRefusal{"session", err.Error()}
					}
				}
				return g.reconcileAction(sources, sessionID, platform, spec.scope, arguments, who, key, recovery, prior.response, true)
			}
			if !errors.Is(readErr, os.ErrNotExist) {
				return nil, readErr
			}
		}
		attempt, begun, err = claim.attempt()
		if errors.Is(err, errActionKeyClosed) {
			return nil, closedKey()
		}
		if err != nil {
			return nil, actRefusal{"action-key", err.Error()}
		}
		// Under another's first scope nothing new happens: no dispatch, no close.
		if foreign && !begun {
			return nil, taken()
		}
		if delegated != nil && delegated.kind != "actor" && !begun {
			return nil, refuse(refusalActorOnly, "no evidence is retained under this key that a sender other than the run's actor can reach")
		}
		// A reconciling request never reaches a dispatch. Nothing has begun, so it
		// closes the key, on the name a dispatch of this attempt would create: this
		// close or that dispatch, across processes. A marker that beat it may have
		// begun, and the key is then answered as any request finding one is.
		if reconcile && !begun {
			g.actionStepped("before-close")
			switch err := claim.closeDispatch(attempt); {
			case err == nil:
				g.actionStepped("close-marker")
				return nil, closedKey()
			case errors.Is(err, errActionKeyClosed):
				return nil, closedKey()
			case errors.Is(err, errActionDispatchClaimed):
				begun = true
			default:
				return nil, actRefusal{"action-key", err.Error()}
			}
		}
		// A marker another live instance holds, written within the bound of
		// its dispatch, is that instance's request still running there: this
		// one is answered to come back later, before anything is admitted,
		// counted, minted or sent (ADR-0086, decision 2). Nothing on the
		// filesystem kind.
		if begun {
			if err := g.actionHeldRefusal(claim, attempt, spec); err != nil {
				return nil, err
			}
		}
	}

	// The operator's publisher policy guards what would be sent now: a first
	// dispatch, a freed attempt, or an action with no key. A keyed request on a
	// key that already has state was answered from it above, or goes on to
	// record its uncertainty and read back, and sends nothing, so the policy,
	// or a record that cannot be read, never hides what a key holds.
	if !begun {
		if err := publisherRefusal(spec.publishers, platform, spec.binding); err != nil {
			return nil, actRefusal{"platform", err.Error()}
		}
		// A delegated write is admitted only under the connection grant its
		// platform names (SPEC.md §10, rule 3): with none named it is refused
		// here, before a session is admitted, the custody asked or the
		// issuing host read. The one exception is a first keyed request whose
		// leaf excludes the write, refused above as its admission refuses it
		// (that admission reads the host): it never dispatches, so it uses no
		// grant and the grant is not checked. An undelegated write is the
		// operator's own, and its platform's credentials file is all it is
		// held to.
		if delegated != nil && spec.grant == nil {
			return nil, grantRefused(refusalGrantUnknown, fmt.Sprintf("platform %s names no connection grant, and a delegated write is admitted only under one", requestText(platform)))
		}
		// A record past its age, or one another key took, is refused before
		// a session is admitted or a delegation counted (ADR-0085). Only a
		// write that would be sent is held to them: a key's retained answer,
		// or its record of an uncertain dispatch, is read above whatever the
		// record's age, and never hidden by it.
		if use != nil {
			if use.id != "" && claim == nil {
				return nil, actRefusal{"action-key", recordUseNoKey}
			}
			if err := use.holdAge(); err != nil {
				return nil, err
			}
			if err := use.holdUnusedIn(actions, claim); err != nil {
				return nil, err
			}
		}
	}
	// The store the action's receipt is written to: on the PostgreSQL kind
	// the view of the write's scope, as an acquisition's (storeFor), found
	// before anything is admitted or sent.
	actionStore := g.store
	if g.actionKind() != nil {
		if actionStore, err = g.storeFor(spec.scope); err != nil {
			return nil, err
		}
	}
	// The judgment is there. What follows is the acquisition path with an
	// action's claims: admission, the executor as a source, one receipt in
	// the session chain.
	if g.beforeAdmit != nil {
		g.beforeAdmit()
	}
	if err := g.admitActionTarget(sessionID, asked.value, spec.target); err != nil {
		if refused, isAct := err.(actRefusal); isAct && nonceFirst && nonceRaced(refused.reason, sessionID) {
			return nil, actRefusal{"session", fmt.Sprintf(refusalNonceTaken, label)}
		}
		return nil, err
	}
	// held is the session the reservation is of, released on every way out
	held := sessionID
	defer func() { g.release(held) }()

	// What the session holds for the receipt sink goes first (ADR-0049), as
	// it does for /acquire: a receipt of the session not yet acknowledged is
	// delivered again before the executor runs, and while it is not, the
	// action is refused with the fixed sentence and nothing is sent.
	if err := g.redeliver(sessionID); err != nil {
		return nil, err
	}

	var result value
	// A dispatch marker without its not-dispatched answer: the mutation may
	// have been sent, so it is recorded as uncertain and never sent again.
	uncertain := begun
	// Whether this request's own dispatch left the key uncertain, as against
	// one it found so: a dispatch marker without its answer, or an attempt
	// another request claimed first. Only its own may answer the uncertain
	// record to a link the read-back's scope excludes (SPEC.md §11.8).
	dispatched := false
	// Under a delegation the dispatch is admitted here, immediately before it
	// (SPEC.md §11.5), and the admission is recorded in the dispatch marker; a
	// marker found without its answer carries the admission it was made under.
	//
	// The receipt is the dispatch's: a receipt minted for a marker found
	// without its answer names, as the requester's tokenDigest, the credential
	// that dispatched, which the marker records, never the token of the
	// request that found it. That request is named by the read-back's
	// reconciler (SPEC.md §11.7).
	var delegationMember *vObject
	minted := who
	fromMarker := func() error {
		member, digest, err := claim.dispatchDelegation(attempt)
		if err != nil {
			return err
		}
		delegationMember = member
		minted = &caller{issuer: who.issuer, subject: who.subject, tokenDigest: digest, delegated: who.delegated}
		return nil
	}
	if delegated != nil {
		if uncertain {
			if err = fromMarker(); err != nil {
				return nil, actRefusal{"action-key", err.Error()}
			}
		} else {
			// The platform's connection grant (SPEC.md §10, rule 3), in two
			// parts around the counting admission. Its state first: a grant
			// that is not live is refused before the issuing host is read,
			// so it consumes none of the delegation's budget. A write the
			// chain's own scope check refuses (one with no key, or one whose
			// key holds a reservation in its scope, which the key lookup did
			// not refuse above) is not asked about the grant: the admission
			// reports out-of-scope, as for /acquire.
			credential := delegated.credential
			if credential == nil || credential.chain.scopeRefusal(g.authority, source, tool, spec.effects[tool]) == nil {
				if refusal := g.askCustody(spec.grant, grantCheck); refusal != nil {
					g.abandonUnminted(sessionID)
					return nil, refusal
				}
			}
			member, refusal := g.delegation.admitDelegated(delegated, delegatedCall{source: source, tool: tool, effect: spec.effects[tool], count: true, version: spec.versions[tool]})
			if refusal != nil {
				g.abandonUnminted(sessionID)
				return nil, refusal
			}
			// Its use, the owner read included, once the admission answers
			// admit (RFC 0030 §2): a call steps 0 to 12 refuse reports that
			// refusal, and a call refused here is not dispatched and leaves
			// its counted budget used, which fails closed.
			if refusal := g.askCustody(spec.grant, grantAdmit); refusal != nil {
				g.abandonUnminted(sessionID)
				return nil, refusal
			}
			delegationMember = member
		}
	}
	// The action admitted, a label minted for it is recorded before the
	// dispatch is claimed or anything is sent or minted, as an acquisition
	// records one (acquireWithScope). Where another request recorded the
	// label first, the action is admitted into the session the label names
	// instead: the minted session's directory and reservation given up,
	// and the session the label names judged, reserved and delivered for.
	if labelMinted {
		recorded, err := g.recordMinted(label, asked.value, sessionID)
		if err != nil {
			g.abandonUnminted(sessionID)
			return nil, sessionStepRefusal(err)
		}
		if recorded != sessionID {
			g.abandonUnminted(sessionID)
			g.release(held)
			held, sessionID = "", recorded
			if refused := g.sessionOpenRefusal(sessionID, asked.value); refused != nil {
				return nil, refused
			}
			if err := g.admitActionTarget(sessionID, asked.value, spec.target); err != nil {
				return nil, err
			}
			held = sessionID
			if err := g.redeliver(sessionID); err != nil {
				return nil, err
			}
		}
	}
	if claim != nil && !uncertain {
		credential := ""
		if delegated != nil {
			credential = delegated.credential.digest
		}
		// On the PostgreSQL kind no dispatch is claimed once the database was
		// found gone back since admission (#740): its receipt would be refused.
		if refused := g.actionWentBackRefusal(); refused != nil {
			g.abandonUnminted(sessionID)
			return nil, refused
		}
		// A single-use record is taken for the key just before its dispatch
		// marker (ADR-0085): a write refused before here takes nothing, and
		// no marker is ever written without the take before it.
		var takeRefused recordTakeRefused
		if err = claim.claimDispatchTaking(attempt, delegationMember, credential, use); errors.As(err, &takeRefused) {
			g.abandonUnminted(sessionID)
			return nil, takeRefused.err
		} else if errors.Is(err, errActionKeyClosed) {
			// A reconciling request closed the key after this one read it: nothing
			// was sent, and nothing will be under this key.
			g.abandonUnminted(sessionID)
			return nil, closedKey()
		} else if errors.Is(err, errActionDispatchClaimed) {
			// Another request claimed this attempt first. On the PostgreSQL
			// kind that is another instance's, whose request is answered as
			// one found running there before admission is (ADR-0086,
			// decision 2); the session this one was admitted into is given up.
			if refusal := g.actionHeldRefusal(claim, attempt, spec); refusal != nil {
				g.abandonUnminted(sessionID)
				return nil, refusal
			}
			uncertain = true
			// Another request claimed this attempt: the admission and the
			// credential recorded are the ones it dispatched under.
			if delegated != nil {
				if err = fromMarker(); err != nil {
					return nil, actRefusal{"action-key", err.Error()}
				}
			}
		} else if err != nil {
			return nil, actRefusal{"action-key", err.Error()}
		} else if use != nil && use.id != "" {
			if err := recordUseCrash("dispatch-marked"); err != nil {
				return nil, err
			}
		}
	}
	// About to record uncertainty for a marker found: that marker may have been
	// answered since, and the key closed after it. Then nothing was sent, and this
	// request has nothing to record.
	if uncertain && claim != nil && claim.closed() {
		g.abandonUnminted(sessionID)
		return nil, closedKey()
	}
	// The call reference (ADR-0060): carried by the receipt only when this
	// request sends it. An attempt another request claimed was dispatched
	// by that one, under a reference this one never saw, and its uncertain
	// receipt names none.
	callRef := ""
	if !uncertain {
		var runSpec sourceSpec
		if runSpec, callRef, err = withCallReference(spec, sessionID); err != nil {
			if claim != nil {
				if releaseErr := claim.releaseDispatch(attempt, err.Error()); releaseErr != nil {
					return nil, actRefusal{"action-key", releaseErr.Error()}
				}
			}
			g.abandonUnminted(sessionID)
			return nil, err
		}
		dispatched = true
		result, _, _, err = g.runSource(source, runSpec, canonicalRequest)
		if err == nil {
			_, err = readEnvelope(result, "mcp")
		}
		if err != nil {
			if claim == nil {
				return nil, err
			}
			// The write program was never started: nothing was sent, and once
			// that is answered durably the key's next attempt is free.
			var notStarted *sourceNotStarted
			if errors.As(err, &notStarted) && claim.releaseDispatch(attempt, err.Error()) == nil {
				g.abandonUnminted(sessionID)
				return nil, fmt.Errorf("action-not-dispatched: nothing was sent, and the same request may be retried under the same key: %w", err)
			}
			uncertain = true
		}
	}
	if uncertain {
		result, err = g.uncertainActionEnvelope()
		if err != nil {
			return nil, err
		}
	}
	// Under delivery "3" the action receipt is held for the sink in the hold
	// that publishes it, at its index, and delivered once the lock is
	// released (ADR-0059 section 9).
	var forwarding *forwardQueue
	var actionIndex int64
	out, err := func() (map[string]any, error) {
		// The acquisition's shape (ADR-0087): the session's receipt lock is
		// held throughout, then g.mu to read the chain head and build, let go
		// across the durable part and taken again to publish. Lock order: the
		// session's lock, then g.mu; the ring's mutex and the store's pool
		// only inside the durable part, never waiting for g.mu.
		unlock := g.receiptLocks.lock(sessionID)
		defer unlock()

		adapterEnvelope, err := parseEnvelope(result)
		if err != nil {
			return nil, fmt.Errorf("source %s: the executor's result is not an envelope: %v", source, err)
		}
		result = adapterEnvelope.result
		var resultOut any
		if err := json.Unmarshal(canon(result), &resultOut); err != nil {
			return nil, fmt.Errorf("source %s: the result cannot be returned: %v", source, err)
		}
		// retained before the chain head is read, under the session's lock
		// alone: content-addressed, and held by the write (ADR-0072 §2)
		resultDigest, err := actionStore.retain(canon(result))
		if err != nil {
			return nil, err
		}

		g.mu.Lock()
		locked := true
		defer func() {
			if locked {
				g.mu.Unlock()
			}
		}()
		// the reservation keeps the session's entry, and refuses its seal,
		// until the call ends (admitActionTarget, release)
		state := g.sessions[sessionID]

		servedAt := nowStamp()
		argsSalt, err := newSalt()
		if err != nil {
			return nil, err
		}
		requestSalt, err := newSalt()
		if err != nil {
			return nil, err
		}
		// the session's scope salt (ADR-0042), carried beside scope on a
		// scoped action's receipt as on its session's acquisitions
		scopeSalt := ""
		if spec.scope != "" {
			if scopeSalt, err = scopeSaltOf(state); err != nil {
				return nil, err
			}
		}

		action := actionClaims(minted, decision, exact, cites, policy, approvals, approvalsResolved, spec, tool)
		if claim != nil {
			delivery := newObject()
			delivery.set("key", vString(key))
			delivery.set("contract", vString(recovery.digest()))
			outcome := "response"
			if uncertain {
				outcome = "uncertain"
			}
			delivery.set("outcome", vString(outcome))
			action.set("delivery", delivery)
		}
		// The witness the configuration names for the trail of the record
		// found, read from the bytes whose digest matched (ADR-0014): absent
		// when the record is no runtime evaluation record of a trail, or the
		// configuration names no witness for its trail.
		var witness *vObject
		if len(g.witnessedBy) > 0 {
			witness = g.witnessMember(recordTrail(recorded))
		}
		action.set("request", vString(commitmentOver(requestSalt, "request:", canonicalRequest)))
		for _, name := range []string{"adapter", "observedAt"} {
			v, _ := adapterEnvelope.acquisition.get(name)
			action.set(name, v)
		}
		core := buildReceipt(receiptInput{
			version: receiptVersion3, sessionID: sessionID, callIndex: state.index, prevSignature: state.prev,
			source: source, resultDigest: resultDigest, servedAt: servedAt, authority: g.authority,
			arguments: canon(arguments), argumentsSalt: argsSalt,
			who: minted, witness: witness, kind: "action", detail: action, delegation: delegationMember,
			scope: spec.scope, scopeSalt: scopeSalt, callRef: callRef,
		})

		// The receipt's write holds the payload just retained and the
		// sessions it cites (ADR-0072 §2): a payload removed between the
		// put and the write is retained again; a cited session removed
		// while the call ran fails the write.
		cited := make([]string, 0, len(cites))
		for _, c := range cites {
			cited = append(cited, c.sessionID)
		}
		retainAgain := func() error {
			again, err := actionStore.retain(canon(result))
			if err != nil {
				return err
			}
			if again != resultDigest {
				return errors.New("the payload was kept under a digest other than the one its receipt names")
			}
			return nil
		}
		// the durable part under the session's lock alone, as the
		// acquisition's
		locked = false
		g.mu.Unlock()
		if g.beforeActStamp != nil {
			g.beforeActStamp()
		}
		// written as every receipt is (writeReceipt): a failure marks the
		// session for no hand-over record, and one that does not follow the
		// store stops the session at this instance, under the lock taken
		// again
		stored, signature, _, err := g.writeReceipt(actionStore, sessionID, state, core, nil, receiptHolds{payload: resultDigest, retain: retainAgain, cites: cited}, func() {
			if !locked {
				g.mu.Lock()
				locked = true
			}
		})
		if err != nil {
			return nil, err
		}
		if g.forwarder != nil && g.forwarder.v3 {
			if state.forward == nil {
				state.forward = newForwardQueue()
			}
			actionIndex = state.index
			state.forward.add(g.forwarder.heldAction(actionIndex, stored))
			forwarding = state.forward
		}
		state.index++
		state.prev = signature
		g.mu.Unlock()
		locked = false

		var receiptOut any
		if err := json.Unmarshal(canon(stored), &receiptOut); err != nil {
			return nil, err
		}
		return map[string]any{
			"result":  resultOut,
			"receipt": receiptOut,
			"salts":   map[string]any{"args": hex.EncodeToString(argsSalt), "request": hex.EncodeToString(requestSalt)},
		}, nil
	}()
	if err != nil {
		return nil, err
	}
	if claim != nil {
		// The record cites the receipt just stamped, and the store made its
		// entries durable only as far as it could: make them so first, or the
		// record may outlive the receipt it cites (#352 L4). On failure the
		// record is not written, and the dispatch marker keeps the key
		// uncertain: a retry reads back and never sends again.
		//
		// Whole or not at all: a partial record would refuse the key for good, and
		// a record that is not there leaves the dispatch marker unanswered, which
		// reads back and never sends again (#352 L4).
		if err = claim.recordAnswer(sessionID, out); err != nil {
			return nil, err
		}
	}
	if forwarding != nil {
		// Delivered under the session's admission, outside the gateway's
		// lock, and after the key's evidence is published: the write has
		// happened, so an action receipt not acknowledged is refused with
		// the action's own sentence, held, and the same key answers it from
		// that evidence once it is acknowledged, never running the write
		// again (redeliverAnswered).
		if err := g.forwarder.deliver(g.forwardingContext(), forwarding, actionIndex); err != nil {
			return nil, actionReceiptNotForwarded{keyed: key != ""}
		}
	}
	if claim != nil && uncertain {
		return g.reconcileAction(sources, sessionID, platform, spec.scope, arguments, who, key, recovery, out, !dispatched)
	}
	return out, nil
}

// sessionOpen is why an action may not be minted into a session, or "":
// the session is sealed in the registry on disk -- the one record of a seal,
// which this process wrote if it sealed the session itself, and which an
// earlier process wrote otherwise -- or it has receipts on disk that this
// process did not mint: it predates this engine's start, and its chain
// cannot be continued from an empty memory, so a restart never lets an
// action into a session the store already holds. Admission's own recheck
// under the lock holds the in-memory state against a seal that lands
// between here and the spawn. /acquire consults the registry's seals for a
// session it does not hold (sealedElsewhere) and then the store: a session
// holding receipts this process did not mint is refused before its source
// runs (leftInStore), and one whose directory holds none is taken up, never
// as an action's; an action is held to the disk whatever it holds, since a
// write that ran and could not be receipted is the one outcome this design
// exists to refuse.
func (g *gatewayService) sessionOpen(sessionID, scope string) string {
	refused := g.sessionOpenRefusal(sessionID, scope)
	if reason, isAct := refused.(actRefusal); isAct {
		return reason.reason
	}
	if refused != nil {
		return refused.Error()
	}
	return ""
}

// sessionOpenRefusal is sessionOpen's judgment as the session step answers
// it: the step's refusal with its sentence, or, on the PostgreSQL kind, the
// 409 of a session another live instance holds (sessionInStore).
func (g *gatewayService) sessionOpenRefusal(sessionID, scope string) error {
	// A session this process holds of another scope than the action's is
	// answered with ADR-0036's sentence before its seal is looked up, so the
	// answer says nothing of the state of a session of another scope
	// identifier, or of none (ADR-0054, §6). A seal of a session this process
	// does not hold is said to be one to every caller, as /seal says it: the
	// registry serves every seal (ADR-0037, decision 3).
	g.mu.Lock()
	state, seen := g.sessions[sessionID]
	other := seen && state.scope != scope
	g.mu.Unlock()
	if other {
		return actRefusal{"session", fmt.Sprintf(refusalActionInScope, sessionID)}
	}
	if seals, err := g.engineSeals(); err != nil {
		return actRefusal{"session", registryRefusal(err)}
	} else if _, sealed := seals[sessionID]; sealed {
		return actRefusal{"session", "session is sealed in the registry: " + sessionID}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sessionMintedHere(sessionID, scope)
}

// sessionMintedHere is why a session is not one this process may continue,
// or "": under the lock, a session this process knows is one it owns only
// if it found the store empty there when it first admitted into it -- a
// receipt count says nothing, since a read can take up an old session's
// directory that holds no receipt and count from there; a session it does
// not know must have nothing in the store either. An entry there of any
// kind (a directory, a link, a file) is a session this engine did not mint;
// a lookup that fails for any reason but absence is refused as such, never
// taken for absence, since a dangling link reports absent to a stat that
// follows it.
// Called by the session step and again by admission, so a reservation made
// between the two changes nothing. Its refusal is the session step's
// (actRefusal), or on the PostgreSQL kind the 409 of a session another live
// instance holds (sessionInStore).
func (g *gatewayService) sessionMintedHere(sessionID, scope string) error {
	if state, seen := g.sessions[sessionID]; seen && state.scope != scope {
		return actRefusal{"session", fmt.Sprintf(refusalActionInScope, sessionID)}
	}
	// a session whose directory this process's own receipt step made, its
	// receipt not yet published, is as one it created (madeMidStamp)
	state, known := g.sessions[sessionID]
	if known && (state.created || state.madeMidStamp()) {
		return nil
	}
	// on the PostgreSQL kind the session's series, of any scope
	if k := g.actionKind(); k != nil {
		return g.sessionInStore(k, sessionID, scope, known)
	}
	// Known but not made by this process -- an old directory holding no
	// receipt that a read took up, or one reserved with nothing minted yet
	// -- or not known at all: the store says whether something is there,
	// and anything is a refusal.
	_, err := os.Lstat(filepath.Join(g.storeRoot, "receipts", sessionID))
	switch {
	case err == nil:
		return actRefusal{"session", "session " + sessionID + " exists in the store as something this engine did not mint; it predates this start, and an action opens a session of its own"}
	case errors.Is(err, fs.ErrNotExist):
		return nil
	default:
		return actRefusal{"session", "session " + sessionID + " could not be looked up in the store"}
	}
}

// admitAction reserves an action against a session as admit reserves a
// read, and under the same lock judges the seal and takes the session's
// directory for this process, by Mkdir, before any executor runs: two makers
// cannot both succeed, so a session another process put there since the
// session step -- or one this process only reserved, or one it continued
// without making -- is refused here, not found at the stamp after the
// write. The session step's earlier judgment (sessionMintedHere) is the
// same judgment made before the evidence is read, so the answer names the
// session rather than a later step; this is the one that holds.
func (g *gatewayService) admitAction(sessionID, scope string) error {
	return g.admitActionTarget(sessionID, scope, nil)
}

func (g *gatewayService) admitActionTarget(sessionID, scope string, target *scopeTarget) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	// the gate first, before any directory is made: a closed signer admits
	// no action, nor a draining one an action into a session it does not
	// hold open
	if refused := g.gateRefusal(sessionID); refused != nil {
		return refused
	}
	// nor, once the database was found gone back, any action (#740)
	if refused := g.kindWentBackRefusal(); refused != nil {
		return refused
	}
	state, seen := g.sessions[sessionID]
	if !seen {
		// opened now, as /acquire opens one: a session opened after its
		// scope's removal is not sealed within the grace (ADR-0078 §4)
		state = &sessionState{scope: scope, target: target, opened: time.Now()}
		g.sessions[sessionID] = state
	}
	if state.sealed {
		return actRefusal{"session", "session is sealed: " + sessionID}
	}
	if refused := g.handedOverRefusal(state); refused != nil {
		return refused
	}
	// a session stopped at this instance at a receipt's write that did not
	// follow the store runs no action more (writeReceipt)
	if refused := wentBackRefusal(sessionID, state); refused != nil {
		return refused
	}
	// a session holds the receipts of one scope identifier, or of none, and
	// an action is of its session's scope (ADR-0036, ADR-0054)
	if state.scope != scope || state.target != target {
		return actRefusal{"session", fmt.Sprintf(refusalActionInScope, sessionID)}
	}
	// on the PostgreSQL kind the series is made, or found this instance's
	// own, as the filesystem kind's Mkdir makes the directory
	if k := g.actionKind(); k != nil && !state.created {
		if refused := g.admitActionSeries(k, sessionID, scope, seen, state); refused != nil {
			return refused
		}
	}
	if !state.created {
		err := os.Mkdir(filepath.Join(g.storeRoot, "receipts", sessionID), 0o755)
		switch {
		case err == nil:
			state.created = true
		case errors.Is(err, fs.ErrExist) && state.madeMidStamp():
			// made by this process's receipt step in its durable part, its
			// receipt not yet published: this process's own, as the
			// session is once that step publishes it, and as it would be
			// had this admission made it first and the stamp found it
			state.created = true
		case errors.Is(err, fs.ErrExist):
			if state.index == 0 && state.inFlight == 0 {
				delete(g.sessions, sessionID)
			}
			return actRefusal{"session", "session " + sessionID + " exists in the store as something this engine did not mint; it predates this start, and an action opens a session of its own"}
		default:
			if state.index == 0 && state.inFlight == 0 {
				delete(g.sessions, sessionID)
			}
			return actRefusal{"session", "session " + sessionID + " could not be made in the store"}
		}
	}
	state.inFlight++
	g.gate.admitLocked()
	return nil
}

// abandonUnminted removes the session directory admission made for an
// action that minted nothing and was never sent (action-not-dispatched), so
// the store keeps no empty, unsealed session for it. Only while this request
// is the session's one admission and nothing was minted in it; a directory
// that is not empty is left as it is.
func (g *gatewayService) abandonUnminted(sessionID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	state, seen := g.sessions[sessionID]
	if !seen || !state.created || state.sealed || state.index != 0 || state.inFlight != 1 {
		return
	}
	// a series is never removed by an instance: it is left empty, held by
	// this one, and found its own again by its next admission here
	if g.actionKind() != nil {
		state.created = false
		return
	}
	if os.Remove(filepath.Join(g.storeRoot, "receipts", sessionID)) == nil {
		state.created = false
	}
}

// narrowTools is the write source started for one tool: the adapter's
// allowlist is that tool, so a server offering more cannot be asked for
// more, whatever the binding names.
func narrowTools(spec sourceSpec, tool string) sourceSpec {
	argv := make([]string, 0, len(spec.argv))
	own := true
	for _, arg := range spec.argv {
		if arg == "--" {
			// What follows is the server's own command line, the binding's
			// to state and not this engine's to rewrite.
			own = false
		}
		if own && strings.HasPrefix(arg, "--tools=") {
			arg = "--tools=" + tool
		}
		argv = append(argv, arg)
	}
	narrowed := spec
	narrowed.argv = argv
	narrowed.tools = []string{tool}
	return narrowed
}

// parseMember reads one required member of the request body, at its own
// step of the ladder: absent is a refusal there, as unparseable is.
func parseMember(name string, raw json.RawMessage) (value, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%s is required", name)
	}
	parsed, err := parseJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", name, err)
	}
	return parsed, nil
}

// parseString is a member of the request that must be a JSON string, read
// at the step that uses it.
func parseString(name string, raw json.RawMessage) (string, error) {
	parsed, err := parseMember(name, raw)
	if err != nil {
		return "", err
	}
	s, ok := parsed.(vString)
	if !ok {
		return "", fmt.Errorf("%s must be a JSON string", name)
	}
	return string(s), nil
}

// identityObject is a token identity as a receipt names it.
func identityObject(who *caller) *vObject {
	identity := newObject()
	identity.set("issuer", vString(who.issuer))
	identity.set("subject", vString(who.subject))
	identity.set("tokenDigest", vString(who.tokenDigest))
	return identity
}

type decision struct {
	recordDigest string
	packDigest   string
}

// parseDecision holds the requester's decision claim to its shape: an
// object of exactly recordDigest and packDigest, each a digest.
func parseDecision(v value) (decision, error) {
	obj, err := requireObject(v, "decision")
	if err != nil {
		return decision{}, err
	}
	if err := exactlyMembers(obj, map[string]bool{"recordDigest": true, "packDigest": true}, "decision"); err != nil {
		return decision{}, err
	}
	var d decision
	for name, into := range map[string]*string{"recordDigest": &d.recordDigest, "packDigest": &d.packDigest} {
		s, ok := memberString(obj, name)
		if !ok || !isDigest(s) {
			return decision{}, fmt.Errorf("decision.%s must be \"sha256:\" followed by 64 lowercase hex characters", name)
		}
		*into = s
	}
	return d, nil
}

// resolveCitation is why one citation does not resolve in this engine's
// store, or "" when it does: by §4 step 5's rule -- the session directory
// named exactly, the file stem named exactly, the signature the same string
// -- and, beyond what verify reads of a cited receipt, the receipt itself
// passing the ladder under a key this engine's own reading of its registry
// reached (SPEC.md §3b) -- its own, or one it rotated from -- since an
// action that relied on a receipt this engine would not stand behind relied
// on nothing. The artifact step reads the store's removal records, as
// verify does (SPEC.md §1.3a): a receipt whose call kept no payload, or
// whose payload a record says was removed, resolves, and the action reads
// no cited payload; one whose bytes are gone with no record does not.
func (g *gatewayService) resolveCitation(c citation, keys []reachedKey) string {
	removals, err := g.actionRemovals(keys)
	if err != nil {
		return "the store's removal records cannot be read"
	}
	return g.resolveCitationWith(c, keys, removals, scopeReach{every: true}, requestedScope{})
}

// resolveCitationWith is resolveCitation under removal records already
// read, for a caller of this reach: a request citing many receipts reads
// the file once. A caller that does not reach every source is held to the
// scope of the cited session before anything else of it is read, so its
// receipt count and its signatures are never compared for a session of a
// scope identifier the caller does not reach: such a session, one whose
// scope the store cannot say, and one holding no receipt are each "no such
// session", the answer for a session the store does not hold -- and so is
// a cited receipt whose own scope the caller does not reach, read before
// it is checked.
func (g *gatewayService) resolveCitationWith(c citation, keys []reachedKey, removals map[string][]removalRecord, reach scopeReach, within requestedScope) string {
	// A scoped action cites receipts of its own scope alone (ADR-0054, step
	// 15): another scope's, or none's, is a session this engine does not hold
	// for it, since its ids and signatures would be carried into the action
	// scope's export, where they cannot resolve.
	if within.named {
		if held, scope, known := g.storedScope(c.sessionID); !held || !known || scope != within.value {
			return "no such session"
		}
	}
	if !reach.every {
		if held, scope, known := g.storedScope(c.sessionID); !held || !known || !reach.holds(scope) {
			return "no such session"
		}
	}
	if k := g.actionKind(); k != nil {
		return g.resolveCitationOnKind(k, c, keys, removals, reach, within)
	}
	sessions, err := os.ReadDir(filepath.Join(g.storeRoot, "receipts"))
	if err != nil {
		return "the store's receipts cannot be listed"
	}
	if !dirEntryNamed(sessions, c.sessionID, true) {
		return "no such session"
	}
	fileName := strconv.FormatInt(c.callIndex, 10) + ".json"
	files, err := os.ReadDir(filepath.Join(g.storeRoot, "receipts", c.sessionID))
	if err != nil {
		return "the session's receipts cannot be listed"
	}
	if !dirEntryNamed(files, fileName, false) {
		return "no such receipt"
	}
	data, err := os.ReadFile(filepath.Join(g.storeRoot, "receipts", c.sessionID, fileName))
	if err != nil {
		return "the receipt cannot be read"
	}
	if !reach.every {
		if scope, known := receiptScope(data); !known || !reach.holds(scope) {
			return "no such session"
		}
	}
	if within.named {
		if scope, known := receiptScope(data); !known || scope != within.value {
			return "no such session"
		}
	}
	r, status, err := checkReceiptWith(data, g.storeRoot, c.sessionID, fileName, g.authority, keys, &retention{removals: removals})
	if err != nil {
		return "the receipt cannot be read"
	}
	if status != "ok" {
		return "the receipt does not verify under this engine's keys (" + status + ")"
	}
	if r.signature != c.signature {
		return "the signature is not the receipt's"
	}
	return ""
}

// reachedKeys are the keys the engine's own reading of its registry reached
// (SPEC.md §3b): its own last, each key it rotated from before it.
func (g *gatewayService) reachedKeys() ([]reachedKey, error) {
	if g.kind != nil {
		var keys []reachedKey
		err := g.kindRegistryRead(func(w *registryWalk) { keys = slices.Clone(w.keys) })
		return keys, err
	}
	data, err := readRegistryOf(g.regPath, true)
	if err != nil {
		return nil, err
	}
	w, err := engineWalk(data, g.ownHeld())
	if err != nil {
		return nil, err
	}
	return w.keys, nil
}

// dirEntryNamed reports whether an enumerated entry has exactly this name,
// compared as strings and never by asking the filesystem, so a filesystem
// that folds case or normalises names resolves nothing the listing did not.
func dirEntryNamed(entries []os.DirEntry, name string, dir bool) bool {
	for _, e := range entries {
		if e.Name() == name && e.IsDir() == dir {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

var errNoRequester = errors.New("an action needs an authenticated requester")
