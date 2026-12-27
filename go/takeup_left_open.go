package main

// The take-up of a session left open by an ended instance (ADR-0088; SPEC.md
// §3h, "The take-up line of a session left open"), from engine version 69
// with storage.handOver on, on the PostgreSQL kind in the several-instances
// mode. A session whose holder's row of the start lease has ended, and that
// no loadable hand-over record, take-up line or seal names, was refused as
// left open (takeup.go, step 3). It is now taken up where every step holds,
// steps 1 to 3 being takeup.go's own and a step that fails refusing with
// nothing written:
//
//  4. no record is read: nothing of the holder table is trusted beyond step
//     1's settled turn;
//  5. the chain: a session of a scope identifier, served here, whose every
//     receipt from index 0 to the store's last one is read in one snapshot
//     and is whole by the verifier's own ladder (verifySessionRead: each
//     signature, each status, in sequence from 0, each chained to the one
//     before), of the call's scope alone with one salt; within the
//     operation's bound (storage.operationSeconds) from the read's start;
//  6. the signed take-up line of a session left open, stating that count,
//     the head the chain ends at and the scope digest, appended under the
//     registry's lock by appendTakeup, which holds steps 2 and 3 again: no
//     line names the session still;
//  7. the turn, by claimTakeUp: the holder's row held again, the holding,
//     the count and the head read again and unchanged, and this instance
//     inserted at the series' next turn.
//
// From then the session is held in memory at that count and head. The ended
// instance writes nothing after: its row has ended, so its fence refuses
// every write, and every chained write of version 69 also reads the series'
// latest turn (pgSeriesTurnHeld), which is no longer its own.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// refusalLeftOpenTakeupUnknown is refusalTakeupUnknown's answer for a
// session left open: the instance does not hold the session, and signs
// nothing in it.
const refusalLeftOpenTakeupUnknown = "session %s was left open by an instance that has ended, and this instance's take-up of it could not be recorded, or whether it was is not known; nothing was admitted, and this instance does not continue the session"

// takeupLeftOpenLine is the signed take-up line of a session left open
// (SPEC.md §3h) of sessionID, whose chain the instance holder verified whole
// to count receipts ending at head, of the scope scopeDigest names, taken up
// at takenUpAt and signed by key, the key that signs seals: exactly its
// members, alg where the key is a P-256 key, the signature over the line's
// own prefix. What no verifier would load is not made.
func takeupLeftOpenLine(key *signingKey, sessionID string, count int64, head, scopeDigest, holder, takenUpAt string) (*vObject, error) {
	if requireSession(sessionID) != nil || count < 1 || count > maxSafeInteger || !isLowerHexOfLen(head, 128) ||
		!isDigest(scopeDigest) || holder == "" || !witnessTimeForm.MatchString(takenUpAt) {
		return nil, errors.New("a take-up line of a session left open names the session, its count from 1 to 2^53-1, its head in lowercase hexadecimal, its scope digest, its instance and a time YYYY-MM-DDThh:mm:ssZ")
	}
	line := newObject()
	line.set("count", vInt(count))
	line.set("headSignature", vString(head))
	line.set("holderDigest", vString(handoverHolderDigest(holder, sessionID)))
	line.set("keyId", vString(key.keyID))
	line.set("kind", vString(takeupLeftOpenKind))
	line.set("scopeDigest", vString(scopeDigest))
	line.set("sessionId", vString(sessionID))
	line.set("takenUpAt", vString(takenUpAt))
	line.set("takeupVersion", vString("1"))
	setAlg(line, "alg", key.alg)
	signature, err := key.signVerified(signedOver(takeupLeftOpenContext, line))
	if err != nil {
		return nil, err
	}
	line.set("signature", vString(hex.EncodeToString(signature)))
	return line, nil
}

// leftOpenChain is step 5's judgment of a session left open as read
// (result): whole by the verifier's ladder, in sequence from index 0 and
// chained; at least one receipt; every receipt of the call's scope, with
// one salt. It answers the count, the head (the signature of the receipt at
// count - 1), the scope digest over the scope and salt, and the salt; or why
// the chain refuses.
func leftOpenChain(sessionID, scope string, result *sessionResult) (count int64, head, scopeDigest, salt, why string) {
	switch {
	case !result.whole:
		return 0, "", "", "", "the session's receipts are not whole by the verifier's ladder from index 0 to the store's last"
	case result.count < 1 || result.count > maxSafeInteger:
		return 0, "", "", "", "the session holds no receipt to continue from"
	case result.noScope || len(result.scopes) != 1:
		return 0, "", "", "", "the session's receipts are not of one scope with one salt"
	}
	head = result.signatures[strconv.FormatInt(result.count-1, 10)]
	if !isLowerHexOfLen(head, 128) {
		return 0, "", "", "", "the receipt at the store's last index carries no signature to continue from"
	}
	for held := range result.scopes {
		if held.scope != scope || !isScopeSalt(held.salt) {
			return 0, "", "", "", "the session's scope is not the call's, or its salt is not a salt"
		}
		salt = held.salt
	}
	return result.count, head, saltedScopeDigest(sessionID, scope, salt), salt, ""
}

// leftOpenRefusalKey is the key a refusal of a session left open's chain is
// remembered by (takeupRefusals): the session and the call's scope, no
// record being there to name it.
func leftOpenRefusalKey(sessionID, scope string) takeupRefusalKey {
	return takeupRefusalKey{session: sessionID, line: -1, scope: scope}
}

// takeUpLeftOpen is steps 4 to 7 of a take-up of a session no loadable line
// names (above), once steps 1 to 3 held: h is step 1's settled holding and
// at what steps 2 and 3 read. It answers the session held in memory, at the
// chain's count and head, or the refusal, with nothing held; or, under the
// gateway's lock, the takeupPending of step 5's read and verification of the
// chain, which are made with the lock let go, steps 6 and 7 following under
// it again (takingUp, #792). refuse, unread and elsewhere are takeUp's
// answers.
//
// The read and the verification end within storage.operationSeconds of the
// read's start (ADR-0088 §6): each transaction of the read ends there at the
// latest, and the bound is checked before each statement and each receipt's
// check (takeupWithin), so a chain whose read or verification passes it
// ends near it, refused as one that ended past it is.
func (g *gatewayService) takeUpLeftOpen(sessionID, scope string, h *takeUpHolding, at takeupReading, refuse func(int, string) error, unread func(int, error) error, elsewhere func(int, seriesClaim, string, string) error) (*sessionState, error) {
	t := g.taker
	me := g.claimer.instanceName()
	// 4. no record, so nothing of the holder table beyond step 1's turn
	// 5. the chain
	if scope == "" {
		// not settled whether a session of no scope may be taken up without
		// a record (ADR-0088, open point 1): refused
		return nil, refuse(5, "a session of no scope is taken up only from a hand-over record")
	}
	if g.scoped[scope] == nil {
		return nil, refuse(5, "no source in force serves the session's scope")
	}
	remembered := leftOpenRefusalKey(sessionID, scope)
	if why := g.takeupRefused.refused(remembered, takeupClock()); why != "" {
		return nil, refuse(5, "remembered for this session, the rows not read again: "+why)
	}
	// read and verified with the gateway's lock let go: what read uses is
	// its own, fixed here
	authority := g.authority
	bound := t.operationBound()
	read := func() (*takeupChain, error) {
		started := takeupClock()
		by := time.Time{}
		if bound > 0 {
			by = started.Add(bound)
		}
		// a chain whose read and verification do not end within the
		// operation's bound is not taken up; the refusal is remembered as
		// one of rows not whole is, and nothing is written
		late := func(why string) error {
			g.takeupRefused.remember(remembered, why, takeupClock().Add(takeupNotWholeFor))
			return refuse(5, why)
		}
		cut := func(err error) bool { return errors.Is(err, errTakeupBound) || takeupPassed(by) }
		reading, ret, refusal, err := t.readTakeUp(sessionID, scope, at.keys, by)
		switch {
		case err != nil && cut(err):
			return nil, late("the chain was not read and verified within storage.operationSeconds")
		case err != nil:
			return nil, unread(5, err)
		case refusal != "":
			return nil, refuse(5, refusal)
		}
		result, err := verifySessionRead(sessionID, authority, at.keys, ret, takeupReadingBy(reading, by))
		switch {
		case err != nil && cut(err):
			return nil, late("the chain was not read and verified within storage.operationSeconds")
		case err != nil:
			return nil, unread(5, err)
		}
		count, head, scopeDigest, salt, why := leftOpenChain(sessionID, scope, result)
		if why != "" {
			until := time.Time{}
			if !result.whole {
				until = takeupClock().Add(takeupNotWholeFor)
			}
			g.takeupRefused.remember(remembered, why, until)
			return nil, refuse(5, why)
		}
		if bound > 0 && takeupClock().Sub(started) > bound {
			return nil, late(fmt.Sprintf("the chain of %d receipts was not read and verified within storage.operationSeconds", count))
		}
		return &takeupChain{count: count, head: head, scopeDigest: scopeDigest, salt: salt}, nil
	}
	// steps 6 and 7, under the gateway's lock again, from the chain as read
	finish := func(chain *takeupChain) (*sessionState, error) {
		count, head := chain.count, chain.head
		// 6. the take-up line, before anything else is written: the append
		// holds steps 2 and 3 again, so no line names the session still
		if takeupBeforeAppend != nil {
			takeupBeforeAppend()
		}
		if _, err := g.registry.appendTakeup(sessionID, scope, at, func(key *signingKey) (*vObject, error) {
			return takeupLeftOpenLine(key, sessionID, count, head, chain.scopeDigest, me, takeupStamp())
		}); err != nil {
			switch {
			case errors.Is(err, errTakeupStopped):
				return nil, refuse(6, takeupWalkLost)
			case errors.Is(err, errTakeupSealed):
				return nil, badRequest{errors.New("session is sealed in the registry: " + sessionID)}
			case errors.Is(err, errTakeupTakenUp):
				if g.reports != nil {
					g.reports.trafficf("serve: session %s is not taken up: step 6 found another instance's take-up line", sessionID)
				}
				return nil, sessionHeldElsewhere{fmt.Errorf(refusalHeldElsewhere, sessionID), ""}
			case errors.Is(err, errTakeupChanged):
				return nil, refuse(6, err.Error())
			}
			if g.reports != nil {
				g.reports.trafficf("serve: session %s is not taken up: its take-up line's append failed, or its outcome is not known: %v", sessionID, err)
			}
			return nil, storeUnavailable{fmt.Errorf(refusalLeftOpenTakeupUnknown, sessionID)}
		}
		// 7. the turn: the count and head read again, unchanged
		claim, holder, err := t.claimTakeUp(sessionID, scope, h, count, head)
		switch {
		case err != nil:
			return nil, unread(7, err)
		case claim == seriesLeftOpen:
			return nil, refuse(7, "the series' holding, count or head changed since step 5")
		case claim != seriesHeldHere:
			return nil, elsewhere(7, claim, holder, "the series' next turn was not taken")
		}
		state := &sessionState{scope: scope, index: count, prev: head, scopeSalt: chain.salt, opened: time.Now()}
		g.sessions[sessionID] = state
		if g.reports != nil {
			g.reports.trafficf("serve: session %s, left open by an ended instance, taken up from its verified chain at count %d", sessionID, count)
		}
		return state, nil
	}
	return nil, g.readChainFor(sessionID, scope, read, finish)
}
