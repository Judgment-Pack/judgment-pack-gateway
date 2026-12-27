package main

// The take-up of a handed-over session (ADR-0084, decision 4; SPEC.md §3h),
// with storage.handOver on, on the PostgreSQL kind in the several-instances
// mode. A call or a seal reaches this instance in a session that holds
// receipts and whose holder's row of the start lease is not live: before
// this, it was refused as left open. It is taken up only where every step
// holds, in this order, and a step that fails refuses with nothing written:
//
//  1. the holder's row is held FOR UPDATE and the holding read again: the
//     turn unchanged, the row not live (settleTakeUp), so every write of
//     the old holder has ended or fails at its fence from here;
//  2. the registry is the one this instance walked, and its database has
//     not gone back: the instance reads what was appended since its walk,
//     and refuses where the line it last walked is not found again in its
//     place, whichever path found it missing, or where a renewal of its own
//     row read a renewed earlier than one the database acknowledged. From
//     the first of either it takes up no session until it stops
//     (takeupGuard);
//  3. in that walk, the session's latest loadable line is a hand-over
//     record that no take-up line names, and the session's lines hold
//     their order (handoverOrder, the verdict's own): a seal answers as a
//     sealed session, any other line refuses;
//  4. the record's holderDigest is the digest of the series' latest holder:
//     a check that may only refuse, since the run-time login inserts into
//     gateway.series_holders;
//  5. the rows: the verifier's own ladder over the session (whole, in
//     sequence and chained), exactly the record's count, its head, its
//     scope digest over the receipts' scope and salt, the call's scope the
//     series', and the verdict's own judgment of the session's lines
//     against them (judgeHandovers) finding nothing;
//  6. the signed take-up line is appended before anything else is written,
//     in one append under the registry's lock fenced on this instance's
//     row, which reads what was appended since step 2 and holds steps 2 and
//     3 again (appendTakeup): two instances never both append one for one
//     record, and one whose outcome is not known is never followed by a
//     receipt;
//  7. the claim's transaction reads the holding, the count and the head
//     again, and inserts this instance at the series' next turn
//     (claimTakeUp): a second at that turn, a taker or a sealer, meets the
//     key and this one signs nothing.
//
// Only then is the session held in memory, at the record's count and head,
// and the first receipt signed chains from them. A /seal takes up by the
// same steps and seals at once. An /act never takes a session up.
//
// Every step is made under the gateway's lock but step 5's read and
// verification of the rows, which are made with it let go, one at a time
// for a session (takingUp, below, #792).

import (
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// refusalNotTakenUp is the left-open refusal of an instance with
// storage.handOver on: no hand-over record of the session could be used
// (ADR-0084, decision 4, "The answers"). The operator's diagnostics line
// names the step that refused.
const refusalNotTakenUp = "session %s was left open by another process: the store holds receipts in it that this process did not mint, no seal closes it, and no hand-over record of it could be used to continue it here; its chain is not continued from an empty memory, nor is it sealed here from a count on disk, so acquire into a new session (gateway verify reports this one unregistered-session, and observes it session-open while its receipts are whole; gateway seal-open, with the gateway stopped, seals it as sealed after an interruption)"

// refusalTakeupUnknown is the answer where the take-up line's append failed
// at the store, or its outcome is not known: the instance does not hold the
// session, and signs nothing in it.
const refusalTakeupUnknown = "session %s was handed over, and this instance's take-up of it could not be recorded, or whether it was is not known; nothing was admitted, and this instance does not continue the session"

// Why an instance takes up no session from a step 2 finding on.
const (
	takeupWalkLost      = "the registry line this instance last walked is not found again in its place: the registry was restored, cut back or rewritten"
	takeupLeaseWentBack = "a renewal of this instance's row of the start lease read a renewal earlier than one the database acknowledged: the database lost a commit it acknowledged"
)

// takeupGuard stops an instance's take-ups for good (ADR-0084, decision 4,
// step 2): the registry's reading (registryRead.lost) and the lease's
// renewal (pgStartLease.renew) stop it, and it says why, once, where the
// instance takes sessions up (sayTo). Every method is safe on nil.
type takeupGuard struct {
	mu   sync.Mutex
	why  string
	said bool
	say  func(string)
}

// stop stops the take-ups for why, the first reason kept.
func (t *takeupGuard) stop(why string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.why == "" {
		t.why = why
	}
	t.sayLocked()
}

// stopped is why take-ups are stopped, "" while they are not.
func (t *takeupGuard) stopped() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sayLocked()
	return t.why
}

// sayTo is where the stop is said, once.
func (t *takeupGuard) sayTo(say func(string)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.say = say
	t.sayLocked()
}

func (t *takeupGuard) sayLocked() {
	if t.why != "" && !t.said && t.say != nil {
		t.said = true
		t.say(t.why)
	}
}

// takeupRefusalsHeld is how many refusals of step 5 an instance remembers
// (takeupRefusals): past it, the oldest is let go.
const takeupRefusalsHeld = 128

// takeupNotWholeFor is how long a refusal of rows that are not whole by the
// verifier's ladder is remembered. That judgment reads what lies outside
// the rows -- the keys the walk reached, the key admissions, the scope's
// payloads and the removal records -- and a payload put again, or an
// admission read again, can make the rows whole.
const takeupNotWholeFor = time.Minute

// takeupRefusalKey is a record as step 3 found it, by its digest and its
// line in the registry, and the call's scope; or, for a session left open
// that no line names (ADR-0088), the session by its name, line -1.
type takeupRefusalKey struct {
	digest  string
	line    int
	scope   string
	session string
}

// takeupRefusal is a remembered refusal: why, and until when, zero for as
// long as it is held.
type takeupRefusal struct {
	why   string
	until time.Time
}

// takeupRefusals remembers, by record (takeupRefusalKey), step 5's
// judgment of the rows refusing (takeupRowsRefusal), so a call into the
// same record is refused before the session's rows are read and verified
// again; at most takeupRefusalsHeld, the oldest let go first. A refusal of
// rows that are whole is held for as long as it is kept: with the record
// the session's latest line (step 3, read afresh at every take-up), the
// lines and the record are fixed by its digest and line, and the rows
// change only by a take-up or a seal of the record, each of which step 3
// finds first, or by the database's owner. A refusal of rows that are not
// whole is held for takeupNotWholeFor. Nothing else is remembered: steps 1
// to 4 and step 6 are judged afresh at every take-up, and a record not
// remembered is judged in full. A remembered refusal only refuses.
type takeupRefusals struct {
	mu   sync.Mutex
	held map[takeupRefusalKey]takeupRefusal
	ring [takeupRefusalsHeld]takeupRefusalKey
	next int
	full bool
}

// refused is the refusal remembered for key at now, "" for none.
func (r *takeupRefusals) refused(key takeupRefusalKey, now time.Time) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	held, ok := r.held[key]
	if !ok || !held.until.IsZero() && !now.Before(held.until) {
		return ""
	}
	return held.why
}

// remember keeps why for key, until until (zero for as long as it is
// kept), letting the oldest key go where takeupRefusalsHeld are kept.
func (r *takeupRefusals) remember(key takeupRefusalKey, why string, until time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.held == nil {
		r.held = map[takeupRefusalKey]takeupRefusal{}
	}
	if _, ok := r.held[key]; !ok {
		if r.full {
			delete(r.held, r.ring[r.next])
		}
		r.ring[r.next] = key
		r.next = (r.next + 1) % takeupRefusalsHeld
		r.full = r.full || r.next == 0
	}
	r.held[key] = takeupRefusal{why: why, until: until}
}

// takeUpHolding is the series' latest holder and its turn, as step 1 read
// them once the holder's row was settled.
type takeUpHolding struct {
	holder string
	turn   int64
}

// seriesTaker is the kind's part of a take-up (store_pg_takeup.go).
type seriesTaker interface {
	// takesUp is whether the kind takes sessions up: storage.handOver, in
	// the several-instances mode, once it holds the lease.
	takesUp() bool
	// takesUpLeftOpen is whether it also takes up a session left open by
	// an ended instance that no line names (ADR-0088): takesUp, at engine
	// version 69 or later.
	takesUpLeftOpen() bool
	// operationBound is storage.operationSeconds, within which a session
	// left open's chain is read and verified, or not taken up.
	operationBound() time.Duration
	// takeupGuard is what stops the take-ups.
	takeupGuard() *takeupGuard
	// settleTakeUp is step 1: the holding of a series of scope whose
	// holder's row is not live, once that row is held FOR UPDATE and the
	// holding read again; nil, with what the series is, where it is not so.
	settleTakeUp(name, scope string) (*takeUpHolding, seriesClaim, string, error)
	// readTakeUp is step 5's read: the session as verification reads it,
	// and the store's removal records of payloads under keys; or a refusal.
	// Where by is not zero the read ends by it: past it, it fails (#792).
	readTakeUp(name, scope string, keys []reachedKey, by time.Time) (sessionReading, *retention, string, error)
	// claimTakeUp is step 7: the holding, the count and the head read
	// again, unchanged, and this instance inserted at the series' next turn.
	claimTakeUp(name, scope string, h *takeUpHolding, count int64, head string) (seriesClaim, string, error)
}

// takeupFound is what step 3 finds of a session's lines.
type takeupFound int

const (
	// takeupFromRecord: the latest line is a record no take-up line names,
	// and the lines hold their order
	takeupFromRecord takeupFound = iota
	// takeupNoRecord: no loadable line names the session
	takeupNoRecord
	// takeupSealed: a seal of the session loads
	takeupSealed
	// takeupTakenUp: the latest line is a take-up line
	takeupTakenUp
	// takeupOutOfOrder: any other: the lines do not hold their order, or a
	// take-up line names the latest record
	takeupOutOfOrder
)

var (
	// errTakeupStopped refuses a take-up at step 2.
	errTakeupStopped = errors.New("this instance takes up no session")
	// errTakeupSealed, errTakeupTakenUp and errTakeupChanged refuse the
	// take-up line's append, which finds the session sealed, taken up, or
	// otherwise not as step 3 found it.
	errTakeupSealed  = errors.New("the registry seals the session")
	errTakeupTakenUp = errors.New("another take-up line names the session's record")
	errTakeupChanged = errors.New("the session's lines in the registry are not those step 3 read")
)

// takeupMayBeWritten is a take-up line's append whose outcome is not known.
type takeupMayBeWritten struct{ error }

// sessionLines is a session's loadable hand-over records and take-up lines
// in the walk kept and the walk of what follows it (registryRead.judgeWith),
// in registry order, and whether either loads a seal of it.
func sessionLines(walk, kept *registryWalk, sessionID string) ([]handoverLine, bool) {
	var lines []handoverLine
	sealed := false
	for _, w := range []*registryWalk{kept, walk} {
		if w == nil {
			continue
		}
		if _, ok := w.seals[sessionID]; ok {
			sealed = true
		}
		for _, h := range w.handovers {
			if h.sessionID == sessionID {
				lines = append(lines, h)
			}
		}
	}
	return lines, sealed
}

// takeupRecordOf is step 3: the record a take-up continues from, where the
// session's latest loadable line is a hand-over record, no take-up line
// names its digest, and the lines hold the order of SPEC.md §3h.
func takeupRecordOf(lines []handoverLine, sealed bool) (handoverLine, takeupFound) {
	switch {
	case sealed:
		return handoverLine{}, takeupSealed
	case len(lines) == 0:
		return handoverLine{}, takeupNoRecord
	}
	last := lines[len(lines)-1]
	if last.takeup {
		return handoverLine{}, takeupTakenUp
	}
	broken := false
	named := handoverOrder(lines, false, func(string) { broken = true })
	if broken || named[last.digest] {
		return handoverLine{}, takeupOutOfOrder
	}
	return last, takeupFromRecord
}

// takeupReading is what steps 2 and 3 read of the registry: the record, what
// step 3 found, the session's lines, the keys the walk reached, and the key
// it was judged under.
type takeupReading struct {
	record handoverLine
	found  takeupFound
	lines  []handoverLine
	keys   []reachedKey
	keyID  string
}

// takeupRead is steps 2 and 3 on the registry: what was appended since this
// writer's walk is read and walked (one that walked nothing yet reads the
// registry whole), and the session's lines judged. A walk whose last line
// is not found again refuses (errTakeupStopped), now and from then on.
func (w *registryWriter) takeupRead(sessionID string) (takeupReading, error) {
	if w.read == nil {
		return takeupReading{}, errors.New("sessions are taken up only from a registry several instances append to")
	}
	w.switching.Lock()
	defer w.switching.Unlock()
	key := w.signing.key()
	w.read.mu.Lock()
	defer w.read.mu.Unlock()
	if w.read.lost {
		return takeupReading{}, errTakeupStopped
	}
	out := takeupReading{keyID: key.keyID}
	_, err := w.read.judgeWith(w.log.readLog, key.held(), func(walk, kept *registryWalk) {
		lines, sealed := sessionLines(walk, kept, sessionID)
		out.record, out.found = takeupRecordOf(lines, sealed)
		out.lines = lines
		out.keys = walk.keys
	})
	if err != nil {
		return takeupReading{}, err
	}
	if w.read.lost {
		return takeupReading{}, errTakeupStopped
	}
	return out, nil
}

// sessionLinesNow is the session's loadable hand-over records and take-up
// lines, in registry order, read in this writer's walk and what was
// appended since, as a seal's append reads the registry (judgeWith): whole
// where the line the walk ended at is not found again. A sealer reads them
// once its turn is held (pgSealOpenStore.heldToTakeup).
func (w *registryWriter) sessionLinesNow(sessionID string) ([]handoverLine, error) {
	if w.read == nil {
		return nil, errors.New("a handed-over session's lines are read only from a registry several instances append to")
	}
	w.switching.Lock()
	defer w.switching.Unlock()
	key := w.signing.key()
	w.read.mu.Lock()
	defer w.read.mu.Unlock()
	var lines []handoverLine
	_, err := w.read.judgeWith(w.log.readLog, key.held(), func(walk, kept *registryWalk) {
		lines, _ = sessionLines(walk, kept, sessionID)
	})
	if err != nil {
		return nil, err
	}
	return lines, nil
}

// latestTakeupOf is the holderDigest of the latest of a session's lines,
// where that line is a take-up line; "" where it is a record, or there is
// none.
func latestTakeupOf(lines []handoverLine) string {
	if n := len(lines); n > 0 && lines[n-1].takeup {
		return lines[n-1].holderDigest
	}
	return ""
}

// takeupLine is the signed take-up line (SPEC.md §3h) of the record of
// sessionID, taken up by the instance holder at takenUpAt and signed by key,
// the key that signs seals: exactly its members, alg where the key is a
// P-256 key, the signature over the line's own prefix. What no verifier
// would load is not made.
func takeupLine(key *signingKey, record handoverLine, sessionID, holder, takenUpAt string) (*vObject, error) {
	if requireSession(sessionID) != nil || record.takeup || record.sessionID != sessionID ||
		record.count < 1 || record.count > maxSafeInteger || !isLowerHexOfLen(record.head, 128) ||
		!isDigest(record.digest) || holder == "" || !witnessTimeForm.MatchString(takenUpAt) {
		return nil, errors.New("a take-up line names a session's loadable hand-over record, its count from 1 to 2^53-1 and its head in lowercase hexadecimal, its instance and a time YYYY-MM-DDThh:mm:ssZ")
	}
	line := newObject()
	line.set("count", vInt(record.count))
	line.set("handoverDigest", vString(record.digest))
	line.set("headSignature", vString(record.head))
	line.set("holderDigest", vString(handoverHolderDigest(holder, sessionID)))
	line.set("keyId", vString(key.keyID))
	line.set("kind", vString(takeupKind))
	line.set("sessionId", vString(sessionID))
	line.set("takenUpAt", vString(takenUpAt))
	line.set("takeupVersion", vString("1"))
	setAlg(line, "alg", key.alg)
	signature, err := key.signVerified(signedOver(takeupContext, line))
	if err != nil {
		return nil, err
	}
	line.set("signature", vString(hex.EncodeToString(signature)))
	return line, nil
}

// takeupStamp is the take-up line's takenUpAt: now, which a test fixes.
var takeupStamp = nowStamp

// takeupBeforeAppend, where a test sets it, runs once steps 1 to 5 have
// held and before the take-up line's append (step 6).
var takeupBeforeAppend func()

// appendTakeup is step 6: the take-up line that line makes, appended in one
// append under the registry's lock (judgedAppendLog), which reads what was
// appended since step 2 and holds steps 2 and 3 again in its own
// transaction: the walk found again, the same key, and the session's latest
// line still the record step 3 found, with no line naming the session since
// it. A take-up of a session left open (ADR-0088), which step 3 found no
// line naming, is held to find none still. A take-up line found meanwhile
// refuses with errTakeupTakenUp, a seal with errTakeupSealed, anything else
// with errTakeupChanged, and nothing is appended. An append whose outcome is not known is takeupMayBeWritten.
func (w *registryWriter) appendTakeup(sessionID, scope string, at takeupReading, line func(*signingKey) (*vObject, error)) (*vObject, error) {
	log, judged := w.log.(judgedAppendLog)
	if !judged || w.read == nil {
		return nil, errors.New("take-up lines are appended only to a registry several instances append to")
	}
	w.switching.Lock()
	defer w.switching.Unlock()
	key := w.signing.key()
	if key.keyID != at.keyID {
		return nil, errTakeupChanged
	}
	w.read.mu.Lock()
	defer w.read.mu.Unlock()
	var made *vObject
	_, err := log.appendJudged([]judgedSession{{sessionID, scope}}, func(read func(int64) ([]byte, error)) ([]byte, error) {
		var record handoverLine
		var found takeupFound
		count := 0
		more, err := w.read.judgeWith(read, key.held(), func(walk, kept *registryWalk) {
			lines, sealed := sessionLines(walk, kept, sessionID)
			record, found = takeupRecordOf(lines, sealed)
			count = len(lines)
		})
		if err != nil {
			return nil, err
		}
		switch {
		case w.read.lost || w.read.guard.stopped() != "":
			// step 2 again, both halves: the walk, and a renewal that
			// found the database gone back since the step was held
			return nil, errTakeupStopped
		case found == takeupSealed:
			return nil, errTakeupSealed
		case found == takeupTakenUp:
			return nil, errTakeupTakenUp
		case found != at.found || found != takeupFromRecord && found != takeupNoRecord ||
			count != len(at.lines) || record.digest != at.record.digest || record.line != at.record.line:
			return nil, errTakeupChanged
		}
		taken, err := line(key)
		if err != nil {
			return nil, err
		}
		made = taken
		// what is read ends where the log does, after the cursor, which
		// ends a line (registryRead); a last line not ended is ended first
		var data []byte
		if len(more) > 0 && more[len(more)-1] != '\n' {
			data = append(data, '\n')
		}
		return append(append(data, canon(taken)...), '\n'), nil
	})
	if err != nil {
		if made != nil && !refusedTakeup(err) {
			// the line was built and sent: written or not, its outcome is
			// the store's, and the instance does not go on as if it knew
			return nil, takeupMayBeWritten{err}
		}
		return nil, err
	}
	return made, nil
}

// refusedTakeup is whether err is a refusal of the take-up line's append
// that appended nothing.
func refusedTakeup(err error) bool {
	return errors.Is(err, errTakeupStopped) || errors.Is(err, errTakeupSealed) ||
		errors.Is(err, errTakeupTakenUp) || errors.Is(err, errTakeupChanged)
}

// claimRefusal is the refusal a series' claim or holding answers, nil for
// a series this instance may go on in (heldInStore).
func (g *gatewayService) claimRefusal(sessionID string, claim seriesClaim, holder string, err error) error {
	switch {
	case storeFaulted(err):
		return storeUnavailable{fmt.Errorf(refusalUnread, sessionID)}
	case err != nil:
		return badRequest{fmt.Errorf(refusalUnread, sessionID)}
	case claim == seriesOfOtherScope:
		return badRequest{fmt.Errorf(refusalOtherScope, sessionID)}
	case claim == seriesHeldElsewhere:
		return sessionHeldElsewhere{fmt.Errorf(refusalHeldElsewhere, sessionID), holder}
	case claim == seriesHandingOver:
		return sessionHandingOver{fmt.Errorf(refusalHandingOver, sessionID), cmp.Or(g.handOverRetryAfter, retryAfterOf(pgStartLeaseRenewal))}
	case claim == seriesLeftOpen:
		return badRequest{fmt.Errorf(refusalLeftOpen, sessionID)}
	}
	return nil
}

// takeUp takes up the session sessionID of scope from its hand-over record,
// by the steps of ADR-0084 decision 4 in their order (above), under the
// gateway's lock, but for step 5's read and verification of the session's
// rows, which are made with the lock let go (#792, takingUp): it answers
// a takeupPending once steps 1 to 4 have held, and, once the rows are read
// and verified, the same call under the lock again goes on from them at
// step 6 (takeUpFlight). It answers the session held in memory, at the
// record's count and head, or the refusal, with nothing held. A refusal of
// steps 1 to 5, and of 7 where the series is not another instance's, is
// the left-open refusal that says no record could be used, and the
// diagnostics line names the step. A refusal of the rows at step 5 is
// remembered for the record (takeupRefusals), and a call into it is then
// refused at step 5 before its rows are read.
func (g *gatewayService) takeUp(sessionID, scope string) (*sessionState, error) {
	if f := g.takeupFlights[sessionID]; f != nil {
		// the session's rows are being read, or were read, for a take-up
		return g.takeUpFlight(sessionID, scope, f)
	}
	t := g.taker
	me := g.claimer.instanceName()
	refuse := func(step int, why string) error {
		if g.reports != nil {
			g.reports.trafficf("serve: session %s is not taken up: step %d refused: %s", sessionID, step, why)
		}
		return badRequest{fmt.Errorf(refusalNotTakenUp, sessionID)}
	}
	unread := func(step int, err error) error {
		if g.reports != nil {
			g.reports.trafficf("serve: session %s is not taken up: step %d could not be read: %v", sessionID, step, err)
		}
		return g.claimRefusal(sessionID, 0, "", err)
	}
	// a claim that answers no refusal is still no take-up: the session is
	// never held from a step that did not pass
	elsewhere := func(step int, claim seriesClaim, holder, why string) error {
		if refused := g.claimRefusal(sessionID, claim, holder, nil); refused != nil {
			return refused
		}
		return refuse(step, why)
	}
	// 1. the holder has stopped writing
	h, claim, holder, err := t.settleTakeUp(sessionID, scope)
	switch {
	case err != nil:
		return nil, unread(1, err)
	case h == nil && claim == seriesLeftOpen:
		return nil, refuse(1, "the series' holder is not another instance whose row of the start lease has ended")
	case h == nil:
		return nil, elsewhere(1, claim, holder, "the series is not another instance's to take up")
	}
	// 2. the registry is the one this instance walked, and its database has
	// not gone back
	if why := t.takeupGuard().stopped(); why != "" {
		return nil, refuse(2, why)
	}
	at, err := g.registry.takeupRead(sessionID)
	switch {
	case errors.Is(err, errTakeupStopped):
		return nil, refuse(2, takeupWalkLost)
	case err != nil:
		return nil, unread(2, err)
	}
	// 3. the record is the session's latest signed line
	switch at.found {
	case takeupSealed:
		return nil, badRequest{errors.New("session is sealed in the registry: " + sessionID)}
	case takeupNoRecord:
		if t.takesUpLeftOpen() {
			// from engine version 69: the session's whole chain, verified
			// from the store, in place of a record (ADR-0088)
			return g.takeUpLeftOpen(sessionID, scope, h, at, refuse, unread, elsewhere)
		}
		return nil, refuse(3, "no hand-over record names the session")
	case takeupTakenUp:
		return nil, refuse(3, "the session's latest line is a take-up line")
	case takeupOutOfOrder:
		return nil, refuse(3, "the session's lines do not hold their order, or a take-up line names its latest record")
	}
	record := at.record
	// 4. the holder table, which may only refuse
	if record.holderDigest != handoverHolderDigest(h.holder, sessionID) {
		return nil, refuse(4, "the record's holder is not the series' latest holder")
	}
	// 5. the rows
	if scope != "" && g.scoped[scope] == nil {
		return nil, refuse(5, "no source in force serves the session's scope")
	}
	// the rows' refusal of this record remembered (takeupRefusals): refused
	// again before the rows are read
	remembered := takeupRefusalKey{digest: record.digest, line: record.line, scope: scope}
	if why := g.takeupRefused.refused(remembered, takeupClock()); why != "" {
		return nil, refuse(5, "remembered for this record, the rows not read again: "+why)
	}
	// read and verified with the gateway's lock let go: what read uses is
	// its own, fixed here
	authority := g.authority
	read := func() (*takeupChain, error) {
		reading, ret, refusal, err := t.readTakeUp(sessionID, scope, at.keys, time.Time{})
		switch {
		case err != nil:
			return nil, unread(5, err)
		case refusal != "":
			return nil, refuse(5, refusal)
		}
		result, err := verifySessionRead(sessionID, authority, at.keys, ret, takeupReadingBy(reading, time.Time{}))
		if err != nil {
			return nil, unread(5, err)
		}
		salt, why := takeupRowsRefusal(sessionID, scope, at, result)
		if why != "" {
			until := time.Time{}
			if !result.whole {
				until = takeupClock().Add(takeupNotWholeFor)
			}
			g.takeupRefused.remember(remembered, why, until)
			return nil, refuse(5, why)
		}
		return &takeupChain{count: record.count, head: record.head, salt: salt}, nil
	}
	// steps 6 and 7, under the gateway's lock again, from the rows as read
	finish := func(chain *takeupChain) (*sessionState, error) {
		// 6. the take-up line, before anything else is written
		if takeupBeforeAppend != nil {
			takeupBeforeAppend()
		}
		if _, err := g.registry.appendTakeup(sessionID, scope, at, func(key *signingKey) (*vObject, error) {
			return takeupLine(key, record, sessionID, me, takeupStamp())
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
			return nil, storeUnavailable{fmt.Errorf(refusalTakeupUnknown, sessionID)}
		}
		// 7. the turn
		claim, holder, err := t.claimTakeUp(sessionID, scope, h, record.count, record.head)
		switch {
		case err != nil:
			return nil, unread(7, err)
		case claim == seriesLeftOpen:
			return nil, refuse(7, "the series' holding, count or head changed since step 1")
		case claim != seriesHeldHere:
			return nil, elsewhere(7, claim, holder, "the series' next turn was not taken")
		}
		state := &sessionState{scope: scope, index: record.count, prev: record.head, scopeSalt: chain.salt, opened: time.Now()}
		g.sessions[sessionID] = state
		if g.reports != nil {
			g.reports.trafficf("serve: session %s taken up from its hand-over record at count %d", sessionID, record.count)
		}
		return state, nil
	}
	return nil, g.readChainFor(sessionID, scope, read, finish)
}

// The take-up's step 5 with the gateway's lock let go (#792). Before it,
// a take-up read and verified the session's whole chain under the lock
// that every admission, release and seal of the instance takes, so one
// call naming a long session held every other call of the instance for
// the read's statements and the verification. Now steps 1 to 4 are judged
// under the lock, the read and the verification are made with it let go,
// and steps 6 and 7 are made under it again:
//
//   - one take-up at a time reads a session: the request whose take-up
//     passes steps 1 to 4 first holds the session's flight (takeupFlight,
//     in g.takeupFlights, under the lock) and reads; a take-up of the
//     session that finds the flight under way waits for it, with the lock
//     let go, then runs its part under the lock again from its start,
//     where it finds the session held, or the flight's chain, or a
//     remembered refusal, or nothing (and, steps 1 to 4 holding, reads);
//   - the request that read takes the lock again and runs its part under
//     it from its start (takingUp): every check that comes before the
//     take-up -- the gate, a database gone back, the session not held, the
//     claim or holding of its series -- is made again, and the take-up goes
//     on at step 6 from the chain read (takeUpFlight). What steps 6 and 7
//     use is read again there or does not change: the append (step 6)
//     reads the registry again in its own transaction and holds steps 2
//     and 3 again; the claim (step 7) holds the ended holder's row (from
//     version 69) and reads step 1's holding, the count and the head again
//     in the transaction that takes the turn, as before, so the chain's salt
//     and scope digest are of receipts the store still holds at that count
//     and head; the record is fixed by its digest and line, and the served
//     scopes (g.scoped) and the authority by the start;
//   - a chain read is kept only until the part under the lock of the
//     request that read it has run again, and a read that refused keeps
//     nothing: what is remembered past it is takeupRefusals' alone;
//   - no goroutine is started: the read is the request's own, and a wait
//     ends once the read has (readFlight ends the flight on every way out
//     of the read, a panic among them).

// takeupClock is the time a take-up reads its bound and its remembered
// refusals by: time.Now, which a test moves on.
var takeupClock = time.Now

// takeupChainHook, where a test sets it, runs at each point a take-up's
// read and verification of a chain check their bound (takeupWithin), with
// the lock let go, told which point (takeupAt*).
var takeupChainHook func(where string)

// takeupWaiting, where a test sets it, runs as a take-up begins to wait
// for another request's read of the session's chain.
var takeupWaiting func()

// Where a take-up's read and verification of a chain check their bound:
// before the removal records' transaction, before the session's
// transaction, before its entries' statement and each payload's statement,
// and before each receipt's check.
const (
	takeupAtRemovals = "removals"
	takeupAtSession  = "session"
	takeupAtEntries  = "entries"
	takeupAtPayload  = "payload"
	takeupAtReceipt  = "receipt"
)

// errTakeupBound ends a take-up's read or verification of a chain whose
// bound has passed (takeupWithin).
var errTakeupBound = errors.New("the take-up's read and verification of the session's chain passed its bound")

// takeupPassed is whether by, a take-up's bound, has passed; never where by
// is zero.
func takeupPassed(by time.Time) bool { return !by.IsZero() && takeupClock().After(by) }

// takeupWithin is a take-up's check of its bound at a point of its read or
// verification: errTakeupBound once by has passed, nil before it or where
// by is zero.
func takeupWithin(by time.Time, where string) error {
	if takeupChainHook != nil {
		takeupChainHook(where)
	}
	if takeupPassed(by) {
		return errTakeupBound
	}
	return nil
}

// takeupReadingBy is reading whose every receipt's read checks the bound by
// first, so a verification past it ends at the next receipt with
// errTakeupBound.
func takeupReadingBy(reading sessionReading, by time.Time) sessionReading {
	read := reading.read
	reading.read = func(name string) ([]byte, error) {
		if err := takeupWithin(by, takeupAtReceipt); err != nil {
			return nil, err
		}
		return read(name)
	}
	return reading
}

// takeupChain is what step 5 found the session's chain to be: the count and
// the head its next receipt follows, the salt of its scope, and, for a
// session left open (ADR-0088), the scope digest its line names.
type takeupChain struct {
	count       int64
	head        string
	scopeDigest string
	salt        string
}

// takeupFlight is one take-up's read and verification of a session's chain,
// made with the gateway's lock let go. It is in g.takeupFlights from the
// read's start until its chain is used, the read refuses, or the request
// that read has run its part under the lock again; read, finish, session
// and scope are set before then and never changed. chain is set, under the
// lock, once the read has found one; done is closed, under the lock, once
// the read has ended, whatever it found.
type takeupFlight struct {
	session, scope string
	read           func() (*takeupChain, error)
	finish         func(*takeupChain) (*sessionState, error)
	chain          *takeupChain
	done           chan struct{}
}

// takeupPending is a take-up whose step 5 is made with the gateway's lock
// let go: by this request (reads), or by another, whose end it waits for.
// It is never an answer: takingUp runs the request's part under the lock
// again.
type takeupPending struct {
	flight *takeupFlight
	reads  bool
}

func (p *takeupPending) Error() string {
	return "the chain of session " + p.flight.session + " is being read for its take-up"
}

// readChainFor holds the session's flight of read and finish, under the
// gateway's lock, and answers that this request reads (takeupPending).
func (g *gatewayService) readChainFor(sessionID, scope string, read func() (*takeupChain, error), finish func(*takeupChain) (*sessionState, error)) error {
	if g.takeupFlights == nil {
		g.takeupFlights = map[string]*takeupFlight{}
	}
	f := &takeupFlight{session: sessionID, scope: scope, read: read, finish: finish, done: make(chan struct{})}
	g.takeupFlights[sessionID] = f
	return &takeupPending{flight: f, reads: true}
}

// takeUpFlight is a take-up, under the gateway's lock, of a session whose
// flight is held: one whose read is under way is waited for; one that found
// a chain goes on from it, once, at step 6 (finish). A session's series is
// of one scope, so a call of another scope is refused as one into another
// scope's session is.
func (g *gatewayService) takeUpFlight(sessionID, scope string, f *takeupFlight) (*sessionState, error) {
	switch {
	case f.scope != scope:
		return nil, badRequest{fmt.Errorf(refusalOtherScope, sessionID)}
	case f.chain == nil:
		return nil, &takeupPending{flight: f}
	}
	delete(g.takeupFlights, sessionID)
	return f.finish(f.chain)
}

// takingUp runs held, a request's part under the gateway's lock -- which
// takes the lock and lets it go itself -- until it answers anything but a
// take-up's step 5 to be made with the lock let go (takeupPending): this
// request's read (readFlight), whose refusal is the answer, or the wait for
// another request's. After either, held runs again from its start. A chain
// this request read and the part under the lock did not use is let go
// once that part has run again.
func (g *gatewayService) takingUp(held func() error) error {
	var read *takeupFlight
	defer func() {
		if read != nil {
			g.letFlightGo(read)
		}
	}()
	for {
		err := held()
		if read != nil {
			g.letFlightGo(read)
			read = nil
		}
		var pending *takeupPending
		if !errors.As(err, &pending) {
			return err
		}
		if !pending.reads {
			if takeupWaiting != nil {
				takeupWaiting()
			}
			<-pending.flight.done
			continue
		}
		if refused := g.readFlight(pending.flight); refused != nil {
			return refused
		}
		read = pending.flight
	}
}

// readFlight makes f's read with the gateway's lock let go, and ends f under
// the lock on every way out of it: its chain kept for the take-up under the
// lock, or, where the read found none, f let go; and done closed.
func (g *gatewayService) readFlight(f *takeupFlight) error {
	var chain *takeupChain
	defer func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		f.chain = chain
		if chain == nil && g.takeupFlights[f.session] == f {
			delete(g.takeupFlights, f.session)
		}
		close(f.done)
	}()
	found, err := f.read()
	if err != nil {
		return err
	}
	if found == nil {
		return badRequest{fmt.Errorf(refusalNotTakenUp, f.session)}
	}
	chain = found
	return nil
}

// letFlightGo lets f go, under the gateway's lock, where it is still the
// session's flight.
func (g *gatewayService) letFlightGo(f *takeupFlight) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.takeupFlights[f.session] == f {
		delete(g.takeupFlights, f.session)
	}
}

// takeupRowsRefusal is step 5's judgment of the session's receipts as read
// (result): whole by the verifier's ladder, in sequence and chained;
// exactly the record's count, the receipt at count - 1 carrying its head;
// the receipts of the call's scope alone, with one salt, and the record's
// scope digest over them, or of no scope and the record naming none; and the
// verdict's own judgment of the session's lines against the receipts
// (judgeHandovers) finding nothing. It answers the receipts' scope salt, or
// why the rows refuse.
func takeupRowsRefusal(sessionID, scope string, at takeupReading, result *sessionResult) (string, string) {
	record := at.record
	switch {
	case !result.whole:
		return "", "the session's receipts are not whole by the verifier's ladder"
	case result.count != record.count:
		return "", fmt.Sprintf("the store holds %d receipts in the session and the record counts %d", result.count, record.count)
	case result.signatures[strconv.FormatInt(record.count-1, 10)] != record.head:
		return "", "the receipt at the record's count - 1 does not carry its head"
	}
	salt := ""
	if scope == "" {
		if len(result.scopes) > 0 || record.scopeDigest != "" {
			return "", "the session of no scope holds a scope, or its record names one"
		}
	} else {
		if result.noScope || len(result.scopes) != 1 {
			return "", "the session's receipts are not of one scope with one salt"
		}
		for held := range result.scopes {
			if held.scope != scope || !isScopeSalt(held.salt) || record.scopeDigest != saltedScopeDigest(sessionID, scope, held.salt) {
				return "", "the record's scope digest is not the receipts' scope and salt, or the scope is not the call's"
			}
			salt = held.salt
		}
	}
	walk := &registryWalk{seals: map[string]seal{}, handovers: at.lines}
	findings, _ := judgeHandovers(walk, handoverStore{
		held:       map[string]bool{sessionID: true},
		counts:     map[string]int64{sessionID: result.count},
		signatures: map[string]map[string]string{sessionID: result.signatures},
		results:    map[string]*sessionResult{sessionID: result},
		removed:    func(string) bool { return false },
	}, false)
	if len(findings) > 0 {
		return "", fmt.Sprintf("the verifier finds %v of the session's lines and receipts", findings[0]["status"])
	}
	return salt, ""
}
