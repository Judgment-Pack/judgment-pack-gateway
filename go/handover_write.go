package main

// The hand-over at a clean stop (ADR-0084, decision 3; SPEC.md §3h), with
// storage.handOver on, on the PostgreSQL kind in the several-instances mode:
//
//   - at its first stop signal, before it drains, the instance marks its own
//     row of the start lease as stopping (markAtStop): the database's now and
//     its stop bound, drainSeconds plus twice operationSeconds. Another
//     instance with the member on answers a call into one of its sessions
//     503 session_handing_over while the row is live and the mark counts
//     (pgSeriesHolder). The instance never clears its mark; a take of the
//     row writes it NULL. Where it cannot be written, the stop goes on
//     without it;
//   - once serving has ended -- the drain, the acquisitions in flight and
//     every request -- and before the lease is released, while its renewal
//     still runs (afterServing), it writes one signed hand-over record for
//     each session it holds in memory that is open, holds a receipt, has no
//     acquisition in flight, no receipt whose write failed, no seal held for
//     the sink and no receipt the sink has not acknowledged
//     (handoverEligible). With receiptSink.seals each record is delivered to
//     the sink first, as the "3" envelope of kind session-handover, and
//     appended only once acknowledged. The records are appended in batches,
//     each one append under the registry's lock, fenced on the instance's
//     row, all within operationSeconds. A session chosen is marked handedOver
//     before its record is signed: from then the instance neither mints into
//     it nor seals it.
//
// A crash, a second signal, a lost lease, a sink that has not acknowledged, a
// call still in flight: no record, and the session is left open and sealed
// after the interruption (SPEC.md §3c), as before. Another instance with
// the member on takes a record up (takeup.go); one never taken up is sealed
// after the interruption by gateway seal-open or a start with
// sealOpenAtStart, as one left open is. A session this instance took up, and
// still holds, is handed over again at its own stop: its record follows its
// take-up line.

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// handoverBatch is how many records one append carries.
const handoverBatch = 64

// sinkKindHandover is the "3" envelope's kind of a hand-over record, whose
// member handover is the record (ADR-0084, decision 3).
const sinkKindHandover = handoverKind

// errHandoverNamed is why a session's hand-over record is left out of its
// batch: the registry already seals the session, or names it in a line
// other than this instance's own take-up line as its latest. The batch's
// other records are appended.
var errHandoverNamed = errors.New("the registry seals or hands over the session already; no hand-over record of it was appended")

// errHandoverScopeRemoved and errHandoverScopeRemoving are why a stop left
// a session of a scope removed from the store, or being removed, out of
// its batch's append (ADR-0095 §6): the batch's other records are appended.
var (
	errHandoverScopeRemoved  = errors.New("its scope was removed from the store while the hand-over records were written; no hand-over record of it was appended, and its rows went with its scope")
	errHandoverScopeRemoving = errors.New("its scope is being removed from the store; no hand-over record of it was appended, and it is left as it is for this stop: it goes with its scope if the removal completes, and is left open in the store if it does not")
)

// handoverOut is a session chosen for a hand-over record, as this process
// holds it in memory: its count, the signature of its last receipt, and its
// scope identifier and salt ("" for none).
type handoverOut struct {
	sessionID string
	count     int64
	head      string
	scope     string
	salt      string
	// holder is the releasing instance, "" for none named: a session whose
	// latest line is that instance's take-up line is handed over again
	holder string
}

// handoverNamedAlready is each session of outs that the registry, in the
// walk kept and the walk of what follows it, seals, or names in a loadable
// line that is not its latest take-up line by the releasing instance at a
// count no higher than the record's (SPEC.md §3h, "The order of a session's
// lines"): a session no line names, or one this instance took up and still
// holds, is handed over; any other is not.
func handoverNamedAlready(walk, kept *registryWalk, outs map[string]handoverOut) map[string]bool {
	named := map[string]bool{}
	for id, out := range outs {
		lines, sealed := sessionLines(walk, kept, id)
		if sealed {
			named[id] = true
			continue
		}
		if len(lines) == 0 {
			continue
		}
		last := lines[len(lines)-1]
		if !last.takeup || out.holder == "" || last.holderDigest != handoverHolderDigest(out.holder, id) || out.count < last.count {
			named[id] = true
		}
	}
	return named
}

// handoverEligible is whether a session this process holds is handed over
// at its stop (ADR-0084, decision 3), under the gateway's lock: open, neither
// sealed nor held for a seal nor chosen already; holding a receipt; with no
// acquisition in flight and no receipt whose write failed; and with every
// receipt acknowledged by the receipt sink, where one is named. A session of
// a scope identifier carries its salt, and the head is a signature's form.
func handoverEligible(state *sessionState) bool {
	return !state.sealed && !state.handedOver && state.forwardedSeal == nil &&
		state.index >= 1 && state.index <= maxSafeInteger &&
		state.inFlight == 0 && !state.stampFailed &&
		!state.forward.unacknowledged() &&
		isLowerHexOfLen(state.prev, 128) &&
		(state.scope == "" || isScopeSalt(state.scopeSalt))
}

// handedOverRefusal is the refusal of a mint into, or a seal of, a session
// this process chose for a hand-over record, under the gateway's lock; nil
// for any other. The instance is stopping by then, so it is the stop's.
func (g *gatewayService) handedOverRefusal(state *sessionState) error {
	if !state.handedOver {
		return nil
	}
	if g.stopping != nil {
		return unavailable{*g.stopping}
	}
	return badRequest{errors.New("the session was handed over at this instance's stop, which neither mints into it nor seals it")}
}

// handoverRecord is out's hand-over record (SPEC.md §3h), released by the
// instance holder at releasedAt and signed by key, the key that signs seals:
// exactly its members, alg where the key is a P-256 key, scopeDigest where
// the session is of a scope identifier, the signature over the record's own
// prefix. What no verifier would load is not made.
func handoverRecord(key *signingKey, out handoverOut, holder, releasedAt string) (*vObject, error) {
	if requireSession(out.sessionID) != nil || out.count < 1 || out.count > maxSafeInteger ||
		!isLowerHexOfLen(out.head, 128) || holder == "" || !witnessTimeForm.MatchString(releasedAt) ||
		(out.scope == "" && out.salt != "") || (out.scope != "" && (!isScopeIdentifier(out.scope) || !isScopeSalt(out.salt))) {
		return nil, errors.New("a hand-over record names a session, counts from 1 to 2^53-1 receipts, names the last one's signature in lowercase hexadecimal, its instance and a time YYYY-MM-DDThh:mm:ssZ, and a scope identifier with its salt, or none")
	}
	record := newObject()
	record.set("count", vInt(out.count))
	record.set("handoverVersion", vString("1"))
	record.set("headSignature", vString(out.head))
	record.set("holderDigest", vString(handoverHolderDigest(holder, out.sessionID)))
	record.set("keyId", vString(key.keyID))
	record.set("kind", vString(handoverKind))
	record.set("releasedAt", vString(releasedAt))
	if out.scope != "" {
		record.set("scopeDigest", vString(saltedScopeDigest(out.sessionID, out.scope, out.salt)))
	}
	record.set("sessionId", vString(out.sessionID))
	setAlg(record, "alg", key.alg)
	signature, err := key.signVerified(signedOver(handoverContext, record))
	if err != nil {
		return nil, err
	}
	record.set("signature", vString(hex.EncodeToString(signature)))
	return record, nil
}

// boundedLog is a judged log whose append can be bounded to the time left
// of the stop's records (pgLog.within).
type boundedLog interface {
	within(d time.Duration) judgedAppendLog
}

// within is the log on a view of the kind whose operations are bounded by d.
func (l pgLog) within(d time.Duration) judgedAppendLog {
	view := *l.k
	view.operation = d
	return pgLog{k: &view, name: l.name}
}

// appendHandovers appends the hand-over records of outs, each signed by
// sign under the key that signs seals and, where deliver is not nil,
// delivered to the sink and acknowledged first, in one append under the
// registry's lock (judgedAppendLog) by deadline. It answers the sessions
// whose records it appended. The registry is judged in the append's
// transaction as a seal's append judges it: a walk that does not end at the
// key refuses. A session the registry seals, or names in a line other than
// this instance's take-up line as its latest (handoverNamedAlready), is left
// out of the append, and the batch's other records are appended; so is a
// record not signed or not acknowledged, and so are the sessions of a scope
// the append's read finds removed from the store or being removed
// (judgedScopeRefusal), the rest appended again. Each session left out is
// left open and named to leave, once.
func (w *registryWriter) appendHandovers(outs []handoverOut, sign func(*signingKey, handoverOut) (*vObject, error), deliver func(*vObject) bool, leave func(string, error), deadline time.Time) ([]string, error) {
	got := w.appendHandoverBatch(outs, sign, deliver, leave, deadline)
	for _, out := range got.unsigned {
		leave(out.sessionID, fmt.Errorf("its hand-over record could not be signed: %w", errHandoverPassEnded))
	}
	return got.appended, got.err
}

// errHandoverAppendBound is why a batch's signed records were not appended
// where its append ran out of its pass's bound and nothing of it was
// committed (appendRanOutOfItsBound).
var errHandoverAppendBound = errors.New("the append ran out of its pass's bound, and nothing of it was committed")

// handoverAppended is what came of one batch of hand-over records.
type handoverAppended struct {
	// appended are the sessions whose records were appended
	appended []string
	// unsigned are the sessions chosen whose records were never signed,
	// the pass's bound having passed first (errHandoverPassEnded): no
	// append included them
	unsigned []handoverOut
	// unappended are the sessions whose records were signed, and
	// acknowledged where the sink is named, and not appended, where err is
	// errHandoverAppendBound
	unappended []string
	err        error
}

// appendRanOutOfItsBound is whether err, the failure of an append bounded
// by deadline, is that bound passing alone, with nothing of the append
// committed: a durability fault with no byte written and no commit begun --
// on the PostgreSQL kind, a transaction that never reached its COMMIT, or
// that was rolled back -- answered at deadline or after it, and no lease
// lost and no database found gone back. The database ends a statement by a
// timer of whole milliseconds that it starts itself, so its answer may come
// a little before deadline by this process's clock: an answer within
// appendBoundSlack of deadline is at it. An answer earlier than that, a
// commit whose outcome is not known, a refusal, the registry not there, a
// lost lease and a database found gone back are each a failure of the
// append.
func appendRanOutOfItsBound(err error, deadline time.Time) bool {
	var e *storeError
	return errors.As(err, &e) && e.fault == faultDurability && e.written == 0 && !e.committing &&
		!errors.Is(err, errStartLeaseLost) && !errors.Is(err, errDatabaseWentBack) &&
		!time.Now().Before(deadline.Add(-appendBoundSlack))
}

// appendBoundSlack is how long before an append's bound an answer that the
// bound ended may come (appendRanOutOfItsBound).
const appendBoundSlack = 50 * time.Millisecond

// appendHandoverBatch is appendHandovers, answering as well the sessions
// whose records the pass's bound left unsigned, and, where the append ran
// out of that bound and nothing of it was committed (errHandoverAppendBound),
// those whose records were signed and not appended; it names neither to
// leave. The records are signed, and delivered to the sink, before the
// writer's switching hold is taken: a seal, which takes that hold under the
// service's lock, waits only for the judged append, never for a signer or
// the sink. The key is read once, before the records are signed; under the
// hold, a key in force that is not that one refuses the batch, nothing
// appended (a judged log refuses a rotation while serving, rotateTo).
func (w *registryWriter) appendHandoverBatch(outs []handoverOut, sign func(*signingKey, handoverOut) (*vObject, error), deliver func(*vObject) bool, leave func(string, error), deadline time.Time) handoverAppended {
	log, judged := w.log.(judgedAppendLog)
	if !judged || w.read == nil {
		return handoverAppended{err: errors.New("hand-over records are appended only to a registry several instances append to")}
	}
	if !time.Now().Before(deadline) {
		return handoverAppended{unsigned: outs}
	}
	key := w.signing.key()
	var got handoverAppended
	var records []*vObject
	var ids []string
	named := map[string]handoverOut{}
	for _, out := range outs {
		record, err := sign(key, out)
		if errors.Is(err, errHandoverPassEnded) {
			got.unsigned = append(got.unsigned, out)
			continue
		}
		if err != nil {
			leave(out.sessionID, fmt.Errorf("its hand-over record could not be signed: %w", err))
			continue
		}
		if deliver != nil && !deliver(record) {
			leave(out.sessionID, errors.New("the receipt sink did not acknowledge its hand-over record"))
			continue
		}
		records = append(records, record)
		ids = append(ids, out.sessionID)
		named[out.sessionID] = out
	}
	if len(records) == 0 {
		return got
	}
	w.switching.Lock()
	defer w.switching.Unlock()
	if w.signing.key() != key {
		got.err = errors.New("the key that signs seals changed while the hand-over records were signed; none of them was appended")
		return got
	}
	// what is left of the bound, once the records are signed, bounds the
	// append; none left, none of them is appended
	left := time.Until(deadline)
	if left <= 0 {
		got.unappended, got.err = ids, errHandoverAppendBound
		return got
	}
	if bounded, ok := w.log.(boundedLog); ok {
		log = bounded.within(left)
	}
	w.read.mu.Lock()
	defer w.read.mu.Unlock()
	var appended, namedAlready []string
	build := func(read func(int64) ([]byte, error)) ([]byte, error) {
		appended, namedAlready = nil, nil
		var taken map[string]bool
		more, err := w.read.judgeWith(read, key.held(), func(walk, kept *registryWalk) {
			taken = handoverNamedAlready(walk, kept, named)
		})
		if err != nil {
			return nil, err
		}
		// what is read ends where the log does, after the cursor, which ends
		// a line (registryRead); a last line not ended is ended first
		var data []byte
		if len(more) > 0 && more[len(more)-1] != '\n' {
			data = append(data, '\n')
		}
		for i, record := range records {
			if taken[ids[i]] {
				namedAlready = append(namedAlready, ids[i])
				continue
			}
			appended = append(appended, ids[i])
			data = append(append(data, canon(record)...), '\n')
		}
		if len(appended) == 0 {
			return nil, errHandoverNamed
		}
		return data, nil
	}
	var err error
	for {
		sessions := make([]judgedSession, 0, len(ids))
		for _, id := range ids {
			sessions = append(sessions, judgedSession{id, named[id].scope})
		}
		_, err = log.appendJudged(sessions, build)
		// A scope of the batch removed from the store, or being removed
		// (judgedScopeRefusal), refuses the append, nothing of it
		// committed: that scope's sessions are left out, each named to
		// leave, and the rest appended again. Each time leaves out one
		// scope's sessions at least, so the batch ends; a refusal of no
		// session of the batch is a failure of the append.
		var refusal *judgedScopeRefusal
		if !errors.As(err, &refusal) {
			break
		}
		why := errHandoverScopeRemoving
		if faultOf(err) == faultScopeRemoved {
			why = errHandoverScopeRemoved
		}
		kept := 0
		for i, id := range ids {
			if named[id].scope == refusal.scope {
				leave(id, why)
				continue
			}
			records[kept], ids[kept] = records[i], id
			kept++
		}
		if kept == len(ids) {
			break
		}
		records, ids = records[:kept], ids[:kept]
		if len(ids) == 0 {
			return got
		}
		if left = time.Until(deadline); left <= 0 {
			got.unappended, got.err = ids, errHandoverAppendBound
			return got
		}
		if bounded, ok := w.log.(boundedLog); ok {
			log = bounded.within(left)
		}
	}
	if err != nil && !errors.Is(err, errHandoverNamed) {
		if appendRanOutOfItsBound(err, deadline) {
			got.unappended, got.err = ids, fmt.Errorf("%w: %w", errHandoverAppendBound, err)
			return got
		}
		got.err = err
		return got
	}
	for _, id := range namedAlready {
		leave(id, errHandoverNamed)
	}
	if err != nil {
		return got
	}
	got.appended = appended
	return got
}

// handOverSessions writes the hand-over records of a clean stop (ADR-0084,
// decision 3) for the sessions this process holds, as holder, stamping
// each record by stamp, by deadline, and says on said how many it handed
// over and how many it left open. It chooses the sessions under the
// gateway's lock and marks each one chosen handedOver there, before its
// record is made, so none is minted into or sealed after it, and none is
// chosen twice.
//
// Once the kind found the database went back (kindWentBack, #740) it
// writes no record: a record carries the session's count and head from
// memory, which the store may no longer hold, and the instance that took it
// up would continue the chain past a gap. It looks again before each batch,
// so a finding while records are written stops the rest; the sessions not
// handed over are left open, as at any failed append.
func (g *gatewayService) handOverSessions(holder string, deadline time.Time, stamp func() string, said io.Writer) (handed, open int) {
	g.mu.Lock()
	wentBack := g.kindWentBack()
	var outs []handoverOut
	for id, state := range g.sessions {
		if state.sealed || state.handedOver {
			continue
		}
		open++
		if wentBack || !handoverEligible(state) {
			continue
		}
		state.handedOver = true
		outs = append(outs, handoverOut{sessionID: id, count: state.index, head: state.prev, scope: state.scope, salt: state.scopeSalt, holder: holder})
	}
	g.mu.Unlock()
	slices.SortFunc(outs, func(a, b handoverOut) int { return cmp.Compare(a.sessionID, b.sessionID) })
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	// the service's lifetime ended with serving (bindLifetime, then the
	// cancel that ends serving): a key service that signs seals is given a
	// lifetime of its own for the records, which ends at their bound and
	// once they are written, so it signs them and nothing outlives the stop
	if len(outs) > 0 {
		if b, ok := g.registry.signing.key().signer.(lifeBinder); ok {
			b.bindLife(ctx)
		}
	}
	sign, deliver, leave := g.handOverWriting(ctx, holder, stamp, said)
	if wentBack {
		fmt.Fprintln(said, "stop: no hand-over record is written: the database was found gone back, and the store may not hold the receipts this instance counts; the sessions held open are left open, to be sealed after the interruption with gateway seal-open")
	}
	for start := 0; start < len(outs) && time.Now().Before(deadline); start += handoverBatch {
		if g.kindWentBack() {
			fmt.Fprintln(said, "stop: the database was found gone back while the hand-over records were written; the sessions not yet handed over are left open")
			break
		}
		ids, err := g.registry.appendHandovers(outs[start:min(start+handoverBatch, len(outs))], sign, deliver, leave, deadline)
		handed += len(ids)
		if err != nil {
			fmt.Fprintf(said, "stop: the hand-over records could not be appended, and the sessions not yet handed over are left open: %v\n", err)
			break
		}
	}
	fmt.Fprintf(said, "stop: %d sessions handed over by a hand-over record; %d left open, to be sealed after the interruption\n", handed, open-handed)
	return handed, open
}

// handOverWriting is how a stop's hand-over records are made: sign signs a
// session's record as holder, stamped by stamp; deliver, where
// receiptSink.seals is on, delivers it to the sink within ctx and says
// whether the sink acknowledged it (nil otherwise); leave says on said that
// a session is left open, and why.
func (g *gatewayService) handOverWriting(ctx context.Context, holder string, stamp func() string, said io.Writer) (sign func(*signingKey, handoverOut) (*vObject, error), deliver func(*vObject) bool, leave func(string, error)) {
	leave = func(sessionID string, why error) {
		fmt.Fprintf(said, "stop: session %s is left open, to be sealed after the interruption: %v\n", sessionID, why)
	}
	if g.forwarder != nil && g.forwarder.seals {
		forwarder := g.forwarder
		deliver = func(record *vObject) bool {
			body, digest := sinkDeliveryV3Envelope(sinkKindHandover, canon(record), func(o *vObject) {
				o.set("handover", record)
			})
			return forwarder.deliverOne(ctx, heldReceipt{index: sealIndex, body: body, digest: digest})
		}
	}
	sign = func(key *signingKey, out handoverOut) (*vObject, error) {
		return handoverRecord(key, out, holder, stamp())
	}
	return sign, deliver, leave
}

// markAtStop writes this instance's stopping mark at its first stop signal,
// before it drains (ADR-0084, decision 3), with the stop bound seconds, and
// says what came of it. A mark not written stops nothing.
func (s *kindStart) markAtStop(seconds int64, said io.Writer) {
	marked, err := s.lease.markStopping(seconds)
	switch {
	case err != nil:
		fmt.Fprintf(said, "stop: the stopping mark could not be written, and the stop goes on without it; other instances answer this instance's sessions 409 meanwhile: %v\n", err)
	case !marked:
		fmt.Fprintln(said, "stop: the stopping mark was not written: this instance's row of the start lease has run out or is marked already")
	default:
		fmt.Fprintf(said, "stop: this instance's row of the start lease is marked as stopping, for at most %d seconds; other instances answer its sessions 503 session_handing_over meanwhile\n", seconds)
	}
}

// afterServing is what a clean stop does once serving has ended and before
// the lease is released (runOnKind, then stop): with storage.handOver on
// (on), after a stop that served to its end (code 0) and began at the stop
// signal (stopped ended), and while the lease's renewal still runs -- one
// that ended reported a loss of the lease -- it writes the hand-over records
// within operation. Otherwise it writes nothing, and every session held open
// is left open, as before. From engine version 69 (s.handing, ADR-0089) the
// stop has handed over what it could from the signal on, and this is its
// last pass (stopHandOver.finish).
func (s *kindStart) afterServing(on bool, code int, stopped context.Context, operation time.Duration, said io.Writer) {
	if h := s.handing; h != nil && on && s.service != nil {
		h.finish(s.service, code == 0 && stopped.Err() != nil)
		return
	}
	if !on || code != 0 || stopped.Err() == nil || s.service == nil {
		return
	}
	select {
	case <-s.renewed:
		fmt.Fprintln(said, "stop: no hand-over record is written: the start lease's renewal has ended; the sessions held open are left open, to be sealed after the interruption")
		return
	default:
	}
	s.service.handOverSessions(s.kind.instanceName(), time.Now().Add(operation), nowStamp, said)
}
