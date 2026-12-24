package main

// The stop's hand-over from engine version 69 (handOverFirstVersion,
// ADR-0089, which amends ADR-0084 decisions 3, 5 and 6), with
// storage.handOver on, on the PostgreSQL kind in the several-instances
// mode. A version 68 file writes every record once serving has ended
// (afterServing, handover_write.go), as before.
//
// At the first stop signal the instance writes its stopping mark
// (markAtStop) and is stopping from then: its gate closes for the stop, or
// its drain begins (drainOnStop). Then:
//
//   - the first pass: one signed hand-over record for every session it
//     holds that handoverEligible admits -- open, with a receipt, nothing
//     in flight, no failed write, no seal held, and every receipt
//     acknowledged by the receipt sink where one is named -- appended in
//     batches as before;
//   - the drain, where drainSeconds is set, and the wait for the calls in
//     flight, as before; at each of their polls (drainPollEvery) and once
//     nothing is in flight, a pass for the sessions that have become
//     eligible since: their calls ended, or the sink acknowledged their
//     receipts;
//   - once serving has ended and before the lease is released, the last
//     pass, where the stop ended cleanly with its lease held, as the
//     records were written before this version.
//
// A pass chooses each batch's sessions under the gateway's lock and marks
// every one chosen handedOver there, before its record is signed. Admission
// takes the same lock, refuses a session marked handedOver, and only then
// counts a call in flight in it (admitTargetWaiting, admitActionTarget); a
// call's count spans its source and its whole receipt step, the durable
// part the step runs under the session's lock alone (ADR-0087) included,
// and is let go under the gateway's lock (release). So a session is chosen
// only while no receipt of it is being made at this instance, and none is
// made, nor a seal, after it is chosen, whether or not its record's append
// succeeds: a call into it, or a seal of it, is answered as the stop
// answers (handedOverRefusal, 503 instance_stopping).
//
// Every pass ends by its start plus operationSeconds and by the stop's
// records' bound, drainSeconds plus twice operationSeconds plus the
// requests' grace at the end of serving (serveOn) from the signal: the
// bound the records had before this version. An early pass -- the first,
// and those of the drain and of the wait -- ends by the end of the drain or
// wait it runs in as well, and chooses nothing where less than
// earlyPassFloor of it is left: its sessions are left to a later pass, the
// last one at the latest. A session not chosen by its pass's end is left to
// a later pass, or open. A record not signed by its pass's end is not
// written; at an early pass its session's flag is cleared again, under the
// gateway's lock, and a later pass may hand it over. A key service that
// signs seals keeps the service's lifetime while serving lasts, as the
// receipts it signs do, and is given a lifetime of its own for the last
// pass alone, as before. From an append that fails, a renewal of the lease
// that ended, a stop that did not end cleanly, or a database found gone
// back, the stop writes no more records; the sessions not handed over are
// left open, to be sealed after the interruption. An early pass's append
// that ran out of that pass's own bound, nothing of it committed
// (appendRanOutOfItsBound), is not such a failure: its sessions, their
// records signed, stay chosen and are left open, and the passes after it
// go on. An append whose commit is not known is: its sessions stay chosen,
// and the stop writes no more records.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

// errHandoverPassEnded is why a session chosen for a record is left open
// where its pass's bound passed before its record was signed.
var errHandoverPassEnded = errors.New("the stop's bound for its hand-over records passed before the record was signed")

// earlyPassFloor is the least time an early pass must have left to the end
// of the drain or wait it runs in to choose any session: one second, a
// round trip of a batch's append many times over, and the least
// operationSeconds admits. With less left, the sessions are left to a
// later pass, the last one at the latest, which a version 68 stop would
// have handed them over in.
const earlyPassFloor = time.Second

// stopHandOver is a stop's hand-over from engine version 69: the
// instance's name, each pass's bound, whether the lease's renewal has
// ended, and what was handed over so far.
type stopHandOver struct {
	holder     string
	operation  time.Duration
	leaseEnded func() bool
	stamp      func() string
	said       io.Writer

	// mu makes one pass at a time, and guards what follows
	mu sync.Mutex
	// end is the stop's records' bound, from the signal (begin); zero
	// until then
	end time.Time
	// chosen and handed count the sessions chosen for a record, and those
	// whose record was appended
	chosen, handed int
	// ended is set once the stop writes no more records; last once the
	// last pass ran
	ended, last bool
	// floor is the least time an early pass must have left to its end
	// (earlyPassFloor)
	floor time.Duration
}

// handsOverAtTheSignal is whether cfg's stop hands over from its signal on:
// storage.handOver, which only the several-instances mode of the PostgreSQL
// kind takes, from engine version 69.
func handsOverAtTheSignal(cfg engineConfig) bool {
	return cfg.storage.handOver && versionAtLeast(cfg.version, handOverFirstVersion)
}

// stopHandOverFor is s's hand-over at its stop from engine version 69,
// each pass bounded by operation, said on said.
func (s *kindStart) stopHandOverFor(operation time.Duration, said io.Writer) *stopHandOver {
	return &stopHandOver{holder: s.kind.instanceName(), operation: operation, stamp: nowStamp, said: said, floor: earlyPassFloor,
		leaseEnded: func() bool {
			select {
			case <-s.renewed:
				return true
			default:
				return false
			}
		}}
}

// shutdownGrace is how long serving waits, once the service's lifetime has
// ended, for the requests still open (serveOn).
func (g *gatewayService) shutdownGrace() time.Duration {
	return g.waitDelay + 10*time.Second
}

// begin starts the records' bound at the stop signal: hold (drainSeconds),
// twice the operation's bound and g's shutdown grace from now.
func (h *stopHandOver) begin(g *gatewayService, hold time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.end = time.Now().Add(hold + 2*h.operation + g.shutdownGrace())
}

// endWriting says once why the stop writes no more records, under h.mu.
func (h *stopHandOver) endWriting(why string) {
	if h.ended {
		return
	}
	h.ended = true
	fmt.Fprintf(h.said, "stop: no more hand-over records are written: %s; the sessions held open and not handed over are left open, to be sealed after the interruption\n", why)
}

// pass is one pass of the stop's hand-over over g, under h.mu, where the
// stop still writes records, ending by until where it is not zero: the end
// of the drain or of the wait for the calls in flight it runs in, which a
// pass does not prolong, and which leaves an early pass less than h.floor
// of it choosing nothing. bind is the last pass, which gives a key service
// that signs seals a lifetime of its own; no other pass may. It answers how
// many records it appended.
func (h *stopHandOver) pass(g *gatewayService, bind bool, until time.Time) int {
	if h.ended || h.end.IsZero() {
		return 0
	}
	if h.leaseEnded() {
		h.endWriting("the start lease's renewal has ended")
		return 0
	}
	if !bind && !until.IsZero() && time.Until(until) < h.floor {
		return 0
	}
	deadline := time.Now().Add(h.operation)
	if h.end.Before(deadline) {
		deadline = h.end
	}
	if !until.IsZero() && until.Before(deadline) {
		deadline = until
	}
	// chosen counts the sessions the pass still holds chosen: not those
	// whose flags it cleared again
	chosen, handed, ended := g.handOverPass(h.holder, deadline, h.stamp, h.said, bind)
	h.chosen += chosen
	h.handed += handed
	if ended != "" {
		h.endWriting(ended)
	}
	return handed
}

// first is the first pass, at the stop signal and before the drain or the
// wait for the calls in flight, ending by until, and says what it did.
func (h *stopHandOver) first(g *gatewayService, until time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.last {
		return
	}
	handed := h.pass(g, false, until)
	fmt.Fprintf(h.said, "stop: %d sessions with nothing in flight handed over by a hand-over record at the stop signal; %d other sessions held open are handed over once nothing is in flight in them and the receipt sink has acknowledged their receipts, as far as the stop's bound allows\n", handed, g.heldOpenNotHandedOver())
}

// more is a pass during the drain or the wait for the calls in flight,
// ending by until, for the sessions that have become eligible since the
// last one.
func (h *stopHandOver) more(g *gatewayService, until time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.last {
		return
	}
	if handed := h.pass(g, false, until); handed > 0 {
		fmt.Fprintf(h.said, "stop: %d more sessions handed over by a hand-over record, nothing in flight in them any more\n", handed)
	}
}

// finish is the last pass, once serving has ended and before the lease is
// released, where the stop ended cleanly (clean), and says how many
// sessions the stop handed over and how many it left open. A stop no
// signal began wrote nothing, and says nothing, as before.
func (h *stopHandOver) finish(g *gatewayService, clean bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.last = true
	if h.end.IsZero() {
		return
	}
	if !clean {
		h.endWriting("the stop did not end cleanly: the start lease was lost, or requests were still open at its end")
	}
	h.pass(g, true, time.Time{})
	fmt.Fprintf(h.said, "stop: %d sessions handed over by a hand-over record; %d left open, to be sealed after the interruption\n", h.handed, g.heldOpenNotHandedOver()+h.chosen-h.handed)
}

// heldOpenNotHandedOver is how many sessions g holds that are neither
// sealed nor chosen for a hand-over record.
func (g *gatewayService) heldOpenNotHandedOver() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, state := range g.sessions {
		if !state.sealed && !state.handedOver {
			n++
		}
	}
	return n
}

// chooseForHandOver chooses, under the gateway's lock, at most n of the
// sessions g holds that handoverEligible admits, the lowest ids first, as
// holder, and marks each one handedOver there: none is chosen twice, and
// from then none is admitted into, minted into or sealed at this instance.
// Once the kind found the database went back it chooses none (wentBack): a
// record carries a count and head from memory the store may no longer
// hold.
func (g *gatewayService) chooseForHandOver(holder string, n int) (outs []handoverOut, wentBack bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.kindWentBack() {
		return nil, true
	}
	for id, state := range g.sessions {
		if handoverEligible(state) {
			outs = append(outs, handoverOut{sessionID: id, count: state.index, head: state.prev, scope: state.scope, salt: state.scopeSalt, holder: holder})
		}
	}
	slices.SortFunc(outs, func(a, b handoverOut) int { return cmp.Compare(a.sessionID, b.sessionID) })
	if len(outs) > n {
		outs = outs[:n]
	}
	for _, out := range outs {
		g.sessions[out.sessionID].handedOver = true
	}
	return outs, false
}

// unchoose clears again, under the gateway's lock, the flag of each
// session of outs that an early pass chose and signed no record of, which
// no append included: from its choice to here nothing was admitted into it
// nor sealed, so it is as it was, and a later pass may hand it over. A
// session that is not as it was chosen -- not held, sealed, not flagged, or
// at another count or head -- keeps its flag, and is answered in kept.
func (g *gatewayService) unchoose(outs []handoverOut) (cleared int, kept []handoverOut) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, out := range outs {
		state := g.sessions[out.sessionID]
		if state == nil || !state.handedOver || state.sealed || state.index != out.count || state.prev != out.head {
			kept = append(kept, out)
			continue
		}
		state.handedOver = false
		cleared++
	}
	return cleared, kept
}

// handOverPass writes, as holder and by deadline, the hand-over records of
// the sessions g holds that handoverEligible admits, one batch chosen at a
// time (chooseForHandOver) and appended (appendHandoverBatch) before the
// next is chosen, each record stamped by stamp. bind is the last pass,
// which gives a key service that signs seals a lifetime of its own, ending
// at deadline. An early pass clears the flags of the sessions whose records
// its bound left unsigned (unchoose), and goes on past an append that ran
// out of its bound with nothing committed (errHandoverAppendBound); the
// last pass leaves both open, and ends at the latter. It answers how many
// sessions it still holds chosen and how many it handed over, and, where
// the stop must write no more records, why.
func (g *gatewayService) handOverPass(holder string, deadline time.Time, stamp func() string, said io.Writer, bind bool) (chosen, handed int, ended string) {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	sign, deliver, leave := g.handOverWriting(ctx, holder, stamp, said)
	signBy := func(key *signingKey, out handoverOut) (*vObject, error) {
		if g.beforeHandoverSigned != nil {
			g.beforeHandoverSigned(out.sessionID)
		}
		if !time.Now().Before(deadline) {
			return nil, errHandoverPassEnded
		}
		return sign(key, out)
	}
	bound := false
	for time.Now().Before(deadline) {
		outs, wentBack := g.chooseForHandOver(holder, handoverBatch)
		if wentBack {
			return chosen, handed, "the database was found gone back, and the store may not hold the receipts this instance counts"
		}
		if len(outs) == 0 {
			break
		}
		chosen += len(outs)
		if bind && !bound {
			if b, ok := g.registry.signing.key().signer.(lifeBinder); ok {
				b.bindLife(ctx)
			}
			bound = true
		}
		got := g.registry.appendHandoverBatch(outs, signBy, deliver, leave, deadline)
		handed += len(got.appended)
		kept := got.unsigned
		if !bind {
			var cleared int
			cleared, kept = g.unchoose(got.unsigned)
			chosen -= cleared
		}
		for _, out := range kept {
			leave(out.sessionID, fmt.Errorf("its hand-over record could not be signed: %w", errHandoverPassEnded))
		}
		if !bind && errors.Is(got.err, errHandoverAppendBound) {
			for _, id := range got.unappended {
				leave(id, fmt.Errorf("its hand-over record was signed and not appended within its pass's bound, and is not signed again: %w", got.err))
			}
			break
		}
		if got.err != nil {
			return chosen, handed, fmt.Sprintf("the hand-over records could not be appended: %v", got.err)
		}
	}
	return chosen, handed, ""
}
