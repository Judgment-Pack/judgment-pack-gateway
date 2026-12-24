package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// stopHandOverForTest is a stop's hand-over from engine version 69 as
// stopHolder, each pass bounded by a minute, its lease held while held says
// so, said on said.
func stopHandOverForTest(said *syncBuffer, held func() bool) *stopHandOver {
	return &stopHandOver{holder: stopHolder, operation: time.Minute, stamp: func() string { return stopStamp }, said: said, floor: earlyPassFloor,
		leaseEnded: func() bool { return !held() }}
}

// heldAlways is a lease whose renewal never ends.
func heldAlways() bool { return true }

// stopSessionsIn gives g, over a registry in memory, three sessions held
// open with a receipt: s-idle, with nothing in flight; s-busy, with a call
// admitted and not released; s-unacknowledged, whose receipt the receipt
// sink has not acknowledged.
func stopSessionsIn(t *testing.T, g *gatewayService) *memJudgedLog {
	t.Helper()
	log, w := handoverWriter(t, testSeed, nil)
	head := strings.Repeat("ab", 64)
	unacknowledged := newForwardQueue()
	unacknowledged.add(heldReceipt{index: 0, body: []byte("{}"), digest: "sha256:" + strings.Repeat("0", 64)})
	g.mu.Lock()
	g.registry = w
	g.sessions["s-idle"] = &sessionState{index: 2, prev: head}
	g.sessions["s-busy"] = &sessionState{index: 1, prev: head}
	g.sessions["s-unacknowledged"] = &sessionState{index: 1, prev: head, forward: unacknowledged}
	g.mu.Unlock()
	if err := g.admit("s-busy", ""); err != nil {
		t.Fatal(err)
	}
	return log
}

// At its stop signal, from engine version 69, a stop with no drain closes
// its gate and hands over at once each session with nothing in flight whose
// receipts the sink acknowledged, before it waits for the calls in flight:
// the session handed over is refused from then as the stop refuses, and
// the busy one is not handed over while its call is in flight, but once it
// has ended. The session the sink has not acknowledged is left open, and
// the last pass, once serving has ended, says what was handed over.
func TestAStopFromVersion69HandsOverItsIdleSessionsFirstAndABusyOneOnceIdle(t *testing.T) {
	g, _ := testService(t)
	log := stopSessionsIn(t, g)
	var said syncBuffer
	h := stopHandOverForTest(&said, heldAlways)
	first := make(chan struct{})
	proceed := make(chan struct{})
	g.afterFirstHandOver = func() {
		close(first)
		<-proceed
	}
	stopped, signal := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.drainOnStop(serveStop{stopped: stopped, drain: time.Minute, retryAfter: 7, said: &said, handOver: h})
	}()
	signal()
	<-first
	got := handedOverIn(t, log.bytes())
	if len(got) != 1 || got["s-idle"].count != 2 {
		t.Fatalf("the first pass handed over %+v\n%s", got, said.String())
	}
	if !strings.Contains(said.String(), "stop: 1 sessions with nothing in flight handed over by a hand-over record at the stop signal; 2 other sessions held open are handed over once nothing is in flight in them") {
		t.Fatalf("the first pass said: %s", said.String())
	}
	var refused unavailable
	if err := g.admit("s-idle", ""); !errors.As(err, &refused) {
		t.Fatalf("a call into the session handed over: %v", err)
	}
	close(proceed)
	g.release("s-busy")
	<-done
	got = handedOverIn(t, log.bytes())
	if len(got) != 2 || got["s-busy"].count != 1 || log.appends != 2 {
		t.Fatalf("once the call ended: %+v in %d appends\n%s", got, log.appends, said.String())
	}
	s := &kindStart{service: g, handing: h}
	s.afterServing(true, 0, stopped, time.Minute, &said)
	if !strings.HasSuffix(said.String(), "stop: 2 sessions handed over by a hand-over record; 1 left open, to be sealed after the interruption\n") {
		t.Fatalf("the stop said: %s", said.String())
	}
	if len(handedOverIn(t, log.bytes())) != 2 || log.appends != 2 {
		t.Fatal("the last pass wrote a record more")
	}
}

// During the drain, from engine version 69, a session handed over at the
// signal is no longer held open: a call into it and its seal are answered
// as the stop answers (503 instance_stopping, nothing admitted), not served,
// and the drain ends once the busy session, its call ended, is handed over
// too, long before its bound.
func TestADrainFromVersion69RefusesASessionHandedOverAndEndsOnceAllAre(t *testing.T) {
	g, server := readyService(t)
	log, w := handoverWriter(t, testSeed, nil)
	g.mu.Lock()
	g.registry = w
	g.sessions["s-idle"] = &sessionState{index: 1, prev: strings.Repeat("ab", 64)}
	g.sessions["s-busy"] = &sessionState{index: 1, prev: strings.Repeat("ab", 64)}
	g.mu.Unlock()
	if err := g.admit("s-busy", ""); err != nil {
		t.Fatal(err)
	}
	var said syncBuffer
	h := stopHandOverForTest(&said, heldAlways)
	first := make(chan struct{})
	proceed := make(chan struct{})
	g.afterFirstHandOver = func() {
		close(first)
		<-proceed
	}
	stopped, signal := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.drainOnStop(serveStop{stopped: stopped, drain: 5 * time.Second, hold: time.Minute, retryAfter: 7, said: &said, handOver: h})
	}()
	signal()
	<-first
	status, header, body := acquireInto(t, server, "s-idle")
	requireStopping(t, "a call into the session handed over", status, header, body)
	code, sealed := post(t, server, "/seal", `{"session":"s-idle"}`)
	if code != http.StatusServiceUnavailable || sealed["code"] != codeInstanceStopping {
		t.Fatalf("the seal of the session handed over: %d %v", code, sealed)
	}
	if got := handedOverIn(t, log.bytes()); len(got) != 1 || got["s-idle"].count != 1 {
		t.Fatalf("the first pass: %+v", got)
	}
	close(proceed)
	g.release("s-busy")
	<-done
	if got := handedOverIn(t, log.bytes()); len(got) != 2 {
		t.Fatalf("the drain handed over %+v\n%s", got, said.String())
	}
	if !strings.Contains(said.String(), "stop: the drain ended: no session is held open") {
		t.Fatalf("the drain did not end once every session was handed over: %s", said.String())
	}
}

// Each pass hands over only what handoverEligible admits: a session whose
// receipt the sink has not acknowledged, or with a call in flight, is
// handed over at the pass after the sink acknowledged it or the call
// ended, never before; no session is handed over twice.
func TestEachPassOfTheStopKeepsTheSinkAndInFlightConditions(t *testing.T) {
	g, log := stoppingSessions(t)
	var said syncBuffer
	h := stopHandOverForTest(&said, heldAlways)
	h.begin(g, 0)
	h.first(g, time.Time{})
	if got := handedOverIn(t, log.bytes()); len(got) != 2 || got["s-whole"].count != 2 || got["s-scoped"].count != 1 {
		t.Fatalf("the first pass: %+v", got)
	}
	h.more(g, time.Time{})
	if log.appends != 1 {
		t.Fatalf("a pass with nothing new appended: %d", log.appends)
	}
	g.mu.Lock()
	g.sessions["s-unacknowledged"].forward = newForwardQueue()
	g.mu.Unlock()
	h.more(g, time.Time{})
	if got := handedOverIn(t, log.bytes()); len(got) != 3 || got["s-unacknowledged"].count != 1 {
		t.Fatalf("once the sink acknowledged: %+v", got)
	}
	g.mu.Lock()
	g.sessions["s-in-flight"].inFlight = 0
	g.mu.Unlock()
	h.more(g, time.Time{})
	if got := handedOverIn(t, log.bytes()); len(got) != 4 || got["s-in-flight"].count != 1 || log.appends != 3 {
		t.Fatalf("once nothing was in flight: %+v in %d appends", got, log.appends)
	}
	h.finish(g, true)
	if !strings.HasSuffix(said.String(), "stop: 4 sessions handed over by a hand-over record; 4 left open, to be sealed after the interruption\n") {
		t.Fatalf("the stop said: %s", said.String())
	}
}

// A pass writes nothing once the lease's renewal has ended, nor where the
// stop's bound has passed; a stop that did not end cleanly runs no last
// pass, and the records written before stay written.
func TestAStopFromVersion69WritesNoRecordWithoutItsLeaseOrPastItsBound(t *testing.T) {
	g, log := stoppingSessions(t)
	var said syncBuffer
	held := true
	h := stopHandOverForTest(&said, func() bool { return held })
	h.begin(g, 0)
	h.mu.Lock()
	h.end = time.Now().Add(-time.Second)
	h.mu.Unlock()
	h.first(g, time.Time{})
	if log.appends != 0 || len(handedOverIn(t, log.bytes())) != 0 {
		t.Fatal("a pass past the stop's bound wrote a record")
	}
	h.begin(g, 0)
	h.first(g, time.Time{})
	if got := handedOverIn(t, log.bytes()); len(got) != 2 {
		t.Fatalf("within the bound: %+v", got)
	}
	g.mu.Lock()
	g.sessions["s-in-flight"].inFlight = 0
	g.mu.Unlock()
	held = false
	h.more(g, time.Time{})
	if log.appends != 1 || !strings.Contains(said.String(), "stop: no more hand-over records are written: the start lease's renewal has ended") {
		t.Fatalf("without the lease: %d appends: %s", log.appends, said.String())
	}
	held = true
	h.finish(g, false)
	if log.appends != 1 || !strings.HasSuffix(said.String(), "stop: 2 sessions handed over by a hand-over record; 6 left open, to be sealed after the interruption\n") {
		t.Fatalf("a stop not clean: %d appends: %s", log.appends, said.String())
	}
}

// The stop hands over from its signal on only with storage.handOver from
// engine version 69; at version 68, or without the member, as before.
func TestTheStopHandsOverFromItsSignalFromVersion69Alone(t *testing.T) {
	for _, tc := range []struct {
		version  string
		handOver bool
		want     bool
	}{
		{handOverFirstVersion, true, true},
		{"68", true, false},
		{handOverVersion, true, false},
		{handOverFirstVersion, false, false},
	} {
		cfg := engineConfig{version: tc.version, storage: &storageSpec{several: true, handOver: tc.handOver}}
		if got := handsOverAtTheSignal(cfg); got != tc.want {
			t.Fatalf("version %s, handOver %v: %v", tc.version, tc.handOver, got)
		}
	}
}

// untilPassed waits for the instant until to have passed: a pass bounded by
// it finds its bound passed from then.
func untilPassed(until time.Time) {
	<-time.After(time.Until(until) + time.Millisecond)
}

// chosenIn is whether g holds the session chosen for a hand-over record.
func chosenIn(g *gatewayService, sessionID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sessions[sessionID].handedOver
}

// An early pass with less than its floor left to the end of the drain or
// wait it runs in chooses nothing: no session is flagged, and the last pass
// hands the sessions over, as a version 68 stop would have.
func TestAnEarlyPassInsideItsFloorChoosesNothingAndTheLastPassHandsOver(t *testing.T) {
	g, log := stoppingSessions(t)
	var said syncBuffer
	h := stopHandOverForTest(&said, heldAlways)
	h.begin(g, 0)
	h.first(g, time.Now().Add(h.floor/2))
	h.more(g, time.Now().Add(h.floor/2))
	if log.appends != 0 || chosenIn(g, "s-whole") || chosenIn(g, "s-scoped") {
		t.Fatalf("an early pass inside its floor: %d appends\n%s", log.appends, said.String())
	}
	h.finish(g, true)
	if got := handedOverIn(t, log.bytes()); len(got) != 2 || got["s-whole"].count != 2 || got["s-scoped"].count != 1 || log.appends != 1 {
		t.Fatalf("the last pass: %+v in %d appends\n%s", got, log.appends, said.String())
	}
	if !strings.HasSuffix(said.String(), "stop: 2 sessions handed over by a hand-over record; 6 left open, to be sealed after the interruption\n") {
		t.Fatalf("the stop said: %s", said.String())
	}
}

// An early pass whose bound passes while it signs its batch clears the flag
// of each session whose record it never signed, which the last pass then
// hands over; a session whose record it signed and could not append by its
// bound stays chosen, refused, and is never signed again. Neither ends the
// writing.
func TestAnEarlyPassPastItsBoundClearsWhatItDidNotSignAndTheLastPassRuns(t *testing.T) {
	g, log := stoppingSessions(t)
	var said syncBuffer
	h := stopHandOverForTest(&said, heldAlways)
	h.floor = 0
	h.begin(g, 0)
	until := time.Now().Add(500 * time.Millisecond)
	signed := map[string]int{}
	g.beforeHandoverSigned = func(sessionID string) {
		signed[sessionID]++
		if sessionID == "s-whole" {
			untilPassed(until)
		}
	}
	h.first(g, until)
	if log.appends != 0 || chosenIn(g, "s-whole") || !chosenIn(g, "s-scoped") {
		t.Fatalf("the early pass: %d appends, s-whole chosen %v, s-scoped chosen %v\n%s", log.appends, chosenIn(g, "s-whole"), chosenIn(g, "s-scoped"), said.String())
	}
	if strings.Contains(said.String(), "no more hand-over records") ||
		!strings.Contains(said.String(), "stop: session s-scoped is left open, to be sealed after the interruption: its hand-over record was signed and not appended within its pass's bound") ||
		strings.Contains(said.String(), "session s-whole") {
		t.Fatalf("the early pass said: %s", said.String())
	}
	h.finish(g, true)
	if got := handedOverIn(t, log.bytes()); len(got) != 1 || got["s-whole"].count != 2 || log.appends != 1 {
		t.Fatalf("the last pass: %+v in %d appends\n%s", got, log.appends, said.String())
	}
	if signed["s-scoped"] != 1 || signed["s-whole"] != 2 {
		t.Fatalf("records signed: %v", signed)
	}
	g.mu.Lock()
	refused := g.handedOverRefusal(g.sessions["s-scoped"])
	g.mu.Unlock()
	if refused == nil {
		t.Fatal("the session whose record was signed and not appended is served again")
	}
	if !strings.HasSuffix(said.String(), "stop: 1 sessions handed over by a hand-over record; 7 left open, to be sealed after the interruption\n") {
		t.Fatalf("the stop said: %s", said.String())
	}
}

// An early pass's append whose commit is not known, answered once its bound
// has passed, ends the writing as before: its sessions stay chosen and
// refused, each with the one record the append may have made, and the last
// pass appends nothing.
func TestAnEarlyPassWhoseCommitIsNotKnownEndsTheWriting(t *testing.T) {
	g, log := stoppingSessions(t)
	var said syncBuffer
	h := stopHandOverForTest(&said, heldAlways)
	h.floor = 0
	h.begin(g, 0)
	until := time.Now().Add(500 * time.Millisecond)
	log.hold = func() { untilPassed(until) }
	log.failAfter = &storeError{fault: faultDurability, op: "append", written: 1, committing: true, err: errors.New("the commit's answer was lost")}
	h.first(g, until)
	log.hold, log.failAfter = nil, nil
	if !strings.Contains(said.String(), "stop: no more hand-over records are written: the hand-over records could not be appended: the commit's answer was lost") {
		t.Fatalf("the early pass said: %s", said.String())
	}
	g.mu.Lock()
	g.sessions["s-in-flight"].inFlight = 0
	g.mu.Unlock()
	h.finish(g, true)
	if got := handedOverIn(t, log.bytes()); len(got) != 2 || log.appends != 1 || !chosenIn(g, "s-whole") || !chosenIn(g, "s-scoped") || chosenIn(g, "s-in-flight") {
		t.Fatalf("after a commit not known: %+v in %d appends\n%s", got, log.appends, said.String())
	}
}

// An early pass's append that fails before its bound has passed ends the
// writing as before, though its fault is the one a bound passing gives: the
// last pass appends nothing.
func TestAnEarlyPassWhoseAppendFailsWithinItsBoundEndsTheWriting(t *testing.T) {
	g, log := stoppingSessions(t)
	var said syncBuffer
	h := stopHandOverForTest(&said, heldAlways)
	h.begin(g, 0)
	log.fail = storeFailure(faultDurability, "append", errors.New("the database connection failed: the server closed the connection"))
	h.first(g, time.Now().Add(time.Minute))
	log.fail = nil
	h.finish(g, true)
	if log.appends != 0 || !strings.Contains(said.String(), "stop: no more hand-over records are written: the hand-over records could not be appended: the database connection failed") {
		t.Fatalf("a failed append: %d appends\n%s", log.appends, said.String())
	}
}

// The records of a batch are signed under the key read once before them;
// where the key in force is another by the append, the batch is refused,
// nothing appended, and the writing ends.
func TestABatchSignedUnderAKeyNoLongerInForceIsNotAppended(t *testing.T) {
	g, log := stoppingSessions(t)
	var said syncBuffer
	h := stopHandOverForTest(&said, heldAlways)
	h.begin(g, 0)
	other := newSigningKey(newSeedSigner(bytes.Repeat([]byte{7}, 32)))
	g.beforeHandoverSigned = func(string) { g.registry.signing.switchTo(other) }
	h.first(g, time.Time{})
	if log.appends != 0 || !strings.Contains(said.String(), "stop: no more hand-over records are written: the hand-over records could not be appended: the key that signs seals changed while the hand-over records were signed") {
		t.Fatalf("a key switched while signing: %d appends\n%s", log.appends, said.String())
	}
}
