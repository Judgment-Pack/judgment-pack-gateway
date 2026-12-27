package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// takeupFixture is handover-taken-up's store cut to its first receipt, the
// count its record names, with that record and the take-up line the corpus
// holds for it.
type takeupFixture struct {
	store, authority, record, takeup, head string
	// second is the vector's receipt 1, which the store does not hold
	second []byte
}

func newTakeupFixture(t *testing.T) takeupFixture {
	t.Helper()
	var vec storeVector
	readJSON(t, corpusPath("stores", "handover-taken-up.json"), &vec)
	tmp, storeRoot, _, _, err := materializeVector(vec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	second, err := os.ReadFile(filepath.Join(storeRoot, "receipts", "s1", "1.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"1.json", "2.json"} {
		if err := os.Remove(filepath.Join(storeRoot, "receipts", "s1", name)); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(vec.Registry, "\n")
	head, ok := topLevelSignature([]byte(readFile(t, filepath.Join(storeRoot, "receipts", "s1", "0.json"))))
	if !ok || !strings.Contains(lines[0], `"kind":"session-handover"`) || !strings.Contains(lines[1], `"kind":"session-takeup"`) {
		t.Fatal("handover-taken-up is not a record, its take-up line, and a seal")
	}
	return takeupFixture{store: storeRoot, authority: vec.Authority, record: lines[0], takeup: lines[1], head: head, second: second}
}

// fakeTaker is the kind's part of a take-up over a store directory: the
// holding it settles, the session as verification reads it, and the turn,
// each step noted, with the registry as it stood at the turn.
type fakeTaker struct {
	name     string
	holding  *takeUpHolding
	store    string
	log      *memJudgedLog
	during   func()
	turnLost bool
	guard    takeupGuard
	steps    []string
	atTurn   []byte
}

func (f *fakeTaker) claimsSeries() bool   { return true }
func (f *fakeTaker) instanceName() string { return f.name }
func (f *fakeTaker) claimSeries(string, string) (seriesClaim, string, error) {
	return seriesLeftOpen, "", nil
}
func (f *fakeTaker) seriesHolding(string) (seriesClaim, string, error) {
	return seriesLeftOpen, "", nil
}
func (f *fakeTaker) takesUp() bool                 { return true }
func (f *fakeTaker) takesUpLeftOpen() bool         { return false }
func (f *fakeTaker) operationBound() time.Duration { return 0 }
func (f *fakeTaker) takeupGuard() *takeupGuard     { return &f.guard }

func (f *fakeTaker) settleTakeUp(string, string) (*takeUpHolding, seriesClaim, string, error) {
	f.steps = append(f.steps, "settle")
	if f.holding == nil {
		return nil, seriesLeftOpen, "", nil
	}
	h := *f.holding
	return &h, seriesLeftOpen, "", nil
}

func (f *fakeTaker) readTakeUp(name, _ string, _ []reachedKey, _ time.Time) (sessionReading, *retention, string, error) {
	f.steps = append(f.steps, "read")
	if f.during != nil {
		f.during()
	}
	reading, err := fsSessionReading(f.store, name)
	return reading, &retention{}, "", err
}

func (f *fakeTaker) claimTakeUp(string, string, *takeUpHolding, int64, string) (seriesClaim, string, error) {
	f.steps = append(f.steps, "turn")
	f.atTurn = f.log.bytes()
	if f.turnLost {
		return seriesHeldElsewhere, "", nil
	}
	return seriesHeldHere, "", nil
}

// takingUpIn is leftInStore as an admission or a seal reaches it: its part
// under the gateway's lock, and a take-up's read and verification of the
// session's chain with the lock let go (takingUp, #792).
func takingUpIn(g *gatewayService, sessionID, scope string, acquiring bool) error {
	return g.takingUp(func() error {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.leftInStore(sessionID, scope, acquiring)
	})
}

// takerOver is instance holder's service over the registry log, holding
// no session, whose series the holder table says from was the last to hold.
func takerOver(t *testing.T, fx takeupFixture, log *memJudgedLog, holder, from string) (*gatewayService, *fakeTaker) {
	t.Helper()
	w, err := newRegistryWriterOnWith(log, "registry", corpusSeed(t), newSignerHolder(newSeedSigner(corpusSeed(t))), func() (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeTaker{name: handoverHolders[holder], store: fx.store, log: log}
	if from != "" {
		f.holding = &takeUpHolding{holder: handoverHolders[from], turn: 1}
	}
	w.read.guard = &f.guard
	// the traffic lines stay queued, for queuedLines to read
	reports := newDiagnosticStream(func() io.Writer { return io.Discard })
	reports.once.Do(func() {})
	g := &gatewayService{registry: w, sessions: map[string]*sessionState{}, authority: fx.authority, claimer: f, taker: f, reports: reports}
	return g, f
}

// queuedLines is the traffic lines g's take-ups queued.
func queuedLines(g *gatewayService) string {
	var lines []string
	for {
		select {
		case line := <-g.reports.traffic:
			lines = append(lines, line)
		default:
			return strings.Join(lines, "\n")
		}
	}
}

func fixTakeupStamp(t *testing.T) {
	t.Helper()
	takeupStamp = func() string { return "2026-07-31T00:00:00Z" }
	t.Cleanup(func() { takeupStamp = nowStamp })
}

// A take-up follows ADR-0084's order: the holder settled, the registry read,
// the rows read, the take-up line appended, and only then the turn. The line
// is the corpus's, byte for byte, which both verifiers load; the session is
// held at the record's count and head, so the first receipt chains from
// them; and another instance after it refuses, the record no longer being
// the session's latest line.
func TestATakeUpAppendsItsLineBeforeItsTurnAndHoldsTheRecordsCountAndHead(t *testing.T) {
	fixTakeupStamp(t)
	fx := newTakeupFixture(t)
	log := &memJudgedLog{data: []byte(fx.record + "\n")}
	g, f := takerOver(t, fx, log, "B", "A")
	if err := takingUpIn(g, "s1", "", true); err != nil {
		t.Fatalf("the take-up: %v (steps %v)", err, f.steps)
	}
	if !slices.Equal(f.steps, []string{"settle", "read", "turn"}) {
		t.Fatalf("the steps: %v", f.steps)
	}
	want := fx.record + "\n" + fx.takeup + "\n"
	if string(f.atTurn) != want {
		t.Fatalf("at the turn the registry is\n%s\nnot the record and its take-up line", f.atTurn)
	}
	if got := string(log.bytes()); got != want {
		t.Fatalf("the registry is\n%s\nnot\n%s", got, want)
	}
	state := g.sessions["s1"]
	if state == nil || state.index != 1 || state.prev != fx.head || state.created || state.scope != "" || state.sealed {
		t.Fatalf("the session held: %+v", state)
	}

	// a second instance, after the take-up: nothing appended, nothing held
	c, cf := takerOver(t, fx, log, "C", "A")
	err := takingUpIn(c, "s1", "", true)
	var refused badRequest
	if !errors.As(err, &refused) || !leftOpen(err.Error()) || c.sessions["s1"] != nil || slices.Contains(cf.steps, "turn") || string(log.bytes()) != want {
		t.Fatalf("a second take-up: %v, steps %v", err, cf.steps)
	}
}

// Two instances take up one record at once: the take-up lines are appended
// one at a time under the registry's lock, and the second's append, which
// reads what was appended since its step 3 in the same append, finds the
// first's line. Exactly one take-up line is written; the loser takes no
// turn, holds nothing, and is answered 409.
func TestOfTwoInstancesTakingUpOneRecordExactlyOneLineIsWritten(t *testing.T) {
	fixTakeupStamp(t)
	fx := newTakeupFixture(t)
	log := &memJudgedLog{data: []byte(fx.record + "\n")}
	b, bf := takerOver(t, fx, log, "B", "A")
	c, cf := takerOver(t, fx, log, "C", "A")
	// C runs its whole take-up after B's step 3 and before B's step 6
	bf.during = func() {
		if err := takingUpIn(c, "s1", "", true); err != nil {
			t.Errorf("the first take-up: %v", err)
		}
	}
	err := takingUpIn(b, "s1", "", true)
	var held sessionHeldElsewhere
	if !errors.As(err, &held) {
		t.Fatalf("the second take-up is answered %v, not 409", err)
	}
	if b.sessions["s1"] != nil || slices.Contains(bf.steps, "turn") || c.sessions["s1"] == nil || !slices.Contains(cf.steps, "turn") {
		t.Fatalf("B held %v (steps %v), C held %v (steps %v)", b.sessions["s1"], bf.steps, c.sessions["s1"], cf.steps)
	}
	if n := strings.Count(string(log.bytes()), `"kind":"session-takeup"`); n != 1 || !strings.Contains(string(log.bytes()), handoverHolderDigest(handoverHolders["C"], "s1")) {
		t.Fatalf("%d take-up lines:\n%s", n, log.bytes())
	}
}

// Nothing but the record, the session's latest line, takes a session up;
// what a run-time login can write -- the holder table, a copy of an old
// line, rows that do not match -- refuses before anything is appended, and
// no turn is taken. A take-up line whose append fails, or whose outcome is
// not known, takes no turn either, and the instance holds nothing.
func TestATakeUpRefusesBeforeItWritesWhereAStepDoesNotHold(t *testing.T) {
	fixTakeupStamp(t)
	fx := newTakeupFixture(t)
	other := strings.Repeat("ab", 64)
	// a record of s1 by A at count 1 over head, scope and salt, signed by
	// the corpus key
	recordOf := func(head, scope, salt string) string {
		t.Helper()
		log := &memJudgedLog{}
		w, err := newRegistryWriterOnWith(log, "registry", corpusSeed(t), newSignerHolder(newSeedSigner(corpusSeed(t))), func() (bool, error) { return true, nil })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.appendHandovers([]handoverOut{{sessionID: "s1", count: 1, head: head, scope: scope, salt: salt}}, func(key *signingKey, out handoverOut) (*vObject, error) {
			return handoverRecord(key, out, handoverHolders["A"], "2026-07-31T00:00:00Z")
		}, nil, func(id string, why error) { t.Fatalf("%s: %v", id, why) }, time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		return string(log.bytes())
	}
	// B's record after its take-up, so the record the table could name
	// back is not the latest
	again := func() string {
		t.Helper()
		log := &memJudgedLog{data: []byte(fx.record + "\n" + fx.takeup + "\n")}
		g, _ := takerOver(t, fx, log, "B", "A")
		g.sessions["s1"] = &sessionState{index: 1, prev: fx.head}
		var said bytes.Buffer
		if handed, _ := g.handOverSessions(handoverHolders["B"], time.Now().Add(time.Minute), func() string { return "2026-07-31T00:00:01Z" }, &said); handed != 1 {
			t.Fatalf("B hands its taken-up session over again: %q", said.String())
		}
		return string(log.bytes())
	}()
	for _, tc := range []struct {
		name     string
		registry string
		holder   string
		cut      func(*fakeTaker, *memJudgedLog)
		keep     bool // the store keeps receipt 1: a count the record does not name
		want     string
		turn     bool
		step     string // what the diagnostics line says refused
	}{
		{name: "no record", step: "step 3 refused", registry: "", holder: "A", want: "left-open"},
		{name: "the table names another holder", step: "step 4 refused", registry: fx.record + "\n", holder: "C", want: "left-open"},
		{name: "the table names the holder back to an earlier record", step: "step 4 refused", registry: again, holder: "A", want: "left-open"},
		{name: "the latest line is a take-up line", step: "step 3 refused", registry: fx.record + "\n" + fx.takeup + "\n", holder: "A", want: "left-open"},
		{name: "a copy of the record replayed after its take-up", step: "step 3 refused", registry: fx.record + "\n" + fx.takeup + "\n" + fx.record + "\n", holder: "A", want: "left-open"},
		{name: "the store holds more receipts than the record counts", step: "step 5 refused: the store holds 2 receipts", registry: fx.record + "\n", holder: "A", keep: true, want: "left-open"},
		{name: "the record's head is not the receipts'", step: "step 5 refused: the receipt at the record", registry: recordOf(other, "", ""), holder: "A", want: "left-open"},
		{name: "the record names a scope the receipts do not carry", step: "step 5 refused: the session of no scope", registry: recordOf(fx.head, "team-a", strings.Repeat("cd", 32)), holder: "A", want: "left-open"},
		{name: "the holder's row did not settle", step: "step 1 refused", registry: fx.record + "\n", holder: "", want: "left-open"},
		{name: "the database went back", step: "step 2 refused: a renewal of this instance", registry: fx.record + "\n", holder: "A", want: "left-open",
			cut: func(f *fakeTaker, _ *memJudgedLog) { f.guard.stop(takeupLeaseWentBack) }},
		{name: "the append fails, or its outcome is not known", step: "its take-up line's append failed, or its outcome is not known", registry: fx.record + "\n", holder: "A", want: "503",
			cut: func(_ *fakeTaker, log *memJudgedLog) { log.fail = errors.New("the commit's answer was lost") }},
		{name: "the turn is lost", step: "", registry: fx.record + "\n", holder: "A", want: "409", turn: true,
			cut: func(f *fakeTaker, _ *memJudgedLog) { f.turnLost = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &memJudgedLog{data: []byte(tc.registry)}
			g, f := takerOver(t, fx, log, "B", tc.holder)
			if tc.cut != nil {
				tc.cut(f, log)
			}
			if tc.keep {
				second := filepath.Join(fx.store, "receipts", "s1", "1.json")
				if err := os.WriteFile(second, fx.second, 0o600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Remove(second) })
			}
			err := takingUpIn(g, "s1", "", true)
			var got string
			var bad badRequest
			var held sessionHeldElsewhere
			var unavailable storeUnavailable
			switch {
			case errors.As(err, &bad) && leftOpen(err.Error()):
				got = "left-open"
			case errors.As(err, &held):
				got = "409"
			case errors.As(err, &unavailable):
				got = "503"
			}
			if said := queuedLines(g); got != tc.want || g.sessions["s1"] != nil || !strings.Contains(said, tc.step) {
				t.Fatalf("answered %v (%s), held %+v, steps %v, said %q", err, got, g.sessions["s1"], f.steps, said)
			}
			if slices.Contains(f.steps, "turn") != tc.turn {
				t.Fatalf("the turn was taken: %v", f.steps)
			}
			if !tc.turn && string(log.bytes()) != tc.registry {
				t.Fatalf("the registry changed:\n%s", log.bytes())
			}
		})
	}

	// a seal in the registry is answered as a sealed session
	log := &memJudgedLog{data: []byte(fx.record + "\n")}
	g, f := takerOver(t, fx, log, "B", "A")
	if _, err := g.registry.seal("s1", 1, "2026-07-31T00:00:01Z"); err != nil {
		t.Fatal(err)
	}
	sealed := log.bytes()
	if err := takingUpIn(g, "s1", "", true); err == nil || !strings.Contains(err.Error(), "session is sealed in the registry: s1") ||
		g.sessions["s1"] != nil || slices.Contains(f.steps, "turn") || !bytes.Equal(log.bytes(), sealed) {
		t.Fatalf("a sealed session: %v, steps %v", err, f.steps)
	}
}

// The line an instance last walked not found again in its place -- the
// registry restored, cut back or rewritten -- refuses the take-up, and every
// one after it, whatever the registry then holds; and it is said once.
func TestARegistryNotTheOneWalkedStopsEveryTakeUpAfterIt(t *testing.T) {
	fixTakeupStamp(t)
	fx := newTakeupFixture(t)
	log := &memJudgedLog{data: []byte(fx.record + "\n" + fx.takeup + "\n")}
	c, cf := takerOver(t, fx, log, "C", "A")
	var said []string
	cf.guard.sayTo(func(why string) { said = append(said, why) })
	// C walks the registry: B took the record up
	if err := takingUpIn(c, "s1", "", true); err == nil || !leftOpen(err.Error()) {
		t.Fatalf("a record taken up: %v", err)
	}
	// the database is restored to before B's take-up line
	log.mu.Lock()
	log.data = []byte(fx.record + "\n")
	log.mu.Unlock()
	for range 2 {
		cf.steps = nil
		if err := takingUpIn(c, "s1", "", true); err == nil || !leftOpen(err.Error()) || c.sessions["s1"] != nil || slices.Contains(cf.steps, "turn") {
			t.Fatalf("a take-up over a registry restored: %v, steps %v", err, cf.steps)
		}
	}
	if string(log.bytes()) != fx.record+"\n" || !slices.Equal(said, []string{takeupWalkLost}) || cf.guard.stopped() != takeupWalkLost {
		t.Fatalf("the registry %s; said %q", log.bytes(), said)
	}
}

// A renewal that reads its row's renewed earlier than the one the take or
// the last acknowledged renewal wrote finds the database went back; a
// renewal that reads it later does not.
func TestARenewalReadingAnEarlierRenewedFindsTheDatabaseWentBack(t *testing.T) {
	l := &pgStartLease{period: time.Second}
	l.acked = 1_000
	if l.acknowledged(time.Now(), 1_000, 2_000) || l.acked != 2_000 {
		t.Fatal("a renewal reading the renewed it acknowledged went back")
	}
	if l.acknowledged(time.Now(), 2_500, 3_000) {
		t.Fatal("a renewal reading a later renewed went back")
	}
	if !l.acknowledged(time.Now(), 2_999, 4_000) {
		t.Fatal("a renewal reading an earlier renewed did not go back")
	}
	var g takeupGuard
	var said []string
	g.stop(takeupLeaseWentBack)
	g.stop(takeupWalkLost)
	g.sayTo(func(why string) { said = append(said, why) })
	if g.stopped() != takeupLeaseWentBack || !slices.Equal(said, []string{takeupLeaseWentBack}) {
		t.Fatalf("the guard: %q, said %q", g.stopped(), said)
	}
}

// A session an instance took up and still holds is handed over again at its
// stop, after its take-up line, and taken up again by another instance: the
// chain record, take-up, record, take-up holds its order. An instance that
// holds the session from before the take-up hands nothing over.
func TestASessionTakenUpIsHandedOverAndTakenUpAgain(t *testing.T) {
	fixTakeupStamp(t)
	fx := newTakeupFixture(t)
	log := &memJudgedLog{data: []byte(fx.record + "\n")}
	b, _ := takerOver(t, fx, log, "B", "A")
	if err := takingUpIn(b, "s1", "", true); err != nil {
		t.Fatal(err)
	}
	// A, slow, holding s1 from before its record, hands nothing over
	a, _ := takerOver(t, fx, log, "A", "")
	a.sessions["s1"] = &sessionState{index: 1, prev: fx.head}
	var said bytes.Buffer
	if handed, _ := a.handOverSessions(handoverHolders["A"], time.Now().Add(time.Minute), func() string { return "2026-07-31T00:00:01Z" }, &said); handed != 0 ||
		!strings.Contains(said.String(), errHandoverNamed.Error()) {
		t.Fatalf("A handed %d over again: %q", handed, said.String())
	}
	said.Reset()
	if handed, _ := b.handOverSessions(handoverHolders["B"], time.Now().Add(time.Minute), func() string { return "2026-07-31T00:00:01Z" }, &said); handed != 1 {
		t.Fatalf("B hands its taken-up session over: %q", said.String())
	}
	d, df := takerOver(t, fx, log, "D", "B")
	if err := takingUpIn(d, "s1", "", true); err != nil {
		t.Fatalf("the second take-up: %v (steps %v)", err, df.steps)
	}
	walk, err := engineWalk(log.bytes(), newSigningKey(newSeedSigner(corpusSeed(t))).held())
	if err != nil {
		t.Fatal(err)
	}
	var kinds []bool
	var findings []string
	for _, h := range walk.handovers {
		kinds = append(kinds, h.takeup)
	}
	handoverOrder(walk.handovers, false, func(s string) { findings = append(findings, s) })
	if !slices.Equal(kinds, []bool{false, true, false, true}) || len(findings) > 0 || d.sessions["s1"].index != 1 {
		t.Fatalf("the lines %v, findings %v:\n%s", kinds, findings, log.bytes())
	}
}

// The take-up line is signed by the key that signs seals, through a key
// service too: with an Ed25519 and a P-256 key version it loads in the
// shared walk under that key, alg where the key is P-256.
func TestAKeyServiceSignsTheTakeUpLine(t *testing.T) {
	standInKeyService(t)
	for _, k := range []*keyServiceSigner{mustKeyServiceSigner(t, ksVersion1), mustP256Signer(t, ksP256One)} {
		k.bindLife(context.Background())
		log := &memJudgedLog{}
		w, err := newRegistryWriterOnWith(log, "registry", testSeed, newSignerHolder(k), func() (bool, error) { return true, nil })
		if err != nil {
			t.Fatal(err)
		}
		head := strings.Repeat("ab", 64)
		if _, err := w.appendHandovers([]handoverOut{{sessionID: "s1", count: 2, head: head}}, func(key *signingKey, out handoverOut) (*vObject, error) {
			return handoverRecord(key, out, handoverHolders["A"], stopStamp)
		}, nil, func(id string, why error) { t.Fatalf("%s: %v", id, why) }, time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		at, err := w.takeupRead("s1")
		if err != nil || at.found != takeupFromRecord {
			t.Fatalf("%s: the read: %v %v", k.algorithm(), at.found, err)
		}
		if _, err := w.appendTakeup("s1", "", at, func(key *signingKey) (*vObject, error) {
			return takeupLine(key, at.record, "s1", handoverHolders["B"], stopStamp)
		}); err != nil {
			t.Fatalf("%s: the append: %v", k.algorithm(), err)
		}
		walk, err := engineWalk(log.bytes(), newSigningKey(k).held())
		if err != nil {
			t.Fatal(err)
		}
		if len(walk.handovers) != 2 || !walk.handovers[1].takeup || walk.handovers[1].names != at.record.digest || walk.handovers[1].count != 2 {
			t.Fatalf("%s: the lines %+v", k.algorithm(), walk.handovers)
		}
		if alg := strings.Count(string(log.bytes()), `"alg":"ES256"`); (alg == 2) != (k.algorithm() == algES256) {
			t.Fatalf("%s: the lines' alg: %s", k.algorithm(), log.bytes())
		}
	}
}

// Step 2 is held again inside the append, both halves: a renewal that finds
// the database gone back after the step was held, and before the append,
// stops that take-up, and nothing is appended.
func TestARenewalThatFindsTheDatabaseGoneBackBeforeTheAppendStopsTheTakeUp(t *testing.T) {
	standInKeyService(t)
	k := mustKeyServiceSigner(t, ksVersion1)
	k.bindLife(context.Background())
	log := &memJudgedLog{}
	w, err := newRegistryWriterOnWith(log, "registry", testSeed, newSignerHolder(k), func() (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.appendHandovers([]handoverOut{{sessionID: "s1", count: 2, head: strings.Repeat("ab", 64)}}, func(key *signingKey, out handoverOut) (*vObject, error) {
		return handoverRecord(key, out, handoverHolders["A"], stopStamp)
	}, nil, func(id string, why error) { t.Fatalf("%s: %v", id, why) }, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	at, err := w.takeupRead("s1")
	if err != nil || at.found != takeupFromRecord {
		t.Fatalf("the read: %v %v", at.found, err)
	}
	before := string(log.bytes())
	w.read.guard = &takeupGuard{}
	w.read.guard.stop(takeupLeaseWentBack)
	signed := false
	if _, err := w.appendTakeup("s1", "", at, func(key *signingKey) (*vObject, error) {
		signed = true
		return takeupLine(key, at.record, "s1", handoverHolders["B"], stopStamp)
	}); !errors.Is(err, errTakeupStopped) || signed || string(log.bytes()) != before {
		t.Fatalf("an append after the database went back: %v, signed %v, the registry %s", err, signed, log.bytes())
	}
}

// A nonce's first use that races a session left open is answered the one
// nonce refusal with storage.handOver on as without it (SPEC.md §6).
func TestANonceRacingASessionNotTakenUpIsAnsweredAsRaced(t *testing.T) {
	for _, sentence := range []string{refusalLeftOpen, refusalNotTakenUp} {
		if !nonceRaced(fmt.Sprintf(sentence, "s1"), "s1") {
			t.Fatalf("not read as a race: %s", sentence)
		}
	}
}

// With storage.handOver on, the stopping sentence in the several-instances
// mode says another instance continues a session handed over; without it,
// the sentence is as before.
func TestTheStoppingSentenceSaysAnotherInstanceContinuesOnlyWithHandOverOn(t *testing.T) {
	before := gateStopped{retryAfter: 5, several: true}.Error()
	if strings.Contains(before, "handed it over") {
		t.Fatalf("without hand-over: %s", before)
	}
	if on := (gateStopped{retryAfter: 5, several: true, handOver: true}).Error(); on == before || !strings.Contains(on, "continues the call's session where this one handed it over") {
		t.Fatalf("with hand-over: %s", on)
	}
	if one := (gateStopped{retryAfter: 5, handOver: true}).Error(); one != (gateStopped{retryAfter: 5}).Error() {
		t.Fatalf("one instance: %s", one)
	}
}

// count is how many times step names a step of f's take-ups.
func (f *fakeTaker) count(step string) int {
	n := 0
	for _, s := range f.steps {
		if s == step {
			n++
		}
	}
	return n
}

// takenUpNot holds a take-up by g to the left-open refusal, the diagnostics
// line saying said, with nothing held, no turn taken and the registry as
// before.
func takenUpNot(t *testing.T, g *gatewayService, f *fakeTaker, log *memJudgedLog, said string) {
	t.Helper()
	before := string(log.bytes())
	turns := f.count("turn")
	err := takingUpIn(g, "s1", "", true)
	var bad badRequest
	if line := queuedLines(g); !errors.As(err, &bad) || !leftOpen(err.Error()) || !strings.Contains(line, said) {
		t.Fatalf("answered %v, said %q, not %q", err, line, said)
	}
	if g.sessions["s1"] != nil || f.count("turn") != turns || string(log.bytes()) != before {
		t.Fatalf("a refusal held %+v, turned %v, wrote\n%s", g.sessions["s1"], f.steps, log.bytes())
	}
}

// A refusal of the rows at step 5 is remembered for the record (#749): a
// second call into it is refused the same, before the session's rows are
// read again, and holds nothing. A new record of the session, another
// digest, is read and judged afresh, and taken up where it holds.
func TestARefusalOfTheRowsIsRememberedForItsRecordAndANewRecordIsReadAgain(t *testing.T) {
	fixTakeupStamp(t)
	fx := newTakeupFixture(t)
	second := filepath.Join(fx.store, "receipts", "s1", "1.json")
	if err := os.WriteFile(second, fx.second, 0o600); err != nil {
		t.Fatal(err)
	}
	log := &memJudgedLog{data: []byte(fx.record + "\n")}
	c, cf := takerOver(t, fx, log, "C", "A")
	// the store holds 2 receipts and the record counts 1
	takenUpNot(t, c, cf, log, "step 5 refused: the store holds 2 receipts")
	takenUpNot(t, c, cf, log, "step 5 refused: remembered for this record, the rows not read again: the store holds 2 receipts")
	if reads := cf.count("read"); reads != 1 || cf.count("settle") != 2 {
		t.Fatalf("the rows were read %d times, steps %v", reads, cf.steps)
	}

	// B took the record up, and hands the session over at 2: a new record
	sig1, ok := topLevelSignature(fx.second)
	if !ok {
		t.Fatal("receipt 1 holds no signature")
	}
	if _, err := log.appendRecord([]byte(fx.takeup + "\n")); err != nil {
		t.Fatal(err)
	}
	b, _ := takerOver(t, fx, log, "B", "")
	b.sessions["s1"] = &sessionState{index: 2, prev: sig1}
	var said bytes.Buffer
	if handed, _ := b.handOverSessions(handoverHolders["B"], time.Now().Add(time.Minute), func() string { return "2026-07-31T00:00:01Z" }, &said); handed != 1 {
		t.Fatalf("B hands the session over at 2: %q", said.String())
	}
	cf.holding = &takeUpHolding{holder: handoverHolders["B"], turn: 1}
	if err := takingUpIn(c, "s1", "", true); err != nil {
		t.Fatalf("the new record: %v (steps %v, said %q)", err, cf.steps, queuedLines(c))
	}
	if state := c.sessions["s1"]; cf.count("read") != 2 || cf.count("turn") != 1 || state == nil || state.index != 2 || state.prev != sig1 {
		t.Fatalf("the new record was not read afresh and taken up: steps %v, held %+v", cf.steps, c.sessions["s1"])
	}
}

// A refusal of rows that are not whole by the verifier's ladder is
// remembered for takeupNotWholeFor alone (#749): the judgment reads what
// lies outside the rows, which can change. Once it has passed, the record's
// rows are read again, and taken up where they hold now.
func TestARefusalOfRowsNotWholeIsRememberedForABoundedTime(t *testing.T) {
	fixTakeupStamp(t)
	fx := newTakeupFixture(t)
	first := filepath.Join(fx.store, "receipts", "s1", "0.json")
	whole, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(first, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := &memJudgedLog{data: []byte(fx.record + "\n")}
	c, cf := takerOver(t, fx, log, "C", "A")
	takenUpNot(t, c, cf, log, "step 5 refused: the session's receipts are not whole")
	if err := os.WriteFile(first, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	takenUpNot(t, c, cf, log, "step 5 refused: remembered for this record, the rows not read again: the session's receipts are not whole")
	if reads := cf.count("read"); reads != 1 {
		t.Fatalf("the rows were read %d times, steps %v", reads, cf.steps)
	}
	held := 0
	for key, refusal := range c.takeupRefused.held {
		if refusal.until.IsZero() || refusal.until.After(time.Now().Add(takeupNotWholeFor)) {
			t.Fatalf("a refusal of rows not whole is held until %v", refusal.until)
		}
		refusal.until = time.Now().Add(-time.Second)
		c.takeupRefused.held[key] = refusal
		held++
	}
	if held != 1 {
		t.Fatalf("%d refusals held", held)
	}
	if err := takingUpIn(c, "s1", "", true); err != nil || c.sessions["s1"] == nil || cf.count("read") != 2 {
		t.Fatalf("once the bound passed: %v, steps %v", err, cf.steps)
	}
}

// At most takeupRefusalsHeld refusals are remembered, the oldest let go
// first; a key remembered again keeps its place; and what was never
// remembered, or has passed its bound, refuses nothing.
func TestTheTakeUpRefusalsRememberedAreBounded(t *testing.T) {
	var r takeupRefusals
	now := time.Now()
	key := func(i int) takeupRefusalKey { return takeupRefusalKey{digest: fmt.Sprintf("d%d", i), line: i} }
	for i := range takeupRefusalsHeld {
		r.remember(key(i), "why", time.Time{})
	}
	r.remember(key(0), "why again", time.Time{})
	if len(r.held) != takeupRefusalsHeld || r.refused(key(0), now) != "why again" {
		t.Fatalf("%d held, key 0 %q", len(r.held), r.refused(key(0), now))
	}
	r.remember(key(takeupRefusalsHeld), "why", now.Add(time.Minute))
	if len(r.held) != takeupRefusalsHeld || r.refused(key(0), now) != "" || r.refused(key(1), now) != "why" ||
		r.refused(key(takeupRefusalsHeld), now) != "why" || r.refused(key(takeupRefusalsHeld), now.Add(time.Minute)) != "" {
		t.Fatalf("past the bound: %d held", len(r.held))
	}
	if r.refused(takeupRefusalKey{digest: "d1", line: 1, scope: "team-a"}, now) != "" {
		t.Fatal("a key never remembered refuses")
	}
}

// A sealer reads a handed-over session's latest line once its turn is held
// (#749): the holder a take-up line names while that line is the latest,
// read past the writer's walk, and none once a record follows it. Of the
// instances holding a turn of the series, the one that line names is found
// by its digest, with whether its row of the start lease is live; one
// holding no turn is none.
func TestASealerFindsTheInstanceTheSessionsLatestTakeUpLineNames(t *testing.T) {
	fixTakeupStamp(t)
	fx := newTakeupFixture(t)
	log := &memJudgedLog{data: []byte(fx.record + "\n")}
	g, _ := takerOver(t, fx, log, "C", "A")
	latest := func(want string) {
		t.Helper()
		if lines, err := g.registry.sessionLinesNow("s1"); err != nil || latestTakeupOf(lines) != want {
			t.Fatalf("the latest take-up line names %q (%v), not %q", latestTakeupOf(lines), err, want)
		}
	}
	latest("")
	if _, err := log.appendRecord([]byte(fx.takeup + "\n")); err != nil {
		t.Fatal(err)
	}
	b := handoverHolderDigest(handoverHolders["B"], "s1")
	latest(b)
	if other, err := g.registry.sessionLinesNow("s2"); err != nil || len(other) != 0 {
		t.Fatalf("another session: %v %v", other, err)
	}
	sig1, _ := topLevelSignature(fx.second)
	h, _ := takerOver(t, fx, log, "B", "")
	h.sessions["s1"] = &sessionState{index: 2, prev: sig1}
	var said bytes.Buffer
	if handed, _ := h.handOverSessions(handoverHolders["B"], time.Now().Add(time.Minute), func() string { return "2026-07-31T00:00:01Z" }, &said); handed != 1 {
		t.Fatalf("B hands the session over: %q", said.String())
	}
	latest("")

	turns := []string{handoverHolders["C"], handoverHolders["B"], "instance-" + strings.Repeat("f", 32)}
	for _, tc := range []struct {
		name     string
		live     map[string]bool
		digest   string
		holder   string
		holdLive bool
	}{
		{name: "live", live: map[string]bool{handoverHolders["B"]: true}, digest: b, holder: handoverHolders["B"], holdLive: true},
		{name: "ended", live: map[string]bool{handoverHolders["B"]: false, turns[2]: true}, digest: b, holder: handoverHolders["B"]},
		{name: "no row of the lease", live: map[string]bool{}, digest: b, holder: handoverHolders["B"]},
		{name: "no turn", live: map[string]bool{handoverHolders["D"]: true}, digest: handoverHolderDigest(handoverHolders["D"], "s1")},
		{name: "of another session", live: map[string]bool{handoverHolders["B"]: true}, digest: handoverHolderDigest(handoverHolders["B"], "s2")},
	} {
		if holder, on := takeupLineHolder(turns, tc.live, "s1", tc.digest); holder != tc.holder || on != tc.holdLive {
			t.Fatalf("%s: %q live %v", tc.name, holder, on)
		}
	}
	if refusal, _, err := (&pgSealOpenStore{}).heldToTakeup("none", "s1"); err == nil || refusal != "" {
		t.Fatalf("a sealer that reads no registry: %q %v", refusal, err)
	}
}

// A seal after an interruption is held to the session's hand-over records
// and take-up lines as its sealer judged them (ADR-0084, decision 3): read
// in the append under the registry's lock, a record or a take-up line
// appended since refuses it, with nothing appended, and the seal judged with
// them is appended.
func TestASealAfterAnInterruptionIsHeldToTheSessionsLinesAsJudged(t *testing.T) {
	fx := newTakeupFixture(t)
	log := &memJudgedLog{}
	g, _ := takerOver(t, fx, log, "C", "A")
	w := g.registry
	judged, err := w.sessionLinesNow("s1")
	if err != nil || len(judged) != 0 {
		t.Fatalf("the lines of a session no line names: %v %v", judged, err)
	}
	seal := func(lines []handoverLine) error {
		_, err := w.sealAfterInterruptionHeld("s1", 1, fx.head, "2026-07-31T00:00:02Z", sealedViaCommand, "", "", &lines)
		return err
	}
	for _, line := range []string{fx.record, fx.takeup} {
		if _, err := log.appendRecord([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
		before := log.bytes()
		if err := seal(judged); !errors.Is(err, errSealLinesChanged) || !bytes.Equal(log.bytes(), before) {
			t.Fatalf("a seal judged before a line it did not read: %v\n%s", err, log.bytes())
		}
		if judged, err = w.sessionLinesNow("s1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := seal(judged); err != nil {
		t.Fatalf("a seal judged with the session's lines: %v", err)
	}
	walk, err := engineWalk(log.bytes(), newSigningKey(newSeedSigner(corpusSeed(t))).held())
	if err != nil || walk.seals["s1"].finalCount != 1 || len(walk.handovers) != 2 {
		t.Fatalf("the registry: %v %+v", err, walk.handovers)
	}
}

// gateway seal-open leaves open, and names, a session its seal's append
// finds handed over since the session was judged (ADR-0084, decision 3):
// nothing is appended, and the next run, judging the session with its
// record, seals it.
func TestSealOpenLeavesASessionHandedOverSinceItWasJudgedOpen(t *testing.T) {
	fx := newTakeupFixture(t)
	log := &memJudgedLog{}
	g, _ := takerOver(t, fx, log, "C", "A")
	t.Cleanup(func() { sealOpenBeforeAppend = nil })
	sealOpenBeforeAppend = func(string) {
		sealOpenBeforeAppend = nil
		if _, err := log.appendRecord([]byte(fx.record + "\n")); err != nil {
			t.Error(err)
		}
	}
	stamp := func() string { return "2026-07-31T00:00:02Z" }
	sealed, refused, err := sealOpenUnder(fsSealOpenStore{fx.store}, fx.authority, g.registry, log.bytes(), "s1", sealedViaCommand, stamp)
	if err != nil || len(sealed) != 0 || !slices.Equal(refused, []string{fmt.Sprintf(refusalSealLinesChanged, "s1")}) || string(log.bytes()) != fx.record+"\n" {
		t.Fatalf("a seal over a record appended since the judgment: %v %v %v\n%s", sealed, refused, err, log.bytes())
	}
	sealed, refused, err = sealOpenUnder(fsSealOpenStore{fx.store}, fx.authority, g.registry, log.bytes(), "s1", sealedViaCommand, stamp)
	if err != nil || len(sealed) != 1 || len(refused) != 0 || !strings.Contains(string(canon(sealed[0])), `"finalCount":1`) {
		t.Fatalf("the next run: %v %v %v", sealed, refused, err)
	}
}
