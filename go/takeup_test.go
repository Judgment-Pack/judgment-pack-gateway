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
func (f *fakeTaker) takesUp() bool             { return true }
func (f *fakeTaker) takeupGuard() *takeupGuard { return &f.guard }

func (f *fakeTaker) settleTakeUp(string, string) (*takeUpHolding, seriesClaim, string, error) {
	f.steps = append(f.steps, "settle")
	if f.holding == nil {
		return nil, seriesLeftOpen, "", nil
	}
	h := *f.holding
	return &h, seriesLeftOpen, "", nil
}

func (f *fakeTaker) readTakeUp(name, _ string, _ []reachedKey) (sessionReading, *retention, string, error) {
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
	if err := g.leftInStore("s1", "", true); err != nil {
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
	err := c.leftInStore("s1", "", true)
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
		if err := c.leftInStore("s1", "", true); err != nil {
			t.Errorf("the first take-up: %v", err)
		}
	}
	err := b.leftInStore("s1", "", true)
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
			err := g.leftInStore("s1", "", true)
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
	if err := g.leftInStore("s1", "", true); err == nil || !strings.Contains(err.Error(), "session is sealed in the registry: s1") ||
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
	if err := c.leftInStore("s1", "", true); err == nil || !leftOpen(err.Error()) {
		t.Fatalf("a record taken up: %v", err)
	}
	// the database is restored to before B's take-up line
	log.mu.Lock()
	log.data = []byte(fx.record + "\n")
	log.mu.Unlock()
	for range 2 {
		cf.steps = nil
		if err := c.leftInStore("s1", "", true); err == nil || !leftOpen(err.Error()) || c.sessions["s1"] != nil || slices.Contains(cf.steps, "turn") {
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
	if err := b.leftInStore("s1", "", true); err != nil {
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
	if err := d.leftInStore("s1", "", true); err != nil {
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
		if _, err := w.appendTakeup("s1", at, func(key *signingKey) (*vObject, error) {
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
	if _, err := w.appendTakeup("s1", at, func(key *signingKey) (*vObject, error) {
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
