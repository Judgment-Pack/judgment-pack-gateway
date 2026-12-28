package main

import (
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// An instance counting the request limits alone is marked on its row of the
// start lease, and the instances still sharing lease the rest of each
// scope's rate (ADR-0100 §7, amendment of 2026-12-28; gateway #629).

// marksOf are marks of each n given whose rows' records are not known, so
// each lowers every scope (aloneMark).
func marksOf(ns ...int64) []aloneMark {
	var out []aloneMark
	for _, n := range ns {
		out = append(out, aloneMark{n: n})
	}
	return out
}

// marksN is the n of each mark.
func marksN(marks []aloneMark) []int64 {
	var out []int64
	for _, m := range marks {
		out = append(out, m.n)
	}
	return out
}

// leaseAsked is a fakeSharedRates that records the interval and the room of
// each lease it answers.
type leaseAsked struct {
	*fakeSharedRates
	asked atomic.Pointer[[2]int64]
}

func (f *leaseAsked) lease(row string, want, interval, room int64) (sharedLease, error) {
	f.asked.Store(&[2]int64{interval, room})
	return f.fakeSharedRates.lease(row, want, interval, room)
}

// The terms a sharing instance leases a scope's row at, beside the marks of
// the instances counting alone, worked by hand from ADR-0061's example (6000
// a minute, T = 10 ms, a burst of 50): one alone of three takes ceil(6000/3)
// = 2000 of the rate and ceil(50/3) = 17 of the burst, so the row is leased
// at 4000 a minute (15 ms) with a burst of 33 (495 ms of room); two alone
// leave 2000 a minute (30 ms) and 16 (480 ms); three alone, or one alone of
// one, leave nothing. A scope whose rate is rounded up more than its burst
// keeps its room at B times T: at 4 a minute and a burst of 6 (15 s each,
// 90 s of room), one alone of three leaves 2 a minute (30 s) and a burst of
// 4, whose 120 s are held to 90.
func TestASharingInstanceLeasesTheRestOfEachScopesRateBesideTheInstancesMarkedAlone(t *testing.T) {
	scope := func(rpm, burst int) *sharedScope {
		l := mustLimiter(t, monotonicLimitClock(), 64, map[string]limitEntry{"scope-a": rateOf(rpm, burst)})
		return newSharedCount(l, map[string]limitEntry{"scope-a": rateOf(rpm, burst)}).scopes[0]
	}
	for _, tc := range []struct {
		name           string
		rpm, burst     int
		alone          []aloneMark
		interval, room int64
		none           bool
	}{
		{"no mark", 6000, 50, nil, 10000, 500000, false},
		{"one of three alone", 6000, 50, marksOf(3), 15000, 495000, false},
		{"two of three alone", 6000, 50, marksOf(3, 3), 30000, 480000, false},
		{"three of three alone", 6000, 50, marksOf(3, 3, 3), 0, 0, true},
		{"one alone of one", 6000, 50, marksOf(1), 0, 0, true},
		{"one alone of a large N", 6000, 50, marksOf(1 << 30), 10002, 490098, false},
		{"the room held to B times T", 4, 6, marksOf(3), 30000000, 90000000, false},
	} {
		interval, room, none := scope(tc.rpm, tc.burst).terms(tc.alone)
		if interval != tc.interval || room != tc.room || none != tc.none {
			t.Errorf("%s: interval %d, room %d, none %v; want %d, %d, %v", tc.name, interval, room, none, tc.interval, tc.room, tc.none)
		}
	}
}

// The marks a count reads are the lease's terms from then on: beside one
// instance marked alone of three the refill asks 15 ms and 495 ms; a count
// that fails keeps them; beside a mark of one, the instance leases none of
// the scope, asks the database nothing, still counts together, and refuses
// scope-rate with a Retry-After of the next count; and a count reading no
// mark gives the configured terms back.
func TestTheMarksACountReadsAreTheTermsTheRowIsLeasedAt(t *testing.T) {
	clock := &fakeLimitClock{}
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 50)}
	l := sharedLimiter(t, clock.clock(), entries)
	rates := &leaseAsked{fakeSharedRates: &fakeSharedRates{live: 3}}
	if line := l.shareOn(rates, 3); !strings.Contains(line, "counted together by the 3 live instances") {
		t.Fatalf("start line: %s", line)
	}
	sh := l.shared.scopes[0]
	leaseNow := func() leaseOutcome {
		sh.tokens.Store(0)
		return l.shared.lease(sh)
	}
	leaseNow()
	if got := *rates.asked.Load(); got != [2]int64{10000, 500000} {
		t.Fatalf("with no mark, the lease asked %v", got)
	}
	rates.set(func(f *fakeSharedRates) { f.alone = marksOf(3) })
	l.shared.recount()
	leaseNow()
	if got := *rates.asked.Load(); got != [2]int64{15000, 495000} {
		t.Fatalf("beside one marked alone of three, the lease asked %v", got)
	}
	rates.set(func(f *fakeSharedRates) { f.liveErr = errors.New("the count's read was refused"); f.alone = nil })
	l.shared.recount()
	leaseNow()
	if got := *rates.asked.Load(); got != [2]int64{15000, 495000} || l.shared.live.Load() != 3 {
		t.Fatalf("after a count that failed, the lease asked %v of N=%d: the last marks are kept", got, l.shared.live.Load())
	}
	rates.set(func(f *fakeSharedRates) { f.liveErr = nil; f.alone = marksOf(1) })
	l.shared.recount()
	before := rates.leases.Load()
	if got := leaseNow(); got != leaseNone || rates.leases.Load() != before {
		t.Fatalf("beside one marked alone of one: %v, %d leases asked", got, rates.leases.Load()-before)
	}
	var refused *limitRefusal
	if err := chargeOnce(l, "scope-a"); !errors.As(err, &refused) || refused.limit != limitScopeRate || refused.retryAfter != 10 {
		t.Fatalf("a request beside one marked alone of one: %v", err)
	}
	if !l.shared.available.Load() || l.shared.aloneMark() != 0 {
		t.Fatal("an instance that leases none of a scope beside a mark is not counting alone")
	}
	rates.set(func(f *fakeSharedRates) { f.alone = nil })
	l.shared.recount()
	leaseNow()
	if got := *rates.asked.Load(); got != [2]int64{10000, 500000} {
		t.Fatalf("after a count of no mark, the lease asked %v", got)
	}
	// the posture states the mixed state's bound, accounted and not
	posture := sharedPosture(l, entries)
	for _, want := range []string{
		"while k of the N instances count alone, each marks its row of the start lease and the others lease the rest of each scope's rate and burst, so a window W admits the shared bound plus at most k once each instance has counted the marks (within 27s of a move); ",
		"a spell alone shorter than that, or an instance that cannot reach the database, is not accounted and admits up to k times (ceil(B/N) + ceil(W/T_N)) more, T_N the interval of ceil(rate/N), for as long as that lasts, so a lasting fallback is an alert condition; ",
	} {
		if !strings.Contains(posture, want) {
			t.Fatalf("the posture does not say %q:\n%s", want, posture)
		}
	}
}

// The mark follows the moves: nothing before the first leases, nothing while
// the instance counts together, its N while it counts alone, and nothing
// again once a probe returns it. Each move is handed over, once. While alone
// a count raises N and never lowers it, so the share it admits alone is
// never above the share its mark states; back together, a count lowers it.
// A start that cannot lease is marked from the start.
func TestAnInstanceCountingAloneIsMarkedWithAnNThatNeverFalls(t *testing.T) {
	clock := &fakeLimitClock{}
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 40)}
	l := sharedLimiter(t, clock.clock(), entries)
	l.shared.probeEvery = 5 * time.Millisecond
	var moves atomic.Int64
	moved := func() { moves.Add(1) }
	l.shared.onMove.Store(&moved)
	if l.shared.aloneMark() != 0 {
		t.Fatal("an instance whose count is not shared yet is marked alone")
	}
	rates := &fakeSharedRates{live: 3}
	l.shareOn(rates, 3)
	if l.shared.aloneMark() != 0 || moves.Load() != 0 {
		t.Fatalf("counting together: mark %d, %d moves", l.shared.aloneMark(), moves.Load())
	}
	// the move as a failed refill makes it, with every probe failing
	rates.set(func(f *fakeSharedRates) { f.leaseErr = errors.New("the lease's write was refused") })
	l.shared.unreachable(errors.New("the refill's write was refused"))
	if l.shared.aloneMark() != 3 || moves.Load() != 1 {
		t.Fatalf("alone: mark %d, %d moves", l.shared.aloneMark(), moves.Load())
	}
	rates.set(func(f *fakeSharedRates) { f.live = 2 })
	l.shared.recount()
	if l.shared.live.Load() != 3 || l.shared.aloneMark() != 3 {
		t.Fatalf("alone, a count of 2 lowered N to %d (mark %d)", l.shared.live.Load(), l.shared.aloneMark())
	}
	// alone at ceil(40/3) = 14 at once, not ceil(40/2)
	if got := chargeMany(l, "scope-a", 40); got != 14 {
		t.Fatalf("alone beside a count of 2, %d admitted at once, want 14", got)
	}
	rates.set(func(f *fakeSharedRates) { f.live = 4 })
	l.shared.recount()
	if l.shared.live.Load() != 4 || l.shared.aloneMark() != 4 {
		t.Fatalf("alone, a count of 4: N %d, mark %d", l.shared.live.Load(), l.shared.aloneMark())
	}
	rates.set(func(f *fakeSharedRates) { f.leaseErr = nil; f.live = 2 })
	if !sharedWaitUntil(2*time.Second, func() bool { return l.shared.available.Load() }) {
		t.Fatal("the shared count did not return")
	}
	if l.shared.aloneMark() != 0 || moves.Load() != 2 {
		t.Fatalf("back together: mark %d, %d moves", l.shared.aloneMark(), moves.Load())
	}
	l.shared.recount()
	if l.shared.live.Load() != 2 {
		t.Fatalf("back together, a count of 2 left N at %d", l.shared.live.Load())
	}

	// a start that cannot lease: marked at once, with the start's N
	m := sharedLimiter(t, clock.clock(), entries)
	var started atomic.Int64
	mark := func() { started.Add(1) }
	m.shared.onMove.Store(&mark)
	refused := errors.New("the connection was refused")
	m.shareOn(&fakeSharedRates{live: 2, liveErr: refused, leaseErr: refused}, 2)
	if m.shared.aloneMark() != 2 || started.Load() != 1 {
		t.Fatalf("a start that could not lease: mark %d, %d moves", m.shared.aloneMark(), started.Load())
	}
}

// The live rows' marks as the count reads them: the live instances, own
// among them; the mark of each other row, its own row's left out, with the
// scopes its record lists; a row with no mark (NULL) counting together. A
// mark that is not a whole number of 1 or more, which the column's check
// refuses, fails the read whole.
func TestTheCountReadsTheOtherLiveRowsMarksAndARowWithNoneCountsTogether(t *testing.T) {
	int8 := func(n int64) []byte {
		b := make([]byte, 8)
		for i := range 8 {
			b[7-i] = byte(n >> (8 * i))
		}
		return b
	}
	record, _ := sharedLimitsRecord(&limitsConfig{shared: true}, map[string]bool{"scope-a": true})
	own, other, third := "instance-"+strings.Repeat("a", 32), "instance-"+strings.Repeat("b", 32), "instance-"+strings.Repeat("c", 32)
	rows := pgRows{rows: [][][]byte{{[]byte(own), int8(5), []byte(record)}, {[]byte(other), nil, nil}, {[]byte(third), int8(3), []byte(record)}}}
	live, alone, err := pgLiveMarks(rows, own)
	if err != nil || live != 3 || !slices.Equal(marksN(alone), []int64{3}) || !alone[0].lowers(sharedLimitsKeyDigest("scope-a")) || alone[0].lowers(sharedLimitsKeyDigest("scope-b")) {
		t.Fatalf("own marked, one NULL, one marked 3 listing scope-a: %d %+v %v", live, alone, err)
	}
	if live, alone, err := pgLiveMarks(pgRows{rows: [][][]byte{{[]byte(own), nil, nil}, {[]byte(other), nil, nil}}}, own); err != nil || live != 2 || len(alone) != 0 {
		t.Fatalf("no mark: %d %v %v", live, alone, err)
	}
	for _, bad := range [][]byte{int8(0), int8(-1), {0, 0, 0, 3}, {}} {
		if _, _, err := pgLiveMarks(pgRows{rows: [][][]byte{{[]byte(own), nil, nil}, {[]byte(other), bad, []byte(record)}}}, own); err == nil || !strings.Contains(err.Error(), "gateway instance "+other) {
			t.Fatalf("a mark of %x: %v", bad, err)
		}
	}
	// a marked row whose record lists no scope this gateway can match --
	// none, off, a form it does not read, form 1 listing nothing -- lowers
	// every scope: admits less
	for _, unmatched := range [][]byte{nil, []byte(sharedLimitsOff), []byte("2 " + strings.Repeat("0", 32) + ":" + strings.Repeat("0", 32)), []byte("1"), []byte("")} {
		_, alone, err := pgLiveMarks(pgRows{rows: [][][]byte{{[]byte(own), nil, nil}, {[]byte(other), int8(2), unmatched}}}, own)
		if err != nil || len(alone) != 1 || alone[0].n != 2 || !alone[0].lowers(sharedLimitsKeyDigest("scope-a")) || !alone[0].lowers(sharedLimitsKeyDigest("scope-b")) {
			t.Fatalf("a mark beside the record %q: %+v %v", unmatched, alone, err)
		}
	}
}

// A mark lowers the scopes its row lists and no other (ADR-0100 §3: the
// instances may serve different scope sets). Three instances, ADR-0061's
// example at 6000 a minute with a burst of 50: c counts alone at n = 3 and
// serves scope-a alone; a, serving scope-a and scope-b, leases scope-a at
// the rest, 4000 a minute (15 ms) with a burst of 33 (495 ms), and scope-b
// at its configured 10 ms and 500 ms. A mark whose record is not known
// lowers both.
func TestAMarkLowersOnlyTheScopesItsRowLists(t *testing.T) {
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 50), "scope-b": rateOf(6000, 50)}
	l := mustLimiter(t, monotonicLimitClock(), 64, entries)
	c := newSharedCount(l, entries)
	cRecord, _ := sharedLimitsRecord(&limitsConfig{shared: true, scopes: entries}, map[string]bool{"scope-a": true})
	read, ok := readSharedLimits(cRecord)
	if !ok {
		t.Fatal(cRecord)
	}
	listing := []aloneMark{{n: 3, scopes: read.scopes}}
	for _, sh := range c.scopes {
		interval, room, none := sh.terms(listing)
		want := [2]int64{10000, 500000}
		if sh.row == pgRowScope("scope-a") {
			want = [2]int64{15000, 495000}
		}
		if [2]int64{interval, room} != want || none {
			t.Errorf("%s beside a mark listing scope-a: %d %d %v, want %v", sh.row, interval, room, none, want)
		}
		if interval, room, none := sh.terms(marksOf(3)); interval != 15000 || room != 495000 || none {
			t.Errorf("%s beside a mark of an unknown record: %d %d %v", sh.row, interval, room, none)
		}
	}
}

// leaseCounting is a sharedRates that counts the leases asked of it.
type leaseCounting struct {
	sharedRates
	leases atomic.Int64
}

func (f *leaseCounting) lease(row string, want, interval, room int64) (sharedLease, error) {
	f.leases.Add(1)
	return f.sharedRates.lease(row, want, interval, room)
}

// An instance whose every limited scope leases none beside the marks asks
// no lease, and leasing nothing is no return to the shared count: a start
// beside one instance marked alone of three, its one scope at 6000 a minute
// with a burst of 1, stays as it was, counting alone and marked, and says
// why with how many scopes lease none, naming none; its probes still count
// the instances, a count that fails is reported, and once a count reads no
// mark a probe leases and returns it. An instance counting together whose
// every scope comes to lease none stays counting together, and its posture
// says how many scopes lease none and that the count failed where it did.
func TestAnInstanceLeasingNothingBesideTheMarksIsNoReturnToTheSharedCount(t *testing.T) {
	clock := &fakeLimitClock{}
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 1)}
	l := sharedLimiter(t, clock.clock(), entries)
	l.shared.probeEvery = time.Hour
	var moves atomic.Int64
	moved := func() { moves.Add(1) }
	l.shared.onMove.Store(&moved)
	fake := &fakeSharedRates{live: 3, alone: marksOf(3)}
	rates := &leaseCounting{sharedRates: fake}
	l.shared.markedAlone(marksOf(3))
	line := l.shareOn(rates, 3)
	allNone := "each of the 1 limited scopes leases none of its rate beside the marks of the instances counting alone, and no lease was asked"
	if !strings.Contains(line, "the shared count is unavailable ("+allNone+")") || strings.Contains(line, "counted together") {
		t.Fatalf("start line: %s", line)
	}
	if l.shared.available.Load() || l.shared.aloneMark() != 3 || moves.Load() != 1 || rates.leases.Load() != 0 {
		t.Fatalf("a start leasing nothing: available %v, own mark %d, %d moves, %d leases", l.shared.available.Load(), l.shared.aloneMark(), moves.Load(), rates.leases.Load())
	}
	if got := sharedPosture(l, entries); !strings.Contains(got, "the shared count is unavailable: "+allNone+", so this instance counts alone at ceil(limit/N) of N=3,") {
		t.Fatalf("posture: %s", got)
	}
	// alone at ceil(1/3) = 1 at once
	if got := chargeMany(l, "scope-a", 3); got != 1 {
		t.Fatalf("alone, %d admitted at once, want 1", got)
	}
	// a probe counts the instances and asks no lease, and stays alone
	counts := fake.counts.Load()
	l.shared.probe()
	if fake.counts.Load() != counts+1 || rates.leases.Load() != 0 || l.shared.available.Load() {
		t.Fatalf("a probe beside the mark: %d counts, %d leases, available %v", fake.counts.Load()-counts, rates.leases.Load(), l.shared.available.Load())
	}
	// a count that fails is reported
	failed := "the last count of the instances failed, so the last N and the last marks of the instances counting alone are kept"
	fake.set(func(f *fakeSharedRates) { f.liveErr = errors.New("the count's connection was refused") })
	l.shared.probe()
	if got := sharedPosture(l, entries); !strings.Contains(got, failed) || l.shared.available.Load() || fake.counts.Load() != counts+2 {
		t.Fatalf("posture after a count that failed: %s", got)
	}
	// a count of no mark: the probe leases, and returns it
	fake.set(func(f *fakeSharedRates) { f.liveErr = nil; f.alone = nil })
	l.shared.probe()
	if !l.shared.available.Load() || rates.leases.Load() == 0 || l.shared.aloneMark() != 0 || moves.Load() != 2 {
		t.Fatalf("a probe of no mark: available %v, %d leases, own mark %d, %d moves", l.shared.available.Load(), rates.leases.Load(), l.shared.aloneMark(), moves.Load())
	}
	if got := sharedPosture(l, entries); strings.Contains(got, failed) || strings.Contains(got, "lease none") || !strings.Contains(got, "N=3 live instances") {
		t.Fatalf("posture back together: %s", got)
	}

	// together, then a count reads the mark: it stays together, refusing
	// the scope, and says so; a count that fails then is reported
	fake.set(func(f *fakeSharedRates) { f.alone = marksOf(3) })
	l.shared.recount()
	if got := sharedPosture(l, entries); !l.shared.available.Load() || !strings.Contains(got, "N=3 live instances; 1 of the 1 limited scopes lease none of their rate beside the marks of the instances counting alone, and refuse scope-rate until a count reads fewer marks") {
		t.Fatalf("together beside the mark: available %v; %s", l.shared.available.Load(), got)
	}
	fake.set(func(f *fakeSharedRates) { f.liveErr = errors.New("the count's connection was refused") })
	l.shared.recount()
	if got := sharedPosture(l, entries); !l.shared.available.Load() || !strings.Contains(got, "refuse scope-rate until a count reads fewer marks; "+failed) {
		t.Fatalf("together after a count that failed: %s", got)
	}
}

// The start warns, naming no scope and no value, where a limited scope's
// burst or rate a minute is below the live instances: as many of the
// others alone as that burst or rate leave the sharing instances none of
// it (the bound stays strict). A scope with no rate is not counted, and
// with every scope's burst and rate at least N there is no line.
func TestTheStartWarnsOfAScopeWhoseBurstOrRateIsBelowTheInstances(t *testing.T) {
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 2), "scope-b": rateOf(2, 50), "scope-c": rateOf(6000, 50), "scope-d": {scope: limitValues{inFlight: 1}}}
	l := sharedLimiter(t, monotonicLimitClock(), entries)
	l.shared.setLive(3)
	line := l.sharedThinLine()
	if !strings.HasPrefix(line, "request limits: 2 of the 3 limited scopes have a burst or a rate a minute below the 3 live instances (limits.shared): ") ||
		!strings.Contains(line, "give each scope under limits.shared a burst and a rate of at least the instance count, and treat a lasting fallback as an alert condition") ||
		strings.Contains(line, "scope-a") || strings.Contains(line, "scope-b") || strings.Contains(line, "scope-c") {
		t.Fatalf("the start's line: %s", line)
	}
	l.shared.setLive(2)
	if line := l.sharedThinLine(); line != "" {
		t.Fatalf("every burst and rate at least N: %s", line)
	}
	if line := (*requestLimiter)(nil).sharedThinLine(); line != "" {
		t.Fatalf("no limiter: %s", line)
	}
}
