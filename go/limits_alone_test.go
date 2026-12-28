package main

import (
	"errors"
	"slices"
	"strings"
	"sync"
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

// sharedScopeOf is the shared part of one scope of rpm and burst.
func sharedScopeOf(t *testing.T, rpm, burst int) *sharedScope {
	t.Helper()
	entries := map[string]limitEntry{"scope-a": rateOf(rpm, burst)}
	return newSharedCount(mustLimiter(t, monotonicLimitClock(), 64, entries), entries).scopes[0]
}

// microsOf is the interval of rpm as a lease asks it: rounded up to a
// nanosecond, then to a microsecond.
func microsOf(rpm int64) int64 {
	ns := (int64(time.Minute) + rpm - 1) / rpm
	return (ns + int64(time.Microsecond) - 1) / int64(time.Microsecond)
}

// The terms a sharing instance leases a scope's row at, beside the marks of
// the instances counting alone, of N live instances, worked by hand from
// ADR-0061's example (6000 a minute, T = 10 ms, a burst of 50): one alone of
// three takes ceil(6000/3) = 2000 of the rate and ceil(50/3) = 17 of the
// burst, so the row is leased at 4000 a minute (15 ms) with a burst of 33
// (495 ms of room). Where the shares leave less than one instance's share,
// ceil(limit/N), of the rate or the burst, that share is leased instead,
// each apart (ADR-0100, amendment, point 9): two alone of three leave 2000
// a minute, one share, and 16 of the burst, below the share of 17, so 17 at
// 30 ms, 510 ms; at 6001 a minute and a burst of 60, two alone of three
// leave 1999 a minute, below the share of 2001, and 20 of the burst, one
// share. Three alone of four, each marked 3, or one alone of one beside a
// second instance, leave nothing of either, and their marks are stale
// (below N): their shares, 3 times 2000 and 3 times 17, or 6000 and 50,
// already reach N shares of the rate (4 times 1500, or 2 times 3000) and
// N shares of the burst less one at most (4 times 13 = 52, 2 times 25 =
// 50), so the floor is 1 of each (amendment, point 9): 1 a minute (60 s)
// with a burst of 1, 60 s of room. At a burst of 1 one alone of three leaves
// none of the burst: one share, 1, at 15 ms, whose room holds one request
// although it is above B times T (10 ms). The lock a review found, nine
// alone of ten at a burst of 51: 600 a minute (100 ms) with a burst of 6,
// 600 ms. A scope whose rate is rounded up more than its burst keeps its
// room at B times T: at 4 a minute and a burst of 6 (15 s each, 90 s of
// room), one alone of three leaves 2 a minute (30 s) and a burst of 4,
// whose 120 s are held to 90. Beside a stale mark the room is held to the
// interval plus (B-1) times T: at 6 a minute and a burst of 4 (T = 10 s),
// one alone of three at n = 1 takes all 6 and all 4, so the rate's floor
// is 1 (3 times 2 less 6, raised to 1) and the burst's 2 (3 times 2 less
// 4): 60 s with a burst of 2, whose 120 s are held to 60 + 3 times 10 = 90.
func TestASharingInstanceLeasesTheRestOfEachScopesRateBesideTheInstancesMarkedAlone(t *testing.T) {
	nine := marksOf(10, 10, 10, 10, 10, 10, 10, 10, 10)
	for _, tc := range []struct {
		name           string
		rpm, burst     int
		alone          []aloneMark
		live           int64
		interval, room int64
	}{
		{"no mark", 6000, 50, nil, 3, 10000, 500000},
		{"one of three alone", 6000, 50, marksOf(3), 3, 15000, 495000},
		{"the rate's floor alone", 6001, 60, marksOf(3, 3), 3, 29986, 599720},
		{"the burst's floor alone", 6000, 50, marksOf(3, 3), 3, 30000, 510000},
		{"three alone of four", 6000, 50, marksOf(3, 3, 3), 4, 60000000, 60000000},
		{"one alone of one beside a second", 6000, 50, marksOf(1), 2, 60000000, 60000000},
		{"a burst of 1, one of three alone", 6000, 1, marksOf(3), 3, 15000, 15000},
		{"nine alone of ten at a burst of 51", 6000, 51, nine, 10, 100000, 600000},
		{"one alone of a large N", 6000, 50, marksOf(1 << 30), 3, 10002, 490098},
		{"the room held to B times T", 4, 6, marksOf(3), 3, 30000000, 90000000},
		{"a stale mark's room held to T' plus (B-1) times T", 6, 4, marksOf(1), 3, 60000000, 90000000},
	} {
		interval, room := sharedScopeOf(t, tc.rpm, tc.burst).terms(tc.alone, tc.live)
		if interval != tc.interval || room != tc.room {
			t.Fatalf("%s: interval %d, room %d; want %d, %d", tc.name, interval, room, tc.interval, tc.room)
		}
	}
}

// Over rates, bursts, instance counts up to 64 and marks, honest (n = N),
// above N, and stale (below N, down to 1), mixed within one case, the
// terms hold what the bound rests on: the interval at least T and the room
// less the interval at most (B-1) times T, so any mix of terms on one row
// admits no more than the shared bound from it (ADR-0100 §8); and they
// lease the floor at least, so a scope always leases: the rate at least
// floorOf of it, and room for one request and for the floor's burst unless
// the hold of T' plus (B-1) times T is less. With every mark at least N the
// floor is one instance's share, ceil(limit/N), and the room holds a whole
// share's burst, as before the floor was capped.
func TestTheTermsBesideAnyMarksLeaseOneShareAndHoldTheSharedBoundsPremises(t *testing.T) {
	floorOf := func(limit, live int64, ns []int64) int64 {
		share, taken := (limit+live-1)/live, int64(0)
		for _, n := range ns {
			taken += (limit + n - 1) / n
		}
		return min(share, max(1, live*share-taken))
	}
	for _, rpm := range []int{1, 2, 3, 4, 6, 7, 59, 60, 61, 600, 6000, 6001, 600000} {
		for _, burst := range []int{1, 2, 3, 4, 5, 6, 17, 50, 51, 64, 1000} {
			sh := sharedScopeOf(t, rpm, burst)
			for _, live := range []int64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 33, 64} {
				kinds := []int64{1, 2, max(1, live-1), live, live + 3}
				for _, k := range []int64{0, 1, 2, 3, live / 2, live - 1} {
					if k < 0 || k >= live {
						continue
					}
					// each kind alone, then the kinds mixed from each offset
					var cases [][]int64
					for _, n := range kinds {
						cases = append(cases, slices.Repeat([]int64{n}, int(k)))
					}
					for off := range kinds {
						var ns []int64
						for j := range k {
							ns = append(ns, kinds[(off+int(j))%len(kinds)])
						}
						cases = append(cases, ns)
					}
					for _, ns := range cases {
						interval, room := sh.terms(marksOf(ns...), live)
						honest := true
						for _, n := range ns {
							honest = honest && n >= live
						}
						fr, fb := floorOf(int64(rpm), live, ns), floorOf(int64(burst), live, ns)
						if len(ns) == 0 {
							fr, fb = int64(rpm), int64(burst)
						}
						hold := interval + int64(burst-1)*sh.interval
						shareRate, shareBurst := (int64(rpm)+live-1)/live, (int64(burst)+live-1)/live
						if interval < sh.interval || room-interval > int64(burst-1)*sh.interval || room < interval ||
							interval > microsOf(fr) || room < min(fb*interval, hold) ||
							honest && (interval > microsOf(shareRate) || room < shareBurst*interval) {
							t.Fatalf("%d a minute, a burst of %d, N=%d, marks %v: interval %d (T %d, the floor's %d), room %d (B·T %d, the floor's burst %d)",
								rpm, burst, live, ns, interval, sh.interval, microsOf(fr), room, sh.room, fb)
						}
					}
				}
			}
		}
	}
}

// The marks a count reads are the lease's terms from then on: beside one
// instance marked alone of three the refill asks 15 ms and 495 ms; a count
// that fails keeps them; beside a mark of one, a stale mark whose share is
// the whole rate and burst, the instance leases the floor of 1 of each
// (60 s, 60 s of room), so the row and the alone share come to no more
// than the alone share plus one, keeps counting together and admits the
// scope's requests; and a count reading no mark gives the configured terms
// back.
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
	if got := leaseNow(); got != leaseTaken || *rates.asked.Load() != [2]int64{60000000, 60000000} {
		t.Fatalf("beside one marked alone of one: %v, the lease asked %v", got, *rates.asked.Load())
	}
	if err := chargeOnce(l, "scope-a"); err != nil {
		t.Fatalf("a request beside one marked alone of one: %v", err)
	}
	if !l.shared.available.Load() || l.shared.aloneMark() != 0 {
		t.Fatal("an instance leasing one share beside a mark is not counting together")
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
		"while k of the N instances count alone, each marks its row of the start lease and the others lease the rest of each scope's rate and burst, never less than the floor below, so a window W admits the shared bound plus at most k once each instance has counted the marks (within 27s of a move); ",
		"a spell alone shorter than that, or an instance that cannot reach the database, is not accounted and admits up to its own share more, ceil(B/n) + ceil(W/T_n) for each such instance, n the count it counts alone by (its mark) and T_n the interval of ceil(rate/n), for as long as that lasts, so a lasting fallback is an alert condition; ",
		"where the alone shares leave less than one share of a scope's burst or rate, ceil(limit/N), the instances still sharing lease that share, held so that it and the alone shares, S, come to at most N shares, and never less than 1, so the instances together admit up to max(N times ceil(limit/N), S+1) of that burst or rate: within N shares, what N instances counting alone admit, except where the alone shares by themselves already reach N shares, which takes a stale mark (an alone instance whose own count last succeeded when fewer instances were live, so its n is below N and its share above one of N), and the instances still sharing then add 1; a stale mark lasts until that instance's count succeeds or its row expires, and until then an instance still sharing may lease as little as 1 request of a scope's burst and 1 a minute of its rate (as where three instances alone marked 3 and a fourth counts 4); ",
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
	if l.shared.live.Load() != 3 || l.shared.aloneMark() != 3 || moves.Load() != 1 {
		t.Fatalf("alone, a count of 2 lowered N to %d (mark %d, %d moves)", l.shared.live.Load(), l.shared.aloneMark(), moves.Load())
	}
	// alone at ceil(40/3) = 14 at once, not ceil(40/2)
	if got := chargeMany(l, "scope-a", 40); got != 14 {
		t.Fatalf("alone beside a count of 2, %d admitted at once, want 14", got)
	}
	rates.set(func(f *fakeSharedRates) { f.live = 4 })
	l.shared.recount()
	// a raised mark is handed over as a move is, so the row carries it at once
	if l.shared.live.Load() != 4 || l.shared.aloneMark() != 4 || moves.Load() != 2 {
		t.Fatalf("alone, a count of 4: N %d, mark %d, %d moves", l.shared.live.Load(), l.shared.aloneMark(), moves.Load())
	}
	rates.set(func(f *fakeSharedRates) { f.leaseErr = nil; f.live = 2 })
	if !sharedWaitUntil(2*time.Second, func() bool { return l.shared.available.Load() }) {
		t.Fatal("the shared count did not return")
	}
	if l.shared.aloneMark() != 0 || moves.Load() != 3 {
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

// An alone instance whose count rises writes the raised count to its row at
// once, not at the next routine renewal (a review found the row keeping the
// lower, stale n until then): the row of the in-memory database is written
// only by a move handed over (fakeSharedDB.join), and no renewal runs. The
// count that succeeds while every lease fails raises the mark from 1 to 3 and
// the row with it; a count that would lower it writes nothing.
func TestAnAloneInstanceWhoseCountRisesWritesTheRaisedCountToItsRowAtOnce(t *testing.T) {
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 50)}
	db := &fakeSharedDB{tat: map[string]int64{}, down: true}
	l := sharedLimiter(t, (&fakeLimitClock{}).clock(), entries)
	l.shared.probeEvery = time.Hour
	side := db.join(l)
	l.shareOn(&leaseRefused{sharedRates: side}, 1)
	if l.shared.available.Load() || db.mark(0) != 1 {
		t.Fatalf("alone from the start: available %v, its row marked %d", l.shared.available.Load(), db.mark(0))
	}
	db.set(func(db *fakeSharedDB) {
		db.down = false
		db.marks = append(db.marks, 0, 0)
	})
	l.shared.recount()
	if l.shared.available.Load() || l.shared.live.Load() != 3 || db.mark(0) != 3 {
		t.Fatalf("a count of 3 while alone: available %v, N %d, its row marked %d, want 3 at once", l.shared.available.Load(), l.shared.live.Load(), db.mark(0))
	}
	db.set(func(db *fakeSharedDB) {
		db.marks = db.marks[:2]
		db.marks[0] = 0
	})
	l.shared.recount()
	if l.shared.live.Load() != 3 || db.mark(0) != 0 {
		t.Fatalf("a count of 2 while alone: N %d, its row written %d, want N kept and nothing written", l.shared.live.Load(), db.mark(0))
	}
}

// leaseRefused is a side of the database whose every lease is refused, and
// whose count answers.
type leaseRefused struct{ sharedRates }

func (leaseRefused) lease(string, int64, int64, int64) (sharedLease, error) {
	return sharedLease{}, errors.New("the lease's write was refused")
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
		interval, room := sh.terms(listing, 3)
		want := [2]int64{10000, 500000}
		if sh.row == pgRowScope("scope-a") {
			want = [2]int64{15000, 495000}
		}
		if [2]int64{interval, room} != want {
			t.Errorf("%s beside a mark listing scope-a: %d %d, want %v", sh.row, interval, room, want)
		}
		if interval, room := sh.terms(marksOf(3), 3); interval != 15000 || room != 495000 {
			t.Errorf("%s beside a mark of an unknown record: %d %d", sh.row, interval, room)
		}
	}
}

// leaseRecording is a sharedRates that records each lease answered: its
// interval, its room and what it took.
type leaseRecording struct {
	sharedRates
	mu    sync.Mutex
	asked [][3]int64
}

func (f *leaseRecording) lease(row string, want, interval, room int64) (sharedLease, error) {
	got, err := f.sharedRates.lease(row, want, interval, room)
	if err == nil {
		f.mu.Lock()
		f.asked = append(f.asked, [3]int64{interval, room, got.took})
		f.mu.Unlock()
	}
	return got, err
}

// leases are the leases answered so far.
func (f *leaseRecording) leases() [][3]int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

// fakeSharedDB is the database of instances counting the limits together,
// in memory: each instance's row of the start lease with its mark, written
// at each move as the renewal sent at once writes it (pgStartLease.markBy),
// and each scope's row of gateway.limit_rates, leased as sharedRateLease
// leases it, on a clock in microseconds the test drives. While down, every
// statement fails.
type fakeSharedDB struct {
	mu    sync.Mutex
	now   int64
	down  bool
	marks []int64
	tat   map[string]int64
}

var errFakeSharedDown = errors.New("the database did not answer")

// join adds l's instance, its row live and unmarked and its moves written
// on it, and answers that instance's side of the database.
func (db *fakeSharedDB) join(l *requestLimiter) sharedRates {
	db.mu.Lock()
	i := len(db.marks)
	db.marks = append(db.marks, 0)
	db.mu.Unlock()
	c := l.shared
	moved := func() {
		n := c.aloneMark()
		db.mu.Lock()
		db.marks[i] = n
		db.mu.Unlock()
	}
	c.onMove.Store(&moved)
	return &fakeSharedSide{db: db, i: i}
}

func (db *fakeSharedDB) set(fn func(*fakeSharedDB)) {
	db.mu.Lock()
	defer db.mu.Unlock()
	fn(db)
}

// mark is the mark on instance i's row, 0 for none.
func (db *fakeSharedDB) mark(i int) int64 {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.marks[i]
}

// fakeSharedSide is instance i's side of a fakeSharedDB.
type fakeSharedSide struct {
	db *fakeSharedDB
	i  int
}

func (s *fakeSharedSide) liveInstances() (int, []aloneMark, error) {
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	if s.db.down {
		return 0, nil, errFakeSharedDown
	}
	var alone []aloneMark
	for j, n := range s.db.marks {
		if j != s.i && n != 0 {
			alone = append(alone, aloneMark{n: n})
		}
	}
	return len(s.db.marks), alone, nil
}

func (s *fakeSharedSide) makeRow(row string) error {
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	if s.db.down {
		return errFakeSharedDown
	}
	if _, ok := s.db.tat[row]; !ok {
		s.db.tat[row] = 0
	}
	return nil
}

// lease is sharedRateLease: as many of want as the bucket has room for,
// each interval apart, from a bucket of room.
func (s *fakeSharedSide) lease(row string, want, interval, room int64) (sharedLease, error) {
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	if s.db.down {
		return sharedLease{}, errFakeSharedDown
	}
	tat, ok := s.db.tat[row]
	if !ok {
		return sharedLease{missing: true}, nil
	}
	ahead := max(tat, s.db.now) - s.db.now
	took := min(want, (room-ahead)/interval)
	if took >= 1 {
		s.db.tat[row] = s.db.now + ahead + took*interval
	}
	return sharedLease{took: max(took, 0), ahead: ahead}, nil
}

func (s *fakeSharedSide) close() {}

// A scope whose burst the alone shares take whole is leased at one
// instance's share on the instances still sharing, and served there (a
// review found the strict rule refusing it): at 6000 a minute with a burst
// of 1, one alone of three takes ceil(1/3) = 1, all of it, and a start
// beside its mark leases one share, 1 at 15 ms with 15 ms of room, although
// that room is above B times T (10 ms), which would hold none. The start
// counts together, its own row unmarked. A count that fails is said on
// /posture, keeps the last N and marks, and leaves the instance counting
// together; the next count clears it. The scope's request is admitted at
// once and the next waits for the row, as one bucket of a burst of 1 does;
// a count of no mark gives the configured terms back.
func TestAScopeWhoseBurstTheAloneSharesTakeIsLeasedAtOneShareAndServed(t *testing.T) {
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 1)}
	db := &fakeSharedDB{tat: map[string]int64{}}
	l := sharedLimiter(t, (&fakeLimitClock{}).clock(), entries)
	l.shared.probeEvery = time.Hour
	rates := &leaseRecording{sharedRates: db.join(l)}
	// b counts alone at n = 3, c shares
	db.set(func(db *fakeSharedDB) { db.marks = append(db.marks, 3, 0) })
	live, marks, err := rates.liveInstances()
	if err != nil || live != 3 || !slices.Equal(marksN(marks), []int64{3}) {
		t.Fatalf("the start's count: %d %v %v", live, marks, err)
	}
	l.shared.markedAlone(marks)
	line := l.shareOn(rates, live)
	if !strings.Contains(line, "counted together by the 3 live instances") {
		t.Fatalf("start line: %s", line)
	}
	if got := rates.leases(); !slices.Equal(got, [][3]int64{{15000, 15000, 1}}) || !l.shared.available.Load() || l.shared.aloneMark() != 0 || db.mark(0) != 0 {
		t.Fatalf("a start beside a mark taking the whole burst: leases %v, available %v, own mark %d, its row %d", got, l.shared.available.Load(), l.shared.aloneMark(), db.mark(0))
	}
	// a count that fails is said, and nothing moves
	failed := "the last count of the instances failed, so the last N and the last marks of the instances counting alone are kept"
	db.set(func(db *fakeSharedDB) { db.down = true })
	l.shared.recount()
	if got := sharedPosture(l, entries); !strings.Contains(got, "N=3 live instances; "+failed) || !l.shared.available.Load() || !slices.Equal(marksN(l.shared.aloneNow()), []int64{3}) {
		t.Fatalf("after a count that failed: %s", got)
	}
	db.set(func(db *fakeSharedDB) { db.down = false })
	l.shared.recount()
	if got := sharedPosture(l, entries); strings.Contains(got, failed) || !l.shared.available.Load() {
		t.Fatalf("after a count that succeeded: %s", got)
	}
	// served: one at once, then the row's interval
	if err := chargeOnce(l, "scope-a"); err != nil {
		t.Fatalf("the scope's request beside the mark: %v", err)
	}
	var refused *limitRefusal
	if err := chargeOnce(l, "scope-a"); !errors.As(err, &refused) || refused.limit != limitScopeRate {
		t.Fatalf("a second request at once, of a burst of 1: %v", err)
	}
	db.set(func(db *fakeSharedDB) { db.marks[1] = 0 })
	l.shared.recount()
	sh := l.shared.scopes[0]
	if interval, room := sh.terms(l.shared.aloneNow(), l.shared.live.Load()); interval != 10000 || room != 10000 {
		t.Fatalf("after a count of no mark: %d %d", interval, room)
	}
}

// The lock a review found in the strict rule: ten instances, a burst of 51
// at 6000 a minute, an outage that sends all ten alone at ceil(51/10) = 6
// each, every row marked 10. Once the database answers, each probe counts
// the other nine marks, whose shares, 54, are above the burst: by the
// strict rule it leased none, kept its state, and all ten stayed alone
// until a restart ((N-1) times ceil(B/N) is at least B). By the floor the
// first probe leases one share, 6 of the burst at 600 a minute (100 ms, 600
// ms of room), takes 6 from the row, returns to the shared count and
// clears its mark at once; each next probe counts one mark fewer and
// returns too, leasing at least one share, until no row is marked.
func TestTenInstancesAllAloneAtABurstOf51ReturnOneByOneBesideTheOthersMarks(t *testing.T) {
	const n = 10
	clock := &fakeLimitClock{}
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 51)}
	db := &fakeSharedDB{tat: map[string]int64{pgRowScope("scope-a"): 0}, down: true}
	var ls [n]*requestLimiter
	var rates [n]*leaseRecording
	for i := range n {
		ls[i] = sharedLimiter(t, clock.clock(), entries)
		ls[i].shared.probeEvery = time.Hour
		rates[i] = &leaseRecording{sharedRates: db.join(ls[i])}
	}
	for i := range n {
		ls[i].shareOn(rates[i], n)
		if ls[i].shared.available.Load() || db.mark(i) != n {
			t.Fatalf("instance %d through the outage: available %v, its row marked %d", i, ls[i].shared.available.Load(), db.mark(i))
		}
		if got := chargeMany(ls[i], "scope-a", 7); got != 6 {
			t.Fatalf("instance %d alone admitted %d at once, want ceil(51/10) = 6", i, got)
		}
	}
	db.set(func(db *fakeSharedDB) { db.down = false })
	for i := range n {
		// a second of the database's clock between probes: the row is idle
		db.set(func(db *fakeSharedDB) { db.now += time.Second.Microseconds() })
		ls[i].shared.probe()
		leases := rates[i].leases()
		if !ls[i].shared.available.Load() || ls[i].shared.aloneMark() != 0 || db.mark(i) != 0 || len(leases) != 1 {
			t.Fatalf("instance %d's probe beside %d marks: available %v, own mark %d, its row %d, leases %v",
				i, n-1-i, ls[i].shared.available.Load(), ls[i].shared.aloneMark(), db.mark(i), leases)
		}
		got := leases[0]
		if i == 0 && got != [3]int64{100000, 600000, 6} {
			t.Fatalf("the first probe beside nine marks leased %v, want one share: 100 ms, 600 ms, 6", got)
		}
		if got[0] > 100000 || got[1] < 6*got[0] || got[2] < 6 {
			t.Fatalf("instance %d's probe beside %d marks leased %v: less than one share", i, n-1-i, got)
		}
		for j := i + 1; j < n; j++ {
			if ls[j].shared.available.Load() || db.mark(j) != n {
				t.Fatalf("instance %d moved before its probe: available %v, its row %d", j, ls[j].shared.available.Load(), db.mark(j))
			}
		}
	}
}

// A stale mark (a review found the floor of one whole share adding past N
// shares beside it): instance a is the only one, the database does not
// answer, and it goes alone at n = 1, admitting the whole burst of 50 at
// 6000 a minute from its own bucket. Its count never succeeds again, so its
// row stays marked 1 while others start. With one share as the floor, a
// second instance counting N = 2 leased ceil(50/2) = 25 beside it, 75 in
// all against N times ceil(50/2) = 50. The floor is now held so that the
// row adds no more than N shares less the alone shares, and never below 1
// (ADR-0100, amendment, point 9): the alone share, 50, already reaches N
// shares, so the row is leased at 1 of the rate and 1 of the burst (60 s,
// 60 s of room), and the instances admit 51 at once, the alone share plus
// one, max(N times ceil(B/N), 50 + 1). Beside two instances sharing (N = 3,
// N times ceil(50/3) = 51) the one row is leased once, and the total is 51
// again. Each instance still sharing counts together and is served.
func TestAStaleMarkOfOneAddsOneToTheAloneShareAndNoMore(t *testing.T) {
	for _, sharing := range []int{1, 2} {
		live := int64(1 + sharing)
		entries := map[string]limitEntry{"scope-a": rateOf(6000, 50)}
		db := &fakeSharedDB{tat: map[string]int64{pgRowScope("scope-a"): 0}, down: true}
		clock := &fakeLimitClock{}
		a := sharedLimiter(t, clock.clock(), entries)
		a.shared.probeEvery = time.Hour
		a.shareOn(db.join(a), 1)
		if a.shared.available.Load() || db.mark(0) != 1 {
			t.Fatalf("N=%d: a through the outage: available %v, its row marked %d", live, a.shared.available.Load(), db.mark(0))
		}
		total := chargeMany(a, "scope-a", 51)
		if total != 50 {
			t.Fatalf("N=%d: a alone at n = 1 admitted %d at once, want 50", live, total)
		}
		db.set(func(db *fakeSharedDB) { db.down = false })
		var others []*requestLimiter
		var rates []*leaseRecording
		for range sharing {
			l := sharedLimiter(t, clock.clock(), entries)
			l.shared.probeEvery = time.Hour
			others = append(others, l)
			rates = append(rates, &leaseRecording{sharedRates: db.join(l)})
		}
		for i, l := range others {
			n, marks, err := rates[i].liveInstances()
			if err != nil || int64(n) != live || !slices.Equal(marksN(marks), []int64{1}) {
				t.Fatalf("N=%d: instance %d's count: %d %v %v", live, i, n, marksN(marks), err)
			}
			l.shared.markedAlone(marks)
			if line := l.shareOn(rates[i], n); !strings.Contains(line, "counted together") || !l.shared.available.Load() {
				t.Fatalf("N=%d: instance %d's start: %s", live, i, line)
			}
			if got := rates[i].leases(); len(got) == 0 || got[0][0] != 60000000 || got[0][1] != 60000000 {
				t.Fatalf("N=%d: instance %d leased %v, want the floor of 1: 60 s, 60 s of room", live, i, got)
			}
		}
		for _, l := range others {
			total += chargeMany(l, "scope-a", 50)
		}
		share := (int64(50) + live - 1) / live
		if bound := max(live*share, 50+1); total != 51 || int64(total) > bound {
			t.Fatalf("N=%d: %d admitted at once beside a stale mark of 1, want 51 (the bound %d)", live, total, bound)
		}
	}
}
