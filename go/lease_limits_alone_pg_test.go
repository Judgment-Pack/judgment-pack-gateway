package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Schema version 26 (ADR-0100 §7, amendment of 2026-12-28; gateway #629):
// an instance counting the request limits alone marks its row of the start
// lease, and the instances still sharing lease the rest of each scope's
// rate.

// pgAloneMarks is each row of the start lease by holder: its mark of
// counting alone ("NULL" where none) and whether it is live.
func pgAloneMarks(t *testing.T, db *pgTestDB) map[string]string {
	t.Helper()
	read := map[string]string{}
	for _, row := range pgTestQuery(t, db.runtime, `SELECT holder, COALESCE(limits_alone::text, 'NULL'),
			expires > pg_catalog.clock_timestamp() FROM gateway.start_lease`).rows {
		state := "ended"
		if live, _ := pgBool(row[2]); live {
			state = "live"
		}
		read[string(row[0])] = string(row[1]) + " " + state
	}
	return read
}

// markAsOwner writes holder's mark as the owner would, NULL for 0.
func markAsOwner(t *testing.T, db *pgTestDB, holder string, n int64) {
	t.Helper()
	if rows := asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET limits_alone = NULLIF($2::int8, 0)::integer WHERE holder = $1 RETURNING holder`, holder, n); len(rows.rows) != 1 {
		t.Fatalf("no row of %s to mark", holder)
	}
}

// rateShifter moves a scope's row of gateway.limit_rates back by d, as the
// owner, on one connection: to the lease, the database's clock has run on by
// d. So a test drives the shared bucket's time as it drives an instance's
// own buckets' clock, and sleeps for neither.
func rateShifter(t *testing.T, db *pgTestDB, row string) func(time.Duration) {
	t.Helper()
	c, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.close)
	if err := c.script("SET ROLE " + db.roles.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, false)`, row); err != nil {
		t.Fatal(err)
	}
	return func(d time.Duration) {
		t.Helper()
		if rows, err := c.exec(`UPDATE gateway.limit_rates SET tat = tat - $2::int8 WHERE scope = $1 RETURNING scope`, row, d.Microseconds()); err != nil || len(rows.rows) != 1 {
			t.Fatalf("the row's time moved back: %v %v", rows.rows, err)
		}
	}
}

// pgClockMicros is the database's clock, in microseconds since the epoch.
func pgClockMicros(t *testing.T, db *pgTestDB) int64 {
	t.Helper()
	n, ok := pgInt8(pgTestQuery(t, db.runtime, `SELECT (EXTRACT(EPOCH FROM pg_catalog.clock_timestamp()) * 1000000)::int8`).rows[0][0])
	if !ok {
		t.Fatal("the database's clock did not read")
	}
	return n
}

// Schema version 26 is migration 0026, which adds the mark of counting
// alone to gateway.start_lease, and no earlier version names it. The
// definitions the start holds the schema to carry the column, nullable and
// with no default, and its check; both takes write it NULL, the renewal
// writes it as it stands, and the count of the instances reads it.
func TestSchemaVersionTwentySixAddsTheLeasesMarkOfCountingAlone(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 26 || set.versions[25].version != 26 || set.versions[25].name != "0026_lease_limits_alone.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 26 as the lease's mark of counting alone", len(set.versions))
	}
	for _, m := range set.versions[:25] {
		if bytes.Contains(m.sql, []byte("limits_alone")) {
			t.Fatalf("%s names the mark of counting alone, which version 26 adds", m.name)
		}
	}
	for _, d := range []pgDefinition{
		{"start_lease", "column", "limits_alone", `integer`},
		{"start_lease", "constraint", "start_lease_limits_alone_check", `CHECK ((limits_alone >= 1))`},
	} {
		if !slices.Contains(pgDefinitions, d) {
			t.Errorf("the definitions the start holds the schema to do not carry %+v", d)
		}
	}
	if !strings.Contains(pgStartLeaseTakeOver, "limits_alone = NULL") || !strings.Contains(pgStartLeaseTakeNew, "stopping_seconds, limits_alone)") ||
		!strings.Contains(pgStartLeaseTakeNew, "NULL, NULL, NULL FROM") || !strings.Contains(pgStartLeaseRenew, "limits_alone = NULLIF($3::int8, 0)::integer") ||
		!strings.Contains(pgStartLeaseLiveMarks, "limits_alone") {
		t.Fatal("a take does not write the mark NULL, the renewal does not write it, or the count does not read it")
	}
}

// Migration 0026 moves a database of schema version 25 to 26 with every
// instance stopped: this gateway refuses the database at 25 at its start;
// the migration changes no row, and a row of the lease from before reads no
// mark; a gateway whose migrations end at 25 refuses the database at 26,
// migrating and starting alike, and changes nothing.
func TestAPostgresStoreAtSchemaTwentyFiveMigratesToTheMarkOfCountingAlone(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 26 || set.versions[25].name != "0026_lease_limits_alone.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 26 as the lease's mark of counting alone", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:25], grants: pgGrantsOfVersion(t, set.grants, 25)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 25 {
		t.Fatalf("schema version 25: %v %v", applied, err)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(set); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version 25 and this gateway's is %d; apply the store's migrations", len(set.versions))) {
		t.Fatalf("this gateway's start on a database at 25: %v", err)
	}
	// a row an instance of version 25 left, run out
	holder := "instance-" + strings.Repeat("5", 32)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.start_lease (holder, several, key_id, authority, labels, key_history, engine_version, shared_limits, renewed, expires)
		VALUES ($1, true, $2, 'gateway:test', false, '1', '53', 'off', pg_catalog.clock_timestamp() - interval '1 minute', pg_catalog.clock_timestamp() - interval '1 second')`, holder, strings.Repeat("a", 32))
	columns := `SELECT holder, several::text, key_id, authority, labels::text, key_history, engine_version, shared_limits, renewed::text, expires::text,
		COALESCE(stopping_since::text, 'NULL') FROM gateway.start_lease ORDER BY holder`
	read := func() string {
		t.Helper()
		var out []string
		for _, r := range asOwnerIn(t, db, pgNoScope, columns).rows {
			out = append(out, string(bytes.Join(r, []byte("|"))))
		}
		return strings.Join(out, "\n")
	}
	before := read()
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(26)) {
		t.Fatalf("the migration from version 25: %v %v", applied, err)
	}
	if after := read(); after != before || !strings.HasPrefix(after, holder+"|") {
		t.Fatalf("the migration changed the rows:\n%s\n%s", before, after)
	}
	if got := pgAloneMarks(t, db); got[holder] != "NULL ended" || len(got) != 1 {
		t.Fatalf("a row from before the migration: %v", got)
	}
	if err := view.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	fingerprint := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 25", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	if err := view.holdsItsConditions(older); err == nil || !strings.Contains(err.Error(), "older than its schema") {
		t.Fatalf("an older gateway's start: %v", err)
	}
	if after := db.fingerprint(t); after != fingerprint {
		t.Fatalf("a refusal changed the database:\n%s\n%s", fingerprint, after)
	}
}

// An instance under limits.shared, its row of the start lease renewed by
// keep: its row reads no mark from the take and while it counts together;
// a move to alone is written at once, by a renewal keep sends for it, with
// the N it counts alone by, and the move back clears it; a mark whose write
// was lost is written by the next renewal; and a take over the row once it
// has run out writes it NULL. The lease's renewal interval is three minutes
// here, and its period nine, the production ratio within the schema's ten
// minutes, so no write is a renewal of the interval's: keep sends none
// sooner than an interval after the take, nor later than one before the
// lease's end, and an interval longer than the period would have it renew
// at each bound.
func TestAPostgresInstanceCountingAloneMarksItsRowAtEachMoveAndEachRenewal(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	_, lease := severalKind(t, db, testSeed, 9*time.Minute)
	severalKind(t, db, testSeed, pgStartLeasePeriod)
	if got := pgAloneMarks(t, db)[lease.holder]; got != "NULL live" {
		t.Fatalf("a new row's take: %s", got)
	}
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 40)}
	l := sharedLimiter(t, (&fakeLimitClock{}).clock(), entries)
	l.shared.probeEvery = 20 * time.Millisecond
	lease.every = 3 * time.Minute
	lease.markBy(l.shared)
	ctx, end := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		lease.keep(ctx, func(err error) { t.Errorf("the lease was lost: %v", err) })
	}()
	stopKeep := func() {
		end()
		<-done
	}
	t.Cleanup(stopKeep)
	rates := &fakeSharedRates{live: 2}
	l.shareOn(rates, 2)
	marked := func(want string) {
		t.Helper()
		if !sharedWaitUntil(2*pgStartLeaseBound, func() bool { return pgAloneMarks(t, db)[lease.holder] == want }) {
			t.Fatalf("the row reads %q, want %q", pgAloneMarks(t, db)[lease.holder], want)
		}
	}
	marked("NULL live")
	alone := func() {
		t.Helper()
		rates.set(func(f *fakeSharedRates) { f.leaseErr = errors.New("the refill's write was refused") })
		l.shared.unreachable(errors.New("the refill's write was refused"))
	}
	alone()
	marked("2 live")
	rates.set(func(f *fakeSharedRates) { f.leaseErr = nil })
	marked("NULL live")
	if !l.shared.available.Load() {
		t.Fatal("the row's mark was cleared before the instance counted together again")
	}
	// a mark whose write was lost: the next renewal writes it again
	alone()
	marked("2 live")
	markAsOwner(t, db, lease.holder, 0)
	if got := pgAloneMarks(t, db)[lease.holder]; got != "NULL live" {
		t.Fatalf("the mark cleared as the owner: %s", got)
	}
	if err := lease.renew(); err != nil {
		t.Fatal(err)
	}
	if got := pgAloneMarks(t, db)[lease.holder]; got != "2 live" {
		t.Fatalf("after a renewal: %s", got)
	}
	// run out, marked; a take over it writes no mark
	stopKeep()
	leftOpenExpire(t, db, lease.holder)
	_, taker := severalKind(t, db, testSeed, pgStartLeasePeriod)
	got := pgAloneMarks(t, db)
	if _, there := got[lease.holder]; there || got[taker.holder] != "NULL live" {
		t.Fatalf("a take over a row that ran out marked alone: %v", got)
	}
}

// An alone instance whose count rises writes the raised count to its row
// at once, by the renewal a move sends, and not at the next routine renewal
// (a review found the row keeping the lower n until then): the routine
// renewal is three minutes away, in a period of nine, the instance's leases
// are refused and its counts answer, and a count of 3 after its start's
// count of 2 marks its row 3.
func TestAPostgresAloneInstanceWhoseCountRisesMarksItsRowWithTheRaisedCountAtOnce(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	_, lease := severalKind(t, db, testSeed, 9*time.Minute)
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 40)}
	l := sharedLimiter(t, (&fakeLimitClock{}).clock(), entries)
	l.shared.probeEvery = time.Hour
	lease.every = 3 * time.Minute
	lease.markBy(l.shared)
	ctx, end := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		lease.keep(ctx, func(err error) { t.Errorf("the lease was lost: %v", err) })
	}()
	t.Cleanup(func() {
		end()
		<-done
	})
	rates := &fakeSharedRates{live: 2, leaseErr: errors.New("the lease's write was refused")}
	l.shareOn(rates, 2)
	marked := func(want string) {
		t.Helper()
		if !sharedWaitUntil(2*pgStartLeaseBound, func() bool { return pgAloneMarks(t, db)[lease.holder] == want }) {
			t.Fatalf("the row reads %q, want %q", pgAloneMarks(t, db)[lease.holder], want)
		}
	}
	marked("2 live")
	rates.set(func(f *fakeSharedRates) { f.live = 3 })
	l.shared.recount()
	if l.shared.available.Load() || l.shared.aloneMark() != 3 {
		t.Fatalf("a count of 3 while alone: available %v, mark %d", l.shared.available.Load(), l.shared.aloneMark())
	}
	marked("3 live")
}

// ADR-0061's example: 6000 requests a minute (T = 10 ms, b = 10) with a
// burst of 50 on three live instances, one of which counts alone at
// ceil(limit/3) (2000 a minute, T_3 = 30 ms, a burst of 17) and has marked
// its row. The time is driven, not waited for: each step of 100 ms moves the
// shared row's time back by the step and the alone instance's clock on by
// it; the sharing instance then leases the row empty, through its own lease
// path, and the alone instance admits all its bucket allows. Every request
// the sharing side leases is counted as admitted, so the shared bound needs
// no N*b. The real time the steps took is read from the database's clock
// and added to the shared row's window.
//
// For one count interval (10 s) the sharing instance has not counted the
// mark yet: the window admits more than the shared bound, within ADR-0061
// §3's bound with one alone. Once it has counted it, the next 10 s admit at
// most the shared bound plus one, B + ceil(W/T) + k, and not much less. So
// over the 20 s the instances admit the shared bound plus at most one
// count interval's share of the alone instance, ceil(B/3) + ceil(10 s/T_3).
func TestThreePostgresInstancesWithOneMarkedAloneAdmitTheSharedBoundPlusOne(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kindA, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	severalKind(t, db, testSeed, pgStartLeasePeriod)
	_, leaseC := severalKind(t, db, testSeed, pgStartLeasePeriod)
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 50)}

	// a, sharing on the database, its leases driven one at a time: no
	// refill runs beside them; its first count is made before c moves
	if err := kindA.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatal(err)
	}
	a := sharedLimiter(t, monotonicLimitClock(), entries)
	rates := newPgSharedRates(kindA)
	t.Cleanup(rates.close)
	a.shared.rates = rates
	live, marks, err := kindA.sharedLiveAtStart()
	if err != nil || live != 3 || len(marks) != 0 {
		t.Fatalf("a's first count: %d %v %v", live, marks, err)
	}
	a.shared.setLive(live)
	a.shared.markedAlone(marks)
	sh := a.shared.scopes[0]
	if err := rates.makeRow(sh.row); err != nil {
		t.Fatal(err)
	}

	// c, alone from its start, its refills refused and its clock driven;
	// its mark written by its renewal
	clockC := &fakeLimitClock{}
	c := sharedLimiter(t, clockC.clock(), entries)
	leaseC.markBy(c.shared)
	refused := errors.New("the refill's connection was refused")
	c.shareOn(&fakeSharedRates{live: 3, liveErr: refused, leaseErr: refused}, 3)
	if err := leaseC.renew(); err != nil {
		t.Fatal(err)
	}
	if got := pgAloneMarks(t, db)[leaseC.holder]; c.shared.available.Load() || got != "3 live" {
		t.Fatalf("c alone: available %v, its row %s", c.shared.available.Load(), got)
	}

	shift := rateShifter(t, db, sh.row)
	const step = 100 * time.Millisecond
	phase := func(steps int) (leased, alone int, took time.Duration) {
		t.Helper()
		began := pgClockMicros(t, db)
		for range steps {
			shift(step)
			clockC.advance(step)
			for {
				sh.tokens.Store(0)
				sh.pending.Store(true)
				if got := a.shared.lease(sh); got != leaseTaken {
					t.Fatalf("a's lease: %v", got)
				}
				n := sh.tokens.Load()
				leased += int(n)
				if n < sh.batch {
					break
				}
			}
			for chargeOnce(c, "scope-a") == nil {
				alone++
			}
		}
		return leased, alone, time.Duration(pgClockMicros(t, db)-began) * time.Microsecond
	}
	const steps = 100
	window := steps * step
	interval, burst, aloneInterval, aloneBurst := 10*time.Millisecond, 50, 30*time.Millisecond, 17
	ceilOf := func(d, by time.Duration) int { return int((d + by - 1) / by) }
	shared := func(w time.Duration) int { return burst + ceilOf(w, interval) }

	// before a counts the mark
	leased1, alone1, took1 := phase(steps)
	total1 := leased1 + alone1
	unaccounted := shared(window+took1) + aloneBurst + ceilOf(window, aloneInterval)
	t.Logf("before a counted the mark: %d leased by the sharing side and %d alone, %d in all over %s (%s of it real); the shared bound is %d, ADR-0061's with one alone %d",
		leased1, alone1, total1, window, took1.Round(time.Millisecond), shared(window+took1), unaccounted)
	if total1 > unaccounted || total1 <= shared(window+took1)+1 {
		t.Fatalf("before a counted the mark, %d admitted: not above the shared bound %d and within %d", total1, shared(window+took1)+1, unaccounted)
	}

	// a's next count reads the mark
	a.shared.recount()
	if got := a.shared.aloneNow(); !slices.Equal(marksN(got), []int64{3}) || a.shared.live.Load() != 3 {
		t.Fatalf("a's count: marks %v, N %d", got, a.shared.live.Load())
	}
	leased2, alone2, took2 := phase(steps)
	total2 := leased2 + alone2
	accounted := shared(window+took2) + 1
	t.Logf("once a counted the mark: %d leased by the sharing side and %d alone, %d in all over %s (%s of it real); the shared bound plus one is %d",
		leased2, alone2, total2, window, took2.Round(time.Millisecond), accounted)
	if total2 > accounted || total2 < shared(window)-burst-50 {
		t.Fatalf("once a counted the mark, %d admitted over %s: want at most %d and not far under the rate", total2, window, accounted)
	}
	whole := shared(2*window+took1+took2) + 1 + aloneBurst + ceilOf(window, aloneInterval)
	t.Logf("over both: %d in all; the shared bound plus one plus one count interval's share of the alone instance is %d", total1+total2, whole)
	if total1+total2 > whole {
		t.Fatalf("over both, %d admitted, above %d", total1+total2, whole)
	}
}

// The total beside a stale mark, on the database (ADR-0100 §9, the floor
// beside a stale mark): a, the only instance, goes alone at n = 1 and its
// renewal marks its row 1; b and c then start, count 2 and 3, read a's mark,
// and lease the floor, one of the burst at one a minute (60 s, 60 s of
// room), from the shared row. At 6000 a minute with a burst of 50 the three
// admit at once a's 50 and one more, S+1, and not 50 + ceil(50/2) as a whole
// share for a sharing instance would.
func TestThreePostgresInstancesBesideAStaleMarkOfOneAdmitTheAloneSharePlusOne(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 50)}
	kindA, leaseA := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if err := kindA.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatal(err)
	}
	a := sharedLimiter(t, (&fakeLimitClock{}).clock(), entries)
	a.shared.probeEvery = time.Hour
	leaseA.markBy(a.shared)
	refused := errors.New("the refill's connection was refused")
	a.shareOn(&fakeSharedRates{live: 1, liveErr: refused, leaseErr: refused}, 1)
	if err := leaseA.renew(); err != nil {
		t.Fatal(err)
	}
	if got := pgAloneMarks(t, db)[leaseA.holder]; a.shared.available.Load() || got != "1 live" {
		t.Fatalf("a alone: available %v, its row %s", a.shared.available.Load(), got)
	}
	total := chargeMany(a, "scope-a", 51)
	if total != 50 {
		t.Fatalf("a alone at n = 1 admitted %d at once, want 50", total)
	}
	for _, live := range []int{2, 3} {
		kind, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
		if err := kind.recordScopes([]string{"scope-a"}); err != nil {
			t.Fatal(err)
		}
		l := sharedLimiter(t, monotonicLimitClock(), entries)
		l.shared.probeEvery = time.Hour
		rates := &leaseRecording{sharedRates: newPgSharedRates(kind)}
		n, marks, err := kind.sharedLiveAtStart()
		if err != nil || n != live || !slices.Equal(marksN(marks), []int64{1}) {
			t.Fatalf("the start of instance %d of %d: its count %d %v %v", live, live, n, marksN(marks), err)
		}
		l.shared.markedAlone(marks)
		if line := l.shareOn(rates, n); !strings.Contains(line, "counted together") || !l.shared.available.Load() {
			t.Fatalf("the start of instance %d of %d: %s", live, live, line)
		}
		if got := rates.leases(); len(got) == 0 || got[0][0] != 60000000 || got[0][1] != 60000000 {
			t.Fatalf("instance %d of %d leased %v, want the floor of 1: 60 s, 60 s of room", live, live, got)
		}
		total += chargeMany(l, "scope-a", 50)
	}
	if total != 51 {
		t.Fatalf("%d admitted at once beside a stale mark of 1, want the alone share plus one, 51", total)
	}
}

// A mark is read from the other live rows alone, and lowers what a sharing
// instance leases and nothing else: beside a sharing instance whose row is
// marked alone, and with its own row marked, an instance counts N as before,
// splits its in-flight cap by it, stays counting together, and from a fresh
// row leases B' = 50 - ceil(50/3) = 33 exactly, the bucket's time moved on by
// T' = 15 ms a request, as the database answers it. A start beside the mark
// reads it with its first N. An instance that ended without a stop is
// counted, its mark with it, until its row runs out; then neither is.
func TestAPostgresMarkOnASharingInstanceOrAnEndedOneLowersTheLeaseAndNothingElse(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kindA, leaseA := severalKind(t, db, testSeed, pgStartLeasePeriod)
	_, leaseB := severalKind(t, db, testSeed, pgStartLeasePeriod)
	_, leaseC := severalKind(t, db, testSeed, pgStartLeasePeriod)
	entry := limitEntry{scope: limitValues{requestsPerMinute: 6000, burst: 50, inFlight: 6}}
	entries := map[string]limitEntry{"scope-a": entry, "scope-b": entry}
	l, line := sharedOnKind(t, kindA, nil, entries)
	if !strings.Contains(line, "counted together by the 3 live instances") || len(l.shared.aloneNow()) != 0 {
		t.Fatalf("start line: %s; marks %v", line, l.shared.aloneNow())
	}
	// b shares, and its row is marked alone; a's own row is marked too
	markAsOwner(t, db, leaseB.holder, 3)
	markAsOwner(t, db, leaseA.holder, 2)
	l.shared.recount()
	if got := l.shared.aloneNow(); !slices.Equal(marksN(got), []int64{3}) || l.shared.live.Load() != 3 || !l.shared.available.Load() || l.shared.aloneMark() != 0 || l.scopes["scope-a"].inFlightCap() != 2 {
		t.Fatalf("beside a sharing instance marked alone: marks %v, N %d, available %v, own mark %d, in flight %d",
			got, l.shared.live.Load(), l.shared.available.Load(), l.shared.aloneMark(), l.scopes["scope-a"].inFlightCap())
	}
	// the terms of scope-b, leased by a's own lease path, from the row of
	// a scope of the same entry no refill of a's leases from: its bucket full
	var shB *sharedScope
	for _, sh := range l.shared.scopesNow() {
		if sh.row == pgRowScope("scope-b") {
			shB = sh
		}
	}
	interval, room := shB.terms(l.shared.aloneNow(), l.shared.live.Load())
	if interval != 15000 || room != 495000 {
		t.Fatalf("scope-b's terms: %d %d", interval, room)
	}
	if err := kindA.recordScopes([]string{"scope-c"}); err != nil {
		t.Fatal(err)
	}
	fresh := pgRowScope("scope-c")
	other := newPgSharedRates(kindA)
	defer other.close()
	if err := other.makeRow(fresh); err != nil {
		t.Fatal(err)
	}
	if got, err := other.lease(fresh, 0, interval, room); err != nil || got.took != 0 {
		t.Fatalf("a lease of none: %+v %v", got, err)
	}
	began := pgClockMicros(t, db)
	first, err := other.lease(fresh, 100, interval, room)
	if err != nil || first.took != 33 || first.ahead != 0 {
		t.Fatalf("a lease from a fresh row beside one marked alone of three: %+v %v", first, err)
	}
	second, err := other.lease(fresh, 1, interval, room)
	ended := pgClockMicros(t, db)
	// the first lease set the bucket's time to its clock plus 33 T'; the
	// second read it that far ahead, less the clock's run between them
	if ran := 33*interval - second.ahead; err != nil || second.took != 0 || ran < 0 || ran > ended-began {
		t.Fatalf("the bucket's time after 33 at T': %+v %v (%d of %d microseconds run)", second, err, 33*interval-second.ahead, ended-began)
	}
	// a start beside the mark reads it with its first N
	kindD, leaseD := severalKind(t, db, testSeed, pgStartLeasePeriod)
	d, _ := sharedOnKind(t, kindD, nil, map[string]limitEntry{"scope-a": entry})
	if got := d.shared.aloneNow(); !slices.Equal(slices.Sorted(slices.Values(marksN(got))), []int64{2, 3}) || d.shared.live.Load() != 4 {
		t.Fatalf("a start beside two rows marked: %v of N=%d", got, d.shared.live.Load())
	}
	if err := leaseD.release(); err != nil {
		t.Fatal(err)
	}
	// c ended without a stop, marked: counted until its row runs out
	markAsOwner(t, db, leaseC.holder, 3)
	l.shared.recount()
	if got := l.shared.aloneNow(); !slices.Equal(marksN(got), []int64{3, 3}) || l.shared.live.Load() != 3 {
		t.Fatalf("beside an ended instance's live row: %v of N=%d", got, l.shared.live.Load())
	}
	leftOpenExpire(t, db, leaseC.holder)
	l.shared.recount()
	if got := l.shared.aloneNow(); !slices.Equal(marksN(got), []int64{3}) || l.shared.live.Load() != 2 || l.scopes["scope-a"].inFlightCap() != 3 {
		t.Fatalf("once its row ran out: %v of N=%d, in flight %d", got, l.shared.live.Load(), l.scopes["scope-a"].inFlightCap())
	}
}

// recordingKind is an instance in the several-instances mode whose row of
// the start lease records limits.shared with entries over the scopes
// given, as its configuration's platforms would serve them.
func recordingKind(t *testing.T, db *pgTestDB, entries map[string]limitEntry, serves ...string) (*pgKind, *pgStartLease) {
	t.Helper()
	keys := map[string]bool{}
	for _, scope := range serves {
		keys[scope] = true
	}
	kind := db.open(t, nil)
	kind.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", engineVersion)
	kind.instance.sharedLimits, kind.instance.sharedScopeNames = sharedLimitsRecord(&limitsConfig{shared: true, scopes: entries}, keys)
	return kind, pgTakeForTest(t, kind, pgStartLeasePeriod, pgStartLeaseRenewal)
}

// A mark lowers, on the database, the scopes its row lists and no other
// (ADR-0100 §3): three instances, c counting alone at n = 3 and serving
// scope-a alone, a and b serving scope-a and scope-b, each at 6000 a minute
// with a burst of 50. a's count reads c's mark with the scopes c's row
// lists: scope-a is leased at the rest, 4000 a minute (15 ms) with a burst
// of 33 (495 ms), and from a fresh row takes 33 exactly; scope-b at its
// configured 10 ms and 500 ms, and takes 50.
func TestAPostgresMarkLowersOnlyTheScopesTheMarkedRowLists(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 50), "scope-b": rateOf(6000, 50)}
	kindA, _ := recordingKind(t, db, entries, "scope-a", "scope-b")
	recordingKind(t, db, entries, "scope-a", "scope-b")
	_, leaseC := recordingKind(t, db, entries, "scope-a")
	markAsOwner(t, db, leaseC.holder, 3)
	if err := kindA.recordScopes([]string{"scope-a", "scope-b"}); err != nil {
		t.Fatal(err)
	}
	l, line := sharedOnKind(t, kindA, nil, entries)
	if !strings.Contains(line, "counted together by the 3 live instances") {
		t.Fatalf("start line: %s", line)
	}
	marks := l.shared.aloneNow()
	if !slices.Equal(marksN(marks), []int64{3}) || !marks[0].lowers(sharedLimitsKeyDigest("scope-a")) || marks[0].lowers(sharedLimitsKeyDigest("scope-b")) {
		t.Fatalf("a's count of c's mark: %+v", marks)
	}
	rates := newPgSharedRates(kindA)
	defer rates.close()
	for _, tc := range []struct {
		scope          string
		interval, room int64
		took           int64
	}{{"scope-a", 15000, 495000, 33}, {"scope-b", 10000, 500000, 50}} {
		var sh *sharedScope
		for _, s := range l.shared.scopesNow() {
			if s.row == pgRowScope(tc.scope) {
				sh = s
			}
		}
		interval, room := sh.terms(marks, l.shared.live.Load())
		if interval != tc.interval || room != tc.room {
			t.Fatalf("%s's terms beside c's mark: %d %d", tc.scope, interval, room)
		}
		// a fresh row of the scope's entry, leased at those terms
		fresh := tc.scope + "-fresh"
		if err := kindA.recordScopes([]string{fresh}); err != nil {
			t.Fatal(err)
		}
		if err := rates.makeRow(pgRowScope(fresh)); err != nil {
			t.Fatal(err)
		}
		got, err := rates.lease(pgRowScope(fresh), 100, interval, room)
		if err != nil || got.took != tc.took || got.ahead != 0 {
			t.Fatalf("%s from a fresh row beside c's mark: %+v %v", tc.scope, got, err)
		}
	}
	if posture := sharedPosture(l, entries); !strings.Contains(posture, "N=3 live instances") {
		t.Fatalf("posture: %s", posture)
	}
}

// A start beside a mark whose share takes a scope's whole burst, on the
// database (a review found the strict rule refusing the scope on every
// instance still sharing): one scope at 6000 a minute with a burst of 1,
// beside one other live row marked alone of three. The start leases one
// share from the scope's row, 1 at 15 ms with 15 ms of room, counts
// together, and its row stays unmarked. Its counts go on on the refill's
// connection: one that fails on a cut connection is said on /posture and
// moves nothing, and the next clears it; the scope's request is admitted.
func TestAPostgresStartBesideAMarkTakingTheWholeBurstLeasesOneShareAndCountsTogether(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kindA, leaseA := severalKind(t, db, testSeed, pgStartLeasePeriod)
	_, leaseB := severalKind(t, db, testSeed, pgStartLeasePeriod)
	severalKind(t, db, testSeed, pgStartLeasePeriod)
	markAsOwner(t, db, leaseB.holder, 3)
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 1)}
	if err := kindA.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatal(err)
	}
	proxy, via := newCutProxy(t, db.runtime)
	l := sharedLimiter(t, monotonicLimitClock(), entries)
	l.shared.probeEvery = time.Hour
	pg := newPgSharedRates(kindA)
	pg.dsn = via
	rates := &leaseRecording{sharedRates: pg}
	live, marks, err := kindA.sharedLiveAtStart()
	if err != nil || live != 3 || !slices.Equal(marksN(marks), []int64{3}) {
		t.Fatalf("the start's count: %d %+v %v", live, marks, err)
	}
	l.shared.markedAlone(marks)
	leaseA.markBy(l.shared)
	if line := l.shareOn(rates, live); !strings.Contains(line, "counted together by the 3 live instances") {
		t.Fatalf("start line: %s", line)
	}
	if err := leaseA.renew(); err != nil {
		t.Fatal(err)
	}
	if got, row := rates.leases(), pgAloneMarks(t, db)[leaseA.holder]; !slices.Equal(got, [][3]int64{{15000, 15000, 1}}) || !l.shared.available.Load() || row != "NULL live" {
		t.Fatalf("a start beside a mark taking the whole burst: leases %v, available %v, its row %s", got, l.shared.available.Load(), row)
	}
	failed := "the last count of the instances failed, so the last N and the last marks of the instances counting alone are kept"
	proxy.setCut(true)
	l.shared.recount()
	if got := sharedPosture(l, entries); !strings.Contains(got, "N=3 live instances; "+failed) || !l.shared.available.Load() {
		t.Fatalf("posture with the count's connection cut: %s", got)
	}
	proxy.setCut(false)
	markAsOwner(t, db, leaseB.holder, 0)
	l.shared.recount()
	if got := sharedPosture(l, entries); strings.Contains(got, failed) || len(l.shared.aloneNow()) != 0 {
		t.Fatalf("after a count of no mark: %s, marks %v", got, l.shared.aloneNow())
	}
	if err := chargeOnce(l, "scope-a"); err != nil {
		t.Fatalf("the scope's request: %v", err)
	}
}

// The lock a review found in the strict rule, on the database: three
// instances, a burst of 4 at 6000 a minute, where (N-1) times ceil(B/N), 2
// times 2, is the whole burst. An outage cuts the connection all three
// lease through; each goes alone at ceil(4/3) = 2 and its renewal marks its
// row 3. Once the connection answers, a's probe counts the other two
// marks, whose shares take the whole burst: by the strict rule it leased
// none, and all three stayed alone until a restart. By the floor it leases
// one share, 2000 a minute (30 ms) with a burst of 2 (60 ms of room),
// takes 2 from the idle row and returns, and its renewal clears its mark;
// b's probe then counts one mark and leases 4000 a minute (15 ms) with 2
// of the burst (30 ms), and c's none, at the configured 10 ms and 40 ms.
// Each instance's refill is ended once it has returned, so no refill of
// one holds the row while the next probes.
func TestThreePostgresInstancesAllAloneAtABurstOf4ReturnOneByOneBesideTheOthersMarks(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 4)}
	proxy, via := newCutProxy(t, db.runtime)
	clock := &fakeLimitClock{}
	var ls [3]*requestLimiter
	var leases [3]*pgStartLease
	var rates [3]*leaseRecording
	for i := range 3 {
		kind, lease := severalKind(t, db, testSeed, pgStartLeasePeriod)
		if err := kind.recordScopes([]string{"scope-a"}); err != nil {
			t.Fatal(err)
		}
		pg := newPgSharedRates(kind)
		pg.dsn = via
		ls[i] = sharedLimiter(t, clock.clock(), entries)
		ls[i].shared.probeEvery = time.Hour
		lease.markBy(ls[i].shared)
		leases[i], rates[i] = lease, &leaseRecording{sharedRates: pg}
	}
	row := pgRowScope("scope-a")
	if err := rates[0].makeRow(row); err != nil {
		t.Fatal(err)
	}
	proxy.setCut(true)
	for i := range 3 {
		ls[i].shareOn(rates[i], 3)
		if err := leases[i].renew(); err != nil {
			t.Fatal(err)
		}
		if got := pgAloneMarks(t, db)[leases[i].holder]; ls[i].shared.available.Load() || got != "3 live" {
			t.Fatalf("instance %d through the outage: available %v, its row %s", i, ls[i].shared.available.Load(), got)
		}
		if got := chargeMany(ls[i], "scope-a", 3); got != 2 {
			t.Fatalf("instance %d alone admitted %d at once, want ceil(4/3) = 2", i, got)
		}
	}
	proxy.setCut(false)
	shift := rateShifter(t, db, row)
	want := [3][2]int64{{30000, 60000}, {15000, 30000}, {10000, 40000}}
	for i := range 3 {
		shift(time.Second)
		ls[i].shared.probe()
		if err := leases[i].renew(); err != nil {
			t.Fatal(err)
		}
		got, mark := rates[i].leases(), pgAloneMarks(t, db)[leases[i].holder]
		if !ls[i].shared.available.Load() || mark != "NULL live" || len(got) == 0 || [2]int64{got[0][0], got[0][1]} != want[i] {
			t.Fatalf("instance %d's probe beside %d marks: available %v, its row %s, leases %v; want the terms %v",
				i, 2-i, ls[i].shared.available.Load(), mark, got, want[i])
		}
		if i == 0 && got[0][2] != 2 {
			t.Fatalf("the first probe took %d of the idle row, want one share, 2", got[0][2])
		}
		ls[i].stopShared()
		for j := i + 1; j < 3; j++ {
			if got := pgAloneMarks(t, db)[leases[j].holder]; ls[j].shared.available.Load() || got != "3 live" {
				t.Fatalf("instance %d moved before its probe: available %v, its row %s", j, ls[j].shared.available.Load(), got)
			}
		}
	}
}

// A floor case of the bound, measured on the database: 6000 requests a
// minute (T = 10 ms) with a burst of 4 on three live instances, two of
// which count alone at ceil(limit/3), 2000 a minute (T_3 = 30 ms) with a
// burst of 2, and have marked their rows. Their shares take the whole
// burst and two thirds of the rate, so the sharing instance leases one
// share, the floor: 2000 a minute (30 ms) with a burst of 2 (60 ms of
// room). The three admit at once 3 times ceil(4/3) = 6, two above the
// burst, as three instances alone would; over a window W, driven as in the
// test of one alone above but in steps of T_3, at most N times ceil(B/N)
// plus the row's ceil((W + the real time)/T_3) plus each alone instance's
// ceil(W/T_3): the ceiling ADR-0100 §9 derives, N times ceil(L/N) of the
// burst and of the rate, logged beside the shared bound plus k, B +
// ceil(W/T) + 2. The sharing instance leases its share of the rate, at
// least floor(W/T_3).
func TestThreePostgresInstancesWithTwoMarkedAloneAtABurstOf4AdmitNTimesOneShare(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kindA, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	_, leaseB := severalKind(t, db, testSeed, pgStartLeasePeriod)
	_, leaseC := severalKind(t, db, testSeed, pgStartLeasePeriod)
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 4)}
	if err := kindA.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatal(err)
	}
	a := sharedLimiter(t, monotonicLimitClock(), entries)
	rates := newPgSharedRates(kindA)
	t.Cleanup(rates.close)
	a.shared.rates = rates
	sh := a.shared.scopes[0]
	if err := rates.makeRow(sh.row); err != nil {
		t.Fatal(err)
	}

	// b and c alone, their refills refused and their clock driven, their
	// marks written by their renewals
	clock := &fakeLimitClock{}
	refused := errors.New("the refill's connection was refused")
	var alone []*requestLimiter
	for _, lease := range []*pgStartLease{leaseB, leaseC} {
		l := sharedLimiter(t, clock.clock(), entries)
		lease.markBy(l.shared)
		l.shareOn(&fakeSharedRates{live: 3, liveErr: refused, leaseErr: refused}, 3)
		if err := lease.renew(); err != nil {
			t.Fatal(err)
		}
		if got := pgAloneMarks(t, db)[lease.holder]; l.shared.available.Load() || got != "3 live" {
			t.Fatalf("an instance alone: available %v, its row %s", l.shared.available.Load(), got)
		}
		alone = append(alone, l)
	}
	live, marks, err := kindA.sharedLiveAtStart()
	if err != nil || live != 3 || !slices.Equal(marksN(marks), []int64{3, 3}) {
		t.Fatalf("a's count: %d %v %v", live, marks, err)
	}
	a.shared.setLive(live)
	a.shared.markedAlone(marks)
	if interval, room := sh.terms(marks, 3); interval != 30000 || room != 60000 {
		t.Fatalf("a's terms beside two marks: %d %d, want one share, 30000 and 60000", interval, room)
	}

	leaseA := func() (n int) {
		t.Helper()
		for {
			sh.tokens.Store(0)
			sh.pending.Store(true)
			if got := a.shared.lease(sh); got != leaseTaken {
				t.Fatalf("a's lease: %v", got)
			}
			n += int(sh.tokens.Load())
			if sh.tokens.Load() < sh.batch {
				return n
			}
		}
	}
	chargeAlone := func() (n int) {
		for _, l := range alone {
			for chargeOnce(l, "scope-a") == nil {
				n++
			}
		}
		return n
	}
	// the real time is read from before the first lease, so the row's
	// refill between the leases at once and the first step is counted
	shift := rateShifter(t, db, sh.row)
	began := pgClockMicros(t, db)
	if atOnce := leaseA() + chargeAlone(); atOnce != 6 {
		t.Fatalf("at once the three admitted %d, want 3 times ceil(4/3) = 6", atOnce)
	}
	const step, steps = 30 * time.Millisecond, 200
	leased, admitted := 0, 0
	for range steps {
		shift(step)
		clock.advance(step)
		leased += leaseA()
		admitted += chargeAlone()
	}
	took := time.Duration(pgClockMicros(t, db)-began) * time.Microsecond
	window := steps * step
	ceilOf := func(d, by time.Duration) int { return int((d + by - 1) / by) }
	ceiling := 3*2 + ceilOf(window+took, step) + 2*ceilOf(window, step)
	sharedPlusK := 4 + ceilOf(window+took, 10*time.Millisecond) + 2
	total := 6 + leased + admitted
	t.Logf("a floor case: %d leased by the sharing side and %d alone over %s (%s of it real), %d in all with the 6 at once; the derived ceiling is %d, the shared bound plus k %d",
		leased, admitted, window, took.Round(time.Millisecond), total, ceiling, sharedPlusK)
	if total > ceiling || leased < int(window/step) {
		t.Fatalf("a floor case admitted %d, the sharing side leasing %d: want at most %d, and the sharing side at least %d", total, leased, ceiling, int(window/step))
	}
}
