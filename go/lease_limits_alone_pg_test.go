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
// has run out writes it NULL. The lease's renewal interval is an hour here,
// so no write is a tick's.
func TestAPostgresInstanceCountingAloneMarksItsRowAtEachMoveAndEachRenewal(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	_, lease := severalKind(t, db, testSeed, pgStartLeasePeriod)
	severalKind(t, db, testSeed, pgStartLeasePeriod)
	if got := pgAloneMarks(t, db)[lease.holder]; got != "NULL live" {
		t.Fatalf("a new row's take: %s", got)
	}
	entries := map[string]limitEntry{"scope-a": rateOf(6000, 40)}
	l := sharedLimiter(t, (&fakeLimitClock{}).clock(), entries)
	l.shared.probeEvery = 20 * time.Millisecond
	lease.every = time.Hour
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
	interval, room, none := shB.terms(l.shared.aloneNow())
	if interval != 15000 || room != 495000 || none {
		t.Fatalf("scope-b's terms: %d %d %v", interval, room, none)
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
	if !strings.Contains(line, "counted together by the 3 live instances") || strings.Contains(line, "lease none") {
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
		interval, room, none := sh.terms(marks)
		if interval != tc.interval || room != tc.room || none {
			t.Fatalf("%s's terms beside c's mark: %d %d %v", tc.scope, interval, room, none)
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
	posture := sharedPosture(l, entries)
	if strings.Contains(posture, "lease none") || !strings.Contains(posture, "N=3 live instances") {
		t.Fatalf("posture: %s", posture)
	}
}

// The reproduction of a start that leases nothing: one scope at 6000 a
// minute with a burst of 1, beside one other live row marked alone of three.
// The start asks no lease, and stays counting alone, marked on its row with
// its N, and its start line and /posture say each limited scope leases none
// beside the marks, naming none. Its probes still count the instances on
// the refill's connection: with that connection cut, the count fails and
// /posture reports it; once it answers and the mark is gone, a probe leases
// and returns the instance, and the mark is cleared.
func TestAPostgresStartLeasingNothingBesideTheMarksCountsAloneAndKeepsCounting(t *testing.T) {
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
	rates := &leaseCounting{sharedRates: pg}
	live, marks, err := kindA.sharedLiveAtStart()
	if err != nil || live != 3 || !slices.Equal(marksN(marks), []int64{3}) {
		t.Fatalf("the start's count: %d %+v %v", live, marks, err)
	}
	l.shared.markedAlone(marks)
	leaseA.markBy(l.shared)
	line := l.shareOn(rates, live)
	allNone := "each of the 1 limited scopes leases none of its rate beside the marks of the instances counting alone, and no lease was asked"
	if !strings.Contains(line, "the shared count is unavailable ("+allNone+")") || strings.Contains(line, "counted together by the 3") {
		t.Fatalf("start line: %s", line)
	}
	if err := leaseA.renew(); err != nil {
		t.Fatal(err)
	}
	if got := pgAloneMarks(t, db)[leaseA.holder]; l.shared.available.Load() || got != "3 live" || rates.leases.Load() != 0 {
		t.Fatalf("a start leasing nothing: available %v, its row %s, %d leases asked", l.shared.available.Load(), got, rates.leases.Load())
	}
	if got := sharedPosture(l, entries); !strings.Contains(got, "the shared count is unavailable: "+allNone+", so this instance counts alone at ceil(limit/N) of N=3,") {
		t.Fatalf("posture: %s", got)
	}
	// the count still runs, and its failure on a cut connection is reported
	failed := "the last count of the instances failed, so the last N and the last marks of the instances counting alone are kept"
	proxy.setCut(true)
	l.shared.probe()
	if got := sharedPosture(l, entries); !strings.Contains(got, failed) || l.shared.available.Load() || rates.leases.Load() != 0 {
		t.Fatalf("posture with the count's connection cut: %s", got)
	}
	proxy.setCut(false)
	markAsOwner(t, db, leaseB.holder, 0)
	l.shared.probe()
	if !l.shared.available.Load() || rates.leases.Load() == 0 || strings.Contains(sharedPosture(l, entries), failed) {
		t.Fatalf("a probe of no mark: available %v, %d leases; %s", l.shared.available.Load(), rates.leases.Load(), sharedPosture(l, entries))
	}
	if err := leaseA.renew(); err != nil {
		t.Fatal(err)
	}
	if got := pgAloneMarks(t, db)[leaseA.holder]; got != "NULL live" {
		t.Fatalf("back together, its row: %s", got)
	}
}
