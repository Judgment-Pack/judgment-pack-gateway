package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Rows of gateway.series_holders the gateway did not write (#761). The
// run-time login may insert into the table, so a turn may name an instance
// that never claimed the series, or one that holds no row of the start
// lease. Such a row may make the gateway refuse; it never makes an instance
// take up, hold or seal a series that another instance named at a turn of
// it still holds with a live row, and never lets a take-up pass over the
// wait for any instance named at a turn of it (ADR-0084, decision 8).

// pgNoLeaseInstance is an instance's name that no row of the start lease
// holds.
const pgNoLeaseInstance = "instance-00000000000000000000000000000000"

// pgInsertTurn inserts, as the run-time login, a row of the series' holders
// naming holder at turn, in a transaction of the scope's row, and commits it.
func pgInsertTurn(t *testing.T, db *pgTestDB, row, series string, turn int64, holder string) {
	t.Helper()
	c := db.runtimeConn(t)
	if err := c.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`INSERT INTO gateway.series_holders (scope, series, turn, holder) VALUES ($1, $2, $3, $4)`,
		row, series, turn, holder); err != nil {
		t.Fatalf("the run-time login's insert of a turn: %v", err)
	}
	if err := c.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
}

// pgTurnsOf is the series' turns after 0, as "turn:holder", in turn order.
func pgTurnsOf(t *testing.T, db *pgTestDB, row, series string) string {
	t.Helper()
	rows := asOwnerIn(t, db, row, `SELECT turn::text || ':' || holder FROM gateway.series_holders WHERE scope = $1 AND series = $2 ORDER BY turn`, row, series)
	return strings.Join(pgNames(rows), " ")
}

// pgEndRow ends the instance's row of the start lease by the database's
// clock, as its period running out would.
func pgEndRow(t *testing.T, db *pgTestDB, holder string) {
	t.Helper()
	if rows := asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET expires = pg_catalog.clock_timestamp() WHERE holder = $1 RETURNING holder`, holder); len(rows.rows) != 1 {
		t.Fatalf("the row of %s was not ended: %v", holder, rows.rows)
	}
}

// An action is sent at the instance that holds its session, an empty
// series; before its receipt is written, the run-time login inserts the
// series' next turn naming an instance that holds no row of the start
// lease. Another instance, sent a write into the session, is answered 409
// session_held_elsewhere naming the holder, sends nothing and takes no turn;
// the holder's receipt is written, and its write answered.
func TestAPostgresEmptySeriesIsNotTakenUpFromItsLiveHolderPastATurnTheGatewayDidNotWrite(t *testing.T) {
	bed := newPgActBed(t, nil)
	a, b := bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	keyA, keyB := strings.Repeat("b", 64), strings.Repeat("c", 64)
	var other error
	fired := false
	a.g.beforeActStamp = func() {
		if fired {
			return
		}
		fired = true
		pgInsertTurn(t, bed.db, pgNoScope, "turned", 1, pgNoLeaseInstance)
		_, other = actionKeysAct(b.g, c, "turned", keyB)
	}
	if _, err := actionKeysAct(a.g, c, "turned", keyA); err != nil {
		t.Fatalf("the holder's write, sent, was not answered with its receipt: %v", err)
	}
	if !fired {
		t.Fatal("the holder's write never reached its receipt")
	}
	if !pgActSessionHeld(other, "turned", a.kind.fence) {
		t.Fatalf("the other instance's write into the session: %v", other)
	}
	wantSent(t, bed.root, keyA, 1)
	wantSent(t, bed.root, keyB, 0)
	if holder, turns, receipts := pgActSeries(t, bed, "turned"); holder != pgNoLeaseInstance || turns != 1 || receipts != 1 {
		t.Fatalf("the series: holder %s, %d turns, %d receipts", holder, turns, receipts)
	}
}

// Turns the gateway did not write, in series that hold no receipt and whose
// holder a is live: one naming an instance with no row of the start lease,
// one two turns ahead past a gap, and one naming a live instance c that
// never claimed the series. While a is live, no other instance claims,
// takes up, holds, or takes a sealer's turn of any of them, nor does c hold
// the one that names it, and a seal-open reading refuses them; nothing is
// written. Once a's row has ended -- and been taken over by a new instance,
// so its name holds no row, as a restart leaves it -- each is taken up as
// it would be without the rows: at the next turn, or by c at its own.
func TestAPostgresTurnsTheGatewayDidNotWriteOnlyRefuseAClaim(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, _ := severalKind(t, db, testSeed, 5*time.Minute)
	b, _ := severalKind(t, db, testSeed, 5*time.Minute)
	c, _ := severalKind(t, db, testSeed, 5*time.Minute)
	want := func(k *pgKind, name string, claim seriesClaim, holder string) {
		t.Helper()
		got, by, err := k.claimSeries(name, "")
		if err != nil || got != claim || by != holder {
			t.Fatalf("the claim of %s: %v %q %v, want %v %q", name, got, by, err, claim, holder)
		}
	}
	for _, name := range []string{"t-none", "t-ahead", "t-live"} {
		want(a, name, seriesHeldHere, "")
	}
	pgInsertTurn(t, db, pgNoScope, "t-none", 1, pgNoLeaseInstance)
	pgInsertTurn(t, db, pgNoScope, "t-ahead", 2, pgNoLeaseInstance)
	pgInsertTurn(t, db, pgNoScope, "t-live", 1, c.fence)

	want(b, "t-none", seriesHeldElsewhere, a.fence)
	want(b, "t-ahead", seriesHeldElsewhere, a.fence)
	want(c, "t-live", seriesHeldElsewhere, a.fence)
	want(b, "t-live", seriesHeldElsewhere, c.fence)
	if got, by, err := b.seriesHolding("t-none"); err != nil || got != seriesHeldElsewhere || by != a.fence {
		t.Fatalf("the holding of t-none: %v %q %v", got, by, err)
	}
	for _, k := range []*pgKind{b, c} {
		// the look before an action's admission, and the admission
		for _, making := range []bool{false, true} {
			if found, claim, by, err := k.actionSeries("t-live", "", false, making); err != nil || found != actionSeriesHeld || claim != seriesHeldElsewhere || by == "" || by == k.fence {
				t.Fatalf("an action's series t-live, making %v: %v %v %q %v", making, found, claim, by, err)
			}
		}
	}
	if held, err := b.sealerTurn(pgNoScope, "t-none", true); err != nil || held {
		t.Fatalf("the sealer's turn of t-none: %v %v", held, err)
	}
	st, err := readPgSealOpenStore(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, refusal, err := st.reading("t-none"); err != nil || refusal != fmt.Sprintf(refusalSealHeldElsewhere, "t-none") {
		t.Fatalf("seal-open's reading of t-none: %q %v", refusal, err)
	}
	turns := map[string]string{"t-none": "1:" + pgNoLeaseInstance, "t-ahead": "2:" + pgNoLeaseInstance, "t-live": "1:" + c.fence}
	for name, was := range turns {
		if got := pgTurnsOf(t, db, pgNoScope, name); got != was {
			t.Fatalf("the turns of %s: %q", name, got)
		}
	}

	pgEndRow(t, db, a.fence)
	severalKind(t, db, testSeed, 5*time.Minute)
	if rows := asOwnerIn(t, db, pgNoScope, `SELECT holder FROM gateway.start_lease WHERE holder = $1`, a.fence); len(rows.rows) != 0 {
		t.Fatal("a's ended row was not taken over")
	}
	want(b, "t-none", seriesHeldHere, "")
	want(b, "t-ahead", seriesHeldHere, "")
	want(c, "t-live", seriesHeldHere, "")
	want(b, "t-live", seriesHeldElsewhere, c.fence)
	turns = map[string]string{"t-none": "1:" + pgNoLeaseInstance + " 2:" + b.fence, "t-ahead": "2:" + pgNoLeaseInstance + " 3:" + b.fence, "t-live": "1:" + c.fence}
	for name, was := range turns {
		if got := pgTurnsOf(t, db, pgNoScope, name); got != was {
			t.Fatalf("the turns of %s once a ended: %q", name, got)
		}
	}
}

// pgHeldEntry is a write of k begun by hand as transactOn begins one, an
// entry of data inserted at index of series and its fence held -- with
// turn, the series' latest turn read first, as a chained write reads it
// from engine version 69 (pgSeriesTurnHeld) -- : a receipt's write about
// to send its commit. The test sends the commit.
func pgHeldEntry(t *testing.T, k *pgKind, series, index, data string, turn bool) *pgConn {
	t.Helper()
	c, err := k.pool.acquire(time.Now().Add(5 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.broken = true; k.pool.release(c) })
	c.conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.exec(pgWriteCommitted.begin()); err != nil {
		t.Fatal(err)
	}
	if err := k.settings(c); err != nil {
		t.Fatal(err)
	}
	if turn {
		if err := k.pgSeriesTurnHeld(pgTx{c}, series); err != nil {
			t.Fatalf("the turn of a write of the series' holder: %v", err)
		}
	}
	if _, err := c.exec(`INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, $2, $3, pg_catalog.convert_to($4, 'UTF8'))`,
		k.row, series, index, data); err != nil {
		t.Fatal(err)
	}
	if err := k.holdFence(pgTx{c}); err != nil {
		t.Fatalf("the fence of a write under a live lease: %v", err)
	}
	return c
}

// A write of a, the holder at turn 0, is about to commit a receipt when its
// row ends; a later turn names an instance with no row of the start lease
// (w-none), or a live instance c that never claimed the series (w-own).
// The take-up of w-none by b, and c's claim of w-own as its own, each wait
// for a's write to end, then find its receipt: the series is left open,
// and no turn is taken.
func TestAPostgresTakeUpWaitsForEveryInstanceNamedAtATurnOfTheSeries(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, _ := severalKind(t, db, testSeed, 5*time.Minute)
	b, _ := severalKind(t, db, testSeed, 5*time.Minute)
	c, _ := severalKind(t, db, testSeed, 5*time.Minute)
	for _, name := range []string{"w-none", "w-own"} {
		if got, _, err := a.claimSeries(name, ""); err != nil || got != seriesHeldHere {
			t.Fatalf("a's claim of %s: %v %v", name, got, err)
		}
	}
	pgInsertTurn(t, db, pgNoScope, "w-none", 1, pgNoLeaseInstance)
	pgInsertTurn(t, db, pgNoScope, "w-own", 1, c.fence)
	for _, tc := range []struct {
		name string
		k    *pgKind
	}{{"w-none", b}, {"w-own", c}} {
		asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET renewed = pg_catalog.clock_timestamp(),
			expires = pg_catalog.clock_timestamp() + interval '5 minutes' WHERE holder = $1`, a.fence)
		write := pgHeldEntry(t, a, tc.name, "0", "{}", false)
		pgEndRow(t, db, a.fence)
		type answer struct {
			claim  seriesClaim
			holder string
			err    error
		}
		done := make(chan answer, 1)
		go func() {
			claim, holder, err := tc.k.claimSeries(tc.name, "")
			done <- answer{claim, holder, err}
		}()
		pgAwaitWaitOr(t, db, func() bool {
			select {
			case got := <-done:
				t.Errorf("%s was answered while a's write was in flight: %v %q %v", tc.name, got.claim, got.holder, got.err)
				return true
			default:
				return false
			}
		})
		if t.Failed() {
			t.FailNow()
		}
		if _, err := write.exec("COMMIT"); err != nil {
			t.Fatal(err)
		}
		got := <-done
		if got.err != nil || got.claim != seriesLeftOpen || got.holder != "" {
			t.Fatalf("%s once a's write committed: %v %q %v", tc.name, got.claim, got.holder, got.err)
		}
	}
	if got := pgTurnsOf(t, db, pgNoScope, "w-none"); got != "1:"+pgNoLeaseInstance {
		t.Fatalf("the turns of w-none: %q", got)
	}
	if got := pgTurnsOf(t, db, pgNoScope, "w-own"); got != "1:"+c.fence {
		t.Fatalf("the turns of w-own: %q", got)
	}
}

// pgAwaitWaitOr waits until a connection to the test's database waits for a
// lock, or answered says the waiting call has been answered instead, for
// 30 seconds at most.
func pgAwaitWaitOr(t *testing.T, db *pgTestDB, answered func() bool) {
	t.Helper()
	waiting := `SELECT count(*)::int8 FROM pg_catalog.pg_locks l WHERE NOT l.granted
		AND l.pid IN (SELECT s.pid FROM pg_catalog.pg_stat_activity s WHERE s.datname = $1)`
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if answered() {
			return
		}
		if n, ok := pgInt8(db.adminQuery(t, waiting, db.database).rows[0][0]); ok && n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the call neither waited for a lock nor was answered")
		}
	}
}

// At engine version 69 (ADR-0088), a chained write of a, the holder at
// turn 0 of a session holding a receipt, has read its turn and is about to
// commit when a's row ends, and a later turn the gateway did not write
// names an instance with no row of the start lease. b's turn after its
// take-up line (step 8, claimTakeUp) waits for a's write, then finds the
// count changed: the session is left open, and no turn is taken.
func TestAPostgresTakeUpsTurnWaitsForAWriteOfAnEarlierTurnsInstance(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, _ := severalKind(t, db, testSeed, 5*time.Minute)
	b, _ := severalKind(t, db, testSeed, 5*time.Minute)
	a.takeUpLeftOpen, b.takeUpLeftOpen = true, true
	if got, _, err := a.claimSeries("o-1", ""); err != nil || got != seriesHeldHere {
		t.Fatalf("a's claim: %v %v", got, err)
	}
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.entries (scope, series, name, data)
		VALUES ($1, 'o-1', '0', pg_catalog.convert_to('{"signature":"s-0"}', 'UTF8'))`, pgNoScope)
	write := pgHeldEntry(t, a, "o-1", "1", `{"signature":"s-1"}`, true)
	pgInsertTurn(t, db, pgNoScope, "o-1", 1, pgNoLeaseInstance)
	pgEndRow(t, db, a.fence)
	type answer struct {
		claim  seriesClaim
		holder string
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		claim, holder, err := b.claimTakeUp("o-1", "", &takeUpHolding{holder: pgNoLeaseInstance, turn: 1}, 1, "s-0")
		done <- answer{claim, holder, err}
	}()
	pgAwaitWaitOr(t, db, func() bool {
		select {
		case got := <-done:
			t.Errorf("b's turn was answered while a's write was in flight: %v %q %v", got.claim, got.holder, got.err)
			return true
		default:
			return false
		}
	})
	if t.Failed() {
		t.FailNow()
	}
	if _, err := write.exec("COMMIT"); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got.err != nil || got.claim != seriesLeftOpen || got.holder != "" {
		t.Fatalf("b's turn once a's write committed: %v %q %v", got.claim, got.holder, got.err)
	}
	if got := pgTurnsOf(t, db, pgNoScope, "o-1"); got != "1:"+pgNoLeaseInstance {
		t.Fatalf("the turns of o-1: %q", got)
	}
}

// At engine version 69, a session of a holding receipts, a live: the
// run-time login inserts its next turn naming an instance with no row of
// the start lease (g-1), or the live instance c (g-2). No other instance
// takes either up, c among them, nor does seal-open seal g-1: each is
// answered 409, nothing runs and nothing is appended. a's next write into
// g-1 is refused by the turn fence and the session stops there: an
// availability loss, and its receipts one chain. Once a's row ended, b takes
// g-1 up at the next turn, from the chain, and goes on in it.
func TestAPostgresTurnTheGatewayDidNotWriteInASessionHoldingReceiptsStopsItAtItsHolder(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := leftOpenPgConfig(t, db, dir, "engine.json", "69")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverA.Close(); a.lease.closeOwn(); a.kind.close() })
	b, serverB := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	c, serverC := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverC.Close(); c.stop(&bytes.Buffer{}) })
	g1 := takeupPgAcquire(t, serverA, leftOpenScoped("g-1", "x"))
	takeupPgAcquire(t, serverA, leftOpenScoped("g-1", "y"))
	g2 := takeupPgAcquire(t, serverA, leftOpenScoped("g-2", "x"))
	heads := sealOpenPgHeads(t, db, map[string]string{g1: "scope-a"})
	row := pgRowScope("scope-a")
	pgInsertTurn(t, db, row, g1, 1, pgNoLeaseInstance)
	pgInsertTurn(t, db, row, g2, 1, c.kind.fence)

	before := pgRegistryText(t, db)
	startedB, startedC := b.service.started.Load(), c.service.started.Load()
	for _, call := range []struct {
		at     string
		server *httptest.Server
		label  string
	}{{"b", serverB, "g-1"}, {"b", serverB, "g-2"}, {"c", serverC, "g-1"}, {"c", serverC, "g-2"}} {
		if code, got := post(t, call.server, "/acquire", leftOpenScoped(call.label, "z")); code != http.StatusConflict || got["code"] != "session_held_elsewhere" {
			t.Fatalf("%s at %s while a is live: %d %v\n%s", call.label, call.at, code, got, said.String())
		}
	}
	var stdout, stderr bytes.Buffer
	if code := cmdSealOpenAt([]string{"--config", config, "--session", g1}, &stdout, &stderr, nowStamp); code == 0 ||
		!strings.Contains(stderr.String(), fmt.Sprintf(refusalSealHeldElsewhere, g1)) {
		t.Fatalf("seal-open of g-1 while a is live: %d %q %q", code, stdout.String(), stderr.String())
	}
	if pgRegistryText(t, db) != before || b.service.started.Load() != startedB || c.service.started.Load() != startedC {
		t.Fatal("a refusal appended to the registry, or ran a source")
	}
	if got := pgTurnsOf(t, db, row, g1); got != "1:"+pgNoLeaseInstance {
		t.Fatalf("the turns of g-1: %q", got)
	}

	code, got := post(t, serverA, "/acquire", leftOpenScoped("g-1", "late"))
	if code != http.StatusBadRequest || got["code"] != codeRequestRefused || !strings.Contains(fmt.Sprint(got["error"]), "another instance took the series up") {
		t.Fatalf("a's write into g-1 past the turn: %d %v", code, got)
	}
	if code, got := post(t, serverA, "/acquire", leftOpenScoped("g-1", "later")); code != http.StatusBadRequest || got["error"] != fmt.Sprintf(refusalWentBack, g1) {
		t.Fatalf("a's next call into g-1: %d %v", code, got)
	}
	if entries := leftOpenEntries(t, db, g1); len(entries) != 2 {
		t.Fatalf("g-1 holds %d receipts", len(entries))
	}

	a.endRenewal()
	<-a.renewed
	leftOpenExpire(t, db, a.kind.fence)
	if code, got := post(t, serverB, "/acquire", leftOpenScoped("g-1", "z")); code != http.StatusOK {
		t.Fatalf("g-1 at b once a ended: %d %v\n%s", code, got, said.String())
	}
	entries := leftOpenEntries(t, db, g1)
	if len(entries) != 3 || !bytes.Contains(entries["2"], []byte(`"prevSignature":"`+heads[g1].head+`"`)) {
		t.Fatalf("g-1 holds %d receipts: %s", len(entries), entries["2"])
	}
	if got := pgTurnsOf(t, db, row, g1); got != "1:"+pgNoLeaseInstance+" 2:"+b.kind.fence {
		t.Fatalf("the turns of g-1 once taken up: %q", got)
	}
	if lines := leftOpenLines(t, db); len(lines) != 1 {
		t.Fatalf("%d take-up lines", len(lines))
	}
}

// pgSealSeriesInFlight makes the series name of a with one receipt
// committed, inserts its turn 1 naming an instance with no row of the start
// lease, and begins a's write of a second receipt, which passes its fence
// while a's row is live; the test sends its commit.
func pgSealSeriesInFlight(t *testing.T, db *pgTestDB, a *pgKind, name string) *pgConn {
	t.Helper()
	if got, _, err := a.claimSeries(name, ""); err != nil || got != seriesHeldHere {
		t.Fatalf("a's claim of %s: %v %v", name, got, err)
	}
	if _, err := pgHeldEntry(t, a, name, "0", "{}", false).exec("COMMIT"); err != nil {
		t.Fatal(err)
	}
	pgInsertTurn(t, db, pgNoScope, name, 1, pgNoLeaseInstance)
	return pgHeldEntry(t, a, name, "1", "{}", false)
}

// pgSealReadsWhole reads the series name by seal-open, of an instance with
// storage.handOver off, and wants both of its receipts.
func pgSealReadsWhole(t *testing.T, k *pgKind, name string) {
	t.Helper()
	st, err := readPgSealOpenStore(k)
	if err != nil {
		t.Fatal(err)
	}
	reading, refusal, err := st.reading(name)
	if err != nil || refusal != "" || strings.Join(reading.names, " ") != "0.json 1.json" {
		t.Fatalf("seal-open's reading of %s: %v %q %v", name, reading.names, refusal, err)
	}
}

// pgWaitedFor runs call, wants it to wait for a lock while write is in
// flight, then commits write and answers what call answered.
func pgWaitedFor[T any](t *testing.T, db *pgTestDB, write *pgConn, what string, call func() T) T {
	t.Helper()
	done := make(chan T, 1)
	go func() { done <- call() }()
	pgAwaitWaitOr(t, db, func() bool {
		select {
		case got := <-done:
			t.Errorf("%s was answered while a's write was in flight: %+v", what, got)
			return true
		default:
			return false
		}
	})
	if t.Failed() {
		t.FailNow()
	}
	if _, err := write.exec("COMMIT"); err != nil {
		t.Fatal(err)
	}
	return <-done
}

// A write of a, the holder at turn 0 of a series that holds a receipt, is
// about to commit a second receipt when its row ends; turn 1 names an
// instance with no row of the start lease. Seal-open's listing waits for
// a's write before a session is read, and the reading holds both receipts;
// no turn is taken.
func TestAPostgresSealOpenListingWaitsForEveryInstanceNamedAtATurn(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, _ := severalKind(t, db, testSeed, 5*time.Minute)
	b, _ := severalKind(t, db, testSeed, 5*time.Minute)
	write := pgSealSeriesInFlight(t, db, a, "l-seal")
	pgEndRow(t, db, a.fence)
	got := pgWaitedFor(t, db, write, "seal-open's listing", func() error {
		_, err := readPgSealOpenStore(b)
		return err
	})
	if got != nil {
		t.Fatalf("seal-open's listing once a's write committed: %v", got)
	}
	pgSealReadsWhole(t, b, "l-seal")
	if turns := pgTurnsOf(t, db, pgNoScope, "l-seal"); turns != "1:"+pgNoLeaseInstance {
		t.Fatalf("the turns of l-seal: %q", turns)
	}
}

// As above, but a's row ends once seal-open's listing has read the series:
// the sealer's turn waits for a's write before it is recorded, and a write
// of a after it fails at its fence; the session's reading, after the turn,
// holds both receipts.
func TestAPostgresSealerTurnWaitsForEveryInstanceNamedAtATurn(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, _ := severalKind(t, db, testSeed, 5*time.Minute)
	b, _ := severalKind(t, db, testSeed, 5*time.Minute)
	write := pgSealSeriesInFlight(t, db, a, "t-seal")
	if _, err := readPgSealOpenStore(b); err != nil {
		t.Fatal(err)
	}
	pgEndRow(t, db, a.fence)
	type answer struct {
		held bool
		err  error
	}
	got := pgWaitedFor(t, db, write, "the sealer's turn", func() answer {
		held, err := b.sealerTurn(pgNoScope, "t-seal", true)
		return answer{held, err}
	})
	if got.err != nil || !got.held {
		t.Fatalf("the sealer's turn once a's write committed: %v %v", got.held, got.err)
	}
	if turns := pgTurnsOf(t, db, pgNoScope, "t-seal"); turns != "1:"+pgNoLeaseInstance+" 2:"+b.fence {
		t.Fatalf("the turns of t-seal: %q", turns)
	}
	c, err := a.pool.acquire(time.Now().Add(5 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { c.broken = true; a.pool.release(c) }()
	c.conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.exec(pgWriteCommitted.begin()); err != nil {
		t.Fatal(err)
	}
	if err := a.settings(c); err != nil {
		t.Fatal(err)
	}
	if err := a.holdFence(pgTx{c}); !errors.Is(err, errStartLeaseLost) {
		t.Fatalf("a's write after the sealer's turn: %v", err)
	}
	if _, err := c.exec("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	pgSealReadsWhole(t, b, "t-seal")
}
