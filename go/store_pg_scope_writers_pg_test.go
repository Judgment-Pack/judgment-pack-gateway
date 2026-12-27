package main

// The writers of a scope beside its removal, on the PostgreSQL kind
// (ADR-0095 §2, §5 and §6): a write a key to the scope's row refuses is
// faultScopeRemoved, by the key's name; a transaction of a scope whose
// advisory key is held exclusive is refused at once, faultScopeRemoving;
// and a scope found removed is served by the instance no more.
//
// The removal itself is built later (ADR-0095 §17, part 4). Here a scope's
// rows go as the owner deletes them (pgDropScope), and the advisory key is
// held by a connection of the test's own (pgHoldScopeKey).

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// pgDropScope deletes, as the owner, every row of scope in the tables of a
// scope, and then its row of gateway.scope_rows, leaving the identifier's
// record: what a removal leaves of the scope's rows, without its mark.
func pgDropScope(t *testing.T, db *pgTestDB, scope string) {
	t.Helper()
	row := pgRowScope(scope)
	for _, table := range []string{"entry_citations", "entries", "series_holders", "action_abandonments", "action_records", "action_key_index",
		"action_attempts", "action_entries", "capture_pins", "blobs", "session_labels", "series", "documents", "limit_rates"} {
		asOwnerIn(t, db, row, `DELETE FROM gateway.`+table+` WHERE scope = $1`, row)
	}
	asOwnerIn(t, db, pgNoScope, `DELETE FROM gateway.scope_rows WHERE "row" = $1`, row)
}

// pgHoldScopeKey holds scope's advisory key exclusive on a connection of
// the admin login, as gateway store remove-scope takes it (ADR-0095 §3,
// step 2), until the returned release, or the test's end.
func pgHoldScopeKey(t *testing.T, db *pgTestDB, scope string) (release func()) {
	t.Helper()
	c, err := pgConnect(db.inDB, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	row := pgRowScope(scope)
	if _, err := c.exec(`SELECT pg_catalog.pg_advisory_lock(($1)::int4, ($2)::int4)`, pgScopeKeyClass, pgScopeKey(row)); err != nil {
		c.close()
		t.Fatal(err)
	}
	done := false
	release = func() {
		if !done {
			done = true
			c.close()
		}
	}
	t.Cleanup(release)
	return release
}

// pgRowsIn is how many rows of table the owner reads in scope.
func pgRowsIn(t *testing.T, db *pgTestDB, table, scope string) int {
	t.Helper()
	row := pgRowScope(scope)
	rows := asOwnerIn(t, db, row, `SELECT pg_catalog.count(*) FROM gateway.`+table+` WHERE scope = $1`, row)
	n, _ := pgInt8(rows.rows[0][0])
	return int(n)
}

// pgWaitForLockWaiter waits until a backend of db waits on a lock of type
// kind ("advisory", "tuple", "transactionid", ...; "" for any), and fails
// the test after ten seconds.
func pgWaitForLockWaiter(t *testing.T, db *pgTestDB, kind string) {
	t.Helper()
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		// pg_locks shows every backend's locks to any login, where
		// pg_stat_activity shows another role's waits to a superuser or a
		// member of pg_monitor alone; its pid and database are shown to all
		rows := pgTestQuery(t, db.inDB, `SELECT pg_catalog.count(*) FROM pg_catalog.pg_locks l
			JOIN pg_catalog.pg_stat_activity a ON a.pid = l.pid
			WHERE NOT l.granted AND a.datname = pg_catalog.current_database() AND ($1 = '' OR l.locktype = $1)`, kind)
		if n, _ := pgInt8(rows.rows[0][0]); n > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no backend waits on a lock of type %q", kind)
}

// wantScopeRemoved fails the test unless err is faultScopeRemoved with its
// sentence alone: no SQLSTATE, no constraint, no identifier.
func wantScopeRemoved(t *testing.T, what string, err error) {
	t.Helper()
	if faultOf(err) != faultScopeRemoved || err.Error() != errScopeRemovedWhileRan.Error() {
		t.Fatalf("%s: %q %v, want %s with its sentence", what, faultOf(err), err, faultScopeRemoved)
	}
	if errors.As(err, new(*pgError)) {
		t.Fatalf("%s: the database's error is carried: %v", what, err)
	}
}

// wantScopeRemoving is wantScopeRemoved for faultScopeRemoving.
func wantScopeRemoving(t *testing.T, what string, err error) {
	t.Helper()
	if faultOf(err) != faultScopeRemoving || !strings.Contains(err.Error(), errScopeBeingRemoved.Error()) || strings.Contains(err.Error(), "scope-") {
		t.Fatalf("%s: %q %v, want %s with its sentence", what, faultOf(err), err, faultScopeRemoving)
	}
}

func pgWriteIn(view *pgKind, query string, args ...any) error {
	return view.transact(pgWriteCommitted, func(tx pgTx) error {
		_, err := tx.exec(query, args...)
		return err
	})
}

// A row of each keyed table, written by a view whose scope's row is gone,
// is refused faultScopeRemoved by the table's key, with nothing written; the
// view's pool takes the scope out of what it writes, so the next write is
// refused before it takes a connection, and a re-read's record does not put
// it back. A live scope's writes go on (ADR-0095 §2, §6; test 21).
func TestAPostgresWriteOfAScopeWhoseRowIsGoneIsRefusedByItsKey(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind := db.open(t, nil)
	live := pgRecordedView(t, kind, "scope-t")
	// a receipt of the live scope, which a citation of a removed scope is
	// made from
	for _, q := range []string{pgScopeRowWrites[0].insert, `INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, 'keyed-' || pg_catalog.md5($1), 'citing', '\x00')`} {
		if err := pgWriteIn(live, q, live.row); err != nil {
			t.Fatal(err)
		}
	}
	for i, w := range pgScopeRowWrites {
		t.Run(w.table, func(t *testing.T) {
			if w.table == "capture_pins" && !db.super {
				t.Skip(pgSkipNoSuperuser) // a pin of a scope whose row is gone has its blob only past the keys, written by a superuser alone
			}
			scope := fmt.Sprintf("scope-w%d", i)
			view := pgRecordedView(t, kind, scope)
			pgDropScope(t, db, scope)
			query, args := w.insert, []any{view.row}
			if w.table == "capture_pins" {
				// the pin's blob, there past the keys, so the pin's key to
				// its blob passes and its key to the scope's row is the one
				// checked
				pgWritePastTheKeys(t, db, pgScopeRowWrites[2].insert, view.row)
			}
			if w.table == "entry_citations" {
				query, args = `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 'keyed-' || pg_catalog.md5($2), 'citing', 'keyed-' || pg_catalog.md5($2))`, []any{view.row, live.row}
			}
			wantScopeRemoved(t, "a row of "+w.table, pgWriteIn(view, query, args...))
			if n := pgRowsIn(t, db, w.table, scope); n != 0 {
				t.Fatalf("a row of %s was written: %d", w.table, n)
			}
			if kind.pool.recorded.holds(view.row) || !kind.pool.recorded.wasRemoved(view.row) {
				t.Fatalf("%s: the scope is still recorded", w.table)
			}
		})
	}
	// the scope removed is written no more, with nothing sent: the pool's
	// connections closed, its write is still the removal's answer, where
	// any statement would fail as the transport's
	removed, err := kind.inScope("scope-w0")
	if err != nil {
		t.Fatal(err)
	}
	if err := kind.recordScopes([]string{"scope-w0"}); faultOf(err) != faultScopeRemoved {
		t.Fatalf("a record of the removed scope: %v", err)
	}
	if kind.pool.recorded.holds(removed.row) {
		t.Fatal("a record put the removed scope back")
	}
	if err := pgWriteIn(live, `INSERT INTO gateway.documents (scope, name, data, revision) VALUES ($1, 'after', '\x00', pg_catalog.repeat('3', 32))`, live.row); err != nil {
		t.Fatalf("the live scope's write: %v", err)
	}
	kind.close()
	wantScopeRemoved(t, "a write of the removed scope, the pool closed", pgWriteIn(removed, pgScopeRowWrites[4].insert, removed.row))
	if err := pgWriteIn(live, pgScopeRowWrites[4].insert, live.row); err == nil || faultOf(err) == faultScopeRemoved {
		t.Fatalf("the live scope's write, the pool closed: %v", err)
	}
}

// The writers the gateway runs, each on a scope whose row is gone: a new
// session, its name's probe, a payload, a capture's pin, a document's first
// revision, a label, a rate row and a key's entry are each answered
// faultScopeRemoved, with nothing written (ADR-0095 §2, test 2).
func TestAPostgresEveryWriterOfAScopeWhoseRowIsGoneAnswersTheRemoval(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind := db.open(t, nil)
	rates := newPgSharedRates(kind)
	t.Cleanup(func() {
		if rates.conn != nil {
			rates.conn.close()
		}
	})
	for i, w := range []struct {
		name, table string
		write       func(view *pgKind, scope string) error
	}{
		{"a new session", "series", func(v *pgKind, _ string) error { _, err := v.receipts().makeSeries("s-new"); return err }},
		{"a session's name probed", "series", func(_ *pgKind, scope string) error {
			_, _, _, err := kind.seriesHeld("s-probed", scope)
			return err
		}},
		{"a payload", "blobs", func(v *pgKind, _ string) error { _, err := v.artifacts().putBlob([]byte("payload")); return err }},
		{"a capture's pin", "capture_pins", func(v *pgKind, _ string) error { _, err := pgBlobs{v}.putPinned([]byte("capture")); return err }},
		{"a document's first revision", "documents", func(v *pgKind, _ string) error {
			_, err := v.documents().putDocument("written", []byte("{}"), noRevision)
			return err
		}},
		{"a label", "session_labels", func(_ *pgKind, scope string) error {
			_, err := pgLabels{kind}.recordLabel(scope, "label-1", fmt.Sprintf("%x", sha256.Sum256([]byte(scope)))[:32])
			return err
		}},
		{"a rate row", "limit_rates", func(v *pgKind, _ string) error { return rates.makeRow(v.row) }},
		{"a key's entry", "action_entries", func(_ *pgKind, scope string) error {
			j, err := pgActionSpace{k: kind}.journal(scope)
			if err != nil {
				return err
			}
			return j.(pgKeyJournal).insertEntry(strings.Repeat("4", 64), []byte("{}"), nil, nil)
		}},
	} {
		scope := fmt.Sprintf("scope-p%d", i)
		view := pgRecordedView(t, kind, scope)
		pgDropScope(t, db, scope)
		wantScopeRemoved(t, w.name, w.write(view, scope))
		if n := pgRowsIn(t, db, w.table, scope); n != 0 {
			t.Fatalf("%s: %d rows of %s written", w.name, n, w.table)
		}
		// and on a live scope the same writer writes
		other := fmt.Sprintf("scope-q%d", i)
		if err := w.write(pgRecordedView(t, kind, other), other); err != nil {
			t.Fatalf("%s, of a live scope: %v", w.name, err)
		}
	}
}

// A receipt or a turn refused by its key to its session (ADR-0095 §2): the
// removal where the scope's row is gone as well, read after the rollback in
// a transaction of no scope; today's answer where it is there, the scope
// still served (test 21). The owner holds the session's row as a removal's
// delete does, so the key's check waits on it.
func TestAPostgresAKeyToASessionIsTheRemovalOnlyWhereItsScopesRowIsGone(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind := db.open(t, nil)
	for _, tc := range []struct {
		name, scope string
		scopeGone   bool
		write       func(view *pgKind) error
	}{
		{"a receipt, the scope's row gone", "scope-receipt-gone", true, func(v *pgKind) error { return v.receipts().createIndexed("s-held", 0, []byte("{}"), heldNames{}) }},
		{"a receipt, the scope's row there", "scope-receipt-there", false, func(v *pgKind) error { return v.receipts().createIndexed("s-held", 0, []byte("{}"), heldNames{}) }},
		{"a turn, the scope's row gone", "scope-turn-gone", true, func(v *pgKind) error {
			return pgWriteIn(v, `INSERT INTO gateway.series_holders (scope, series, holder, turn) VALUES ($1, 's-held', 'instance-' || pg_catalog.repeat('d', 32), 1)`, v.row)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := pgRecordedView(t, kind, tc.scope)
			if _, err := view.receipts().makeSeries("s-held"); err != nil {
				t.Fatal(err)
			}
			row := view.row
			owner := pgOwnerHolding(t, db)
			if _, err := owner.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
				t.Fatal(err)
			}
			if _, err := owner.exec(`SELECT 1 FROM gateway.series WHERE scope = $1 FOR UPDATE`, row); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- tc.write(view) }()
			pgWaitForLockWaiter(t, db, "")
			if _, err := owner.exec(`DELETE FROM gateway.series WHERE scope = $1`, row); err != nil {
				t.Fatal(err)
			}
			if tc.scopeGone {
				if _, err := owner.exec(`SELECT pg_catalog.set_config('gateway.scope', 'none', true)`); err != nil {
					t.Fatal(err)
				}
				if _, err := owner.exec(`DELETE FROM gateway.scope_rows WHERE "row" = $1`, row); err != nil {
					t.Fatal(err)
				}
			}
			if err := owner.script("COMMIT"); err != nil {
				t.Fatal(err)
			}
			err := <-done
			if tc.scopeGone {
				wantScopeRemoved(t, tc.name, err)
				if kind.pool.recorded.holds(row) {
					t.Fatal("the scope is still recorded")
				}
				return
			}
			if faultOf(err) != faultAbsent {
				t.Fatalf("%s: %q %v, want today's %s", tc.name, faultOf(err), err, faultAbsent)
			}
			if !kind.pool.recorded.holds(row) || kind.pool.recorded.wasRemoved(row) {
				t.Fatal("a session's key refused a live scope's write, and the scope was dropped")
			}
		})
	}
}

// While another connection holds a scope's advisory key exclusive, as a
// removal does, every transaction of that scope's view is refused at once
// with faultScopeRemoving, nothing written and the scope still served once
// the key is let go; another scope's are served throughout. The keys of two
// scopes differ, and two scopes whose keys are one refuse each other's
// transactions for the hold's time alone (ADR-0095 §2; test 16).
func TestAPostgresAScopeWhoseKeyIsHeldIsRefusedAtOnce(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind := db.open(t, nil)
	s, other := pgRecordedView(t, kind, "scope-s"), pgRecordedView(t, kind, "scope-t")
	if pgScopeKey(s.row) == pgScopeKey(other.row) {
		t.Fatal("two scopes' keys are one")
	}
	release := pgHoldScopeKey(t, db, "scope-s")
	began := time.Now()
	_, err := s.documents().putDocument("held", []byte("{}"), noRevision)
	took := time.Since(began)
	wantScopeRemoving(t, "a write of the scope being removed", err)
	if took > time.Second {
		t.Fatalf("the refusal took %v: the try waited", took)
	}
	t.Logf("a write of a scope whose key is held is refused in %v", took)
	if _, _, err := s.documents().getDocument("held"); faultOf(err) != faultScopeRemoving {
		t.Fatalf("a read of the scope being removed: %v", err)
	}
	if n := pgRowsIn(t, db, "documents", "scope-s"); n != 0 {
		t.Fatalf("written: %d", n)
	}
	if !kind.pool.recorded.holds(s.row) || kind.pool.recorded.wasRemoved(s.row) {
		t.Fatal("a removal in progress dropped the scope")
	}
	if _, err := other.documents().putDocument("held", []byte("{}"), noRevision); err != nil {
		t.Fatalf("another scope's write: %v", err)
	}
	// the refused transactions gave their connections back: the pool's
	// every connection serves another scope
	for range 3 * pgDefaultConnections {
		if _, err := s.documents().putDocument("held", []byte("{}"), noRevision); faultOf(err) != faultScopeRemoving {
			t.Fatalf("a later write: %v", err)
		}
	}
	if _, _, err := other.documents().getDocument("held"); err != nil {
		t.Fatalf("another scope's read after the refusals: %v", err)
	}
	release()
	if _, err := s.documents().putDocument("held", []byte("{}"), noRevision); err != nil {
		t.Fatalf("the write once the key is let go: %v", err)
	}
	// two scopes of one key
	a, b := pgCollidingScopes(t)
	va, vb := pgRecordedView(t, kind, a), pgRecordedView(t, kind, b)
	release = pgHoldScopeKey(t, db, a)
	if _, err := vb.documents().putDocument("shared-key", []byte("{}"), noRevision); faultOf(err) != faultScopeRemoving {
		t.Fatalf("a scope sharing the held key: %v", err)
	}
	release()
	for _, v := range []*pgKind{va, vb} {
		if _, err := v.documents().putDocument("shared-key", []byte("{}"), noRevision); err != nil {
			t.Fatalf("a scope of the shared key once it is let go: %v", err)
		}
	}
}

// pgCollidingScopes is two scope identifiers whose advisory keys are one,
// found by trying names in order: about 2^16 of them, by the birthday bound.
func pgCollidingScopes(t *testing.T) (string, string) {
	t.Helper()
	seen := map[int64]string{}
	for i := range 1 << 22 {
		scope := fmt.Sprintf("scope-k%d", i)
		key := pgScopeKey(pgRowScope(scope))
		if first, there := seen[key]; there {
			return first, scope
		}
		seen[key] = scope
	}
	t.Fatal("no two scopes of one key")
	return "", ""
}

// While a removal waits for a scope's key, held shared by a transaction of
// the scope admitted before it, every later try of the key is refused: the
// database grants no shared request that conflicts with one waiting, so a
// removal is not held off by the writers that keep coming ("Not
// established", test 21).
func TestAPostgresATryOfAScopeWhoseRemovalWaitsIsRefused(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind := db.open(t, nil)
	s := pgRecordedView(t, kind, "scope-s")
	holding, let := make(chan struct{}), make(chan struct{})
	first := make(chan error, 1)
	go func() {
		first <- s.transact(pgRead, func(pgTx) error {
			close(holding)
			<-let
			return nil
		})
	}()
	<-holding
	c, err := pgConnect(db.inDB, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.close)
	removal := make(chan error, 1)
	go func() {
		_, err := c.exec(`SELECT pg_catalog.pg_advisory_lock(($1)::int4, ($2)::int4)`, pgScopeKeyClass, pgScopeKey(s.row))
		removal <- err
	}()
	pgWaitForLockWaiter(t, db, "advisory")
	_, err = s.documents().putDocument("later", []byte("{}"), noRevision)
	wantScopeRemoving(t, "a write while the removal waits for the key", err)
	close(let)
	if err := <-first; err != nil {
		t.Fatalf("the transaction admitted first: %v", err)
	}
	if err := <-removal; err != nil {
		t.Fatalf("the removal's key: %v", err)
	}
}

// A statement of the run-time login that skips the try -- one no view of the
// gateway sends -- is held by the scope's row: it waits on the row a removal
// holds, up to its lock bound, where the gateway's write of the scope is
// refused at once (ADR-0095 §2, "the key stays the authority").
func TestAPostgresAStatementThatSkipsTheTryWaitsOnTheScopesRow(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind := db.open(t, nil)
	s := pgRecordedView(t, kind, "scope-s")
	pgOwnerHolding(t, db,
		fmt.Sprintf(`SELECT pg_catalog.pg_advisory_xact_lock((%d)::int4, (%d)::int4)`, pgScopeKeyClass, pgScopeKey(s.row)),
		`SELECT 1 FROM gateway.scope_rows WHERE "row" = '`+s.row+`' FOR UPDATE`)
	err, took := pgRuntimeTry(t, db, s.row, "300", pgScopeRowWrites[4].insert, s.row)
	if pgCode(err) != pgLockNotAvailable || took < 250*time.Millisecond {
		t.Fatalf("a statement that skips the try: %v after %v, want 55P03 at its lock bound", err, took)
	}
	began := time.Now()
	_, err = s.documents().putDocument("tried", []byte("{}"), noRevision)
	wantScopeRemoving(t, "the gateway's write", err)
	if waited := time.Since(began); waited > time.Second {
		t.Fatalf("the gateway's write waited %v", waited)
	}
}

// The judged append reads each named session's row under its scope, after
// the log's lock (ADR-0095 §5): a session of a live scope appends; one whose
// row and scope's row are gone is refused faultScopeRemoved, and its scope
// dropped; one whose scope's key is held is refused faultScopeRemoving, the
// scope kept; a session of no scope is not read. Nothing refused is
// appended (test 3).
func TestAPostgresAJudgedLineHoldsItsSession(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind := db.open(t, nil)
	registry := kind.registry()
	if err := registry.createLog(); err != nil {
		t.Fatal(err)
	}
	judged := registry.(judgedAppendLog)
	line := func(n int) func(func(int64) ([]byte, error)) ([]byte, error) {
		return func(func(int64) ([]byte, error)) ([]byte, error) {
			return []byte(fmt.Sprintf("{\"line\":%d}\n", n)), nil
		}
	}
	length := func() int {
		data, err := registry.readLog(0)
		if err != nil {
			t.Fatal(err)
		}
		return len(data)
	}
	for _, scope := range []string{"scope-a", "scope-gone", "scope-held"} {
		if _, err := pgRecordedView(t, kind, scope).receipts().makeSeries("s-" + scope); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := judged.appendJudged([]judgedSession{{id: "s-scope-a", scope: "scope-a"}, {id: "s-plain"}}, line(1)); err != nil {
		t.Fatalf("a line of a live scope's session: %v", err)
	}
	at := length()
	pgDropScope(t, db, "scope-gone")
	_, err := judged.appendJudged([]judgedSession{{id: "s-scope-a", scope: "scope-a"}, {id: "s-scope-gone", scope: "scope-gone"}}, line(2))
	wantScopeRemoved(t, "a line naming a removed scope's session", err)
	if kind.pool.recorded.holds(pgRowScope("scope-gone")) {
		t.Fatal("the removed scope is still recorded")
	}
	release := pgHoldScopeKey(t, db, "scope-held")
	_, err = judged.appendJudged([]judgedSession{{id: "s-scope-held", scope: "scope-held"}}, line(3))
	wantScopeRemoving(t, "a line naming a session of a scope being removed", err)
	if !kind.pool.recorded.holds(pgRowScope("scope-held")) {
		t.Fatal("a removal in progress dropped the scope")
	}
	if length() != at {
		t.Fatal("a refused line was appended")
	}
	release()
	if _, err := judged.appendJudged([]judgedSession{{id: "s-scope-held", scope: "scope-held"}}, line(4)); err != nil {
		t.Fatalf("the line once the key is let go: %v", err)
	}
}

// The instance once a write finds its scope removed (ADR-0095 §6): the call
// that met the refusal is answered with the fault's sentence; it says so
// once on stderr; the scope's sessions are dropped; a later /acquire of the
// scope by a caller granted it is scope_revoked with the store's sentence,
// and a /seal of its session too; a caller of every source is answered as
// for a source never configured and a session not held; and the other
// scope is served throughout, by the same pool (test 1), a call and a seal
// of it while its key is held answered 503 with Retry-After.
func TestAPostgresAnInstanceServesAScopeFoundRemovedNoMore(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	t.Setenv(envSourceHelper, "1")
	helper := sourceSpec{argv: []string{os.Args[0]}, env: helperEnv}
	scoped := func(scope string) sourceSpec { s := helper; s.scope = scope; return s }
	_, started, server := scopedServiceStart(t, db, dir, map[string]sourceSpec{
		"screening-a": scoped("scope-a"), "screening-b": scoped("scope-b"),
	})
	g := started.service
	g.scopeAnswers = true
	var said syncBuffer
	g.reports = newDiagnosticStream(func() io.Writer { return &said })
	dropped := make(chan string, 1)
	g.afterStoreRemovedDropped = func(scope string) { dropped <- scope }
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	id.callers = callerScopes{entries: map[string]callerEntry{
		subjectA: {grants: map[string]bool{"scope-a": true}},
		subjectB: {grants: map[string]bool{"scope-b": true}},
	}}
	g.identity = &id
	tokenA := tokenFor(t, issuer, subjectA, []any{"scope-a"})
	tokenB := tokenFor(t, issuer, subjectB, []any{"scope-b"})
	for token, body := range map[string]string{tokenA: acquireBodyFor("s-a", "screening-a", "scope-a"), tokenB: acquireBodyFor("s-b", "screening-b", "scope-b")} {
		if code, out := authed(t, server, "/acquire", body, token); code != http.StatusOK {
			t.Fatalf("%s: %d %v", body, code, out)
		}
	}
	pgDropScope(t, db, "scope-a")
	// the call that met the refusal: its receipt not written
	code, out := authed(t, server, "/acquire", acquireBodyFor("s-a", "screening-a", "scope-a"), tokenA)
	if code == http.StatusOK || fmt.Sprint(out["error"]) != errScopeRemovedWhileRan.Error() {
		t.Fatalf("the call that met the removal: %d %v", code, out)
	}
	select {
	case scope := <-dropped:
		if scope != "scope-a" {
			t.Fatalf("dropped the sessions of %q", scope)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the scope's sessions were not dropped")
	}
	g.mu.Lock()
	_, heldA := g.sessions["s-a"]
	_, heldB := g.sessions["s-b"]
	g.mu.Unlock()
	if heldA || !heldB {
		t.Fatalf("the sessions held: s-a %v, s-b %v", heldA, heldB)
	}
	// every later call of the scope
	for _, call := range []struct{ path, body string }{
		{"/acquire", acquireBodyFor("s-a", "screening-a", "scope-a")},
		{"/acquire", acquireBodyFor("s-a2", "screening-a", "scope-a")},
		{"/seal", `{"session":"s-a"}`},
	} {
		code, out := authed(t, server, call.path, call.body, tokenA)
		if code != http.StatusBadRequest || fmt.Sprint(out["error"]) != scopeStoreRevokedAnswer {
			t.Fatalf("%s %s by a caller granted the scope: %d %v", call.path, call.body, code, out)
		}
	}
	// a caller of every source: the source never configured, the session
	// not held
	g.identity = nil
	if code, out := post(t, server, "/acquire", acquireBodyFor("s-a3", "screening-a", "scope-a")); code != http.StatusBadRequest || fmt.Sprint(out["error"]) != "unknown source: screening-a" {
		t.Fatalf("/acquire by a caller of every source: %d %v", code, out)
	}
	if code, out := post(t, server, "/seal", `{"session":"s-a"}`); code != http.StatusBadRequest || fmt.Sprint(out["error"]) != "no such session: s-a" {
		t.Fatalf("/seal by a caller of every source: %d %v", code, out)
	}
	g.identity = &id
	// the other scope, served throughout; while its key is held, its call
	// is the store's, to be sent again, and nothing of it is dropped
	release := pgHoldScopeKey(t, db, "scope-b")
	status, header, out := postFull(t, server, "/acquire", acquireBodyFor("s-b", "screening-b", "scope-b"), tokenB)
	if status != http.StatusServiceUnavailable || header.Get("Retry-After") == "" || fmt.Sprint(out["error"]) != errScopeBeingRemoved.Error() || fmt.Sprint(out["code"]) != storeUnavailableCode {
		t.Fatalf("a call of a scope being removed: %d %v %v", status, header, out)
	}
	// and its seal, answered as the call is, the session left open
	status, header, out = postFull(t, server, "/seal", `{"session":"s-b"}`, tokenB)
	if status != http.StatusServiceUnavailable || header.Get("Retry-After") == "" || fmt.Sprint(out["error"]) != errScopeBeingRemoved.Error() || fmt.Sprint(out["code"]) != storeUnavailableCode {
		t.Fatalf("a seal of a scope being removed: %d %v %v", status, header, out)
	}
	release()
	if code, out := authed(t, server, "/acquire", acquireBodyFor("s-b", "screening-b", "scope-b"), tokenB); code != http.StatusOK {
		t.Fatalf("the other scope: %d %v", code, out)
	}
	if code, out := authed(t, server, "/seal", `{"session":"s-b"}`, tokenB); code != http.StatusOK {
		t.Fatalf("the other scope's seal: %d %v", code, out)
	}
	if !g.reports.flush(5 * time.Second) {
		t.Fatal("stderr did not flush")
	}
	if n := strings.Count(said.String(), scopeStoreRemovedSaid); n != 1 || strings.Contains(said.String(), "scope-a") {
		t.Fatalf("stderr says the removal %d times, or names the scope:\n%s", n, said.String())
	}
}

// The store's sentence of a removed scope is ADR-0078's scope_revoked, in
// the answer's code and in the refusal journal's class (ADR-0095 §6,
// decided point 5: no new code).
func TestTheStoresRemovalOfAScopeIsAnsweredScopeRevoked(t *testing.T) {
	err := badRequest{errors.New(scopeStoreRevokedAnswer)}
	if code := refusedErrorCode(err, "fallback"); code != codeScopeRevoked {
		t.Fatalf("the answer's code: %s", code)
	}
	if class := acquireRefusalCode(err); class != "scope" {
		t.Fatalf("the refusal journal's class: %s", class)
	}
}

// A seal asked again of a session the store's retention removed (gateway
// store retain deletes the rows of a sealed session beside the instances,
// and leaves its scope's row): the judged read finds no series and reads
// the scope's row, there, so the scope is not marked removed. The seal is
// answered as the seal again of a session whose rows are there (the
// registry holds its seal); the scope is served still, and nothing is said
// on stderr.
func TestAPostgresASealAgainOfASessionRetentionRemovedLeavesItsScopeServed(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	t.Setenv(envSourceHelper, "1")
	helper := sourceSpec{argv: []string{os.Args[0]}, env: helperEnv}
	scoped := helper
	scoped.scope = "scope-a"
	_, started, server := scopedServiceStart(t, db, dir, map[string]sourceSpec{"screening-a": scoped})
	g := started.service
	g.scopeAnswers = true
	var said syncBuffer
	g.reports = newDiagnosticStream(func() io.Writer { return &said })
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	id.callers = callerScopes{entries: map[string]callerEntry{subjectA: {grants: map[string]bool{"scope-a": true}}}}
	g.identity = &id
	token := tokenFor(t, issuer, subjectA, []any{"scope-a"})
	for _, session := range []string{"s-a", "s-c"} {
		if code, out := authed(t, server, "/acquire", acquireBodyFor(session, "screening-a", "scope-a"), token); code != http.StatusOK {
			t.Fatalf("/acquire %s: %d %v", session, code, out)
		}
		if code, out := authed(t, server, "/seal", `{"session":"`+session+`"}`, token); code != http.StatusOK {
			t.Fatalf("/seal %s: %d %v", session, code, out)
		}
	}
	// s-a's rows as retention leaves them: its label, citations, receipts,
	// holders and series gone, its scope's row there
	row := pgRowScope("scope-a")
	for _, table := range []string{"session_labels", "entry_citations", "entries", "series_holders"} {
		asOwnerIn(t, db, row, `DELETE FROM gateway.`+table+` WHERE scope = $1 AND series = $2`, row, "s-a")
	}
	if gone := asOwnerIn(t, db, row, `DELETE FROM gateway.series WHERE scope = $1 AND name = $2 RETURNING name`, row, "s-a"); len(gone.rows) != 1 {
		t.Fatalf("the series removed: %d rows", len(gone.rows))
	}
	// the seal again of the session whose rows are there, and of the one
	// whose rows retention removed, answered alike
	for _, session := range []string{"s-c", "s-a"} {
		code, out := authed(t, server, "/seal", `{"session":"`+session+`"}`, token)
		if code != http.StatusBadRequest || fmt.Sprint(out["error"]) != errSessionAlreadySealed.Error()+": "+session {
			t.Fatalf("/seal %s again: %d %v", session, code, out)
		}
	}
	if g.removals.removedFromStore("scope-a") || started.kind.pool.recorded.wasRemoved(row) {
		t.Fatal("the scope was marked removed")
	}
	if code, out := authed(t, server, "/acquire", acquireBodyFor("s-a2", "screening-a", "scope-a"), token); code != http.StatusOK {
		t.Fatalf("the scope after the seal: %d %v", code, out)
	}
	if !g.reports.flush(5 * time.Second) {
		t.Fatal("stderr did not flush")
	}
	if said.String() != "" {
		t.Fatalf("stderr:\n%s", said.String())
	}
}

// A stop's hand-over batch naming a session of a scope whose row is gone,
// or of one whose removal holds its key (ADR-0095 §6), is appended again
// without that scope's sessions: the stop hands over the other scope's
// session and the session of no scope, says each one it left out and why,
// and the registry holds no record of it. A scope being removed is not
// marked removed by the stop.
func TestAPostgresStopHandsOverTheOtherScopesSessionsBesideAScopeRemoved(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := stopPgConfig(t, db, dir, "engine.json", "")
	stopOf := func(s *kindStart, server *httptest.Server) string {
		t.Helper()
		var said syncBuffer
		signal, stopped, done := stopPgAtSignal(s, cfg, &said)
		signal()
		select {
		case <-done:
		case <-time.After(time.Minute):
			t.Fatalf("the stop did not end serving: %s", said.String())
		}
		server.Close()
		s.afterServing(true, 0, stopped, cfg.storage.operation, &said)
		var stopSaid bytes.Buffer
		s.stop(&stopSaid)
		return said.String()
	}
	var saidA bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &saidA)
	gone := takeupPgAcquire(t, serverA, `{"session":"t-a","source":"screening-a","scope":"scope-a","arguments":{"q":"x"}}`)
	other := takeupPgAcquire(t, serverA, `{"session":"t-b","source":"screening-b","scope":"scope-b","arguments":{"q":"x"}}`)
	plain := takeupPgAcquire(t, serverA, `{"session":"t-p","source":"plain","arguments":{"q":"x"}}`)
	pgDropScope(t, db, "scope-a")
	said := stopOf(a, serverA)
	got := handedOverIn(t, []byte(pgRegistryText(t, db)))
	if len(got) != 2 || got[other].count != 1 || got[plain].count != 1 || got[gone].sessionID != "" ||
		!strings.Contains(said, "stop: session "+gone+" is left open, to be sealed after the interruption: "+errHandoverScopeRemoved.Error()) ||
		strings.Contains(said, "could not be appended") {
		t.Fatalf("the records beside a scope removed: %+v\n%s", got, said)
	}

	var saidB bytes.Buffer
	b, serverB := takeupPgInstance(t, cfg, &saidB)
	removing := takeupPgAcquire(t, serverB, `{"session":"t-b2","source":"screening-b","scope":"scope-b","arguments":{"q":"x"}}`)
	plain2 := takeupPgAcquire(t, serverB, `{"session":"t-p2","source":"plain","arguments":{"q":"x"}}`)
	release := pgHoldScopeKey(t, db, "scope-b")
	said = stopOf(b, serverB)
	release()
	got = handedOverIn(t, []byte(pgRegistryText(t, db)))
	if len(got) != 3 || got[plain2].count != 1 || got[removing].sessionID != "" ||
		!strings.Contains(said, "stop: session "+removing+" is left open, to be sealed after the interruption: "+errHandoverScopeRemoving.Error()) ||
		strings.Contains(said, "could not be appended") {
		t.Fatalf("the records beside a scope being removed: %+v\n%s", got, said)
	}
	if b.kind.pool.recorded.wasRemoved(pgRowScope("scope-b")) {
		t.Fatal("a removal in progress marked the scope removed")
	}
	if rows := asOwnerIn(t, db, pgRowScope("scope-b"), `SELECT 1 FROM gateway.series WHERE scope = $1 AND name = $2`, pgRowScope("scope-b"), removing); len(rows.rows) != 1 {
		t.Fatal("the session of a scope being removed is not as it was")
	}
}
