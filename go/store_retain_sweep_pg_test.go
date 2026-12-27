package main

// gateway store retain's sweep of the empty series rows no one names, on
// the PostgreSQL kind (ADR-0099 §9). The sweep's own tests run it on a
// database of the current schema whose rows the owner wrote; the tests
// through the command and through a serving instance run it as a
// retention run does. Each test skips without a server.

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// sweepWindow is the window the sweep's own tests read.
const sweepWindow = 30 * 24 * time.Hour

// newSweepDB is a database of the current schema, scope-a and scope-b
// recorded.
func newSweepDB(t *testing.T) *pgTestDB {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	pgRecordAsOwner(t, db, "scope-a", "scope-b")
	return db
}

// sweepRow inserts, as the owner, an empty series row of scope ("" for
// none) named name, held by holder ("" for none), made ago before the
// database's clock, or of no time made where ago is negative.
func sweepRow(t *testing.T, db *pgTestDB, scope, name, holder string, ago time.Duration) {
	t.Helper()
	row := pgRowScope(scope)
	asOwnerIn(t, db, row, `INSERT INTO gateway.series (scope, name, holder, made) VALUES ($1, $2, NULLIF($3, ''),
		CASE WHEN $4 THEN NULL ELSE pg_catalog.clock_timestamp() - $5::interval END)`,
		row, name, holder, ago < 0, fmt.Sprintf("%d seconds", int64(ago/time.Second)))
}

// sweepNames is the names of scope's series rows, in order.
func sweepNames(t *testing.T, db *pgTestDB, scope string) []string {
	t.Helper()
	row := pgRowScope(scope)
	rows := asOwnerIn(t, db, row, `SELECT name FROM gateway.series WHERE scope = $1 ORDER BY name`, row)
	var names []string
	for _, r := range rows.rows {
		names = append(names, string(r[0]))
	}
	return names
}

// runSweep runs the sweep as gateway store retain does, on its own
// connection as the migration login, with --scope scope where it is not
// "".
func runSweep(t *testing.T, db *pgTestDB, scope string, acks ...retentionAck) (int, string, error) {
	t.Helper()
	c, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if _, err := c.exec(`SELECT pg_catalog.set_config('search_path', 'pg_catalog', false)`); err != nil {
		t.Fatal(err)
	}
	return retainSweep(c, db.roles, retainOptions{scope: scope}, &retentionConfig{window: sweepWindow}, acks)
}

// sweepLease inserts a row of the start lease for holder, live or ended.
func sweepLease(t *testing.T, db *pgTestDB, holder string, live bool) {
	t.Helper()
	at := "pg_catalog.clock_timestamp() - interval '1 hour'"
	if live {
		at = "pg_catalog.clock_timestamp()"
	}
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.start_lease (holder, several, key_id, authority, renewed, expires)
		VALUES ($1, true, $2, 'gateway:test', `+at+`, `+at+` + interval '5 minutes')`, holder, strings.Repeat("0", 32))
}

// The sweep clears a row that holds nothing, older than the window, held
// by no live instance and named by nothing; each other row is kept for
// the one reason its case gives (ADR-0099 §1, §3): a row younger than the
// window, one of unknown age, a live holder, and each name of §3. A run of
// --scope scope-a clears no row of scope-b or of no scope; a run of every
// scope then clears theirs.
func TestAPostgresRetainSweepClearsOnlyTheOldEmptyRowsNoOneNames(t *testing.T) {
	db := newSweepDB(t)
	old := 40 * 24 * time.Hour
	rowA, rowB := pgRowScope("scope-a"), pgRowScope("scope-b")
	dead, live := "instance-"+strings.Repeat("d", 32), "instance-"+strings.Repeat("e", 32)
	sweepLease(t, db, dead, false)
	sweepLease(t, db, live, true)
	label := strings.Repeat("ab", 16)
	type sweepCase struct {
		name, why string
		cleared   bool
		set       func()
	}
	exec := func(row, query string, args ...any) func() {
		return func() { asOwnerIn(t, db, row, query, args...) }
	}
	registry := func(line string) func() {
		return func() {
			asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.logs (name) VALUES ('registry') ON CONFLICT DO NOTHING`)
			asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.log_records (log, start, data)
				SELECT 'registry', coalesce(pg_catalog.max(stop), 0), $1 FROM gateway.log_records WHERE log = 'registry'`, []byte(line+"\n"))
		}
	}
	cases := []sweepCase{
		{name: "e-old", why: "old, empty, held by no one", cleared: true},
		{name: "e-dead", why: "old, empty, its holder's lease ended", cleared: true},
		{name: "e-substring", why: "a line names a longer string holding its name", cleared: true,
			set: registry(`{"kind":"seal","sessionId":"e-substring-other"}`)},
		{name: "e-young", why: "younger than the window"},
		{name: "e-unknown", why: "of unknown age"},
		{name: "e-live", why: "its holder's lease is live"},
		{name: "e-takeup", why: "a take-up turn names it",
			set: exec(rowA, `INSERT INTO gateway.series_holders (scope, series, turn, holder) VALUES ($1, 'e-takeup', 1, $2)`, rowA, dead)},
		{name: "e-cited", why: "a receipt of its scope cites it",
			set: func() {
				sweepRow(t, db, "scope-a", "s-full", "", 0)
				asOwnerIn(t, db, rowA, `INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, 's-full', '0', pg_catalog.convert_to('{}', 'UTF8'))`, rowA)
				asOwnerIn(t, db, rowA, `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 's-full', '0', 'e-cited')`, rowA)
			}},
		{name: "e-cited-b", why: "a receipt of another scope cites it",
			set: func() {
				sweepRow(t, db, "scope-b", "s-b-full", "", 0)
				asOwnerIn(t, db, rowB, `INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, 's-b-full', '0', pg_catalog.convert_to('{}', 'UTF8'))`, rowB)
				asOwnerIn(t, db, rowB, `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 's-b-full', '0', 'e-cited-b')`, rowB)
			}},
		{name: label, why: "a label names it",
			set: exec(rowA, `INSERT INTO gateway.session_labels (scope, label, series) VALUES ($1, 'case-label', $2)`, rowA, label)},
		{name: "e-action", why: "an action's answer names it",
			set: exec(rowA, `INSERT INTO gateway.action_records (scope, entry, name, data) VALUES ($1, $2, 'answer', $3)`,
				rowA, strings.Repeat("1", 64), []byte(`{"receipt":{"sessionId":"e-action","callIndex":0}}`))},
		{name: "e-key", why: "an action key's first scope record names it",
			set: exec(rowA, `INSERT INTO gateway.action_key_index (scope, key, record) VALUES ($1, $2, $3)`,
				rowA, strings.Repeat("2", 64), []byte(`{"session":"e-key"}`))},
		{name: "e-intent", why: "an action's intent names it",
			set: exec(rowA, `INSERT INTO gateway.action_entries (scope, name, intent) VALUES ($1, $2, $3)`,
				rowA, strings.Repeat("4", 64), []byte(`{"kind":"intent","session":"e-intent"}`))},
		{name: "e-delegated", why: "an action's delegated scope names it",
			set: exec(rowA, `INSERT INTO gateway.action_entries (scope, name, delegated_scope) VALUES ($1, $2, $3)`,
				rowA, strings.Repeat("5", 64), []byte(`{"sessions":["other","e-delegated"]}`))},
		{name: "e-action-none", why: "an action row of no scope names it",
			set: exec(pgNoScope, `INSERT INTO gateway.action_records (scope, entry, name, data) VALUES ('none', $1, 'not-dispatched-1', $2)`,
				strings.Repeat("6", 64), []byte(`{"session":"e-action-none"}`))},
		{name: "e-ack-kept", why: "a kept acknowledgment of it is there",
			set: exec(pgNoScope, `INSERT INTO gateway.documents (scope, name, revision, data) VALUES ('none', $1, $2, $3)`,
				pgRetentionAckName("e-ack-kept"), strings.Repeat("3", 32), []byte("{}"))},
		{name: "e-ack-run", why: "the run's acknowledgments name it"},
		{name: "e-sealed", why: "a seal closes it", set: registry(`{"kind":"seal","sessionId":"e-sealed","finalCount":0}`)},
		{name: "e-handed", why: "a registry line names it in another member", set: registry(`{"kind":"hand-over","session":"e-handed"}`)},
		{name: "e-removal", why: "a removal record names it",
			set: exec(pgNoScope, `INSERT INTO gateway.removal_records (scope, ordinal, line) VALUES ('none', 0, $1)`, []byte(`{"sessionId":"e-removal"}`))},
		{name: "e-journal", why: "a journal line names it",
			set: exec(pgNoScope, `INSERT INTO gateway.journal_records (journal, ordinal, line) VALUES ('sweep-case', 0, $1)`, []byte(`{"session":"e-journal"}`))},
	}
	for _, c := range cases {
		switch c.name {
		case "e-young":
			sweepRow(t, db, "scope-a", c.name, "", 24*time.Hour)
		case "e-unknown":
			sweepRow(t, db, "scope-a", c.name, "", -1)
		case "e-dead":
			sweepRow(t, db, "scope-a", c.name, dead, old)
		case "e-live":
			sweepRow(t, db, "scope-a", c.name, live, old)
		default:
			sweepRow(t, db, "scope-a", c.name, "", old)
		}
		if c.set != nil {
			c.set()
		}
	}
	sweepRow(t, db, "scope-b", "b-old", "", old)
	sweepRow(t, db, "", "n-old", "", old)

	cleared, note, err := runSweep(t, db, "scope-a", retentionAck{sessionID: "e-ack-run"})
	if err != nil || note != "" || cleared != 3 {
		t.Fatalf("the sweep of scope-a: %d cleared, %q, %v", cleared, note, err)
	}
	left := map[string]bool{}
	for _, n := range sweepNames(t, db, "scope-a") {
		left[n] = true
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if left[c.name] == c.cleared {
				t.Fatalf("%s (%s): cleared %v, want %v", c.name, c.why, !left[c.name], c.cleared)
			}
		})
	}
	// scope-a's run touches no other scope's row; the run of every scope
	// clears them, and nothing more of scope-a's
	if b, n := sweepNames(t, db, "scope-b"), sweepNames(t, db, ""); !reflect.DeepEqual(b, []string{"b-old", "s-b-full"}) || !reflect.DeepEqual(n, []string{"n-old"}) {
		t.Fatalf("after scope-a's sweep: scope-b holds %v, no scope %v", b, n)
	}
	cleared, note, err = runSweep(t, db, "", retentionAck{sessionID: "e-ack-run"})
	if err != nil || note != "" || cleared != 2 {
		t.Fatalf("the sweep of every scope: %d cleared, %q, %v", cleared, note, err)
	}
	if b, n := sweepNames(t, db, "scope-b"), sweepNames(t, db, ""); !reflect.DeepEqual(b, []string{"s-b-full"}) || n != nil {
		t.Fatalf("after the sweep of every scope: scope-b holds %v, no scope %v", b, n)
	}
	if got := len(sweepNames(t, db, "scope-a")); got != len(left) {
		t.Fatalf("the sweep of every scope cleared %d more of scope-a's rows", len(left)-got)
	}
}

// What names a row and is committed after the page's reads and before its
// lock is seen: a seal, by the read of the signed lines' tail under the
// lock, and an action row, by the read of the action rows written since;
// a citation committed there refuses the removal by its key, and the page
// is kept and said (ADR-0099 §3, §4).
func TestAPostgresRetainSweepSeesWhatIsWrittenBeforeItsLock(t *testing.T) {
	db := newSweepDB(t)
	old := 40 * 24 * time.Hour
	// made in the order of their names, which a page reads them in
	for _, n := range []string{"l-action", "l-plain", "l-sealed"} {
		sweepRow(t, db, "scope-a", n, "", old)
	}
	rowA := pgRowScope("scope-a")
	setHook(t, &retainSweepRead, func(row string, names []string) error {
		if !reflect.DeepEqual(names, []string{"l-action", "l-plain", "l-sealed"}) {
			return fmt.Errorf("the page read %v", names)
		}
		asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.logs (name) VALUES ('registry') ON CONFLICT DO NOTHING`)
		asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.log_records (log, start, data)
			SELECT 'registry', coalesce(pg_catalog.max(stop), 0), $1 FROM gateway.log_records WHERE log = 'registry'`, []byte(`{"kind":"seal","sessionId":"l-sealed"}`+"\n"))
		asOwnerIn(t, db, rowA, `INSERT INTO gateway.action_records (scope, entry, name, data) VALUES ($1, $2, 'answer', $3)`,
			rowA, strings.Repeat("7", 64), []byte(`{"receipt":{"sessionId":"l-action"}}`))
		return nil
	})
	if cleared, note, err := runSweep(t, db, "scope-a"); err != nil || note != "" || cleared != 1 {
		t.Fatalf("the sweep: %d cleared, %q, %v", cleared, note, err)
	}
	if got := sweepNames(t, db, "scope-a"); !reflect.DeepEqual(got, []string{"l-action", "l-sealed"}) {
		t.Fatalf("after the sweep scope-a holds %v", got)
	}
	// a citation from scope-b's receipt, committed before the lock
	sweepRow(t, db, "scope-a", "l-cited", "", old)
	rowB := pgRowScope("scope-b")
	setHook(t, &retainSweepRead, func(row string, names []string) error {
		sweepRow(t, db, "scope-b", "s-b-late", "", 0)
		asOwnerIn(t, db, rowB, `INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, 's-b-late', '0', pg_catalog.convert_to('{}', 'UTF8'))`, rowB)
		asOwnerIn(t, db, rowB, `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 's-b-late', '0', 'l-cited')`, rowB)
		return nil
	})
	if cleared, note, err := runSweep(t, db, "scope-a"); err != nil || note != fmt.Sprintf(retainSweepKeptNote, 1) || cleared != 0 {
		t.Fatalf("the sweep beside a late citation: %d cleared, %q, %v", cleared, note, err)
	}
	if got := sweepNames(t, db, "scope-a"); !reflect.DeepEqual(got, []string{"l-action", "l-cited", "l-sealed"}) {
		t.Fatalf("after the sweep beside a late citation scope-a holds %v", got)
	}
}

// The reads of what names a page's rows hold no lock a seal waits for: a
// seal while they run is answered, where the registry's append lock held
// over them would hold it to the page's commit (ADR-0099 §6).
func TestAPostgresRetainSweepsSlowReadsHoldNoSeal(t *testing.T) {
	s := newSweepServing(t)
	sweepRow(t, s.db, "scope-a", "e-slow", "", 40*24*time.Hour)
	type answer struct {
		code int
		out  map[string]any
	}
	var sealed answer
	setHook(t, &retainSweepRead, func(row string, names []string) error {
		done := make(chan answer, 1)
		go func() {
			code, out := post(t, s.server, "/seal", `{"session":"a1"}`)
			done <- answer{code, out}
		}()
		select {
		case sealed = <-done:
			return nil
		case <-time.After(20 * time.Second):
			return errors.New("the seal was not answered while the page read what names its rows")
		}
	})
	cleared, _, err := runSweep(t, s.db, "scope-a")
	if err != nil || cleared != 1 {
		t.Fatalf("the sweep: %d cleared, %v", cleared, err)
	}
	if sealed.code != http.StatusOK {
		t.Fatalf("the seal beside the sweep's reads: %d %v", sealed.code, sealed.out)
	}
}

// A sweep ended between its pages keeps what the pages before committed
// removed, and nothing of the page it was in; a rerun clears the rest and
// counts only what it cleared (ADR-0099 §6).
func TestAPostgresRetainSweepRerunsAfterAnInterruption(t *testing.T) {
	db := newSweepDB(t)
	for i := 1; i <= 5; i++ {
		sweepRow(t, db, "scope-a", fmt.Sprintf("r-%d", i), "", 40*24*time.Hour)
	}
	page := retainSweepPage
	retainSweepPage = 2
	t.Cleanup(func() { retainSweepPage = page })
	setHook(t, &retainSweepPaged, func(cleared int) error {
		if cleared >= 2 {
			return errors.New("the run was ended")
		}
		return nil
	})
	cleared, _, err := runSweep(t, db, "scope-a")
	if err == nil || cleared != 2 || !reflect.DeepEqual(sweepNames(t, db, "scope-a"), []string{"r-3", "r-4", "r-5"}) {
		t.Fatalf("the ended sweep: %d cleared, %v, left %v", cleared, err, sweepNames(t, db, "scope-a"))
	}
	retainSweepPaged = nil
	if cleared, _, err := runSweep(t, db, "scope-a"); err != nil || cleared != 3 || sweepNames(t, db, "scope-a") != nil {
		t.Fatalf("the rerun: %d cleared, %v, left %v", cleared, err, sweepNames(t, db, "scope-a"))
	}
}

// A page that waits on a lock past retainSweepLockWait while it holds the
// registry's append lock is rolled back whole: its rows are kept, the
// count is of the pages that committed, the run goes on to the next page
// and says how many it kept, and its exit is unchanged (ADR-0099 §4).
func TestAPostgresRetainSweepKeepsAPageThatWaitsPastItsBound(t *testing.T) {
	db := newSweepDB(t)
	// made in the order of their names, which the pages read them in
	for _, n := range []string{"w-1", "w-2", "w-3"} {
		sweepRow(t, db, "scope-a", n, "", 40*24*time.Hour)
	}
	page := retainSweepPage
	retainSweepPage = 2
	t.Cleanup(func() { retainSweepPage = page })
	other, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	var pages [][]string
	setHook(t, &retainSweepHeld, func(row string, names []string) error {
		pages = append(pages, names)
		if len(pages) == 1 {
			// a lock the page's removal waits for, held past its bound
			return other.script("BEGIN; SET LOCAL ROLE " + db.roles.owner + "; LOCK TABLE gateway.series IN SHARE MODE")
		}
		return other.script("ROLLBACK")
	})
	c, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if _, err := c.exec(`SELECT pg_catalog.set_config('search_path', 'pg_catalog', false)`); err != nil {
		t.Fatal(err)
	}
	out := retainSweepOf(c, db.roles, retainOptions{scope: "scope-a"}, &retentionConfig{window: sweepWindow}, nil, removalOutcome{}, nil, time.Now().Add(time.Minute))
	if !reflect.DeepEqual(pages, [][]string{{"w-1", "w-2"}, {"w-3"}}) {
		t.Fatalf("the pages held %v", pages)
	}
	if out.sweepErr != nil || out.counts.cleared != 1 || strings.Join(out.notes, "\n") != fmt.Sprintf(retainSweepKeptNote, 1) || retainExit(out, nil) != 0 {
		t.Fatalf("the sweep beside the held lock: %d cleared, %q, %v, exit %d", out.counts.cleared, out.notes, out.sweepErr, retainExit(out, nil))
	}
	if got := sweepNames(t, db, "scope-a"); !reflect.DeepEqual(got, []string{"w-1", "w-2"}) {
		t.Fatalf("after the sweep scope-a holds %v", got)
	}
}

// Where another command holds the migration's lock, the sweep clears
// nothing and says so; it never waits for the lock.
func TestAPostgresRetainSweepBesideAHeldLockClearsNothing(t *testing.T) {
	db := newSweepDB(t)
	sweepRow(t, db, "scope-a", "e-old", "", 40*24*time.Hour)
	other, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	if _, err := other.exec(`SELECT pg_catalog.pg_advisory_lock($1)`, int64(pgMigrationLock)); err != nil {
		t.Fatal(err)
	}
	if cleared, note, err := runSweep(t, db, ""); err != nil || cleared != 0 || note != retainSweepLockNote || len(sweepNames(t, db, "scope-a")) != 1 {
		t.Fatalf("the sweep beside the held lock: %d cleared, %q, %v", cleared, note, err)
	}
}

// The run-time login removes no series row and writes no row's time made;
// a login that may write it is refused at the start (ADR-0099 §2).
func TestAPostgresRuntimeLoginCannotRemoveASeriesRowOrDateOne(t *testing.T) {
	db := newSweepDB(t)
	sweepRow(t, db, "scope-a", "e-old", "", 40*24*time.Hour)
	c := db.runtimeConn(t)
	row := pgRowScope("scope-a")
	for _, statement := range []string{
		`DELETE FROM gateway.series WHERE name = 'e-old'`,
		`INSERT INTO gateway.series (scope, name, made) VALUES ('` + row + `', 'e-dated', '2000-01-01T00:00:00Z')`,
		`UPDATE gateway.series SET made = NULL WHERE name = 'e-old'`,
	} {
		if err := c.script("BEGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
			t.Fatal(err)
		}
		_, err := c.exec(statement)
		if code := pgCode(err); code != "42501" {
			t.Errorf("the run-time login: %s: %v", statement, err)
		}
		c.script("ROLLBACK")
	}
	if err := c.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`INSERT INTO gateway.series (scope, name, holder) VALUES ($1, 'e-new', NULL)`, row); err != nil {
		t.Fatalf("the run-time login's insert of a series: %v", err)
	}
	made := pgCount(t, c, `SELECT count(*)::int8 FROM gateway.series WHERE name = 'e-new' AND made IS NOT NULL`)
	c.script("ROLLBACK")
	if made != 1 {
		t.Fatalf("a row the run-time login inserted has no time made")
	}
	asOwnerIn(t, db, pgNoScope, fmt.Sprintf(`GRANT INSERT (made) ON gateway.series TO "%s"`, db.roles.runtime))
	if err := c.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	err := pgPrivilegesHold(pgTx{c})
	c.script("ROLLBACK")
	if err == nil || !strings.Contains(err.Error(), "series") {
		t.Fatalf("the start beside a run-time login that may write a row's time made: %v", err)
	}
}

// The run-time role's privileges on gateway.series are SELECT and an
// INSERT of scope, name and holder alone, and no other table takes a
// column privilege but scope_identifiers (ADR-0099 §2, ADR-0095).
func TestTheRuntimeRoleInsertsASeriesRowWithoutItsTimeMade(t *testing.T) {
	if granted := pgPrivileges["series"]; !reflect.DeepEqual(granted, []string{"SELECT"}) {
		t.Fatalf("the run-time role holds %v on gateway.series", granted)
	}
	if columns := pgColumnPrivileges["series"]; len(columns) != 1 || !reflect.DeepEqual(columns["INSERT"], []string{"holder", "name", "scope"}) {
		t.Fatalf("the run-time role's column privileges on gateway.series: %v", columns)
	}
	for table := range pgColumnPrivileges {
		if table != "series" && table != "scope_identifiers" {
			t.Fatalf("the run-time role holds column privileges on gateway.%s", table)
		}
	}
	grants := pgShippedMigrations().grants
	for grant, n := range map[string]int{
		"\n    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.series TO %I', runtime);":                       1,
		"\n    EXECUTE pg_catalog.format('GRANT INSERT (scope, name, holder) ON gateway.series TO %I', runtime);": 1,
	} {
		if got := bytes.Count(grants, []byte(grant)); got != n {
			t.Fatalf("grants.sql holds %q %d times", grant, got)
		}
	}
	named := 0
	for _, line := range bytes.Split(grants, []byte("\n")) {
		if bytes.HasPrefix(bytes.TrimSpace(line), []byte("EXECUTE")) && (bytes.Contains(line, []byte("gateway.series ")) || bytes.Contains(line, []byte("gateway.series,"))) {
			named++
		}
	}
	if named != 2 {
		t.Fatalf("grants.sql grants on gateway.series in %d statements, not 2", named)
	}
}

// Migration 0023 moves a database of schema version 22 to 23: each series
// row there reads no time made, the column's default is the database's
// clock, the run-time role loses its INSERT on the table and keeps it on
// scope, name and holder; this gateway starts on it, a second run applies
// nothing, and a gateway whose migrations end at 22 refuses it (ADR-0099
// §2, §9).
func TestAPostgresStoreAtSchemaTwentyTwoMigratesToTheSeriesTimeMade(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 23 || set.versions[22].name != "0023_series_made.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 23 as the series' time made", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:22], grants: pgGrantsOfVersion(t, set.grants, 22)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 22 {
		t.Fatalf("schema version 22: %v %v", applied, err)
	}
	pgRecordAsOwner(t, db, "scope-a")
	row := pgRowScope("scope-a")
	asOwnerIn(t, db, row, `INSERT INTO gateway.series (scope, name) VALUES ($1, 'before-23')`, row)
	privileges := func() string {
		r := asOwnerIn(t, db, pgNoScope, `SELECT pg_catalog.has_table_privilege($1, 'gateway.series', 'INSERT')::text || ' ' ||
			pg_catalog.has_table_privilege($1, 'gateway.series', 'SELECT')::text`, db.roles.runtime)
		return string(r.rows[0][0])
	}
	if got := privileges(); got != "true true" {
		t.Fatalf("the run-time role's INSERT, SELECT on gateway.series at 22: %s", got)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(set); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version 22 and this gateway's is %d", len(set.versions))) {
		t.Fatalf("this gateway's start on a database at 22: %v", err)
	}
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !reflect.DeepEqual(applied, pgShippedFrom(23)) {
		t.Fatalf("the migration from version 22: %v %v", applied, err)
	}
	r := asOwnerIn(t, db, row, `SELECT s.made IS NULL, pg_catalog.pg_get_expr(d.adbin, d.adrelid)
		FROM gateway.series s, pg_catalog.pg_attrdef d JOIN pg_catalog.pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
		WHERE s.scope = $1 AND s.name = 'before-23' AND d.adrelid = 'gateway.series'::regclass AND a.attname = 'made'`, row)
	if len(r.rows) != 1 {
		t.Fatalf("the row before 23 or the column's default is not there")
	}
	if unknown, _ := pgBool(r.rows[0][0]); !unknown || string(r.rows[0][1]) != "clock_timestamp()" {
		t.Fatalf("after the migration: the row before 23 of unknown age %v, the default %q", unknown, r.rows[0][1])
	}
	if got := privileges(); got != "false true" {
		t.Fatalf("the run-time role's INSERT, SELECT on gateway.series at 23: %s", got)
	}
	columns := asOwnerIn(t, db, pgNoScope, `SELECT a.attname::text FROM pg_catalog.pg_attribute a
		WHERE a.attrelid = 'gateway.series'::regclass AND a.attnum > 0 AND NOT a.attisdropped
		AND pg_catalog.has_column_privilege($1, 'gateway.series', a.attname, 'INSERT') ORDER BY 1`, db.roles.runtime)
	if got := pgNames(columns); !reflect.DeepEqual(got, []string{"holder", "name", "scope"}) {
		t.Fatalf("the columns the run-time role inserts at 23: %v", got)
	}
	if err := view.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	fingerprint := db.fingerprint(t)
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || len(applied) != 0 {
		t.Fatalf("the second run: %v %v", applied, err)
	}
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 22", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	if after := db.fingerprint(t); after != fingerprint {
		t.Fatalf("a refusal changed the database:\n%s\n%s", fingerprint, after)
	}
}

// sweepServing is a one-instance gateway on a database of the current
// schema, serving scope-a's screening-a, with a1 acquired; row of
// scope-a's rows.
type sweepServing struct {
	db     *pgTestDB
	server *httptest.Server
	g      *kindStart
}

func newSweepServing(t *testing.T) *sweepServing {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := sealOpenPgConfig(t, db, dir, "engine.json", false, "")
	var said syncBuffer
	started, err := startEngineOnKind(cfg, testSeed, sealOpenPgSources(t), nil, &said)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { started.stop(&said) })
	server := httptest.NewServer(started.service.handler())
	t.Cleanup(server.Close)
	s := &sweepServing{db: db, server: server, g: started}
	if code, out := s.acquire(t, "a1"); code != http.StatusOK {
		t.Fatalf("acquire a1: %d %v", code, out)
	}
	return s
}

func (s *sweepServing) acquire(t *testing.T, session string) (int, map[string]any) {
	return post(t, s.server, "/acquire", `{"session":"`+session+`","source":"screening-a","scope":"scope-a","arguments":{"q":"good-a"}}`)
}

// requireRemade requires session's row there with its receipt, made again
// by the serving instance: a time made within the hour and a holder.
func (s *sweepServing) requireRemade(t *testing.T, session string) {
	t.Helper()
	row := pgRowScope("scope-a")
	rows := asOwnerIn(t, s.db, row, `SELECT (SELECT pg_catalog.count(*)::int8 FROM gateway.entries e WHERE e.scope = s.scope AND e.series = s.name),
		s.made > pg_catalog.clock_timestamp() - interval '1 hour', s.holder IS NOT NULL FROM gateway.series s WHERE s.scope = $1 AND s.name = $2`, row, session)
	if len(rows.rows) != 1 {
		t.Fatalf("%s's row is not there: the receipt is orphaned", session)
	}
	n, _ := pgInt8(rows.rows[0][0])
	young, _ := pgBool(rows.rows[0][1])
	held, _ := pgBool(rows.rows[0][2])
	if n != 1 || !young || !held {
		t.Fatalf("%s's row: %d receipt(s), made now %v, held %v", session, n, young, held)
	}
}

// One instance, a call on an empty row an ended instance made (ADR-0099
// §4, findings 1 and 2): the call writes nothing to the row, which a sweep
// clears while the call is between making its session and writing its
// receipt; the receipt makes the row again and is written into it, and
// the call succeeds.
func TestAPostgresFirstReceiptMakesItsSessionAgainAfterASweepClearedIt(t *testing.T) {
	s := newSweepServing(t)
	sweepRow(t, s.db, "scope-a", "e-call", "", 40*24*time.Hour)
	var swept struct {
		cleared int
		err     error
		made    bool
	}
	once := sync.Once{}
	setHook(t, &afterSeriesMade, func(session string, made bool) {
		if session != "e-call" {
			return
		}
		once.Do(func() {
			swept.made = made
			swept.cleared, _, swept.err = runSweep(t, s.db, "scope-a")
		})
	})
	code, out := s.acquire(t, "e-call")
	if swept.made || swept.err != nil || swept.cleared != 1 {
		t.Fatalf("the sweep between the session and its receipt: made %v, %d cleared, %v", swept.made, swept.cleared, swept.err)
	}
	if code != http.StatusOK {
		t.Fatalf("the call whose row the sweep cleared: %d %v", code, out)
	}
	s.requireRemade(t, "e-call")
}

// A page's read of the action rows written since its first read is its
// last read before its lock: from the hold to the removal it reads none of
// them, so that span does not grow with them (ADR-0099 §3, §4). An intent
// committed once the page holds its rows is not read, the row is removed,
// and the session's first receipt makes the row again.
func TestAPostgresRetainSweepReadsNoActionRowOnceItHoldsItsRows(t *testing.T) {
	s := newSweepServing(t)
	sweepRow(t, s.db, "scope-a", "e-late", "", 40*24*time.Hour)
	rowA := pgRowScope("scope-a")
	setHook(t, &retainSweepHeld, func(row string, names []string) error {
		if !reflect.DeepEqual(names, []string{"e-late"}) {
			return fmt.Errorf("the page held %v", names)
		}
		asOwnerIn(t, s.db, rowA, `INSERT INTO gateway.action_entries (scope, name, intent) VALUES ($1, $2, $3)`,
			rowA, strings.Repeat("9", 64), []byte(`{"kind":"intent","session":"e-late"}`))
		return nil
	})
	if cleared, note, err := runSweep(t, s.db, "scope-a"); err != nil || note != "" || cleared != 1 {
		t.Fatalf("the sweep: %d cleared, %q, %v", cleared, note, err)
	}
	if code, out := s.acquire(t, "e-late"); code != http.StatusOK {
		t.Fatalf("the first call of the session whose row the sweep cleared: %d %v", code, out)
	}
	s.requireRemade(t, "e-late")
}

// The sweep holding an empty row beside a live call on the same session,
// on two connections: the call waits for the sweep's commit, seen in
// pg_locks, and is then written into a row made again; nothing is left
// without its row.
func TestAPostgresRetainSweepBesideALiveCallOnTheSameSession(t *testing.T) {
	s := newSweepServing(t)
	sweepRow(t, s.db, "scope-a", "e-wait", "", 40*24*time.Hour)
	type answer struct {
		code int
		out  map[string]any
	}
	done := make(chan answer, 1)
	var waited error
	setHook(t, &retainSweepHeld, func(row string, names []string) error {
		if !reflect.DeepEqual(names, []string{"e-wait"}) {
			return fmt.Errorf("the sweep held %v", names)
		}
		go func() {
			code, out := s.acquire(t, "e-wait")
			done <- answer{code, out}
		}()
		waited = pgAwaitLockWait(t, s.db)
		return waited
	})
	cleared, _, err := runSweep(t, s.db, "scope-a")
	if waited != nil || err != nil || cleared != 1 {
		t.Fatalf("the sweep beside the call: %d cleared, %v, waited %v", cleared, err, waited)
	}
	got := <-done
	if got.code != http.StatusOK {
		t.Fatalf("the call beside the sweep: %d %v", got.code, got.out)
	}
	s.requireRemade(t, "e-wait")
}

// Several instances, through the command: a refused first call leaves its
// row empty, which the export by scope-a and the verdict by scope-a pass
// over and count. Once the row is past the window and its holder gone,
// gateway store retain removes the due session and clears the row, its
// summary ending cleared=1; the export and the verdict then count none.
func TestAPostgresRetainClearsARefusedFirstCallsRowAndTheCountsByScopeDrop(t *testing.T) {
	f := newBesideFixture(t)
	t.Setenv(envSourceFail, "1")
	code, out := f.tryAcquire(t, f.server, "a-failed")
	t.Setenv(envSourceFail, "")
	if code == http.StatusOK {
		t.Fatalf("the source did not fail: %v", out)
	}
	if held, entries := pgSeriesEntries(t, f.db, "scope-a", "a-failed"); !held || entries != 0 {
		t.Fatalf("the refused call's row: held %v, %d entries; the test tests nothing", held, entries)
	}
	requireExportsByScope(t, "before the sweep", f.config, map[string][]string{"scope-a": {"s-a"}}, map[string]string{"scope-a": `"passedOver":["a-failed"],`})
	verdict := func() int {
		whole := filepath.Join(t.TempDir(), "whole")
		if _, err := exportEngine(f.config, whole, nil, ""); err != nil {
			t.Fatalf("the whole export: %v", err)
		}
		return cutVerdict(t, filepath.Join(whole, "store"), filepath.Join(whole, "registry"), "gateway:test", "scope-a").Cut.PassedOverUnnamed
	}
	if n := verdict(); n != 1 {
		t.Fatalf("the verdict by scope-a before the sweep passed over %d", n)
	}
	// the window passed, and the instance that held the row gone
	asOwnerIn(t, f.db, f.rowA, `UPDATE gateway.series SET made = made - interval '40 days', holder = NULL WHERE scope = $1 AND name = 'a-failed'`, f.rowA)
	code, stdout, stderr := f.retain(t, "s-a")
	if code != 0 || strings.Count(stdout, `"kind":"session-removal"`) != 1 || !strings.HasSuffix(lastSaid(stderr), " overdue=0 cleared=1") ||
		!retainSummaryForm.MatchString(lastSaid(stderr)) || strings.Contains(stderr, retainSweepNotCleared) {
		t.Fatalf("the retain: %d %q %q", code, stdout, stderr)
	}
	if held, _ := pgSeriesEntries(t, f.db, "scope-a", "a-failed"); held {
		t.Fatalf("the refused call's row is there after the sweep")
	}
	requireExportsByScope(t, "after the sweep", f.config, map[string][]string{"scope-a": nil}, nil)
	if n := verdict(); n != 0 {
		t.Fatalf("the verdict by scope-a after the sweep passed over %d", n)
	}
}

// A sweep that failed exits 1 and still says the summary, its removal
// committed, unless a session was kept for a person, whose status 4 it
// keeps; the filesystem kind's line says cleared=0.
func TestARetainSweepFailureExitsOneWithTheSummary(t *testing.T) {
	var said bytes.Buffer
	out := removalOutcome{removed: 1, sweepErr: errors.New("a statement failed")}
	out.counts.cleared = 2
	if code := retainSaid(out, nil, "store retain", &said); code != retainExitRefused || !strings.HasSuffix(strings.TrimSpace(said.String()), " overdue=0 cleared=2") {
		t.Fatalf("the failed sweep: %d %q", code, said.String())
	}
	said.Reset()
	out.counts.overdue = 1
	if code := retainSaid(out, nil, "store retain", &said); code != retainExitKept || !strings.Contains(said.String(), " overdue=1 cleared=2") {
		t.Fatalf("the failed sweep beside an overdue session: %d %q", code, said.String())
	}
	said.Reset()
	if code := retainSaid(removalOutcome{}, nil, "retain", &said); code != 0 || !strings.HasSuffix(strings.TrimSpace(said.String()), " cleared=0") {
		t.Fatalf("a run with no sweep: %d %q", code, said.String())
	}
}
